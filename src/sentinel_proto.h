// sentinel_proto.h — shared wire definitions for the GUI, firewall broker, and
// isolated posture monitor. The GUI socket carries two output streams:
//
//   * the per-process outbound FIREWALL (ported from Warden), and
//   * continuous security-POSTURE scanning (ported from Envision), which the
//     monitor runs on an interval and diffs so the GUI can show what changed.
//
// The wire format is the same tiny newline-delimited, tab-separated text Warden
// used — trivial to parse on both sides and easy to eyeball with socat/nc. The
// only twist is that posture findings carry multi-line prose, so those fields are
// base64-encoded (see b64_encode/b64_decode below) to stay tab/newline-safe.
//
//   daemon -> gui   HELLO\t<version>
//                   -- firewall --
//                   ASK\t<id>\t<proto>\t<pid>\t<comm>\t<exe>\t<dst_ip>\t<dst_port>
//                       \t<uid>\t<ebpf|ebpf-same-exe|proc|unknown>
//                       \t<cmdline_b64>\t<cgroup_b64>\t<src_ip>\t<src_port>
//                       \t<fsverity-status>\t<algorithm|->\t<digest|->
//                       \t<optional|required>
//                   EVENT\t<verdict>\t<exe>\t<dst_ip>\t<dst_port>\t<reason>\t<ask_id>
//                   RULESBEGIN\t<count>\t<body_bytes>\t<policy-generation>
//                   RULE\t<id>\t<allow|deny>\t<sha|->\t<proto>\t<dst>\t<port>\t<exe_b64>
//                       \t<fsverity-status>\t<algorithm|->\t<digest|->
//                       \t<sha256|fs-verity-sha256>\t<identity-digest|->
//                   RULESEND
//                   -- posture (a full snapshot is framed PBEGIN .. PEND) --
//                   PBEGIN\t<scanned_at_b64>\t<c0>\t<c1>\t<c2>\t<c3>\t<c4>
//                   PFINDING\t<sev>\t<cat_b64>\t<title_b64>\t<detail_b64>\t<sugg_b64>\t<fix_b64>
//                   PEND
//                   PALERTRESET
//                   PALERT\t<sev>\t<cat_b64>\t<title_b64>\t<detail_b64>\t<epoch>
//                       Feeds the Posture page's live "Changes" feed. Emitted both
//                       for a NEW/worsened/cleared scan finding (no detail) and for
//                       the two continuous watchers below (with detail): a
//                       suspicious process exec (proc-connector) or an auth/login
//                       event (journalctl tail) — see watch_exec()/watch_auth() in
//                       daemon.cpp. Detail and epoch are optional so older
//                       3-field PALERT lines still parse.
//
//   gui    -> daemon VERDICT\t<id>\t<allow|deny>\t<once|forever|global>
//                       \t<sha256|fs-verity-sha256>
//                       A forever allow is scoped to this proto/destination/port;
//                       a forever deny is executable-wide and revokes active flows.
//                       Global is valid for allow only and covers all protocols,
//                       destinations and ports for the executable.
//                   RULEB64\t<allow|deny>\t<identity-type>\t<exe_b64>
//                   RULEIDENTITY\t<stable-rule-id>\t<identity-type>
//                   DELRULE\t<stable-rule-id>            (forget one stored rule)
//                   GETRULES                             (request bounded snapshot)
//                   SCANNOW                             (request an immediate scan)
//   daemon -> gui    RULERESULT\t<ask_id|0>\t<ok|error>\t<detail_b64>
//
// The separate authenticated monitor relay also has one narrowly scoped,
// bounded identity-recovery exchange. It exists because the sandboxed monitor
// intentionally lacks CAP_SYS_PTRACE, while the broker already holds that
// capability for firewall attribution:
//
//   monitor -> daemon PEXECQUERY\t<pid>\t<proc-starttime>\t<observation-id>
//   daemon  -> monitor PEXECRESULT\t<pid>\t<proc-starttime>\t<observation-id>
//                                  \t<exe-path-b64>
//                     PEXECMISS\t<pid>\t<proc-starttime>\t<observation-id>
//
// /proc starttime prevents PID reuse and the monitor observation ID prevents a
// delayed reply from crossing a later connector EXEC event in the same PID.
// The connector supplies no executable inode/token, so a successful result is
// explicitly a post-event current-image observation, not exact event identity.
// These frames never enter the GUI firewall-control parser and cannot express
// a rule, mark, policy, or verdict operation.
//
// Author: Jean-Francois Lachance-Caumartin
#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>

#define SENTINEL_VERSION   "2.0.1"
#define SENTINEL_SOCK      "/run/sentinel.sock"   // created by the root daemon
#define SENTINEL_MONITOR_SOCK "/run/sentinel-monitor.sock" // private posture relay
#define SENTINEL_RULES     "/etc/sentinel/rules.conf"
#define SENTINEL_MARKS     "/etc/sentinel/marks.conf"
#define SENTINEL_MARKS_REQUIRED "/etc/sentinel/.marks-required"
#define SENTINEL_POLICY_STATE "/etc/sentinel/policy.conf"
#define SENTINEL_POLICY_GENERATION_FLOOR "/var/lib/sentinel/policy-generation"
#define SENTINEL_RUNTIME_POLICY_GENERATION "/run/sentinel-policy-generation"
#define SENTINEL_PROVENANCE_STATUS "/run/sentinel-provenance-status"
#define SENTINEL_POLICY_UNCERTAIN "/etc/sentinel/.policy-uncertain"
#define SENTINEL_STARTER_POLICY_V182 "/etc/sentinel/.starter-policy-1.8.2"
#define SENTINEL_AUDIT_LOG "/var/log/sentinel/audit.jsonl"
#define SENTINEL_DIAGNOSTIC_LOG "/var/log/sentinel/last-failure.json"
#define SENTINEL_QUEUE_NUM 0                       // nfnetlink queue number
#define SENTINEL_NFT_TABLE "sentinel"              // nftables table name

// Verdict requested when a new connection has no stored rule and no GUI is
// connected to decide. Deny by default so loss of the UI cannot silently turn
// the firewall into allow-all. Persistent allow rules continue to work.
#define SENTINEL_DEFAULT_NO_UI_ACCEPT 0

// How long the daemon waits for the user to answer a firewall prompt before
// falling back to SENTINEL_DEFAULT_NO_UI_ACCEPT (milliseconds).
#define SENTINEL_PROMPT_TIMEOUT_MS 20000

// How often the monitor re-runs the posture scan, in seconds. Overridable at
// runtime with $SENTINEL_SCAN_INTERVAL. The scan runs on a worker thread so it
// never stalls firewall decisions.
#define SENTINEL_SCAN_INTERVAL_S 60

// ---------------------------------------------------------------------------
// Minimal base64 (RFC 4648) — header-only so both binaries share one copy.
// Used only for the posture prose fields, which can contain tabs/newlines.
// ---------------------------------------------------------------------------
namespace sentinel_b64 {

inline std::string encode(const std::string &in) {
    static const char *T =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= in.size()) {
        unsigned n = (unsigned char)in[i] << 16 | (unsigned char)in[i + 1] << 8 |
                     (unsigned char)in[i + 2];
        out += T[(n >> 18) & 63]; out += T[(n >> 12) & 63];
        out += T[(n >> 6) & 63];  out += T[n & 63];
        i += 3;
    }
    if (i + 1 == in.size()) {
        unsigned n = (unsigned char)in[i] << 16;
        out += T[(n >> 18) & 63]; out += T[(n >> 12) & 63]; out += "==";
    } else if (i + 2 == in.size()) {
        unsigned n = (unsigned char)in[i] << 16 | (unsigned char)in[i + 1] << 8;
        out += T[(n >> 18) & 63]; out += T[(n >> 12) & 63];
        out += T[(n >> 6) & 63];  out += '=';
    }
    return out;
}

inline int val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

inline std::string decode(const std::string &in) {
    std::string out;
    uint32_t buf = 0;
    int bits = 0;
    for (char c : in) {
        if (c == '=' || c == '\n' || c == '\r') continue;
        int v = val(c);
        if (v < 0) continue;
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out += static_cast<char>((buf >> bits) & 0xFFu);
            buf = bits ? (buf & ((1u << bits) - 1u)) : 0u;
        }
    }
    return out;
}

// Strict RFC 4648 decoder for security-sensitive daemon input. Unlike decode(),
// this rejects non-alphabet characters, misplaced/non-canonical padding, and
// output that exceeds the caller's bound.
inline bool decode_strict(const std::string &in, std::string &out,
                          size_t max_output = std::numeric_limits<size_t>::max()) {
    out.clear();
    if (in.size() % 4 != 0) return false;
    if (in.empty()) return true;
    size_t padding = 0;
    if (in.back() == '=') ++padding;
    if (in.size() >= 2 && in[in.size() - 2] == '=') ++padding;
    const size_t decoded_size = (in.size() / 4) * 3 - padding;
    if (decoded_size > max_output) return false;
    out.reserve(decoded_size);
    for (size_t i = 0; i < in.size(); i += 4) {
        const bool last = i + 4 == in.size();
        const int a = val(in[i]);
        const int b = val(in[i + 1]);
        if (a < 0 || b < 0) return false;
        const bool pad2 = in[i + 2] == '=';
        const bool pad3 = in[i + 3] == '=';
        if ((!last && (pad2 || pad3)) || (pad2 && !pad3)) return false;
        const int c = pad2 ? 0 : val(in[i + 2]);
        const int d = pad3 ? 0 : val(in[i + 3]);
        if (c < 0 || d < 0) return false;
        if (pad2 && (b & 0x0f)) return false;
        if (!pad2 && pad3 && (c & 0x03)) return false;
        const uint32_t bits = (static_cast<uint32_t>(a) << 18) |
                              (static_cast<uint32_t>(b) << 12) |
                              (static_cast<uint32_t>(c) << 6) |
                              static_cast<uint32_t>(d);
        out.push_back(static_cast<char>((bits >> 16) & 0xff));
        if (!pad2) out.push_back(static_cast<char>((bits >> 8) & 0xff));
        if (!pad3) out.push_back(static_cast<char>(bits & 0xff));
    }
    return out.size() == decoded_size;
}

} // namespace sentinel_b64
