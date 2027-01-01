// Sentinel runtime implementations. The production sentinel-daemon build
// contains only the firewall broker. sentinel-monitor builds the posture entry
// point and link-time section collection removes all unreachable firewall code.
// The services communicate through a bounded, root-only posture protocol.
//
// Author: Jean-Francois Lachance-Caumartin

#ifndef _GNU_SOURCE
#define _GNU_SOURCE            // struct ucred / SO_PEERCRED
#endif
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/random.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/sysmacros.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <dirent.h>
#include <ctype.h>
#include <linux/memfd.h>
#include <linux/magic.h>
#include <linux/netlink.h>     // NETLINK_NO_ENOBUFS, NETLINK_CONNECTOR
#include <linux/connector.h>   // cn_msg, CN_IDX_PROC / CN_VAL_PROC
#include <linux/cn_proc.h>     // proc_event, PROC_CN_MCAST_LISTEN
#include <signal.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <strings.h>
#include <cerrno>
#include <ctime>
#include <climits>
#include <atomic>
#include <algorithm>
#include <array>
#include <condition_variable>
#include <deque>
#include <exception>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <linux/netfilter.h>   // NF_ACCEPT / NF_DROP
extern "C" {
#include <libnetfilter_queue/libnetfilter_queue.h>
}

#include "sentinel_proto.h"
#include "scan.hpp"
#include "sha256.h"
#include "fs_verity.h"
#include "executable_identity.h"
#include "firewall_core.h"
#include "bpf_attribution.h"
#include "audit.hpp"
#include "runtime_diagnostics.hpp"
#include "nfq_netlink.hpp"
#include "rule_identity.hpp"
#include "policy_generation.hpp"
#include "kernel_policy_maps.hpp"
#include "proc_connector.hpp"

// ---------------------------------------------------------------------------
// Global state (single-threaded main loop, so plain globals are fine)
// ---------------------------------------------------------------------------
static int g_client_fd = -1;          // connected GUI, or -1
static uint32_t g_next_id = 1;        // monotonically rising prompt id
static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_shutdown_requested = 0;
static volatile sig_atomic_t g_restart_requested = 0;
static bool g_policy_consistency_failed = false;

struct Rule {
    std::string id;
    bool allow = false;
    std::string sha;
    std::string exe;
    std::string proto = "*";
    std::string dst_ip = "*";
    uint16_t dst_port = 0;
    sentinel_fsverity::Measurement fsverity;
    bool fsverity_observed = false;
    dev_t fsverity_device = 0;
    ino_t fsverity_inode = 0;
    sentinel_rule_identity::Pin identity;
};
static std::vector<Rule> g_rules;
static std::string g_rules_path = SENTINEL_RULES;
static std::string g_marks_path = SENTINEL_MARKS;
static std::string g_policy_state_path = SENTINEL_POLICY_STATE;
static std::string g_policy_generation_floor_path =
    SENTINEL_POLICY_GENERATION_FLOOR;
static std::string g_runtime_policy_generation_path =
    SENTINEL_RUNTIME_POLICY_GENERATION;
static std::string g_starter_policy_marker = SENTINEL_STARTER_POLICY_V182;
static constexpr size_t MAX_RULES = 1024;
static constexpr size_t MAX_RULE_STORE_BYTES = 192u << 10;
static constexpr size_t MAX_RULE_SNAPSHOT_BYTES = 256u << 10;
static bool g_policy_installed = false;
static bool g_revalidation_needed = false;
static bool g_revalidation_enabled = false;
static bool g_require_fsverity_allows = false;
static long g_revalidation_deadline_ms = -1;
static std::unordered_map<uint32_t, bool> g_kernel_blocked_marks;
static constexpr uint32_t SENTINEL_MARK_MASK = 0xff000000u;
static constexpr uint32_t SENTINEL_MARK_PREFIX = 0x53000000u;
// Private transient conntrack states used only while migrating flows which
// existed before first activation. They deliberately cannot match issued_marks.
static constexpr uint32_t SENTINEL_REVALIDATING_MARK = 0x52000001u;
static constexpr uint32_t SENTINEL_REJECTED_MARK = 0x52000002u;
static constexpr unsigned REVALIDATION_RATE = 64;
static constexpr unsigned REVALIDATION_BURST = 64;
static constexpr long REVALIDATION_CONTROLLER_GRACE_MS = 10000;
static std::unordered_map<std::string, uint32_t> g_path_marks;
static std::unordered_map<uint32_t, std::string> g_mark_paths;
// Durable allocation and live kernel activation are separate facts. A mark is
// safe for an allow verdict only when it is present in both sets. Keeping these
// explicit also lets a later request reconcile a transient nftables failure.
static std::unordered_set<uint32_t> g_durable_marks;
static std::unordered_set<uint32_t> g_kernel_issued_marks;
static std::mutex g_mark_persist_mutex;
static uint64_t g_mark_registry_generation = 1;
static uint64_t g_last_persisted_mark_generation = 0;
static std::atomic<uint64_t> g_policy_generation{0};
static uint64_t g_policy_generation_floor = 0;
static std::atomic<bool> g_policy_generation_ready{false};
static std::atomic<bool> g_policy_commit_uncertain{false};
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static std::unique_ptr<sentinel_kernel_policy::Manager> g_kernel_policy_maps;
#endif
static std::atomic<uint64_t> g_nft_active_policy_generation{0};
// IDs once issued for an invalid legacy placeholder remain permanently
// unavailable.  They are serialized as tombstones so wraparound can never
// alias conntrack state created by an older daemon.
static std::unordered_set<uint32_t> g_retired_marks;
static uint32_t g_next_mark_id = 1;

struct VerifiedProcessImage {
    explicit VerifiedProcessImage(int descriptor) : fd(descriptor) {}
    ~VerifiedProcessImage() { if (fd >= 0) close(fd); }
    VerifiedProcessImage(const VerifiedProcessImage &) = delete;
    VerifiedProcessImage &operator=(const VerifiedProcessImage &) = delete;
    int fd = -1;
    std::string sha256;
    sentinel_fsverity::Measurement fsverity;
    bool fsverity_observed = false;
};

struct Conn {                                 // a resolved outbound attempt
    std::string proto = "tcp";
    int         pid   = -1;
    std::string comm  = "?";
    std::string exe   = "?";
    std::string cmdline;
    std::string cgroup;
    std::string attribution = "unknown";
    std::string attribution_diagnostic;
    uint32_t    uid   = UINT32_MAX;
    std::string src_ip;
    uint16_t    src_port = 0;
    std::string dst_ip;
    uint16_t    dst_port = 0;
    // Monotonic arrival time at the NFQUEUE boundary.  Observability is
    // deliberately emitted only after the kernel verdict, but this timestamp
    // keeps verbose diagnostics useful without delaying the packet.
    long        queued_at_ms = 0;
    // Immutable connect-time process evidence.  pid alone is not an identity:
    // it survives execve() and can be recycled after exit.
    uint32_t    exec_tgid = 0;
    uint64_t    exec_epoch = 0;
    uint64_t    proc_starttime = 0;
    dev_t       exe_dev = 0;
    ino_t       exe_ino = 0;
    bool        exec_identity_bound = false;
    bool        exec_epoch_bound = false;
    bool        revalidation = false;
    // A restart-handoff snapshot may authorize only the exact saved allow
    // digest that existed when this already-open socket was captured.
    std::string handoff_allow_sha;
    uint64_t handoff_policy_generation = 0;
    std::shared_ptr<VerifiedProcessImage> verified_image;
};

struct HandoffSocketIdentity {
    int pid = -1;
    uint32_t uid = UINT32_MAX;
    uint64_t proc_starttime = 0;
    dev_t exe_dev = 0;
    ino_t exe_ino = 0;
    std::string exe;
    std::string allow_sha;
    uint64_t policy_generation = 0;
};

static std::unordered_map<unsigned long, std::vector<HandoffSocketIdentity>>
    g_handoff_sockets;
static constexpr size_t MAX_HANDOFF_SOCKETS = 65536;

struct ObservedSocketIdentity {
    int pid = -1;
    uint32_t uid = UINT32_MAX;
    uint64_t proc_starttime = 0;
    dev_t exe_dev = 0;
    ino_t exe_ino = 0;
    uint64_t exec_epoch = 0;
    std::string exe;
};

static std::unordered_map<std::string, ObservedSocketIdentity>
    g_observed_sockets;
static constexpr size_t MAX_OBSERVED_SOCKETS = 65536;

static struct nfq_q_handle *g_qh = nullptr;   // for deferred (async) verdicts
static uid_t g_owner_uid = (uid_t)-1;         // UID allowed on the control socket
static std::string g_controller_exe;          // canonical trusted GUI executable
static std::string g_controller_peersec;      // optional required SO_PEERSEC label
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static std::string g_monitor_exe;             // canonical trusted posture service
#endif
static std::string g_rx;                      // accumulated bytes from the GUI
struct OutFrame { std::string data; size_t offset = 0; };
static std::deque<OutFrame> g_tx;
static size_t g_tx_bytes = 0;
static constexpr size_t MAX_CLIENT_TX = 2u << 20;
static void resolve_all_pending(const char *reason);
static bool controller_peer_allowed(int fd, const struct ucred &cred,
                                    std::string &reason);
static bool install_emergency_lockdown();
static bool attribution_can_use_allow_rules(const Conn &c);
static bool attribution_can_create_allow_rules(const Conn &c);
static bool notify_systemd(const char *message);
static void set_runtime_phase(const char *phase, const char *status);
static void diagnostic_note(const char *kind, const char *stage,
                            int result = 0, int error_number = 0,
                            uint64_t received = 0, uint64_t required = 0,
                            uint32_t flags = 0, uint32_t packet_id = 0,
                            bool revalidation = false,
                            const std::string &attribution = "",
                            const std::string &detail = "");

[[maybe_unused]] static bool persist_policy_uncertain_marker(std::string &error) {
    const int fd = open(SENTINEL_POLICY_UNCERTAIN,
                        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                        0600);
    if (fd < 0 && errno != EEXIST) {
        error = std::string("could not create policy-uncertain marker: ") +
                strerror(errno);
        return false;
    }
    if (fd >= 0) {
        static const char message[] =
            "Sentinel policy transaction is uncertain; repair the rule store "
            "before removing this marker.\n";
        bool ok = write(fd, message, sizeof(message) - 1) ==
                  static_cast<ssize_t>(sizeof(message) - 1) && fsync(fd) == 0;
        if (close(fd) != 0) ok = false;
        if (!ok) {
            error = std::string("could not persist policy-uncertain marker: ") +
                    strerror(errno ? errno : EIO);
            return false;
        }
    }
    const int dirfd = open("/etc/sentinel", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0 || fsync(dirfd) != 0) {
        error = std::string("could not sync policy-uncertain marker: ") +
                strerror(errno ? errno : EIO);
        if (dirfd >= 0) close(dirfd);
        return false;
    }
    close(dirfd);
    return true;
}

static void fail_policy_consistency(const std::string &detail) {
    if (!g_policy_consistency_failed)
        fprintf(stderr, "sentinel-daemon: fatal policy consistency failure: %s\n",
                detail.c_str());
    g_policy_consistency_failed = true;
#ifdef SENTINEL_DAEMON_TESTING
    g_stop = 1;
#else
    std::string marker_error;
    const bool marker_durable = persist_policy_uncertain_marker(marker_error);
    const bool locked_down = install_emergency_lockdown();
    if (!marker_durable)
        fprintf(stderr, "sentinel-daemon: %s; remaining alive in quarantine\n",
                marker_error.c_str());
    if (!locked_down)
        fprintf(stderr, "sentinel-daemon: emergency nftables lockdown failed; "
                        "remaining alive with the last kernel policy\n");
    if (marker_durable && locked_down) g_stop = 1;
#endif
}

// A connection held in NFQUEUE while we wait for the user to decide.
// Keep a verified descriptor for strongly attributed prompts.  The originating
// process (especially a short-lived helper) may exit while the user reads the
// dialog; the descriptor still names the exact executable image observed at
// connect time without trusting a later path lookup.
struct Pending {
    uint32_t pkt_id;
    Conn conn;
    long deadline_ms;
    int verified_exe_fd = -1;
};
static std::unordered_map<uint32_t, Pending> g_pending;   // ask id -> held packet

enum class VerdictPersistence { Once, Scoped, Global };

struct MarkRegistrySnapshot {
    uint32_t next_mark_id = 1;
    uint64_t generation = 0;
    std::vector<std::pair<uint32_t, std::string>> marks;
    std::vector<uint32_t> retired;
};

#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
enum class DeferredMarkKind { Decision, PromptFinish };
enum class MarkPreparation { Ready, Deferred, Failed };
struct DeferredMarkAction {
    DeferredMarkKind kind = DeferredMarkKind::Decision;
    uint32_t pkt_id = 0;
    Conn conn;
    std::string reason;
    uint32_t ask_id = 0;
    std::string hash;
    std::string rule_id;
    long deadline_ms = 0;
    Pending pending{};
    VerdictPersistence persistence = VerdictPersistence::Once;
    sentinel_rule_identity::Type identity_type =
        sentinel_rule_identity::Type::Sha256;
};
struct MarkActivationJob {
    std::string exe;
    uint32_t mark = 0;
    bool persist = false;
    bool activate = false;
    MarkRegistrySnapshot snapshot;
};
struct MarkActivationResult {
    std::string exe;
    uint32_t mark = 0;
    bool persisted = false;
    bool active = false;
    bool activation_requested = false;
    std::string error;
};
static std::mutex g_mark_worker_mutex;
static std::condition_variable g_mark_worker_cv;
static std::deque<MarkActivationJob> g_mark_jobs;
static std::deque<MarkActivationResult> g_mark_results;
static std::unordered_set<std::string> g_mark_inflight;
static std::unordered_map<std::string, std::vector<DeferredMarkAction>> g_mark_waiters;
static size_t g_mark_waiter_count = 0;
static constexpr size_t MAX_MARK_WAITERS = 4096;
static constexpr long MARK_ACTIVATION_TIMEOUT_MS = 16000;
static bool g_mark_worker_stop = false;
static std::thread g_mark_worker_thread;
static int g_mark_wake_read = -1;
static int g_mark_wake_write = -1;
#endif

// Constructed only by the firewall entry point. Keeping this pointer inert in
// the monitor build lets section collection remove every BPF implementation.
static BpfAttributor *g_bpf = nullptr;
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static sentinel_provenance::Model g_provenance_model;
static long g_provenance_status_written_ms = -1;
static long g_provenance_next_prune_ms = -1;
static size_t g_provenance_prune_checked_last = 0;
static size_t g_provenance_prune_removed_last = 0;
static size_t g_provenance_prune_candidates = 0;
static std::string g_provenance_last_prune = "not-run";
static std::unordered_set<std::string> g_provenance_approved_plugins;
static std::string g_provenance_approved_plugin_status = "none";
static constexpr long PROVENANCE_PRUNE_INTERVAL_MS = 1000;
static constexpr size_t PROVENANCE_PRUNE_BATCH = 128;
#endif
#ifdef SENTINEL_DAEMON_TESTING
static bool (*g_test_exec_epoch_matcher)(uint32_t, uint64_t) = nullptr;
static void (*g_test_identity_hook)(const char *) = nullptr;
static bool (*g_test_save_mark_snapshot)(const MarkRegistrySnapshot &,
                                         std::string &) = nullptr;
static bool (*g_test_activate_issued_mark)(uint32_t, std::string &) = nullptr;
static void (*g_test_deferred_mark_completion)(const DeferredMarkAction &,
                                               bool,
                                               const std::string &) = nullptr;
static bool (*g_test_save_rules)(std::string &) = nullptr;
static bool (*g_test_reconcile_blocked_mark)(uint32_t, std::string &) = nullptr;
static bool (*g_test_sync_rule_directory)(const std::string &,
                                          std::string &) = nullptr;
static std::string g_test_policy_failure_stage;
#endif

struct Unresolved {
    uint32_t pkt_id;
    Conn conn;
    ParsedTransportPacket packet;
    long next_try_ms;
    long deadline_ms;
    uint32_t attempts;
};
static std::unordered_map<uint32_t, Unresolved> g_unresolved;
static bool g_debug_firewall = false;
static sentinel_diag::Recorder g_runtime_diagnostics;
struct NfqRuntimeCounters {
    uint64_t datagrams = 0;
    uint64_t handled = 0;
    uint64_t truncated = 0;
    uint64_t receive_failures = 0;
    uint64_t parse_failures = 0;
    uint64_t verdict_failures = 0;
    uint64_t poll_failures = 0;
    uint64_t stale_verdicts = 0;
    uint64_t kernel_errors = 0;
    uint64_t acknowledgements = 0;
};
static NfqRuntimeCounters g_nfq_counters;
struct NfqCallbackFailure {
    std::string kind;
    std::string stage;
    int result = 0;
    int error_number = 0;
    uint32_t packet_id = 0;
    bool revalidation = false;
    std::string attribution;
};
static NfqCallbackFailure g_nfq_callback_failure;
static std::string g_enforcement_failure_class;
static int g_enforcement_failure_result = 0;
static int g_enforcement_failure_errno = 0;
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
enum class AuditFieldPrivacy { Full, Basename, Omit };
static sentinel_audit::Log g_audit;
static AuditFieldPrivacy g_audit_exe_privacy = AuditFieldPrivacy::Full;
static bool g_audit_destination = true;
static bool g_audit_error_reported = false;
#endif
static std::string g_last_snapshot;       // framed PBEGIN..PEND, replayed on connect
static std::deque<std::string> g_alert_history;
static constexpr size_t MAX_ALERT_HISTORY = 200;

// ---- posture scanning state ----
#ifndef SENTINEL_FIREWALL_BUILD
static std::mutex          g_scan_mtx;            // guards g_scan_ready
static ScanReport         *g_scan_ready = nullptr;// worker hands a finished scan here
static std::atomic<bool>   g_scan_inflight{false};// a worker thread is running
static std::thread         g_scan_thread;
static long                g_scan_interval_ms = SENTINEL_SCAN_INTERVAL_S * 1000L;
static long                g_last_scan_ms = -1;   // monotonic time of last kick
struct PreviousFinding {
    int severity = SEV_OK;
    std::string detail;
};
static std::map<std::string, PreviousFinding> g_prev_findings;
static bool                g_have_prev = false;
// ---- live watchers state (process-exec + auth/login) ----
static int   g_exec_fd  = -1;          // proc-connector netlink socket, or -1 if unavailable
enum class ExecWatchState { Disabled, Pending, Active, Unsupported, Failed, LossDetected };
static ExecWatchState g_exec_watch_state = ExecWatchState::Disabled;
static long g_exec_ack_deadline_ms = -1;
struct ExecWatchCounters {
    uint64_t datagrams = 0;
    uint64_t messages = 0;
    uint64_t exec_events = 0;
    uint64_t acknowledgements = 0;
    uint64_t malformed = 0;
    uint64_t overruns = 0;
    uint64_t netlink_errors = 0;
    uint64_t receive_errors = 0;
    uint64_t identity_resolved = 0;
    uint64_t identity_missed = 0;
    uint64_t identity_delegated = 0;
    uint64_t suspicious_alerts = 0;
};
static ExecWatchCounters g_exec_watch_counters;
static uint64_t g_exec_watch_debug_messages = 0;
static uint64_t g_exec_watch_published_messages = 0;
static uint64_t g_exec_watch_published_identity_events = 0;
static long g_exec_watch_last_status_ms = -1;
static pid_t g_auth_pid = -1;          // child running `journalctl -f`, or -1
static int   g_auth_fd  = -1;          // its stdout pipe, or -1 if unavailable
static std::string g_auth_rx;          // accumulated partial line from the auth pipe
struct PendingExecResolution {
    uint64_t starttime = 0;
    uint64_t observation_id = 0;
    long expires_ms = 0;
};
static std::unordered_map<int, PendingExecResolution> g_exec_resolution_pending;
static uint64_t g_exec_observation_id = 0;
static std::deque<long> g_exec_resolution_requests;
static constexpr size_t MAX_EXEC_RESOLUTION_PENDING = 256;
static constexpr size_t MAX_EXEC_RESOLUTION_RATE = 64;
static constexpr long EXEC_RESOLUTION_WINDOW_MS = 1000;
static constexpr long EXEC_RESOLUTION_TTL_MS = 3000;
#endif

// The firewall broker accepts posture output on a separate root-only socket.
// That protocol is deliberately one-way apart from the exact SCANNOW request.
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static int g_monitor_fd = -1;
static std::string g_monitor_rx;
static std::string g_monitor_snapshot_build;
static bool g_monitor_in_snapshot = false;
static std::deque<long> g_monitor_exec_resolution_requests;
static void drop_monitor();
#endif

// ---------------------------------------------------------------------------
// nftables plumbing
// ---------------------------------------------------------------------------
static void remove_nft();
static uint32_t connection_mark(const std::string &exe);
static bool run_nft_batch(const std::string &script);
static std::string nft_revalidation_policy();
static long now_ms();
static bool ensure_connection_mark(const std::string &exe, uint32_t &mark,
                                   std::string &error);
static MarkRegistrySnapshot snapshot_mark_registry();
static bool save_mark_registry_snapshot(const MarkRegistrySnapshot &snapshot,
                                        std::string &error);
static bool publish_runtime_policy_generation_if_current(std::string &error);
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static void collect_mark_activation_results();
static void check_deferred_mark_timeouts();
static void cancel_deferred_mark_actions(const char *reason);
static bool start_mark_worker(std::string &error);
static void stop_mark_worker();
static MarkPreparation prepare_mark_async(const std::string &exe,
                                          DeferredMarkAction &action,
                                          std::string &error);
static void complete_deferred_mark_action(DeferredMarkAction action,
                                          bool ready,
                                          const std::string &error);
#endif

static uid_t expected_policy_owner() {
#ifdef SENTINEL_DAEMON_TESTING
    return geteuid();
#else
    return 0;
#endif
}

static std::string parent_directory(const std::string &path) {
    const size_t slash = path.find_last_of('/');
    if (slash == std::string::npos) return ".";
    return slash == 0 ? "/" : path.substr(0, slash);
}

static bool policy_failure(const char *stage, std::string &error) {
#ifdef SENTINEL_DAEMON_TESTING
    if (g_test_policy_failure_stage == stage) {
        error = std::string("injected policy ") + stage + " failure";
        return true;
    }
#else
    (void)stage;
    (void)error;
#endif
    return false;
}

static bool read_policy_file(const std::string &path, size_t maximum,
                             bool allow_missing, std::string &contents,
                             bool &present, std::string &error) {
    contents.clear();
    present = false;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (allow_missing && errno == ENOENT) return true;
        error = std::string("could not open ") + path + ": " + strerror(errno);
        return false;
    }
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != expected_policy_owner() || (st.st_mode & 077) != 0 ||
        st.st_size < 0 || static_cast<uint64_t>(st.st_size) > maximum) {
        close(fd);
        error = std::string("unsafe or oversized policy file: ") + path;
        return false;
    }
    contents.reserve(static_cast<size_t>(st.st_size));
    char buffer[8192];
    while (contents.size() <= maximum) {
        const ssize_t used = read(fd, buffer, sizeof(buffer));
        if (used > 0) {
            if (contents.size() > maximum - static_cast<size_t>(used)) {
                close(fd);
                error = std::string("oversized policy file: ") + path;
                return false;
            }
            contents.append(buffer, static_cast<size_t>(used));
        } else if (used == 0) {
            break;
        } else if (errno != EINTR) {
            const int saved = errno;
            close(fd);
            error = std::string("could not read ") + path + ": " +
                    strerror(saved);
            return false;
        }
    }
    if (close(fd) != 0) {
        error = std::string("could not close ") + path + ": " +
                strerror(errno ? errno : EIO);
        return false;
    }
    present = true;
    return true;
}

static bool atomic_policy_write(const std::string &path,
                                const std::string &contents,
                                const char *role, std::string &error) {
    const std::string directory = parent_directory(path);
    struct stat directory_stat{};
    if (lstat(directory.c_str(), &directory_stat) != 0 ||
        !S_ISDIR(directory_stat.st_mode) ||
        directory_stat.st_uid != expected_policy_owner() ||
        (directory_stat.st_mode & 022) != 0) {
        error = std::string("unsafe ") + role + " directory";
        return false;
    }
    if (policy_failure((std::string(role) + "-allocation").c_str(), error))
        return false;
    std::string pattern = directory + "/.sentinel-policy.XXXXXX";
    std::vector<char> temporary(pattern.begin(), pattern.end());
    temporary.push_back('\0');
    const int fd = mkstemp(temporary.data());
    if (fd < 0) { error = strerror(errno); return false; }
    bool ok = fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && fchmod(fd, 0600) == 0;
    if (ok && policy_failure((std::string(role) + "-serialization").c_str(), error))
        ok = false;
    size_t offset = 0;
    while (ok && offset < contents.size()) {
        const ssize_t used = write(fd, contents.data() + offset,
                                   contents.size() - offset);
        if (used > 0) offset += static_cast<size_t>(used);
        else if (used < 0 && errno == EINTR) continue;
        else ok = false;
    }
    if (ok && policy_failure((std::string(role) + "-fsync").c_str(), error))
        ok = false;
    if (ok && fsync(fd) != 0) ok = false;
    if (close(fd) != 0) ok = false;
    bool renamed = false;
    if (ok && policy_failure((std::string(role) + "-rename").c_str(), error))
        ok = false;
    if (ok) {
        if (rename(temporary.data(), path.c_str()) != 0) ok = false;
        else renamed = true;
    }
    if (ok) {
        const int directory_fd = open(directory.c_str(),
            O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (policy_failure((std::string(role) + "-directory-sync").c_str(),
                           error) || directory_fd < 0 ||
            fsync(directory_fd) != 0)
            ok = false;
        if (directory_fd >= 0) close(directory_fd);
    }
    if (!ok) {
        if (error.empty()) error = strerror(errno ? errno : EIO);
        if (!renamed) unlink(temporary.data());
        return false;
    }
    return true;
}

static std::string serialize_generation_floor(uint64_t generation) {
    return "# sentinel policy generation floor v1\n"
           "generation " + std::to_string(generation) + "\n";
}

static bool parse_generation_floor(const std::string &text,
                                   uint64_t &generation) {
    std::istringstream input(text);
    std::string header, line, extra;
    if (!std::getline(input, header) ||
        header != "# sentinel policy generation floor v1" ||
        !std::getline(input, line) || line.rfind("generation ", 0) != 0 ||
        std::getline(input, extra) ||
        !sentinel_policy_generation::decimal_u64(line.substr(11), generation) ||
        generation == 0)
        return false;
    return true;
}

static bool current_policy_contents(std::string &rules, std::string &marks,
                                    std::string &error) {
    bool rules_present = false, marks_present = false;
    if (!read_policy_file(g_rules_path, MAX_RULE_STORE_BYTES, true,
                          rules, rules_present, error) ||
        !read_policy_file(g_marks_path, 64u << 20, false,
                          marks, marks_present, error))
        return false;
    (void)rules_present;
    return marks_present;
}

#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static void publish_kernel_policy_mirror(
    const sentinel_policy_generation::Manifest &manifest,
    const std::string &marks) {
    if (!g_kernel_policy_maps || !g_kernel_policy_maps->enabled()) return;
    sentinel_kernel_policy::Snapshot snapshot;
    std::string error;
    if (!sentinel_kernel_policy::make_snapshot(
            manifest.generation, manifest.rules_digest, manifest.marks_digest,
            marks, snapshot, error) ||
        !g_kernel_policy_maps->reconcile(snapshot, error)) {
        // This mirror is deliberately non-authoritative in 1.9.7. Retaining
        // the prior complete frozen generation cannot broaden the nftables /
        // NFQUEUE decision path, but the downgrade must remain visible.
        fprintf(stderr,
                "sentinel-daemon: immutable kernel policy mirror not advanced "
                "to generation %llu: %s\n",
                static_cast<unsigned long long>(manifest.generation),
                error.empty() ? "unsupported" : error.c_str());
    }
}

static sentinel_kernel_policy::State kernel_policy_state() {
    return g_kernel_policy_maps ? g_kernel_policy_maps->state()
                                : sentinel_kernel_policy::State{};
}
#endif

// Called with g_mark_persist_mutex held after the changed durable file and its
// containing directory have been synced. The manifest is the commit record:
// until its atomic rename, the new file contents are deliberately not a valid
// policy generation and startup must enter the uncertainty path.
static bool commit_policy_generation_locked(std::string &error) {
    if (!g_policy_generation_ready.load()) return true;
    std::string rules, marks;
    if (!current_policy_contents(rules, marks, error)) {
        g_policy_commit_uncertain.store(true);
        return false;
    }
    uint64_t generation = 0;
    if (!sentinel_policy_generation::next_generation(
            g_policy_generation.load(), g_policy_generation_floor,
            generation)) {
        error = "policy generation counter exhausted";
        g_policy_commit_uncertain.store(true);
        return false;
    }
    sentinel_policy_generation::Manifest manifest{
        generation, sentinel_policy_generation::digest(rules),
        sentinel_policy_generation::digest(marks)};
    if (!atomic_policy_write(g_policy_state_path,
                             sentinel_policy_generation::serialize(manifest),
                             "manifest", error)) {
        g_policy_commit_uncertain.store(true);
        return false;
    }
    g_policy_generation.store(generation);
    if (!atomic_policy_write(g_policy_generation_floor_path,
                             serialize_generation_floor(generation),
                             "floor", error)) {
        g_policy_commit_uncertain.store(true);
        return false;
    }
    g_policy_generation_floor = generation;
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
    publish_kernel_policy_mirror(manifest, marks);
#endif
    return true;
}

static bool initialize_policy_generation(std::string &error) {
    std::lock_guard<std::mutex> persistence_lock(g_mark_persist_mutex);
    g_policy_generation_ready.store(false);
    g_policy_generation.store(0);
    g_policy_generation_floor = 0;
    g_policy_commit_uncertain.store(false);

    const std::string floor_directory =
        parent_directory(g_policy_generation_floor_path);
    if (mkdir(floor_directory.c_str(), 0700) != 0 && errno != EEXIST) {
        error = std::string("could not create policy generation directory: ") +
                strerror(errno);
        return false;
    }
    struct stat floor_directory_stat{};
    if (lstat(floor_directory.c_str(), &floor_directory_stat) != 0 ||
        !S_ISDIR(floor_directory_stat.st_mode) ||
        floor_directory_stat.st_uid != expected_policy_owner() ||
        (floor_directory_stat.st_mode & 077) != 0) {
        error = "unsafe policy generation directory";
        return false;
    }

    std::string floor_text;
    bool floor_present = false;
    if (!read_policy_file(g_policy_generation_floor_path, 4096, true,
                          floor_text, floor_present, error))
        return false;
    if (floor_present &&
        !parse_generation_floor(floor_text, g_policy_generation_floor)) {
        error = "malformed policy generation floor";
        return false;
    }

    std::string manifest_text;
    bool manifest_present = false;
    if (!read_policy_file(g_policy_state_path, 4096, true,
                          manifest_text, manifest_present, error))
        return false;
    std::string rules, marks;
    if (!current_policy_contents(rules, marks, error)) return false;

    sentinel_policy_generation::Manifest manifest;
    if (manifest_present) {
        if (!sentinel_policy_generation::parse(manifest_text, manifest)) {
            error = "malformed policy generation manifest";
            return false;
        }
        if (!sentinel_policy_generation::matches(manifest, rules, marks)) {
            error = "policy generation manifest does not match rules and marks";
            return false;
        }
        g_policy_generation.store(manifest.generation);
    }

    g_policy_generation_ready.store(true);
    if (!manifest_present ||
        g_policy_generation.load() < g_policy_generation_floor) {
        // First migration and verified rollback both publish the loaded
        // contents as a fresh generation; an old number is never reactivated.
        if (policy_failure("migration", error) ||
            !commit_policy_generation_locked(error))
            return false;
    } else if (g_policy_generation.load() > g_policy_generation_floor) {
        // A crash after the manifest commit but before the floor commit is
        // recoverable: the complete manifest advances the monotonic floor.
        if (!atomic_policy_write(g_policy_generation_floor_path,
                                 serialize_generation_floor(
                                     g_policy_generation.load()),
                                 "floor", error))
            return false;
        g_policy_generation_floor = g_policy_generation.load();
    }
    return true;
}

static MarkRegistrySnapshot snapshot_mark_registry() {
    MarkRegistrySnapshot snapshot;
    snapshot.next_mark_id = g_next_mark_id;
    snapshot.generation = g_mark_registry_generation;
    snapshot.marks.reserve(g_mark_paths.size());
    for (const auto &entry : g_mark_paths) snapshot.marks.push_back(entry);
    std::sort(snapshot.marks.begin(), snapshot.marks.end());
    snapshot.retired.assign(g_retired_marks.begin(), g_retired_marks.end());
    std::sort(snapshot.retired.begin(), snapshot.retired.end());
    return snapshot;
}

static bool save_mark_registry_snapshot(const MarkRegistrySnapshot &snapshot,
                                        std::string &error) {
    std::lock_guard<std::mutex> persistence_lock(g_mark_persist_mutex);
    // Allocations are append-only. If a newer complete snapshot reached disk
    // first, writing this older snapshot would lose durable identifiers.
    if (snapshot.generation < g_last_persisted_mark_generation) return true;
    const std::string directory = parent_directory(g_marks_path);
    struct stat directory_stat{};
    if (lstat(directory.c_str(), &directory_stat) != 0 ||
        !S_ISDIR(directory_stat.st_mode) ||
        directory_stat.st_uid != expected_policy_owner() ||
        (directory_stat.st_mode & 022) != 0) {
        error = "unsafe mark-registry directory";
        return false;
    }
    std::string pattern = directory + "/.marks.conf.XXXXXX";
    std::vector<char> temporary(pattern.begin(), pattern.end());
    temporary.push_back('\0');
    const int fd = mkstemp(temporary.data());
    if (fd < 0) { error = strerror(errno); return false; }
    bool ok = fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && fchmod(fd, 0600) == 0;
    FILE *f = ok ? fdopen(fd, "w") : nullptr;
    if (!f) {
        error = strerror(errno ? errno : EIO);
        close(fd); unlink(temporary.data()); return false;
    }
    if (fprintf(f, "# sentinel append-only mark registry v1\nnext %u\n",
                snapshot.next_mark_id) < 0) ok = false;
    for (const auto &entry : snapshot.marks) {
        const std::string encoded = sentinel_b64::encode(entry.second);
        if (fprintf(f, "mark 0x%08x %s\n", entry.first, encoded.c_str()) < 0)
            ok = false;
    }
    for (uint32_t mark : snapshot.retired)
        if (fprintf(f, "retired 0x%08x\n", mark) < 0) ok = false;
    if (fflush(f) != 0 || fsync(fileno(f)) != 0) ok = false;
    if (fclose(f) != 0) ok = false;
    bool renamed = false;
    if (ok) {
        if (rename(temporary.data(), g_marks_path.c_str()) != 0) ok = false;
        else renamed = true;
    }
    if (!ok) {
        error = strerror(errno ? errno : EIO);
        if (!renamed) unlink(temporary.data());
        return false;
    }
    const int dirfd = open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0 || fsync(dirfd) != 0) {
        error = "could not fsync mark registry directory";
        if (dirfd >= 0) close(dirfd);
        return false;
    }
    close(dirfd);
    if (!commit_policy_generation_locked(error)) return false;
    g_last_persisted_mark_generation = snapshot.generation;
    return true;
}

static bool save_mark_registry(std::string &error) {
    return save_mark_registry_snapshot(snapshot_mark_registry(), error);
}

static bool mark_registry_required() {
    struct stat st{};
    return lstat(SENTINEL_MARKS_REQUIRED, &st) == 0;
}

static bool load_mark_registry(bool &fresh, std::string &error) {
    fresh = false;
    g_path_marks.clear();
    g_mark_paths.clear();
    g_retired_marks.clear();
    g_durable_marks.clear();
    g_kernel_issued_marks.clear();
    g_next_mark_id = 1;
    g_mark_registry_generation = 1;
    g_last_persisted_mark_generation = 0;
    const int fd = open(g_marks_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT && !mark_registry_required()) {
            fresh = true;
            return true;
        }
        error = errno == ENOENT
            ? "mark registry is missing after migration; refusing ID reuse"
            : std::string("could not open mark registry: ") + strerror(errno);
        return false;
    }
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
        (st.st_mode & 077) != 0 || st.st_size > (64LL << 20)) {
        close(fd);
        error = "unsafe or oversized mark registry";
        return false;
    }
    FILE *f = fdopen(fd, "r");
    if (!f) { close(fd); error = strerror(errno); return false; }
    char *line = nullptr;
    size_t cap = 0;
    bool have_next = false;
    bool ok = true;
    while (getline(&line, &cap, f) >= 0) {
        std::string text(line);
        while (!text.empty() && (text.back() == '\n' || text.back() == '\r'))
            text.pop_back();
        if (text.empty() || text[0] == '#') continue;
        std::istringstream input(text);
        std::string kind;
        input >> kind;
        if (kind == "next") {
            unsigned long value = 0;
            std::string trailing;
            if (have_next || !(input >> value) || (input >> trailing) ||
                value < 1 || value > 0x1000000UL) { ok = false; break; }
            g_next_mark_id = static_cast<uint32_t>(value);
            have_next = true;
        } else if (kind == "mark") {
            std::string mark_text, encoded, trailing;
            if (!(input >> mark_text >> encoded) || (input >> trailing)) {
                ok = false; break;
            }
            char *end = nullptr;
            errno = 0;
            const unsigned long parsed = strtoul(mark_text.c_str(), &end, 0);
            std::string path;
            if (errno || !end || *end || parsed > UINT32_MAX ||
                (parsed & SENTINEL_MARK_MASK) != SENTINEL_MARK_PREFIX ||
                (parsed & ~SENTINEL_MARK_MASK) == 0 ||
                !sentinel_b64::decode_strict(encoded, path, PATH_MAX) ||
                g_mark_paths.count(static_cast<uint32_t>(parsed)) ||
                g_retired_marks.count(static_cast<uint32_t>(parsed)) ||
                g_path_marks.count(path)) { ok = false; break; }
            // Sentinel <=1.7.1 could allocate a durable mark for the unknown
            // executable placeholder. Migrate only that exact legacy defect
            // to an append-only tombstone; all other invalid paths still fail.
            if (path == "?") {
                g_retired_marks.insert(static_cast<uint32_t>(parsed));
                fresh = true; // rewrite atomically in canonical tombstone form
                continue;
            }
            if (path.empty() || path[0] != '/' ||
                path.find('\0') != std::string::npos) { ok = false; break; }
            g_mark_paths[static_cast<uint32_t>(parsed)] = path;
            g_path_marks[path] = static_cast<uint32_t>(parsed);
        } else if (kind == "retired") {
            std::string mark_text, trailing;
            if (!(input >> mark_text) || (input >> trailing)) { ok = false; break; }
            char *end = nullptr;
            errno = 0;
            const unsigned long parsed = strtoul(mark_text.c_str(), &end, 0);
            if (errno || !end || *end || parsed > UINT32_MAX ||
                (parsed & SENTINEL_MARK_MASK) != SENTINEL_MARK_PREFIX ||
                (parsed & ~SENTINEL_MARK_MASK) == 0 ||
                g_mark_paths.count(static_cast<uint32_t>(parsed)) ||
                g_retired_marks.count(static_cast<uint32_t>(parsed))) {
                ok = false; break;
            }
            g_retired_marks.insert(static_cast<uint32_t>(parsed));
        } else { ok = false; break; }
    }
    free(line);
    fclose(f);
    if (!ok || !have_next) {
        g_path_marks.clear(); g_mark_paths.clear(); g_retired_marks.clear();
        g_durable_marks.clear();
        error = "malformed mark registry";
        return false;
    }
    for (const auto &entry : g_mark_paths) g_durable_marks.insert(entry.first);
    if (!fresh) g_last_persisted_mark_generation = g_mark_registry_generation;
    return true;
}

static bool allocate_mark_in_memory(const std::string &exe, uint32_t &mark,
                                    std::string &error) {
    auto found = g_path_marks.find(exe);
    if (found != g_path_marks.end()) { mark = found->second; return true; }
    for (uint32_t attempts = 0; attempts < 0x00ffffffu; ++attempts) {
        if (g_next_mark_id == 0 || g_next_mark_id > 0x00ffffffu)
            g_next_mark_id = 1;
        const uint32_t candidate = SENTINEL_MARK_PREFIX | g_next_mark_id++;
        if (g_mark_paths.find(candidate) != g_mark_paths.end() ||
            g_retired_marks.find(candidate) != g_retired_marks.end()) continue;
        g_path_marks[exe] = candidate;
        g_mark_paths[candidate] = exe;
        ++g_mark_registry_generation;
        mark = candidate;
        return true;
    }
    error = "Sentinel connection-mark registry exhausted";
    return false;
}

static bool create_mark_required_marker(std::string &error) {
    const int fd = open(SENTINEL_MARKS_REQUIRED,
                        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0 && errno == EEXIST) return true;
    if (fd < 0) { error = strerror(errno); return false; }
    const char marker[] = "sentinel mark registry required\n";
    const bool ok = write(fd, marker, sizeof(marker) - 1) ==
                    static_cast<ssize_t>(sizeof(marker) - 1) && fsync(fd) == 0;
    close(fd);
    if (!ok) { unlink(SENTINEL_MARKS_REQUIRED); error = strerror(errno); return false; }
    const int dirfd = open("/etc/sentinel", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0 || fsync(dirfd) != 0) {
        error = "could not fsync mark-registry migration marker";
        if (dirfd >= 0) close(dirfd);
        return false;
    }
    close(dirfd);
    return true;
}

static bool initialize_mark_registry(std::string &error) {
    bool fresh = false;
    if (!load_mark_registry(fresh, error)) return false;
    bool changed = fresh;
    for (const Rule &rule : g_rules) {
        if (g_path_marks.find(rule.exe) != g_path_marks.end()) continue;
        uint32_t mark = 0;
        if (!allocate_mark_in_memory(rule.exe, mark, error)) return false;
        changed = true;
    }
    if (changed && !save_mark_registry(error)) return false;
    for (const auto &entry : g_mark_paths) g_durable_marks.insert(entry.first);
    return create_mark_required_marker(error);
}

static bool rotate_policy_marks(std::string &error) {
    std::vector<std::string> paths;
    paths.reserve(g_path_marks.size());
    for (const auto &entry : g_path_marks) paths.push_back(entry.first);
    std::sort(paths.begin(), paths.end());
    for (const auto &entry : g_mark_paths) g_retired_marks.insert(entry.first);
    g_path_marks.clear();
    g_mark_paths.clear();
    g_durable_marks.clear();
    for (const std::string &path : paths) {
        uint32_t mark = 0;
        if (!allocate_mark_in_memory(path, mark, error)) return false;
    }
    if (!save_mark_registry(error)) return false;
    for (const auto &entry : g_mark_paths) g_durable_marks.insert(entry.first);
    return true;
}

static std::string serialize_runtime_generation(uint64_t generation) {
    return "# sentinel active policy generation v1\n"
           "generation " + std::to_string(generation) + "\n";
}

static bool parse_runtime_generation(const std::string &text,
                                     uint64_t &generation) {
    std::istringstream input(text);
    std::string header, line, extra;
    return std::getline(input, header) &&
           header == "# sentinel active policy generation v1" &&
           std::getline(input, line) && line.rfind("generation ", 0) == 0 &&
           !std::getline(input, extra) &&
           sentinel_policy_generation::decimal_u64(line.substr(11), generation) &&
           generation != 0;
}

static bool reconcile_runtime_policy_generation(std::string &error) {
    std::string runtime_text;
    bool present = false;
    if (!read_policy_file(g_runtime_policy_generation_path, 4096, true,
                          runtime_text, present, error))
        return false;
    uint64_t active = 0;
    if (present && !parse_runtime_generation(runtime_text, active)) {
        error = "malformed active policy generation marker";
        return false;
    }
    if (active == g_policy_generation.load()) return true;
    // A first 1.9.6 activation, rollback, or crash after a durable commit has
    // no proof that old conntrack marks belong to the loaded generation.
    // Allocate fresh active marks and tombstone every prior numeric value.
    return rotate_policy_marks(error);
}

static bool publish_runtime_policy_generation(std::string &error) {
    const uint64_t generation = g_policy_generation.load();
    if (!atomic_policy_write(g_runtime_policy_generation_path,
        serialize_runtime_generation(g_policy_generation.load()),
        "runtime-generation", error))
        return false;
    g_nft_active_policy_generation.store(generation);
    return true;
}

#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static bool reconcile_current_kernel_policy_mirror(std::string &error) {
    if (!g_kernel_policy_maps) {
        error = "immutable kernel policy mirror is not initialized";
        return false;
    }
    std::string rules, marks;
    if (!current_policy_contents(rules, marks, error)) return false;
    sentinel_policy_generation::Manifest manifest{
        g_policy_generation.load(),
        sentinel_policy_generation::digest(rules),
        sentinel_policy_generation::digest(marks)};
    sentinel_kernel_policy::Snapshot snapshot;
    if (!sentinel_kernel_policy::make_snapshot(
            manifest.generation, manifest.rules_digest, manifest.marks_digest,
            marks, snapshot, error))
        return false;
    return g_kernel_policy_maps->reconcile(snapshot, error);
}
#endif

static bool persist_mark_snapshot(const MarkRegistrySnapshot &snapshot,
                                  std::string &error) {
#ifdef SENTINEL_DAEMON_TESTING
    if (g_test_save_mark_snapshot)
        return g_test_save_mark_snapshot(snapshot, error);
#endif
    return save_mark_registry_snapshot(snapshot, error);
}

static bool activate_issued_mark(uint32_t mark, std::string &error) {
#ifdef SENTINEL_DAEMON_TESTING
    if (g_test_activate_issued_mark)
        return g_test_activate_issued_mark(mark, error);
#endif
    char command[192];
    snprintf(command, sizeof(command),
             "add element inet " SENTINEL_NFT_TABLE
             " issued_marks { 0x%08x }\n", mark);
    if (run_nft_batch(command)) return true;
    error = "could not activate the allocated connection mark";
    return false;
}

static bool ensure_connection_mark(const std::string &exe, uint32_t &mark,
                                   std::string &error) {
    if (exe.empty() || exe[0] != '/' || exe.size() > PATH_MAX ||
        exe.find('\0') != std::string::npos) {
        error = "refusing connection mark for an unknown or invalid executable";
        return false;
    }
    auto found = g_path_marks.find(exe);
    if (found != g_path_marks.end()) {
        mark = found->second;
    } else if (!allocate_mark_in_memory(exe, mark, error)) {
        return false;
    }
    if (!g_durable_marks.count(mark)) {
        if (!persist_mark_snapshot(snapshot_mark_registry(), error)) return false;
        g_durable_marks.insert(mark);
    }
    if (!g_policy_installed || g_kernel_issued_marks.count(mark))
        return publish_runtime_policy_generation_if_current(error);
    if (!activate_issued_mark(mark, error)) {
        // Keep the durable allocation. The next request must retry activation
        // instead of treating path presence as proof of live kernel state.
        return false;
    }
    g_kernel_issued_marks.insert(mark);
    return publish_runtime_policy_generation_if_current(error);
}

static const char *secure_external(const char *const *candidates) {
    for (const char *const *candidate = candidates; *candidate; ++candidate) {
        struct stat st{};
        if (stat(*candidate, &st) == 0 && S_ISREG(st.st_mode) &&
            (st.st_mode & 0111) != 0 && st.st_uid == 0 && (st.st_mode & 0022) == 0)
            return *candidate;
    }
    return nullptr;
}

static void external_child_limits(bool long_running = false) {
    struct rlimit limit{};
    limit.rlim_cur = limit.rlim_max = 0;
    (void)setrlimit(RLIMIT_CORE, &limit);
    limit.rlim_cur = limit.rlim_max = 64u << 20;
    (void)setrlimit(RLIMIT_FSIZE, &limit);
    if (!long_running) {
        limit.rlim_cur = limit.rlim_max = 15;
        (void)setrlimit(RLIMIT_CPU, &limit);
    }
}

static void external_child_closefrom() {
#ifdef SYS_close_range
    (void)syscall(SYS_close_range, 3u, ~0u, 0u);
#else
    for (int fd = 3; fd < 4096; ++fd) close(fd);
#endif
}

static void exec_external(const char *path, char *const argv[]) {
    char env_path[] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
    char env_lang[] = "LANG=C";
    char env_lc[] = "LC_ALL=C";
    char env_home[] = "HOME=/";
    char *envp[] = {env_path, env_lang, env_lc, env_home, nullptr};
    execve(path, argv, envp);
    _exit(127);
}

static int wait_child(pid_t pid, unsigned timeout_ms = 15000) {
    const gint64 started = g_get_monotonic_time();
    int status = 0;
    for (;;) {
        const pid_t waited = waitpid(pid, &status, WNOHANG);
        if (waited == pid) return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (waited < 0 && errno != EINTR) return -1;
        if (g_get_monotonic_time() - started > static_cast<gint64>(timeout_ms) * 1000) {
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            return -1;
        }
        g_usleep(20 * 1000);
    }
}

static bool nft_table_exists() {
    static const char *const candidates[] = {"/usr/sbin/nft", "/usr/bin/nft", nullptr};
    const char *nft = secure_external(candidates);
    if (!nft) return false;
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        (void)setpgid(0, 0);
        external_child_limits();
        int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull < 0) _exit(126);
        (void)dup2(devnull, STDIN_FILENO);
        (void)dup2(devnull, STDOUT_FILENO);
        (void)dup2(devnull, STDERR_FILENO);
        external_child_closefrom();
        char a0[] = "nft", a1[] = "list", a2[] = "table", a3[] = "inet";
        char table[] = SENTINEL_NFT_TABLE;
        char *argv[] = {a0, a1, a2, a3, table, nullptr};
        exec_external(nft, argv);
    }
    (void)setpgid(pid, pid);
    return wait_child(pid) == 0;
}

// Feed a complete ruleset fragment to one `nft -f` invocation. nft submits a
// file as one netlink batch, so replacement is atomic rather than exposing a
// delete/add window in which outbound traffic is unfiltered.
static bool run_nft_batch(const std::string &script) {
    static const char *const candidates[] = {"/usr/sbin/nft", "/usr/bin/nft", nullptr};
    const char *nft = secure_external(candidates);
    if (!nft) return false;
#ifdef SYS_memfd_create
    const int input = static_cast<int>(syscall(SYS_memfd_create, "sentinel-nft", MFD_CLOEXEC));
#else
    const int input = -1;
    errno = ENOSYS;
#endif
    if (input < 0) return false;
    size_t offset = 0;
    while (offset < script.size()) {
        const ssize_t n = write(input, script.data() + offset, script.size() - offset);
        if (n > 0) offset += static_cast<size_t>(n);
        else if (n < 0 && errno == EINTR) continue;
        else { close(input); return false; }
    }
    if (lseek(input, 0, SEEK_SET) < 0) { close(input); return false; }

    pid_t pid = fork();
    if (pid < 0) { close(input); return false; }
    if (pid == 0) {
        (void)setpgid(0, 0);
        external_child_limits();
        if (dup2(input, STDIN_FILENO) < 0) _exit(126);
        // stdout/stderr deliberately remain the daemon's log descriptors.
        external_child_closefrom();
        char a0[] = "nft", a1[] = "-f", a2[] = "-";
        char *argv[] = {a0, a1, a2, nullptr};
        exec_external(nft, argv);
    }
    (void)setpgid(pid, pid);
    close(input);
    return wait_child(pid) == 0;
}

// Last-resort policy used only when disk, memory and kernel policy can no
// longer be proven equivalent. It deliberately permits loopback only. The
// transaction replaces any existing Sentinel table atomically.
static bool install_emergency_lockdown() {
    std::string batch;
    if (nft_table_exists())
        batch += "delete table inet " SENTINEL_NFT_TABLE "\n";
    batch += "add table inet " SENTINEL_NFT_TABLE "\n";
    batch += "add chain inet " SENTINEL_NFT_TABLE
             " out { type filter hook output priority 0; policy drop; }\n";
    batch += "add rule inet " SENTINEL_NFT_TABLE " out oifname lo accept\n";
    const bool installed = run_nft_batch(batch);
    if (installed) {
        g_policy_installed = false;
        g_nft_active_policy_generation.store(0);
        g_revalidation_needed = false;
        g_revalidation_enabled = false;
        g_revalidation_deadline_ms = -1;
        g_kernel_blocked_marks.clear();
        g_kernel_issued_marks.clear();
    }
    return installed;
}

#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static void mark_worker_main() {
    for (;;) {
        MarkActivationJob job;
        {
            std::unique_lock<std::mutex> lock(g_mark_worker_mutex);
            g_mark_worker_cv.wait(lock, [] {
                return g_mark_worker_stop || !g_mark_jobs.empty();
            });
            if (g_mark_worker_stop) break;
            job = std::move(g_mark_jobs.front());
            g_mark_jobs.pop_front();
        }

        MarkActivationResult result;
        result.exe = job.exe;
        result.mark = job.mark;
        result.activation_requested = job.activate;
        result.persisted = !job.persist;
        if (job.persist)
            result.persisted = persist_mark_snapshot(job.snapshot, result.error);
        if (result.persisted) {
            result.active = !job.activate;
            if (job.activate)
                result.active = activate_issued_mark(job.mark, result.error);
        }
        if (!result.persisted && result.error.empty())
            result.error = "could not persist the connection-mark registry";
        if (result.persisted && !result.active && result.error.empty())
            result.error = "could not activate the allocated connection mark";

        {
            std::lock_guard<std::mutex> lock(g_mark_worker_mutex);
            g_mark_results.push_back(std::move(result));
        }
        if (g_mark_wake_write >= 0) {
            const unsigned char byte = 1;
            const ssize_t ignored = write(g_mark_wake_write, &byte, 1);
            (void)ignored;
        }
    }
}

static bool start_mark_worker(std::string &error) {
    if (g_mark_worker_thread.joinable()) return true;
    int wake[2] = {-1, -1};
    if (pipe2(wake, O_CLOEXEC | O_NONBLOCK) != 0) {
        error = std::string("could not create mark-worker wake pipe: ") + strerror(errno);
        return false;
    }
    g_mark_wake_read = wake[0];
    g_mark_wake_write = wake[1];
    g_mark_worker_stop = false;
    try {
        g_mark_worker_thread = std::thread(mark_worker_main);
    } catch (const std::exception &ex) {
        close(g_mark_wake_read);
        close(g_mark_wake_write);
        g_mark_wake_read = g_mark_wake_write = -1;
        error = std::string("could not start mark worker: ") + ex.what();
        return false;
    }
    return true;
}

static void stop_mark_worker() {
    {
        std::lock_guard<std::mutex> lock(g_mark_worker_mutex);
        g_mark_worker_stop = true;
    }
    g_mark_worker_cv.notify_all();
    if (g_mark_worker_thread.joinable()) g_mark_worker_thread.join();
    if (g_mark_wake_read >= 0) close(g_mark_wake_read);
    if (g_mark_wake_write >= 0) close(g_mark_wake_write);
    g_mark_wake_read = g_mark_wake_write = -1;
    std::lock_guard<std::mutex> lock(g_mark_worker_mutex);
    g_mark_jobs.clear();
    g_mark_results.clear();
    g_mark_worker_stop = false;
}

static MarkPreparation prepare_mark_async(const std::string &exe,
                                          DeferredMarkAction &action,
                                          std::string &error) {
    if (exe.empty() || exe[0] != '/' || exe.size() > PATH_MAX ||
        exe.find('\0') != std::string::npos) {
        error = "refusing connection mark for an unknown or invalid executable";
        return MarkPreparation::Failed;
    }
    // Callers commonly pass action.conn.exe. Preserve the key before moving the
    // action into its waiter vector; otherwise that reference becomes moved-from.
    const std::string executable = exe;
    if (!g_mark_worker_thread.joinable()) {
        error = "connection-mark worker is unavailable";
        return MarkPreparation::Failed;
    }
    uint32_t mark = 0;
    auto found = g_path_marks.find(executable);
    if (found != g_path_marks.end()) mark = found->second;
    else if (!allocate_mark_in_memory(executable, mark, error))
        return MarkPreparation::Failed;

    if (g_durable_marks.count(mark) &&
        (!g_policy_installed || g_kernel_issued_marks.count(mark))) {
        if (!publish_runtime_policy_generation_if_current(error))
            return MarkPreparation::Failed;
        return MarkPreparation::Ready;
    }
    if (g_mark_waiter_count >= MAX_MARK_WAITERS) {
        error = "connection-mark activation queue is full";
        return MarkPreparation::Failed;
    }

    if (action.deadline_ms <= 0)
        action.deadline_ms = now_ms() + MARK_ACTIVATION_TIMEOUT_MS;
    g_mark_waiters[executable].push_back(std::move(action));
    ++g_mark_waiter_count;
    if (g_mark_inflight.insert(executable).second) {
        MarkActivationJob job;
        job.exe = executable;
        job.mark = mark;
        job.persist = !g_durable_marks.count(mark);
        job.activate = g_policy_installed && !g_kernel_issued_marks.count(mark);
        if (job.persist) job.snapshot = snapshot_mark_registry();
        {
            std::lock_guard<std::mutex> lock(g_mark_worker_mutex);
            g_mark_jobs.push_back(std::move(job));
        }
        g_mark_worker_cv.notify_one();
    }
    return MarkPreparation::Deferred;
}

static void collect_mark_activation_results() {
    if (g_mark_wake_read >= 0) {
        unsigned char buffer[64];
        while (read(g_mark_wake_read, buffer, sizeof(buffer)) > 0) {}
    }
    std::deque<MarkActivationResult> results;
    {
        std::lock_guard<std::mutex> lock(g_mark_worker_mutex);
        results.swap(g_mark_results);
    }
    for (MarkActivationResult &result : results) {
        if (!result.persisted && g_policy_commit_uncertain.load())
            fail_policy_consistency(result.error.empty()
                ? "connection-mark policy generation commit is uncertain"
                : result.error);
        g_mark_inflight.erase(result.exe);
        if (result.persisted) g_durable_marks.insert(result.mark);
        if (result.active && result.activation_requested)
            g_kernel_issued_marks.insert(result.mark);
        if (result.active &&
            !publish_runtime_policy_generation_if_current(result.error)) {
            result.active = false;
            fail_policy_consistency(result.error.empty()
                ? "active policy generation publication failed"
                : result.error);
        }
        auto found = g_mark_waiters.find(result.exe);
        if (found == g_mark_waiters.end()) continue;
        std::vector<DeferredMarkAction> actions = std::move(found->second);
        g_mark_waiters.erase(found);
        g_mark_waiter_count -= actions.size();
        if (!result.active)
            fprintf(stderr,
                    "sentinel-daemon: connection-mark activation failed for %s: %s\n",
                    result.exe.c_str(), result.error.c_str());
        for (DeferredMarkAction &action : actions)
            complete_deferred_mark_action(std::move(action), result.active,
                                          result.error);
    }
}

static void cancel_deferred_mark_actions(const char *reason) {
    for (auto &entry : g_mark_waiters) {
        for (DeferredMarkAction &action : entry.second)
            complete_deferred_mark_action(std::move(action), false, reason);
    }
    g_mark_waiters.clear();
    g_mark_waiter_count = 0;
    g_mark_inflight.clear();
}

static void check_deferred_mark_timeouts() {
    if (g_mark_waiters.empty()) return;
    const long now = now_ms();
    std::vector<DeferredMarkAction> expired;
    for (auto it = g_mark_waiters.begin(); it != g_mark_waiters.end();) {
        auto &actions = it->second;
        for (auto action = actions.begin(); action != actions.end();) {
            if (action->deadline_ms > 0 && now >= action->deadline_ms) {
                expired.push_back(std::move(*action));
                action = actions.erase(action);
                --g_mark_waiter_count;
            } else {
                ++action;
            }
        }
        if (actions.empty()) it = g_mark_waiters.erase(it);
        else ++it;
    }
    for (DeferredMarkAction &action : expired)
        complete_deferred_mark_action(std::move(action), false,
                                      "connection-mark activation timed out");
}
#endif

static std::string nft_filter_policy() {
    std::string policy;
    policy += "add chain inet " SENTINEL_NFT_TABLE
              " out { type filter hook output priority 0; policy drop; }\n";
    policy += "add chain inet " SENTINEL_NFT_TABLE
              " stamp { type filter hook output priority 10; policy accept; }\n";
    policy += "add rule inet " SENTINEL_NFT_TABLE " out oifname lo accept\n";
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " out ct mark @blocked_marks drop\n";
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " out ct mark 0x52000002 drop\n";
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " out ct mark @issued_marks accept\n";
    // Sentinel's 0x53 namespace is generation-scoped. A mark that survived in
    // conntrack but is absent from this generation's issued set must never
    // fall through to the generic established-flow exemption below.
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " out ct mark & 0xff000000 == 0x53000000 drop\n";
    // Only the rate-limited admitted flow pauses. Unadmitted established flows
    // keep moving until their turn, avoiding a host-wide activation outage.
    // Keeping this state fail-closed also covers queue overflow and a daemon
    // crash/restart while userspace owns the one queued packet.
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " out ct mark 0x52000001 drop\n";
    policy += "add rule inet " SENTINEL_NFT_TABLE " out jump revalidate\n";
    // Preserve connections that were already established before activation.
    // Restart handoffs keep this table installed, so no new unmarked flow can
    // be created during the handoff and later enter through this exemption.
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " out ct state established accept\n";
    // RELATED is broader than ICMP errors: conntrack helpers can create
    // expectations for distinct TCP/UDP data flows. Permit only related ICMP
    // errors here; related TCP/UDP must cross the same userspace decision and
    // mark boundary as an ordinary new flow.
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " out ct state related meta l4proto { icmp, ipv6-icmp } accept\n";
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " out meta l4proto { tcp, udp } ct state { new, related } "
              "counter queue num " +
              std::to_string(SENTINEL_QUEUE_NUM) + "\n";
    // Permit only link-local control protocols required to maintain IPv4/IPv6
    // interface membership and neighbour discovery. ICMP errors belonging to
    // an existing flow have already matched ct state related above.
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " out ip protocol igmp ip ttl 1 accept\n";
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " out ip6 nexthdr icmpv6 ip6 hoplimit 255 icmpv6 type { "
              "mld-listener-query, mld-listener-report, mld-listener-done, "
              "nd-router-solicit, nd-router-advert, nd-neighbor-solicit, "
              "nd-neighbor-advert, mld2-listener-report } accept\n";
    // Raw IP, new ICMP echo/diagnostic traffic, unsupported extension chains,
    // and unattributable fragments reach the base-chain drop policy.
    // NF_ACCEPT returned from NFQUEUE terminates `out`, but netfilter still
    // traverses later base chains. Stamp there so subsequent packets can take
    // the approved-flow fast path without being queued again.
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " stamp meta mark @issued_marks "
              "counter ct mark set meta mark accept\n";
    // Migration denials return NF_ACCEPT solely so this later base chain can
    // persist the rejected state in conntrack before dropping the packet.
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " stamp meta mark 0x52000002 "
              "counter ct mark set meta mark drop\n";
    // A successful userspace allow verdict always carries a reserved mark.
    // Reject a queued new TCP/UDP packet if that invariant is ever broken.
    // Loopback never enters NFQUEUE, so preserve its exemption in this chain.
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " stamp oifname lo accept\n";
    policy += "add rule inet " SENTINEL_NFT_TABLE
              " stamp meta l4proto { tcp, udp } ct state { new, related } drop\n";
    return policy;
}

static std::string nft_install_revalidation_policy(bool replacing_policy) {
    return replacing_policy ? nft_revalidation_policy() : std::string();
}

static bool install_nft(bool *replaced_existing = nullptr) {
    // A dedicated table keeps our rules isolated and trivially removable. The
    // queue deliberately has no `bypass` flag: if enforcement disappears while
    // the nftables rule remains installed, new unapproved traffic must not be
    // silently accepted.
    std::string batch;
    const bool replacing_policy = nft_table_exists();
    if (replaced_existing) *replaced_existing = replacing_policy;
    if (replacing_policy)
        batch += "delete table inet " SENTINEL_NFT_TABLE "\n";
    batch += "add table inet " SENTINEL_NFT_TABLE "\n";
    batch += "add chain inet " SENTINEL_NFT_TABLE " revalidate\n";
    batch += "add set inet " SENTINEL_NFT_TABLE
             " blocked_marks { type mark; }\n";
    batch += "add set inet " SENTINEL_NFT_TABLE
             " issued_marks { type mark; }\n";
    for (const auto &entry : g_mark_paths) {
        char element[160];
        snprintf(element, sizeof(element),
                 "add element inet " SENTINEL_NFT_TABLE
                 " issued_marks { 0x%08x }\n", entry.first);
        batch += element;
    }
    std::unordered_map<uint32_t, bool> initial_blocked;
    for (const Rule &rule : g_rules) {
        if (rule.allow) continue;
        const uint32_t mark = connection_mark(rule.exe);
        initial_blocked[mark] = true;
    }
    for (const auto &entry : initial_blocked) {
        char element[160];
        snprintf(element, sizeof(element),
                 "add element inet " SENTINEL_NFT_TABLE
                 " blocked_marks { 0x%08x }\n", entry.first);
        batch += element;
    }
    batch += nft_filter_policy();
    // Replacement is a fail-closed handoff, not proof that every connection
    // predating the first activation has already been classified. Dormant or
    // rate-limited unmarked flows can survive indefinitely, so recreate their
    // migration lane in the same atomic transaction on every replacement.
    batch += nft_install_revalidation_policy(replacing_policy);
    if (!run_nft_batch(batch)) return false;
    g_kernel_blocked_marks = std::move(initial_blocked);
    g_kernel_issued_marks.clear();
    for (const auto &entry : g_mark_paths)
        g_kernel_issued_marks.insert(entry.first);
    g_policy_installed = true;
    g_revalidation_needed = true;
    g_revalidation_enabled = replacing_policy;
    g_revalidation_deadline_ms = replacing_policy
        ? -1 : now_ms() + REVALIDATION_CONTROLLER_GRACE_MS;
    return true;
}

static std::string nft_revalidation_policy() {
    return
        "add rule inet " SENTINEL_NFT_TABLE
        " revalidate meta l4proto { tcp, udp } ct state established "
        "ct direction original ct mark 0 limit rate " +
        std::to_string(REVALIDATION_RATE) +
        "/second burst " + std::to_string(REVALIDATION_BURST) +
        " packets counter ct mark set 0x52000001 "
        "meta mark set 0x52000001 queue num " +
        std::to_string(SENTINEL_QUEUE_NUM) + "\n";
}

static bool enable_revalidation() {
    if (!g_revalidation_needed || g_revalidation_enabled) return true;
    const std::string command = nft_revalidation_policy();
    if (!run_nft_batch(command)) return false;
    g_revalidation_enabled = true;
    fprintf(stderr,
            "sentinel-daemon: pre-activation flow revalidation enabled "
            "(%u/second, burst %u)\n", REVALIDATION_RATE, REVALIDATION_BURST);
    return true;
}

static void remove_nft() {
    g_policy_installed = false;
    g_nft_active_policy_generation.store(0);
    g_revalidation_needed = false;
    g_revalidation_enabled = false;
    g_revalidation_deadline_ms = -1;
    g_kernel_blocked_marks.clear();
    g_kernel_issued_marks.clear();
    static const char *const candidates[] = {"/usr/sbin/nft", "/usr/bin/nft", nullptr};
    const char *nft = secure_external(candidates);
    if (!nft) return;
    pid_t pid = fork();
    if (pid < 0) return;
    if (pid == 0) {
        (void)setpgid(0, 0);
        external_child_limits();
        int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (devnull >= 0) (void)dup2(devnull, STDERR_FILENO);
        external_child_closefrom();
        char a0[] = "nft", a1[] = "delete", a2[] = "table", a3[] = "inet";
        char table[] = SENTINEL_NFT_TABLE;
        char *argv[] = {a0, a1, a2, a3, table, nullptr};
        exec_external(nft, argv);
    }
    (void)setpgid(pid, pid);
    (void)wait_child(pid);
}

static bool reconcile_blocked_mark(uint32_t mark, std::string &error) {
#ifdef SENTINEL_DAEMON_TESTING
    if (g_test_reconcile_blocked_mark)
        return g_test_reconcile_blocked_mark(mark, error);
#endif
    if (!g_policy_installed) return true;
    bool should_block = false;
    for (const Rule &rule : g_rules) {
        if (!rule.allow && connection_mark(rule.exe) == mark) {
            should_block = true;
            break;
        }
    }
    const bool is_blocked = g_kernel_blocked_marks.find(mark) !=
                            g_kernel_blocked_marks.end();
    if (should_block == is_blocked)
        return publish_runtime_policy_generation_if_current(error);
    char command[192];
    snprintf(command, sizeof(command), "%s element inet " SENTINEL_NFT_TABLE
             " blocked_marks { 0x%08x }\n", should_block ? "add" : "delete", mark);
    if (!run_nft_batch(command)) {
        error = "could not update the active connection-revocation set";
        return false;
    }
    if (should_block) g_kernel_blocked_marks[mark] = true;
    else g_kernel_blocked_marks.erase(mark);
    return publish_runtime_policy_generation_if_current(error);
}

static bool publish_runtime_policy_generation_if_current(std::string &error) {
    if (!g_policy_installed || !g_policy_generation_ready.load() ||
        g_policy_generation.load() == 0)
        return true;
    if (g_durable_marks.size() != g_kernel_issued_marks.size()) return true;
    for (uint32_t mark : g_durable_marks)
        if (!g_kernel_issued_marks.count(mark)) return true;

    std::unordered_set<uint32_t> desired_blocked;
    for (const Rule &rule : g_rules) {
        if (rule.allow) continue;
        const uint32_t mark = connection_mark(rule.exe);
        if (mark) desired_blocked.insert(mark);
    }
    if (desired_blocked.size() != g_kernel_blocked_marks.size()) return true;
    for (uint32_t mark : desired_blocked)
        if (!g_kernel_blocked_marks.count(mark)) return true;

    if (g_nft_active_policy_generation.load() == g_policy_generation.load())
        return true;
    return publish_runtime_policy_generation(error);
}

// ---------------------------------------------------------------------------
// Rule store v3:
//   rule <stable-id> <allow|deny> <sha256|-> <proto|*> <dst-ip|*> <port|0> <path>
// v1/v2 stores are accepted once, assigned stable IDs, and atomically migrated.
// ---------------------------------------------------------------------------
static bool reconcile_blocked_mark(uint32_t mark, std::string &error);

static bool valid_sha256(const std::string &sha) {
    if (sha.size() != 64) return false;
    for (unsigned char ch : sha)
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
    return true;
}

static bool valid_rule_id(const std::string &id) {
    if (id.size() != 32) return false;
    for (unsigned char ch : id)
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
    return true;
}

static bool rule_id_exists(const std::string &id) {
    return std::any_of(g_rules.begin(), g_rules.end(), [&](const Rule &rule) {
        return rule.id == id;
    });
}

static bool assign_rule_id(Rule &rule, std::string &error) {
    if (valid_rule_id(rule.id) && !rule_id_exists(rule.id)) return true;
    unsigned char bytes[16];
    for (int attempt = 0; attempt < 16; ++attempt) {
        size_t used = 0;
        while (used < sizeof(bytes)) {
            const ssize_t got = getrandom(bytes + used, sizeof(bytes) - used, 0);
            if (got > 0) { used += static_cast<size_t>(got); continue; }
            if (got < 0 && errno == EINTR) continue;
            error = "secure random rule-ID generation failed";
            return false;
        }
        static const char hex[] = "0123456789abcdef";
        std::string id;
        id.reserve(32);
        for (unsigned char byte : bytes) {
            id += hex[byte >> 4];
            id += hex[byte & 0x0f];
        }
        if (!rule_id_exists(id)) { rule.id = std::move(id); return true; }
    }
    error = "could not allocate a unique rule ID";
    return false;
}

static std::string encode_rule_path(const std::string &path) {
    if (path.find_first_of(" \t\r\n") == std::string::npos) return path;
    return "b64:" + sentinel_b64::encode(path);
}

static bool decode_rule_path(const std::string &stored, std::string &path) {
    if (stored.rfind("b64:", 0) == 0) {
        if (!sentinel_b64::decode_strict(stored.substr(4), path, PATH_MAX))
            return false;
        return !path.empty() && path[0] == '/' && path.find('\0') == std::string::npos;
    }
    path = stored; // backwards-compatible legacy rule
    return !path.empty() && path.size() <= PATH_MAX && path[0] == '/' &&
           path.find('\0') == std::string::npos;
}

static bool valid_rule_proto(const std::string &proto) {
    return proto == "*" || proto == "tcp" || proto == "tcp6" ||
           proto == "udp" || proto == "udp6";
}

static bool valid_rule_scope(const std::string &proto, const std::string &dst_ip,
                             unsigned long port) {
    if (!valid_rule_proto(proto) || port > 65535) return false;
    if (proto == "*") return dst_ip == "*" && port == 0;
    if (port == 0) return false;
    if (dst_ip == "*") return true;
    unsigned char address[sizeof(struct in6_addr)];
    const int family = (proto == "tcp6" || proto == "udp6") ? AF_INET6 : AF_INET;
    return inet_pton(family, dst_ip.c_str(), address) == 1;
}

static bool same_rule_scope(const Rule &a, const Rule &b) {
    return a.exe == b.exe && a.proto == b.proto && a.dst_ip == b.dst_ip &&
           a.dst_port == b.dst_port;
}

static uint32_t connection_mark(const std::string &exe) {
    const auto found = g_path_marks.find(exe);
    return found == g_path_marks.end() ? 0 : found->second;
}

static bool rule_matches(const Rule &rule, const Conn &conn) {
    if (rule.exe != conn.exe) return false;
    if (rule.proto == "*") return true;
    return rule.proto == conn.proto &&
           (rule.dst_ip == "*" || rule.dst_ip == conn.dst_ip) &&
           rule.dst_port == conn.dst_port;
}

static sentinel_rule_identity::Pin effective_rule_identity(const Rule &rule) {
    sentinel_rule_identity::Pin pin = rule.identity;
    if (pin.type == sentinel_rule_identity::Type::Sha256 &&
        pin.digest.empty() && valid_sha256(rule.sha))
        pin.digest = rule.sha;
    return pin;
}

static bool validate_rule(const Rule &rule) {
    const sentinel_rule_identity::Pin pin = effective_rule_identity(rule);
    const bool identity_valid = rule.sha.empty()
        ? pin.type == sentinel_rule_identity::Type::Sha256 && pin.digest.empty()
        : sentinel_rule_identity::valid(pin);
    const bool fsverity_valid =
        pin.type != sentinel_rule_identity::Type::FsVeritySha256 ||
        (rule.allow && rule.sha == pin.digest);
    return valid_rule_id(rule.id) &&
           (rule.sha.empty() || valid_sha256(rule.sha)) &&
           identity_valid && fsverity_valid &&
           !rule.exe.empty() && rule.exe.size() <= PATH_MAX && rule.exe[0] == '/' &&
           rule.exe.find('\0') == std::string::npos &&
           valid_rule_scope(rule.proto, rule.dst_ip, rule.dst_port) &&
           (rule.allow || (rule.proto == "*" && rule.dst_ip == "*" &&
                           rule.dst_port == 0));
}

static std::string serialize_rule(const Rule &rule) {
    const sentinel_rule_identity::Pin pin = effective_rule_identity(rule);
    const std::string stored_digest =
        pin.type == sentinel_rule_identity::Type::FsVeritySha256
            ? pin.digest : rule.sha;
    std::string serialized =
        "rule " + rule.id + " " + (rule.allow ? "allow" : "deny") + " " +
           (stored_digest.empty() ? "-" : stored_digest) + " " + rule.proto + " " +
           rule.dst_ip + " " + std::to_string(rule.dst_port) + " " +
           encode_rule_path(rule.exe) + "\n";
    if (pin.type == sentinel_rule_identity::Type::FsVeritySha256) {
        serialized += "# identity " + rule.id + " fs-verity-sha256 " +
            pin.digest + " " + std::to_string(pin.device) + " " +
            std::to_string(pin.inode) + "\n";
    }
    return serialized;
}

static bool rules_fit_bounds(std::string &error) {
    if (g_rules.size() > MAX_RULES) { error = "rule count exceeds limit"; return false; }
    size_t bytes = 64;
    std::unordered_map<std::string, bool> ids;
    for (const Rule &rule : g_rules) {
        if (!validate_rule(rule) || !ids.emplace(rule.id, true).second) {
            error = "invalid or duplicate rule";
            return false;
        }
        const std::string line = serialize_rule(rule);
        if (line.size() > static_cast<size_t>(PATH_MAX) * 2 + 300 ||
            bytes > MAX_RULE_STORE_BYTES - line.size()) {
            error = "serialized rule store exceeds limit";
            return false;
        }
        bytes += line.size();
    }
    return true;
}

static uid_t expected_rule_owner() {
#ifdef SENTINEL_DAEMON_TESTING
    return geteuid();
#else
    return 0;
#endif
}

static bool save_rules(std::string &error);

static bool load_rules(std::string &error) {
    error.clear();
    g_rules.clear();
    int fd = open(g_rules_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return errno == ENOENT ? true : (error = strerror(errno), false);
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != expected_rule_owner() ||
        (st.st_mode & 022) != 0 || st.st_size < 0 ||
        static_cast<size_t>(st.st_size) > MAX_RULE_STORE_BYTES) {
        error = "unsafe or oversized rule store";
        close(fd);
        return false;
    }
    FILE *f = fdopen(fd, "r");
    if (!f) { error = strerror(errno); close(fd); return false; }
    char *line = nullptr;
    size_t cap = 0;
    bool migration = (st.st_mode & 0777) != 0600;
    std::unordered_map<std::string, bool> ids;
    std::unordered_map<std::string, bool> identity_ids;
    while (getline(&line, &cap, f) >= 0) {
        std::string text(line);
        if (text.size() > static_cast<size_t>(PATH_MAX) * 2 + 300) {
            error = "oversized rule line"; break;
        }
        while (!text.empty() && (text.back() == '\n' || text.back() == '\r'))
            text.pop_back();
        if (text.empty()) continue;
        if (text.rfind("# identity ", 0) == 0) {
            std::istringstream metadata(text);
            std::string comment, marker, id, type_text, digest;
            std::string device_text, inode_text, extra;
            if (!(metadata >> comment >> marker >> id >> type_text >> digest >>
                  device_text >> inode_text) || metadata >> extra ||
                comment != "#" || marker != "identity" ||
                !valid_rule_id(id) || identity_ids.count(id)) {
                error = "malformed rule identity metadata";
                break;
            }
            sentinel_rule_identity::Type type;
            char *device_end = nullptr, *inode_end = nullptr;
            errno = 0;
            const unsigned long long device =
                strtoull(device_text.c_str(), &device_end, 10);
            const bool device_ok = !errno && device_end && !*device_end;
            errno = 0;
            const unsigned long long inode =
                strtoull(inode_text.c_str(), &inode_end, 10);
            const bool inode_ok = !errno && inode_end && !*inode_end;
            auto found = std::find_if(g_rules.begin(), g_rules.end(),
                [&](const Rule &candidate) { return candidate.id == id; });
            sentinel_rule_identity::Pin pin;
            if (!sentinel_rule_identity::parse(type_text, type) ||
                type != sentinel_rule_identity::Type::FsVeritySha256 ||
                !device_ok || !inode_ok || found == g_rules.end()) {
                error = "invalid rule identity metadata";
                break;
            }
            pin.type = type;
            pin.digest = digest;
            pin.device = static_cast<uint64_t>(device);
            pin.inode = static_cast<uint64_t>(inode);
            if (!found->allow || found->sha != digest ||
                !sentinel_rule_identity::valid(pin)) {
                error = "unsafe fs-verity rule identity";
                break;
            }
            found->identity = std::move(pin);
            identity_ids[id] = true;
            continue;
        }
        if (text[0] == '#') continue;
        std::istringstream input(text);
        std::string first, verb, sha, proto = "*", dst_ip = "*", stored_path;
        if (!(input >> first)) { error = "malformed rule"; break; }
        Rule rule;
        unsigned long port = 0;
        if (first == "rule") {
            std::string port_text;
            if (!(input >> rule.id >> verb >> sha >> proto >> dst_ip >> port_text >> stored_path)) {
                error = "malformed v3 rule"; break;
            }
            std::string extra;
            if (input >> extra) { error = "unexpected v3 rule field"; break; }
            char *end = nullptr;
            errno = 0;
            port = strtoul(port_text.c_str(), &end, 10);
            if (errno || !end || *end || port > 65535) {
                error = "invalid v3 rule port"; break;
            }
        } else {
            migration = true;
            verb = first;
            if (!(input >> sha)) { error = "malformed legacy rule"; break; }
            std::string remainder;
            std::getline(input, remainder);
            remainder.erase(0, remainder.find_first_not_of(' '));
            if (remainder.empty()) { error = "missing legacy rule path"; break; }
            stored_path = remainder;
            std::istringstream scoped(remainder);
            std::string possible_proto;
            if ((scoped >> possible_proto) && valid_rule_proto(possible_proto)) {
                std::string port_text;
                if (!(scoped >> dst_ip >> port_text)) { error = "malformed legacy scope"; break; }
                char *end = nullptr;
                errno = 0;
                port = strtoul(port_text.c_str(), &end, 10);
                if (errno || !end || *end || port > 65535) {
                    error = "invalid legacy rule port"; break;
                }
                proto = possible_proto;
                std::getline(scoped, stored_path);
                stored_path.erase(0, stored_path.find_first_not_of(' '));
            }
        }
        rule.allow = verb == "allow";
        rule.sha = sha == "-" ? "" : sha;
        rule.proto = proto;
        rule.dst_ip = dst_ip;
        rule.dst_port = static_cast<uint16_t>(port);
        if ((verb != "allow" && verb != "deny") || !decode_rule_path(stored_path, rule.exe)) {
            error = "invalid rule action or path"; break;
        }
        if (migration && rule.id.empty() && !assign_rule_id(rule, error)) break;
        if (!validate_rule(rule) || !ids.emplace(rule.id, true).second) {
            error = "invalid or duplicate rule"; break;
        }
        if (g_rules.size() >= MAX_RULES) { error = "rule count exceeds limit"; break; }
        g_rules.push_back(std::move(rule));
    }
    free(line);
    if (ferror(f) && error.empty()) error = strerror(errno ? errno : EIO);
    fclose(f);
    if (error.empty()) {
        for (const Rule &rule : g_rules) {
            if (!validate_rule(rule)) {
                error = "invalid rule identity";
                break;
            }
        }
    }
    if (!error.empty()) { g_rules.clear(); return false; }
    if (migration && !save_rules(error)) { g_rules.clear(); return false; }
    return true;
}

static bool save_rules(std::string &error) {
#ifdef SENTINEL_DAEMON_TESTING
    if (g_test_save_rules) return g_test_save_rules(error);
#endif
    std::lock_guard<std::mutex> persistence_lock(g_mark_persist_mutex);
    error.clear();
    if (!rules_fit_bounds(error)) return false;
    const size_t slash = g_rules_path.find_last_of('/');
    const std::string directory = slash == 0 ? "/" : g_rules_path.substr(0, slash);
    struct stat dir_st{};
    if (lstat(directory.c_str(), &dir_st) != 0 || !S_ISDIR(dir_st.st_mode) ||
        dir_st.st_uid != expected_rule_owner() || (dir_st.st_mode & 022) != 0) {
        error = "unsafe rule-store directory ownership or permissions";
        return false;
    }
    std::string pattern = directory + "/.rules.conf.XXXXXX";
    std::vector<char> temp(pattern.begin(), pattern.end()); temp.push_back('\0');
    int fd = mkstemp(temp.data());
    if (fd < 0) { error = strerror(errno); return false; }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    bool ok = fchmod(fd, 0600) == 0;
    FILE *f = ok ? fdopen(fd, "w") : nullptr;
    if (!f) {
        if (ok) error = strerror(errno);
        else error = std::string("chmod temporary rule store: ") + strerror(errno);
        close(fd);
        unlink(temp.data());
        return false;
    }
    if (fprintf(f, "# sentinel rule store v3+identity — rollback-compatible base rules\n") < 0 ||
        fprintf(f, "# fs-verity identity metadata fails closed in Sentinel <=1.9.4\n") < 0)
        ok = false;
    for (const Rule &rule : g_rules) {
        const std::string line = serialize_rule(rule);
        if (fwrite(line.data(), 1, line.size(), f) != line.size()) ok = false;
    }
    if (fflush(f) != 0 || fsync(fileno(f)) != 0) ok = false;
    if (fclose(f) != 0) ok = false;
    bool renamed = false;
    if (ok) {
        if (rename(temp.data(), g_rules_path.c_str()) != 0) ok = false;
        else renamed = true;
    }
    if (ok) {
        bool directory_synced = false;
#ifdef SENTINEL_DAEMON_TESTING
        if (g_test_sync_rule_directory) {
            directory_synced = g_test_sync_rule_directory(directory, error);
        } else
#endif
        {
            int dirfd = open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dirfd >= 0 && fsync(dirfd) == 0) {
                directory_synced = true;
            } else {
                const int saved_errno = errno ? errno : EIO;
                error = std::string("could not durably sync rule-store directory: ") +
                        strerror(saved_errno);
            }
            if (dirfd >= 0) close(dirfd);
        }
        if (!directory_synced) {
            if (error.empty()) error = "could not durably sync rule-store directory";
            ok = false;
            fail_policy_consistency(error);
        }
    }
    if (!ok) {
        if (error.empty()) error = strerror(errno ? errno : EIO);
        if (!renamed) unlink(temp.data());
        return false;
    }
    if (!commit_policy_generation_locked(error)) {
        if (g_policy_commit_uncertain.load()) fail_policy_consistency(error);
        return false;
    }
    if (!publish_runtime_policy_generation_if_current(error)) {
        fail_policy_consistency(error.empty()
            ? "active policy generation publication failed" : error);
        return false;
    }
    return true;
}

static bool store_rule(Rule &rule, std::string &error) {
    const std::vector<Rule> previous = g_rules;
    uint32_t mark = 0;
    if (!ensure_connection_mark(rule.exe, mark, error)) return false;
    if (!rule.allow) {
        for (const Rule &old : g_rules)
            if (!old.allow && old.exe == rule.exe) { rule.id = old.id; break; }
        g_rules.erase(std::remove_if(g_rules.begin(), g_rules.end(), [&](const Rule &old) {
            return old.exe == rule.exe;
        }), g_rules.end());
    } else {
        for (const Rule &old : g_rules)
            if (old.allow && same_rule_scope(old, rule)) { rule.id = old.id; break; }
        g_rules.erase(std::remove_if(g_rules.begin(), g_rules.end(), [&](const Rule &old) {
            return old.exe == rule.exe && (!old.allow || same_rule_scope(old, rule));
        }), g_rules.end());
    }
    if (rule.id.empty() && !assign_rule_id(rule, error)) { g_rules = previous; return false; }
    g_rules.push_back(rule);
    if (!save_rules(error)) { g_rules = previous; return false; }
    if (reconcile_blocked_mark(mark, error)) return true;
    const std::string original_error = error;
    g_rules = previous;
    std::string save_error, kernel_error;
    const bool saved = save_rules(save_error);
    const bool reconciled = reconcile_blocked_mark(mark, kernel_error);
    if (!saved || !reconciled) {
        std::string detail = original_error + "; rollback failed";
        if (!saved) detail += "; rule store: " + save_error;
        if (!reconciled) detail += "; kernel state: " + kernel_error;
        fail_policy_consistency(detail);
        error = detail;
    }
    return false;
}

static bool delete_rule_id(const std::string &id, Rule &removed, std::string &error) {
    const std::vector<Rule> previous = g_rules;
    auto found = std::find_if(g_rules.begin(), g_rules.end(), [&](const Rule &rule) {
        return rule.id == id;
    });
    if (found == g_rules.end()) { error = "unknown rule ID"; return false; }
    removed = *found;
    const uint32_t mark = connection_mark(removed.exe);
    g_rules.erase(found);
    if (!save_rules(error)) { g_rules = previous; return false; }
    if (reconcile_blocked_mark(mark, error)) return true;
    const std::string original_error = error;
    g_rules = previous;
    std::string save_error, kernel_error;
    const bool saved = save_rules(save_error);
    const bool reconciled = reconcile_blocked_mark(mark, kernel_error);
    if (!saved || !reconciled) {
        std::string detail = original_error + "; rollback failed";
        if (!saved) detail += "; rule store: " + save_error;
        if (!reconciled) detail += "; kernel state: " + kernel_error;
        fail_policy_consistency(detail);
        error = detail;
    }
    return false;
}

static bool change_rule_identity(const std::string &id,
                                 sentinel_rule_identity::Type target,
                                 Rule &changed, std::string &error) {
    if (g_require_fsverity_allows &&
        target != sentinel_rule_identity::Type::FsVeritySha256) {
        error = "the required fs-verity profile forbids SHA-256 allow rules";
        return false;
    }
    auto found = std::find_if(g_rules.begin(), g_rules.end(),
        [&](const Rule &rule) { return rule.id == id; });
    if (found == g_rules.end()) { error = "unknown rule ID"; return false; }
    if (!found->allow) { error = "deny rules use SHA-256 identity"; return false; }
    const sentinel_rule_identity::Pin current = effective_rule_identity(*found);
    if (current.type == target) { changed = *found; return true; }

    sentinel_executable_identity::ManualRuleImage image;
    std::string identity_error;
    if (!sentinel_executable_identity::verify_manual_rule_executable(
            found->exe, true, image, identity_error)) {
        error = identity_error;
        return false;
    }
    if (current.type == sentinel_rule_identity::Type::Sha256) {
        if (image.sha256 != current.digest) {
            error = "executable changed before identity migration";
            return false;
        }
    } else if (!sentinel_rule_identity::matches(
                   current, image.sha256, &image.fsverity,
                   static_cast<uint64_t>(image.device),
                   static_cast<uint64_t>(image.inode))) {
        error = "fs-verity identity changed before migration";
        return false;
    }

    Rule replacement = *found;
    if (target == sentinel_rule_identity::Type::FsVeritySha256) {
        if (image.fsverity.state != sentinel_fsverity::State::Measured ||
            image.fsverity.algorithm != "sha256" ||
            !sentinel_rule_identity::lower_sha256(image.fsverity.digest)) {
            error = "executable is not protected by measurable SHA-256 fs-verity";
            return false;
        }
        replacement.sha = image.fsverity.digest;
        replacement.identity.type = target;
        replacement.identity.digest = image.fsverity.digest;
        replacement.identity.device = static_cast<uint64_t>(image.device);
        replacement.identity.inode = static_cast<uint64_t>(image.inode);
    } else {
        replacement.sha = image.sha256;
        replacement.identity = {};
        replacement.identity.digest = image.sha256;
    }
    replacement.fsverity = image.fsverity;
    replacement.fsverity_observed = true;
    replacement.fsverity_device = image.device;
    replacement.fsverity_inode = image.inode;
    if (!validate_rule(replacement)) {
        error = "invalid migrated rule identity";
        return false;
    }

    const std::vector<Rule> previous = g_rules;
    *found = replacement;
    if (!save_rules(error)) {
        g_rules = previous;
        return false;
    }
    changed = std::move(replacement);
    return true;
}

static bool pin_legacy_rule_hashes(std::string &error) {
    bool changed = false;
    std::vector<Rule> hardened;
    for (Rule rule : g_rules) {
        if (!rule.sha.empty()) {
            hardened.push_back(std::move(rule));
            continue;
        }
        sentinel_executable_identity::ManualRuleImage image;
        std::string identity_error;
        if (sentinel_executable_identity::verify_manual_rule_executable(
                rule.exe, true, image, identity_error) && valid_sha256(image.sha256)) {
            rule.exe = image.canonical_path;
            rule.sha = image.sha256;
            rule.fsverity = image.fsverity;
            rule.fsverity_observed = true;
            rule.fsverity_device = image.device;
            rule.fsverity_inode = image.inode;
            if (!rule.allow) {
                hardened.push_back(std::move(rule));
                changed = true;
                continue;
            }
            std::vector<std::pair<std::string, uint16_t>> starter_scopes;
            if (rule.proto != "*") {
                hardened.push_back(std::move(rule));
                changed = true;
                continue;
            }
            if (rule.exe.find("resolved") != std::string::npos ||
                rule.exe == "/usr/sbin/named")
                starter_scopes = {{"udp", 53}, {"tcp", 53}, {"udp6", 53}, {"tcp6", 53}};
            else if (rule.exe.find("timesyncd") != std::string::npos ||
                     rule.exe.find("chronyd") != std::string::npos ||
                     rule.exe.find("ntpd") != std::string::npos)
                starter_scopes = {{"udp", 123}, {"udp6", 123}};
            else if (rule.exe.find("dhclient") != std::string::npos ||
                     rule.exe.find("dhcp-helper") != std::string::npos)
                starter_scopes = {{"udp", 67}, {"udp6", 547}};
            else if (rule.exe.find("NetworkManager") != std::string::npos)
                starter_scopes = {{"udp", 53}, {"udp", 67}, {"udp6", 53},
                                  {"udp6", 547}, {"tcp", 80}, {"tcp", 443},
                                  {"tcp6", 80}, {"tcp6", 443}};
            else if (rule.exe.find("apt") != std::string::npos ||
                     rule.exe.find("dpkg") != std::string::npos ||
                     rule.exe.find("snap") != std::string::npos)
                starter_scopes = {{"tcp", 80}, {"tcp", 443},
                                  {"tcp6", 80}, {"tcp6", 443}};
            if (rule.exe.find("wpa_supplicant") != std::string::npos) {
                // EAPOL is not IP traffic and never reaches Sentinel's inet table.
            } else if (starter_scopes.empty()) {
                hardened.push_back(std::move(rule));
            } else {
                bool first = true;
                for (const auto &scope : starter_scopes) {
                    Rule scoped = rule;
                    if (!first) {
                        scoped.id.clear();
                        if (!assign_rule_id(scoped, error)) return false;
                    }
                    first = false;
                    scoped.proto = scope.first;
                    scoped.dst_ip = "*";
                    scoped.dst_port = scope.second;
                    hardened.push_back(std::move(scoped));
                }
            }
        }
        if (rule.allow) {
            // A missing/unhashable allow is omitted rather than retained as a
            // path-only bypass.
            changed = true;
        } else {
            // Preserve a legacy deny whose target is currently unavailable.
            // Exact-path matching remains fail-closed; it simply cannot gain
            // deleted-image matching until the target can be verified again.
            hardened.push_back(std::move(rule));
        }
    }
    g_rules = std::move(hardened);
    if (changed) {
        if (!save_rules(error)) return false;
    }
    return true;
}

// Sentinel <=1.8.1 installed user-invocable package tools as automatic starter
// allows. Executable rules are intentionally delegatable capabilities: another
// process can invoke an allowed program with chosen inputs, so those defaults
// provided a ready-made network path. Remove them once on upgrade. The marker
// lets an administrator deliberately add such a rule again after accepting that
// trust model without having it silently deleted at every daemon start.
static bool is_retired_starter_allow(const Rule &rule) {
    if (!rule.allow) return false;
    static const char *const retired[] = {
        "/usr/bin/apt",
        "/usr/bin/apt-get",
        "/usr/lib/apt/methods/http",
        "/usr/lib/apt/methods/https",
        "/usr/bin/dpkg",
        "/usr/lib/snapd/snapd",
        "/usr/bin/snap",
        nullptr,
    };
    for (const char *const *path = retired; *path; ++path)
        if (rule.exe == *path) return true;
    return false;
}

static bool valid_policy_marker(const std::string &path) {
    struct stat st{};
    return lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode) &&
           st.st_uid == expected_rule_owner() && (st.st_mode & 077) == 0 &&
           st.st_size >= 0 && st.st_size <= 128;
}

static bool create_policy_marker(const std::string &path, std::string &error) {
    const size_t slash = path.find_last_of('/');
    const std::string directory = slash == 0 ? "/" : path.substr(0, slash);
    struct stat dir_st{};
    if (lstat(directory.c_str(), &dir_st) != 0 || !S_ISDIR(dir_st.st_mode) ||
        dir_st.st_uid != expected_rule_owner() || (dir_st.st_mode & 022) != 0) {
        error = "unsafe starter-policy marker directory";
        return false;
    }
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC |
                        O_NOFOLLOW, 0600);
    if (fd < 0) {
        if (errno == EEXIST && valid_policy_marker(path)) return true;
        error = std::string("could not create starter-policy marker: ") + strerror(errno);
        return false;
    }
    static const char contents[] = "unsafe automatic package-tool allows retired in 1.8.2\n";
    bool ok = write(fd, contents, sizeof(contents) - 1) ==
              static_cast<ssize_t>(sizeof(contents) - 1) && fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    const int dirfd = ok ? open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) : -1;
    if (dirfd < 0 || fsync(dirfd) != 0) ok = false;
    if (dirfd >= 0) close(dirfd);
    if (!ok) {
        const int saved_errno = errno;
        unlink(path.c_str());
        error = std::string("could not persist starter-policy marker: ") +
                strerror(saved_errno ? saved_errno : EIO);
        return false;
    }
    return true;
}

static bool migrate_unsafe_starter_allows(std::string &error) {
    errno = 0;
    if (valid_policy_marker(g_starter_policy_marker)) return true;
    if (errno != 0 && errno != ENOENT) {
        error = "unsafe starter-policy migration marker";
        return false;
    }
    struct stat marker_st{};
    if (lstat(g_starter_policy_marker.c_str(), &marker_st) == 0) {
        error = "unsafe starter-policy migration marker";
        return false;
    }
    if (errno != ENOENT) {
        error = std::string("could not inspect starter-policy marker: ") + strerror(errno);
        return false;
    }

    const size_t before = g_rules.size();
    g_rules.erase(std::remove_if(g_rules.begin(), g_rules.end(),
                                 is_retired_starter_allow),
                  g_rules.end());
    if (g_rules.size() != before && !save_rules(error)) return false;
    return create_policy_marker(g_starter_policy_marker, error);
}

static std::string read_proc_text(int pid, const char *leaf,
                                  bool nul_separated = false);
static bool process_matches_uid(int pid, uint32_t uid);

static bool exec_epoch_matches(uint32_t tgid, uint64_t epoch) {
#ifdef SENTINEL_DAEMON_TESTING
    if (g_test_exec_epoch_matcher) return g_test_exec_epoch_matcher(tgid, epoch);
#endif
    return g_bpf && g_bpf->active() && g_bpf->exec_epoch_matches(tgid, epoch);
}

static uint64_t process_starttime(int pid) {
    const std::string stat = read_proc_text(pid, "stat");
    const size_t comm_end = stat.rfind(')');
    if (comm_end == std::string::npos || comm_end + 2 >= stat.size()) return 0;
    std::istringstream fields(stat.substr(comm_end + 2));
    std::string value;
    // The substring starts at field 3 (state); starttime is field 22.
    for (int field = 3; field <= 22; ++field)
        if (!(fields >> value)) return 0;
    char *end = nullptr;
    errno = 0;
    const unsigned long long parsed = strtoull(value.c_str(), &end, 10);
    return !errno && end && *end == '\0' ? static_cast<uint64_t>(parsed) : 0;
}

#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static std::string provenance_identity_key(uint64_t device, uint64_t inode) {
    return std::to_string(device) + ":" + std::to_string(inode);
}

static bool load_provenance_approved_plugins(const char *configured,
                                             std::string &error) {
    g_provenance_approved_plugins.clear();
    g_provenance_approved_plugin_status = "none";
    error.clear();
    if (!configured || !*configured) return true;
    const std::string list(configured);
    if (list.size() > 8192) {
        error = "approved-plugin list exceeds 8192 bytes";
        g_provenance_approved_plugin_status = "invalid";
        return false;
    }
    size_t start = 0;
    while (start <= list.size()) {
        const size_t separator = list.find(':', start);
        const std::string path = list.substr(
            start, separator == std::string::npos ? std::string::npos
                                                   : separator - start);
        if (path.empty() || path.front() != '/' || path.size() > PATH_MAX ||
            path.find_first_of("\n\r\t") != std::string::npos ||
            g_provenance_approved_plugins.size() >= 64) {
            error = "approved-plugin list has an invalid path or exceeds 64 entries";
            g_provenance_approved_plugins.clear();
            g_provenance_approved_plugin_status = "invalid";
            return false;
        }
        char canonical[PATH_MAX + 1];
        if (!realpath(path.c_str(), canonical) || path != canonical) {
            error = "approved-plugin path must exist and already be canonical: " + path;
            g_provenance_approved_plugins.clear();
            g_provenance_approved_plugin_status = "invalid";
            return false;
        }
        const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        struct stat st{};
        const bool valid = fd >= 0 && fstat(fd, &st) == 0 &&
                           S_ISREG(st.st_mode) && st.st_ino != 0;
        if (fd >= 0) close(fd);
        if (!valid) {
            error = "approved-plugin path is not a readable regular file: " + path;
            g_provenance_approved_plugins.clear();
            g_provenance_approved_plugin_status = "invalid";
            return false;
        }
        g_provenance_approved_plugins.insert(provenance_identity_key(
            static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino)));
        if (separator == std::string::npos) break;
        start = separator + 1;
    }
    g_provenance_approved_plugin_status = "configured-" +
        std::to_string(g_provenance_approved_plugins.size());
    return true;
}

static void provenance_verify_mapping(uint32_t tgid,
                                      unsigned long long begin,
                                      unsigned long long end,
                                      sentinel_provenance::FileIdentity &identity) {
    if (!tgid || begin >= end || identity.kind !=
            sentinel_provenance::MappingKind::File ||
        !identity.device || !identity.inode)
        return;
    char map_file[128];
    snprintf(map_file, sizeof(map_file), "/proc/%u/map_files/%llx-%llx",
             tgid, begin, end);
    // map_files entries are kernel-created magic links to the mapped object;
    // following that protected link is what binds fstat() to the mapping.
    const int fd = open(map_file, O_PATH | O_CLOEXEC);
    struct stat st{};
    const bool verified = fd >= 0 && fstat(fd, &st) == 0 &&
        S_ISREG(st.st_mode) && static_cast<uint64_t>(st.st_dev) == identity.device &&
        static_cast<uint64_t>(st.st_ino) == identity.inode;
    if (fd >= 0) close(fd);
    identity.verified = verified;
    identity.administrator_approved = verified &&
        g_provenance_approved_plugins.count(
            provenance_identity_key(identity.device, identity.inode)) != 0;
}

static sentinel_provenance::FileIdentity provenance_classify_mapping(
        const std::string &path, const char *permissions,
        unsigned device_major, unsigned device_minor,
        unsigned long long inode) {
    sentinel_provenance::FileIdentity identity;
    identity.device = static_cast<uint64_t>(makedev(device_major,
                                                     device_minor));
    identity.inode = inode;
    identity.executable = strchr(permissions, 'x') != nullptr;
    identity.writable = strchr(permissions, 'w') != nullptr;
    if (path.find("memfd:") != std::string::npos)
        identity.kind = sentinel_provenance::MappingKind::Memfd;
    else if (path.find(" (deleted)") != std::string::npos)
        identity.kind = sentinel_provenance::MappingKind::Deleted;
    else if (path == "[vdso]" || path == "[vsyscall]" ||
             path == "[vectors]" || path == "[sigpage]")
        identity.kind = sentinel_provenance::MappingKind::Kernel;
    else if (path.empty() || path.front() == '[' || inode == 0)
        identity.kind = sentinel_provenance::MappingKind::Anonymous;
    else
        identity.kind = sentinel_provenance::MappingKind::File;
    return identity;
}

static uint32_t process_tgid(int pid) {
    if (pid <= 0) return 0;
    const std::string status = read_proc_text(pid, "status");
    const size_t at = status.find("Tgid:");
    if (at == std::string::npos) return 0;
    char *end = nullptr;
    errno = 0;
    const unsigned long value = strtoul(status.c_str() + at + 5, &end, 10);
    return !errno && end != status.c_str() + at + 5 && value <= UINT32_MAX
        ? static_cast<uint32_t>(value) : 0;
}

#ifdef SENTINEL_DAEMON_TESTING
static sentinel_provenance::FileIdentity provenance_mapping_identity(
        uint32_t tgid, uint64_t address) {
    sentinel_provenance::FileIdentity identity;
    identity.kind = sentinel_provenance::MappingKind::Unresolved;
    if (!tgid || !address) return identity;
    std::ifstream maps("/proc/" + std::to_string(tgid) + "/maps");
    if (!maps) return identity;
    std::string line;
    for (size_t lines = 0; lines < 4096 && std::getline(maps, line); ++lines) {
        unsigned long long begin = 0, end = 0, offset = 0, inode = 0;
        unsigned device_major = 0, device_minor = 0;
        char permissions[5] = {};
        int path_at = 0;
        if (sscanf(line.c_str(), "%llx-%llx %4s %llx %x:%x %llu %n",
                   &begin, &end, permissions, &offset, &device_major,
                   &device_minor, &inode, &path_at) < 7 ||
            address < begin || address >= end)
            continue;
        std::string path = path_at > 0 && static_cast<size_t>(path_at) < line.size()
            ? line.substr(static_cast<size_t>(path_at)) : "";
        while (!path.empty() && path.front() == ' ') path.erase(path.begin());
        sentinel_provenance::FileIdentity identity = provenance_classify_mapping(
            path, permissions, device_major, device_minor, inode);
        provenance_verify_mapping(tgid, begin, end, identity);
        return identity;
    }
    return identity;
}
#endif

static std::unordered_map<uint64_t, sentinel_provenance::FileIdentity>
provenance_mapping_identities(uint32_t tgid,
                              std::vector<uint64_t> addresses) {
    std::unordered_map<uint64_t, sentinel_provenance::FileIdentity> identities;
    sentinel_provenance::FileIdentity unresolved;
    unresolved.kind = sentinel_provenance::MappingKind::Unresolved;
    std::sort(addresses.begin(), addresses.end());
    addresses.erase(std::unique(addresses.begin(), addresses.end()),
                    addresses.end());
    for (uint64_t address : addresses) identities.emplace(address, unresolved);
    if (!tgid || addresses.empty()) return identities;

    std::ifstream maps("/proc/" + std::to_string(tgid) + "/maps");
    if (!maps) return identities;
    std::string line;
    for (size_t lines = 0; lines < 4096 && std::getline(maps, line); ++lines) {
        unsigned long long begin = 0, end = 0, offset = 0, inode = 0;
        unsigned device_major = 0, device_minor = 0;
        char permissions[5] = {};
        int path_at = 0;
        if (sscanf(line.c_str(), "%llx-%llx %4s %llx %x:%x %llu %n",
                   &begin, &end, permissions, &offset, &device_major,
                   &device_minor, &inode, &path_at) < 7)
            continue;
        auto requested = std::lower_bound(addresses.begin(), addresses.end(),
                                          static_cast<uint64_t>(begin));
        if (requested == addresses.end() || *requested >= end) continue;
        std::string path = path_at > 0 && static_cast<size_t>(path_at) < line.size()
            ? line.substr(static_cast<size_t>(path_at)) : "";
        while (!path.empty() && path.front() == ' ') path.erase(path.begin());
        sentinel_provenance::FileIdentity identity = provenance_classify_mapping(
            path, permissions, device_major, device_minor, inode);
        provenance_verify_mapping(tgid, begin, end, identity);
        while (requested != addresses.end() && *requested < end) {
            identities[*requested] = identity;
            ++requested;
        }
    }
    return identities;
}

static std::vector<sentinel_provenance::MappingObservation>
provenance_current_mappings(uint32_t tgid, bool &complete) {
    std::vector<sentinel_provenance::MappingObservation> mappings;
    complete = false;
    if (!tgid) return mappings;
    std::ifstream maps("/proc/" + std::to_string(tgid) + "/maps");
    if (!maps) return mappings;
    std::string line;
    size_t lines = 0;
    for (; lines < 4096 && std::getline(maps, line); ++lines) {
        unsigned long long begin = 0, end = 0, offset = 0, inode = 0;
        unsigned device_major = 0, device_minor = 0;
        char permissions[5] = {};
        int path_at = 0;
        if (sscanf(line.c_str(), "%llx-%llx %4s %llx %x:%x %llu %n",
                   &begin, &end, permissions, &offset, &device_major,
                   &device_minor, &inode, &path_at) < 7) {
            complete = false;
            return mappings;
        }
        if (!strchr(permissions, 'x')) continue;
        sentinel_provenance::MappingObservation mapping;
        mapping.address = begin;
        mapping.length = end > begin ? end - begin : 0;
        mapping.flags = static_cast<uint16_t>(PROT_EXEC |
            (strchr(permissions, 'w') ? PROT_WRITE : 0));
        std::string path = path_at > 0 && static_cast<size_t>(path_at) < line.size()
            ? line.substr(static_cast<size_t>(path_at)) : "";
        while (!path.empty() && path.front() == ' ') path.erase(path.begin());
        mapping.identity = provenance_classify_mapping(
            path, permissions, device_major, device_minor, inode);
        provenance_verify_mapping(tgid, begin, end, mapping.identity);
        if (mappings.size() <= sentinel_provenance::DEFAULT_MAX_MAPPINGS_PER_TASK)
            mappings.push_back(mapping);
    }
    complete = maps.eof() && lines < 4096;
    return mappings;
}
#endif

static bool proc_exe_evidence(int pid, std::string &path, struct stat &st) {
    const std::string proc_exe = "/proc/" + std::to_string(pid) + "/exe";
    char target[PATH_MAX + 1];
    const ssize_t n = readlink(proc_exe.c_str(), target, PATH_MAX);
    if (n <= 0) return false;
    target[n] = '\0';
    path.assign(target, static_cast<size_t>(n));
    const int fd = open(proc_exe.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
    close(fd);
    return ok;
}

static bool bind_exec_identity(Conn &c, const BpfProcessIdentity &identity) {
    if (c.pid <= 0 || identity.tgid != static_cast<uint32_t>(c.pid)) return false;
    std::string path;
    struct stat st{};
    const uint64_t starttime = process_starttime(c.pid);
    if (!starttime || !proc_exe_evidence(c.pid, path, st) || path != c.exe)
        return false;
    c.exec_tgid = identity.tgid;
    c.exec_epoch = identity.exec_epoch;
    c.proc_starttime = starttime;
    c.exe_dev = st.st_dev;
    c.exe_ino = st.st_ino;
    c.exec_identity_bound = true;
    c.exec_epoch_bound = true;
    return true;
}

// Bind the exact current /proc socket owner, including its process lifetime and
// executable inode, and recheck that evidence at the verdict. This keeps saved
// executable-wide rules usable when a valid eBPF observation is unavailable.
static bool bind_proc_identity(Conn &c) {
    if (c.pid <= 0 || c.uid == UINT32_MAX) return false;
    std::string path;
    struct stat st{};
    const uint64_t starttime = process_starttime(c.pid);
    if (!starttime || !proc_exe_evidence(c.pid, path, st) || path != c.exe)
        return false;
    c.exec_tgid = static_cast<uint32_t>(c.pid);
    c.exec_epoch = 0;
    c.proc_starttime = starttime;
    c.exe_dev = st.st_dev;
    c.exe_ino = st.st_ino;
    c.exec_identity_bound = true;
    c.exec_epoch_bound = false;
    c.attribution = c.revalidation ? "proc-revalidation" : "proc";
    return true;
}

static bool bind_revalidation_identity(Conn &c) {
    return c.revalidation && bind_proc_identity(c);
}

static bool process_identity_still_current(const Conn &c) {
    if (!c.exec_identity_bound || c.pid <= 0 ||
        c.exec_tgid != static_cast<uint32_t>(c.pid) || !c.proc_starttime ||
        c.uid == UINT32_MAX ||
        (c.exec_epoch_bound &&
         !exec_epoch_matches(c.exec_tgid, c.exec_epoch)) ||
        !process_matches_uid(c.pid, c.uid) ||
        process_starttime(c.pid) != c.proc_starttime)
        return false;
    std::string path;
    struct stat st{};
    return proc_exe_evidence(c.pid, path, st) && path == c.exe &&
           st.st_dev == c.exe_dev && st.st_ino == c.exe_ino;
}

// Hash only the exact image observed at connect time.  Reopening /proc after
// hashing detects both exec and PID reuse without retaining one fd per prompt.
static std::string verified_process_hex(const Conn &c) {
    if (!process_identity_still_current(c)) return "";

    const std::string proc_exe = "/proc/" + std::to_string(c.pid) + "/exe";
    char target[PATH_MAX + 1];
    ssize_t n = readlink(proc_exe.c_str(), target, PATH_MAX);
    if (n <= 0 || std::string(target, static_cast<size_t>(n)) != c.exe) return "";
    const int fd = open(proc_exe.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    struct stat before{}, after{};
    if (fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_dev != c.exe_dev || before.st_ino != c.exe_ino) {
        close(fd);
        return "";
    }
#ifdef SENTINEL_DAEMON_TESTING
    if (g_test_identity_hook) g_test_identity_hook("after-open");
#endif
    std::string hash = sha256::fd_hex(fd);
    const bool fd_stable = !hash.empty() && fstat(fd, &after) == 0 &&
        before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
        before.st_size == after.st_size &&
        before.st_mtim.tv_sec == after.st_mtim.tv_sec &&
        before.st_mtim.tv_nsec == after.st_mtim.tv_nsec &&
        before.st_ctim.tv_sec == after.st_ctim.tv_sec &&
        before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
    close(fd);
#ifdef SENTINEL_DAEMON_TESTING
    if (g_test_identity_hook) g_test_identity_hook("after-hash");
#endif
    if (!fd_stable || (c.exec_epoch_bound &&
        !exec_epoch_matches(c.exec_tgid, c.exec_epoch)) ||
        !process_matches_uid(c.pid, c.uid) ||
        process_starttime(c.pid) != c.proc_starttime)
        return "";

    std::string current_path;
    struct stat current{};
    if (!proc_exe_evidence(c.pid, current_path, current) || current_path != c.exe ||
        current.st_dev != before.st_dev || current.st_ino != before.st_ino)
        return "";
    return hash;
}

static int open_verified_process_image(const Conn &c) {
    if (!process_identity_still_current(c)) return -1;
    const std::string proc_exe = "/proc/" + std::to_string(c.pid) + "/exe";
    const int fd = open(proc_exe.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_dev != c.exe_dev || st.st_ino != c.exe_ino ||
        !process_identity_still_current(c)) {
        close(fd);
        return -1;
    }
    return fd;
}

// Each new flow gets its own verified descriptor. Re-reading a large executable
// for every flow blocks the single NFQUEUE reader, including unrelated DNS.
// Reuse only the digest of a live, exec-token-bound instance of a trusted
// local executable. No rule, verdict, socket or descriptor is cached here.
static constexpr long IMAGE_DIGEST_LIFETIME_MS = 60000;
struct LiveImageDigest {
    uint32_t tgid = 0;
    uint32_t uid = UINT32_MAX;
    uint64_t starttime = 0;
    uint64_t epoch = 0;
    uint64_t generation = 0;
    long measured_ms = 0;
    struct stat snapshot{};
    std::string exe;
    std::string digest;

    bool matches(const Conn &c, const struct stat &st, long now) const {
        return epoch && epoch == c.exec_epoch && tgid == c.exec_tgid &&
               uid == c.uid && starttime == c.proc_starttime &&
               generation == g_policy_generation.load() && now >= measured_ms &&
               now - measured_ms < IMAGE_DIGEST_LIFETIME_MS && exe == c.exe &&
               sentinel_executable_identity::same_file_snapshot(snapshot, st) &&
               valid_sha256(digest);
    }
};

static bool reusable_image(const Conn &c, const struct stat &st, long fs_type) {
    return c.exec_identity_bound && c.exec_epoch_bound && c.exec_epoch &&
           c.exec_tgid && c.proc_starttime && c.uid != UINT32_MAX &&
           fs_type == EXT4_SUPER_MAGIC && S_ISREG(st.st_mode) &&
           st.st_uid == 0 && st.st_nlink && (st.st_mode & 0111) &&
           !(st.st_mode & (S_IWGRP | S_IWOTH));
}

// Only the event loop accesses these fixed slots. A collision costs a rehash.
static LiveImageDigest &image_digest_slot(uint32_t tgid) {
    static std::array<LiveImageDigest, 128> slots{};
    return slots[tgid % slots.size()];
}

// Hash a descriptor captured while connect-time identity was still current.
// Deliberately do not require the PID to remain alive here: the open descriptor,
// inode checks, and before/after metadata checks preserve the immutable evidence
// needed for a SHA-pinned rule after a helper exits.
static std::string verified_open_image_hex(int fd, const Conn &c) {
    if (fd < 0 || !c.exec_identity_bound) return "";
    struct stat before{}, after{};
    if (fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_dev != c.exe_dev || before.st_ino != c.exe_ino ||
        lseek(fd, 0, SEEK_SET) < 0)
        return "";
    struct statfs filesystem{};
    const bool eligible = fstatfs(fd, &filesystem) == 0 &&
        reusable_image(c, before, filesystem.f_type);
    LiveImageDigest &slot = image_digest_slot(c.exec_tgid);
    const bool reuse = eligible && slot.matches(c, before, now_ms()) &&
        process_identity_still_current(c);
#ifdef SENTINEL_DAEMON_TESTING
    if (g_test_identity_hook)
        g_test_identity_hook(reuse ? "image-digest-hit" : "image-full-hash");
#endif
    const std::string hash = reuse ? slot.digest : sha256::fd_hex(fd);
    if (!valid_sha256(hash) || fstat(fd, &after) != 0 ||
        !sentinel_executable_identity::same_file_snapshot(before, after))
        return "";
    // A short-lived helper may still use its captured descriptor as before,
    // but it must never populate this cache after exit or an exec transition.
    if (!reuse && eligible && process_identity_still_current(c)) {
        slot = {c.exec_tgid, c.uid, c.proc_starttime, c.exec_epoch,
                g_policy_generation.load(), now_ms(), after, c.exe, hash};
    }
    return hash;
}

static bool retain_verified_process_image(Conn &c) {
    if (c.verified_image && c.verified_image->fd >= 0) return true;
    const int fd = open_verified_process_image(c);
    if (fd < 0) return false;
    c.verified_image = std::make_shared<VerifiedProcessImage>(fd);
    c.verified_image->fsverity = sentinel_fsverity::measure_fd(fd);
    c.verified_image->fsverity_observed = true;
    return true;
}

static std::string retained_process_image_hex(const Conn &c) {
    if (!c.verified_image || c.verified_image->fd < 0) return "";
    if (valid_sha256(c.verified_image->sha256))
        return c.verified_image->sha256;
    c.verified_image->sha256 =
        verified_open_image_hex(c.verified_image->fd, c);
    return c.verified_image->sha256;
}

static const sentinel_fsverity::Measurement *connection_fsverity(
        const Conn &c) {
    return c.verified_image && c.verified_image->fsverity_observed
        ? &c.verified_image->fsverity : nullptr;
}

static std::string saved_allow_process_hex(const Conn &c);

static bool fsverity_rule_matches_image(const Rule &rule, const Conn &c) {
    const sentinel_rule_identity::Pin pin = effective_rule_identity(rule);
    if (pin.type != sentinel_rule_identity::Type::FsVeritySha256 ||
        !c.verified_image)
        return false;
    return sentinel_rule_identity::matches(
        pin, std::string(), connection_fsverity(c),
        static_cast<uint64_t>(c.exe_dev),
        static_cast<uint64_t>(c.exe_ino));
}

static bool allow_rule_identity_matches(const Rule &rule, const Conn &c,
                                        std::string &actual_sha256) {
    const sentinel_rule_identity::Pin pin = effective_rule_identity(rule);
    if (g_require_fsverity_allows &&
        pin.type != sentinel_rule_identity::Type::FsVeritySha256)
        return false;
    if (pin.type == sentinel_rule_identity::Type::FsVeritySha256)
        return fsverity_rule_matches_image(rule, c);
    if (rule.sha.empty() || c.exe == "?") return rule.sha.empty();
    if (actual_sha256.empty()) actual_sha256 = retained_process_image_hex(c);
    if (actual_sha256.empty()) actual_sha256 = saved_allow_process_hex(c);
    return rule.sha == actual_sha256;
}

static sentinel_fsverity::Measurement rule_fsverity(const Rule &rule) {
    sentinel_fsverity::Measurement result;
    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    const int fd = open(rule.exe.c_str(), flags);
    if (fd < 0) {
        result.error_number = errno;
        return result;
    }
    struct stat current{};
    if (fstat(fd, &current) != 0 || !S_ISREG(current.st_mode)) {
        result.error_number = errno ? errno : EINVAL;
        close(fd);
        return result;
    }
    result = sentinel_fsverity::measure_fd(fd);
    const sentinel_rule_identity::Pin pin = effective_rule_identity(rule);
    const bool pinned_replacement =
        pin.type == sentinel_rule_identity::Type::FsVeritySha256 &&
        (pin.device != static_cast<uint64_t>(current.st_dev) ||
         pin.inode != static_cast<uint64_t>(current.st_ino));
    const bool replaced = rule.fsverity_observed && rule.fsverity_device &&
        rule.fsverity_inode &&
        (rule.fsverity_device != current.st_dev ||
         rule.fsverity_inode != current.st_ino);
    if (pinned_replacement) {
        result.state = sentinel_fsverity::State::Replaced;
    } else if (replaced) {
        // Hash only on a real identity discontinuity. Normal rule snapshots
        // stay O(1) and cannot stall the NFQUEUE loop on large executables.
        const std::string current_sha = sha256::fd_hex(fd);
        result.state = sentinel_fsverity::classify_continuity(
            rule.sha, current_sha,
            rule.fsverity.state == sentinel_fsverity::State::Measured,
            result.state);
    }
    close(fd);
    return result;
}

static std::string saved_allow_process_hex(const Conn &c) {
    return verified_process_hex(c);
}

static std::string permanent_allow_process_hex(const Conn &c) {
    return verified_process_hex(c);
}

static bool store_verified_allow(Rule &rule, const Conn &c,
                                 bool captured_image,
                                 std::string &error) {
    // A descriptor captured under the connect-time exec generation is stronger
    // evidence than reopening /proc after a human-scale prompt delay. The rule
    // is pinned either to the retained SHA-256 image or to its measured
    // fs-verity digest plus inode, so later path replacement cannot inherit it.
    if (captured_image && valid_sha256(rule.sha)) return store_rule(rule, error);
    if (!process_identity_still_current(c)) {
        error = "process identity changed before rule persistence";
        return false;
    }
    const std::vector<Rule> previous = g_rules;
    if (!store_rule(rule, error)) return false;
    if (process_identity_still_current(c)) return true;

    g_rules = previous;
    std::string rollback_error;
    const bool saved = save_rules(rollback_error);
    const bool reconciled = reconcile_blocked_mark(connection_mark(rule.exe),
                                                    rollback_error);
    error = "process identity changed during rule persistence";
    if (!saved || !reconciled) {
        error += "; rollback failed: " + rollback_error;
        fail_policy_consistency(error);
    }
    return false;
}

// ---------------------------------------------------------------------------
// Process attribution fallback: full tuple -> socket inode -> PID -> exe.
// The preferred connect-time identity comes from BpfAttributor; this /proc path
// remains useful on kernels or service configurations where eBPF is unavailable.
// ---------------------------------------------------------------------------
static bool proc_hex_ip(const char *hex, bool v6, std::string &out) {
    char ip[INET6_ADDRSTRLEN] = "";
    if (v6) {
        unsigned words[4];
        if (sscanf(hex, "%8x%8x%8x%8x", &words[0], &words[1], &words[2], &words[3]) != 4)
            return false;
        struct in6_addr address;
        memcpy(&address, words, sizeof(address));
        if (!inet_ntop(AF_INET6, &address, ip, sizeof(ip))) return false;
    } else {
        unsigned word = 0;
        if (sscanf(hex, "%x", &word) != 1) return false;
        struct in_addr address;
        address.s_addr = word;
        if (!inet_ntop(AF_INET, &address, ip, sizeof(ip))) return false;
    }
    out = ip;
    return true;
}

static unsigned long find_inode(const std::string &local_ip, uint16_t local_port,
                                const std::string &dst_ip,
                                uint16_t dst_port, bool v6, uint8_t protocol,
                                uint32_t expected_uid) {
    const char *path = protocol == IPPROTO_UDP
        ? (v6 ? "/proc/net/udp6" : "/proc/net/udp")
        : (v6 ? "/proc/net/tcp6" : "/proc/net/tcp");
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[512];
    if (!fgets(line, sizeof(line), f)) { fclose(f); return 0; }  // header
    unsigned long exact = 0, wildcard = 0;
    bool exact_ambiguous = false, wildcard_ambiguous = false;
    while (fgets(line, sizeof(line), f)) {
        char lhex[64], rhex[64];
        unsigned lport, rport, st, socket_uid; unsigned long inode = 0;
        if (sscanf(line, "%*d: %63[0-9A-Fa-f]:%x %63[0-9A-Fa-f]:%x %x %*x:%*x %*x:%*x %*x %u %*d %lu",
                   lhex, &lport, rhex, &rport, &st, &socket_uid, &inode) < 7) continue;
        if (lport != local_port ||
            (expected_uid != UINT32_MAX && socket_uid != expected_uid)) continue;
        std::string lip, rip;
        if (!proc_hex_ip(lhex, v6, lip) || !proc_hex_ip(rhex, v6, rip)) continue;
        if (local_ip == lip && rport == dst_port && dst_ip == rip) {
            if (exact && exact != inode) exact_ambiguous = true;
            else exact = inode;
            continue;
        }
        // An unconnected UDP socket is listed with wildcard local/remote
        // endpoints even though the emitted packet has concrete addresses.
        // A UID plus source port normally identifies it; require one unique
        // inode so SO_REUSEPORT or namespace ambiguity still fails closed.
        const bool local_wildcard = lip == (v6 ? "::" : "0.0.0.0");
        const bool remote_wildcard = rport == 0 && rip == (v6 ? "::" : "0.0.0.0");
        if (protocol == IPPROTO_UDP && expected_uid != UINT32_MAX &&
            (local_ip == lip || local_wildcard) && remote_wildcard) {
            if (wildcard && wildcard != inode) wildcard_ambiguous = true;
            else wildcard = inode;
        }
    }
    fclose(f);
    if (exact) return exact_ambiguous ? 0 : exact;
    return wildcard_ambiguous ? 0 : wildcard;
}

static std::string read_proc_text(int pid, const char *leaf, bool nul_separated) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/%s", pid, leaf);
    FILE *f = fopen(path, "rb");
    if (!f) return "";
    std::string out;
    char buf[1024];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0 && out.size() < 8192) out.append(buf, n);
    fclose(f);
    if (nul_separated) {
        for (char &ch : out) if (ch == '\0') ch = ' ';
    }
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' '))
        out.pop_back();
    return out;
}

static bool populate_process(int pid, Conn &c, const char *source) {
    c.pid = pid;
    std::string comm = read_proc_text(pid, "comm");
    if (!comm.empty()) c.comm = comm;
    char path[64], exe[PATH_MAX + 1];
    snprintf(path, sizeof(path), "/proc/%d/exe", pid);
    ssize_t n = readlink(path, exe, PATH_MAX);
    if (n > 0) { exe[n] = 0; c.exe = exe; }
    c.cmdline = read_proc_text(pid, "cmdline", true);
    c.cgroup = read_proc_text(pid, "cgroup");
    c.attribution = source;
    return n > 0 || !comm.empty();
}

static bool process_matches_uid(int pid, uint32_t uid);

static bool bpf_candidate_resolution_safe(bool unresolved_recent,
                                          bool ignored_old_dead,
                                          size_t resolved_executables,
                                          bool have_fresh_resolved) {
    const bool safely_ignored_old_dead = ignored_old_dead &&
        !unresolved_recent && resolved_executables == 1 && have_fresh_resolved;
    return !unresolved_recent && resolved_executables == 1 &&
           (!ignored_old_dead || safely_ignored_old_dead);
}

static std::string bpf_lookup_diagnostic(
        const BpfLookupDiagnostics &lookup,
        const std::vector<BpfProcessIdentity> &identities,
        uint32_t uid, uint64_t now_ns) {
    std::string detail =
        "exact_checked=" + std::to_string(lookup.exact_checked ? 1 : 0) +
        " exact_hit=" + std::to_string(lookup.exact_hit ? 1 : 0) +
        " coarse_hit=" + std::to_string(lookup.coarse_hit ? 1 : 0) +
        " candidate_scan=" + std::to_string(lookup.candidate_scan ? 1 : 0) +
        " port_checked=" + std::to_string(lookup.port_checked ? 1 : 0) +
        " port_matches=" + std::to_string(lookup.port_matches) +
        " udp_entry_port_checked=" +
            std::to_string(lookup.udp_entry_port_checked ? 1 : 0) +
        " udp_entry_port_hit=" +
            std::to_string(lookup.udp_entry_port_hit ? 1 : 0) +
        " udp_entry_candidate_scan=" +
            std::to_string(lookup.udp_entry_candidate_scan ? 1 : 0) +
        " udp_entry_port_matches=" +
            std::to_string(lookup.udp_entry_port_matches) +
        " candidates=" + std::to_string(identities.size());
    size_t emitted = 0;
    for (const BpfProcessIdentity &identity : identities) {
        if (emitted++ >= 8 || detail.size() >= 900) break;
        const bool timestamp_valid = identity.observed_ns &&
            identity.observed_ns <= now_ns;
        const uint64_t age_ms = timestamp_valid
            ? (now_ns - identity.observed_ns) / 1000000ULL : UINT64_MAX;
        const bool live = process_matches_uid(static_cast<int>(identity.tgid), uid);
        const bool epoch = identity.tgid &&
            exec_epoch_matches(identity.tgid, identity.exec_epoch);
        detail += " candidate=" + std::to_string(identity.tgid) +
            ",source=" + (identity.observation_source.empty() ? "unknown" :
                           identity.observation_source) +
            ",age_ms=" + (age_ms == UINT64_MAX ? "unknown" :
                           std::to_string(std::min<uint64_t>(age_ms, 2592000000ULL))) +
            ",live=" + std::to_string(live ? 1 : 0) +
            ",epoch=" + std::to_string(epoch ? 1 : 0) +
            ",connected=" + std::to_string(identity.connected_observation ? 1 : 0);
    }
    if (detail.size() > 1024) detail.resize(1024);
    return detail;
}

static bool bpf_to_proc(const ParsedTransportPacket &packet, Conn &c,
                        bool emit_diagnostic, uint32_t attempt,
                        bool final_attempt) {
    if (!g_bpf->active() || c.uid == UINT32_MAX) return false;
    std::vector<BpfProcessIdentity> identities;
    BpfLookupDiagnostics lookup_diagnostics;
    const bool have_candidates =
        g_bpf->lookup_candidates(packet, c.uid, identities, &lookup_diagnostics);

    std::vector<Conn> resolved;
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const uint64_t now = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
                         static_cast<uint64_t>(ts.tv_nsec);
    if (!have_candidates) {
        c.attribution_diagnostic = bpf_lookup_diagnostic(
            lookup_diagnostics, identities, c.uid, now);
        if (emit_diagnostic)
            diagnostic_note("attribution-no-candidate", "bpf-lookup", 0, ENOENT,
                            0, 0, 0, 0, c.revalidation, c.attribution,
                            c.attribution_diagnostic);
        return false;
    }
    constexpr uint64_t SHORT_OBSERVATION_NS = 3000000000ULL;
    auto short_fresh = [&](const BpfProcessIdentity &identity) {
        return identity.observed_ns && identity.observed_ns <= now &&
               now - identity.observed_ns <= SHORT_OBSERVATION_NS;
    };
    bool unresolved_recent = false;
    bool ignored_old_dead = false;
    bool have_fresh_resolved = false;
    for (const BpfProcessIdentity &identity : identities) {
        if (identity.uid != c.uid || !identity.tgid) {
            unresolved_recent = true;
            continue;
        }
        const bool fresh = short_fresh(identity);
        Conn candidate = c;
        candidate.pid = static_cast<int>(identity.tgid);
        if (!identity.comm.empty()) candidate.comm = identity.comm;
        // execve() retains the PID. Verify the connect-time generation on both
        // sides of the /proc reads so an exec race cannot substitute a
        // different executable identity.
        if (!exec_epoch_matches(identity.tgid, identity.exec_epoch)) {
            unresolved_recent = true;
            continue;
        }
        if (!process_matches_uid(candidate.pid, c.uid)) {
            // Durable connected-UDP records can outlive their process for up
            // to 30 days. They must not veto a fresh, uniquely resolved sender,
            // but a just-exited sender remains ambiguous and fails closed.
            if (fresh) unresolved_recent = true;
            else ignored_old_dead = true;
            continue;
        }
        if (!populate_process(candidate.pid, candidate, "ebpf") ||
            candidate.exe == "?") {
            unresolved_recent = true;
            continue;
        }
        if (!exec_epoch_matches(identity.tgid, identity.exec_epoch) ||
            !bind_exec_identity(candidate, identity) ||
            !exec_epoch_matches(identity.tgid, identity.exec_epoch)) {
            unresolved_recent = true;
            continue;
        }
        bool duplicate = false;
        for (const Conn &known : resolved)
            if (known.exe == candidate.exe) { duplicate = true; break; }
        if (!duplicate) resolved.push_back(std::move(candidate));
        if (fresh) have_fresh_resolved = true;
    }
    const bool safely_ignored_old_dead = ignored_old_dead &&
        !unresolved_recent && resolved.size() == 1 && have_fresh_resolved;
    if (!bpf_candidate_resolution_safe(unresolved_recent, ignored_old_dead,
                                       resolved.size(), have_fresh_resolved)) {
        c.attribution_diagnostic = bpf_lookup_diagnostic(
            lookup_diagnostics, identities, c.uid, now);
        if (emit_diagnostic) {
            fprintf(stderr,
                    "sentinel-daemon: attribution-candidates unresolved proto=%s "
                    "src=%s:%u dst=%s:%u uid=%u candidates=%zu resolved_exes=%zu "
                    "attempt=%u final=%s\n",
                    c.proto.c_str(), packet.src_ip.c_str(), packet.src_port,
                    packet.dst_ip.c_str(), packet.dst_port, c.uid,
                    identities.size(), resolved.size(), attempt,
                    final_attempt ? "yes" : "no");
            for (const BpfProcessIdentity &identity : identities)
                fprintf(stderr,
                        "sentinel-daemon: attribution-candidate tgid=%u pid=%u "
                        "uid=%u comm=%s live=%s source=%s age_ms=%llu epoch=%s\n",
                        identity.tgid, identity.pid, identity.uid,
                        identity.comm.c_str(),
                        process_matches_uid(static_cast<int>(identity.tgid), c.uid)
                            ? "yes" : "no",
                        identity.observation_source.empty() ? "unknown" :
                            identity.observation_source.c_str(),
                        static_cast<unsigned long long>(
                            identity.observed_ns && identity.observed_ns <= now
                                ? std::min<uint64_t>((now - identity.observed_ns) /
                                                     1000000ULL, 2592000000ULL)
                                : 2592000000ULL),
                        exec_epoch_matches(identity.tgid, identity.exec_epoch)
                            ? "yes" : "no");
            std::string diagnostic = c.attribution_diagnostic +
                " attempt=" + std::to_string(attempt) +
                " final=" + std::to_string(final_attempt ? 1 : 0);
            if (diagnostic.size() > 1024) diagnostic.resize(1024);
            diagnostic_note("attribution-candidates-unresolved",
                            "bpf-candidate-resolution", -1, ESTALE,
                            0, 0, 0, 0, c.revalidation, c.attribution,
                            diagnostic);
        }
        return false; // different executables remain ambiguous; use exact /proc tuple
    }
    std::string successful_diagnostic =
        "candidates=" + std::to_string(identities.size()) + " sources=";
    for (size_t index = 0; index < identities.size() && index < 8; ++index) {
        if (index) successful_diagnostic += ',';
        successful_diagnostic += identities[index].observation_source.empty()
            ? "unknown" : identities[index].observation_source;
    }
    c = std::move(resolved.front());
    c.attribution_diagnostic = std::move(successful_diagnostic);
    c.attribution = safely_ignored_old_dead || identities.size() == 1
        ? "ebpf" : "ebpf-same-exe";
    return true;
}

// The destination-level eBPF key can legitimately contain several same-UID
// senders (Discord and another QUIC client commonly share a CDN endpoint).
// When the exact /proc socket tuple resolves one of them, retain the strong
// connect-time identity only if that precise TGID's exec generation still
// matches. This composes the two partial signals without trusting /proc alone.
static const BpfProcessIdentity *matching_bpf_proc_owner(
        const std::vector<BpfProcessIdentity> &identities, const Conn &c) {
    for (const BpfProcessIdentity &identity : identities) {
        if (identity.uid == c.uid && c.pid > 0 &&
            identity.tgid == static_cast<uint32_t>(c.pid))
            return &identity;
    }
    return nullptr;
}

static bool bpf_confirms_proc_owner(const ParsedTransportPacket &packet,
                                    Conn &c) {
    if (!g_bpf->active() || c.uid == UINT32_MAX || c.pid <= 0) return false;
    std::vector<BpfProcessIdentity> identities;
    if (!g_bpf->lookup_candidates(packet, c.uid, identities)) return false;
    const BpfProcessIdentity *identity = matching_bpf_proc_owner(identities, c);
    if (!identity || !exec_epoch_matches(identity->tgid, identity->exec_epoch))
        return false;
    Conn confirmed = c;
    if (!populate_process(c.pid, confirmed, "ebpf-proc") ||
        !exec_epoch_matches(identity->tgid, identity->exec_epoch) ||
        !bind_exec_identity(confirmed, *identity) ||
        !exec_epoch_matches(identity->tgid, identity->exec_epoch))
        return false;
    c = std::move(confirmed);
    return true;
}

static bool process_matches_uid(int pid, uint32_t uid) {
    if (uid == UINT32_MAX) return true;
    const std::string status = read_proc_text(pid, "status");
    const size_t at = status.find("Uid:");
    if (at == std::string::npos) return false;
    char *end = nullptr;
    errno = 0;
    const unsigned long real_uid = strtoul(status.c_str() + at + 4, &end, 10);
    return !errno && end != status.c_str() + at + 4 && real_uid == uid;
}

static bool process_has_socket_inode(int pid, unsigned long inode) {
    if (pid <= 0 || !inode) return false;
    char want[64], fdpath[64];
    snprintf(want, sizeof(want), "socket:[%lu]", inode);
    snprintf(fdpath, sizeof(fdpath), "/proc/%d/fd", pid);
    DIR *fd = opendir(fdpath);
    if (!fd) return false;
    bool found = false;
    struct dirent *fe;
    while ((fe = readdir(fd))) {
        if (!isdigit(static_cast<unsigned char>(fe->d_name[0]))) continue;
        char *end = nullptr;
        errno = 0;
        const unsigned long descriptor = strtoul(fe->d_name, &end, 10);
        if (errno || !end || *end || descriptor > INT_MAX) continue;
        char link[96], target[128];
        snprintf(link, sizeof(link), "/proc/%d/fd/%lu", pid, descriptor);
        const ssize_t n = readlink(link, target, sizeof(target) - 1);
        if (n <= 0) continue;
        target[n] = '\0';
        if (strcmp(target, want) == 0) {
            found = true;
            break;
        }
    }
    closedir(fd);
    return found;
}

static bool inode_to_proc(unsigned long inode, Conn &c) {
    if (!inode) return false;
    DIR *proc = opendir("/proc");
    if (!proc) return false;
    struct dirent *de;
    bool hit = false;
    Conn resolved = c;
    while ((de = readdir(proc))) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        int pid = atoi(de->d_name);
        if (!process_matches_uid(pid, c.uid)) continue;
        if (!process_has_socket_inode(pid, inode)) continue;
        Conn candidate = c;
        if (!populate_process(pid, candidate, "proc") || candidate.exe == "?")
            continue;
        if (!hit) {
            resolved = std::move(candidate);
            hit = true;
        } else if (candidate.exe != resolved.exe) {
            // One inherited/shared socket held by different executables cannot
            // safely be assigned to whichever /proc entry happened to appear first.
            closedir(proc);
            return false;
        }
    }
    closedir(proc);
    if (hit) c = std::move(resolved);
    return hit;
}

// A destination-changing UDP socket can emit a large relay-discovery burst.
// The cgroup sendmsg observation is destination-specific, so later packets in
// the same burst may reach NFQUEUE after their short-lived map entries have
// been displaced or made ambiguous. Retain strong evidence by local transport
// endpoint; it remains usable only while the same PID lifetime, executable
// inode, UID, and BPF exec generation remain current. Reusing a port in another
// process or after exec therefore fails closed without scanning /proc on the
// NFQUEUE fast path.
static std::string observed_socket_key(const Conn &c) {
    if (c.uid == UINT32_MAX || c.src_ip.empty() || !c.src_port) return "";
    return c.proto + "\n" + std::to_string(c.uid) + "\n" + c.src_ip + "\n" +
           std::to_string(c.src_port);
}

static void remember_observed_socket(const Conn &c) {
    const std::string key = observed_socket_key(c);
    if (key.empty() || !c.exec_identity_bound || !c.exec_epoch_bound ||
        !process_identity_still_current(c))
        return;
    if (g_observed_sockets.size() >= MAX_OBSERVED_SOCKETS &&
        g_observed_sockets.find(key) == g_observed_sockets.end())
        return;
    ObservedSocketIdentity saved;
    saved.pid = c.pid;
    saved.uid = c.uid;
    saved.proc_starttime = c.proc_starttime;
    saved.exe_dev = c.exe_dev;
    saved.exe_ino = c.exe_ino;
    saved.exec_epoch = c.exec_epoch;
    saved.exe = c.exe;
    g_observed_sockets[key] = std::move(saved);
}

static bool promote_observed_socket(Conn &c) {
    const std::string key = observed_socket_key(c);
    if (key.empty()) return false;
    const auto found = g_observed_sockets.find(key);
    if (found == g_observed_sockets.end()) return false;
    const ObservedSocketIdentity &saved = found->second;
    const bool matches = saved.pid == c.pid && saved.uid == c.uid &&
        saved.exe == c.exe && saved.proc_starttime == c.proc_starttime &&
        saved.exe_dev == c.exe_dev && saved.exe_ino == c.exe_ino &&
        process_identity_still_current(c) &&
        exec_epoch_matches(static_cast<uint32_t>(saved.pid), saved.exec_epoch);
    if (!matches) {
        g_observed_sockets.erase(found);
        return false;
    }
    c.exec_epoch = saved.exec_epoch;
    c.exec_epoch_bound = true;
    c.attribution = "ebpf-socket";
    return process_identity_still_current(c);
}

// During a daemon upgrade, nftables remains fail-closed while the old daemon
// exits and the replacement starts. Snapshot sockets that are already open at
// that handoff, but only for process images that exactly match an existing
// digest-pinned allow. This lets long-lived destination-changing UDP sockets
// (notably Electron/WebRTC) survive the restart without treating arbitrary
// post-connect /proc attribution as connect-time evidence.
static void snapshot_handoff_sockets() {
    g_handoff_sockets.clear();
    std::unordered_map<std::string, std::vector<const Rule *>> allows;
    for (const Rule &rule : g_rules)
        if (rule.allow && valid_sha256(rule.sha))
            allows[rule.exe].push_back(&rule);
    if (allows.empty() || g_owner_uid == (uid_t)-1) return;

    std::map<std::pair<dev_t, ino_t>, std::string> digest_cache;
    DIR *proc = opendir("/proc");
    if (!proc) return;
    size_t captured = 0;
    struct dirent *de;
    while (captured < MAX_HANDOFF_SOCKETS && (de = readdir(proc))) {
        if (!isdigit(static_cast<unsigned char>(de->d_name[0]))) continue;
        const int pid = atoi(de->d_name);
        if (pid <= 0 || !process_matches_uid(pid, static_cast<uint32_t>(g_owner_uid)))
            continue;
        Conn identity;
        identity.uid = static_cast<uint32_t>(g_owner_uid);
        if (!populate_process(pid, identity, "proc") || identity.exe == "?" ||
            allows.find(identity.exe) == allows.end() ||
            !bind_proc_identity(identity))
            continue;

        (void)retain_verified_process_image(identity);
        const auto image_key = std::make_pair(identity.exe_dev, identity.exe_ino);
        std::string digest;
        const auto cached = digest_cache.find(image_key);
        if (cached != digest_cache.end()) digest = cached->second;
        else {
            digest = verified_process_hex(identity);
            digest_cache.emplace(image_key, digest);
        }
        const Rule *matched_allow = nullptr;
        for (const Rule *candidate : allows[identity.exe]) {
            const sentinel_rule_identity::Pin pin =
                effective_rule_identity(*candidate);
            if (pin.type == sentinel_rule_identity::Type::FsVeritySha256) {
                if (fsverity_rule_matches_image(*candidate, identity)) {
                    matched_allow = candidate;
                    break;
                }
            } else if (valid_sha256(digest) && candidate->sha == digest) {
                matched_allow = candidate;
                break;
            }
        }
        if (!matched_allow) continue;

        char fdpath[64];
        snprintf(fdpath, sizeof(fdpath), "/proc/%d/fd", pid);
        DIR *fds = opendir(fdpath);
        if (!fds) continue;
        std::vector<unsigned long> inodes;
        struct dirent *fe;
        while (captured + inodes.size() < MAX_HANDOFF_SOCKETS &&
               (fe = readdir(fds))) {
            if (!isdigit(static_cast<unsigned char>(fe->d_name[0]))) continue;
            char *fd_end = nullptr;
            errno = 0;
            const unsigned long descriptor = strtoul(fe->d_name, &fd_end, 10);
            if (errno || !fd_end || *fd_end || descriptor > INT_MAX) continue;
            char link[96], target[128];
            snprintf(link, sizeof(link), "/proc/%d/fd/%lu", pid, descriptor);
            const ssize_t n = readlink(link, target, sizeof(target) - 1);
            if (n <= 0) continue;
            target[n] = '\0';
            unsigned long inode = 0;
            char tail = '\0';
            if (sscanf(target, "socket:[%lu]%c", &inode, &tail) == 1 && inode)
                inodes.push_back(inode);
        }
        closedir(fds);
        if (!process_identity_still_current(identity)) continue;
        HandoffSocketIdentity saved;
        saved.pid = pid;
        saved.uid = identity.uid;
        saved.proc_starttime = identity.proc_starttime;
        saved.exe_dev = identity.exe_dev;
        saved.exe_ino = identity.exe_ino;
        saved.exe = identity.exe;
        saved.allow_sha = matched_allow->sha;
        saved.policy_generation = g_policy_generation.load();
        for (unsigned long inode : inodes) {
            g_handoff_sockets[inode].push_back(saved);
            ++captured;
        }
    }
    closedir(proc);
    fprintf(stderr, "sentinel-daemon: captured %zu pre-restart socket identities\n",
            captured);
}

static bool promote_handoff_socket(unsigned long inode, Conn &c) {
    const auto found = g_handoff_sockets.find(inode);
    if (found == g_handoff_sockets.end() || !process_identity_still_current(c))
        return false;
    for (const HandoffSocketIdentity &saved : found->second) {
        if (saved.pid == c.pid && saved.uid == c.uid && saved.exe == c.exe &&
            saved.proc_starttime == c.proc_starttime &&
            saved.exe_dev == c.exe_dev && saved.exe_ino == c.exe_ino &&
            saved.policy_generation == g_policy_generation.load() &&
            valid_sha256(saved.allow_sha)) {
            c.attribution = "proc-handoff";
            c.handoff_allow_sha = saved.allow_sha;
            c.handoff_policy_generation = saved.policy_generation;
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// GUI socket helpers
// ---------------------------------------------------------------------------
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static std::string audit_executable(const std::string &path) {
    if (g_audit_exe_privacy == AuditFieldPrivacy::Omit) return "";
    if (g_audit_exe_privacy == AuditFieldPrivacy::Full) return path;
    const size_t slash = path.find_last_of('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

static void audit_write(const std::string &event,
                        const std::vector<sentinel_audit::Field> &fields,
                        bool rate_limited = true) {
    if (!g_audit.active()) return;
    if (!g_audit.write(event, fields, rate_limited) && !g_audit_error_reported) {
        g_audit_error_reported = true;
        fprintf(stderr, "sentinel-daemon: audit log write failed; firewall remains active\n");
    }
}

static sentinel_provenance::TaskSnapshot provenance_connection_snapshot(
        const Conn &c, bool &present) {
    sentinel_provenance::TaskSnapshot snapshot;
    const uint32_t tgid = c.exec_tgid ? c.exec_tgid
                                     : (c.pid > 0 ? static_cast<uint32_t>(c.pid) : 0);
    const sentinel_provenance::TaskKey key{tgid, c.proc_starttime,
                                           c.exec_epoch};
    present = tgid && c.proc_starttime && c.exec_epoch &&
        g_provenance_model.snapshot(key, snapshot);
    if (!present && g_bpf && g_bpf->provenance_active() &&
        exec_epoch_matches(tgid, c.exec_epoch) &&
        process_starttime(static_cast<int>(tgid)) == c.proc_starttime) {
        bool complete = false;
        const std::vector<sentinel_provenance::MappingObservation> mappings =
            provenance_current_mappings(tgid, complete);
        struct timespec observed{};
        clock_gettime(CLOCK_MONOTONIC, &observed);
        const uint64_t observed_ns =
            static_cast<uint64_t>(observed.tv_sec) * 1000000000ULL +
            static_cast<uint64_t>(observed.tv_nsec);
        (void)g_provenance_model.reconcile(key, mappings, complete, observed_ns);
        present = g_provenance_model.snapshot(key, snapshot);
    }
    return snapshot;
}

static void audit_connection(const char *event, const Conn &c, const char *reason,
                             const char *verdict = "", uint32_t ask_id = 0,
                             const std::string &hash = "",
                             const std::string &rule_id = "") {
    const uint32_t mark = connection_mark(c.exe);
    const sentinel_fsverity::Measurement *verity = connection_fsverity(c);
    const Rule *matched_rule = nullptr;
    if (!rule_id.empty()) {
        const auto found = std::find_if(g_rules.begin(), g_rules.end(),
            [&](const Rule &rule) { return rule.id == rule_id; });
        if (found != g_rules.end()) matched_rule = &*found;
    }
    const sentinel_rule_identity::Pin matched_identity = matched_rule
        ? effective_rule_identity(*matched_rule)
        : sentinel_rule_identity::Pin{};
    const sentinel_kernel_policy::State kernel_state = kernel_policy_state();
    bool provenance_present = false;
    const sentinel_provenance::TaskSnapshot provenance =
        provenance_connection_snapshot(c, provenance_present);
    audit_write(event, {
        {"verdict", verdict}, {"reason", reason ? reason : ""},
        {"policy_generation", g_policy_generation.load()
             ? std::to_string(g_policy_generation.load()) : ""},
        {"requested_policy_generation", g_policy_generation.load()
             ? std::to_string(g_policy_generation.load()) : ""},
        {"active_kernel_policy_generation", kernel_state.active_generation
             ? std::to_string(kernel_state.active_generation) : ""},
        {"active_nft_policy_generation", g_nft_active_policy_generation.load()
             ? std::to_string(g_nft_active_policy_generation.load()) : ""},
        {"kernel_policy_status",
             sentinel_kernel_policy::status_name(kernel_state.status)},
        {"kernel_policy_detail", kernel_state.detail},
        {"ask_id", ask_id ? std::to_string(ask_id) : ""},
        {"mark_id", mark ? std::to_string(mark) : ""},
        {"rule_id", rule_id},
        {"rule_identity_type", matched_rule
             ? sentinel_rule_identity::name(matched_identity.type) : ""},
        {"rule_identity_digest", matched_rule ? matched_identity.digest : ""},
        {"executable", audit_executable(c.exe)},
        {"exe_sha256", hash},
        {"fsverity_status", verity ? sentinel_fsverity::state_name(verity->state)
                                    : "unavailable"},
        {"fsverity_algorithm", verity ? verity->algorithm : ""},
        {"fsverity_digest", verity ? verity->digest : ""},
        {"fsverity_errno", verity && verity->error_number
             ? std::to_string(verity->error_number) : ""},
        {"fsverity_filesystem_magic", verity
             ? std::to_string(verity->filesystem_magic) : ""},
        {"protocol", c.proto},
        {"destination", g_audit_destination ? c.dst_ip : ""},
        {"destination_port", g_audit_destination ? std::to_string(c.dst_port) : ""},
        {"source_port", g_audit_destination ? std::to_string(c.src_port) : ""},
        {"uid", c.uid == UINT32_MAX ? "" : std::to_string(c.uid)},
        {"pid", c.pid < 0 ? "" : std::to_string(c.pid)},
        {"attribution", c.attribution},
        {"attribution_diagnostic", c.attribution_diagnostic},
        {"provenance_epoch", provenance_present
             ? std::to_string(provenance.code_epoch) : ""},
        {"provenance_confidence", provenance_present
             ? sentinel_provenance::Model::confidence_name(provenance.confidence)
             : "unobserved"},
        {"provenance_classification", provenance_present
             ? sentinel_provenance::Model::classification_name(
                   provenance.classification) : "unobserved"},
        {"provenance_classification_explanation", provenance_present
             ? sentinel_provenance::Model::classification_explanation(
                   provenance.classification) : ""},
        {"provenance_mapping_count", provenance_present
             ? std::to_string(provenance.mapping_count) : ""},
        {"provenance_mapping_overflow", provenance_present
             ? (provenance.mapping_overflow ? "true" : "false") : ""}
    });
}

static std::string provenance_status_value(std::string value) {
    for (char &ch : value)
        if (ch == '\n' || ch == '\r' || ch == '\t' || ch == '=') ch = '_';
    return value;
}

static std::string provenance_status_report() {
    const sentinel_provenance::Counters &counters =
        g_provenance_model.counters();
    const sentinel_provenance::KernelTransportStats transport = g_bpf
        ? g_bpf->provenance_transport_stats()
        : sentinel_provenance::KernelTransportStats{};
    const sentinel_provenance::LatencySummary latency =
        g_provenance_model.latency_summary();
    struct rusage usage{};
    (void)getrusage(RUSAGE_SELF, &usage);
    struct timespec process_cpu{};
    (void)clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &process_cpu);
    const uint64_t process_cpu_ms =
        static_cast<uint64_t>(process_cpu.tv_sec) * 1000ULL +
        static_cast<uint64_t>(process_cpu.tv_nsec) / 1000000ULL;
    std::ostringstream report;
    report << "provenance_classification_schema=1\n"
           << "provenance_enforcement=audit-only\n"
           << "provenance_transport_status="
           << provenance_status_value(g_bpf ? g_bpf->provenance_status()
                                            : "unavailable") << '\n'
           << "provenance_supported_hooks="
           << "exec-token,bounded-lifecycle-prune,mmap-exec,mprotect-exec,munmap,ptrace,process-vm-write" << '\n'
           << "provenance_live_tasks=" << g_provenance_model.live_tasks() << '\n'
           << "provenance_approved_plugin_status="
           << provenance_status_value(g_provenance_approved_plugin_status) << '\n'
           << "provenance_task_high_water=" << g_provenance_model.high_water() << '\n'
           << "provenance_live_mappings=" << g_provenance_model.live_mappings() << '\n'
           << "provenance_mapping_high_water="
           << g_provenance_model.mapping_high_water() << '\n'
           << "provenance_queue_occupancy_bytes="
           << transport.queue_occupancy_bytes << '\n'
           << "provenance_queue_high_water_bytes="
           << transport.queue_high_water_bytes << '\n'
           << "provenance_events_emitted=" << transport.emitted << '\n'
           << "provenance_events_consumed=" << transport.consumed << '\n'
           << "provenance_events_total=" << counters.total << '\n'
           << "provenance_events_duplicate=" << counters.duplicates << '\n'
           << "provenance_events_reordered=" << counters.reordered << '\n'
           << "provenance_events_dropped=" << counters.dropped << '\n'
           << "provenance_events_invalid=" << counters.invalid << '\n'
           << "provenance_pruned_tasks=" << counters.pruned_tasks << '\n'
           << "provenance_prune_checked_last="
           << g_provenance_prune_checked_last << '\n'
           << "provenance_prune_removed_last="
           << g_provenance_prune_removed_last << '\n'
           << "provenance_prune_candidates="
           << g_provenance_prune_candidates << '\n'
           << "provenance_last_prune="
           << provenance_status_value(g_provenance_last_prune) << '\n'
           << "provenance_uncertain_tasks="
           << g_provenance_model.uncertain_tasks() << '\n'
           << "provenance_class_stable_verified_tasks="
           << g_provenance_model.classified_tasks(
                  sentinel_provenance::Classification::StableVerified) << '\n'
           << "provenance_class_changed_code_tasks="
           << g_provenance_model.classified_tasks(
                  sentinel_provenance::Classification::ChangedCode) << '\n'
           << "provenance_class_writable_executable_tasks="
           << g_provenance_model.classified_tasks(
                  sentinel_provenance::Classification::WritableExecutable) << '\n'
           << "provenance_class_memfd_executable_tasks="
           << g_provenance_model.classified_tasks(
                  sentinel_provenance::Classification::MemfdExecutable) << '\n'
           << "provenance_class_deleted_executable_tasks="
           << g_provenance_model.classified_tasks(
                  sentinel_provenance::Classification::DeletedExecutable) << '\n'
           << "provenance_class_approved_plugin_tasks="
           << g_provenance_model.classified_tasks(
                  sentinel_provenance::Classification::ApprovedPlugin) << '\n'
           << "provenance_class_jit_activity_tasks="
           << g_provenance_model.classified_tasks(
                  sentinel_provenance::Classification::JitActivity) << '\n'
           << "provenance_class_unsupported_tasks="
           << g_provenance_model.classified_tasks(
                  sentinel_provenance::Classification::Unsupported) << '\n'
           << "provenance_class_unresolved_tasks="
           << g_provenance_model.classified_tasks(
                  sentinel_provenance::Classification::Unresolved) << '\n'
           << "provenance_class_uncertain_tasks="
           << g_provenance_model.classified_tasks(
                  sentinel_provenance::Classification::Uncertain) << '\n'
           << "provenance_classification_observations_stable_verified="
           << g_provenance_model.classification_observations(
                  sentinel_provenance::Classification::StableVerified) << '\n'
           << "provenance_classification_observations_changed_code="
           << g_provenance_model.classification_observations(
                  sentinel_provenance::Classification::ChangedCode) << '\n'
           << "provenance_classification_observations_writable_executable="
           << g_provenance_model.classification_observations(
                  sentinel_provenance::Classification::WritableExecutable) << '\n'
           << "provenance_classification_observations_memfd_executable="
           << g_provenance_model.classification_observations(
                  sentinel_provenance::Classification::MemfdExecutable) << '\n'
           << "provenance_classification_observations_deleted_executable="
           << g_provenance_model.classification_observations(
                  sentinel_provenance::Classification::DeletedExecutable) << '\n'
           << "provenance_classification_observations_approved_plugin="
           << g_provenance_model.classification_observations(
                  sentinel_provenance::Classification::ApprovedPlugin) << '\n'
           << "provenance_classification_observations_jit_activity="
           << g_provenance_model.classification_observations(
                  sentinel_provenance::Classification::JitActivity) << '\n'
           << "provenance_classification_observations_unsupported="
           << g_provenance_model.classification_observations(
                  sentinel_provenance::Classification::Unsupported) << '\n'
           << "provenance_classification_observations_unresolved="
           << g_provenance_model.classification_observations(
                  sentinel_provenance::Classification::Unresolved) << '\n'
           << "provenance_classification_observations_uncertain="
           << g_provenance_model.classification_observations(
                  sentinel_provenance::Classification::Uncertain) << '\n'
           << "provenance_latency_samples=" << latency.samples << '\n'
           << "provenance_latency_p50_us=" << latency.p50_us << '\n'
           << "provenance_latency_p95_us=" << latency.p95_us << '\n'
           << "provenance_latency_p99_us=" << latency.p99_us << '\n'
           << "provenance_latency_max_us=" << latency.max_us << '\n'
           << "provenance_daemon_cpu_ms=" << process_cpu_ms << '\n'
           << "provenance_daemon_peak_rss_kib="
           << static_cast<uint64_t>(std::max<long>(0, usage.ru_maxrss)) << '\n'
           << "provenance_last_reconciliation="
           << provenance_status_value(g_provenance_model.last_reconciliation())
           << '\n';
    return report.str();
}

static void persist_provenance_status(bool force = false) {
    const long now = now_ms();
    if (!force && g_provenance_status_written_ms >= 0 &&
        now - g_provenance_status_written_ms < 1000)
        return;
    std::string error;
    if (!atomic_policy_write(SENTINEL_PROVENANCE_STATUS,
                             provenance_status_report(),
                             "provenance-status", error)) {
        if (force)
            fprintf(stderr, "sentinel-daemon: provenance status unavailable (%s)\n",
                    error.c_str());
        return;
    }
    g_provenance_status_written_ms = now;
}

static void prune_provenance_tasks() {
    if (!g_bpf || !g_bpf->provenance_active()) return;
    const long now = now_ms();
    if (g_provenance_next_prune_ms >= 0 && now < g_provenance_next_prune_ms)
        return;
    g_provenance_next_prune_ms = now + PROVENANCE_PRUNE_INTERVAL_MS;
    struct timespec observed{};
    clock_gettime(CLOCK_MONOTONIC, &observed);
    const uint64_t observed_ns =
        static_cast<uint64_t>(observed.tv_sec) * 1000000000ULL +
        static_cast<uint64_t>(observed.tv_nsec);
    const sentinel_provenance::PruneResult result = g_provenance_model.prune(
        PROVENANCE_PRUNE_BATCH, observed_ns,
        [](const sentinel_provenance::TaskKey &key) {
            if (process_starttime(static_cast<int>(key.tgid)) !=
                key.proc_starttime)
                return false;
            uint64_t current_exec_token = 0;
            return g_bpf->current_exec_epoch(key.tgid, current_exec_token) &&
                   current_exec_token == key.exec_token;
        });
    g_provenance_prune_checked_last = result.checked;
    g_provenance_prune_removed_last = result.removed;
    g_provenance_prune_candidates = result.candidates;
    g_provenance_last_prune =
        "checked-" + std::to_string(result.checked) +
        "-removed-" + std::to_string(result.removed) +
        "-candidates-" + std::to_string(result.candidates);
}

static void drain_provenance_telemetry() {
    if (!g_bpf || !g_bpf->provenance_active()) return;
    std::vector<sentinel_provenance::KernelEvent> events;
    events.reserve(1024);
    (void)g_bpf->drain_provenance_events(events, 1024);
    struct timespec consumed{};
    clock_gettime(CLOCK_MONOTONIC, &consumed);
    const uint64_t consumed_ns =
        static_cast<uint64_t>(consumed.tv_sec) * 1000000000ULL +
        static_cast<uint64_t>(consumed.tv_nsec);
    const sentinel_provenance::KernelTransportStats transport =
        g_bpf->provenance_transport_stats();
    g_provenance_model.report_dropped(transport.dropped);

    // A burst often contains many mapping transitions for the same process.
    // Resolve all requested addresses from one bounded /proc maps snapshot per
    // TGID instead of reopening and rescanning it for every event.
    std::unordered_map<uint32_t, std::vector<uint64_t>> mapping_requests;
    for (const sentinel_provenance::KernelEvent &raw : events) {
        const auto kind = static_cast<sentinel_provenance::EventKind>(raw.kind);
        if ((kind == sentinel_provenance::EventKind::Mmap ||
             kind == sentinel_provenance::EventKind::Mprotect) && raw.tgid &&
            raw.address)
            mapping_requests[raw.tgid].push_back(raw.address);
    }
    std::unordered_map<uint32_t,
        std::unordered_map<uint64_t, sentinel_provenance::FileIdentity>>
        mapping_cache;
    for (auto &request : mapping_requests)
        mapping_cache.emplace(request.first,
            provenance_mapping_identities(request.first,
                                          std::move(request.second)));

    for (const sentinel_provenance::KernelEvent &raw : events) {
        const sentinel_provenance::EventKind kind =
            static_cast<sentinel_provenance::EventKind>(raw.kind);
        sentinel_provenance::ResolvedEvent resolved;
        resolved.event = raw;
        // Every event in this vector was dequeued before resolution began.
        // Recording the shared dequeue time keeps drain latency separate from
        // userspace classification work later in this batch.
        resolved.consumed_ns = consumed_ns;
        resolved.subject_tgid = raw.tgid;
        if (kind == sentinel_provenance::EventKind::Ptrace)
            resolved.subject_tgid = process_tgid(static_cast<int>(raw.argument1));
        else if (kind == sentinel_provenance::EventKind::ProcessVmWrite)
            resolved.subject_tgid = process_tgid(static_cast<int>(raw.argument0));
        resolved.proc_starttime = process_starttime(
            static_cast<int>(resolved.subject_tgid));
        resolved.process_alive = resolved.subject_tgid && resolved.proc_starttime;
        if (resolved.process_alive &&
            g_bpf->current_exec_epoch(resolved.subject_tgid,
                                      resolved.current_exec_token)) {
            // External mutation events carry the actor token from the kernel;
            // bind them to the independently resolved target lifetime.
            resolved.event.exec_token = resolved.current_exec_token;
        }
        if (kind == sentinel_provenance::EventKind::Mmap ||
            kind == sentinel_provenance::EventKind::Mprotect) {
            resolved.mapping.kind =
                sentinel_provenance::MappingKind::Unresolved;
            const auto process = mapping_cache.find(resolved.subject_tgid);
            if (process != mapping_cache.end()) {
                const auto mapping = process->second.find(
                    resolved.event.address);
                if (mapping != process->second.end())
                    resolved.mapping = mapping->second;
            }
        } else
            resolved.mapping.kind = sentinel_provenance::MappingKind::None;
        const bool changed = g_provenance_model.ingest(resolved);
        sentinel_provenance::TaskSnapshot snapshot;
        const bool snapshotted = resolved.subject_tgid &&
            g_provenance_model.snapshot({resolved.subject_tgid,
                                         resolved.proc_starttime,
                                         resolved.current_exec_token}, snapshot);
        if (changed) audit_write("provenance_epoch", {
            {"kind", sentinel_provenance::Model::kind_name(kind)},
            {"actor_tgid", std::to_string(raw.tgid)},
            {"subject_tgid", std::to_string(resolved.subject_tgid)},
            {"code_epoch", snapshotted ? std::to_string(snapshot.code_epoch) : ""},
            {"confidence", snapshotted
                ? sentinel_provenance::Model::confidence_name(snapshot.confidence)
                : "unobserved"},
            {"classification", snapshotted
                ? sentinel_provenance::Model::classification_name(
                      snapshot.classification) : "unobserved"},
            {"classification_explanation", snapshotted
                ? sentinel_provenance::Model::classification_explanation(
                      snapshot.classification) : ""},
            {"mapping_kind", sentinel_provenance::Model::mapping_name(
                resolved.mapping.kind)},
            {"mapping_device", resolved.mapping.device
                ? std::to_string(resolved.mapping.device) : ""},
            {"mapping_inode", resolved.mapping.inode
                ? std::to_string(resolved.mapping.inode) : ""},
            {"mapping_executable", resolved.mapping.executable ? "true" : "false"},
            {"mapping_writable", resolved.mapping.writable ? "true" : "false"},
            {"mapping_verified", resolved.mapping.verified ? "true" : "false"},
            {"mapping_administrator_approved",
                resolved.mapping.administrator_approved ? "true" : "false"},
            {"latency_us", resolved.consumed_ns >= raw.observed_ns
                ? std::to_string((resolved.consumed_ns - raw.observed_ns + 999) /
                                 1000ULL) : ""},
            {"syscall_flags", std::to_string(raw.flags)}
        });
    }
    prune_provenance_tasks();
    persist_provenance_status();
}

static void audit_lifecycle(const char *event, const char *reason,
                            bool rate_limited = false) {
    const sentinel_kernel_policy::State kernel_state = kernel_policy_state();
    audit_write(event, {{"reason", reason ? reason : ""},
                        {"version", SENTINEL_VERSION},
                        {"policy_generation", g_policy_generation.load()
                             ? std::to_string(g_policy_generation.load()) : ""},
                        {"requested_policy_generation", g_policy_generation.load()
                             ? std::to_string(g_policy_generation.load()) : ""},
                        {"active_kernel_policy_generation",
                             kernel_state.active_generation
                                 ? std::to_string(kernel_state.active_generation)
                                 : ""},
                        {"active_nft_policy_generation",
                             g_nft_active_policy_generation.load()
                                 ? std::to_string(
                                       g_nft_active_policy_generation.load())
                                 : ""},
                        {"kernel_policy_status",
                             sentinel_kernel_policy::status_name(
                                 kernel_state.status)},
                        {"kernel_policy_detail", kernel_state.detail}},
                rate_limited);
    if (!rate_limited) g_audit.flush();
}

static void audit_rule_change(const char *operation, const Rule &rule, bool success,
                              const std::string &reason = "") {
    const uint32_t mark = connection_mark(rule.exe);
    const sentinel_fsverity::Measurement verity = rule_fsverity(rule);
    const sentinel_rule_identity::Pin identity = effective_rule_identity(rule);
    const sentinel_kernel_policy::State kernel_state = kernel_policy_state();
    audit_write("rule_change", {
        {"operation", operation}, {"result", success ? "success" : "failure"},
        {"policy_generation", g_policy_generation.load()
             ? std::to_string(g_policy_generation.load()) : ""},
        {"requested_policy_generation", g_policy_generation.load()
             ? std::to_string(g_policy_generation.load()) : ""},
        {"active_kernel_policy_generation", kernel_state.active_generation
             ? std::to_string(kernel_state.active_generation) : ""},
        {"active_nft_policy_generation", g_nft_active_policy_generation.load()
             ? std::to_string(g_nft_active_policy_generation.load()) : ""},
        {"kernel_policy_status",
             sentinel_kernel_policy::status_name(kernel_state.status)},
        {"kernel_policy_detail", kernel_state.detail},
        {"reason", reason}, {"rule_id", rule.id},
        {"rule_identity_type", sentinel_rule_identity::name(identity.type)},
        {"rule_identity_digest", identity.digest},
        {"mark_id", mark ? std::to_string(mark) : ""},
        {"verdict", strcmp(operation, "delete") == 0 ? "" :
             (rule.allow ? "allow" : "deny")},
        {"executable", audit_executable(rule.exe)},
        {"exe_sha256", identity.type == sentinel_rule_identity::Type::Sha256
             ? rule.sha : ""},
        {"fsverity_status", sentinel_fsverity::state_name(verity.state)},
        {"fsverity_algorithm", verity.algorithm},
        {"fsverity_digest", verity.digest},
        {"fsverity_errno", verity.error_number
             ? std::to_string(verity.error_number) : ""},
        {"fsverity_filesystem_magic",
             std::to_string(verity.filesystem_magic)},
        {"protocol", rule.proto},
        {"destination", g_audit_destination ? rule.dst_ip : ""},
        {"destination_port", g_audit_destination ?
             std::to_string(rule.dst_port) : ""}
    }, false);
    g_audit.flush();
}

static void diagnostic_note(const char *kind, const char *stage,
                            int result, int error_number,
                            uint64_t received, uint64_t required,
                            uint32_t flags, uint32_t packet_id,
                            bool revalidation,
                            const std::string &attribution,
                            const std::string &detail) {
    sentinel_diag::Event event;
    event.kind = kind ? kind : "unknown";
    event.stage = stage ? stage : "unknown";
    event.result = result;
    event.error_number = error_number;
    event.received_bytes = received;
    event.required_bytes = required;
    event.flags = flags;
    event.packet_id = packet_id;
    event.revalidation = revalidation;
    event.attribution = attribution;
    event.detail = detail;
    g_runtime_diagnostics.note(std::move(event));
}

static std::string nfq_counter_snapshot() {
    return "datagrams=" + std::to_string(g_nfq_counters.datagrams) +
        " handled=" + std::to_string(g_nfq_counters.handled) +
        " truncated=" + std::to_string(g_nfq_counters.truncated) +
        " receive_failures=" + std::to_string(g_nfq_counters.receive_failures) +
        " parse_failures=" + std::to_string(g_nfq_counters.parse_failures) +
        " verdict_failures=" + std::to_string(g_nfq_counters.verdict_failures) +
        " poll_failures=" + std::to_string(g_nfq_counters.poll_failures) +
        " stale_verdicts=" + std::to_string(g_nfq_counters.stale_verdicts) +
        " kernel_errors=" + std::to_string(g_nfq_counters.kernel_errors) +
        " acknowledgements=" + std::to_string(g_nfq_counters.acknowledgements);
}

static std::string nfq_kernel_snapshot() {
    const int fd = open("/proc/net/netfilter/nfnetlink_queue",
                        O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return "unavailable errno=" + std::to_string(errno);
    char buffer[4096];
    const ssize_t used = read(fd, buffer, sizeof(buffer) - 1);
    const int saved = errno;
    close(fd);
    if (used < 0) return "unavailable errno=" + std::to_string(saved);
    std::string result(buffer, static_cast<size_t>(used));
    for (char &ch : result) {
        const unsigned char uch = static_cast<unsigned char>(ch);
        if (!isdigit(uch) && ch != ' ' && ch != '\t' && ch != '\n' && ch != '-')
            ch = '?';
    }
    return result;
}

static void set_enforcement_failure(const char *failure_class,
                                    int result, int error_number,
                                    const char *stage,
                                    uint64_t received = 0,
                                    uint64_t required = 0,
                                    uint32_t flags = 0) {
    if (g_enforcement_failure_class.empty()) {
        g_enforcement_failure_class = failure_class ? failure_class : "unknown";
        g_enforcement_failure_result = result;
        g_enforcement_failure_errno = error_number;
    }
    diagnostic_note(failure_class, stage, result, error_number,
                    received, required, flags,
                    g_nfq_callback_failure.packet_id,
                    g_nfq_callback_failure.revalidation,
                    g_nfq_callback_failure.attribution);
}

static void persist_enforcement_diagnostic(int qfd) {
    int socket_error = 0;
    socklen_t socket_error_len = sizeof(socket_error);
    if (qfd < 0 || getsockopt(qfd, SOL_SOCKET, SO_ERROR,
                             &socket_error, &socket_error_len) != 0)
        socket_error = errno ? errno : ENOTSOCK;
    diagnostic_note("queue-snapshot", "shutdown", socket_error ? -1 : 0,
                    socket_error, 0, 0, 0, 0, false, "",
                    "socket_so_error=" + std::to_string(socket_error));
    std::string error;
    const bool persisted = g_runtime_diagnostics.persist(
        SENTINEL_DIAGNOSTIC_LOG,
        g_enforcement_failure_class.empty() ? "unknown-enforcement-failure" :
                                              g_enforcement_failure_class,
        g_enforcement_failure_result, g_enforcement_failure_errno,
        nfq_kernel_snapshot(), nfq_counter_snapshot(), error);
    audit_write("enforcement_diagnostic", {
        {"failure_class", g_enforcement_failure_class},
        {"result", std::to_string(g_enforcement_failure_result)},
        {"errno", std::to_string(g_enforcement_failure_errno)},
        {"phase", g_runtime_diagnostics.phase()},
        {"handoff_id", g_runtime_diagnostics.handoff_id()},
        {"counters", nfq_counter_snapshot()},
        {"report", persisted ? "persisted" : "unavailable"}
    }, false);
    g_audit.flush();
    if (!persisted)
        fprintf(stderr, "sentinel-daemon: diagnostic persistence failed: %s\n",
                error.c_str());
}

static void persist_startup_diagnostic(const char *failure_class,
                                       const char *stage,
                                       int error_number, int qfd = -1) {
    set_enforcement_failure(failure_class, -1,
                            error_number ? error_number : EIO, stage);
    persist_enforcement_diagnostic(qfd);
}
#endif

static void drop_client(const char *pending_reason) {
    const int old = g_client_fd;
    g_client_fd = -1;
    if (old >= 0) close(old);
    g_rx.clear();
    g_tx.clear();
    g_tx_bytes = 0;
#ifndef SENTINEL_MONITOR_BUILD
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
    if (old >= 0) audit_lifecycle("controller_disconnected", pending_reason, true);
#endif
    resolve_all_pending(pending_reason);
#else
    (void)pending_reason;
    g_exec_resolution_pending.clear();
#endif
}

static void flush_client_output() {
    while (g_client_fd >= 0 && !g_tx.empty()) {
        OutFrame &frame = g_tx.front();
        const ssize_t written = write(g_client_fd, frame.data.data() + frame.offset,
                                      frame.data.size() - frame.offset);
        if (written > 0) {
            frame.offset += static_cast<size_t>(written);
            g_tx_bytes -= static_cast<size_t>(written);
            if (frame.offset == frame.data.size()) g_tx.pop_front();
            continue;
        }
        if (written < 0 && errno == EINTR) continue;
        if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        drop_client("gui-write-failed-default");
        return;
    }
}

// Queue complete immutable frames and write only while the nonblocking socket
// accepts data. A slow controller is disconnected before it can stall NFQUEUE.
static void send_line(int fd, const std::string &s) {
    if (fd < 0 || fd != g_client_fd) return;
    std::string line = s;
    line += '\n';
    if (line.size() > MAX_CLIENT_TX || g_tx_bytes > MAX_CLIENT_TX - line.size()) {
        fprintf(stderr, "sentinel-daemon: controller output queue exceeded limit\n");
        drop_client("gui-output-overflow-default");
        return;
    }
    g_tx_bytes += line.size();
    g_tx.push_back({std::move(line), 0});
    flush_client_output();
}

static std::string wire_field(std::string value) {
    for (char &ch : value)
        if (ch == '\t' || ch == '\n' || ch == '\r') ch = ' ';
    return value;
}

static void emit_event(bool allow, const Conn &c, const char *reason,
                       uint32_t ask_id = 0, const std::string &hash = "",
                       const std::string &rule_id = "") {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
    audit_connection("decision", c, reason, allow ? "allow" : "deny", ask_id,
                     hash, rule_id);
#else
    (void)hash;
    (void)rule_id;
#endif
    send_line(g_client_fd, "EVENT\t" + std::string(allow ? "allow" : "deny") + "\t" +
        wire_field(c.exe) + "\t" + c.dst_ip + "\t" + std::to_string(c.dst_port) +
        "\t" + reason + "\t" + std::to_string(ask_id));
}

static void note_callback_failure(const char *kind, const char *stage,
                                  int result, int error_number,
                                  uint32_t packet_id = 0,
                                  bool revalidation = false,
                                  const std::string &attribution = "") {
    g_nfq_callback_failure.kind = kind ? kind : "callback-failure";
    g_nfq_callback_failure.stage = stage ? stage : "callback";
    g_nfq_callback_failure.result = result;
    g_nfq_callback_failure.error_number = error_number;
    g_nfq_callback_failure.packet_id = packet_id;
    g_nfq_callback_failure.revalidation = revalidation;
    g_nfq_callback_failure.attribution = attribution;
    diagnostic_note(kind, stage, result, error_number, 0, 0, 0,
                    packet_id, revalidation, attribution);
}

static int record_verdict_delivery(int result, bool allow,
                                   const Conn &conn, uint32_t packet_id) {
    if (result < 0) {
        const int saved = errno;
        ++g_nfq_counters.verdict_failures;
        note_callback_failure(allow ? "allow-verdict-delivery" :
                                      "deny-verdict-delivery",
                              "nfq-set-verdict", result, saved, packet_id,
                              conn.revalidation, conn.attribution);
        errno = saved;
    }
    return result;
}

static int apply_verdict(struct nfq_q_handle *qh, uint32_t pkt_id,
                         const Conn &conn, bool allow,
                         bool *effective_allow = nullptr) {
    if (effective_allow) *effective_allow = false;
    if (!allow) {
        const int result = conn.revalidation
            ? nfq_set_verdict2(qh, pkt_id, NF_ACCEPT,
                               SENTINEL_REJECTED_MARK, 0, nullptr)
            : nfq_set_verdict(qh, pkt_id, NF_DROP, 0, nullptr);
        const int verdict_errno = result < 0 ? errno : 0;
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        if (result < 0)
            audit_connection("verdict_delivery_failure", conn,
                             "netfilter-rejected-deny", "deny");
#endif
        if (result < 0) errno = verdict_errno;
        return record_verdict_delivery(result, false, conn, pkt_id);
    }
    // Close the final hash-to-verdict window for connect-bound identities.
    if (conn.exec_identity_bound && !process_identity_still_current(conn) &&
        (!conn.verified_image ||
         !valid_sha256(conn.verified_image->sha256))) {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        audit_connection("enforcement_override", conn,
                         "process-identity-changed", "deny");
#endif
        const int result = nfq_set_verdict(qh, pkt_id, NF_DROP, 0, nullptr);
        return record_verdict_delivery(result, false, conn, pkt_id);
    }
    uint32_t mark = 0;
    const auto found = g_path_marks.find(conn.exe);
    if (found != g_path_marks.end()) mark = found->second;
    if (!mark || !g_durable_marks.count(mark) ||
        (g_policy_installed && !g_kernel_issued_marks.count(mark))) {
        fprintf(stderr, "sentinel-daemon: refusing allow without an active issued mark\n");
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        audit_connection("enforcement_override", conn,
                         "mark-not-active", "deny");
#endif
        const int result = nfq_set_verdict(qh, pkt_id, NF_DROP, 0, nullptr);
        return record_verdict_delivery(result, false, conn, pkt_id);
    }
    // nftables copies this reserved packet-mark namespace into ct mark after
    // NFQUEUE, making the executable identity available on established packets.
    const int result = nfq_set_verdict2(qh, pkt_id, NF_ACCEPT, mark, 0, nullptr);
    const int verdict_errno = result < 0 ? errno : 0;
    if (effective_allow && result >= 0) *effective_allow = true;
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
    if (result < 0)
        audit_connection("verdict_delivery_failure", conn,
                         "netfilter-rejected-allow", "allow");
#endif
    if (result < 0) errno = verdict_errno;
    return record_verdict_delivery(result, true, conn, pkt_id);
}

// Push one line into the Posture page's live "Changes" feed. Shared by the
// scan-diff path (no detail) and the two continuous watchers below (with
// detail) — see the PALERT description in sentinel_proto.h.
#ifndef SENTINEL_FIREWALL_BUILD
static void send_alert(int sev, const std::string &cat, const std::string &title,
                        const std::string &detail = "") {
    std::string line = "PALERT\t" + std::to_string(sev) + "\t" +
                        sentinel_b64::encode(cat) + "\t" +
                        sentinel_b64::encode(title) + "\t" +
                        sentinel_b64::encode(detail) + "\t" +
                        std::to_string(static_cast<long long>(time(nullptr)));
    g_alert_history.push_back(line);
    if (g_alert_history.size() > MAX_ALERT_HISTORY) g_alert_history.pop_front();
    send_line(g_client_fd, line);
}
#endif

static void send_rule_result(uint32_t ask_id, bool ok, const std::string &detail) {
    send_line(g_client_fd, "RULERESULT\t" + std::to_string(ask_id) + "\t" +
                           (ok ? "ok\t" : "error\t") +
                           sentinel_b64::encode(detail));
}

static bool send_rule_snapshot() {
    std::vector<std::string> lines;
    lines.reserve(g_rules.size());
    size_t bytes = 0;
    for (const Rule &rule : g_rules) {
        const sentinel_fsverity::Measurement verity = rule_fsverity(rule);
        const sentinel_rule_identity::Pin pin = effective_rule_identity(rule);
        std::string line = "RULE\t" + rule.id + "\t" +
            (rule.allow ? "allow" : "deny") + "\t" +
            (rule.sha.empty() ? "-" : rule.sha) + "\t" + rule.proto + "\t" +
            rule.dst_ip + "\t" + std::to_string(rule.dst_port) + "\t" +
            sentinel_b64::encode(rule.exe) + "\t" +
            sentinel_fsverity::state_name(verity.state) + "\t" +
            (verity.algorithm.empty() ? "-" : verity.algorithm) + "\t" +
            (verity.digest.empty() ? "-" : verity.digest) + "\t" +
            sentinel_rule_identity::name(pin.type) + "\t" +
            (pin.digest.empty() ? "-" : pin.digest);
        if (line.size() > static_cast<size_t>(PATH_MAX) * 2 + 300 ||
            bytes > MAX_RULE_SNAPSHOT_BYTES - line.size()) {
            send_rule_result(0, false, "Rule snapshot exceeds protocol bounds.");
            return false;
        }
        bytes += line.size() + 1;
        lines.push_back(std::move(line));
    }
    send_line(g_client_fd, "RULESBEGIN\t" + std::to_string(lines.size()) + "\t" +
                           std::to_string(bytes) + "\t" +
                           std::to_string(g_policy_generation.load()));
    for (const std::string &line : lines) send_line(g_client_fd, line);
    send_line(g_client_fd, "RULESEND");
    return g_client_fd >= 0;
}

static long now_ms() {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static Rule prompt_rule(const Conn &conn, bool allow,
                        VerdictPersistence persistence) {
    Rule rule;
    rule.allow = allow;
    rule.exe = conn.exe;
    // Permanent denies and explicitly global allows keep the Rule defaults:
    // every protocol, destination, and port for this executable.
    if (allow && persistence == VerdictPersistence::Scoped) {
        rule.proto = conn.proto;
        rule.dst_ip = conn.dst_ip;
        rule.dst_port = conn.dst_port;
    }
    return rule;
}

static bool allow_rule_covers(const Rule &existing, const Rule &requested) {
    if (!existing.allow || existing.exe != requested.exe ||
        !valid_sha256(existing.sha) ||
        effective_rule_identity(existing).type !=
            effective_rule_identity(requested).type)
        return false;
    if (requested.proto == "*") return existing.proto == "*";
    return existing.proto == "*" ||
           (existing.proto == requested.proto &&
            existing.dst_ip == requested.dst_ip &&
            existing.dst_port == requested.dst_port);
}

static bool pending_image_matches_allow(const Rule &rule, const Pending &pending,
                                        std::string &sha) {
    const sentinel_rule_identity::Pin pin = effective_rule_identity(rule);
    if (pin.type == sentinel_rule_identity::Type::FsVeritySha256) {
        if (pending.verified_exe_fd < 0) return false;
        struct stat st{};
        if (fstat(pending.verified_exe_fd, &st) != 0) return false;
        const sentinel_fsverity::Measurement measured =
            sentinel_fsverity::measure_fd(pending.verified_exe_fd);
        return sentinel_rule_identity::matches(
            pin, std::string(), &measured, static_cast<uint64_t>(st.st_dev),
            static_cast<uint64_t>(st.st_ino));
    }
    sha = verified_open_image_hex(pending.verified_exe_fd, pending.conn);
    if (!valid_sha256(sha)) sha = retained_process_image_hex(pending.conn);
    return sha == pin.digest &&
        (process_identity_still_current(pending.conn) ||
         valid_sha256(retained_process_image_hex(pending.conn)));
}

// A burst can put several dialogs on screen before the first one is answered.
// Once a permanent decision is saved, settle the matching backlog immediately:
// strongly verified copies may use the new allow; weaker copies are denied and
// retried under the saved policy instead of repeatedly asking the user.
static void settle_matching_pending(const Rule &rule) {
    std::vector<uint32_t> ids;
    for (const auto &entry : g_pending)
        if (rule_matches(rule, entry.second.conn)) ids.push_back(entry.first);
    for (uint32_t id : ids) {
        auto it = g_pending.find(id);
        if (it == g_pending.end()) continue;
        Pending pending = it->second;
        g_pending.erase(it);
        bool allow = false;
        std::string hash;
        if (rule.allow) allow = pending_image_matches_allow(rule, pending, hash);
        bool effective_allow = false;
        apply_verdict(g_qh, pending.pkt_id, pending.conn, allow,
                      &effective_allow);
        allow = effective_allow;
        if (pending.verified_exe_fd >= 0) close(pending.verified_exe_fd);
        emit_event(allow, pending.conn,
                   allow ? "coalesced-permanent-rule" : "coalesced-retry-default",
                   id, hash, rule.id);
    }
}

static bool configure_allow_identity(
        Rule &rule, sentinel_rule_identity::Type requested,
        int verified_fd, const Conn &conn, bool &captured_image,
        std::string &error) {
    captured_image = false;
    if (requested == sentinel_rule_identity::Type::FsVeritySha256) {
        if (verified_fd < 0) {
            error = "fs-verity enforcement requires a retained executable image";
            return false;
        }
        struct stat st{};
        if (fstat(verified_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            error = "could not identify the retained fs-verity executable";
            return false;
        }
        const sentinel_fsverity::Measurement measured =
            sentinel_fsverity::measure_fd(verified_fd);
        if (measured.state != sentinel_fsverity::State::Measured ||
            measured.algorithm != "sha256" ||
            !sentinel_rule_identity::lower_sha256(measured.digest)) {
            error = "the executable is not protected by measurable SHA-256 fs-verity";
            return false;
        }
        rule.sha = measured.digest; // Sentinel <=1.9.4 rollback fails closed.
        rule.identity.type = requested;
        rule.identity.digest = measured.digest;
        rule.identity.device = static_cast<uint64_t>(st.st_dev);
        rule.identity.inode = static_cast<uint64_t>(st.st_ino);
        rule.fsverity = measured;
        rule.fsverity_observed = true;
        rule.fsverity_device = st.st_dev;
        rule.fsverity_inode = st.st_ino;
        captured_image = true;
        return true;
    }

    rule.sha = verified_open_image_hex(verified_fd, conn);
    if (!valid_sha256(rule.sha)) rule.sha = retained_process_image_hex(conn);
    captured_image = valid_sha256(rule.sha);
    if (!captured_image) rule.sha = permanent_allow_process_hex(conn);
    if (!valid_sha256(rule.sha)) {
        error = "executable identity was not strong enough to save a permanent rule";
        return false;
    }
    rule.identity.type = sentinel_rule_identity::Type::Sha256;
    rule.identity.digest = rule.sha;
    return true;
}

static void complete_prompt_finish(uint32_t ask_id, Pending p, bool allow,
                                   VerdictPersistence persistence,
                                   sentinel_rule_identity::Type identity_type,
                                   const char *reason) {
    // Mark persistence and live nftables activation have completed before an
    // allow reaches this point. Other rule durability work follows the kernel
    // verdict and cannot make the UI claim an allow the kernel did not accept.
    bool effective_allow = false;
    apply_verdict(g_qh, p.pkt_id, p.conn, allow, &effective_allow);
    if (allow && !effective_allow) {
        if (persistence != VerdictPersistence::Once)
            send_rule_result(ask_id, false,
                             "The connection was denied because its issued mark "
                             "was not active; no allow rule was saved.");
        if (p.verified_exe_fd >= 0) close(p.verified_exe_fd);
        emit_event(false, p.conn, "enforcement-override", ask_id);
        return;
    }

    std::string event_reason = reason;
    std::string event_hash;
    std::string event_rule_id;
    bool captured_allow_image = false;
    if (persistence != VerdictPersistence::Once && p.conn.exe != "?") {
        if (allow && !attribution_can_create_allow_rules(p.conn)) {
            diagnostic_note("prompt-rule-not-saved", "prompt-finish", 0,
                            EPERM, 0, 0, 0, p.pkt_id,
                            p.conn.revalidation, p.conn.attribution,
                            p.conn.attribution_diagnostic);
            send_rule_result(ask_id, false,
                             "Allowed this connection once, but post-connect "
                             "process attribution cannot create a permanent allow.");
            event_reason += "-rule-not-saved";
            if (p.verified_exe_fd >= 0) close(p.verified_exe_fd);
            emit_event(true, p.conn, event_reason.c_str(), ask_id);
            return;
        }
        Rule r = prompt_rule(p.conn, allow, persistence);
        std::string identity_error;
        const sentinel_rule_identity::Type requested_identity =
            allow && g_require_fsverity_allows
                ? sentinel_rule_identity::Type::FsVeritySha256
                : identity_type;
        bool identity_ready = true;
        if (allow) {
            identity_ready = configure_allow_identity(
                r, requested_identity, p.verified_exe_fd, p.conn,
                captured_allow_image, identity_error);
        } else {
            r.sha = verified_open_image_hex(p.verified_exe_fd, p.conn);
            if (!valid_sha256(r.sha)) r.sha = retained_process_image_hex(p.conn);
            if (valid_sha256(r.sha)) {
                r.identity.type = sentinel_rule_identity::Type::Sha256;
                r.identity.digest = r.sha;
            }
        }
        event_hash = r.sha;
        if (!identity_ready || !valid_sha256(r.sha)) {
            if (!allow) {
                send_rule_result(ask_id, false,
                                 "Denied this connection once, but its executable "
                                 "could not be verified well enough to save a "
                                 "permanent deny.");
                event_reason += "-rule-not-saved";
            } else if (requested_identity ==
                       sentinel_rule_identity::Type::FsVeritySha256) {
                send_rule_result(ask_id, false,
                    "Allowed this connection once, but no fs-verity rule was "
                    "saved: " + identity_error);
                event_reason += "-fsverity-rule-not-saved";
            } else {
                const Rule *existing = nullptr;
                for (const Rule &candidate : g_rules)
                    if (allow_rule_covers(candidate, r)) {
                        existing = &candidate;
                        break;
                    }
                if (existing) {
                    event_hash = existing->sha;
                    event_rule_id = existing->id;
                    send_rule_result(ask_id, true,
                                     "A matching permanent allow is already saved; "
                                     "the remaining queued prompts were cleared.");
                    settle_matching_pending(*existing);
                    event_reason += "-existing-rule";
                } else {
                    send_rule_result(ask_id, false,
                                     "Allowed this connection once, but its executable "
                                     "identity was not strong enough to save a permanent rule.");
                    event_reason += "-rule-not-saved";
                }
            }
        } else {
            std::string error;
            if ((allow ? store_verified_allow(r, p.conn,
                                              captured_allow_image, error)
                       : store_rule(r, error))) {
                event_rule_id = r.id;
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
                audit_rule_change("create", r, true);
#endif
                send_rule_result(ask_id, true, allow
                    ? (requested_identity ==
                               sentinel_rule_identity::Type::FsVeritySha256
                        ? "Permanent fs-verity allow saved."
                        : (persistence == VerdictPersistence::Global
                            ? "Global permanent allow saved (all protocols, destinations and ports)."
                            : "Destination-scoped permanent allow saved."))
                    : "Permanent deny saved; active connections revoked.");
                (void)send_rule_snapshot();
                settle_matching_pending(r);
            } else {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
                audit_rule_change("create", r, false, error);
#endif
                send_rule_result(ask_id, false,
                                 "Applied this verdict once, but could not save the rule: " +
                                 error);
                event_reason += "-rule-not-saved";
            }
        }
    }
    if (allow) (void)retained_process_image_hex(p.conn);
    if (p.verified_exe_fd >= 0) close(p.verified_exe_fd);
    emit_event(allow, p.conn, event_reason.c_str(), ask_id, event_hash, event_rule_id);
}

static void finish(uint32_t ask_id, bool allow, VerdictPersistence persistence,
                   sentinel_rule_identity::Type identity_type,
                   const char *reason) {
    auto it = g_pending.find(ask_id);
    if (it == g_pending.end()) return;
    Pending p = std::move(it->second);
    g_pending.erase(it);

#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
    if (allow) {
        DeferredMarkAction action;
        action.kind = DeferredMarkKind::PromptFinish;
        action.ask_id = ask_id;
        action.reason = reason;
        action.pending = std::move(p);
        action.persistence = persistence;
        action.identity_type = identity_type;
        std::string error;
        const MarkPreparation state =
            prepare_mark_async(action.pending.conn.exe, action, error);
        if (state == MarkPreparation::Deferred) return;
        if (state == MarkPreparation::Failed) {
            complete_deferred_mark_action(std::move(action), false, error);
            return;
        }
        complete_prompt_finish(ask_id, std::move(action.pending), true,
                               persistence, identity_type, reason);
        return;
    }
#endif
    complete_prompt_finish(ask_id, std::move(p), allow, persistence,
                           identity_type, reason);
}

#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static void complete_deferred_mark_action(DeferredMarkAction action,
                                          bool ready,
                                          const std::string &error) {
#ifdef SENTINEL_DAEMON_TESTING
    if (g_test_deferred_mark_completion) {
        g_test_deferred_mark_completion(action, ready, error);
        if (action.kind == DeferredMarkKind::PromptFinish &&
            action.pending.verified_exe_fd >= 0)
            close(action.pending.verified_exe_fd);
        return;
    }
#endif
    if (action.kind == DeferredMarkKind::PromptFinish) {
        if (ready) {
            complete_prompt_finish(action.ask_id, std::move(action.pending), true,
                                   action.persistence, action.identity_type,
                                   action.reason.c_str());
            return;
        }
        apply_verdict(g_qh, action.pending.pkt_id, action.pending.conn, false);
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        audit_connection("enforcement_override", action.pending.conn,
                         "mark-activation-failed", "deny", action.ask_id);
#endif
        if (action.persistence != VerdictPersistence::Once)
            send_rule_result(action.ask_id, false,
                             "The connection was denied because Sentinel could not "
                             "activate its issued mark; no allow rule was saved. " +
                             error);
        if (action.pending.verified_exe_fd >= 0)
            close(action.pending.verified_exe_fd);
        emit_event(false, action.pending.conn, "mark-activation-failed",
                   action.ask_id);
        return;
    }

    bool effective_allow = false;
    apply_verdict(g_qh, action.pkt_id, action.conn, ready, &effective_allow);
    if (!ready) {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        audit_connection("enforcement_override", action.conn,
                         "mark-activation-failed", "deny", action.ask_id);
#endif
        emit_event(false, action.conn, "mark-activation-failed", action.ask_id,
                   action.hash, action.rule_id);
        return;
    }
    emit_event(effective_allow, action.conn,
               effective_allow ? action.reason.c_str() : "enforcement-override",
               action.ask_id, action.hash, action.rule_id);
}
#endif

static void check_timeouts() {
    if (g_pending.empty()) return;
    long t = now_ms();
    std::vector<uint32_t> expired;
    for (auto &kv : g_pending)
        if (kv.second.deadline_ms <= t) expired.push_back(kv.first);
    for (uint32_t id : expired) {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        auto pending = g_pending.find(id);
        if (pending != g_pending.end())
            audit_connection("prompt_timeout", pending->second.conn,
                             "timeout-default", "deny", id);
#endif
        finish(id, SENTINEL_DEFAULT_NO_UI_ACCEPT, VerdictPersistence::Once,
               sentinel_rule_identity::Type::Sha256, "timeout-default");
    }
}

static void resolve_all_pending(const char *reason) {
    std::vector<uint32_t> ids;
    for (auto &kv : g_pending) ids.push_back(kv.first);
    for (uint32_t id : ids)
        finish(id, SENTINEL_DEFAULT_NO_UI_ACCEPT, VerdictPersistence::Once,
               sentinel_rule_identity::Type::Sha256, reason);
}

// ---------------------------------------------------------------------------
// Posture scanning
// ---------------------------------------------------------------------------
#ifndef SENTINEL_FIREWALL_BUILD

// Worker thread body: run the (potentially slow) scan, then publish the result.
static void posture_worker() {
    ScanOptions options;
    options.cancelled = [](gpointer) -> gboolean { return g_stop != 0; };
    options.command_timeout_ms = 30000;
    ScanReport *r = scan_run(nullptr, nullptr, &options);
    std::lock_guard<std::mutex> lk(g_scan_mtx);
    if (g_scan_ready) scan_report_free(g_scan_ready);  // drop an un-collected one
    g_scan_ready = r;
}

static void kick_scan_if_due(bool force) {
    if (g_scan_inflight.load()) return;
    long t = now_ms();
    if (!force && g_last_scan_ms >= 0 && (t - g_last_scan_ms) < g_scan_interval_ms)
        return;
    g_scan_inflight.store(true);
    if (g_scan_thread.joinable()) g_scan_thread.join();
    g_scan_thread = std::thread(posture_worker);
}

static std::string b64(const char *s) {
    constexpr size_t max_field = 64u << 10;
    const std::string value = s ? s : "";
    if (value.size() <= max_field) return sentinel_b64::encode(value);
    return sentinel_b64::encode(value.substr(0, max_field) + "\n…");
}

// Build the framed snapshot (PBEGIN .. PFINDING* .. PEND) for a report.
static std::string frame_snapshot(const ScanReport *r) {
    constexpr size_t max_snapshot = 1536u << 10;
    std::string out;
    char hdr[256];
    snprintf(hdr, sizeof(hdr), "PBEGIN\t%s\t%d\t%d\t%d\t%d\t%d\n",
             b64(r->scanned_at).c_str(), r->counts[0], r->counts[1],
             r->counts[2], r->counts[3], r->counts[4]);
    out += hdr;
    for (guint i = 0; i < r->items->len; i++) {
        const Finding *f = (const Finding *)g_ptr_array_index(r->items, i);
        std::string line = "PFINDING\t";
        line += std::to_string((int)f->severity); line += '\t';
        line += b64(f->category);    line += '\t';
        line += b64(f->title);       line += '\t';
        line += b64(f->detail);      line += '\t';
        line += b64(f->suggestion);  line += '\t';
        line += b64(f->fix_command); line += '\n';
        if (out.size() + line.size() + 6 > max_snapshot) {
            out += "PFINDING\t1\tU2Nhbm5lcg==\tU25hcHNob3QgdHJ1bmNhdGVk"
                   "\tVGhlIHdpcmUgc25hcHNob3QgZXhjZWVkZWQgMS41IE1pQi4="
                   "\tUmV2aWV3IHRoZSBsb2NhbCB0ZXh0IHJlcG9ydCBmb3IgdGhl"
                   "IGNvbXBsZXRlIGZpbmRpbmcgc2V0Lg==\t\n";
            break;
        }
        out += line;
    }
    out += "PEND\n";
    return out;
}

// Diff a freshly-finished report against the previous one and emit change
// alerts for newly-appeared or worsened problems (and "cleared" notes when a
// problem goes away). This is the heart of the real-time posture monitor.
static std::string bounded_detail(const std::string &detail) {
    constexpr size_t limit = 1200;
    if (detail.size() <= limit) return detail;
    return detail.substr(0, limit) + "\n…";
}

static void diff_and_emit_alerts(const ScanReport *r) {
    std::map<std::string, PreviousFinding> cur;
    for (guint i = 0; i < r->items->len; i++) {
        const Finding *f = (const Finding *)g_ptr_array_index(r->items, i);
        std::string key = std::string(f->category ? f->category : "") + "\x1f" +
                          std::string(f->title ? f->title : "");
        // Keep the most severe instance if a title repeats.
        auto it = cur.find(key);
        if (it == cur.end() || f->severity > it->second.severity) {
            cur[key] = {f->severity, f->detail ? f->detail : ""};
        } else if (it->second.severity == f->severity && f->detail && *f->detail) {
            if (!it->second.detail.empty()) it->second.detail += "\n";
            it->second.detail += f->detail;
        }
    }

    auto title_of = [](const std::string &key) {
        size_t p = key.find('\x1f');
        return p == std::string::npos ? key : key.substr(p + 1);
    };
    auto cat_of = [](const std::string &key) {
        size_t p = key.find('\x1f');
        return p == std::string::npos ? std::string() : key.substr(0, p);
    };
    auto alert = [&](int sev, const std::string &key, const std::string &detail = "") {
        send_alert(sev, cat_of(key), title_of(key), bounded_detail(detail));
    };

    if (g_have_prev) {
        // Alert on all newly observed problems, severity increases, and evidence
        // changes. Evidence changes are what reveal a second listening port or a
        // new SUID path while the human-facing summary title remains stable.
        for (auto &kv : cur) {
            auto p = g_prev_findings.find(kv.first);
            const bool isnew = p == g_prev_findings.end();
            const bool worse = !isnew && kv.second.severity > p->second.severity;
            const bool evidence_changed = !isnew && kv.second.severity > SEV_OK &&
                                          kv.second.detail != p->second.detail;
            if ((isnew && kv.second.severity > SEV_OK) || worse || evidence_changed) {
                std::string detail;
                if (evidence_changed) detail = "Observed evidence changed:\n" + kv.second.detail;
                else detail = kv.second.detail;
                alert(kv.second.severity, kv.first, detail);
            }
        }
        for (auto &kv : g_prev_findings) {
            if (kv.second.severity <= SEV_OK) continue;
            auto c = cur.find(kv.first);
            if (c == cur.end() || c->second.severity == SEV_OK)
                alert(SEV_OK, kv.first, "The previous finding is no longer present.");
        }
    }

    g_prev_findings = std::move(cur);
    g_have_prev = true;
}

// Called each main-loop tick: if a worker finished, frame + diff + send.
static void collect_finished_scan() {
    ScanReport *r = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_scan_mtx);
        if (g_scan_ready) { r = g_scan_ready; g_scan_ready = nullptr; }
    }
    if (!r) return;
    g_scan_inflight.store(false);
    g_last_scan_ms = now_ms();

    g_last_snapshot = frame_snapshot(r);   // cache for GUI (re)connects
    if (g_client_fd >= 0) {
        send_line(g_client_fd, g_last_snapshot.substr(0, g_last_snapshot.size() - 1));
        diff_and_emit_alerts(r);
    } else {
        // No GUI watching, but still track state so the first alert after a
        // (re)connect reflects real changes rather than a cold start.
        diff_and_emit_alerts(r);
    }
    scan_report_free(r);
}

// ---------------------------------------------------------------------------
// Live watcher 1: process-exec monitor (kernel proc connector)
//
// Unlike the posture scan (interval-polled), this is push-based: the kernel
// notifies us of exec() events with low latency via a NETLINK_CONNECTOR socket
// subscribed to the proc-event multicast group. Identity recovery is
// best-effort because the event carries a PID and /proc can race task exit. We
// flag execs from paths a legitimate install rarely runs from — /tmp,
// /dev/shm, /var/tmp — and execs of an already-unlinked (deleted) binary,
// both classic signs of a dropped or memory-resident payload rather than
// noise from normal package-manager activity.
// ---------------------------------------------------------------------------
static std::unordered_map<std::string, long> g_exec_cooldown;   // exe path -> last alert (ms)
static const long EXEC_COOLDOWN_MS = 10 * 60 * 1000L;            // don't re-alert the same path for 10 min
static const long EXEC_ACK_TIMEOUT_MS = 2000;

static const char *exec_watch_state_name(ExecWatchState state) {
    switch (state) {
        case ExecWatchState::Disabled: return "disabled";
        case ExecWatchState::Pending: return "subscription-pending";
        case ExecWatchState::Active: return "active";
        case ExecWatchState::Unsupported: return "unsupported";
        case ExecWatchState::Failed: return "failed";
        case ExecWatchState::LossDetected: return "loss-detected";
    }
    return "unknown";
}

static void set_exec_watch_state(ExecWatchState state, const char *detail) {
    if (g_exec_watch_state == state) return;
    g_exec_watch_state = state;
    fprintf(stderr, "sentinel-monitor: process-exec watch state=%s%s%s "
            "counters=messages:%llu,exec:%llu,acks:%llu,malformed:%llu,"
            "netlink-errors:%llu,overruns:%llu,receive-errors:%llu\n",
            exec_watch_state_name(state), detail && *detail ? " detail=" : "",
            detail && *detail ? detail : "",
            static_cast<unsigned long long>(g_exec_watch_counters.messages),
            static_cast<unsigned long long>(g_exec_watch_counters.exec_events),
            static_cast<unsigned long long>(g_exec_watch_counters.acknowledgements),
            static_cast<unsigned long long>(g_exec_watch_counters.malformed),
            static_cast<unsigned long long>(g_exec_watch_counters.netlink_errors),
            static_cast<unsigned long long>(g_exec_watch_counters.overruns),
            static_cast<unsigned long long>(g_exec_watch_counters.receive_errors));
}

static void note_exec_watch_malformed() {
    const uint64_t count = ++g_exec_watch_counters.malformed;
    if (count == 1 || (count & (count - 1)) == 0)
        fprintf(stderr,
                "sentinel-monitor: process-exec watch malformed-message count=%llu\n",
                static_cast<unsigned long long>(count));
}

static const char *proc_connector_kind_name(
        sentinel_proc_connector::Kind kind) {
    using Kind = sentinel_proc_connector::Kind;
    switch (kind) {
        case Kind::Ignore: return "ignore";
        case Kind::SubscriptionAck: return "ack";
        case Kind::Exec: return "exec";
        case Kind::Loss: return "loss";
        case Kind::NetlinkError: return "netlink-error";
        case Kind::Malformed: return "malformed";
    }
    return "unknown";
}

static void publish_exec_watch_counters() {
    const std::string status =
        "STATUS=Posture monitor ready; exec-watch=" +
        std::string(exec_watch_state_name(g_exec_watch_state)) +
        " messages=" + std::to_string(g_exec_watch_counters.messages) +
        " exec=" + std::to_string(g_exec_watch_counters.exec_events) +
        " resolved=" + std::to_string(g_exec_watch_counters.identity_resolved) +
        " missed=" + std::to_string(g_exec_watch_counters.identity_missed) +
        " delegated=" + std::to_string(g_exec_watch_counters.identity_delegated) +
        " suspicious=" + std::to_string(g_exec_watch_counters.suspicious_alerts) +
        " malformed=" + std::to_string(g_exec_watch_counters.malformed) +
        " overruns=" + std::to_string(g_exec_watch_counters.overruns);
    (void)notify_systemd(status.c_str());
    g_exec_watch_published_messages = g_exec_watch_counters.messages;
    g_exec_watch_published_identity_events =
        g_exec_watch_counters.identity_resolved +
        g_exec_watch_counters.identity_missed +
        g_exec_watch_counters.identity_delegated +
        g_exec_watch_counters.suspicious_alerts;
    g_exec_watch_last_status_ms = now_ms();
}

[[maybe_unused]] static void publish_exec_watch_counters_if_due() {
    const long now = now_ms();
    const uint64_t identity_events =
        g_exec_watch_counters.identity_resolved +
        g_exec_watch_counters.identity_missed +
        g_exec_watch_counters.identity_delegated +
        g_exec_watch_counters.suspicious_alerts;
    if ((g_exec_watch_counters.messages != g_exec_watch_published_messages ||
         identity_events != g_exec_watch_published_identity_events) &&
        (g_exec_watch_last_status_ms < 0 ||
         now - g_exec_watch_last_status_ms >= 1000))
        publish_exec_watch_counters();
}

static int init_exec_watch() {
    int fd = socket(PF_NETLINK, SOCK_DGRAM, NETLINK_CONNECTOR);
    if (fd < 0) {
        set_exec_watch_state(ExecWatchState::Unsupported, strerror(errno));
        return -1;
    }
    struct sockaddr_nl addr;
    memset(&addr, 0, sizeof(addr));
    addr.nl_family = AF_NETLINK;
    addr.nl_pid    = (uint32_t)getpid();
    addr.nl_groups = CN_IDX_PROC;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        set_exec_watch_state(ExecWatchState::Unsupported, strerror(errno));
        close(fd);
        return -1;
    }

    // cn_msg ends in a flexible array member, so it can't be embedded as a
    // non-last field of another struct (GCC rejects that outright). Build the
    // subscribe message — nlmsghdr + cn_msg + a trailing uint32_t op — as a
    // flat byte buffer instead, the usual idiom for this netlink message.
    size_t msg_len = sizeof(struct nlmsghdr) + sizeof(struct cn_msg) + sizeof(uint32_t);
    std::vector<unsigned char> sub(msg_len, 0);
    struct nlmsghdr *nlh = (struct nlmsghdr *)sub.data();
    nlh->nlmsg_len  = (uint32_t)msg_len;
    nlh->nlmsg_pid  = (uint32_t)getpid();
    nlh->nlmsg_type = NLMSG_DONE;
    struct cn_msg *cn = (struct cn_msg *)NLMSG_DATA(nlh);
    cn->id.idx = CN_IDX_PROC;
    cn->id.val = CN_VAL_PROC;
    cn->len    = sizeof(uint32_t);
    *(uint32_t *)cn->data = PROC_CN_MCAST_LISTEN;
    if (send(fd, sub.data(), msg_len, 0) < 0) {
        set_exec_watch_state(ExecWatchState::Failed, strerror(errno));
        close(fd);
        return -1;
    }
    g_exec_ack_deadline_ms = now_ms() + EXEC_ACK_TIMEOUT_MS;
    set_exec_watch_state(ExecWatchState::Pending, "waiting-for-kernel-ack");
    return fd;
}

// Paths a normal install almost never executes from directly.
static bool is_suspicious_exec_path(const std::string &exe) {
    if (exe.empty()) return false;
    if (exe.size() > 10 && exe.compare(exe.size() - 10, 10, " (deleted)") == 0)
        return true;   // running a binary already unlinked from disk
    static const char *bad_prefixes[] = {
        "/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/dev/mqueue/",
    };
    for (const char *pre : bad_prefixes)
        if (exe.compare(0, strlen(pre), pre) == 0) return true;
    return false;
}

static void note_exec_identity_miss(pid_t pid, int error_number) {
    const uint64_t misses = ++g_exec_watch_counters.identity_missed;
    const char *cause = "transient-resolution-race";
    if (error_number == ETIMEDOUT) cause = "resolution-timeout";
    else if (error_number == ESRCH) cause = "process-ended-or-changed";
    if (misses <= 8 || (misses & (misses - 1)) == 0)
        fprintf(stderr,
                "sentinel-monitor: process-exec identity-unavailable pid=%d cause=%s "
                "count=%llu\n",
                static_cast<int>(pid), cause,
                static_cast<unsigned long long>(misses));
}

static void handle_resolved_exec_event(pid_t pid, const std::string &exe_path) {
    char p[64];
    ++g_exec_watch_counters.identity_resolved;
    if (g_exec_watch_counters.identity_resolved <= 16)
        fprintf(stderr,
                "sentinel-monitor: process-exec current-image pid=%d path=%s\n",
                static_cast<int>(pid), exe_path.c_str());
    if (!is_suspicious_exec_path(exe_path)) return;
    ++g_exec_watch_counters.suspicious_alerts;
    fprintf(stderr,
            "sentinel-monitor: suspicious-exec current-image pid=%d path=%s "
            "relaying-alert\n",
            static_cast<int>(pid), exe_path.c_str());

    struct stat exe_st{};
    const bool have_identity = stat(exe_path.c_str(), &exe_st) == 0;
    const std::string cooldown_key = exe_path +
        (have_identity ? "#" + std::to_string(static_cast<uint64_t>(exe_st.st_dev)) +
                         ":" + std::to_string(static_cast<uint64_t>(exe_st.st_ino))
                       : "");
    long t = now_ms();
    for (auto old = g_exec_cooldown.begin(); old != g_exec_cooldown.end();) {
        if (t - old->second >= EXEC_COOLDOWN_MS) old = g_exec_cooldown.erase(old);
        else ++old;
    }
    auto it = g_exec_cooldown.find(cooldown_key);
    if (it != g_exec_cooldown.end() && (t - it->second) < EXEC_COOLDOWN_MS) return;
    if (g_exec_cooldown.size() >= 4096) {
        auto oldest = g_exec_cooldown.begin();
        for (auto candidate = g_exec_cooldown.begin();
             candidate != g_exec_cooldown.end(); ++candidate)
            if (candidate->second < oldest->second) oldest = candidate;
        g_exec_cooldown.erase(oldest);
    }
    g_exec_cooldown[cooldown_key] = t;

    std::string comm = "?", ppid = "?";
    snprintf(p, sizeof(p), "/proc/%d/comm", (int)pid);
    FILE *cf = fopen(p, "r");
    if (cf) { char buf[256]; if (fgets(buf, sizeof(buf), cf)) { buf[strcspn(buf, "\n")] = 0; comm = buf; } fclose(cf); }
    snprintf(p, sizeof(p), "/proc/%d/status", (int)pid);
    FILE *sf = fopen(p, "r");
    if (sf) {
        char line[256];
        while (fgets(line, sizeof(line), sf))
            if (strncmp(line, "PPid:", 5) == 0) { ppid = line + 5; ppid.erase(0, ppid.find_first_not_of(" \t"));
                                                   ppid.erase(ppid.find_last_not_of(" \t\n") + 1); break; }
        fclose(sf);
    }

    std::string base = exe_path;
    size_t slash = base.find_last_of('/');
    if (slash != std::string::npos) base = base.substr(slash + 1);
    std::string detail = "observation=post-exec-current-image  exe=" + exe_path +
                          "  pid=" + std::to_string((int)pid) +
                          "  ppid=" + ppid + "  comm=" + comm;
    send_alert(SEV_HIGH, "Process",
               "Suspicious current process image after EXEC: " + base, detail);
}

static bool exec_resolution_rate_available(long now) {
    while (!g_exec_resolution_requests.empty() &&
           now - g_exec_resolution_requests.front() >= EXEC_RESOLUTION_WINDOW_MS)
        g_exec_resolution_requests.pop_front();
    if (g_exec_resolution_requests.size() >= MAX_EXEC_RESOLUTION_RATE) return false;
    g_exec_resolution_requests.push_back(now);
    return true;
}

static bool queue_exec_resolution(pid_t pid, uint64_t observation_id) {
    if (pid <= 0 || g_client_fd < 0) return false;
    const long now = now_ms();
    const uint64_t starttime = process_starttime(pid);
    if (starttime == 0) return false;
    // A second EXEC in the same PID lifetime supersedes the older observation.
    // Never allow its eventual broker reply to classify the newer image.
    g_exec_resolution_pending.erase(pid);
    if (g_exec_resolution_pending.size() >= MAX_EXEC_RESOLUTION_PENDING ||
        !exec_resolution_rate_available(now))
        return false;
    g_exec_resolution_pending[pid] = {
        starttime, observation_id, now + EXEC_RESOLUTION_TTL_MS};
    send_line(g_client_fd, "PEXECQUERY\t" + std::to_string(pid) + "\t" +
                           std::to_string(starttime) + "\t" +
                           std::to_string(observation_id));
    if (g_client_fd < 0) {
        g_exec_resolution_pending.erase(pid);
        return false;
    }
    ++g_exec_watch_counters.identity_delegated;
    return true;
}

static void handle_exec_event(pid_t pid) {
    const uint64_t observation_id = ++g_exec_observation_id;
    if (observation_id == 0) {
        g_exec_observation_id = 1;
        g_exec_resolution_pending.clear();
    }
    // Any new connector EXEC supersedes a pending lookup for this PID even if
    // this newer image can be resolved locally without delegation.
    g_exec_resolution_pending.erase(pid);
    char p[64], exe[PATH_MAX + 1];
    snprintf(p, sizeof(p), "/proc/%d/exe", static_cast<int>(pid));
    errno = 0;
    const ssize_t n = readlink(p, exe, PATH_MAX);
    if (n > 0) {
        handle_resolved_exec_event(pid, std::string(exe, static_cast<size_t>(n)));
        return;
    }
    const int saved_errno = errno;
    if ((saved_errno == EACCES || saved_errno == EPERM) &&
        queue_exec_resolution(pid, g_exec_observation_id))
        return;
    note_exec_identity_miss(pid, saved_errno);
}

[[maybe_unused]] static void expire_exec_resolutions() {
    const long now = now_ms();
    for (auto it = g_exec_resolution_pending.begin();
         it != g_exec_resolution_pending.end();) {
        if (now >= it->second.expires_ms) {
            note_exec_identity_miss(it->first, ETIMEDOUT);
            it = g_exec_resolution_pending.erase(it);
        } else {
            ++it;
        }
    }
}

static bool exec_watch_sender_is_kernel(const sockaddr_nl &source,
                                        socklen_t source_len) {
    return source_len >= sizeof(source) && source.nl_pid == 0;
}

// Drain and process pending proc-connector events; non-blocking, called when
// g_exec_fd is readable.
static void drain_exec_watch() {
    alignas(struct nlmsghdr) char buf[4096];
    for (;;) {
        struct sockaddr_nl source{};
        socklen_t source_len = sizeof(source);
        ssize_t len = recvfrom(g_exec_fd, buf, sizeof(buf), MSG_DONTWAIT,
                               reinterpret_cast<struct sockaddr *>(&source),
                               &source_len);
        if (len < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            ++g_exec_watch_counters.receive_errors;
            set_exec_watch_state(ExecWatchState::Failed, strerror(errno));
            break;
        }
        if (len == 0) {
            ++g_exec_watch_counters.receive_errors;
            set_exec_watch_state(ExecWatchState::Failed,
                                 "zero-length-netlink-datagram");
            break;
        }
        ++g_exec_watch_counters.datagrams;
        if (!exec_watch_sender_is_kernel(source, source_len)) continue;
        int remaining = static_cast<int>(len);
        struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
        while (NLMSG_OK(nlh, remaining)) {
            ++g_exec_watch_counters.messages;
            const sentinel_proc_connector::Decoded decoded =
                sentinel_proc_connector::decode(nlh,
                                                static_cast<size_t>(remaining));
            if (g_exec_watch_debug_messages < 16) {
                ++g_exec_watch_debug_messages;
                fprintf(stderr,
                        "sentinel-monitor: process-exec message=%llu nlmsg-type=%u "
                        "kind=%s event-type=%u pid=%d seq=%u bytes=%u\n",
                        static_cast<unsigned long long>(g_exec_watch_counters.messages),
                        static_cast<unsigned>(nlh->nlmsg_type),
                        proc_connector_kind_name(decoded.kind), decoded.event_type,
                        static_cast<int>(decoded.pid), decoded.sequence,
                        static_cast<unsigned>(nlh->nlmsg_len));
            }
            using Kind = sentinel_proc_connector::Kind;
            switch (decoded.kind) {
                case Kind::SubscriptionAck:
                    ++g_exec_watch_counters.acknowledgements;
                    g_exec_ack_deadline_ms = -1;
                    if (decoded.error_number == 0)
                        set_exec_watch_state(ExecWatchState::Active,
                                             "kernel-acknowledged");
                    else
                        set_exec_watch_state(ExecWatchState::Failed,
                                             "kernel-rejected-subscription");
                    break;
                case Kind::Exec:
                    ++g_exec_watch_counters.exec_events;
                    handle_exec_event(decoded.pid);
                    break;
                case Kind::Loss:
                    ++g_exec_watch_counters.overruns;
                    set_exec_watch_state(ExecWatchState::LossDetected,
                                         "netlink-overrun");
                    break;
                case Kind::NetlinkError:
                    ++g_exec_watch_counters.netlink_errors;
                    set_exec_watch_state(ExecWatchState::Failed,
                                         "netlink-error");
                    break;
                case Kind::Malformed:
                    note_exec_watch_malformed();
                    break;
                case Kind::Ignore:
                    break;
            }
            if (g_exec_watch_counters.messages <= 16 ||
                (g_exec_watch_counters.messages &
                 (g_exec_watch_counters.messages - 1)) == 0)
                publish_exec_watch_counters();
            nlh = NLMSG_NEXT(nlh, remaining);
        }
        if (remaining != 0) note_exec_watch_malformed();
    }
}

static void check_exec_watch_ack_timeout() {
    if (g_exec_watch_state == ExecWatchState::Pending &&
        g_exec_ack_deadline_ms >= 0 && now_ms() >= g_exec_ack_deadline_ms) {
        g_exec_ack_deadline_ms = -1;
        set_exec_watch_state(ExecWatchState::Failed, "kernel-ack-timeout");
    }
}

// ---------------------------------------------------------------------------
// Live watcher 2: auth/login monitor (journalctl tail)
//
// Tails systemd's journal for sshd/sudo/su/useradd/userdel/groupadd/usermod
// entries as they're logged, so a login, a brute-force burst, a sudo
// invocation or a new account shows up the moment it happens — not on the
// next 60s posture re-scan (which only catches *configuration* drift, not
// the fact that someone actually logged in or ran sudo).
// ---------------------------------------------------------------------------
struct FailWindow { std::deque<long> times; long last_alert_ms = -1; };
static std::unordered_map<std::string, FailWindow> g_ssh_fails;   // source ip -> recent failures
static std::unordered_map<std::string, FailWindow> g_su_fails;    // target user -> recent failures
static const long FAIL_WINDOW_MS = 60 * 1000L;
static const int  FAIL_THRESHOLD = 5;

static void prune_fail_windows(std::unordered_map<std::string, FailWindow> &windows,
                               long now) {
    for (auto it = windows.begin(); it != windows.end();) {
        while (!it->second.times.empty() &&
               now - it->second.times.front() > FAIL_WINDOW_MS)
            it->second.times.pop_front();
        const bool alert_old = it->second.last_alert_ms < 0 ||
                               now - it->second.last_alert_ms > FAIL_WINDOW_MS;
        if (it->second.times.empty() && alert_old) it = windows.erase(it);
        else ++it;
    }
    while (windows.size() > 4096) {
        auto oldest = windows.begin();
        auto timestamp = [](const FailWindow &w) {
            return w.times.empty() ? w.last_alert_ms : w.times.back();
        };
        for (auto candidate = windows.begin(); candidate != windows.end(); ++candidate)
            if (timestamp(candidate->second) < timestamp(oldest->second))
                oldest = candidate;
        windows.erase(oldest);
    }
}

static void init_auth_watch() {
    static const char *const journal_candidates[] = {"/usr/bin/journalctl", "/bin/journalctl", nullptr};
    const char *journalctl = secure_external(journal_candidates);
    if (!journalctl) {
        fprintf(stderr, "sentinel-daemon: auth-log watch unavailable (journalctl not installed)\n");
        return;
    }
    int fds[2];
    if (pipe(fds) != 0) {
        fprintf(stderr, "sentinel-daemon: auth-log watch unavailable (pipe: %s)\n", strerror(errno));
        return;
    }
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "sentinel-daemon: auth-log watch unavailable (fork: %s)\n", strerror(errno));
        close(fds[0]); close(fds[1]);
        return;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        external_child_limits(true);
        // Child: become journalctl -f, stdout feeding the pipe; stderr discarded.
        (void)dup2(fds[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull < 0) _exit(126);
        (void)dup2(devnull, STDIN_FILENO);
        (void)dup2(devnull, STDERR_FILENO);
        external_child_closefrom();
        char a0[] = "journalctl", a1[] = "-f", a2[] = "-n0", a3[] = "--no-pager";
        char a4[] = "-o", a5[] = "short", t[] = "-t";
        char sshd[] = "sshd", sudo_[] = "sudo", su[] = "su", useradd[] = "useradd";
        char userdel[] = "userdel", groupadd[] = "groupadd", usermod[] = "usermod";
        char *argv[] = {a0, a1, a2, a3, a4, a5,
                        t, sshd, t, sudo_, t, su, t, useradd, t, userdel,
                        t, groupadd, t, usermod, nullptr};
        exec_external(journalctl, argv);
    }
    close(fds[1]);
    g_auth_pid = pid;
    g_auth_fd  = fds[0];
    int fl = fcntl(g_auth_fd, F_GETFL, 0);
    fcntl(g_auth_fd, F_SETFL, fl | O_NONBLOCK);
}

// "... for [invalid user ]<user> from <ip> port <n> ..." (Accepted/Failed lines)
static bool parse_user_ip(const std::string &line, std::string &user, std::string &ip) {
    size_t p = line.find(" for ");
    if (p == std::string::npos) return false;
    p += 5;
    if (line.compare(p, 12, "invalid user") == 0) p += 13;
    size_t sp = line.find(' ', p);
    if (sp == std::string::npos) return false;
    user = line.substr(p, sp - p);
    size_t fp = line.find(" from ", sp);
    if (fp == std::string::npos) return false;
    fp += 6;
    size_t fe = line.find(' ', fp);
    ip = (fe == std::string::npos) ? line.substr(fp) : line.substr(fp, fe - fp);
    return !user.empty() && !ip.empty();
}

static void handle_auth_line(const std::string &line) {
    std::string user, ip;
    const long event_now = now_ms();
    prune_fail_windows(g_ssh_fails, event_now);
    prune_fail_windows(g_su_fails, event_now);

    if (line.find(" sshd") != std::string::npos || line.find("sshd[") != std::string::npos) {
        if (line.find("Accepted ") != std::string::npos && parse_user_ip(line, user, ip)) {
            int sev = (user == "root") ? SEV_MEDIUM : SEV_LOW;
            send_alert(sev, "Auth", "SSH login: " + user + " from " + ip, line);
            return;
        }
        if (line.find("Failed password") != std::string::npos && parse_user_ip(line, user, ip)) {
            long t = now_ms();
            FailWindow &w = g_ssh_fails[ip];
            w.times.push_back(t);
            while (!w.times.empty() && t - w.times.front() > FAIL_WINDOW_MS) w.times.pop_front();
            if ((int)w.times.size() >= FAIL_THRESHOLD &&
                (w.last_alert_ms < 0 || t - w.last_alert_ms > FAIL_WINDOW_MS)) {
                w.last_alert_ms = t;
                send_alert(SEV_HIGH, "Auth", "Possible SSH brute-force from " + ip,
                           std::to_string(w.times.size()) + " failed logins in the last " +
                           std::to_string(FAIL_WINDOW_MS / 1000) + "s (last user tried: " + user + ")");
            }
            return;
        }
    }
    if (line.find(" su[") != std::string::npos || line.find(" su:") != std::string::npos) {
        if (line.find("FAILED SU") != std::string::npos) {
            std::string target = "?";
            size_t p = line.find("(to ");
            if (p != std::string::npos) {
                p += 4;
                size_t e = line.find(')', p);
                if (e != std::string::npos) target = line.substr(p, e - p);
            }
            long t = now_ms();
            FailWindow &w = g_su_fails[target];
            w.times.push_back(t);
            while (!w.times.empty() && t - w.times.front() > FAIL_WINDOW_MS) w.times.pop_front();
            if ((int)w.times.size() >= FAIL_THRESHOLD &&
                (w.last_alert_ms < 0 || t - w.last_alert_ms > FAIL_WINDOW_MS)) {
                w.last_alert_ms = t;
                send_alert(SEV_HIGH, "Auth", "Possible local su brute-force (target: " + target + ")",
                           std::to_string(w.times.size()) + " failed `su` attempts in the last " +
                           std::to_string(FAIL_WINDOW_MS / 1000) + "s");
            }
            return;
        }
        if (line.find("session opened") != std::string::npos) {
            send_alert(SEV_LOW, "Auth", "su: session opened", line);
            return;
        }
    }
    if (line.find(" sudo:") != std::string::npos) {
        size_t cp = line.find("COMMAND=");
        size_t colon = line.find(" sudo:");
        if (cp != std::string::npos && colon != std::string::npos) {
            size_t us = colon + 6;
            size_t ue = line.find(" : ", us);
            if (ue != std::string::npos) {
                std::string sudo_user = line.substr(us, ue - us);
                sudo_user.erase(0, sudo_user.find_first_not_of(" \t"));
                send_alert(SEV_LOW, "Auth", "sudo: " + sudo_user, line.substr(cp));
            }
        }
        return;
    }
    if (line.find("useradd") != std::string::npos && line.find("new user:") != std::string::npos) {
        send_alert(SEV_HIGH, "Auth", "New user account created", line);
        return;
    }
    if (line.find("groupadd") != std::string::npos && line.find("new group:") != std::string::npos) {
        send_alert(SEV_MEDIUM, "Auth", "New group created", line);
        return;
    }
    if (line.find("userdel") != std::string::npos) {
        send_alert(SEV_MEDIUM, "Auth", "User account removed", line);
        return;
    }
    if (line.find("usermod") != std::string::npos) {
        send_alert(SEV_MEDIUM, "Auth", "User account modified", line);
        return;
    }
}

static void drain_auth_watch() {
    char buf[4096];
    for (;;) {
        ssize_t n = read(g_auth_fd, buf, sizeof(buf));
        if (n > 0) {
            g_auth_rx.append(buf, n);
            if (g_auth_rx.size() > (256u << 10)) {
                g_auth_rx.clear();
                send_alert(SEV_LOW, "Auth", "Oversized journal record discarded",
                           "The journal watcher received more than 256 KiB without a newline.");
            }
            size_t nl;
            while ((nl = g_auth_rx.find('\n')) != std::string::npos) {
                std::string line = g_auth_rx.substr(0, nl);
                g_auth_rx.erase(0, nl + 1);
                if (!line.empty()) handle_auth_line(line);
            }
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        // n == 0 (journalctl exited, e.g. not installed) or a real error: stop watching.
        close(g_auth_fd);
        g_auth_fd = -1;
        // Reap the journalctl child so it doesn't linger as a zombie (SIGCHLD is
        // at its default disposition, so children are not auto-reaped).
        if (g_auth_pid > 0) { waitpid(g_auth_pid, nullptr, 0); g_auth_pid = -1; }
        fprintf(stderr, "sentinel-daemon: auth-log watch ended (journalctl not available?)\n");
        break;
    }
}
#endif // !SENTINEL_FIREWALL_BUILD

// ---------------------------------------------------------------------------
// GUI -> daemon messages
// ---------------------------------------------------------------------------
static void process_client_line(char *line) {
    if (g_policy_consistency_failed) return;
    if (strncmp(line, "VERDICT\t", 8) == 0) {
        uint32_t id;
        char act[16], scope[16], identity_text[32] = "sha256";
        const int fields = sscanf(line + 8, "%u\t%15[^\t]\t%15[^\t]\t%31s",
                                  &id, act, scope, identity_text);
        if (fields != 3 && fields != 4)
            return;
        const bool allow = strcmp(act, "allow") == 0;
        const bool valid_action = allow || strcmp(act, "deny") == 0;
        const bool once = strcmp(scope, "once") == 0;
        const bool forever = strcmp(scope, "forever") == 0;
        const bool global = strcmp(scope, "global") == 0;
        sentinel_rule_identity::Type identity_type;
        if (!sentinel_rule_identity::parse(identity_text, identity_type)) return;
        if (valid_action && (once || forever || (allow && global))) {
            const VerdictPersistence persistence = once
                ? VerdictPersistence::Once
                : (global ? VerdictPersistence::Global
                          : VerdictPersistence::Scoped);
            finish(id, allow, persistence, identity_type, "prompt");
        }
    } else if (strncmp(line, "RULEB64\t", 8) == 0) {
        std::string request = line + 8;
        const size_t first_tab = request.find('\t');
        if (first_tab == std::string::npos) {
            send_rule_result(0, false, "Malformed rule request.");
            return;
        }
        const std::string action = request.substr(0, first_tab);
        std::string identity_text = "sha256";
        std::string encoded = request.substr(first_tab + 1);
        const size_t second_tab = encoded.find('\t');
        if (second_tab != std::string::npos) {
            identity_text = encoded.substr(0, second_tab);
            encoded.erase(0, second_tab + 1);
        }
        sentinel_rule_identity::Type identity_type;
        std::string exe;
        const bool decoded = sentinel_b64::decode_strict(encoded, exe, PATH_MAX);
        if (!decoded || (action != "allow" && action != "deny") ||
            !sentinel_rule_identity::parse(identity_text, identity_type) ||
            exe.empty() || exe[0] != '/' ||
            exe.find('\0') != std::string::npos) {
            send_rule_result(0, false, "Invalid rule action or executable path.");
            return;
        }
        sentinel_executable_identity::ManualRuleImage image;
        std::string identity_error;
        const bool allow = action == "allow";
        if (!sentinel_executable_identity::verify_manual_rule_executable(
                exe, true, image, identity_error)) {
            send_rule_result(0, false, identity_error);
            return;
        }
        Rule r;
        r.allow = allow;
        r.exe = image.canonical_path;
        r.fsverity = image.fsverity;
        r.fsverity_observed = true;
        r.fsverity_device = image.device;
        r.fsverity_inode = image.inode;
        if (allow && g_require_fsverity_allows)
            identity_type = sentinel_rule_identity::Type::FsVeritySha256;
        if (!allow) identity_type = sentinel_rule_identity::Type::Sha256;
        if (identity_type == sentinel_rule_identity::Type::FsVeritySha256) {
            if (image.fsverity.state != sentinel_fsverity::State::Measured ||
                image.fsverity.algorithm != "sha256" ||
                !sentinel_rule_identity::lower_sha256(image.fsverity.digest)) {
                send_rule_result(0, false,
                    "The selected executable is not protected by measurable "
                    "SHA-256 fs-verity.");
                return;
            }
            r.sha = image.fsverity.digest;
            r.identity.type = identity_type;
            r.identity.digest = image.fsverity.digest;
            r.identity.device = static_cast<uint64_t>(image.device);
            r.identity.inode = static_cast<uint64_t>(image.inode);
        } else {
            r.sha = image.sha256;
            r.identity.type = sentinel_rule_identity::Type::Sha256;
            r.identity.digest = image.sha256;
        }
        std::string error;
        if (store_rule(r, error)) {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
            audit_rule_change("create", r, true);
#endif
            send_rule_result(0, true, r.allow
                ? "Global permanent allow saved (all destinations and ports)."
                : "Permanent deny saved; active connections revoked.");
            (void)send_rule_snapshot();
        } else {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
            audit_rule_change("create", r, false, error);
#endif
            send_rule_result(0, false, "Could not save the rule: " + error);
        }
    } else if (strncmp(line, "RULEIDENTITY\t", 13) == 0) {
        const std::string request = line + 13;
        const size_t tab = request.find('\t');
        sentinel_rule_identity::Type type;
        Rule changed;
        std::string error;
        if (tab == std::string::npos ||
            request.find('\t', tab + 1) != std::string::npos ||
            !valid_rule_id(request.substr(0, tab)) ||
            !sentinel_rule_identity::parse(request.substr(tab + 1), type)) {
            send_rule_result(0, false, "Invalid rule identity request.");
        } else if (change_rule_identity(request.substr(0, tab), type,
                                        changed, error)) {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
            audit_rule_change("identity", changed, true);
#endif
            send_rule_result(0, true,
                type == sentinel_rule_identity::Type::FsVeritySha256
                    ? "Rule now requires fs-verity."
                    : "Rule now uses compatibility SHA-256 identity.");
            (void)send_rule_snapshot();
        } else {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
            changed.id = tab == std::string::npos ? "" : request.substr(0, tab);
            audit_rule_change("identity", changed, false, error);
#endif
            send_rule_result(0, false,
                             "Could not change rule identity: " + error);
        }
    } else if (strncmp(line, "DELRULE\t", 8) == 0) {
        const std::string id = line + 8;
        Rule removed;
        std::string error;
        if (!valid_rule_id(id)) {
            send_rule_result(0, false, "Invalid rule ID.");
        } else if (delete_rule_id(id, removed, error)) {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
            audit_rule_change("delete", removed, true);
#endif
            send_rule_result(0, true, "Rule removed.");
            (void)send_rule_snapshot();
        } else {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
            removed.id = id;
            audit_rule_change("delete", removed, false, error);
#endif
            send_rule_result(0, false, "Could not remove the rule: " + error);
        }
    } else if (strcmp(line, "GETRULES") == 0) {
        (void)send_rule_snapshot();
    } else if (strcmp(line, "SCANNOW") == 0) {
#ifndef SENTINEL_FIREWALL_BUILD
        kick_scan_if_due(true);
#else
        static const char request[] = "SCANNOW\n";
        if (g_monitor_fd >= 0) {
            const ssize_t sent = send(g_monitor_fd, request, sizeof(request) - 1,
                                      MSG_NOSIGNAL);
            if (sent != static_cast<ssize_t>(sizeof(request) - 1)) drop_monitor();
        }
#endif
    }
}

static void drain_client(void) {
    char buf[2048];
    ssize_t n = read(g_client_fd, buf, sizeof(buf));
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
    if (n <= 0) {
        drop_client("gui-gone-default");
        return;
    }
    // SO_PEERCRED is fixed when the connection is created, but the process can
    // subsequently exec or load code. Recheck the executable, environment,
    // mappings, trace state and optional MAC label immediately before using any
    // privileged control frame. An inherited descriptor whose original peer
    // has exited also fails this check because its /proc identity is gone.
    struct ucred cred{};
    socklen_t cred_len = sizeof(cred);
    std::string reject_reason;
    if (getsockopt(g_client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0 ||
        !controller_peer_allowed(g_client_fd, cred, reject_reason)) {
        fprintf(stderr,
                "sentinel-daemon: controller session no longer trusted: %s\n",
                reject_reason.empty() ? "SO_PEERCRED unavailable" :
                                        reject_reason.c_str());
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        audit_write("controller_authentication_failure",
                    {{"reason", reject_reason.empty() ? "SO_PEERCRED unavailable" :
                                                        reject_reason},
                     {"uid", std::to_string(cred.uid)},
                     {"pid", std::to_string(cred.pid)}});
#endif
        drop_client("controller-revalidation-failed");
        return;
    }
    g_rx.append(buf, n);
    // Control lines from the GUI are tiny; a client that streams megabytes with
    // no newline is misbehaving. Cap the accumulator and drop it rather than
    // letting it grow without bound.
    if (g_rx.size() > (1u << 20)) {
        fprintf(stderr, "sentinel-daemon: client overran receive buffer; dropping it\n");
        drop_client("gui-gone-default");
        return;
    }
    size_t nl;
    while ((nl = g_rx.find('\n')) != std::string::npos) {
        std::string line = g_rx.substr(0, nl);
        g_rx.erase(0, nl + 1);
        if (!line.empty()) process_client_line(&line[0]);
        if (g_policy_consistency_failed) {
            drop_client("policy-consistency-failure");
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// NFQUEUE callback
// ---------------------------------------------------------------------------
static void debug_decision(const Conn &c, const char *reason) {
    if (!g_debug_firewall) return;
    const long latency = c.queued_at_ms > 0
        ? std::max<long>(0, now_ms() - c.queued_at_ms) : 0;
    fprintf(stderr,
            "sentinel-daemon: firewall-decision reason=%s proto=%s "
            "src=%s:%u dst=%s:%u uid=%u pid=%d exe=%s attribution=%s "
            "queue_latency_ms=%ld\n",
            reason, c.proto.c_str(), c.src_ip.c_str(), c.src_port,
            c.dst_ip.c_str(), c.dst_port, c.uid, static_cast<int>(c.pid),
            c.exe.c_str(), c.attribution.c_str(), latency);
}

static int finalize_decision(struct nfq_q_handle *qh, uint32_t pkt_id,
                             const Conn &c, bool allow, const char *reason,
                             uint32_t ask_id = 0,
                             const std::string &hash = "",
                             const std::string &rule_id = "") {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
    if (allow) {
        DeferredMarkAction action;
        action.kind = DeferredMarkKind::Decision;
        action.pkt_id = pkt_id;
        action.conn = c;
        action.reason = reason;
        action.ask_id = ask_id;
        action.hash = hash;
        action.rule_id = rule_id;
        std::string error;
        const MarkPreparation state = prepare_mark_async(c.exe, action, error);
        if (state == MarkPreparation::Deferred) return 0;
        if (state == MarkPreparation::Failed) {
            complete_deferred_mark_action(std::move(action), false, error);
            return 0;
        }
    }
#endif
    // Submit the kernel verdict first.  Audit files, journald and a slow GUI
    // must never turn an ALLOW into an application-visible timeout.
    bool effective_allow = false;
    const int result = apply_verdict(qh, pkt_id, c, allow, &effective_allow);
    const bool emitted_allow = allow && effective_allow;
    const char *effective_reason = allow && !effective_allow
        ? "enforcement-override" : reason;
    debug_decision(c, effective_reason);
    emit_event(emitted_allow, c, effective_reason, ask_id, hash, rule_id);
    return result;
}

static bool attribution_can_use_allow_rules(const Conn &c) {
    return c.exec_identity_bound &&
           (c.attribution == "ebpf" || c.attribution == "ebpf-same-exe" ||
            c.attribution == "ebpf-proc" || c.attribution == "ebpf-socket" ||
            c.attribution == "proc-revalidation" ||
            (c.attribution == "proc-root" && c.uid == 0) ||
            (c.attribution == "proc-handoff" &&
             c.handoff_policy_generation == g_policy_generation.load() &&
             valid_sha256(c.handoff_allow_sha)));
}

static bool attribution_can_create_allow_rules(const Conn &c) {
    return attribution_can_use_allow_rules(c) && c.attribution != "proc-handoff";
}

static bool connection_can_prompt(const Conn &c) {
    return c.pid > 0 && !c.exe.empty() && c.exe[0] == '/';
}

static bool deny_rule_matches(const Rule &rule, const Conn &conn,
                              std::string &verified_hash) {
    if (rule.allow) return false;
    if (rule_matches(rule, conn)) return true;
    static const std::string deleted_suffix = " (deleted)";
    if (!valid_sha256(rule.sha) ||
        conn.exe.size() != rule.exe.size() + deleted_suffix.size() ||
        conn.exe.compare(0, rule.exe.size(), rule.exe) != 0 ||
        conn.exe.compare(rule.exe.size(), deleted_suffix.size(),
                         deleted_suffix) != 0)
        return false;
    verified_hash = retained_process_image_hex(conn);
    if (verified_hash.empty()) verified_hash = saved_allow_process_hex(conn);
    return verified_hash == rule.sha;
}

static int decide(struct nfq_q_handle *qh, uint32_t pkt_id, const Conn &c) {
    if (g_policy_consistency_failed)
        return finalize_decision(qh, pkt_id, c, false,
                                 "policy-consistency-default");
    const Rule *matched_allow = nullptr;
    std::string actual_hash;
    const bool strong_executable_identity = attribution_can_use_allow_rules(c);
    for (const Rule &rule : g_rules) {
        std::string deny_hash;
        if (deny_rule_matches(rule, c, deny_hash)) {
            return finalize_decision(qh, pkt_id, c, false, "deny-rule",
                                     0, deny_hash, rule.id);
        }
    }
    for (const Rule &rule : g_rules) {
        if (!rule.allow || !rule_matches(rule, c)) continue;
        // The /proc tuple fallback observes the executable after connect(). It
        // remains useful for prompts, but must not silently inherit an allow
        // rule because execve() can retain the PID and socket.
        if (!strong_executable_identity) continue;
        if (c.attribution == "proc-handoff" &&
            rule.sha != c.handoff_allow_sha)
            continue;
        if (!allow_rule_identity_matches(rule, c, actual_hash)) continue;
        matched_allow = &rule;
        break;
    }

    // A dialog for an unresolved process cannot produce a safe allow: there is
    // no executable to hash or mark, so every button is misleading. Deny the
    // attempt silently; applications normally retry and the resolved retry can
    // consume its executable-wide rule.
    if (!connection_can_prompt(c)) {
        return finalize_decision(qh, pkt_id, c, false,
                                 "unresolved-process-default");
    }
    if (matched_allow) {
        const char *reason = matched_allow->proto == "*" ? "global-rule" : "scoped-rule";
        return finalize_decision(qh, pkt_id, c, true, reason, 0,
                                 actual_hash, matched_allow->id);
    }

    if (g_client_fd < 0) {
        bool allow = SENTINEL_DEFAULT_NO_UI_ACCEPT;
        return finalize_decision(qh, pkt_id, c, allow, "no-ui-default");
    }

    if (g_pending.size() >= 4096) {
        return finalize_decision(qh, pkt_id, c, false,
                                 "pending-limit-default");
    }
    uint32_t id;
    do {
        id = g_next_id++;
        if (g_next_id == 0) g_next_id = 1;
    } while (id == 0 || g_pending.find(id) != g_pending.end());
    const int verified_exe_fd = attribution_can_create_allow_rules(c)
        ? open_verified_process_image(c) : -1;
    g_pending[id] = { pkt_id, c, now_ms() + SENTINEL_PROMPT_TIMEOUT_MS,
                      verified_exe_fd };
    debug_decision(c, "prompt");
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
    audit_connection("prompt", c, "no-matching-rule", "", id);
#endif
    std::string ask = "ASK\t" + std::to_string(id) + "\t" + c.proto + "\t" +
        std::to_string(c.pid) + "\t" + wire_field(c.comm) + "\t" + wire_field(c.exe) +
        "\t" + c.dst_ip +
        "\t" + std::to_string(c.dst_port) + "\t" +
        (c.uid == UINT32_MAX ? std::string("?") : std::to_string(c.uid)) + "\t" +
        c.attribution + "\t" + sentinel_b64::encode(c.cmdline) + "\t" +
        sentinel_b64::encode(c.cgroup) + "\t" + c.src_ip + "\t" +
        std::to_string(c.src_port);
    if (const sentinel_fsverity::Measurement *verity = connection_fsverity(c)) {
        ask += "\t" + std::string(sentinel_fsverity::state_name(verity->state)) +
               "\t" + (verity->algorithm.empty() ? "-" : verity->algorithm) +
               "\t" + (verity->digest.empty() ? "-" : verity->digest);
    } else {
        ask += "\tunavailable\t-\t-";
    }
    ask += g_require_fsverity_allows ? "\trequired" : "\toptional";
    send_line(g_client_fd, ask);
    return 0;
}

static bool attribution_retry_should_emit(uint32_t attempt,
                                          bool final_attempt) {
    return attempt <= 1 || final_attempt;
}

static bool try_resolve(const ParsedTransportPacket &packet, Conn &c,
                        uint32_t attempt = 1, bool final_attempt = false) {
    if (bpf_to_proc(packet, c,
                    attribution_retry_should_emit(attempt, final_attempt),
                    attempt, final_attempt)) {
        (void)retain_verified_process_image(c);
        remember_observed_socket(c);
        return true;
    }
    unsigned long inode = find_inode(packet.src_ip, packet.src_port, packet.dst_ip,
                                     packet.dst_port, packet.ipv6, packet.protocol,
                                     c.uid);
    if (!inode || !inode_to_proc(inode, c)) return false;
    if (!bpf_confirms_proc_owner(packet, c)) {
        if (c.revalidation ? !bind_revalidation_identity(c)
                           : !bind_proc_identity(c))
            return false;
        if (!c.revalidation && promote_observed_socket(c)) {
            // Strong evidence learned from an earlier packet on this socket.
        } else if (!c.revalidation && c.uid == 0) {
            c.attribution = "proc-root";
        } else if (!c.revalidation) {
            (void)promote_handoff_socket(inode, c);
        }
    }
    (void)retain_verified_process_image(c);
    return true;
}

static void log_attribution_miss(const ParsedTransportPacket &packet, const Conn &c,
                                 uint32_t attempts) {
    const unsigned long inode = find_inode(
        packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port,
        packet.ipv6, packet.protocol, c.uid);
    Conn probe = c;
    const bool owner = inode && inode_to_proc(inode, probe);
    fprintf(stderr,
            "sentinel-daemon: attribution-miss proto=%s src=%s:%u dst=%s:%u "
            "uid=%u inode=%lu owner=%s owner_pid=%d owner_exe=%s attempts=%u\n",
            c.proto.c_str(), packet.src_ip.c_str(), packet.src_port,
            packet.dst_ip.c_str(), packet.dst_port, c.uid, inode,
            owner ? "yes" : "no", owner ? probe.pid : -1,
            owner ? probe.exe.c_str() : "?", attempts);
}

static void check_unresolved() {
    if (g_unresolved.empty()) return;
    const long now = now_ms();
    std::vector<uint32_t> done;
    for (auto &kv : g_unresolved) {
        Unresolved &u = kv.second;
        if (now < u.next_try_ms) continue;
        const bool expired = now >= u.deadline_ms;
        ++u.attempts;
        const bool resolved = try_resolve(u.packet, u.conn, u.attempts, expired);
        if (!resolved && expired) {
            log_attribution_miss(u.packet, u.conn, u.attempts);
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
            audit_connection("attribution_failure", u.conn,
                             "identity-not-resolved", "deny");
#endif
        }
        if (resolved || expired) {
            // Migration has no connect-time evidence to fall back to. If the
            // exact live socket owner cannot be bound, never offer an "unknown"
            // prompt whose allow could bless the shared placeholder identity.
            if (!resolved && u.conn.revalidation) {
                finalize_decision(g_qh, u.pkt_id, u.conn, false,
                                  "revalidation-attribution-failed");
            } else {
                decide(g_qh, u.pkt_id, u.conn);
            }
            done.push_back(kv.first);
        } else {
            u.next_try_ms = now + 10;
        }
    }
    for (uint32_t id : done) g_unresolved.erase(id);
}

static int handle_nfq_datagram(struct nfq_handle *handle, char *bytes,
                              size_t length) {
    if (!sentinel_nfq::valid_framing(bytes, length)) {
        note_callback_failure("netlink-envelope-invalid", "netlink-dispatch", -1, EBADMSG);
        diagnostic_note("netlink-envelope-header", "netlink-dispatch", -1,
                        EBADMSG, length, length, 0, 0, false, "",
                        sentinel_nfq::metadata(sentinel_nfq::inspect(
                            bytes, length, SENTINEL_QUEUE_NUM)));
        errno = EBADMSG;
        return -1;
    }
    for (size_t offset = 0; offset < length;) {
        const auto message = sentinel_nfq::inspect(bytes + offset, length - offset,
                                                   SENTINEL_QUEUE_NUM);
        const size_t used = message.header.nlmsg_len;
        const size_t aligned = (used + 3) & ~size_t(3);
        switch (message.kind) {
        case sentinel_nfq::Kind::Packet:
            g_nfq_callback_failure = {};
            errno = 0;
            if (nfq_handle_packet(handle, bytes + offset, static_cast<int>(used)) < 0) {
                const int saved = errno;
                diagnostic_note("netlink-packet-header", "netlink-dispatch", -1,
                                saved, used, used, 0, 0, false, "",
                                sentinel_nfq::metadata(message));
                errno = saved;
                return -1;
            }
            break;
        case sentinel_nfq::Kind::Ack:
            ++g_nfq_counters.acknowledgements;
            break;
        case sentinel_nfq::Kind::StaleVerdict:
            ++g_nfq_counters.stale_verdicts;
            diagnostic_note("stale-packet-verdict", "netlink-control", 0, ENOENT,
                            used, used, 0, message.packet_id, false, "",
                            sentinel_nfq::metadata(message));
            if (g_nfq_counters.stale_verdicts == 1 ||
                !(g_nfq_counters.stale_verdicts & (g_nfq_counters.stale_verdicts - 1)))
                fprintf(stderr, "sentinel-daemon: packet already left NFQUEUE "
                                "packet_id=%u stale_verdicts=%llu; continuing\n",
                        message.packet_id,
                        static_cast<unsigned long long>(g_nfq_counters.stale_verdicts));
            break;
        case sentinel_nfq::Kind::KernelError:
        case sentinel_nfq::Kind::Invalid:
            if (message.kind == sentinel_nfq::Kind::KernelError)
                ++g_nfq_counters.kernel_errors;
            note_callback_failure(message.kind == sentinel_nfq::Kind::KernelError
                                      ? "netlink-kernel-error" : "netlink-message-invalid",
                                  "netlink-control", -1, message.error, message.packet_id);
            diagnostic_note("netlink-control-header", "netlink-dispatch", -1,
                            message.error, used, used, 0, message.packet_id,
                            false, "", sentinel_nfq::metadata(message));
            errno = message.error;
            return -1;
        }
        offset += aligned <= length - offset ? aligned : used;
    }
    return 0;
}

static void resolve_all_unresolved(const char *reason) {
    for (auto &kv : g_unresolved) {
        const bool allow = SENTINEL_DEFAULT_NO_UI_ACCEPT;
        apply_verdict(g_qh, kv.second.pkt_id, kv.second.conn, allow);
        emit_event(allow, kv.second.conn, reason);
    }
    g_unresolved.clear();
}

static int cb(struct nfq_q_handle *qh, struct nfgenmsg *, struct nfq_data *nfa, void *) {
    struct nfqnl_msg_packet_hdr *ph = nfq_get_msg_packet_hdr(nfa);
    if (!ph) {
        errno = EBADMSG;
        note_callback_failure("missing-packet-header", "nfqueue-callback",
                              -1, EBADMSG);
        errno = EBADMSG;
        return -1; // no packet id means no safe verdict can be associated
    }
    uint32_t pkt_id = ntohl(ph->packet_id);
    const bool revalidation = nfq_get_nfmark(nfa) == SENTINEL_REVALIDATING_MARK;
    g_nfq_callback_failure.packet_id = pkt_id;
    g_nfq_callback_failure.revalidation = revalidation;

    unsigned char *payload = nullptr;
    int len = nfq_get_payload(nfa, &payload);
    if (len < 1 || !payload) {
        Conn rejected;
        rejected.revalidation = revalidation;
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        audit_connection("decision", rejected, "missing-packet-payload", "deny");
#endif
        diagnostic_note("missing-packet-payload", "nfqueue-callback", len,
                        len < 0 ? errno : ENODATA, 0, 0, 0, pkt_id,
                        revalidation);
        return apply_verdict(qh, pkt_id, rejected, false);
    }

    ParsedTransportPacket packet;
    if (!parse_transport_packet(payload, static_cast<size_t>(len), packet)) {
        Conn rejected;
        rejected.revalidation = revalidation;
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        audit_connection("decision", rejected, "invalid-packet", "deny");
#endif
        diagnostic_note("invalid-packet-payload", "packet-parser", -1,
                        EBADMSG, static_cast<uint64_t>(len),
                        static_cast<uint64_t>(len), 0, pkt_id, revalidation);
        return apply_verdict(qh, pkt_id, rejected, false);
    }
    Conn c;
    c.revalidation = revalidation;
    c.dst_port = packet.dst_port;
    c.dst_ip = packet.dst_ip;
    c.src_port = packet.src_port;
    c.src_ip = packet.src_ip;
    c.proto = packet.protocol == IPPROTO_UDP ? "udp" : "tcp";
    if (packet.ipv6) c.proto += "6";
    c.queued_at_ms = now_ms();
    uint32_t uid = UINT32_MAX;
    if (nfq_get_uid(nfa, &uid)) c.uid = uid;

    if (try_resolve(packet, c)) return decide(qh, pkt_id, c);

    const long now = now_ms();
    g_unresolved[pkt_id] = {pkt_id, c, packet, now + 10, now + 500, 1};
    return 0; // keep the packet queued while /proc catches up
}

// ---------------------------------------------------------------------------
// Unix-socket listener for the GUI
// ---------------------------------------------------------------------------
static int make_listener() {
    unlink(SENTINEL_SOCK);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un a; memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, SENTINEL_SOCK, sizeof(a.sun_path) - 1);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) < 0) { close(fd); return -1; }
    // The daemon refuses to start without a pinned owner UID, so the socket can
    // be private from its first instant and no local process can win a startup
    // race to become the trusted controller.
    // Finalize the mode before transferring ownership. The hardened firewall
    // service intentionally has no CAP_FOWNER, so chmod() after chown() would
    // fail even though both operations are part of creating this socket.
    if (chmod(SENTINEL_SOCK, 0600) != 0) {
        fprintf(stderr, "sentinel-daemon: chmod(%s) failed: %s\n",
                SENTINEL_SOCK, strerror(errno));
        close(fd); unlink(SENTINEL_SOCK); return -1;
    }
    if (chown(SENTINEL_SOCK, g_owner_uid, (gid_t)-1) != 0) {
        fprintf(stderr, "sentinel-daemon: chown(%s) failed: %s\n",
                SENTINEL_SOCK, strerror(errno));
        close(fd); unlink(SENTINEL_SOCK); return -1;
    }
    if (listen(fd, 4) < 0) { close(fd); return -1; }
    return fd;
}

static bool environment_has_injection(const std::string &env) {
    static const char *dangerous[] = {
        "LD_PRELOAD=", "LD_AUDIT=", "LD_LIBRARY_PATH=", "GCONV_PATH=",
        "GTK_PATH=", "GTK_EXE_PREFIX=", "GIO_MODULE_DIR=",
        "GIO_EXTRA_MODULES=", "GDK_PIXBUF_MODULE_FILE=",
        "GDK_PIXBUF_MODULEDIR=", "GI_TYPELIB_PATH=",
    };
    size_t start = 0;
    while (start < env.size()) {
        const size_t end = env.find('\0', start);
        const std::string item = env.substr(start, end == std::string::npos
                                                     ? std::string::npos
                                                     : end - start);
        for (const char *prefix : dangerous)
            if (item.rfind(prefix, 0) == 0) return true;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return false;
}

static bool initial_env_has_injection(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/environ", pid);
    int env_fd = open(path, O_RDONLY | O_CLOEXEC);
    if (env_fd < 0) return true;
    std::string env;
    char buffer[4096];
    while (env.size() <= (1u << 20)) {
        const ssize_t n = read(env_fd, buffer, sizeof(buffer));
        if (n > 0) env.append(buffer, static_cast<size_t>(n));
        else if (n == 0) break;
        else if (errno != EINTR) { close(env_fd); return true; }
    }
    close(env_fd);
    if (env.size() > (1u << 20)) return true;
    return environment_has_injection(env);
}

static bool secure_root_owned_path(const std::string &path) {
    if (path.empty() || path[0] != '/') return false;
    struct stat st{};
    if (stat(path.c_str(), &st) != 0 || st.st_uid != 0 ||
        (st.st_mode & 022) != 0)
        return false;
    std::string parent = path;
    for (;;) {
        const size_t slash = parent.find_last_of('/');
        parent = slash == 0 ? "/" : parent.substr(0, slash);
        if (stat(parent.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) ||
            st.st_uid != 0 || (st.st_mode & 022) != 0)
            return false;
        if (parent == "/") break;
    }
    return true;
}

static bool trusted_root_owned_regular_file(const struct stat &st) {
    return S_ISREG(st.st_mode) && st.st_uid == 0 && (st.st_mode & 022) == 0;
}

static bool mapping_device_is_current(const struct stat &st,
                                      const std::string &device,
                                      const std::string &inode) {
    if (inode.empty() || inode == "0") return false;
    char *inode_end = nullptr;
    errno = 0;
    const unsigned long long parsed_inode = strtoull(inode.c_str(), &inode_end, 10);
    if (errno || !inode_end || *inode_end || parsed_inode == 0) return false;

    const size_t colon = device.find(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 >= device.size())
        return false;
    char *major_end = nullptr, *minor_end = nullptr;
    errno = 0;
    const std::string major_text = device.substr(0, colon);
    const unsigned long parsed_major = strtoul(major_text.c_str(), &major_end, 16);
    const bool major_ok = !errno && major_end && *major_end == '\0';
    errno = 0;
    const std::string minor_text = device.substr(colon + 1);
    const unsigned long parsed_minor = strtoul(minor_text.c_str(), &minor_end, 16);
    if (!major_ok || errno || !minor_end || *minor_end != '\0') return false;
    return parsed_major == static_cast<unsigned long>(major(st.st_dev)) &&
           parsed_minor == static_cast<unsigned long>(minor(st.st_dev));
}

// Package managers replace shared objects by renaming a new inode over the old
// pathname. A process which already mapped the old, trusted inode then shows a
// " (deleted)" suffix in /proc/PID/maps even though no untrusted code was
// introduced. The old file's kernel-supplied pathname was inside a root-owned,
// non-writable tree; require the replacement to still be a trusted regular file
// on the same device. We deliberately avoid /proc/PID/map_files here: following
// those links requires CAP_CHECKPOINT_RESTORE, which is too powerful to add to
// the firewall service merely for package-upgrade compatibility.
static bool trusted_replaced_executable_mapping(const std::string &mapped,
                                                const std::string &device,
                                                const std::string &inode) {
    static const std::string suffix = " (deleted)";
    if (mapped.size() <= suffix.size() ||
        mapped.compare(mapped.size() - suffix.size(), suffix.size(), suffix) != 0)
        return false;
    const std::string original = mapped.substr(0, mapped.size() - suffix.size());
    if (original.empty() || original[0] != '/') return false;
    struct stat replacement{};
    return stat(original.c_str(), &replacement) == 0 &&
           secure_root_owned_path(original) &&
           trusted_root_owned_regular_file(replacement) &&
           mapping_device_is_current(replacement, device, inode);
}

static bool controller_process_image_trusted(pid_t pid, std::string &reason) {
    const std::string status = read_proc_text(pid, "status");
    const size_t tracer = status.find("TracerPid:");
    if (tracer == std::string::npos ||
        strtoul(status.c_str() + tracer + strlen("TracerPid:"), nullptr, 10) != 0) {
        reason = "controller is traced or its trace state is unavailable";
        return false;
    }

    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    if (!maps) {
        reason = "cannot inspect controller memory mappings";
        return false;
    }
    std::string line;
    while (std::getline(maps, line)) {
        std::istringstream fields(line);
        std::string address, perms, offset, device, inode;
        if (!(fields >> address >> perms >> offset >> device >> inode)) {
            reason = "malformed controller memory map";
            return false;
        }
        if (perms.find('x') == std::string::npos) continue;
        std::string mapped;
        std::getline(fields, mapped);
        mapped.erase(0, mapped.find_first_not_of(' '));
        if (mapped == "[vdso]" || mapped == "[vsyscall]") continue;
        const bool deleted = mapped.size() > 10 &&
            mapped.compare(mapped.size() - 10, 10, " (deleted)") == 0;
        const bool trusted = deleted
            ? trusted_replaced_executable_mapping(mapped, device, inode)
            : !mapped.empty() && mapped[0] == '/' && secure_root_owned_path(mapped);
        if (!trusted) {
            reason = "controller has an untrusted executable memory mapping: " + mapped;
            return false;
        }
    }
    return true;
}

// PR_SET_DUMPABLE is applied by the controller at the start of main(), after
// exec and the dynamic loader. With Yama scope 0/1, a same-UID parent can trace
// its child before that point, dirty trusted private mappings, detach, and leave
// no current TracerPid/mapping evidence for the daemon to reject. Scope 2+
// closes that launch-time path for an unprivileged desktop peer. A configured
// MAC label is the supported alternative on systems that isolate the trusted
// controller in a domain other same-UID applications cannot enter.
static bool ptrace_scope_blocks_same_uid_launch(const char *text) {
    if (!text || !*text) return false;
    char *end = nullptr;
    errno = 0;
    const unsigned long scope = strtoul(text, &end, 10);
    while (end && (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n'))
        ++end;
    return !errno && end && !*end && scope >= 2;
}

static bool controller_launch_protection_active(std::string &reason) {
    if (!g_controller_peersec.empty()) return true;
    const int fd = open("/proc/sys/kernel/yama/ptrace_scope",
                        O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        reason = "controller requires Yama ptrace_scope >= 2 or an exact MAC label";
        return false;
    }
    char buffer[32] = {};
    const ssize_t used = read(fd, buffer, sizeof(buffer) - 1);
    close(fd);
    if (used <= 0) {
        reason = "controller ptrace launch policy is unavailable";
        return false;
    }
    if (!ptrace_scope_blocks_same_uid_launch(buffer)) {
        reason = "controller requires kernel.yama.ptrace_scope >= 2 or an exact MAC label";
        return false;
    }
    return true;
}

static bool controller_peer_allowed(int fd, const struct ucred &cred,
                                    std::string &reason) {
    if (cred.uid == 0) return true; // root already controls the daemon and its files
    if (cred.uid != g_owner_uid) {
        reason = "UID is not the configured controller UID";
        return false;
    }

    char proc_path[64], peer_path[PATH_MAX + 1];
    snprintf(proc_path, sizeof(proc_path), "/proc/%d/exe", cred.pid);
    const ssize_t n = readlink(proc_path, peer_path, PATH_MAX);
    if (n <= 0) {
        reason = "cannot resolve peer executable";
        return false;
    }
    peer_path[n] = '\0';

    char canonical_peer[PATH_MAX + 1];
    if (!realpath(peer_path, canonical_peer) || g_controller_exe != canonical_peer) {
        reason = "peer executable is not SENTINEL_CONTROLLER_EXE";
        return false;
    }

    struct stat st{};
    if (stat(canonical_peer, &st) != 0 || !S_ISREG(st.st_mode) ||
        !secure_root_owned_path(canonical_peer)) {
        reason = "controller executable is not a root-owned, non-writable regular file";
        return false;
    }
    if (initial_env_has_injection(cred.pid)) {
        reason = "controller was started with a code-injection environment";
        return false;
    }
    if (!controller_process_image_trusted(cred.pid, reason)) return false;
    if (!controller_launch_protection_active(reason)) return false;

    if (!g_controller_peersec.empty()) {
#ifdef SO_PEERSEC
        char label[512] = {};
        socklen_t label_len = sizeof(label);
        if (getsockopt(fd, SOL_SOCKET, SO_PEERSEC, label, &label_len) != 0) {
            reason = "SO_PEERSEC label is unavailable";
            return false;
        }
        const size_t used = label_len && label[label_len - 1] == '\0'
                          ? label_len - 1 : label_len;
        if (g_controller_peersec != std::string(label, used)) {
            reason = "SO_PEERSEC label does not match SENTINEL_CONTROLLER_PEERSEC";
            return false;
        }
#else
        reason = "SO_PEERSEC is not supported by this build";
        return false;
#endif
    }
    return true;
}

static bool peer_is_configured_controller(const struct ucred &cred) {
    char proc_path[64], peer_path[PATH_MAX + 1], canonical[PATH_MAX + 1];
    snprintf(proc_path, sizeof(proc_path), "/proc/%d/exe", cred.pid);
    const ssize_t used = readlink(proc_path, peer_path, PATH_MAX);
    if (used <= 0) return false;
    peer_path[used] = '\0';
    return realpath(peer_path, canonical) && g_controller_exe == canonical;
}

#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static int make_monitor_listener() {
    unlink(SENTINEL_MONITOR_SOCK);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    strncpy(address.sun_path, SENTINEL_MONITOR_SOCK,
            sizeof(address.sun_path) - 1);
    if (bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
        chmod(SENTINEL_MONITOR_SOCK, 0600) != 0 || listen(fd, 1) != 0) {
        close(fd);
        unlink(SENTINEL_MONITOR_SOCK);
        return -1;
    }
    return fd;
}

static bool monitor_peer_allowed(const struct ucred &cred, std::string &reason) {
    if (cred.uid != 0) {
        reason = "posture peer is not root";
        return false;
    }
    char proc_path[64], peer_path[PATH_MAX + 1];
    snprintf(proc_path, sizeof(proc_path), "/proc/%d/exe", cred.pid);
    const ssize_t used = readlink(proc_path, peer_path, PATH_MAX);
    if (used <= 0) {
        reason = "cannot resolve posture peer executable";
        return false;
    }
    peer_path[used] = '\0';
    char canonical[PATH_MAX + 1];
    if (!realpath(peer_path, canonical) || g_monitor_exe != canonical) {
        reason = "peer executable is not SENTINEL_MONITOR_EXE";
        return false;
    }
    struct stat st{};
    if (stat(canonical, &st) != 0 || !S_ISREG(st.st_mode) ||
        !secure_root_owned_path(canonical)) {
        reason = "posture executable is not a trusted root-owned file";
        return false;
    }
    if (initial_env_has_injection(cred.pid)) {
        reason = "posture service has a code-injection environment";
        return false;
    }
    return controller_process_image_trusted(cred.pid, reason);
}

static void drop_monitor() {
    if (g_monitor_fd >= 0) close(g_monitor_fd);
    g_monitor_fd = -1;
    g_monitor_rx.clear();
    g_monitor_snapshot_build.clear();
    g_monitor_in_snapshot = false;
    g_monitor_exec_resolution_requests.clear();
}

static void accept_monitor(int listener) {
    int fd = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (fd < 0) return;
    struct ucred cred{};
    socklen_t length = sizeof(cred);
    std::string reason;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &length) != 0 ||
        !monitor_peer_allowed(cred, reason) || g_monitor_fd >= 0) {
        fprintf(stderr, "sentinel-daemon: rejected posture relay pid %d: %s\n",
                cred.pid, reason.empty() ? "relay already connected" : reason.c_str());
        close(fd);
        return;
    }
    g_monitor_fd = fd;
    g_monitor_rx.clear();
    g_monitor_exec_resolution_requests.clear();
}

static std::vector<std::string> tab_fields(const std::string &line) {
    std::vector<std::string> fields;
    size_t start = 0;
    for (;;) {
        const size_t tab = line.find('\t', start);
        fields.push_back(line.substr(start, tab == std::string::npos
                                           ? std::string::npos : tab - start));
        if (tab == std::string::npos) break;
        start = tab + 1;
    }
    return fields;
}

static bool bounded_b64(const std::string &encoded) {
    std::string decoded;
    return sentinel_b64::decode_strict(encoded, decoded, 64u << 10);
}

static bool decimal_between(const std::string &text, unsigned long maximum) {
    if (text.empty()) return false;
    for (const unsigned char ch : text)
        if (!isdigit(ch)) return false;
    char *end = nullptr;
    errno = 0;
    const unsigned long value = strtoul(text.c_str(), &end, 10);
    return !errno && end && !*end && value <= maximum;
}

static bool decimal_u64(const std::string &text, uint64_t &value) {
    if (text.empty()) return false;
    for (const unsigned char ch : text)
        if (!isdigit(ch)) return false;
    char *end = nullptr;
    errno = 0;
    const unsigned long long parsed = strtoull(text.c_str(), &end, 10);
    if (errno || !end || *end) return false;
    value = static_cast<uint64_t>(parsed);
    return true;
}

static bool send_monitor_line(const std::string &line) {
    if (g_monitor_fd < 0 || line.size() > (8u << 10)) return false;
    const std::string framed = line + "\n";
    // The accepted relay descriptor is nonblocking and both service entry
    // points ignore SIGPIPE, so write() retains the required bounded behavior.
    const ssize_t sent = write(g_monitor_fd, framed.data(), framed.size());
    if (sent == static_cast<ssize_t>(framed.size())) return true;
    fprintf(stderr,
            "sentinel-daemon: posture resolver reply failed sent=%zd required=%zu errno=%d\n",
            sent, framed.size(), errno);
    drop_monitor();
    return false;
}

static bool monitor_exec_resolution_rate_available(long now) {
    constexpr size_t maximum = 64;
    constexpr long window_ms = 1000;
    while (!g_monitor_exec_resolution_requests.empty() &&
           now - g_monitor_exec_resolution_requests.front() >= window_ms)
        g_monitor_exec_resolution_requests.pop_front();
    if (g_monitor_exec_resolution_requests.size() >= maximum) return false;
    g_monitor_exec_resolution_requests.push_back(now);
    return true;
}

static bool process_monitor_exec_query(const std::vector<std::string> &fields) {
    if (fields.size() != 4 ||
        !decimal_between(fields[1], static_cast<unsigned long>(INT_MAX)))
        return false;
    uint64_t requested_starttime = 0, observation_id = 0;
    if (!decimal_u64(fields[2], requested_starttime) ||
        requested_starttime == 0 ||
        !decimal_u64(fields[3], observation_id) || observation_id == 0)
        return false;
    const int pid = static_cast<int>(strtoul(fields[1].c_str(), nullptr, 10));
    if (pid <= 0) return false;

    const std::string identity = std::to_string(pid) + "\t" + fields[2] +
                                 "\t" + fields[3];
    if (!monitor_exec_resolution_rate_available(now_ms())) {
        (void)send_monitor_line("PEXECMISS\t" + identity);
        return true;
    }
    const uint64_t before = process_starttime(pid);
    if (before == 0 || before != requested_starttime) {
        (void)send_monitor_line("PEXECMISS\t" + identity);
        return true;
    }
    char proc_path[64], executable[PATH_MAX + 1];
    snprintf(proc_path, sizeof(proc_path), "/proc/%d/exe", pid);
    const ssize_t used = readlink(proc_path, executable, PATH_MAX);
    const uint64_t after = process_starttime(pid);
    if (used <= 0 || after == 0 || after != requested_starttime) {
        (void)send_monitor_line("PEXECMISS\t" + identity);
        return true;
    }
    const std::string path(executable, static_cast<size_t>(used));
    (void)send_monitor_line("PEXECRESULT\t" + identity + "\t" +
                            sentinel_b64::encode(path));
    return true;
}

// Parse only posture frames. This function never dispatches into the firewall
// control parser, so even a compromised scanner cannot submit verdicts/rules.
static bool process_monitor_line(const std::string &line) {
    const std::vector<std::string> f = tab_fields(line);
    if (!f.empty() && f[0] == "PEXECQUERY")
        return process_monitor_exec_query(f);
    if (!f.empty() && f[0] == "PBEGIN" && f.size() == 7 && bounded_b64(f[1])) {
        for (size_t i = 2; i < f.size(); ++i)
            if (!decimal_between(f[i], 1000000)) return false;
        g_monitor_snapshot_build = line + "\n";
        g_monitor_in_snapshot = true;
        return true;
    }
    if (!f.empty() && f[0] == "PFINDING" && f.size() == 7 &&
        g_monitor_in_snapshot && decimal_between(f[1], SEV_CRITICAL)) {
        for (size_t i = 2; i < f.size(); ++i)
            if (!bounded_b64(f[i])) return false;
        if (g_monitor_snapshot_build.size() + line.size() + 6 > (1536u << 10))
            return false;
        g_monitor_snapshot_build += line + "\n";
        return true;
    }
    if (line == "PEND" && g_monitor_in_snapshot) {
        g_monitor_snapshot_build += "PEND\n";
        g_last_snapshot = g_monitor_snapshot_build;
        g_monitor_snapshot_build.clear();
        g_monitor_in_snapshot = false;
        if (g_client_fd >= 0)
            send_line(g_client_fd, g_last_snapshot.substr(0, g_last_snapshot.size() - 1));
        return true;
    }
    if (!f.empty() && f[0] == "PALERT" && f.size() == 6 &&
        decimal_between(f[1], SEV_CRITICAL) && bounded_b64(f[2]) &&
        bounded_b64(f[3]) && bounded_b64(f[4]) &&
        decimal_between(f[5], static_cast<unsigned long>(LONG_MAX))) {
        g_alert_history.push_back(line);
        if (g_alert_history.size() > MAX_ALERT_HISTORY) g_alert_history.pop_front();
        send_line(g_client_fd, line);
        return true;
    }
    if (line == "PALERTRESET") {
        g_alert_history.clear();
        send_line(g_client_fd, line);
        return true;
    }
    return false;
}

static void drain_monitor() {
    char buffer[8192];
    const ssize_t used = read(g_monitor_fd, buffer, sizeof(buffer));
    if (used <= 0) {
        if (used < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        drop_monitor();
        return;
    }
    g_monitor_rx.append(buffer, static_cast<size_t>(used));
    if (g_monitor_rx.size() > (1600u << 10)) {
        drop_monitor();
        return;
    }
    size_t newline;
    while ((newline = g_monitor_rx.find('\n')) != std::string::npos) {
        const std::string line = g_monitor_rx.substr(0, newline);
        g_monitor_rx.erase(0, newline + 1);
        if (line.size() > (512u << 10) || !process_monitor_line(line)) {
            fprintf(stderr, "sentinel-daemon: invalid posture relay frame; disconnecting\n");
            drop_monitor();
            return;
        }
    }
}
#endif

static void accept_client(int lsn) {
    int c = accept4(lsn, nullptr, nullptr, SOCK_CLOEXEC);
    if (c < 0) return;

    struct ucred cred; socklen_t len = sizeof(cred);
    if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        audit_write("controller_authentication_failure",
                    {{"reason", "SO_PEERCRED unavailable"}});
#endif
        close(c);
        return;
    }

    std::string reject_reason;
    if (!controller_peer_allowed(c, cred, reject_reason)) {
        fprintf(stderr,
                "sentinel-daemon: rejected control connection from uid %u pid %d: %s\n",
                (unsigned)cred.uid, cred.pid, reject_reason.c_str());
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        audit_write("controller_authentication_failure",
                    {{"reason", reject_reason}, {"uid", std::to_string(cred.uid)},
                     {"pid", std::to_string(cred.pid)}});
#endif
        close(c);
        return;
    }

    int flags = fcntl(c, F_GETFL, 0);
    if (flags < 0 || fcntl(c, F_SETFL, flags | O_NONBLOCK) != 0) {
        close(c);
        return;
    }

    if (g_client_fd >= 0) {
        // Root health probes must not race with or evict the real controller.
        // A one-frame response proves that this authenticated accept loop is
        // live while leaving the established GUI session untouched.
        if (cred.uid == 0) {
            const std::string hello = std::string("HELLO\t") + SENTINEL_VERSION + "\n";
            (void)send(c, hello.data(), hello.size(), MSG_NOSIGNAL);
            close(c);
            return;
        }
        // Never let a second process evict the authenticated controller. The
        // existing socket's HUP/error path will release it after a real exit.
        fprintf(stderr,
                "sentinel-daemon: rejected second controller connection from pid %d\n",
                cred.pid);
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        audit_write("controller_authentication_failure",
                    {{"reason", "authenticated controller already connected"},
                     {"uid", std::to_string(cred.uid)},
                     {"pid", std::to_string(cred.pid)}});
#endif
        close(c);
        return;
    }
    g_client_fd = c;
    g_rx.clear();
    g_tx.clear();
    g_tx_bytes = 0;
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
    audit_write("controller_authenticated",
                {{"uid", std::to_string(cred.uid)}, {"pid", std::to_string(cred.pid)}},
                false);
#endif
    diagnostic_note("controller-authenticated", "controller", 0, 0,
                    0, 0, 0, 0, false, "authenticated");
    (void)notify_systemd("STATUS=Firewall steady; authenticated controller connected");
    if (peer_is_configured_controller(cred) && !enable_revalidation()) {
        fprintf(stderr,
                "sentinel-daemon: could not enable pre-activation revalidation; "
                "the bounded fallback timer will retry\n");
    }
    send_line(g_client_fd, "HELLO\t" SENTINEL_VERSION);
    (void)send_rule_snapshot();
    // Replay the most recent posture snapshot so a freshly-opened GUI shows the
    // current state without waiting for the next scheduled scan.
    if (!g_last_snapshot.empty())
        send_line(g_client_fd, g_last_snapshot.substr(0, g_last_snapshot.size() - 1));
    send_line(g_client_fd, "PALERTRESET");
    for (const std::string &alert : g_alert_history) send_line(g_client_fd, alert);
}

static void on_stop_signal(int) {
    g_shutdown_requested = 1;
    g_stop = 1;
}

static void on_restart_signal(int) {
    g_shutdown_requested = 1;
    g_restart_requested = 1;
    g_stop = 1;
}

static bool should_preserve_policy(bool enforcement_failed) {
    return enforcement_failed || g_restart_requested || g_policy_consistency_failed;
}

static bool should_preserve_policy_after_startup_failure(bool replaced_existing) {
    // A replacement table still contains the no-bypass NFQUEUE rule. Leaving
    // it installed after userspace closes keeps traffic fail-closed until
    // systemd starts the next daemon. A failed first activation should retain
    // the historical cleanup behavior and remove the newly introduced policy.
    return replaced_existing;
}

static bool env_enabled(const char *name) {
    const char *value = getenv(name);
    if (!value || !*value) return false;
    return strcmp(value, "0") != 0 && strcasecmp(value, "false") != 0 &&
           strcasecmp(value, "no") != 0 && strcasecmp(value, "off") != 0;
}

#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
static unsigned audit_unsigned_env(const char *name, unsigned fallback,
                                   unsigned minimum, unsigned maximum) {
    const char *value = getenv(name);
    if (!value || !*value) return fallback;
    char *end = nullptr;
    errno = 0;
    const unsigned long parsed = strtoul(value, &end, 10);
    if (errno || !end || *end || parsed < minimum || parsed > maximum) {
        fprintf(stderr, "sentinel-daemon: ignoring invalid %s=%s\n", name, value);
        return fallback;
    }
    return static_cast<unsigned>(parsed);
}

static void initialize_audit() {
    if (env_enabled("SENTINEL_DISABLE_AUDIT")) {
        fprintf(stderr, "sentinel-daemon: persistent audit disabled by configuration\n");
        return;
    }
    if (mkdir("/var/log/sentinel", 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "sentinel-daemon: cannot create audit directory: %s\n",
                strerror(errno));
        return;
    }
    if (const char *privacy = getenv("SENTINEL_AUDIT_EXECUTABLE")) {
        if (strcmp(privacy, "full") == 0) g_audit_exe_privacy = AuditFieldPrivacy::Full;
        else if (strcmp(privacy, "basename") == 0)
            g_audit_exe_privacy = AuditFieldPrivacy::Basename;
        else if (strcmp(privacy, "omit") == 0)
            g_audit_exe_privacy = AuditFieldPrivacy::Omit;
        else
            fprintf(stderr, "sentinel-daemon: ignoring invalid SENTINEL_AUDIT_EXECUTABLE=%s\n",
                    privacy);
    }
    if (const char *dest = getenv("SENTINEL_AUDIT_DESTINATION")) {
        if (strcmp(dest, "full") == 0) g_audit_destination = true;
        else if (strcmp(dest, "omit") == 0) g_audit_destination = false;
        else
            fprintf(stderr, "sentinel-daemon: ignoring invalid SENTINEL_AUDIT_DESTINATION=%s\n",
                    dest);
    }

    sentinel_audit::Config config;
    config.path = SENTINEL_AUDIT_LOG;
    config.max_bytes = audit_unsigned_env("SENTINEL_AUDIT_MAX_BYTES", 8u << 20,
                                          64u << 10, 1u << 30);
    config.retained_files = audit_unsigned_env("SENTINEL_AUDIT_FILES", 4, 1, 16);
    config.rate_per_second = audit_unsigned_env("SENTINEL_AUDIT_RATE", 200, 1, 10000);
    config.burst = audit_unsigned_env("SENTINEL_AUDIT_BURST", 400, 1, 20000);
    std::string error;
    if (!g_audit.open(config, error)) {
        fprintf(stderr, "sentinel-daemon: persistent audit unavailable: %s\n",
                error.c_str());
        return;
    }
    audit_lifecycle("daemon_start", "initializing");
}
#endif

// Minimal sd_notify(3) client, kept local to avoid adding a libsystemd build
// dependency. Failure is fatal for READY because Type=notify must never claim
// startup success without delivering the readiness message.
static bool notify_systemd(const char *message) {
    const char *name = getenv("NOTIFY_SOCKET");
    if (!name || !*name) return true; // running outside systemd
    sockaddr_un address{};
    const size_t name_len = strlen(name);
    if (name_len >= sizeof(address.sun_path)) return false;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    address.sun_family = AF_UNIX;
    socklen_t address_len = 0;
    if (name[0] == '@') {
        address.sun_path[0] = '\0';
        memcpy(address.sun_path + 1, name + 1, name_len - 1);
        address_len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + name_len);
    } else {
        memcpy(address.sun_path, name, name_len + 1);
        address_len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + name_len + 1);
    }
    const size_t message_len = strlen(message);
    const ssize_t sent = sendto(fd, message, message_len, MSG_NOSIGNAL,
                                reinterpret_cast<sockaddr *>(&address),
                                address_len);
    const int saved = sent == static_cast<ssize_t>(message_len)
        ? 0 : (errno ? errno : EIO);
    const bool ok = sent == static_cast<ssize_t>(message_len);
    close(fd);
    if (!ok) errno = saved;
    return ok;
}

static void set_runtime_phase(const char *phase, const char *status) {
    g_runtime_diagnostics.set_phase(phase ? phase : "unknown");
    std::string message = "STATUS=";
    message += status ? status : (phase ? phase : "unknown");
    if (!notify_systemd(message.c_str()))
        diagnostic_note("status-notify-failure", phase, -1, errno);
}

static int run_health_check() {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 1;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    strncpy(address.sun_path, SENTINEL_SOCK, sizeof(address.sun_path) - 1);
    if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
        close(fd);
        return 1;
    }
    pollfd event{fd, POLLIN, 0};
    if (poll(&event, 1, 3000) <= 0 || !(event.revents & POLLIN)) {
        close(fd);
        return 1;
    }
    char reply[128] = {};
    const ssize_t used = recv(fd, reply, sizeof(reply) - 1, 0);
    close(fd);
    const std::string expected = std::string("HELLO\t") + SENTINEL_VERSION + "\n";
    return used >= static_cast<ssize_t>(expected.size()) &&
           std::string(reply, static_cast<size_t>(used)).find(expected) == 0 ? 0 : 1;
}

static int run_diagnostic_report() {
    const bool healthy = run_health_check() == 0;
    std::string report, error;
    if (!sentinel_diag::read_private_report(SENTINEL_DIAGNOSTIC_LOG,
                                            report, error)) {
        fprintf(stderr, "sentinel-daemon diagnostics: %s\n", error.c_str());
        return 1;
    }
    uint64_t requested_generation = 0;
    uint64_t nft_generation = 0;
    std::string manifest_text;
    bool manifest_present = false;
    std::string generation_error;
    sentinel_policy_generation::Manifest manifest;
    if (read_policy_file(SENTINEL_POLICY_STATE, 4096, true, manifest_text,
                         manifest_present, generation_error) &&
        manifest_present &&
        sentinel_policy_generation::parse(manifest_text, manifest))
        requested_generation = manifest.generation;
    std::string runtime_text;
    bool runtime_present = false;
    generation_error.clear();
    if (read_policy_file(SENTINEL_RUNTIME_POLICY_GENERATION, 4096, true,
                         runtime_text, runtime_present, generation_error) &&
        runtime_present)
        (void)parse_runtime_generation(runtime_text, nft_generation);
    sentinel_kernel_policy::Snapshot active_kernel;
    std::string kernel_error;
    const sentinel_kernel_policy::OpenResult kernel_result =
        sentinel_kernel_policy::inspect_linux_active(active_kernel, kernel_error);
    const char *kernel_status = "unavailable";
    if (kernel_result == sentinel_kernel_policy::OpenResult::Found)
        kernel_status = active_kernel.generation == requested_generation
            ? "ready" : "generation-mismatch";
    else if (kernel_result == sentinel_kernel_policy::OpenResult::Missing)
        kernel_status = "not-published";
    else if (kernel_result == sentinel_kernel_policy::OpenResult::Unsupported)
        kernel_status = "unsupported";
    else
        kernel_status = "invalid";
    printf("sentinel_version=%s\nhealth=%s\n", SENTINEL_VERSION,
           healthy ? "active" : "inactive");
    printf("requested_policy_generation=%s\n",
           requested_generation ? std::to_string(requested_generation).c_str()
                                : "unavailable");
    printf("active_nft_policy_generation=%s\n",
           nft_generation ? std::to_string(nft_generation).c_str()
                          : "unavailable");
    printf("active_kernel_policy_generation=%s\n",
           active_kernel.generation
               ? std::to_string(active_kernel.generation).c_str()
               : "unavailable");
    printf("kernel_policy_status=%s\n", kernel_status);
    if (!kernel_error.empty())
        printf("kernel_policy_detail=%s\n", kernel_error.c_str());
    std::string provenance_report;
    bool provenance_present = false;
    std::string provenance_error;
    if (read_policy_file(SENTINEL_PROVENANCE_STATUS, 16384, true,
                         provenance_report, provenance_present,
                         provenance_error) && provenance_present) {
        fwrite(provenance_report.data(), 1, provenance_report.size(), stdout);
        if (!provenance_report.empty() && provenance_report.back() != '\n')
            putchar('\n');
    } else {
        printf("provenance_classification_schema=unavailable\n"
               "provenance_enforcement=audit-only\n"
               "provenance_transport_status=unavailable\n"
               "provenance_supported_hooks=unavailable\n"
               "provenance_approved_plugin_status=unavailable\n"
               "provenance_live_tasks=unavailable\n"
               "provenance_task_high_water=unavailable\n"
               "provenance_live_mappings=unavailable\n"
               "provenance_mapping_high_water=unavailable\n"
               "provenance_queue_occupancy_bytes=unavailable\n"
               "provenance_queue_high_water_bytes=unavailable\n"
               "provenance_events_emitted=unavailable\n"
               "provenance_events_consumed=unavailable\n"
               "provenance_events_total=unavailable\n"
               "provenance_events_duplicate=unavailable\n"
               "provenance_events_reordered=unavailable\n"
               "provenance_events_dropped=unavailable\n"
               "provenance_events_invalid=unavailable\n"
               "provenance_pruned_tasks=unavailable\n"
               "provenance_prune_checked_last=unavailable\n"
               "provenance_prune_removed_last=unavailable\n"
               "provenance_prune_candidates=unavailable\n"
               "provenance_last_prune=unavailable\n"
               "provenance_uncertain_tasks=unavailable\n"
               "provenance_class_stable_verified_tasks=unavailable\n"
               "provenance_class_changed_code_tasks=unavailable\n"
               "provenance_class_writable_executable_tasks=unavailable\n"
               "provenance_class_memfd_executable_tasks=unavailable\n"
               "provenance_class_deleted_executable_tasks=unavailable\n"
               "provenance_class_approved_plugin_tasks=unavailable\n"
               "provenance_class_jit_activity_tasks=unavailable\n"
               "provenance_class_unsupported_tasks=unavailable\n"
               "provenance_class_unresolved_tasks=unavailable\n"
               "provenance_class_uncertain_tasks=unavailable\n"
               "provenance_classification_observations_stable_verified=unavailable\n"
               "provenance_classification_observations_changed_code=unavailable\n"
               "provenance_classification_observations_writable_executable=unavailable\n"
               "provenance_classification_observations_memfd_executable=unavailable\n"
               "provenance_classification_observations_deleted_executable=unavailable\n"
               "provenance_classification_observations_approved_plugin=unavailable\n"
               "provenance_classification_observations_jit_activity=unavailable\n"
               "provenance_classification_observations_unsupported=unavailable\n"
               "provenance_classification_observations_unresolved=unavailable\n"
               "provenance_classification_observations_uncertain=unavailable\n"
               "provenance_latency_samples=unavailable\n"
               "provenance_latency_p50_us=unavailable\n"
               "provenance_latency_p95_us=unavailable\n"
               "provenance_latency_p99_us=unavailable\n"
               "provenance_latency_max_us=unavailable\n"
               "provenance_daemon_cpu_ms=unavailable\n"
               "provenance_daemon_peak_rss_kib=unavailable\n"
               "provenance_last_reconciliation=unavailable\n");
    }
    if (report.empty()) printf("last_failure=none\n");
    else {
        printf("last_failure_json=");
        fwrite(report.data(), 1, report.size(), stdout);
        if (report.back() != '\n') putchar('\n');
    }
    return healthy ? 0 : 2;
}

#ifndef SENTINEL_FIREWALL_BUILD
static std::vector<std::string> monitor_relay_fields(const std::string &line) {
    std::vector<std::string> fields;
    size_t start = 0;
    for (;;) {
        const size_t tab = line.find('\t', start);
        fields.push_back(line.substr(start, tab == std::string::npos
                                           ? std::string::npos : tab - start));
        if (tab == std::string::npos) break;
        start = tab + 1;
    }
    return fields;
}

static bool monitor_decimal_identity(const std::string &text, uint64_t maximum,
                                     uint64_t &value) {
    if (text.empty()) return false;
    for (const unsigned char ch : text)
        if (!isdigit(ch)) return false;
    char *end = nullptr;
    errno = 0;
    const unsigned long long parsed = strtoull(text.c_str(), &end, 10);
    if (errno || !end || *end || parsed > maximum) return false;
    value = static_cast<uint64_t>(parsed);
    return true;
}

static bool process_exec_resolution_reply(const std::string &line) {
    const std::vector<std::string> fields = monitor_relay_fields(line);
    const bool result = fields.size() == 5 && fields[0] == "PEXECRESULT";
    const bool miss = fields.size() == 4 && fields[0] == "PEXECMISS";
    if (!result && !miss) return false;
    uint64_t pid_value = 0, starttime = 0, observation_id = 0;
    if (!monitor_decimal_identity(fields[1], INT_MAX, pid_value) ||
        pid_value == 0 ||
        !monitor_decimal_identity(fields[2], UINT64_MAX, starttime) ||
        starttime == 0 ||
        !monitor_decimal_identity(fields[3], UINT64_MAX, observation_id) ||
        observation_id == 0)
        return false;
    const int pid = static_cast<int>(pid_value);
    const auto pending = g_exec_resolution_pending.find(pid);
    if (pending == g_exec_resolution_pending.end() ||
        pending->second.starttime != starttime ||
        pending->second.observation_id != observation_id)
        return true; // valid but stale after PID reuse or a later EXEC event
    g_exec_resolution_pending.erase(pending);
    if (miss) {
        note_exec_identity_miss(pid, EACCES);
        return true;
    }
    std::string path;
    if (!sentinel_b64::decode_strict(fields[4], path, PATH_MAX) || path.empty() ||
        path.find('\0') != std::string::npos)
        return false;
    // Bind consumption to the same process lifetime too. The observation ID
    // above rejects a reply superseded by a later connector EXEC; this final
    // check rejects a result delivered after task exit or PID reuse.
    if (process_starttime(pid) != starttime) {
        note_exec_identity_miss(pid, ESRCH);
        return true;
    }
    handle_resolved_exec_event(pid, path);
    return true;
}
#endif

#ifdef SENTINEL_MONITOR_BUILD
static bool connect_posture_relay() {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    strncpy(address.sun_path, SENTINEL_MONITOR_SOCK,
            sizeof(address.sun_path) - 1);
    if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
        close(fd);
        return false;
    }
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        close(fd);
        return false;
    }
    g_client_fd = fd;
    g_rx.clear();
    g_tx.clear();
    g_tx_bytes = 0;
    g_exec_resolution_pending.clear();
    send_line(fd, "PALERTRESET");
    if (!g_last_snapshot.empty())
        send_line(fd, g_last_snapshot.substr(0, g_last_snapshot.size() - 1));
    for (const std::string &alert : g_alert_history) send_line(fd, alert);
    return g_client_fd >= 0;
}

static void drain_relay_requests() {
    char buffer[8192];
    const ssize_t used = read(g_client_fd, buffer, sizeof(buffer));
    if (used <= 0) {
        if (used < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        drop_client("posture-relay-gone");
        return;
    }
    g_rx.append(buffer, static_cast<size_t>(used));
    if (g_rx.size() > (16u << 10)) {
        drop_client("posture-relay-invalid");
        return;
    }
    size_t newline;
    while ((newline = g_rx.find('\n')) != std::string::npos) {
        const std::string line = g_rx.substr(0, newline);
        g_rx.erase(0, newline + 1);
        if (line.size() > (8u << 10)) {
            drop_client("posture-relay-invalid");
            return;
        }
        if (line == "SCANNOW") kick_scan_if_due(true);
        else if (process_exec_resolution_reply(line)) {}
        else {
            drop_client("posture-relay-invalid");
            return;
        }
    }
}

int main(int, char **) {
    if (geteuid() != 0) {
        fprintf(stderr, "sentinel-monitor must run as root.\n");
        return 1;
    }
    signal(SIGINT, on_stop_signal);
    signal(SIGTERM, on_stop_signal);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_DFL);
    if (const char *interval = getenv("SENTINEL_SCAN_INTERVAL")) {
        char *end = nullptr;
        errno = 0;
        const long seconds = strtol(interval, &end, 10);
        if (!errno && end && !*end && seconds >= 5 && seconds <= LONG_MAX / 1000L)
            g_scan_interval_ms = seconds * 1000L;
        else
            fprintf(stderr, "sentinel-monitor: ignoring invalid scan interval: %s\n",
                    interval);
    }
    if (!env_enabled("SENTINEL_DISABLE_EXEC_WATCH")) g_exec_fd = init_exec_watch();
    if (!env_enabled("SENTINEL_DISABLE_AUTH_WATCH")) init_auth_watch();
    kick_scan_if_due(true);
    bool ready_sent = false;
    while (!g_stop) {
        if (g_client_fd < 0 && connect_posture_relay() && !ready_sent) {
            ready_sent = notify_systemd(
                "READY=1\nSTATUS=Posture scan and monitoring relay are ready");
            if (!ready_sent) {
                fprintf(stderr, "sentinel-monitor: could not signal readiness\n");
                g_stop = 1;
            }
        }
        pollfd fds[3];
        int count = 0;
        const int relay_snapshot = g_client_fd;
        if (relay_snapshot >= 0) {
            fds[count].fd = relay_snapshot;
            fds[count].events = POLLIN | (g_tx.empty() ? 0 : POLLOUT);
            ++count;
        }
        if (g_exec_fd >= 0) {
            fds[count].fd = g_exec_fd; fds[count].events = POLLIN; ++count;
        }
        if (g_auth_fd >= 0) {
            fds[count].fd = g_auth_fd; fds[count].events = POLLIN; ++count;
        }
        if (poll(fds, count, 1000) < 0 && errno != EINTR) {
            fprintf(stderr, "sentinel-monitor: poll failed: %s\n", strerror(errno));
            break;
        }
        // Kernel EXEC notifications supersede broker observations. Drain them
        // first so a queued re-exec invalidates the older reply before use.
        for (int i = 0; i < count; ++i)
            if (fds[i].fd == g_exec_fd && (fds[i].revents & POLLIN))
                drain_exec_watch();
        for (int i = 0; i < count; ++i) {
            if (!fds[i].revents) continue;
            if (fds[i].fd == relay_snapshot && g_client_fd == relay_snapshot) {
                if (fds[i].revents & POLLIN) drain_relay_requests();
                if (g_client_fd == relay_snapshot && (fds[i].revents & POLLOUT))
                    flush_client_output();
                if (g_client_fd == relay_snapshot &&
                    (fds[i].revents & (POLLERR | POLLHUP | POLLNVAL)))
                    drop_client("posture-relay-gone");
            } else if (fds[i].fd == g_exec_fd && (fds[i].revents & POLLIN)) {
                continue;
            } else if (fds[i].fd == g_auth_fd &&
                       (fds[i].revents & (POLLIN | POLLHUP | POLLERR))) {
                drain_auth_watch();
            }
        }
        collect_finished_scan();
        check_exec_watch_ack_timeout();
        expire_exec_resolutions();
        publish_exec_watch_counters_if_due();
        kick_scan_if_due(false);
    }
    (void)notify_systemd("STOPPING=1\nSTATUS=Stopping posture monitor");
    g_stop = 1;
    if (g_exec_fd >= 0) close(g_exec_fd);
    if (g_auth_fd >= 0) close(g_auth_fd);
    if (g_auth_pid > 0) { kill(g_auth_pid, SIGTERM); waitpid(g_auth_pid, nullptr, 0); }
    if (g_scan_thread.joinable()) g_scan_thread.join();
    {
        std::lock_guard<std::mutex> lock(g_scan_mtx);
        if (g_scan_ready) { scan_report_free(g_scan_ready); g_scan_ready = nullptr; }
    }
    if (g_client_fd >= 0) close(g_client_fd);
    return 0;
}
#else
int main(int argc, char **argv) {
    if (geteuid() != 0) { fprintf(stderr, "sentinel-daemon must run as root.\n"); return 1; }
    if (argc == 2 && strcmp(argv[1], "--health") == 0)
        return run_health_check();
    if (argc == 2 && strcmp(argv[1], "--diagnostics") == 0)
        return run_diagnostic_report();

    g_nfq_counters = {};
    g_nfq_callback_failure = {};
    g_enforcement_failure_class.clear();
    g_enforcement_failure_result = 0;
    g_enforcement_failure_errno = 0;
    g_runtime_diagnostics.reset(std::to_string(getpid()) + "-" +
                                std::to_string(now_ms()));

    initialize_audit();
    set_runtime_phase("configuration-validation", "Validating protected configuration");

    if (const char *policy = getenv("SENTINEL_FSVERITY_POLICY")) {
        if (strcmp(policy, "optional") == 0 || !*policy) {
            g_require_fsverity_allows = false;
        } else if (strcmp(policy, "required") == 0) {
            g_require_fsverity_allows = true;
        } else {
            fprintf(stderr,
                    "sentinel-daemon: SENTINEL_FSVERITY_POLICY must be optional or required\n");
            persist_startup_diagnostic("configuration-invalid",
                                       "fsverity-policy", EINVAL);
            return 1;
        }
    }

    BpfAttributor bpf;
    g_bpf = &bpf;
    g_kernel_policy_maps = std::make_unique<sentinel_kernel_policy::Manager>(
        sentinel_kernel_policy::make_linux_backend());
    if (env_enabled("SENTINEL_DISABLE_BPF"))
        g_kernel_policy_maps->disable("disabled-with-bpf-attribution");

    signal(SIGINT, on_stop_signal);
    signal(SIGTERM, on_stop_signal);
    signal(SIGUSR1, on_restart_signal);
    signal(SIGPIPE, SIG_IGN);
    // Leave SIGCHLD at its default. Setting it to SIG_IGN makes the kernel
    // auto-reap every child, which breaks g_spawn_sync() in the posture scanner:
    // its internal waitpid() then fails with ECHILD on every command it runs
    // (flooding the journal and discarding each command's exit status). We reap
    // the one long-lived child we fork ourselves — the journalctl auth-watch —
    // explicitly in drain_auth_watch() and at shutdown instead.
    signal(SIGCHLD, SIG_DFL);

#ifndef SENTINEL_FIREWALL_BUILD
    if (const char *iv = getenv("SENTINEL_SCAN_INTERVAL")) {
        char *end = nullptr;
        errno = 0;
        long s = strtol(iv, &end, 10);
        if (!errno && end && !*end && s >= 5 && s <= LONG_MAX / 1000L)
            g_scan_interval_ms = s * 1000L;
        else
            fprintf(stderr,
                    "sentinel-daemon: ignoring invalid SENTINEL_SCAN_INTERVAL=%s\n",
                    iv);
    }
#endif

    const char *owner_env = getenv("SENTINEL_ALLOW_UID");
    if (!owner_env || !*owner_env) {
        fprintf(stderr, "sentinel-daemon: SENTINEL_ALLOW_UID must pin the trusted GUI user\n");
        persist_startup_diagnostic("configuration-invalid", "owner-uid", EINVAL);
        return 1;
    }
    char *owner_end = nullptr;
    errno = 0;
    unsigned long owner = strtoul(owner_env, &owner_end, 10);
    if (errno || !owner_end || *owner_end || owner == 0 || owner > UINT32_MAX) {
        fprintf(stderr, "sentinel-daemon: invalid SENTINEL_ALLOW_UID: %s\n", owner_env);
        persist_startup_diagnostic("configuration-invalid", "owner-uid", EINVAL);
        return 1;
    }
    g_owner_uid = (uid_t)owner;

    const char *controller_env = getenv("SENTINEL_CONTROLLER_EXE");
    if (!controller_env || controller_env[0] != '/') {
        fprintf(stderr,
                "sentinel-daemon: SENTINEL_CONTROLLER_EXE must be an absolute path\n");
        persist_startup_diagnostic("configuration-invalid", "controller-path", EINVAL);
        return 1;
    }
    char controller_real[PATH_MAX + 1];
    if (!realpath(controller_env, controller_real)) {
        const int saved = errno;
        fprintf(stderr, "sentinel-daemon: cannot resolve controller executable %s: %s\n",
                controller_env, strerror(saved));
        persist_startup_diagnostic("configuration-invalid", "controller-realpath", saved);
        return 1;
    }
    g_controller_exe = controller_real;
    g_debug_firewall = env_enabled("SENTINEL_DEBUG_FIREWALL");
    struct stat controller_st{};
    if (stat(controller_real, &controller_st) != 0 ||
        !S_ISREG(controller_st.st_mode) ||
        !secure_root_owned_path(controller_real)) {
        fprintf(stderr,
                "sentinel-daemon: controller executable must be a root-owned, "
                "non-writable file beneath trusted directories: %s\n",
                controller_real);
        persist_startup_diagnostic("configuration-invalid", "controller-trust", EPERM);
        return 1;
    }
    if (const char *label = getenv("SENTINEL_CONTROLLER_PEERSEC"))
        g_controller_peersec = label;

    std::string approved_plugin_error;
    if (!load_provenance_approved_plugins(
            getenv("SENTINEL_PROVENANCE_APPROVED_PLUGINS"),
            approved_plugin_error))
        fprintf(stderr,
                "sentinel-daemon: provenance approved-plugin configuration "
                "ignored (%s); classification remains audit-only\n",
                approved_plugin_error.c_str());

#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
    const char *monitor_env = getenv("SENTINEL_MONITOR_EXE");
    if (!monitor_env || monitor_env[0] != '/') {
        fprintf(stderr, "sentinel-daemon: SENTINEL_MONITOR_EXE must be absolute\n");
        persist_startup_diagnostic("configuration-invalid", "monitor-path", EINVAL);
        return 1;
    }
    char monitor_real[PATH_MAX + 1];
    if (!realpath(monitor_env, monitor_real) ||
        !secure_root_owned_path(monitor_real)) {
        fprintf(stderr, "sentinel-daemon: posture executable is not trusted: %s\n",
                monitor_env);
        persist_startup_diagnostic("configuration-invalid", "monitor-trust", EPERM);
        return 1;
    }
    g_monitor_exe = monitor_real;
#endif
    set_runtime_phase("configuration-validated", "Protected configuration validated");

    struct stat uncertain_st{};
    errno = 0;
    if (lstat(SENTINEL_POLICY_UNCERTAIN, &uncertain_st) == 0) {
        fprintf(stderr,
                "sentinel-daemon: policy-uncertain marker present; installing "
                "emergency lockdown instead of loading rules\n");
        if (!install_emergency_lockdown())
            fprintf(stderr,
                    "sentinel-daemon: CRITICAL: emergency lockdown failed\n");
        persist_startup_diagnostic("policy-uncertain", "uncertainty-marker", EBUSY);
        return 1;
    }
    if (errno != ENOENT) {
        const int saved = errno;
        fprintf(stderr,
                "sentinel-daemon: cannot inspect policy-uncertain marker: %s\n",
                strerror(saved));
        (void)install_emergency_lockdown();
        persist_startup_diagnostic("policy-uncertain", "uncertainty-marker", saved);
        return 1;
    }

    std::string rule_error;
    if (!load_rules(rule_error) || !pin_legacy_rule_hashes(rule_error) ||
        !migrate_unsafe_starter_allows(rule_error)) {
        fprintf(stderr, "sentinel-daemon: unsafe rule store: %s\n", rule_error.c_str());
        audit_lifecycle("policy_load_failure", rule_error.c_str());
        persist_startup_diagnostic("policy-load-failure", "rule-store", EINVAL);
        return 1;
    }
    std::string mark_error;
    if (!initialize_mark_registry(mark_error)) {
        fprintf(stderr, "sentinel-daemon: unsafe connection-mark registry: %s\n",
                mark_error.c_str());
        persist_startup_diagnostic("policy-load-failure", "mark-registry", EINVAL);
        return 1;
    }
    std::string generation_error;
    if (!initialize_policy_generation(generation_error)) {
        fprintf(stderr, "sentinel-daemon: unsafe policy generation: %s\n",
                generation_error.c_str());
        audit_lifecycle("policy_load_failure", generation_error.c_str());
        persist_startup_diagnostic("policy-load-failure",
                                   "policy-generation", EINVAL);
        // A pre-commit environmental failure (for example, a missing writable
        // StateDirectory) has not made durable policy ambiguous. Fail closed,
        // but do not create .policy-uncertain and poison a safe downgrade.
        if (g_policy_commit_uncertain.load()) {
            fail_policy_consistency(generation_error);
        } else if (!install_emergency_lockdown()) {
            fprintf(stderr,
                    "sentinel-daemon: CRITICAL: emergency lockdown failed\n");
        }
        return 1;
    }
    if (!reconcile_runtime_policy_generation(generation_error)) {
        fprintf(stderr,
                "sentinel-daemon: policy generation reconciliation failed: %s\n",
                generation_error.c_str());
        audit_lifecycle("policy_load_failure", generation_error.c_str());
        persist_startup_diagnostic("policy-load-failure",
                                   "policy-generation-reconciliation", EINVAL);
        if (g_policy_commit_uncertain.load()) {
            fail_policy_consistency(generation_error);
        } else if (!install_emergency_lockdown()) {
            fprintf(stderr,
                    "sentinel-daemon: CRITICAL: emergency lockdown failed\n");
        }
        return 1;
    }
    if (!env_enabled("SENTINEL_DISABLE_BPF")) {
        std::string kernel_policy_error;
        const bool kernel_policy_ready =
            reconcile_current_kernel_policy_mirror(kernel_policy_error);
        const sentinel_kernel_policy::State kernel_state = kernel_policy_state();
        diagnostic_note(kernel_policy_ready ? "kernel-policy-ready"
                                            : "kernel-policy-degraded",
                        "kernel-policy-reconciliation",
                        kernel_policy_ready ? 0 : -1,
                        kernel_policy_ready ? 0 : (errno ? errno : EOPNOTSUPP),
                        0, 0, 0, 0, false, "",
                        sentinel_kernel_policy::status_name(kernel_state.status));
        if (!kernel_policy_ready)
            fprintf(stderr,
                    "sentinel-daemon: immutable kernel policy mirror unavailable "
                    "(%s); nftables/NFQUEUE remains authoritative\n",
                    kernel_policy_error.empty() ? kernel_state.detail.c_str()
                                                : kernel_policy_error.c_str());
    }
    set_runtime_phase("durable-policy-loaded",
        ("Policy generation " + std::to_string(g_policy_generation.load()) +
         " validated").c_str());

    struct nfq_handle *h = nfq_open();
    if (!h) {
        const int saved = errno;
        fprintf(stderr, "nfq_open failed: %s\n", strerror(saved));
        persist_startup_diagnostic("nfqueue-open-failure", "nfq-open", saved);
        return 1;
    }
    nfq_unbind_pf(h, AF_INET);
    nfq_unbind_pf(h, AF_INET6);
    if (nfq_bind_pf(h, AF_INET) < 0 || nfq_bind_pf(h, AF_INET6) < 0) {
        const int saved = errno;
        fprintf(stderr, "nfq_bind_pf failed: %s\n", strerror(saved));
        persist_startup_diagnostic("nfqueue-bind-failure", "nfq-bind-pf", saved,
                                   nfq_fd(h));
        nfq_close(h); return 1;
    }
    struct nfq_q_handle *qh = nfq_create_queue(h, SENTINEL_QUEUE_NUM, &cb, nullptr);
    if (!qh) {
        const int saved = errno;
        fprintf(stderr, "nfq_create_queue failed queue=%d errno=%d (%s)\n",
                SENTINEL_QUEUE_NUM, saved, strerror(saved));
        persist_startup_diagnostic("nfqueue-create-failure", "nfq-create-queue",
                                   saved, nfq_fd(h));
        nfq_close(h); return 1;
    }
    if (nfq_set_mode(qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
        const int saved = errno;
        fprintf(stderr, "nfq_set_mode failed: %s\n", strerror(saved));
        persist_startup_diagnostic("nfqueue-config-failure", "nfq-copy-mode",
                                   saved, nfq_fd(h));
        nfq_destroy_queue(qh); nfq_close(h); return 1;
    }
    bool nfq_uid_metadata = true;
    if (nfq_set_queue_flags(qh, NFQA_CFG_F_UID_GID, NFQA_CFG_F_UID_GID) < 0) {
        nfq_uid_metadata = false;
        fprintf(stderr, "sentinel-daemon: NFQUEUE UID metadata unavailable (%s); "
                        "eBPF correlation will use /proc fallback\n", strerror(errno));
    }
    if (nfq_set_queue_maxlen(qh, 4096) < 0)
        fprintf(stderr, "sentinel-daemon: warning: could not increase NFQUEUE length: %s\n", strerror(errno));
    g_qh = qh;

    int qfd = nfq_fd(h);
    set_runtime_phase("nfqueue-bound", "NFQUEUE is bound and configured");

    // Under load NFQUEUE can overrun the netlink receive buffer; asking the kernel
    // not to deliver ENOBUFS keeps the queue flowing instead of dropping us into
    // an error path on every burst.
#ifdef NETLINK_NO_ENOBUFS
    { int one = 1; setsockopt(qfd, SOL_NETLINK, NETLINK_NO_ENOBUFS, &one, sizeof(one)); }
#endif

    int lsn = make_listener();
    if (lsn < 0) {
        const int saved = errno ? errno : EIO;
        // Without the control socket no GUI can approve new destinations.
        // Refuse to run rather than leave behind a misleading partial service.
        fprintf(stderr, "sentinel-daemon: could not create %s; refusing to run "
                "with the firewall effectively disabled\n", SENTINEL_SOCK);
        persist_startup_diagnostic("control-socket-failure", "controller-listener",
                                   saved, qfd);
        nfq_destroy_queue(qh); nfq_close(h);
        return 1;
    }

#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
    int monitor_lsn = make_monitor_listener();
    if (monitor_lsn < 0) {
        const int saved = errno ? errno : EIO;
        fprintf(stderr, "sentinel-daemon: could not create private posture relay\n");
        persist_startup_diagnostic("control-socket-failure", "monitor-listener",
                                   saved, qfd);
        close(lsn); unlink(SENTINEL_SOCK);
        nfq_destroy_queue(qh); nfq_close(h);
        return 1;
    }
#endif
    set_runtime_phase("control-sockets-ready", "Controller and posture sockets are ready");

#ifndef SENTINEL_FIREWALL_BUILD
    if (!env_enabled("SENTINEL_DISABLE_EXEC_WATCH")) g_exec_fd = init_exec_watch();
    if (!env_enabled("SENTINEL_DISABLE_AUTH_WATCH")) init_auth_watch();
#endif

    // Capture only an actual fail-closed policy handoff. A first activation
    // has no prior Sentinel enforcement boundary to vouch for open sockets.
    if (nft_table_exists()) snapshot_handoff_sockets();
    else g_handoff_sockets.clear();
    set_runtime_phase("handoff-captured", "Restart handoff identities captured");

    // Only replace the nftables table after the queue and control socket are
    // ready. A second daemon that loses the queue race must not tear down the
    // policy belonging to the already-running instance.
    bool replaced_existing_policy = false;
    if (!install_nft(&replaced_existing_policy)) {
        fprintf(stderr, "sentinel-daemon: failed to install nftables policy; refusing to run\n");
        audit_lifecycle("policy_install_failure", "nftables-policy-install-failed");
        persist_startup_diagnostic("policy-install-failure", "nftables-transaction",
                                   EIO, qfd);
        close(lsn); unlink(SENTINEL_SOCK);
        nfq_destroy_queue(qh); nfq_close(h);
        return 1;
    }
    if (!publish_runtime_policy_generation(generation_error)) {
        fprintf(stderr,
                "sentinel-daemon: could not publish active policy generation: %s\n",
                generation_error.c_str());
        audit_lifecycle("policy_install_failure",
                        "active-generation-publication-failed");
        persist_startup_diagnostic("policy-install-failure",
                                   "active-generation-publication", EIO, qfd);
        close(lsn); unlink(SENTINEL_SOCK);
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        drop_monitor();
        close(monitor_lsn);
        unlink(SENTINEL_MONITOR_SOCK);
#endif
        nfq_destroy_queue(qh); nfq_close(h);
        fail_policy_consistency(generation_error);
        return 1;
    }
    set_runtime_phase("policy-installed", "Atomic nftables policy installed");

    std::string mark_worker_error;
    if (!start_mark_worker(mark_worker_error)) {
        fprintf(stderr, "sentinel-daemon: %s; refusing to run\n",
                mark_worker_error.c_str());
        audit_lifecycle("mark_worker_failure", mark_worker_error.c_str());
        persist_startup_diagnostic("mark-worker-failure", "mark-worker-start",
                                   EAGAIN, qfd);
        close(lsn); unlink(SENTINEL_SOCK);
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        drop_monitor();
        close(monitor_lsn);
        unlink(SENTINEL_MONITOR_SOCK);
#endif
        nfq_destroy_queue(qh); nfq_close(h);
        if (!should_preserve_policy_after_startup_failure(
                replaced_existing_policy))
            remove_nft();
        return 1;
    }

    std::string bpf_error;
    if (!env_enabled("SENTINEL_DISABLE_BPF") && nfq_uid_metadata &&
        !g_bpf->start(bpf_error, true))
        fprintf(stderr, "sentinel-daemon: eBPF attribution unavailable (%s); using /proc fallback\n",
                bpf_error.c_str());
    set_runtime_phase("attribution-ready",
                      g_bpf->active() ? "eBPF attribution is ready" :
                                        "Attribution fallback is ready; eBPF unavailable");

    fprintf(stderr, "sentinel-daemon %s up — queue %d, socket %s, eBPF %s, "
                    "fs-verity policy %s\n",
            SENTINEL_VERSION, SENTINEL_QUEUE_NUM, SENTINEL_SOCK,
            g_bpf->active() ? "on" : "off",
            g_require_fsverity_allows ? "required" : "optional");
    audit_lifecycle("policy_installed", g_bpf->active() ? "ebpf-on" : "ebpf-off");
    persist_provenance_status(true);

    if (!notify_systemd("READY=1\nSTATUS=Firewall policy, NFQUEUE, controller socket, and attribution are ready")) {
        const int saved = errno ? errno : EIO;
        fprintf(stderr, "sentinel-daemon: could not signal readiness to systemd\n");
        audit_lifecycle("policy_readiness_failure", "sd-notify-failed");
        persist_startup_diagnostic("readiness-notify-failure", "sd-notify-ready",
                                   saved, qfd);
        close(lsn); unlink(SENTINEL_SOCK);
        stop_mark_worker();
        nfq_destroy_queue(qh); nfq_close(h);
        if (!should_preserve_policy_after_startup_failure(
                replaced_existing_policy))
            remove_nft();
        g_bpf->stop();
        return 1;
    }
    g_runtime_diagnostics.set_phase("steady-state");

    std::array<char, 128u << 10> pktbuf{};
    bool enforcement_failed = false;
    while (!g_stop) {
        struct pollfd fds[9];
        int n = 0;
        fds[n].fd = qfd;  fds[n].events = POLLIN; n++;
        if (lsn >= 0)         { fds[n].fd = lsn;         fds[n].events = POLLIN; n++; }
        if (g_client_fd >= 0) {
            fds[n].fd = g_client_fd;
            fds[n].events = POLLIN | (g_tx.empty() ? 0 : POLLOUT);
            n++;
        }
        if (g_bpf->provenance_active()) {
            fds[n].fd = g_bpf->provenance_poll_fd();
            fds[n].events = POLLIN;
            n++;
        }
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
        fds[n].fd = monitor_lsn; fds[n].events = POLLIN; n++;
        if (g_monitor_fd >= 0) { fds[n].fd = g_monitor_fd; fds[n].events = POLLIN; n++; }
        if (g_mark_wake_read >= 0) {
            fds[n].fd = g_mark_wake_read; fds[n].events = POLLIN; n++;
        }
#endif
#ifndef SENTINEL_FIREWALL_BUILD
        if (g_exec_fd >= 0) { fds[n].fd = g_exec_fd; fds[n].events = POLLIN; n++; }
        if (g_auth_fd >= 0) { fds[n].fd = g_auth_fd; fds[n].events = POLLIN; n++; }
#endif

        int poll_timeout = g_unresolved.empty() ? 1000 : 10;
        if (poll(fds, n, poll_timeout) < 0) {
            if (errno == EINTR) continue;
            const int saved = errno;
            fprintf(stderr, "sentinel-daemon: enforcement poll failed: %s\n",
                    strerror(saved));
            ++g_nfq_counters.poll_failures;
            set_enforcement_failure("enforcement-poll-failure", -1, saved,
                                    "poll");
            enforcement_failed = !g_shutdown_requested;
            break;
        }

        if (g_revalidation_needed && !g_revalidation_enabled &&
            g_revalidation_deadline_ms >= 0 &&
            now_ms() >= g_revalidation_deadline_ms && !enable_revalidation()) {
            fprintf(stderr,
                    "sentinel-daemon: pre-activation revalidation retry failed\n");
            g_revalidation_deadline_ms = now_ms() + 1000;
        }

        int client_fd_snapshot = g_client_fd;
        for (int i = 0; i < n; ++i) {
            if (!fds[i].revents) continue;
            if (fds[i].fd == qfd) {
                if (fds[i].revents & POLLIN) {
                    const sentinel_diag::ReceiveResult received =
                        sentinel_diag::receive_datagram(qfd, pktbuf.data(),
                                                       pktbuf.size());
                    if (received.length >= 0) {
                        ++g_nfq_counters.datagrams;
                        if (!received.kernel_netlink_sender) {
                            ++g_nfq_counters.receive_failures;
                            set_enforcement_failure("netlink-sender-invalid", -1,
                                                    EPROTO, "recvmsg");
                            enforcement_failed = true;
                            g_stop = 1;
                        } else if (received.truncated) {
                            ++g_nfq_counters.truncated;
                            fprintf(stderr,
                                    "sentinel-daemon: NFQUEUE netlink datagram "
                                    "truncated copied=%zu required=%zd flags=0x%x\n",
                                    received.copied, received.length,
                                    received.message_flags);
                            set_enforcement_failure(
                                "netlink-datagram-truncated", -1, EMSGSIZE,
                                "recvmsg", received.copied,
                                static_cast<uint64_t>(received.length),
                                received.message_flags);
                            enforcement_failed = true;
                            g_stop = 1;
                        } else {
                            g_nfq_callback_failure = {};
                            errno = 0;
                            const int handled = handle_nfq_datagram(
                                h, pktbuf.data(),
                                static_cast<int>(received.copied));
                            const int saved = errno;
                            if (handled < 0 && !g_shutdown_requested) {
                                ++g_nfq_counters.parse_failures;
                                const std::string failure_class =
                                    g_nfq_callback_failure.kind.empty()
                                        ? "netlink-message-parse-failure"
                                        : g_nfq_callback_failure.kind;
                                const std::string stage =
                                    g_nfq_callback_failure.stage.empty()
                                        ? "nfq-handle-packet"
                                        : g_nfq_callback_failure.stage;
                                const int diagnostic_errno =
                                    g_nfq_callback_failure.error_number ?
                                    g_nfq_callback_failure.error_number :
                                    (saved ? saved : EBADMSG);
                                fprintf(stderr,
                                        "sentinel-daemon: NFQUEUE handling failed "
                                        "class=%s stage=%s result=%d errno=%d (%s) "
                                        "received=%zu\n",
                                        failure_class.c_str(), stage.c_str(),
                                        handled, diagnostic_errno,
                                        strerror(diagnostic_errno), received.copied);
                                set_enforcement_failure(
                                    failure_class.c_str(), handled,
                                    diagnostic_errno, stage.c_str(),
                                    received.copied, received.copied,
                                    received.message_flags);
                                enforcement_failed = true;
                                g_stop = 1;
                            } else if (handled >= 0) {
                                ++g_nfq_counters.handled;
                            }
                        }
                    } else if (received.error_number != EINTR &&
                               received.error_number != EAGAIN &&
                               received.error_number != EWOULDBLOCK &&
                               !g_shutdown_requested) {
                        fprintf(stderr,
                                "sentinel-daemon: NFQUEUE receive failed errno=%d (%s)\n",
                                received.error_number,
                                strerror(received.error_number));
                        ++g_nfq_counters.receive_failures;
                        set_enforcement_failure("netlink-receive-failure", -1,
                                                received.error_number,
                                                "recvmsg");
                        enforcement_failed = true;
                        g_stop = 1;
                    }
                }
                if (fds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                    if (!g_shutdown_requested) {
                        int socket_error = 0;
                        socklen_t socket_error_len = sizeof(socket_error);
                        if (getsockopt(qfd, SOL_SOCKET, SO_ERROR, &socket_error,
                                       &socket_error_len) != 0)
                            socket_error = errno;
                        ++g_nfq_counters.poll_failures;
                        fprintf(stderr,
                                "sentinel-daemon: NFQUEUE socket event flags=0x%x "
                                "so_error=%d (%s)\n",
                                fds[i].revents, socket_error,
                                socket_error ? strerror(socket_error) : "none");
                        set_enforcement_failure("netlink-socket-event", -1,
                                                socket_error, "poll-revents",
                                                0, 0, fds[i].revents);
                        enforcement_failed = true;
                    }
                    g_stop = 1;
                }
            } else if (fds[i].fd == lsn) {
                if (fds[i].revents & POLLIN) accept_client(lsn);
            } else if (fds[i].fd == client_fd_snapshot && g_client_fd == client_fd_snapshot) {
                if (fds[i].revents & POLLIN) drain_client();
                if (g_client_fd == client_fd_snapshot && (fds[i].revents & POLLOUT))
                    flush_client_output();
                if (g_client_fd == client_fd_snapshot &&
                    (fds[i].revents & (POLLERR | POLLHUP | POLLNVAL)))
                    drop_client("gui-gone-default");
            } else if (fds[i].fd == g_bpf->provenance_poll_fd()) {
                if (fds[i].revents & POLLIN) drain_provenance_telemetry();
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
            } else if (fds[i].fd == monitor_lsn) {
                if (fds[i].revents & POLLIN) accept_monitor(monitor_lsn);
            } else if (fds[i].fd == g_monitor_fd) {
                if (fds[i].revents & POLLIN) drain_monitor();
                if (g_monitor_fd >= 0 &&
                    (fds[i].revents & (POLLERR | POLLHUP | POLLNVAL)))
                    drop_monitor();
            } else if (fds[i].fd == g_mark_wake_read) {
                if (fds[i].revents & POLLIN) collect_mark_activation_results();
#endif
#ifndef SENTINEL_FIREWALL_BUILD
            } else if (fds[i].fd == g_exec_fd) {
                if (fds[i].revents & POLLIN) drain_exec_watch();
            } else if (fds[i].fd == g_auth_fd) {
                if (fds[i].revents & (POLLIN | POLLHUP | POLLERR)) drain_auth_watch();
#endif
            }
        }

        // Also sample transport loss and persist bounded status on idle ticks.
        drain_provenance_telemetry();

        check_unresolved();         // retry attribution without blocking NFQUEUE
        check_deferred_mark_timeouts(); // bound only the packets awaiting mark activation
        check_timeouts();          // release any firewall prompts the user ignored
#ifndef SENTINEL_FIREWALL_BUILD
        collect_finished_scan();
        kick_scan_if_due(false);
#endif
    }

    const bool preserve_policy = should_preserve_policy(enforcement_failed);
    const bool fatal_failure = enforcement_failed || g_policy_consistency_failed;
    if (enforcement_failed) persist_enforcement_diagnostic(qfd);
    (void)notify_systemd("STOPPING=1\nSTATUS=Stopping firewall service");
    if (g_policy_consistency_failed)
        fprintf(stderr, "\nsentinel-daemon policy state is uncertain — preserving "
                        "fail-closed nftables policy for restart.\n");
    else if (enforcement_failed)
        fprintf(stderr, "\nsentinel-daemon enforcement failed — preserving fail-closed "
                        "nftables policy for restart.\n");
    else if (g_restart_requested)
        fprintf(stderr, "\nsentinel-daemon restarting — preserving fail-closed "
                        "nftables policy during handoff.\n");
    else
        fprintf(stderr, "\nsentinel-daemon shutting down — removing nftables rules.\n");
    audit_lifecycle("daemon_stop", g_policy_consistency_failed ? "policy-consistency-failure" :
                    (enforcement_failed ? "enforcement-failure" :
                    (g_restart_requested ? "restart-handoff" : "explicit-stop")));
    cancel_deferred_mark_actions("shutdown-default");
    stop_mark_worker();
    resolve_all_unresolved("shutdown-default");
    resolve_all_pending("shutdown-default");
    nfq_destroy_queue(qh);
    nfq_close(h);
    if (!preserve_policy) remove_nft();
    g_bpf->stop();
    if (g_client_fd >= 0) close(g_client_fd);
    if (lsn >= 0) close(lsn);
#if defined(SENTINEL_FIREWALL_BUILD) || defined(SENTINEL_DAEMON_TESTING)
    drop_monitor();
    close(monitor_lsn);
    unlink(SENTINEL_MONITOR_SOCK);
#endif
#ifndef SENTINEL_FIREWALL_BUILD
    if (g_exec_fd >= 0) close(g_exec_fd);
    if (g_auth_fd >= 0) close(g_auth_fd);
    if (g_auth_pid > 0) { kill(g_auth_pid, SIGTERM); waitpid(g_auth_pid, nullptr, 0); }
    if (g_scan_thread.joinable()) g_scan_thread.join();
    {
        std::lock_guard<std::mutex> lock(g_scan_mtx);
        if (g_scan_ready) { scan_report_free(g_scan_ready); g_scan_ready = nullptr; }
    }
#endif
    unlink(SENTINEL_SOCK);
    g_audit.flush();
    g_audit.close();
    return fatal_failure ? 1 : 0;
}
#endif
