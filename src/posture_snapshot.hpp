#pragma once

#include "sentinel_proto.h"
#include <glib.h>
#include <array>
#include <charconv>
#include <string>
#include <utility>
#include <vector>

namespace sentinel_posture {

struct Entry {
    int sev = 0;
    std::string cat, title, detail, suggest, fix;
};

struct Snapshot {
    std::array<int, 5> counts{};
    std::string scanned_at;
    std::vector<Entry> findings;
};

enum class Result { Progress, Complete, Rejected };

// The monitor emits one PBEGIN, all its findings, then PEND. Only move the
// entire report into view after verifying the counts for each severity.
class Parser {
    static constexpr size_t max_frame = 1536u << 10; // same bound as the relay
    Snapshot pending;
    std::array<int, 5> remaining{};
    size_t bytes = 0;

    static bool number(const std::string &s, int max, int &out) {
        if (s.empty() || s.front() < '0' || s.front() > '9') return false;
        auto end = s.data() + s.size();
        auto r = std::from_chars(s.data(), end, out);
        return r.ec == std::errc{} && r.ptr == end && out <= max;
    }

    static bool text(const std::string &s, std::string &out) {
        return sentinel_b64::decode_strict(s, out, 64u << 10) &&
               g_utf8_validate(out.data(), out.size(), nullptr);
    }

    Result reject() {
        reset();
        return Result::Rejected;
    }

public:
    bool active() const { return bytes != 0; }

    void reset() {
        pending = {};
        remaining = {};
        bytes = 0;
    }

    Result consume(const std::string &line, Snapshot &current) {
        if (line.size() >= max_frame || line.find('\0') != std::string::npos) return reject();
        std::array<std::string, 7> f;
        size_t n = 0;
        for (size_t start = 0;;) {
            if (n == f.size()) return reject();
            const size_t tab = line.find('\t', start);
            f[n++] = line.substr(start, tab - start);
            if (tab == std::string::npos) break;
            start = tab + 1;
        }
        if (f[0] == "PBEGIN") {
            reset();
            if (n != 7 || !text(f[1], pending.scanned_at) || pending.scanned_at.empty())
                return reject();
            for (size_t i = 0; i < remaining.size(); ++i)
                if (!number(f[i + 2], 1000000, pending.counts[i])) return reject();
            remaining = pending.counts;
            bytes = line.size() + 1;
            return Result::Progress;
        }
        if (!active() || line.size() + 1 > max_frame - bytes) return reject();
        bytes += line.size() + 1;
        if (f[0] == "PFINDING") {
            Entry x;
            if (n != 7 || !number(f[1], 4, x.sev) || !remaining[x.sev] ||
                !text(f[2], x.cat) || !text(f[3], x.title) || !text(f[4], x.detail) ||
                !text(f[5], x.suggest) || !text(f[6], x.fix)) return reject();
            // An explicit truncation notice can itself occupy the last slot.
            if (x.cat == "Scanner" && x.title == "Snapshot truncated") return reject();
            --remaining[x.sev];
            pending.findings.push_back(std::move(x));
            return Result::Progress;
        }
        if (line != "PEND") return reject();
        for (int count : remaining) if (count != 0) return reject();
        current = std::move(pending);
        reset();
        return Result::Complete;
    }
};

} // namespace sentinel_posture
