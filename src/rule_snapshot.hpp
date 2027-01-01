#pragma once

#include "sentinel_proto.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdlib>
#include <limits.h>
#include <string>
#include <unordered_map>
#include <vector>

namespace sentinel_rule_snapshot {

constexpr size_t MAX_RULES = 1024;
constexpr size_t MAX_BYTES = 256u << 10;

struct Rule {
    std::string id, sha, proto, destination, executable;
    std::string fsverity_status = "unavailable";
    std::string fsverity_algorithm;
    std::string fsverity_digest;
    std::string identity_type = "sha256";
    std::string identity_digest;
    uint16_t port = 0;
    bool allow = false;
};

enum class Result { NotFrame, Progress, Complete, Rejected };

inline std::vector<std::string> fields(const std::string &line) {
    std::vector<std::string> out;
    size_t start = 0;
    for (;;) {
        const size_t tab = line.find('\t', start);
        out.push_back(line.substr(start, tab == std::string::npos
            ? std::string::npos : tab - start));
        if (tab == std::string::npos) return out;
        start = tab + 1;
    }
}

inline bool decimal(const std::string &text, unsigned long maximum,
                    unsigned long &value) {
    if (text.empty()) return false;
    char *end = nullptr;
    errno = 0;
    value = strtoul(text.c_str(), &end, 10);
    return !errno && end && !*end && value <= maximum;
}

inline bool decimal_u64(const std::string &text, uint64_t &value) {
    if (text.empty()) return false;
    uint64_t parsed = 0;
    for (unsigned char ch : text) {
        if (ch < '0' || ch > '9') return false;
        const uint64_t digit = ch - '0';
        if (parsed > (UINT64_MAX - digit) / 10) return false;
        parsed = parsed * 10 + digit;
    }
    value = parsed;
    return true;
}

inline bool lower_hex(const std::string &text, size_t length) {
    if (text.size() != length) return false;
    for (unsigned char ch : text)
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
    return true;
}

inline bool fsverity_state(const std::string &text) {
    return text == "measured" || text == "not-enabled" ||
           text == "kernel-unsupported" ||
           text == "filesystem-unsupported" ||
           text == "mount-unsupported" ||
           text == "measurement-failed" || text == "replacement" ||
           text == "copied-file-loss" || text == "unavailable";
}

inline bool fsverity_algorithm(const std::string &text) {
    if (text == "-") return true;
    if (text.empty() || text.size() > 32) return false;
    for (unsigned char ch : text)
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '-')) return false;
    return true;
}

inline bool fsverity_digest(const std::string &text) {
    if (text == "-") return true;
    return text.size() >= 2 && text.size() <= 128 && !(text.size() & 1) &&
           lower_hex(text, text.size());
}

class Parser {
public:
    Result consume(const std::string &line) {
        const auto f = fields(line);
        if (f.empty() || (f[0] != "RULESBEGIN" && f[0] != "RULE" &&
                          f[0] != "RULESEND"))
            return Result::NotFrame;
        if (f[0] == "RULESBEGIN") {
            unsigned long count = 0, bytes = 0;
            uint64_t parsed_generation = 0;
            reset();
            if ((f.size() != 3 && f.size() != 4) ||
                !decimal(f[1], MAX_RULES, count) ||
                !decimal(f[2], MAX_BYTES, bytes) ||
                (f.size() == 4 &&
                 (!decimal_u64(f[3], parsed_generation) ||
                  parsed_generation == 0)))
                return Result::Rejected;
            expected_count_ = static_cast<size_t>(count);
            expected_bytes_ = static_cast<size_t>(bytes);
            generation = parsed_generation;
            open_ = true;
            return Result::Progress;
        }
        if (f[0] == "RULE") {
            Rule rule;
            unsigned long port = 0;
            const bool has_identity = f.size() == 13;
            const bool has_verity = f.size() == 11 || has_identity;
            bool valid = open_ && (f.size() == 8 || f.size() == 11 ||
                                   has_identity) &&
                lower_hex(f[1], 32) &&
                !ids_.count(f[1]) && (f[2] == "allow" || f[2] == "deny") &&
                (f[3] == "-" || lower_hex(f[3], 64)) &&
                (f[4] == "*" || f[4] == "tcp" || f[4] == "tcp6" ||
                 f[4] == "udp" || f[4] == "udp6") &&
                decimal(f[6], 65535, port) &&
                sentinel_b64::decode_strict(f[7], rule.executable, PATH_MAX) &&
                !rule.executable.empty() && rule.executable[0] == '/' &&
                rule.executable.find('\0') == std::string::npos;
            if (valid && has_verity) {
                valid = fsverity_state(f[8]) && fsverity_algorithm(f[9]) &&
                        fsverity_digest(f[10]) &&
                        (f[8] != "measured" ||
                         (f[9] != "-" && f[10] != "-"));
            }
            if (valid && has_identity) {
                valid = (f[11] == "sha256" ||
                         f[11] == "fs-verity-sha256") &&
                        (f[12] == "-" || lower_hex(f[12], 64)) &&
                        f[12] == f[3] &&
                        (f[11] != "fs-verity-sha256" || f[2] == "allow");
            }
            if (valid) {
                if (f[4] == "*") valid = f[5] == "*" && port == 0;
                else if (port == 0) valid = false;
                else if (f[5] != "*") {
                    unsigned char address[sizeof(in6_addr)];
                    valid = inet_pton((f[4] == "tcp6" || f[4] == "udp6")
                        ? AF_INET6 : AF_INET, f[5].c_str(), address) == 1;
                }
                if (f[2] == "deny")
                    valid = valid && f[4] == "*" && f[5] == "*";
                const size_t added = line.size() + 1;
                valid = valid && rules.size() < expected_count_ &&
                        added <= MAX_BYTES - received_bytes_;
                if (valid) {
                    rule.id = f[1]; rule.allow = f[2] == "allow";
                    rule.sha = f[3]; rule.proto = f[4]; rule.destination = f[5];
                    rule.port = static_cast<uint16_t>(port);
                    if (has_verity) {
                        rule.fsverity_status = f[8];
                        rule.fsverity_algorithm = f[9] == "-" ? "" : f[9];
                        rule.fsverity_digest = f[10] == "-" ? "" : f[10];
                    }
                    if (has_identity) {
                        rule.identity_type = f[11];
                        rule.identity_digest = f[12] == "-" ? "" : f[12];
                    } else if (f[3] != "-") {
                        rule.identity_digest = f[3];
                    }
                    ids_[rule.id] = true;
                    rules.push_back(std::move(rule));
                    received_bytes_ += added;
                    return Result::Progress;
                }
            }
            reset();
            return Result::Rejected;
        }
        const bool valid = f.size() == 1 && open_ &&
            rules.size() == expected_count_ && received_bytes_ == expected_bytes_;
        open_ = false;
        if (!valid) { reset(); return Result::Rejected; }
        return Result::Complete;
    }

    void reset() {
        rules.clear(); ids_.clear(); open_ = false;
        generation = 0;
        expected_count_ = expected_bytes_ = received_bytes_ = 0;
    }

    std::vector<Rule> rules;
    uint64_t generation = 0;

private:
    bool open_ = false;
    size_t expected_count_ = 0, expected_bytes_ = 0, received_bytes_ = 0;
    std::unordered_map<std::string, bool> ids_;
};

} // namespace sentinel_rule_snapshot
