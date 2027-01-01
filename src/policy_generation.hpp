#pragma once

#include "sha256.h"

#include <cstdint>
#include <limits>
#include <sstream>
#include <string>

namespace sentinel_policy_generation {

struct Manifest {
    uint64_t generation = 0;
    std::string rules_digest;
    std::string marks_digest;
};

inline bool lower_sha256(const std::string &text) {
    if (text.size() != 64) return false;
    for (unsigned char ch : text)
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
            return false;
    return true;
}

inline std::string digest(const std::string &text) {
    sha256::Ctx context;
    sha256::init(&context);
    sha256::update(&context,
                   reinterpret_cast<const uint8_t *>(text.data()), text.size());
    uint8_t bytes[32];
    sha256::final(&context, bytes);
    static const char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(64);
    for (uint8_t byte : bytes) {
        result += hex[byte >> 4];
        result += hex[byte & 0x0f];
    }
    return result;
}

inline bool decimal_u64(const std::string &text, uint64_t &value) {
    if (text.empty()) return false;
    uint64_t parsed = 0;
    for (unsigned char ch : text) {
        if (ch < '0' || ch > '9') return false;
        const uint64_t digit = ch - '0';
        if (parsed > (std::numeric_limits<uint64_t>::max() - digit) / 10)
            return false;
        parsed = parsed * 10 + digit;
    }
    value = parsed;
    return true;
}

inline std::string serialize(const Manifest &manifest) {
    return "# sentinel policy manifest v1\n"
           "generation " + std::to_string(manifest.generation) + "\n"
           "rules " + manifest.rules_digest + "\n"
           "marks " + manifest.marks_digest + "\n";
}

inline bool parse(const std::string &text, Manifest &manifest) {
    std::istringstream input(text);
    std::string line, generation_text, rules, marks;
    if (!std::getline(input, line) || line != "# sentinel policy manifest v1" ||
        !std::getline(input, line) || line.rfind("generation ", 0) != 0)
        return false;
    generation_text = line.substr(11);
    if (!std::getline(input, line) || line.rfind("rules ", 0) != 0)
        return false;
    rules = line.substr(6);
    if (!std::getline(input, line) || line.rfind("marks ", 0) != 0)
        return false;
    marks = line.substr(6);
    if (std::getline(input, line)) return false;
    uint64_t generation = 0;
    if (!decimal_u64(generation_text, generation) || generation == 0 ||
        !lower_sha256(rules) || !lower_sha256(marks))
        return false;
    manifest = {generation, std::move(rules), std::move(marks)};
    return true;
}

inline bool matches(const Manifest &manifest, const std::string &rules,
                    const std::string &marks) {
    return manifest.generation != 0 &&
           manifest.rules_digest == digest(rules) &&
           manifest.marks_digest == digest(marks);
}

inline bool next_generation(uint64_t current, uint64_t floor,
                            uint64_t &next) {
    const uint64_t highest = current > floor ? current : floor;
    if (highest == std::numeric_limits<uint64_t>::max()) return false;
    next = highest + 1;
    return next != 0;
}

} // namespace sentinel_policy_generation
