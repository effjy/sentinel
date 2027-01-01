#pragma once

#include "fs_verity.h"

#include <cstdint>
#include <string>

namespace sentinel_rule_identity {

enum class Type { Sha256, FsVeritySha256 };

struct Pin {
    Type type = Type::Sha256;
    std::string digest;
    uint64_t device = 0;
    uint64_t inode = 0;
};

inline const char *name(Type type) {
    return type == Type::FsVeritySha256 ? "fs-verity-sha256" : "sha256";
}

inline bool parse(const std::string &text, Type &type) {
    if (text == "sha256") {
        type = Type::Sha256;
        return true;
    }
    if (text == "fs-verity-sha256") {
        type = Type::FsVeritySha256;
        return true;
    }
    return false;
}

inline bool lower_sha256(const std::string &digest) {
    if (digest.size() != 64) return false;
    for (unsigned char ch : digest)
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
            return false;
    return true;
}

inline bool valid(const Pin &pin) {
    if (!lower_sha256(pin.digest)) return false;
    if (pin.type == Type::Sha256)
        return pin.device == 0 && pin.inode == 0;
    return pin.device != 0 && pin.inode != 0;
}

inline bool matches(const Pin &pin, const std::string &actual_sha256,
                    const sentinel_fsverity::Measurement *measurement,
                    uint64_t device, uint64_t inode) {
    if (!valid(pin)) return false;
    if (pin.type == Type::Sha256) return actual_sha256 == pin.digest;
    return measurement &&
           measurement->state == sentinel_fsverity::State::Measured &&
           measurement->algorithm == "sha256" &&
           measurement->digest == pin.digest &&
           device == pin.device && inode == pin.inode;
}

} // namespace sentinel_rule_identity
