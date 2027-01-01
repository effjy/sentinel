// fs_verity.h — descriptor-bound fs-verity measurement.
//
// Sentinel never enables fs-verity or modifies application files. Measurement
// is made through the same already-open descriptor used for executable
// identity, so a pathname replacement cannot redirect it. Compatibility rules
// remain independent of this result; explicit strict rules require it.
#pragma once

#include <linux/fsverity.h>
#include <linux/magic.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/vfs.h>

namespace sentinel_fsverity {

enum class State {
    Measured,
    NotEnabled,
    KernelUnsupported,
    FilesystemUnsupported,
    MountUnsupported,
    MeasurementFailed,
    Replaced,
    CopiedFileLoss,
};

struct Measurement {
    State state = State::MeasurementFailed;
    std::string algorithm;
    std::string digest;
    int error_number = 0;
    long filesystem_magic = 0;
};

using IoctlFunction = int (*)(int, unsigned long, void *);

inline int real_ioctl(int fd, unsigned long request, void *argument) {
    return ioctl(fd, request, argument);
}

inline bool filesystem_known_to_support_verity(long magic) {
    return magic == EXT4_SUPER_MAGIC || magic == F2FS_SUPER_MAGIC ||
           magic == BTRFS_SUPER_MAGIC;
}

inline State classify_measure_error(int error_number,
                                    bool filesystem_supports_verity) {
    if (error_number == ENODATA) return State::NotEnabled;
    if (error_number == EOPNOTSUPP)
        return filesystem_supports_verity ? State::MountUnsupported
                                         : State::FilesystemUnsupported;
    if (error_number == ENOTTY || error_number == ENOSYS)
        return filesystem_supports_verity ? State::KernelUnsupported
                                         : State::FilesystemUnsupported;
    return State::MeasurementFailed;
}

inline const char *state_name(State state) {
    switch (state) {
        case State::Measured: return "measured";
        case State::NotEnabled: return "not-enabled";
        case State::KernelUnsupported: return "kernel-unsupported";
        case State::FilesystemUnsupported: return "filesystem-unsupported";
        case State::MountUnsupported: return "mount-unsupported";
        case State::MeasurementFailed: return "measurement-failed";
        case State::Replaced: return "replacement";
        case State::CopiedFileLoss: return "copied-file-loss";
    }
    return "measurement-failed";
}

inline std::string algorithm_name(uint16_t algorithm) {
    if (algorithm == FS_VERITY_HASH_ALG_SHA256) return "sha256";
    if (algorithm == FS_VERITY_HASH_ALG_SHA512) return "sha512";
    return "algorithm-" + std::to_string(algorithm);
}

inline std::string lower_hex(const unsigned char *bytes, size_t count) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string result(count * 2, '0');
    for (size_t i = 0; i < count; ++i) {
        result[i * 2] = HEX[bytes[i] >> 4];
        result[i * 2 + 1] = HEX[bytes[i] & 0x0f];
    }
    return result;
}

inline Measurement measure_fd_with(int fd, IoctlFunction invoke) {
    Measurement result;
    struct stat before{}, after{};
    struct statfs filesystem{};
    if (fd < 0 || !invoke || fstat(fd, &before) != 0 ||
        !S_ISREG(before.st_mode) || fstatfs(fd, &filesystem) != 0) {
        result.error_number = errno ? errno : EINVAL;
        return result;
    }
    result.filesystem_magic = filesystem.f_type;

    constexpr uint16_t MAX_DIGEST = 64;
    alignas(fsverity_digest)
        unsigned char storage[sizeof(fsverity_digest) + MAX_DIGEST] = {};
    auto *digest = reinterpret_cast<fsverity_digest *>(storage);
    digest->digest_size = MAX_DIGEST;
    errno = 0;
    if (invoke(fd, FS_IOC_MEASURE_VERITY, digest) != 0) {
        result.error_number = errno ? errno : EIO;
        result.state = classify_measure_error(
            result.error_number,
            filesystem_known_to_support_verity(result.filesystem_magic));
        return result;
    }
    if (!digest->digest_size || digest->digest_size > MAX_DIGEST) {
        result.error_number = EOVERFLOW;
        return result;
    }
    if (fstat(fd, &after) != 0 || before.st_dev != after.st_dev ||
        before.st_ino != after.st_ino || before.st_size != after.st_size ||
        before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
        before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
        before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
        before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) {
        result.error_number = ESTALE;
        return result;
    }
    result.state = State::Measured;
    result.algorithm = algorithm_name(digest->digest_algorithm);
    result.digest = lower_hex(digest->digest, digest->digest_size);
    return result;
}

inline Measurement measure_fd(int fd) {
    return measure_fd_with(fd, real_ioctl);
}

inline State classify_continuity(const std::string &expected_sha256,
                                 const std::string &current_sha256,
                                 bool previously_measured,
                                 State current_state) {
    if (!expected_sha256.empty() && expected_sha256 != current_sha256)
        return State::Replaced;
    if (previously_measured && current_state == State::NotEnabled)
        return State::CopiedFileLoss;
    return current_state;
}

} // namespace sentinel_fsverity
