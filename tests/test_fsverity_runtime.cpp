#include "fs_verity.h"
#include "rule_identity.hpp"
#include "sha256.h"

#include <cassert>
#include <cerrno>
#include <fcntl.h>
#include <iostream>
#include <linux/fsverity.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2 || argv[1][0] != '/') return 2;
    const std::string original = std::string(argv[1]) + "/original";
    const std::string moved = std::string(argv[1]) + "/moved";
    const std::string copied = std::string(argv[1]) + "/copied";
    const char payload[] = "sentinel fs-verity runtime fixture\n";

    int fd = open(original.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC,
                  0700);
    assert(fd >= 0);
    assert(write(fd, payload, sizeof(payload) - 1) ==
           static_cast<ssize_t>(sizeof(payload) - 1));
    assert(fsync(fd) == 0);
    assert(close(fd) == 0);
    fd = open(original.c_str(), O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);

    fsverity_enable_arg enable{};
    enable.version = 1;
    enable.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
    enable.block_size = 4096;
    if (ioctl(fd, FS_IOC_ENABLE_VERITY, &enable) != 0) {
        std::cerr << "FS_IOC_ENABLE_VERITY failed: errno=" << errno << "\n";
        return 3;
    }
    const auto measured = sentinel_fsverity::measure_fd(fd);
    assert(measured.state == sentinel_fsverity::State::Measured);
    assert(measured.algorithm == "sha256" && measured.digest.size() == 64);
    const std::string expected_sha = sha256::fd_hex(fd);
    assert(expected_sha.size() == 64);
    struct stat protected_st{};
    assert(fstat(fd, &protected_st) == 0);
    sentinel_rule_identity::Pin strict;
    strict.type = sentinel_rule_identity::Type::FsVeritySha256;
    strict.digest = measured.digest;
    strict.device = static_cast<uint64_t>(protected_st.st_dev);
    strict.inode = static_cast<uint64_t>(protected_st.st_ino);
    assert(sentinel_rule_identity::matches(
        strict, expected_sha, &measured, strict.device, strict.inode));

    assert(rename(original.c_str(), moved.c_str()) == 0);
    const auto retained = sentinel_fsverity::measure_fd(fd);
    assert(retained.state == sentinel_fsverity::State::Measured);
    assert(retained.digest == measured.digest);
    assert(sentinel_rule_identity::matches(
        strict, expected_sha, &retained, strict.device, strict.inode));
    errno = 0;
    const int write_attempt = open(moved.c_str(), O_WRONLY | O_CLOEXEC);
    assert(write_attempt < 0 && (errno == EPERM || errno == EACCES));

    const int copied_fd = open(copied.c_str(),
                               O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    assert(copied_fd >= 0);
    assert(write(copied_fd, payload, sizeof(payload) - 1) ==
           static_cast<ssize_t>(sizeof(payload) - 1));
    assert(fsync(copied_fd) == 0);
    const auto copy_measurement = sentinel_fsverity::measure_fd(copied_fd);
    assert(copy_measurement.state == sentinel_fsverity::State::NotEnabled);
    const std::string copied_sha = sha256::fd_hex(copied_fd);
    assert(copied_sha == expected_sha);
    struct stat copied_st{};
    assert(fstat(copied_fd, &copied_st) == 0);
    assert(!sentinel_rule_identity::matches(
        strict, copied_sha, &copy_measurement,
        static_cast<uint64_t>(copied_st.st_dev),
        static_cast<uint64_t>(copied_st.st_ino)));
    assert(sentinel_fsverity::classify_continuity(
               expected_sha, copied_sha, true, copy_measurement.state) ==
           sentinel_fsverity::State::CopiedFileLoss);

    const int replacement_fd = open(original.c_str(),
        O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    assert(replacement_fd >= 0);
    const char replacement[] = "replacement\n";
    assert(write(replacement_fd, replacement, sizeof(replacement) - 1) ==
           static_cast<ssize_t>(sizeof(replacement) - 1));
    const std::string replacement_sha = sha256::fd_hex(replacement_fd);
    const auto replacement_measurement =
        sentinel_fsverity::measure_fd(replacement_fd);
    struct stat replacement_st{};
    assert(fstat(replacement_fd, &replacement_st) == 0);
    assert(!sentinel_rule_identity::matches(
        strict, replacement_sha, &replacement_measurement,
        static_cast<uint64_t>(replacement_st.st_dev),
        static_cast<uint64_t>(replacement_st.st_ino)));
    assert(sentinel_fsverity::classify_continuity(
               expected_sha, replacement_sha, true,
               sentinel_fsverity::State::NotEnabled) ==
           sentinel_fsverity::State::Replaced);

    assert(close(replacement_fd) == 0);
    assert(close(copied_fd) == 0);
    assert(close(fd) == 0);
    assert(unlink(original.c_str()) == 0);
    assert(unlink(copied.c_str()) == 0);
    assert(unlink(moved.c_str()) == 0);
    std::cout << "sentinel fs-verity ext4 runtime test passed\n";
    return 0;
}
