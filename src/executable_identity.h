// executable_identity.h — stable executable validation for manually-created rules.
//
// A pathname is not a stable security identity: it can name a symlink and can be
// replaced while the daemon is validating it.  Manual rule creation therefore
// resolves the user-selected path, opens that canonical target once, validates
// and (for allows) hashes the same file descriptor, then verifies that the
// pathname still resolves to the opened inode before committing the rule.
#pragma once

#include "sha256.h"
#include "fs_verity.h"

#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace sentinel_executable_identity {

struct ManualRuleImage {
    std::string canonical_path;
    std::string sha256;
    sentinel_fsverity::Measurement fsverity;
    dev_t device = 0;
    ino_t inode = 0;
};

inline bool same_timespec(const struct timespec &a, const struct timespec &b) {
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

inline bool same_file_snapshot(const struct stat &a, const struct stat &b) {
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino &&
           a.st_mode == b.st_mode && a.st_uid == b.st_uid && a.st_gid == b.st_gid &&
           a.st_size == b.st_size && same_timespec(a.st_mtim, b.st_mtim) &&
           same_timespec(a.st_ctim, b.st_ctim);
}

inline bool verify_manual_rule_executable(const std::string &selected_path,
                                          bool hash_required,
                                          ManualRuleImage &out,
                                          std::string &error) {
    out = ManualRuleImage{};
    error.clear();
    if (selected_path.empty() || selected_path.size() > PATH_MAX ||
        selected_path[0] != '/' || selected_path.find('\0') != std::string::npos) {
        error = "invalid executable path";
        return false;
    }

    char canonical_before[PATH_MAX + 1] = {};
    if (!realpath(selected_path.c_str(), canonical_before)) {
        error = std::string("could not resolve executable path: ") + strerror(errno);
        return false;
    }

    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    const int fd = open(canonical_before, flags);
    if (fd < 0) {
        error = std::string("could not open executable: ") + strerror(errno);
        return false;
    }

    struct stat before{};
    struct stat after{};
    struct stat named{};
    bool ok = fstat(fd, &before) == 0 && S_ISREG(before.st_mode) &&
              (before.st_mode & 0111) != 0;
    unsigned char magic[4] = {};
    if (ok) {
        const ssize_t used = pread(fd, magic, sizeof(magic), 0);
        ok = used == static_cast<ssize_t>(sizeof(magic)) &&
             magic[0] == 0x7f && magic[1] == 'E' &&
             magic[2] == 'L' && magic[3] == 'F';
        if (!ok)
            error = "selected program is not a native ELF executable; "
                    "select the runtime interpreter instead";
    }
    std::string hash;
    if (ok && hash_required) {
        hash = sha256::fd_hex(fd);
        ok = hash.size() == 64;
    }
    sentinel_fsverity::Measurement verity;
    if (ok) verity = sentinel_fsverity::measure_fd(fd);
    if (ok) ok = fstat(fd, &after) == 0 && same_file_snapshot(before, after);

    // Re-resolve the user-supplied path after validation. This catches a
    // symlink/rename swap during rule creation and also guarantees the path we
    // persist is the canonical name of the inode we actually inspected.
    char canonical_after[PATH_MAX + 1] = {};
    if (ok) {
        ok = realpath(selected_path.c_str(), canonical_after) != nullptr &&
             strcmp(canonical_before, canonical_after) == 0 &&
             stat(canonical_after, &named) == 0 &&
             named.st_dev == after.st_dev && named.st_ino == after.st_ino;
    }

    const int saved_errno = errno;
    if (close(fd) != 0) ok = false;
    errno = saved_errno;

    if (!ok) {
        if (error.empty())
            error = hash_required
                ? "executable changed or became invalid while being verified"
                : "selected program is not a stable regular executable";
        return false;
    }

    out.canonical_path = canonical_before;
    out.sha256 = std::move(hash);
    out.fsverity = std::move(verity);
    out.device = after.st_dev;
    out.inode = after.st_ino;
    return true;
}

} // namespace sentinel_executable_identity
