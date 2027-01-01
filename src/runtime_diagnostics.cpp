#include "runtime_diagnostics.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace sentinel_diag {
namespace {

constexpr size_t MAX_TEXT = 256;

uint64_t monotonic_ms() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000u +
           static_cast<uint64_t>(ts.tv_nsec / 1000000u);
}

std::string bounded(const std::string &value, size_t maximum = MAX_TEXT) {
    return value.substr(0, maximum);
}

std::string parent_path(const std::string &path) {
    const size_t slash = path.find_last_of('/');
    if (slash == std::string::npos) return ".";
    return slash == 0 ? "/" : path.substr(0, slash);
}

bool secure_parent(const std::string &path, std::string &error) {
    struct stat st{};
    const std::string parent = parent_path(path);
    if (lstat(parent.c_str(), &st) != 0) {
        error = "cannot inspect diagnostic directory: " +
                std::string(strerror(errno));
        return false;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0022) != 0) {
        error = "diagnostic directory must be privately owned by the daemon user";
        return false;
    }
    return true;
}

bool write_all(int fd, const std::string &data) {
    size_t offset = 0;
    while (offset < data.size()) {
        const ssize_t used = write(fd, data.data() + offset, data.size() - offset);
        if (used > 0) { offset += static_cast<size_t>(used); continue; }
        if (used < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

std::string event_json(const Event &event) {
    return "{\"sequence\":" + std::to_string(event.sequence) +
        ",\"monotonic_ms\":" + std::to_string(event.monotonic_ms) +
        ",\"phase\":\"" + json_escape(bounded(event.phase)) +
        "\",\"kind\":\"" + json_escape(bounded(event.kind)) +
        "\",\"stage\":\"" + json_escape(bounded(event.stage)) +
        "\",\"result\":" + std::to_string(event.result) +
        ",\"errno\":" + std::to_string(event.error_number) +
        ",\"received_bytes\":" + std::to_string(event.received_bytes) +
        ",\"required_bytes\":" + std::to_string(event.required_bytes) +
        ",\"flags\":" + std::to_string(event.flags) +
        ",\"packet_id\":" + std::to_string(event.packet_id) +
        ",\"revalidation\":" + (event.revalidation ? "true" : "false") +
        ",\"attribution\":\"" + json_escape(bounded(event.attribution)) +
        "\",\"detail\":\"" + json_escape(bounded(event.detail)) + "\"}";
}

} // namespace

std::string json_escape(const std::string &value) {
    static const char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(value.size() + 8);
    for (unsigned char ch : value) {
        switch (ch) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default:
                if (ch < 0x20) {
                    result += "\\u00";
                    result += hex[ch >> 4];
                    result += hex[ch & 0x0f];
                } else {
                    result += static_cast<char>(ch);
                }
        }
    }
    return result;
}

void Recorder::reset(const std::string &handoff_id) {
    phase_ = "initializing";
    handoff_id_ = bounded(handoff_id, 128);
    next_sequence_ = 1;
    events_.clear();
}

void Recorder::set_phase(const std::string &phase) {
    phase_ = bounded(phase, 128);
    Event event;
    event.kind = "startup-phase";
    event.stage = phase_;
    note(std::move(event));
}

void Recorder::note(Event event) {
    event.sequence = next_sequence_++;
    event.monotonic_ms = monotonic_ms();
    if (event.phase.empty()) event.phase = phase_;
    event.phase = bounded(event.phase, 128);
    event.kind = bounded(event.kind, 128);
    event.stage = bounded(event.stage, 128);
    event.attribution = bounded(event.attribution, 128);
    event.detail = bounded(event.detail);
    events_.push_back(std::move(event));
    while (events_.size() > MAX_EVENTS) events_.pop_front();
}

bool Recorder::persist(const std::string &path,
                       const std::string &failure_class,
                       int result, int error_number,
                       const std::string &queue_snapshot,
                       const std::string &counter_snapshot,
                       std::string &error) const {
    error.clear();
    if (path.empty() || path[0] != '/' || !secure_parent(path, error)) return false;
    std::string report = "{\"schema\":1,\"failure_class\":\"" +
        json_escape(bounded(failure_class, 128)) + "\",\"result\":" +
        std::to_string(result) + ",\"errno\":" +
        std::to_string(error_number) + ",\"phase\":\"" +
        json_escape(bounded(phase_, 128)) + "\",\"handoff_id\":\"" +
        json_escape(bounded(handoff_id_, 128)) +
        "\",\"queue_snapshot\":\"" +
        json_escape(bounded(queue_snapshot, 4096)) +
        "\",\"counters\":\"" +
        json_escape(bounded(counter_snapshot, 1024)) + "\",\"events\":[";
    bool first = true;
    for (const Event &event : events_) {
        const std::string item = event_json(event);
        if (report.size() + item.size() + 4 > MAX_REPORT_BYTES) break;
        if (!first) report += ',';
        report += item;
        first = false;
    }
    report += "]}\n";
    if (report.size() > MAX_REPORT_BYTES) {
        error = "diagnostic report exceeded bound";
        return false;
    }

    const std::string temporary = path + ".tmp." + std::to_string(getpid()) +
                                  "." + std::to_string(monotonic_ms());
    const int fd = open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL |
                        O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        error = "cannot create diagnostic report: " + std::string(strerror(errno));
        return false;
    }
    int failure_errno = 0;
    bool ok = fchmod(fd, 0600) == 0;
    if (!ok) failure_errno = errno;
    if (ok && !write_all(fd, report)) { ok = false; failure_errno = errno; }
    if (ok && fsync(fd) != 0) { ok = false; failure_errno = errno; }
    if (close(fd) != 0 && ok) { ok = false; failure_errno = errno; }
    if (ok && rename(temporary.c_str(), path.c_str()) != 0) {
        ok = false;
        failure_errno = errno;
    }
    if (ok) {
        const int dirfd = open(parent_path(path).c_str(),
                               O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirfd < 0 || fsync(dirfd) != 0) {
            ok = false;
            failure_errno = errno;
        }
        if (dirfd >= 0) close(dirfd);
    }
    if (!ok) {
        (void)unlink(temporary.c_str());
        error = "cannot persist diagnostic report: " +
                std::string(strerror(failure_errno ? failure_errno : EIO));
    }
    return ok;
}

ReceiveResult receive_datagram(int fd, void *buffer, size_t capacity) {
    ReceiveResult result;
    if (fd < 0 || !buffer || capacity == 0) {
        result.error_number = EINVAL;
        errno = EINVAL;
        return result;
    }
    struct iovec iov{buffer, capacity};
    struct msghdr message{};
    struct sockaddr_storage sender{};
    message.msg_name = &sender;
    message.msg_namelen = sizeof(sender);
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    errno = 0;
    result.length = recvmsg(fd, &message, MSG_TRUNC);
    result.error_number = result.length < 0 ? errno : 0;
    result.message_flags = static_cast<uint32_t>(message.msg_flags);
    if (result.length >= 0) {
        if (message.msg_namelen == sizeof(sockaddr_nl) && sender.ss_family == AF_NETLINK) {
            sockaddr_nl address{};
            memcpy(&address, &sender, sizeof(address));
            result.kernel_netlink_sender = address.nl_pid == 0 && address.nl_groups == 0;
        }
        result.copied = std::min<size_t>(static_cast<size_t>(result.length), capacity);
        result.truncated = (message.msg_flags & MSG_TRUNC) != 0 ||
                           static_cast<size_t>(result.length) > capacity;
    }
    return result;
}

bool read_private_report(const std::string &path, std::string &report,
                         std::string &error) {
    report.clear();
    error.clear();
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT) return true;
        error = "cannot open diagnostic report: " + std::string(strerror(errno));
        return false;
    }
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0077) != 0 ||
        st.st_size < 0 || static_cast<uint64_t>(st.st_size) > MAX_REPORT_BYTES) {
        close(fd);
        error = "diagnostic report is not a private bounded regular file";
        return false;
    }
    char buffer[4096];
    for (;;) {
        const ssize_t used = read(fd, buffer, sizeof(buffer));
        if (used > 0) { report.append(buffer, static_cast<size_t>(used)); continue; }
        if (used == 0) break;
        if (errno == EINTR) continue;
        error = "cannot read diagnostic report: " + std::string(strerror(errno));
        close(fd);
        return false;
    }
    close(fd);
    return true;
}

} // namespace sentinel_diag
