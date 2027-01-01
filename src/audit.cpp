#include "audit.hpp"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace sentinel_audit {
namespace {

constexpr size_t MAX_RECORD_BYTES = 16u << 10;
constexpr size_t MAX_FIELD_BYTES = 4096;

uint64_t monotonic_ms() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000u +
           static_cast<uint64_t>(ts.tv_nsec / 1000000u);
}

uint64_t realtime_ms() {
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000u +
           static_cast<uint64_t>(ts.tv_nsec / 1000000u);
}

bool write_all(int fd, const std::string &data) {
    size_t offset = 0;
    while (offset < data.size()) {
        const ssize_t written = ::write(fd, data.data() + offset, data.size() - offset);
        if (written > 0) {
            offset += static_cast<size_t>(written);
            continue;
        }
        if (written < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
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
        error = "cannot inspect audit directory " + parent + ": " + strerror(errno);
        return false;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0022) != 0) {
        error = "audit directory must be owned by the daemon user and not group/world-writable";
        return false;
    }
    return true;
}

} // namespace

Log::~Log() { close(); }

bool Log::open(const Config &config, std::string &error) {
    close();
    if (config.path.empty() || config.path[0] != '/' || config.max_bytes < 4096 ||
        config.retained_files < 1 || config.retained_files > 16 ||
        config.rate_per_second < 1 || config.burst < 1) {
        error = "invalid audit configuration";
        return false;
    }
    if (!secure_parent(config.path, error)) return false;

    const int fd = ::open(config.path.c_str(), O_WRONLY | O_APPEND | O_CREAT |
                          O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        error = "cannot open audit log: " + std::string(strerror(errno));
        return false;
    }
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0077) != 0) {
        error = "audit log must be a private regular file owned by the daemon user";
        ::close(fd);
        return false;
    }
    if (fchmod(fd, 0600) != 0) {
        error = "cannot set private audit-log permissions: " + std::string(strerror(errno));
        ::close(fd);
        return false;
    }

    config_ = config;
    fd_ = fd;
    size_ = static_cast<size_t>(std::max<off_t>(0, st.st_size));
    tokens_ = config_.burst;
    token_time_ms_ = monotonic_ms();
    suppressed_ = 0;
    return true;
}

void Log::close() {
    if (fd_ >= 0) ::close(fd_);
    fd_ = -1;
    size_ = 0;
}

void Log::flush() {
    if (fd_ >= 0) (void)fdatasync(fd_);
}

std::string Log::json_escape(const std::string &value) {
    static const char hex[] = "0123456789abcdef";
    std::string escaped;
    escaped.reserve(value.size() + 8);
    for (unsigned char ch : value) {
        switch (ch) {
            case '"': escaped += "\\\""; break;
            case '\\': escaped += "\\\\"; break;
            case '\b': escaped += "\\b"; break;
            case '\f': escaped += "\\f"; break;
            case '\n': escaped += "\\n"; break;
            case '\r': escaped += "\\r"; break;
            case '\t': escaped += "\\t"; break;
            default:
                if (ch < 0x20) {
                    escaped += "\\u00";
                    escaped += hex[ch >> 4];
                    escaped += hex[ch & 0x0f];
                } else {
                    escaped += static_cast<char>(ch);
                }
        }
    }
    return escaped;
}

std::string Log::make_record(const std::string &event,
                             const std::vector<Field> &fields) const {
    const std::string bounded_event = event.substr(0, 256);
    std::string record = "{\"schema\":1,\"ts_unix_ms\":" +
        std::to_string(realtime_ms()) + ",\"event\":\"" +
        json_escape(bounded_event) + "\"";
    for (const auto &field : fields) {
        std::string value = field.second;
        if (value.size() > MAX_FIELD_BYTES) value.resize(MAX_FIELD_BYTES);
        const std::string addition = ",\"" + json_escape(field.first.substr(0, 128)) +
                                     "\":\"" + json_escape(value) + "\"";
        if (record.size() + addition.size() + 2 > MAX_RECORD_BYTES) break;
        record += addition;
    }
    record += "}\n";
    return record;
}

bool Log::rate_permits(uint64_t now) {
    if (now > token_time_ms_) {
        const double added = static_cast<double>(now - token_time_ms_) *
                             config_.rate_per_second / 1000.0;
        tokens_ = std::min<double>(config_.burst, tokens_ + added);
        token_time_ms_ = now;
    }
    if (tokens_ < 1.0) return false;
    tokens_ -= 1.0;
    return true;
}

bool Log::rotate_if_needed(size_t incoming) {
    if (size_ <= config_.max_bytes && incoming <= config_.max_bytes - size_) return true;
    ::close(fd_);
    fd_ = -1;
    if (config_.retained_files > 1)
        (void)unlink((config_.path + "." +
                      std::to_string(config_.retained_files - 1)).c_str());
    for (unsigned index = config_.retained_files - 1; index > 1; --index) {
        const std::string from = config_.path + "." + std::to_string(index - 1);
        const std::string to = config_.path + "." + std::to_string(index);
        if (rename(from.c_str(), to.c_str()) != 0 && errno != ENOENT) return false;
    }
    if (config_.retained_files > 1 &&
        rename(config_.path.c_str(), (config_.path + ".1").c_str()) != 0 && errno != ENOENT)
        return false;
    if (config_.retained_files == 1) (void)unlink(config_.path.c_str());
    fd_ = ::open(config_.path.c_str(), O_WRONLY | O_APPEND | O_CREAT |
                 O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd_ < 0) return false;
    size_ = 0;
    return true;
}

bool Log::append_record(const std::string &record) {
    if (fd_ < 0 || !rotate_if_needed(record.size()) || !write_all(fd_, record)) {
        close();
        return false;
    }
    size_ += record.size();
    return true;
}

bool Log::write(const std::string &event, const std::vector<Field> &fields,
                bool rate_limited) {
    if (fd_ < 0) return false;
    if (rate_limited && !rate_permits(monotonic_ms())) {
        ++suppressed_;
        return true;
    }
    if (suppressed_ > 0) {
        const uint64_t count = suppressed_;
        suppressed_ = 0;
        if (!append_record(make_record("audit_suppressed",
                                       {{"count", std::to_string(count)}})))
            return false;
    }
    return append_record(make_record(event, fields));
}

} // namespace sentinel_audit
