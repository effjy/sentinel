#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace sentinel_audit {

using Field = std::pair<std::string, std::string>;

struct Config {
    std::string path = "/var/log/sentinel/audit.jsonl";
    size_t max_bytes = 8u << 20;
    unsigned retained_files = 4;
    unsigned rate_per_second = 200;
    unsigned burst = 400;
};

class Log {
public:
    Log() = default;
    ~Log();
    Log(const Log &) = delete;
    Log &operator=(const Log &) = delete;

    bool open(const Config &config, std::string &error);
    void close();
    bool write(const std::string &event, const std::vector<Field> &fields,
               bool rate_limited = true);
    void flush();
    bool active() const { return fd_ >= 0; }
    uint64_t suppressed() const { return suppressed_; }

    static std::string json_escape(const std::string &value);

private:
    bool rotate_if_needed(size_t incoming);
    bool append_record(const std::string &record);
    bool rate_permits(uint64_t now_ms);
    std::string make_record(const std::string &event,
                            const std::vector<Field> &fields) const;

    Config config_;
    int fd_ = -1;
    size_t size_ = 0;
    double tokens_ = 0;
    uint64_t token_time_ms_ = 0;
    uint64_t suppressed_ = 0;
};

} // namespace sentinel_audit
