#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>

#include <sys/types.h>

namespace sentinel_diag {

constexpr size_t MAX_EVENTS = 32;
constexpr size_t MAX_REPORT_BYTES = 64u << 10;

struct Event {
    uint64_t sequence = 0;
    uint64_t monotonic_ms = 0;
    std::string phase;
    std::string kind;
    std::string stage;
    int result = 0;
    int error_number = 0;
    uint64_t received_bytes = 0;
    uint64_t required_bytes = 0;
    uint32_t flags = 0;
    uint32_t packet_id = 0;
    bool revalidation = false;
    std::string attribution;
    std::string detail;
};

struct ReceiveResult {
    ssize_t length = -1;
    size_t copied = 0;
    bool truncated = false;
    int error_number = 0;
    uint32_t message_flags = 0;
    bool kernel_netlink_sender = false;
};

class Recorder {
public:
    void reset(const std::string &handoff_id);
    void set_phase(const std::string &phase);
    const std::string &phase() const { return phase_; }
    const std::string &handoff_id() const { return handoff_id_; }
    void note(Event event);
    const std::deque<Event> &events() const { return events_; }

    bool persist(const std::string &path, const std::string &failure_class,
                 int result, int error_number,
                 const std::string &queue_snapshot,
                 const std::string &counter_snapshot,
                 std::string &error) const;

private:
    std::string phase_ = "initializing";
    std::string handoff_id_;
    uint64_t next_sequence_ = 1;
    std::deque<Event> events_;
};

ReceiveResult receive_datagram(int fd, void *buffer, size_t capacity);
bool read_private_report(const std::string &path, std::string &report,
                         std::string &error);
std::string json_escape(const std::string &value);

} // namespace sentinel_diag
