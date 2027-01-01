#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "provenance_epoch.hpp"

namespace sentinel_provenance {

struct KernelTransportStats {
    uint64_t emitted = 0;
    uint64_t dropped = 0;
    uint64_t consumed = 0;
    uint64_t queue_occupancy_bytes = 0;
    uint64_t queue_high_water_bytes = 0;
};

// Optional audit-only raw-tracepoint transport. Failure to create or attach it
// never disables the existing BPF attribution path and never affects verdicts.
class KernelTelemetry {
public:
    KernelTelemetry() = default;
    ~KernelTelemetry();
    KernelTelemetry(const KernelTelemetry &) = delete;
    KernelTelemetry &operator=(const KernelTelemetry &) = delete;

    bool start(int exec_epoch_map_fd, uint32_t test_tgid,
               std::string &detail);
    void stop();
    bool active() const { return event_map_fd_ >= 0 && enter_link_fd_ >= 0 &&
                                 exit_link_fd_ >= 0; }
    int poll_fd() const { return event_map_fd_; }
    size_t drain(std::vector<KernelEvent> &events, size_t maximum = 1024);
    KernelTransportStats stats() const;
    const std::string &status() const { return status_; }

private:
    bool map_ring(std::string &detail);
    void unmap_ring();

    int event_map_fd_ = -1;
    int pending_map_fd_ = -1;
    int counter_map_fd_ = -1;
    int enter_prog_fd_ = -1;
    int enter_link_fd_ = -1;
    int exit_prog_fd_ = -1;
    int exit_link_fd_ = -1;
    void *consumer_map_ = nullptr;
    void *producer_map_ = nullptr;
    size_t page_size_ = 0;
    size_t producer_map_size_ = 0;
    size_t ring_size_ = 0;
    uint64_t consumed_ = 0;
    uint64_t queue_high_water_bytes_ = 0;
    std::string status_ = "not-started";
};

} // namespace sentinel_provenance
