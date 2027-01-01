#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "firewall_core.h"
#include "provenance_bpf.hpp"

struct BpfProcessIdentity {
    uint32_t tgid = 0;
    uint32_t pid = 0;
    uint32_t uid = 0;
    uint64_t observed_ns = 0;
    uint64_t exec_epoch = 0;
    bool connected_observation = false;
    std::string observation_source;
    std::string comm;
};

struct BpfLookupDiagnostics {
    bool exact_checked = false;
    bool exact_hit = false;
    bool coarse_hit = false;
    bool candidate_scan = false;
    bool port_checked = false;
    size_t port_matches = 0;
    bool udp_entry_port_checked = false;
    bool udp_entry_port_hit = false;
    bool udp_entry_candidate_scan = false;
    size_t udp_entry_port_matches = 0;
};

// Cgroup connect/sendmsg/egress plus TCP-connect return and UDP-send
// entry/return probes using the kernel bpf() ABI directly. UDP entry captures
// an already-bound source port before NFQUEUE; return captures auto-bind for
// later packets. Connect and sendmsg bind verified identities to socket
// cookies, with egress as an additional refresh path. Userspace safely falls
// back to fresh collision candidates where necessary.
// No clang-generated object or libbpf dependency is needed.
class BpfAttributor {
public:
    BpfAttributor() = default;
    ~BpfAttributor();
    BpfAttributor(const BpfAttributor &) = delete;
    BpfAttributor &operator=(const BpfAttributor &) = delete;

    bool start(std::string &error, bool persistent = false);
    void stop();
    bool active() const { return map_fd_ >= 0; }
    bool lookup(const ParsedTransportPacket &packet, uint32_t uid,
                BpfProcessIdentity &identity);
    bool lookup_candidates(const ParsedTransportPacket &packet, uint32_t uid,
                           std::vector<BpfProcessIdentity> &identities,
                           BpfLookupDiagnostics *diagnostics = nullptr);
    bool exec_epoch_matches(uint32_t tgid, uint64_t expected_epoch) const;
    bool current_exec_epoch(uint32_t tgid, uint64_t &epoch) const;
    bool provenance_active() const;
    int provenance_poll_fd() const;
    size_t drain_provenance_events(
        std::vector<sentinel_provenance::KernelEvent> &events,
        size_t maximum = 1024);
    sentinel_provenance::KernelTransportStats provenance_transport_stats()
        const;
    std::string provenance_status() const;
#ifdef SENTINEL_BPF_TESTING
    bool has_port_observation(uint32_t uid, uint32_t tgid, uint16_t src_port);
    bool has_udp_entry_observation(uint32_t uid, uint32_t tgid,
                                   uint16_t src_port);
    bool has_tcp_port_observation(uint32_t uid, uint32_t tgid,
                                  uint16_t src_port);
    bool has_cookie_observation(uint64_t cookie, uint32_t uid, uint32_t tgid);
    bool has_exact_observation(const ParsedTransportPacket &packet,
                               uint32_t uid, uint32_t tgid);
    bool age_tcp_exact_observation(const ParsedTransportPacket &packet,
                                   uint32_t uid, uint64_t age_ns,
                                   bool clear_owner = false);
    bool age_tcp_connect_observation(const ParsedTransportPacket &packet,
                                     uint32_t uid, uint32_t tgid,
                                     uint64_t age_ns);
    bool drop_udp_destination_observations(
        const ParsedTransportPacket &packet, uint32_t uid, uint32_t tgid);
#endif

private:
    int map_fd_ = -1;
    int candidate_map_fd_ = -1;
    int exact_map_fd_ = -1;
    int port_map_fd_ = -1;
    int udp_entry_map_fd_ = -1;
    int udp_entry_coarse_map_fd_ = -1;
    int cookie_map_fd_ = -1;
    int exec_epoch_map_fd_ = -1;
    int cgroup_fd_ = -1;
    int prog4_fd_ = -1;
    int prog4_link_fd_ = -1;
    int prog6_fd_ = -1;
    int prog6_link_fd_ = -1;
    int udp4_fd_ = -1;
    int udp4_link_fd_ = -1;
    int udp6_fd_ = -1;
    int udp6_link_fd_ = -1;
    int egress_fd_ = -1;
    int egress_link_fd_ = -1;
    int tcp_probe4_fd_ = -1;
    int tcp_probe6_fd_ = -1;
    int tcp_probe4_link_fd_ = -1;
    int tcp_probe6_link_fd_ = -1;
    int udp_probe4_fd_ = -1;
    int udp_probe6_fd_ = -1;
    int udp_probe4_link_fd_ = -1;
    int udp_probe6_link_fd_ = -1;
    int udp_entry_probe4_fd_ = -1;
    int udp_entry_probe6_fd_ = -1;
    int udp_entry_probe4_link_fd_ = -1;
    int udp_entry_probe6_link_fd_ = -1;
    int exec_prog_fd_ = -1;
    int exec_link_fd_ = -1;
    int exit_prog_fd_ = -1;
    int exit_link_fd_ = -1;
    std::unique_ptr<sentinel_provenance::KernelTelemetry> provenance_;
};
