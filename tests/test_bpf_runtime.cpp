#include "bpf_attribution.h"

#include <arpa/inet.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <vector>

static uint64_t monotonic_ns() {
    timespec now{};
    clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<uint64_t>(now.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(now.tv_nsec);
}

int main() {
    const char *connector = getenv("SENTINEL_BPF_CONNECTOR");
    if (!connector || !*connector) {
        std::cerr << "SENTINEL_BPF_CONNECTOR is required\n";
        return 27;
    }
    BpfAttributor bpf;
    std::string error;
    if (!bpf.start(error)) {
        std::cerr << "eBPF start failed: " << error << "\n";
        return 1;
    }
    if (!bpf.provenance_active()) {
        std::cerr << "provenance telemetry unavailable: "
                  << bpf.provenance_status() << "\n";
        return 39;
    }

    // The raw syscall probes are global in production, but this test build
    // filters them to this exact test TGID inside the wrapper's disposable
    // child cgroup and private bpffs.
    // Exercise every supported transition without touching an installed
    // executable, production bpffs pin, or the live nftables policy.
    const long page_size = sysconf(_SC_PAGESIZE);
    void *exec_mapping = mmap(nullptr, static_cast<size_t>(page_size),
                              PROT_READ | PROT_EXEC,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (exec_mapping == MAP_FAILED ||
        mprotect(exec_mapping, static_cast<size_t>(page_size),
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        std::cerr << "could not create provenance mapping fixtures\n";
        return 39;
    }
    char source_byte = 'p';
    iovec local_iov{&source_byte, 1};
    iovec remote_iov{exec_mapping, 1};
    if (process_vm_writev(getpid(), &local_iov, 1, &remote_iov, 1, 0) != 1 ||
        *static_cast<char *>(exec_mapping) != source_byte) {
        std::cerr << "could not create process_vm_writev fixture\n";
        return 39;
    }
    if (munmap(exec_mapping, static_cast<size_t>(page_size)) != 0)
        return 39;
    pid_t ptrace_child = fork();
    if (ptrace_child == 0) {
        for (;;) pause();
    }
    int ptrace_status = 0;
    if (ptrace_child < 0 || ptrace(PTRACE_ATTACH, ptrace_child, nullptr,
                                  nullptr) != 0 ||
        waitpid(ptrace_child, &ptrace_status, 0) != ptrace_child ||
        !WIFSTOPPED(ptrace_status) ||
        ptrace(PTRACE_DETACH, ptrace_child, nullptr, nullptr) != 0) {
        if (ptrace_child > 0) kill(ptrace_child, SIGKILL);
        std::cerr << "could not create ptrace fixture\n";
        return 39;
    }
    kill(ptrace_child, SIGTERM);
    waitpid(ptrace_child, nullptr, 0);

    bool saw_mmap = false, saw_mprotect = false, saw_munmap = false;
    bool saw_ptrace = false, saw_process_write = false, saw_wx = false;
    std::vector<sentinel_provenance::KernelEvent> provenance_events;
    std::vector<uint64_t> provenance_delays_ns;
    provenance_delays_ns.reserve(512);
    for (int attempt = 0; attempt < 50; ++attempt) {
        provenance_events.clear();
        bpf.drain_provenance_events(provenance_events);
        const uint64_t drained_ns = monotonic_ns();
        for (const auto &event : provenance_events) {
            if (event.tgid != static_cast<uint32_t>(getpid())) continue;
            if (drained_ns >= event.observed_ns)
                provenance_delays_ns.push_back(drained_ns - event.observed_ns);
            const auto kind = static_cast<sentinel_provenance::EventKind>(
                event.kind);
            saw_mmap |= kind == sentinel_provenance::EventKind::Mmap;
            saw_mprotect |= kind == sentinel_provenance::EventKind::Mprotect;
            saw_wx |= kind == sentinel_provenance::EventKind::Mprotect &&
                (event.flags & (PROT_WRITE | PROT_EXEC)) ==
                    (PROT_WRITE | PROT_EXEC);
            saw_munmap |= kind == sentinel_provenance::EventKind::Munmap;
            saw_ptrace |= kind == sentinel_provenance::EventKind::Ptrace;
            saw_process_write |=
                kind == sentinel_provenance::EventKind::ProcessVmWrite;
        }
        if (saw_mmap && saw_mprotect && saw_wx && saw_munmap && saw_ptrace &&
            saw_process_write)
            break;
        usleep(10000);
    }
    const auto provenance_stats = bpf.provenance_transport_stats();
    if (!saw_mmap || !saw_mprotect || !saw_wx || !saw_munmap || !saw_ptrace ||
        !saw_process_write || provenance_stats.dropped != 0) {
        std::cerr << "provenance hooks incomplete mmap=" << saw_mmap
                  << " mprotect=" << saw_mprotect
                  << " wx=" << saw_wx
                  << " munmap=" << saw_munmap
                  << " ptrace=" << saw_ptrace
                  << " process_vm_write=" << saw_process_write
                  << " emitted=" << provenance_stats.emitted
                  << " dropped=" << provenance_stats.dropped << "\n";
        return 39;
    }


    // Collect a deterministic below-capacity latency sample. This measures
    // kernel event timestamp to userspace drain; it never touches packet or
    // verdict paths.
    provenance_delays_ns.clear();
    for (int iteration = 0; iteration < 100; ++iteration) {
        void *sample = mmap(nullptr, static_cast<size_t>(page_size),
                            PROT_READ | PROT_EXEC,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (sample == MAP_FAILED ||
            mprotect(sample, static_cast<size_t>(page_size),
                     PROT_READ | PROT_WRITE | PROT_EXEC) != 0 ||
            munmap(sample, static_cast<size_t>(page_size)) != 0)
            return 40;
    }
    for (int attempt = 0; attempt < 50 && provenance_delays_ns.size() < 300;
         ++attempt) {
        provenance_events.clear();
        bpf.drain_provenance_events(provenance_events, 1024);
        const uint64_t drained_ns = monotonic_ns();
        for (const auto &event : provenance_events)
            if (event.tgid == static_cast<uint32_t>(getpid()) &&
                drained_ns >= event.observed_ns)
                provenance_delays_ns.push_back(drained_ns - event.observed_ns);
        if (provenance_delays_ns.size() < 300) usleep(1000);
    }
    if (provenance_delays_ns.size() < 300) {
        std::cerr << "provenance latency fixture lost events: "
                  << provenance_delays_ns.size() << "/300\n";
        return 40;
    }
    std::sort(provenance_delays_ns.begin(), provenance_delays_ns.end());
    const auto percentile_us = [&](size_t numerator) {
        const size_t index = std::min(
            provenance_delays_ns.size() - 1,
            (provenance_delays_ns.size() * numerator + 99) / 100 - 1);
        return provenance_delays_ns[index] / 1000ULL;
    };
    std::cout << "PROVENANCE latency_samples=" << provenance_delays_ns.size()
              << " p95_us=" << percentile_us(95)
              << " p99_us=" << percentile_us(99) << "\n";

    // Force the 1 MiB ring past capacity without draining. The cumulative
    // kernel drop count must transfer exactly into model uncertainty.
    void *overflow_mapping = mmap(nullptr, static_cast<size_t>(page_size),
                                  PROT_READ | PROT_WRITE | PROT_EXEC,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (overflow_mapping == MAP_FAILED) return 41;
    provenance_events.clear();
    bpf.drain_provenance_events(provenance_events, 1024);
    const auto before_overflow = bpf.provenance_transport_stats();
    for (int iteration = 0; iteration < 20000; ++iteration)
        if (mprotect(overflow_mapping, static_cast<size_t>(page_size),
                     PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
            return 41;
    const auto overflowed = bpf.provenance_transport_stats();
    if (overflowed.dropped <= before_overflow.dropped) {
        std::cerr << "provenance forced overflow did not report loss\n";
        return 41;
    }
    sentinel_provenance::Model loss_model;
    sentinel_provenance::ResolvedEvent baseline;
    baseline.event.kind = static_cast<uint16_t>(
        sentinel_provenance::EventKind::Mmap);
    baseline.event.tgid = static_cast<uint32_t>(getpid());
    baseline.event.pid = baseline.event.tgid;
    baseline.event.observed_ns = monotonic_ns();
    baseline.event.exec_token = 1;
    baseline.subject_tgid = baseline.event.tgid;
    baseline.proc_starttime = 1;
    baseline.current_exec_token = 1;
    baseline.process_alive = true;
    baseline.mapping.kind = sentinel_provenance::MappingKind::Anonymous;
    if (!loss_model.ingest(baseline)) return 41;
    loss_model.report_dropped(overflowed.dropped);
    sentinel_provenance::TaskSnapshot loss_snapshot;
    if (loss_model.counters().dropped != overflowed.dropped ||
        !loss_model.snapshot({baseline.event.tgid, 1, 1}, loss_snapshot) ||
        loss_snapshot.confidence != sentinel_provenance::Confidence::Uncertain)
        return 41;
    std::cout << "PROVENANCE forced_overflow_dropped=" << overflowed.dropped
              << " model_dropped=" << loss_model.counters().dropped << "\n";
    provenance_events.clear();
    while (bpf.drain_provenance_events(provenance_events, 1024) != 0)
        provenance_events.clear();
    if (munmap(overflow_mapping, static_cast<size_t>(page_size)) != 0)
        return 41;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 2;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(9);
    inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
    connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address));

    ParsedTcpPacket packet;
    packet.dst_ip = "127.0.0.1";
    packet.dst_port = 9;
    packet.dst_port_be = address.sin_port;
    memcpy(&packet.dst_addr_words[0], &address.sin_addr, sizeof(address.sin_addr));
    BpfProcessIdentity identity;
    bool found = bpf.lookup(packet, static_cast<uint32_t>(getuid()), identity);
    close(fd);
    if (!found || identity.tgid != static_cast<uint32_t>(getpid())) {
        std::cerr << "eBPF lookup did not return this process\n";
        return 3;
    }

    // A SYN can be retransmitted after the short exact-port reuse window.
    // The live, exec-bound connect candidate must remain usable for the
    // bounded TCP retransmission lifetime.
    if (!bpf.age_tcp_connect_observation(
            packet, static_cast<uint32_t>(getuid()),
            static_cast<uint32_t>(getpid()), 20ULL * 1000000000ULL)) {
        std::cerr << "could not age TCP connect observation\n";
        return 34;
    }
    found = bpf.lookup(packet, static_cast<uint32_t>(getuid()), identity);
    if (!found || identity.tgid != static_cast<uint32_t>(getpid())) {
        std::cerr << "TCP retransmission lost live connect identity\n";
        return 34;
    }

    // A process may keep its PID across execve(). The connect-time generation
    // must no longer match after it becomes a different executable, otherwise
    // the daemon could apply that new executable's saved allow rule.
    int ready_pipe[2];
    if (pipe(ready_pipe) != 0) return 25;
    pid_t exec_child = fork();
    if (exec_child == 0) {
        close(ready_pipe[0]);
        int race_fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in race_address{};
        race_address.sin_family = AF_INET;
        race_address.sin_port = htons(19);
        inet_pton(AF_INET, "127.0.0.1", &race_address.sin_addr);
        if (race_fd < 0) _exit(25);
        (void)connect(race_fd, reinterpret_cast<sockaddr *>(&race_address),
                      sizeof(race_address));
        char fd_text[24];
        snprintf(fd_text, sizeof(fd_text), "%d", ready_pipe[1]);
        execl(connector, "sentinel-bpf-connector",
              "signal", fd_text, static_cast<char *>(nullptr));
        _exit(127);
    }
    close(ready_pipe[1]);
    char ready = 0;
    if (exec_child < 0 || read(ready_pipe[0], &ready, 1) != 1) return 25;
    close(ready_pipe[0]);
    ParsedTcpPacket raced_packet;
    raced_packet.dst_ip = "127.0.0.1";
    raced_packet.dst_port = 19;
    raced_packet.dst_port_be = htons(19);
    memcpy(&raced_packet.dst_addr_words[0], &address.sin_addr,
           sizeof(address.sin_addr));
    BpfProcessIdentity raced_identity;
    found = bpf.lookup(raced_packet, static_cast<uint32_t>(getuid()),
                       raced_identity);
    const bool generation_rejected = found &&
        !bpf.exec_epoch_matches(raced_identity.tgid,
                                raced_identity.exec_epoch);
    kill(exec_child, SIGTERM);
    waitpid(exec_child, nullptr, 0);
    if (!generation_rejected) {
        std::cerr << "eBPF exec generation accepted a post-connect exec\n";
        return 25;
    }

    // A recycled PID must not inherit the previous task's generation. The
    // synchronous exit hook removes it before the kernel can reuse the PID.
    int exit_ready[2], exit_release[2];
    if (pipe(exit_ready) != 0 || pipe(exit_release) != 0) return 26;
    pid_t exit_child = fork();
    if (exit_child == 0) {
        close(exit_ready[0]);
        close(exit_release[1]);
        int child_fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in child_address{};
        child_address.sin_family = AF_INET;
        child_address.sin_port = htons(23);
        inet_pton(AF_INET, "127.0.0.1", &child_address.sin_addr);
        if (child_fd < 0) _exit(26);
        (void)connect(child_fd, reinterpret_cast<sockaddr *>(&child_address),
                      sizeof(child_address));
        char byte = 'x';
        if (write(exit_ready[1], &byte, 1) != 1 ||
            read(exit_release[0], &byte, 1) != 1)
            _exit(26);
        _exit(0);
    }
    close(exit_ready[1]);
    close(exit_release[0]);
    if (exit_child < 0 || read(exit_ready[0], &ready, 1) != 1) return 26;
    ParsedTcpPacket exit_packet;
    exit_packet.dst_ip = "127.0.0.1";
    exit_packet.dst_port = 23;
    exit_packet.dst_port_be = htons(23);
    memcpy(&exit_packet.dst_addr_words[0], &address.sin_addr,
           sizeof(address.sin_addr));
    BpfProcessIdentity exit_identity;
    found = bpf.lookup(exit_packet, static_cast<uint32_t>(getuid()),
                       exit_identity);
    if (!found || !bpf.exec_epoch_matches(exit_identity.tgid,
                                          exit_identity.exec_epoch))
        return 26;
    ready = 'x';
    if (write(exit_release[1], &ready, 1) != 1) return 26;
    close(exit_ready[0]);
    close(exit_release[1]);
    if (waitpid(exit_child, nullptr, 0) != exit_child ||
        bpf.exec_epoch_matches(exit_identity.tgid, exit_identity.exec_epoch)) {
        std::cerr << "eBPF exit generation survived process exit\n";
        return 26;
    }

    // Connectionless UDP uses the cgroup sendmsg hook rather than connect().
    int udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0) return 10;
    const char byte = 'x';
    for (int n = 0; n < 16; ++n)
        if (sendto(udp_fd, &byte, 1, 0, reinterpret_cast<sockaddr *>(&address),
                   sizeof(address)) != 1)
            return 10;
    ParsedTransportPacket udp_packet = packet;
    udp_packet.protocol = IPPROTO_UDP;
    sockaddr_in udp_local{};
    socklen_t udp_local_len = sizeof(udp_local);
    if (getsockname(udp_fd, reinterpret_cast<sockaddr *>(&udp_local),
                    &udp_local_len) != 0)
        return 10;
    udp_packet.src_port = ntohs(udp_local.sin_port);
    uint64_t udp_cookie = 0;
    socklen_t udp_cookie_len = sizeof(udp_cookie);
    if (getsockopt(udp_fd, SOL_SOCKET, SO_COOKIE, &udp_cookie,
                   &udp_cookie_len) != 0 ||
        !bpf.has_cookie_observation(udp_cookie,
                                    static_cast<uint32_t>(getuid()),
                                    static_cast<uint32_t>(getpid()))) {
        std::cerr << "UDP sendmsg did not bind identity to its socket cookie\n";
        return 31;
    }
    BpfProcessIdentity udp_identity;
    found = bpf.lookup(udp_packet, static_cast<uint32_t>(getuid()), udp_identity);
    close(udp_fd);
    if (!found || udp_identity.tgid != static_cast<uint32_t>(getpid())) {
        std::cerr << "eBPF UDP sendmsg lookup did not return this process\n";
        return 11;
    }
    // Several packets from one Discord/QUIC burst can already be queued when
    // userspace handles the first one. Exact flow evidence must be reusable by
    // each sibling instead of being destructively consumed by one lookup.
    found = bpf.lookup(udp_packet, static_cast<uint32_t>(getuid()), udp_identity);
    if (!found || udp_identity.tgid != static_cast<uint32_t>(getpid())) {
        std::cerr << "eBPF UDP flow evidence was consumed by the first lookup\n";
        return 24;
    }

    // Discord's QUIC sockets are auto-bound during their first sendto(). The
    // source port is still zero at udp_sendmsg entry and becomes available
    // only before the function returns. Exercise that exact timing directly.
    udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0) return 22;
    udp_local = {};
    udp_local_len = sizeof(udp_local);
    if (getsockname(udp_fd, reinterpret_cast<sockaddr *>(&udp_local),
                    &udp_local_len) != 0 || udp_local.sin_port != 0)
        return 22;
    if (sendto(udp_fd, &byte, 1, 0, reinterpret_cast<sockaddr *>(&address),
               sizeof(address)) != 1)
        return 22;
    udp_local_len = sizeof(udp_local);
    if (getsockname(udp_fd, reinterpret_cast<sockaddr *>(&udp_local),
                    &udp_local_len) != 0)
        return 22;
    const uint16_t auto_bound_port = ntohs(udp_local.sin_port);
    udp_packet.src_port = auto_bound_port;
    if (!bpf.has_exact_observation(udp_packet,
                                   static_cast<uint32_t>(getuid()),
                                   static_cast<uint32_t>(getpid()))) {
        std::cerr << "eBPF UDP egress missed the auto-bound exact tuple\n";
        return 32;
    }
    if (!bpf.has_port_observation(static_cast<uint32_t>(getuid()),
                                  static_cast<uint32_t>(getpid()),
                                  auto_bound_port)) {
        std::cerr << "eBPF UDP return probe missed an auto-bound source port\n";
        return 23;
    }
    close(udp_fd);

    // Long-lived QUIC-style senders must refresh their observation. Previously
    // the first timestamp remained forever and a later flow was rejected stale.
    udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0 ||
        sendto(udp_fd, &byte, 1, 0, reinterpret_cast<sockaddr *>(&address),
               sizeof(address)) != 1)
        return 14;
    udp_local_len = sizeof(udp_local);
    if (getsockname(udp_fd, reinterpret_cast<sockaddr *>(&udp_local),
                    &udp_local_len) != 0)
        return 14;
    udp_packet.src_port = ntohs(udp_local.sin_port);
    usleep(3200000);
    if (sendto(udp_fd, &byte, 1, 0, reinterpret_cast<sockaddr *>(&address),
               sizeof(address)) != 1)
        return 14;
    found = bpf.lookup(udp_packet, static_cast<uint32_t>(getuid()), udp_identity);
    close(udp_fd);
    if (!found || udp_identity.tgid != static_cast<uint32_t>(getpid())) {
        std::cerr << "eBPF same-process UDP observation was not refreshed\n";
        return 15;
    }

    // A connected UDP send may be observed by both connect and sendmsg hooks;
    // two observations from this same TGID must still retain its identity.
    udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0 ||
        connect(udp_fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
        send(udp_fd, &byte, 1, 0) != 1)
        return 12;
    udp_local_len = sizeof(udp_local);
    if (getsockname(udp_fd, reinterpret_cast<sockaddr *>(&udp_local),
                    &udp_local_len) != 0)
        return 12;
    udp_packet.src_port = ntohs(udp_local.sin_port);
    // A connected socket can remain dormant long after connect(). Its durable
    // connect observation must outlive the short sendmsg window.
    usleep(3200000);
    found = bpf.lookup(udp_packet, static_cast<uint32_t>(getuid()), udp_identity);
    close(udp_fd);
    if (!found || udp_identity.tgid != static_cast<uint32_t>(getpid())) {
        std::cerr << "eBPF dormant connected UDP lookup did not retain this process\n";
        return 13;
    }

    // connect() can run before an implicit UDP bind selects the local port,
    // and connected send() does not provide a destination to the sendmsg hook.
    // The pre-netfilter UDP-send probe must join the final source port to the
    // TGID so a same-destination process cannot make the result ambiguous.
    udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0 ||
        connect(udp_fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
        send(udp_fd, &byte, 1, 0) != 1)
        return 20;
    udp_local_len = sizeof(udp_local);
    if (getsockname(udp_fd, reinterpret_cast<sockaddr *>(&udp_local),
                    &udp_local_len) != 0)
        return 20;
    udp_packet.src_port = ntohs(udp_local.sin_port);
    pid_t udp_collision_child = fork();
    if (udp_collision_child == 0) {
        execl(connector, "sentinel-bpf-connector", "4",
              "udp", static_cast<char *>(nullptr));
        _exit(127);
    }
    int udp_collision_status = 0;
    if (udp_collision_child < 0 ||
        waitpid(udp_collision_child, &udp_collision_status, 0) !=
            udp_collision_child ||
        !WIFEXITED(udp_collision_status) || WEXITSTATUS(udp_collision_status) != 0)
        return 20;
    found = bpf.lookup(udp_packet, static_cast<uint32_t>(getuid()), udp_identity);
    close(udp_fd);
    if (!found || udp_identity.tgid != static_cast<uint32_t>(getpid())) {
        std::cerr << "eBPF UDP-send probe did not disambiguate connected UDP\n";
        return 21;
    }

    // A restarted service can inherit a stale 30-day connected-UDP
    // destination candidate from its dead predecessor. If the new process's
    // destination hook is missed before NFQUEUE, its synchronous udp_sendmsg
    // entry observation is the only fresh, source-port-bound kernel identity.
    // Reproduce that state and require lookup to recover the new live process
    // without granting ordinary /proc attribution any additional authority.
    pid_t stale_udp_child = fork();
    if (stale_udp_child == 0) {
        int stale_fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (stale_fd < 0 ||
            connect(stale_fd, reinterpret_cast<sockaddr *>(&address),
                    sizeof(address)) != 0 ||
            send(stale_fd, &byte, 1, 0) != 1)
            _exit(37);
        close(stale_fd);
        _exit(0);
    }
    int stale_udp_status = 0;
    if (stale_udp_child < 0 ||
        waitpid(stale_udp_child, &stale_udp_status, 0) != stale_udp_child ||
        !WIFEXITED(stale_udp_status) || WEXITSTATUS(stale_udp_status) != 0)
        return 37;
    usleep(3200000); // old short port evidence expires; connected candidate remains

    int restarted_udp = socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in restarted_local{};
    restarted_local.sin_family = AF_INET;
    restarted_local.sin_port = 0;
    inet_pton(AF_INET, "127.0.0.1", &restarted_local.sin_addr);
    if (restarted_udp < 0 ||
        bind(restarted_udp, reinterpret_cast<sockaddr *>(&restarted_local),
             sizeof(restarted_local)) != 0 ||
        connect(restarted_udp, reinterpret_cast<sockaddr *>(&address),
                sizeof(address)) != 0 ||
        send(restarted_udp, &byte, 1, 0) != 1)
        return 37;
    socklen_t restarted_local_len = sizeof(restarted_local);
    if (getsockname(restarted_udp,
                    reinterpret_cast<sockaddr *>(&restarted_local),
                    &restarted_local_len) != 0)
        return 37;
    ParsedTransportPacket restarted_packet = udp_packet;
    restarted_packet.src_port = ntohs(restarted_local.sin_port);
    if (!bpf.has_udp_entry_observation(
            static_cast<uint32_t>(getuid()),
            static_cast<uint32_t>(getpid()), restarted_packet.src_port)) {
        std::cerr << "UDP send entry missed a pre-bound service socket\n";
        return 37;
    }
    if (!bpf.drop_udp_destination_observations(
            restarted_packet, static_cast<uint32_t>(getuid()),
            static_cast<uint32_t>(getpid())))
        return 37;
    std::vector<BpfProcessIdentity> restarted_candidates;
    BpfLookupDiagnostics restarted_diagnostics;
    found = bpf.lookup_candidates(
        restarted_packet, static_cast<uint32_t>(getuid()),
        restarted_candidates, &restarted_diagnostics);
    bool recovered_restarted_service = false;
    for (const BpfProcessIdentity &candidate : restarted_candidates)
        recovered_restarted_service |=
            candidate.tgid == static_cast<uint32_t>(getpid()) &&
            candidate.observation_source == "udp-entry-port-map";
    if (!found || !recovered_restarted_service ||
        !restarted_diagnostics.udp_entry_port_checked ||
        !restarted_diagnostics.udp_entry_port_hit ||
        restarted_diagnostics.udp_entry_port_matches != 1) {
        std::cerr << "stale UDP service identity hid fresh send-entry owner"
                  << " found=" << found
                  << " recovered=" << recovered_restarted_service
                  << " checked="
                  << restarted_diagnostics.udp_entry_port_checked
                  << " hit=" << restarted_diagnostics.udp_entry_port_hit
                  << " scan="
                  << restarted_diagnostics.udp_entry_candidate_scan
                  << " matches="
                  << restarted_diagnostics.udp_entry_port_matches << "\n";
        for (const BpfProcessIdentity &candidate : restarted_candidates)
            std::cerr << "candidate tgid=" << candidate.tgid
                      << " source=" << candidate.observation_source << "\n";
        return 37;
    }

    // Two live tasks can send through one inherited/reuse-port UDP socket.
    // The direct port index must become ambiguous and retain both TGIDs rather
    // than letting the most recent task overwrite the other sender.
    close(restarted_udp);
    int shared_receiver = socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in shared_destination{};
    shared_destination.sin_family = AF_INET;
    shared_destination.sin_port = 0;
    inet_pton(AF_INET, "127.0.0.1", &shared_destination.sin_addr);
    if (shared_receiver < 0 ||
        bind(shared_receiver,
             reinterpret_cast<sockaddr *>(&shared_destination),
             sizeof(shared_destination)) != 0)
        return 38;
    socklen_t shared_destination_len = sizeof(shared_destination);
    if (getsockname(shared_receiver,
                    reinterpret_cast<sockaddr *>(&shared_destination),
                    &shared_destination_len) != 0)
        return 38;
    int shared_udp = socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in shared_local{};
    shared_local.sin_family = AF_INET;
    shared_local.sin_port = 0;
    inet_pton(AF_INET, "127.0.0.1", &shared_local.sin_addr);
    if (shared_udp < 0 ||
        bind(shared_udp, reinterpret_cast<sockaddr *>(&shared_local),
             sizeof(shared_local)) != 0 ||
        connect(shared_udp, reinterpret_cast<sockaddr *>(&shared_destination),
                sizeof(shared_destination)) != 0 ||
        send(shared_udp, &byte, 1, 0) != 1)
        return 38;
    socklen_t shared_local_len = sizeof(shared_local);
    if (getsockname(shared_udp, reinterpret_cast<sockaddr *>(&shared_local),
                    &shared_local_len) != 0)
        return 38;
    ParsedTransportPacket shared_packet = udp_packet;
    shared_packet.dst_port = ntohs(shared_destination.sin_port);
    shared_packet.dst_port_be = shared_destination.sin_port;
    shared_packet.src_port = ntohs(shared_local.sin_port);
    memcpy(shared_packet.dst_addr_words, &shared_destination.sin_addr,
           sizeof(shared_destination.sin_addr));
    int shared_ready[2], shared_release[2];
    if (pipe(shared_ready) != 0 || pipe(shared_release) != 0) return 38;
    pid_t shared_udp_child = fork();
    if (shared_udp_child == 0) {
        close(shared_ready[0]);
        close(shared_release[1]);
        char signal_byte = 'x';
        if (send(shared_udp, &byte, 1, 0) != 1 ||
            write(shared_ready[1], &signal_byte, 1) != 1 ||
            read(shared_release[0], &signal_byte, 1) != 1)
            _exit(38);
        _exit(0);
    }
    close(shared_ready[1]);
    close(shared_release[0]);
    char shared_signal = 0;
    if (shared_udp_child < 0 ||
        read(shared_ready[0], &shared_signal, 1) != 1)
        return 38;
    restarted_candidates.clear();
    restarted_diagnostics = {};
    found = bpf.lookup_candidates(
        shared_packet, static_cast<uint32_t>(getuid()),
        restarted_candidates, &restarted_diagnostics);
    bool saw_shared_parent = false, saw_shared_child = false;
    for (const BpfProcessIdentity &candidate : restarted_candidates) {
        saw_shared_parent |= candidate.tgid == static_cast<uint32_t>(getpid());
        saw_shared_child |=
            candidate.tgid == static_cast<uint32_t>(shared_udp_child);
    }
    shared_signal = 'x';
    if (write(shared_release[1], &shared_signal, 1) != 1) return 38;
    close(shared_ready[0]);
    close(shared_release[1]);
    int shared_status = 0;
    if (waitpid(shared_udp_child, &shared_status, 0) != shared_udp_child ||
        !WIFEXITED(shared_status) || WEXITSTATUS(shared_status) != 0)
        return 38;
    close(shared_udp);
    close(shared_receiver);
    if (!found || !saw_shared_parent || !saw_shared_child ||
        !restarted_diagnostics.udp_entry_port_checked ||
        !restarted_diagnostics.udp_entry_port_hit ||
        !restarted_diagnostics.udp_entry_candidate_scan ||
        restarted_diagnostics.udp_entry_port_matches != 2) {
        std::cerr << "shared UDP port did not remain attribution-ambiguous\n";
        return 38;
    }

    // Two different executables with the same UID and coarse connect-time key
    // must be marked ambiguous rather than crossing identities.
    int collision_a = socket(AF_INET, SOCK_STREAM, 0);
    if (collision_a < 0) return 6;
    connect(collision_a, reinterpret_cast<sockaddr *>(&address), sizeof(address));
    pid_t collision_child = fork();
    if (collision_child == 0) {
        execl(connector, "sentinel-bpf-connector", "4",
              static_cast<char *>(nullptr));
        _exit(127);
    }
    int child_status = 0;
    if (collision_child < 0 ||
        waitpid(collision_child, &child_status, 0) != collision_child ||
        !WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0)
        return 6;
    BpfProcessIdentity collision_identity;
    found = bpf.lookup(packet, static_cast<uint32_t>(getuid()), collision_identity);
    close(collision_a);
    if (found) {
        std::cerr << "colliding eBPF observations were not rejected as ambiguous\n";
        return 7;
    }

    // The TCP connect-return probe runs after the kernel assigns its source
    // port and before the first SYN can reach NFQUEUE. That exact tuple must
    // identify this process even when another executable poisons the
    // destination-wide connect record (the Codex/Firefox CDN case).
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) return 28;
    int reuse = 1;
    if (setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0)
        return 28;
    sockaddr_in listen_address{};
    listen_address.sin_family = AF_INET;
    listen_address.sin_port = 0;
    inet_pton(AF_INET, "127.0.0.1", &listen_address.sin_addr);
    if (bind(listener, reinterpret_cast<sockaddr *>(&listen_address),
             sizeof(listen_address)) != 0 || listen(listener, 4) != 0)
        return 28;
    socklen_t listen_len = sizeof(listen_address);
    if (getsockname(listener, reinterpret_cast<sockaddr *>(&listen_address),
                    &listen_len) != 0)
        return 28;

    int exact_tcp = socket(AF_INET, SOCK_STREAM, 0);
    if (exact_tcp < 0 ||
        connect(exact_tcp, reinterpret_cast<sockaddr *>(&listen_address),
                sizeof(listen_address)) != 0)
        return 28;
    sockaddr_in exact_local{};
    socklen_t exact_local_len = sizeof(exact_local);
    if (getsockname(exact_tcp, reinterpret_cast<sockaddr *>(&exact_local),
                    &exact_local_len) != 0)
        return 28;
    if (!bpf.has_tcp_port_observation(
            static_cast<uint32_t>(getuid()),
            static_cast<uint32_t>(getpid()), ntohs(exact_local.sin_port))) {
        std::cerr << "TCP connect return probe missed the assigned source port\n";
        return 35;
    }
    uint64_t exact_cookie = 0;
    socklen_t exact_cookie_len = sizeof(exact_cookie);
    if (getsockopt(exact_tcp, SOL_SOCKET, SO_COOKIE, &exact_cookie,
                   &exact_cookie_len) != 0 ||
        !bpf.has_cookie_observation(exact_cookie,
                                    static_cast<uint32_t>(getuid()),
                                    static_cast<uint32_t>(getpid()))) {
        std::cerr << "TCP connect did not bind identity to its socket cookie\n";
        return 30;
    }

    char listener_port[8];
    snprintf(listener_port, sizeof(listener_port), "%u",
             static_cast<unsigned>(ntohs(listen_address.sin_port)));
    collision_child = fork();
    if (collision_child == 0) {
        execl(connector, "sentinel-bpf-connector", "4", "tcp", listener_port,
              static_cast<char *>(nullptr));
        _exit(127);
    }
    child_status = 0;
    if (collision_child < 0 ||
        waitpid(collision_child, &child_status, 0) != collision_child ||
        !WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0)
        return 28;

    ParsedTcpPacket exact_tcp_packet;
    exact_tcp_packet.dst_ip = "127.0.0.1";
    exact_tcp_packet.dst_port = ntohs(listen_address.sin_port);
    exact_tcp_packet.dst_port_be = listen_address.sin_port;
    exact_tcp_packet.src_port = ntohs(exact_local.sin_port);
    memcpy(&exact_tcp_packet.dst_addr_words[0], &listen_address.sin_addr,
           sizeof(listen_address.sin_addr));

    // A TCP socket may sit idle after connect and only emit its next request
    // after the short attribution window. Egress refreshes the cookie-bound
    // identity for later traffic even on kernels where OUTPUT precedes it.
    sleep(4);
    if (send(exact_tcp, &byte, 1, MSG_NOSIGNAL) != 1) return 32;
    BpfProcessIdentity exact_tcp_identity;
    found = bpf.lookup(exact_tcp_packet, static_cast<uint32_t>(getuid()),
                       exact_tcp_identity);
    if (!found || exact_tcp_identity.tgid != static_cast<uint32_t>(getpid())) {
        std::cerr << "exact TCP source-port lookup did not disambiguate sender\n";
        return 29;
    }

    // TCP attribution is deliberately keyed by its unique local port rather
    // than a second copy of the remote tuple. This keeps the executable rule
    // reachable if cgroup skb and NFQUEUE represent a CDN destination
    // differently.
    ParsedTcpPacket source_port_packet = exact_tcp_packet;
    source_port_packet.dst_ip = "192.0.2.1";
    source_port_packet.dst_port = 1;
    source_port_packet.dst_port_be = htons(1);
    inet_pton(AF_INET, source_port_packet.dst_ip.c_str(),
              &source_port_packet.dst_addr_words[0]);
    found = bpf.lookup(source_port_packet, static_cast<uint32_t>(getuid()),
                       exact_tcp_identity);
    close(exact_tcp);
    if (!found || exact_tcp_identity.tgid != static_cast<uint32_t>(getpid())) {
        std::cerr << "TCP source-port lookup incorrectly depended on destination\n";
        return 31;
    }

    // NFQUEUE can observe a newly reused ephemeral port before cgroup skb
    // egress replaces the old exact entry. A stale port record must not hide
    // the new socket's fresh connect-time candidate.
    if (!bpf.age_tcp_exact_observation(
            exact_tcp_packet, static_cast<uint32_t>(getuid()),
            4ULL * 1000000000ULL, true)) {
        std::cerr << "could not age exact TCP observation for reuse test\n";
        return 33;
    }
    int reuse_tcp = socket(AF_INET, SOCK_STREAM, 0);
    if (reuse_tcp < 0 ||
        connect(reuse_tcp, reinterpret_cast<sockaddr *>(&listen_address),
                sizeof(listen_address)) != 0) {
        std::cerr << "could not refresh TCP connect candidate for reuse test\n";
        return 33;
    }
    std::vector<BpfProcessIdentity> reuse_candidates;
    BpfLookupDiagnostics reuse_diagnostics;
    found = bpf.lookup_candidates(exact_tcp_packet,
                                  static_cast<uint32_t>(getuid()),
                                  reuse_candidates, &reuse_diagnostics);
    close(reuse_tcp);
    close(listener);
    bool found_reuse_sender = false;
    for (const BpfProcessIdentity &candidate : reuse_candidates)
        if (candidate.tgid == static_cast<uint32_t>(getpid()))
            found_reuse_sender = true;
    if (!found || !found_reuse_sender) {
        std::cerr << "stale collided TCP source port hid fresh sender candidate\n";
        return 33;
    }
    if (!reuse_diagnostics.exact_checked || !reuse_diagnostics.exact_hit)
        return 33;

    // The exact source-port map must select the right sender even after another
    // process collides on the same UID/destination-level key.
    udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0 ||
        sendto(udp_fd, &byte, 1, 0, reinterpret_cast<sockaddr *>(&address),
               sizeof(address)) != 1)
        return 16;
    udp_local_len = sizeof(udp_local);
    if (getsockname(udp_fd, reinterpret_cast<sockaddr *>(&udp_local),
                    &udp_local_len) != 0)
        return 16;
    udp_packet.src_port = ntohs(udp_local.sin_port);
    collision_child = fork();
    if (collision_child == 0) {
        execl(connector, "sentinel-bpf-connector", "4",
              "udp", static_cast<char *>(nullptr));
        _exit(127);
    }
    child_status = 0;
    if (collision_child < 0 ||
        waitpid(collision_child, &child_status, 0) != collision_child ||
        !WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0)
        return 16;
    found = bpf.lookup(udp_packet, static_cast<uint32_t>(getuid()), udp_identity);
    close(udp_fd);
    if (!found || udp_identity.tgid != static_cast<uint32_t>(getpid())) {
        std::cerr << "exact UDP source-port lookup selected the wrong process\n";
        return 17;
    }

    // Without a source port, preserve both identities as the safe coarse
    // fallback so the daemon can collapse same-executable helpers only.
    udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0 ||
        sendto(udp_fd, &byte, 1, 0, reinterpret_cast<sockaddr *>(&address),
               sizeof(address)) != 1)
        return 18;
    udp_packet.src_port = 0;
    collision_child = fork();
    if (collision_child == 0) {
        execl(connector, "sentinel-bpf-connector", "4",
              "udp", static_cast<char *>(nullptr));
        _exit(127);
    }
    child_status = 0;
    if (collision_child < 0 ||
        waitpid(collision_child, &child_status, 0) != collision_child ||
        !WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0)
        return 18;
    std::vector<BpfProcessIdentity> udp_candidates;
    BpfLookupDiagnostics udp_diagnostics;
    found = bpf.lookup_candidates(udp_packet, static_cast<uint32_t>(getuid()),
                                  udp_candidates, &udp_diagnostics);
    close(udp_fd);
    bool saw_parent = false, saw_child = false;
    for (const BpfProcessIdentity &candidate : udp_candidates) {
        saw_parent |= candidate.tgid == static_cast<uint32_t>(getpid());
        saw_child |= candidate.tgid == static_cast<uint32_t>(collision_child);
    }
    if (!found || !saw_parent || !saw_child) {
        std::cerr << "eBPF UDP collision did not retain both candidate processes\n";
        return 19;
    }
    if (!udp_diagnostics.coarse_hit || !udp_diagnostics.candidate_scan)
        return 19;
    for (const BpfProcessIdentity &candidate : udp_candidates)
        if (candidate.observation_source.empty()) return 19;

    int fd6 = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd6 < 0) return 4;
    sockaddr_in6 address6{};
    address6.sin6_family = AF_INET6;
    address6.sin6_port = htons(9);
    inet_pton(AF_INET6, "::1", &address6.sin6_addr);
    connect(fd6, reinterpret_cast<sockaddr *>(&address6), sizeof(address6));
    sockaddr_in6 local6{};
    socklen_t local6_len = sizeof(local6);
    if (getsockname(fd6, reinterpret_cast<sockaddr *>(&local6),
                    &local6_len) != 0 || local6.sin6_port == 0 ||
        !bpf.has_tcp_port_observation(
            static_cast<uint32_t>(getuid()),
            static_cast<uint32_t>(getpid()), ntohs(local6.sin6_port))) {
        std::cerr << "IPv6 TCP connect return probe missed the assigned source port\n";
        return 36;
    }
    ParsedTcpPacket packet6;
    packet6.ipv6 = true;
    packet6.dst_ip = "::1";
    packet6.dst_port = 9;
    packet6.dst_port_be = address6.sin6_port;
    memcpy(packet6.dst_addr_words, &address6.sin6_addr, sizeof(address6.sin6_addr));
    BpfProcessIdentity identity6;
    found = bpf.lookup(packet6, static_cast<uint32_t>(getuid()), identity6);
    close(fd6);
    if (!found || identity6.tgid != static_cast<uint32_t>(getpid())) {
        std::cerr << "eBPF IPv6 lookup did not return this process\n";
        return 5;
    }

    int collision6 = socket(AF_INET6, SOCK_STREAM, 0);
    if (collision6 < 0) return 8;
    connect(collision6, reinterpret_cast<sockaddr *>(&address6), sizeof(address6));
    collision_child = fork();
    if (collision_child == 0) {
        execl(connector, "sentinel-bpf-connector", "6",
              static_cast<char *>(nullptr));
        _exit(127);
    }
    child_status = 0;
    if (collision_child < 0 ||
        waitpid(collision_child, &child_status, 0) != collision_child ||
        !WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0)
        return 8;
    found = bpf.lookup(packet6, static_cast<uint32_t>(getuid()), collision_identity);
    close(collision6);
    if (found) {
        std::cerr << "colliding IPv6 eBPF observations were not ambiguous\n";
        return 9;
    }
    bpf.stop();
    std::cout << "sentinel eBPF runtime test passed (pid=" << identity.tgid
              << ", comm=" << identity.comm << ")\n";
    return 0;
}
