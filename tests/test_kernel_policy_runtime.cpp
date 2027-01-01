#include "kernel_policy_maps.hpp"
#include "policy_generation.hpp"

#include <cassert>
#include <algorithm>
#include <chrono>
#include <cerrno>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <linux/bpf.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace {

sentinel_kernel_policy::Snapshot make(uint64_t generation,
                                      const std::string &marks_text) {
    sentinel_kernel_policy::Snapshot snapshot;
    std::string error;
    const std::string rules_digest =
        sentinel_policy_generation::digest("runtime-rules-" +
                                           std::to_string(generation));
    assert(sentinel_kernel_policy::make_snapshot(
        generation, rules_digest,
        sentinel_policy_generation::digest(marks_text), marks_text,
        snapshot, error));
    return snapshot;
}

std::string registry_with_active_marks(size_t count) {
    std::ostringstream registry;
    registry << "# sentinel append-only mark registry v1\n"
             << "next " << (count + 1) << "\n";
    for (size_t index = 1; index <= count; ++index) {
        registry << "mark 0x53" << std::hex << std::setw(6)
                 << std::setfill('0') << index << std::dec
                 << " L2JlbmNobWFyaw==\n";
    }
    return registry.str();
}

long long percentile(std::vector<long long> samples, size_t percent) {
    std::sort(samples.begin(), samples.end());
    const size_t rank = (samples.size() * percent + 99) / 100;
    return samples[rank ? rank - 1 : 0];
}

bool pinned_memlock(uint64_t generation, uint64_t &bytes) {
    std::ostringstream path;
    path << "/sys/fs/bpf/sentinel/policy/generation-" << std::setw(20)
         << std::setfill('0') << generation;
    const std::string pathname = path.str();
    union bpf_attr attributes{};
    attributes.pathname = reinterpret_cast<uint64_t>(pathname.c_str());
    const int fd = static_cast<int>(syscall(
        SYS_bpf, BPF_OBJ_GET, &attributes, sizeof(attributes)));
    if (fd < 0) return false;
    std::ifstream info("/proc/self/fdinfo/" + std::to_string(fd));
    std::string label;
    bool found = false;
    while (info >> label) {
        if (label == "memlock:") {
            found = static_cast<bool>(info >> bytes);
            break;
        }
        std::string rest;
        std::getline(info, rest);
    }
    close(fd);
    return found;
}

} // namespace

int main() {
    const std::string marks_one =
        "# sentinel append-only mark registry v1\n"
        "next 4\n"
        "mark 0x53000001 L3J1bnRpbWUvb25l\n"
        "mark 0x53000003 L3J1bnRpbWUvdGhyZWU=\n";
    const std::string marks_two =
        "# sentinel append-only mark registry v1\n"
        "next 6\n"
        "retired 0x53000001\n"
        "mark 0x53000004 L3J1bnRpbWUvb25l\n"
        "mark 0x53000005 L3J1bnRpbWUvdHdv\n";
    const std::string marks_three =
        "# sentinel append-only mark registry v1\n"
        "next 7\n"
        "retired 0x53000001\n"
        "mark 0x53000004 L3J1bnRpbWUvb25l\n"
        "mark 0x53000005 L3J1bnRpbWUvdHdv\n"
        "mark 0x53000006 L3J1bnRpbWUvdGhyZWU=\n";

    const auto one = make(101, marks_one);
    const auto two = make(102, marks_two);
    const auto three = make(103, marks_three);
    std::string error;
    {
        sentinel_kernel_policy::Manager manager(
            sentinel_kernel_policy::make_linux_backend());
        if (!manager.reconcile(one, error)) {
            std::cerr << "first immutable generation failed: " << error << "\n";
            return 1;
        }
        if (!manager.reconcile(two, error)) {
            std::cerr << "second immutable generation failed: " << error << "\n";
            return 1;
        }
    }

    sentinel_kernel_policy::Snapshot active;
    if (sentinel_kernel_policy::inspect_linux_active(active, error) !=
            sentinel_kernel_policy::OpenResult::Found ||
        active.generation != two.generation || active.marks != two.marks ||
        active.rules_digest != two.rules_digest ||
        active.marks_digest != two.marks_digest) {
        std::cerr << "active outer reference did not expose generation 102: "
                  << error << "\n";
        return 1;
    }
    struct stat pin{};
    if (lstat("/sys/fs/bpf/sentinel/policy/generation-00000000000000000101",
              &pin) != 0 ||
        lstat("/sys/fs/bpf/sentinel/policy/generation-00000000000000000102",
              &pin) != 0) {
        std::cerr << "current and previous generation pins were not retained\n";
        return 1;
    }

    // Restart reconciliation must reuse the same complete generation. A
    // delayed worker carrying an older generation cannot switch it backward.
    sentinel_kernel_policy::Manager restarted(
        sentinel_kernel_policy::make_linux_backend());
    if (!restarted.reconcile(two, error)) {
        std::cerr << "same-generation restart failed: " << error << "\n";
        return 1;
    }
    if (restarted.reconcile(one, error)) {
        std::cerr << "historical generation unexpectedly became active\n";
        return 1;
    }
    if (sentinel_kernel_policy::inspect_linux_active(active, error) !=
            sentinel_kernel_policy::OpenResult::Found ||
        active.generation != two.generation || active.marks != two.marks) {
        std::cerr << "historical request disturbed active generation\n";
        return 1;
    }
    // A third publication triggers bounded GC: only current and immediate
    // predecessor remain recovery pins, while the outer map exposes all and
    // only the new generation's entries.
    if (!restarted.reconcile(three, error)) {
        std::cerr << "third immutable generation failed: " << error << "\n";
        return 1;
    }
    if (sentinel_kernel_policy::inspect_linux_active(active, error) !=
            sentinel_kernel_policy::OpenResult::Found ||
        active.generation != three.generation || active.marks != three.marks) {
        std::cerr << "third generation was not complete: " << error << "\n";
        return 1;
    }
    if (lstat("/sys/fs/bpf/sentinel/policy/generation-00000000000000000101",
              &pin) == 0 || errno != ENOENT ||
        lstat("/sys/fs/bpf/sentinel/policy/generation-00000000000000000102",
              &pin) != 0 ||
        lstat("/sys/fs/bpf/sentinel/policy/generation-00000000000000000103",
              &pin) != 0) {
        std::cerr << "bounded generation pin garbage collection was incorrect\n";
        return 1;
    }

    // Measure the complete publication and restart-reconciliation paths at
    // this host's release-record active-mark count. The runner uses 22 because
    // the installed 1.9.6 registry had 22 active records when this release
    // gate was executed; no live pin or firewall state is consulted here.
    constexpr size_t benchmark_marks = 22;
    constexpr size_t benchmark_samples = 100;
    const std::string benchmark_registry =
        registry_with_active_marks(benchmark_marks);
    std::vector<long long> publication_ns;
    publication_ns.reserve(benchmark_samples);
    sentinel_kernel_policy::Snapshot benchmark_active;
    for (size_t sample = 0; sample < benchmark_samples; ++sample) {
        benchmark_active = make(1000 + sample, benchmark_registry);
        const auto started = std::chrono::steady_clock::now();
        if (!restarted.reconcile(benchmark_active, error)) {
            std::cerr << "publication benchmark failed: " << error << "\n";
            return 1;
        }
        publication_ns.push_back(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - started).count());
    }
    std::vector<long long> reconciliation_ns;
    reconciliation_ns.reserve(benchmark_samples);
    for (size_t sample = 0; sample < benchmark_samples; ++sample) {
        const auto started = std::chrono::steady_clock::now();
        sentinel_kernel_policy::Manager probe(
            sentinel_kernel_policy::make_linux_backend());
        if (!probe.reconcile(benchmark_active, error)) {
            std::cerr << "reconciliation benchmark failed: " << error << "\n";
            return 1;
        }
        reconciliation_ns.push_back(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - started).count());
    }
    uint64_t current_memlock = 0, previous_memlock = 0;
    const bool memory_available =
        pinned_memlock(1099, current_memlock) &&
        pinned_memlock(1098, previous_memlock);
    const uint64_t retained_memlock = current_memlock + previous_memlock;
    const uint64_t memory_budget = 2 * (1024 * 1024 +
        256 * static_cast<uint64_t>(benchmark_marks));
    if (memory_available && retained_memlock > memory_budget) {
        std::cerr << "retained kernel map memory exceeded budget: "
                  << retained_memlock << " > " << memory_budget << "\n";
        return 1;
    }
    std::cout << "BENCH immutable_policy active_marks=" << benchmark_marks
              << " samples=" << benchmark_samples
              << " publication_p95_us="
              << percentile(publication_ns, 95) / 1000.0
              << " publication_p99_us="
              << percentile(publication_ns, 99) / 1000.0
              << " reconciliation_p95_us="
              << percentile(reconciliation_ns, 95) / 1000.0
              << " reconciliation_p99_us="
              << percentile(reconciliation_ns, 99) / 1000.0;
    if (memory_available)
        std::cout << " retained_kernel_memlock_bytes=" << retained_memlock
                  << " retained_kernel_memory_budget_bytes=" << memory_budget;
    else
        std::cout << " retained_kernel_memlock_bytes=unavailable";
    std::cout << "\n";
    std::cout << "sentinel immutable kernel policy runtime tests passed\n";
    return 0;
}
