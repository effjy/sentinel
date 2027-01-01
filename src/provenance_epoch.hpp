#pragma once

#include <cstddef>
#include <cstdint>
#include <array>
#include <deque>
#include <functional>
#include <list>
#include <string>
#include <unordered_map>
#include <vector>

namespace sentinel_provenance {

constexpr uint32_t EVENT_SCHEMA = 1;
constexpr size_t DEFAULT_MAX_TASKS = 32768;
constexpr size_t DEFAULT_MAX_MAPPINGS_PER_TASK = 64;
constexpr size_t DEFAULT_MAX_MAPPINGS_TOTAL = 196608;

enum class EventKind : uint16_t {
    Exec = 1,
    Exit = 2,
    Mmap = 3,
    Mprotect = 4,
    Munmap = 5,
    Ptrace = 6,
    ProcessVmWrite = 7,
};

enum class MappingKind : uint8_t {
    None,
    File,
    Anonymous,
    Memfd,
    Deleted,
    Kernel,
    Unresolved,
};

enum class Confidence : uint8_t {
    Observed,
    Uncertain,
    Unsupported,
};

// Audit-only vocabulary. These values describe observed provenance state and
// are deliberately not accepted by any firewall policy or verdict interface.
enum class Classification : uint8_t {
    StableVerified,
    ChangedCode,
    WritableExecutable,
    MemfdExecutable,
    DeletedExecutable,
    ApprovedPlugin,
    JitActivity,
    Unsupported,
    Unresolved,
    Uncertain,
    Count,
};

// Fixed, string-free kernel/userspace ABI. It contains no pathname, command
// line, packet, cgroup, or destination data.
struct KernelEvent {
    uint32_t schema = EVENT_SCHEMA;
    uint16_t kind = 0;
    uint16_t flags = 0;
    uint32_t tgid = 0;
    uint32_t pid = 0;
    uint32_t uid = 0;
    uint32_t reserved = 0;
    uint64_t observed_ns = 0;
    uint64_t exec_token = 0;
    uint64_t address = 0;
    uint64_t length = 0;
    uint64_t argument0 = 0;
    uint64_t argument1 = 0;
    int64_t result = 0;
};
static_assert(sizeof(KernelEvent) == 80, "provenance event ABI changed");

struct FileIdentity {
    MappingKind kind = MappingKind::None;
    uint64_t device = 0;
    uint64_t inode = 0;
    bool executable = false;
    bool writable = false;
    bool verified = false;
    bool administrator_approved = false;
};

// Resolution is deliberately separate from the kernel event. The daemon binds
// an event to a live PID lifetime and current exec token before it can become
// current model state. Races become uncertainty, never guessed provenance.
struct ResolvedEvent {
    KernelEvent event;
    uint32_t subject_tgid = 0;
    uint64_t proc_starttime = 0;
    uint64_t current_exec_token = 0;
    uint64_t consumed_ns = 0;
    bool process_alive = false;
    bool resolution_supported = true;
    FileIdentity mapping;
};

struct TaskKey {
    uint32_t tgid = 0;
    uint64_t proc_starttime = 0;
    uint64_t exec_token = 0;

    bool operator==(const TaskKey &other) const {
        return tgid == other.tgid && proc_starttime == other.proc_starttime &&
               exec_token == other.exec_token;
    }
};

struct MappingObservation {
    uint64_t address = 0;
    uint64_t length = 0;
    uint16_t flags = 0;
    FileIdentity identity;
};

struct TaskSnapshot {
    TaskKey key;
    uint64_t code_epoch = 0;
    uint64_t last_observed_ns = 0;
    Confidence confidence = Confidence::Uncertain;
    Classification classification = Classification::Uncertain;
    size_t mapping_count = 0;
    bool mapping_overflow = false;
};

struct LatencySummary {
    uint64_t samples = 0;
    uint64_t p50_us = 0;
    uint64_t p95_us = 0;
    uint64_t p99_us = 0;
    uint64_t max_us = 0;
};

struct Counters {
    uint64_t total = 0;
    uint64_t duplicates = 0;
    uint64_t reordered = 0;
    uint64_t dropped = 0;
    uint64_t invalid = 0;
    uint64_t evicted_tasks = 0;
    uint64_t mapping_overflows = 0;
    uint64_t post_exit = 0;
    uint64_t reconciliations = 0;
    uint64_t pruned_tasks = 0;
};

struct PruneResult {
    size_t checked = 0;
    size_t removed = 0;
    size_t candidates = 0;
};

class Model {
public:
    explicit Model(size_t max_tasks = DEFAULT_MAX_TASKS,
                   size_t max_mappings_per_task =
                       DEFAULT_MAX_MAPPINGS_PER_TASK,
                   size_t max_mappings_total = DEFAULT_MAX_MAPPINGS_TOTAL);

    bool ingest(const ResolvedEvent &resolved);
    void report_dropped(uint64_t cumulative_dropped);
    bool reconcile(const TaskKey &key,
                   const std::vector<MappingObservation> &mappings,
                   bool complete, uint64_t observed_ns);
    PruneResult prune(size_t maximum, uint64_t observed_ns,
                      const std::function<bool(const TaskKey &)> &current);
    bool snapshot(const TaskKey &key, TaskSnapshot &out) const;
    size_t live_tasks() const { return tasks_.size(); }
    size_t uncertain_tasks() const;
    size_t classified_tasks(Classification classification) const;
    size_t high_water() const { return high_water_; }
    size_t live_mappings() const { return total_mappings_; }
    size_t mapping_high_water() const { return mapping_high_water_; }
    const Counters &counters() const { return counters_; }
    uint64_t classification_observations(Classification classification) const;
    LatencySummary latency_summary() const;
    const std::string &last_reconciliation() const {
        return last_reconciliation_;
    }

    static const char *kind_name(EventKind kind);
    static const char *mapping_name(MappingKind kind);
    static const char *confidence_name(Confidence confidence);
    static const char *classification_name(Classification classification);
    static const char *classification_explanation(Classification classification);

private:
    using PruneOrder = std::list<TaskKey>;
    struct TaskState {
        TaskSnapshot snapshot;
        std::vector<MappingObservation> mappings;
        uint64_t last_signature = 0;
        uint64_t touch = 0;
        bool externally_changed = false;
        PruneOrder::iterator prune_position;
    };
    struct KeyHash {
        size_t operator()(const TaskKey &key) const;
    };
    struct Tombstone {
        TaskKey key;
        uint64_t observed_ns = 0;
    };

    TaskState *find_or_create(const TaskKey &key, uint64_t observed_ns);
    void erase_tgid(uint32_t tgid, const TaskKey *except = nullptr);
    void mark_all_uncertain();
    void remember_tombstone(const TaskKey &key, uint64_t observed_ns);
    bool tombstoned(const TaskKey &key, uint64_t observed_ns) const;
    static uint64_t signature(const KernelEvent &event);
    Classification classify(const TaskState &state) const;
    void update_classification(TaskState &state);
    void observe_latency(const ResolvedEvent &resolved);

    size_t max_tasks_;
    size_t max_mappings_per_task_;
    size_t max_mappings_total_;
    size_t total_mappings_ = 0;
    size_t mapping_high_water_ = 0;
    uint64_t touch_counter_ = 0;
    uint64_t observed_dropped_ = 0;
    size_t high_water_ = 0;
    std::unordered_map<TaskKey, TaskState, KeyHash> tasks_;
    PruneOrder prune_order_;
    std::deque<Tombstone> tombstones_;
    Counters counters_;
    static constexpr size_t CLASSIFICATION_COUNT =
        static_cast<size_t>(Classification::Count);
    static constexpr size_t LATENCY_BUCKETS = 32;
    std::array<uint64_t, CLASSIFICATION_COUNT> classification_observations_{};
    std::array<uint64_t, LATENCY_BUCKETS> latency_buckets_{};
    uint64_t latency_samples_ = 0;
    uint64_t latency_max_us_ = 0;
    std::string last_reconciliation_ = "not-run";
};

} // namespace sentinel_provenance
