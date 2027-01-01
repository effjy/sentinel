#include "provenance_epoch.hpp"

#include <algorithm>
#include <limits>

namespace sentinel_provenance {
namespace {

constexpr size_t MAX_TOMBSTONES = 4096;

uint64_t mix(uint64_t value) {
    value ^= value >> 30;
    value *= 0xbf58476d1ce4e5b9ULL;
    value ^= value >> 27;
    value *= 0x94d049bb133111ebULL;
    return value ^ (value >> 31);
}

bool valid_kind(uint16_t raw) {
    return raw >= static_cast<uint16_t>(EventKind::Exec) &&
           raw <= static_cast<uint16_t>(EventKind::ProcessVmWrite);
}

size_t classification_index(Classification classification) {
    return static_cast<size_t>(classification);
}

uint64_t latency_bucket_upper(size_t bucket) {
    if (bucket == 0) return 0;
    return 1ULL << std::min<size_t>(bucket - 1, 62);
}

} // namespace

Model::Model(size_t max_tasks, size_t max_mappings_per_task,
             size_t max_mappings_total)
    : max_tasks_(std::max<size_t>(1, max_tasks)),
      max_mappings_per_task_(std::max<size_t>(1, max_mappings_per_task)),
      max_mappings_total_(std::max<size_t>(1, max_mappings_total)) {}

size_t Model::KeyHash::operator()(const TaskKey &key) const {
    return static_cast<size_t>(mix(key.tgid) ^ mix(key.proc_starttime) ^
                               mix(key.exec_token));
}

uint64_t Model::signature(const KernelEvent &event) {
    uint64_t value = mix(event.observed_ns) ^ mix(event.exec_token);
    value ^= mix((static_cast<uint64_t>(event.kind) << 48) |
                 (static_cast<uint64_t>(event.flags) << 32) | event.tgid);
    value ^= mix(event.address) ^ mix(event.length);
    value ^= mix(event.argument0) ^ mix(event.argument1);
    return value;
}

void Model::erase_tgid(uint32_t tgid, const TaskKey *except) {
    for (auto it = tasks_.begin(); it != tasks_.end();) {
        if (it->first.tgid == tgid && (!except || !(it->first == *except))) {
            total_mappings_ -= it->second.mappings.size();
            prune_order_.erase(it->second.prune_position);
            it = tasks_.erase(it);
        } else
            ++it;
    }
}

void Model::remember_tombstone(const TaskKey &key, uint64_t observed_ns) {
    if (tombstones_.size() == MAX_TOMBSTONES) tombstones_.pop_front();
    tombstones_.push_back({key, observed_ns});
}

bool Model::tombstoned(const TaskKey &key, uint64_t observed_ns) const {
    return std::any_of(tombstones_.begin(), tombstones_.end(),
        [&](const Tombstone &item) {
            return item.key == key && observed_ns <= item.observed_ns;
        });
}

Model::TaskState *Model::find_or_create(const TaskKey &key,
                                        uint64_t observed_ns) {
    auto found = tasks_.find(key);
    if (found != tasks_.end()) return &found->second;
    if (tasks_.size() >= max_tasks_) {
        auto oldest = tasks_.end();
        for (auto it = tasks_.begin(); it != tasks_.end(); ++it)
            if (oldest == tasks_.end() || it->second.touch < oldest->second.touch)
                oldest = it;
        if (oldest != tasks_.end()) {
            remember_tombstone(oldest->first,
                               oldest->second.snapshot.last_observed_ns);
            total_mappings_ -= oldest->second.mappings.size();
            prune_order_.erase(oldest->second.prune_position);
            tasks_.erase(oldest);
            ++counters_.evicted_tasks;
        }
    }
    TaskState initial;
    initial.snapshot.key = key;
    // A task first discovered through a post-exec transition has no observed
    // baseline event yet; that transition itself creates epoch one.
    initial.snapshot.code_epoch = 0;
    initial.snapshot.last_observed_ns = observed_ns;
    initial.snapshot.confidence = Confidence::Uncertain;
    initial.touch = ++touch_counter_;
    auto inserted = tasks_.emplace(key, std::move(initial));
    prune_order_.push_back(key);
    inserted.first->second.prune_position = std::prev(prune_order_.end());
    high_water_ = std::max(high_water_, tasks_.size());
    return &inserted.first->second;
}

Classification Model::classify(const TaskState &state) const {
    if (state.snapshot.confidence == Confidence::Unsupported)
        return Classification::Unsupported;
    if (state.externally_changed) return Classification::ChangedCode;
    if (state.snapshot.mapping_overflow)
        return Classification::Uncertain;

    bool stable = !state.mappings.empty();
    bool verified_file = false;
    bool approved = false;
    bool jit = false;
    bool unresolved = state.mappings.empty();
    for (const MappingObservation &mapping : state.mappings) {
        const FileIdentity &identity = mapping.identity;
        if (identity.executable && identity.writable)
            return Classification::WritableExecutable;
        if (identity.kind == MappingKind::Deleted)
            return Classification::DeletedExecutable;
        if (identity.kind == MappingKind::Memfd)
            return Classification::MemfdExecutable;
        if (identity.kind == MappingKind::Kernel) continue;
        if (identity.kind == MappingKind::Unresolved) unresolved = true;
        if (identity.kind == MappingKind::Anonymous) jit = true;
        if (identity.administrator_approved) approved = true;
        if (identity.kind == MappingKind::File && identity.verified)
            verified_file = true;
        if (identity.kind != MappingKind::File || !identity.verified)
            stable = false;
    }
    if (unresolved) return Classification::Unresolved;
    if (state.snapshot.confidence == Confidence::Uncertain)
        return Classification::Uncertain;
    if (jit) return Classification::JitActivity;
    if (approved) return Classification::ApprovedPlugin;
    if (stable && verified_file) return Classification::StableVerified;
    return Classification::Uncertain;
}

void Model::update_classification(TaskState &state) {
    state.snapshot.classification = classify(state);
    const size_t index = classification_index(state.snapshot.classification);
    if (index < classification_observations_.size())
        ++classification_observations_[index];
}

void Model::observe_latency(const ResolvedEvent &resolved) {
    if (!resolved.event.observed_ns ||
        resolved.consumed_ns < resolved.event.observed_ns)
        return;
    const uint64_t delay_ns = resolved.consumed_ns - resolved.event.observed_ns;
    const uint64_t delay_us = (delay_ns + 999) / 1000;
    size_t bucket = 0;
    uint64_t upper = 0;
    if (delay_us) {
        bucket = 1;
        upper = 1;
    }
    while (upper < delay_us && bucket + 1 < latency_buckets_.size()) {
        ++bucket;
        upper <<= 1;
    }
    ++latency_buckets_[bucket];
    ++latency_samples_;
    latency_max_us_ = std::max(latency_max_us_, delay_us);
}

bool Model::ingest(const ResolvedEvent &resolved) {
    ++counters_.total;
    observe_latency(resolved);
    const KernelEvent &event = resolved.event;
    if (event.schema != EVENT_SCHEMA || !valid_kind(event.kind) ||
        event.tgid == 0 || event.observed_ns == 0) {
        ++counters_.invalid;
        return false;
    }

    const uint32_t subject = resolved.subject_tgid
        ? resolved.subject_tgid : event.tgid;
    const TaskKey key{subject, resolved.proc_starttime,
                      resolved.current_exec_token};
    if (!resolved.resolution_supported) {
        auto *state = find_or_create(key, event.observed_ns);
        state->snapshot.confidence = Confidence::Unsupported;
        update_classification(*state);
        return false;
    }
    if (!resolved.process_alive || key.proc_starttime == 0 ||
        key.exec_token == 0 || event.exec_token == 0 ||
        event.exec_token != key.exec_token) {
        ++counters_.invalid;
        auto found = tasks_.find(key);
        if (found != tasks_.end()) {
            found->second.snapshot.confidence = Confidence::Uncertain;
            update_classification(found->second);
        }
        return false;
    }
    if (tombstoned(key, event.observed_ns)) {
        ++counters_.post_exit;
        return false;
    }

    const EventKind kind = static_cast<EventKind>(event.kind);
    if (kind == EventKind::Exec) erase_tgid(subject, &key);
    auto *state = find_or_create(key, event.observed_ns);
    const uint64_t event_signature = signature(event);
    if (state->last_signature == event_signature) {
        ++counters_.duplicates;
        return false;
    }
    if (event.observed_ns < state->snapshot.last_observed_ns) {
        ++counters_.reordered;
        state->snapshot.confidence = Confidence::Uncertain;
        update_classification(*state);
        return false;
    }
    state->last_signature = event_signature;
    state->snapshot.last_observed_ns = event.observed_ns;
    state->touch = ++touch_counter_;

    if (kind == EventKind::Exit) {
        remember_tombstone(key, event.observed_ns);
        total_mappings_ -= state->mappings.size();
        prune_order_.erase(state->prune_position);
        tasks_.erase(key);
        return true;
    }
    if (kind == EventKind::Exec) {
        state->snapshot.code_epoch = 1;
        total_mappings_ -= state->mappings.size();
        state->mappings.clear();
        state->snapshot.mapping_count = 0;
        state->snapshot.mapping_overflow = false;
        state->externally_changed = false;
        state->snapshot.confidence = resolved.mapping.kind == MappingKind::Unresolved
            ? Confidence::Uncertain : Confidence::Observed;
        update_classification(*state);
        return true;
    }

    if (kind == EventKind::Munmap) {
        const uint64_t end = event.address + event.length;
        const bool overlaps = std::any_of(state->mappings.begin(),
            state->mappings.end(), [&](const MappingObservation &mapping) {
                const uint64_t mapping_end = mapping.address + mapping.length;
                return event.address < mapping_end && mapping.address < end;
            });
        if (!overlaps) return false;
    }

    if (state->snapshot.code_epoch == std::numeric_limits<uint64_t>::max()) {
        state->snapshot.confidence = Confidence::Uncertain;
        ++counters_.invalid;
        update_classification(*state);
        return false;
    }
    ++state->snapshot.code_epoch;
    state->snapshot.confidence =
        resolved.mapping.kind == MappingKind::Unresolved
            ? Confidence::Uncertain : Confidence::Observed;

    if (kind == EventKind::Ptrace || kind == EventKind::ProcessVmWrite)
        state->externally_changed = true;

    if (kind == EventKind::Munmap) {
        const size_t before = state->mappings.size();
        const uint64_t end = event.address + event.length;
        state->mappings.erase(std::remove_if(state->mappings.begin(),
            state->mappings.end(), [&](const MappingObservation &mapping) {
                const uint64_t mapping_end = mapping.address + mapping.length;
                return event.address < mapping_end && mapping.address < end;
            }), state->mappings.end());
        total_mappings_ -= before - state->mappings.size();
    } else if (kind == EventKind::Mmap || kind == EventKind::Mprotect) {
        MappingObservation mapping{event.address, event.length, event.flags,
                                   resolved.mapping};
        auto existing = std::find_if(state->mappings.begin(),
            state->mappings.end(), [&](const MappingObservation &item) {
                return item.address == mapping.address;
            });
        if (existing != state->mappings.end()) {
            *existing = mapping;
        } else if (state->mappings.size() < max_mappings_per_task_ &&
                   total_mappings_ < max_mappings_total_) {
            state->mappings.push_back(mapping);
            ++total_mappings_;
            mapping_high_water_ = std::max(mapping_high_water_, total_mappings_);
        } else {
            state->snapshot.mapping_overflow = true;
            state->snapshot.confidence = Confidence::Uncertain;
            ++counters_.mapping_overflows;
        }
    }
    state->snapshot.mapping_count = state->mappings.size();
    update_classification(*state);
    return true;
}

void Model::mark_all_uncertain() {
    for (auto &entry : tasks_) {
        entry.second.snapshot.confidence = Confidence::Uncertain;
        update_classification(entry.second);
    }
}

void Model::report_dropped(uint64_t cumulative_dropped) {
    if (cumulative_dropped <= observed_dropped_) return;
    counters_.dropped += cumulative_dropped - observed_dropped_;
    observed_dropped_ = cumulative_dropped;
    mark_all_uncertain();
}

bool Model::reconcile(const TaskKey &key,
                      const std::vector<MappingObservation> &mappings,
                      bool complete, uint64_t observed_ns) {
    auto *state = find_or_create(key, observed_ns);
    if (state->snapshot.code_epoch == 0) state->snapshot.code_epoch = 1;
    ++counters_.reconciliations;
    state->snapshot.last_observed_ns =
        std::max(state->snapshot.last_observed_ns, observed_ns);
    state->touch = ++touch_counter_;
    total_mappings_ -= state->mappings.size();
    state->mappings.clear();
    const size_t available = max_mappings_total_ - total_mappings_;
    const size_t retained = std::min(
        std::min(mappings.size(), max_mappings_per_task_), available);
    state->mappings.insert(state->mappings.end(), mappings.begin(),
                           mappings.begin() + retained);
    state->snapshot.mapping_count = retained;
    total_mappings_ += retained;
    mapping_high_water_ = std::max(mapping_high_water_, total_mappings_);
    state->snapshot.mapping_overflow = mappings.size() > retained;
    const bool exact = complete && mappings.size() <= max_mappings_per_task_ &&
                       mappings.size() <= available;
    state->snapshot.confidence = exact ? Confidence::Observed
                                       : Confidence::Uncertain;
    update_classification(*state);
    if (exact) {
        last_reconciliation_ = "complete";
    } else {
        last_reconciliation_ = complete ? "mapping-overflow" : "incomplete";
    }
    return exact;
}

bool Model::snapshot(const TaskKey &key, TaskSnapshot &out) const {
    const auto found = tasks_.find(key);
    if (found == tasks_.end()) return false;
    out = found->second.snapshot;
    return true;
}

PruneResult Model::prune(
    size_t maximum, uint64_t observed_ns,
    const std::function<bool(const TaskKey &)> &current) {
    PruneResult result;
    const size_t limit = std::min(maximum, prune_order_.size());
    while (result.checked < limit && !prune_order_.empty()) {
        const TaskKey key = prune_order_.front();
        auto found = tasks_.find(key);
        if (found == tasks_.end()) {
            // The list is maintained with the task map, but keep this path
            // fail-safe if a future mutation forgets to remove its position.
            prune_order_.pop_front();
            ++result.checked;
            continue;
        }
        ++result.checked;
        if (current(key)) {
            prune_order_.splice(prune_order_.end(), prune_order_,
                                found->second.prune_position);
            continue;
        }
        remember_tombstone(key, observed_ns);
        total_mappings_ -= found->second.mappings.size();
        prune_order_.erase(found->second.prune_position);
        tasks_.erase(found);
        ++result.removed;
        ++counters_.pruned_tasks;
    }
    result.candidates = prune_order_.size();
    return result;
}

size_t Model::uncertain_tasks() const {
    size_t total = 0;
    for (const auto &entry : tasks_)
        if (entry.second.snapshot.confidence != Confidence::Observed) ++total;
    return total;
}

size_t Model::classified_tasks(Classification classification) const {
    size_t total = 0;
    for (const auto &entry : tasks_)
        if (entry.second.snapshot.classification == classification) ++total;
    return total;
}

uint64_t Model::classification_observations(Classification classification) const {
    const size_t index = classification_index(classification);
    return index < classification_observations_.size()
        ? classification_observations_[index] : 0;
}

LatencySummary Model::latency_summary() const {
    LatencySummary summary;
    summary.samples = latency_samples_;
    summary.max_us = latency_max_us_;
    if (!latency_samples_) return summary;
    auto percentile = [&](uint64_t numerator) {
        const uint64_t wanted = (latency_samples_ * numerator + 99) / 100;
        uint64_t seen = 0;
        for (size_t index = 0; index < latency_buckets_.size(); ++index) {
            seen += latency_buckets_[index];
            if (seen >= wanted) return latency_bucket_upper(index);
        }
        return latency_max_us_;
    };
    summary.p50_us = percentile(50);
    summary.p95_us = percentile(95);
    summary.p99_us = percentile(99);
    return summary;
}

const char *Model::kind_name(EventKind kind) {
    switch (kind) {
    case EventKind::Exec: return "exec";
    case EventKind::Exit: return "exit";
    case EventKind::Mmap: return "mmap-exec";
    case EventKind::Mprotect: return "mprotect-exec";
    case EventKind::Munmap: return "munmap";
    case EventKind::Ptrace: return "ptrace";
    case EventKind::ProcessVmWrite: return "process-vm-write";
    }
    return "invalid";
}

const char *Model::mapping_name(MappingKind kind) {
    switch (kind) {
    case MappingKind::None: return "none";
    case MappingKind::File: return "file";
    case MappingKind::Anonymous: return "anonymous";
    case MappingKind::Memfd: return "memfd";
    case MappingKind::Deleted: return "deleted";
    case MappingKind::Kernel: return "kernel";
    case MappingKind::Unresolved: return "unresolved";
    }
    return "unresolved";
}

const char *Model::confidence_name(Confidence confidence) {
    switch (confidence) {
    case Confidence::Observed: return "observed";
    case Confidence::Uncertain: return "uncertain";
    case Confidence::Unsupported: return "unsupported";
    }
    return "uncertain";
}

const char *Model::classification_name(Classification classification) {
    switch (classification) {
    case Classification::StableVerified: return "stable-verified";
    case Classification::ChangedCode: return "changed-code";
    case Classification::WritableExecutable: return "writable-executable";
    case Classification::MemfdExecutable: return "memfd-executable";
    case Classification::DeletedExecutable: return "deleted-executable";
    case Classification::ApprovedPlugin: return "approved-plugin";
    case Classification::JitActivity: return "jit-activity";
    case Classification::Unsupported: return "unsupported";
    case Classification::Unresolved: return "unresolved";
    case Classification::Uncertain: return "uncertain";
    case Classification::Count: break;
    }
    return "uncertain";
}

const char *Model::classification_explanation(Classification classification) {
    switch (classification) {
    case Classification::StableVerified:
        return "all executable file mappings were descriptor-bound to observed device and inode identities";
    case Classification::ChangedCode:
        return "an external ptrace or process-vm-write mutation was observed in this exec lifetime";
    case Classification::WritableExecutable:
        return "an executable mapping was simultaneously writable";
    case Classification::MemfdExecutable:
        return "executable code was backed by an anonymous memfd object";
    case Classification::DeletedExecutable:
        return "an executable file mapping no longer had a live pathname";
    case Classification::ApprovedPlugin:
        return "a verified executable mapping matched the administrator plugin identity set";
    case Classification::JitActivity:
        return "anonymous executable memory consistent with JIT activity was observed";
    case Classification::Unsupported:
        return "the required kernel or resolution mechanism was unavailable";
    case Classification::Unresolved:
        return "the executable mapping identity could not be resolved";
    case Classification::Uncertain:
        return "evidence was incomplete, conflicting, reordered, overflowing, or lost";
    case Classification::Count: break;
    }
    return "uncertain provenance";
}

} // namespace sentinel_provenance
