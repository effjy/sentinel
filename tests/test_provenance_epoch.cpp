#include "provenance_epoch.hpp"

#include <cassert>
#include <cstdio>
#include <vector>

using namespace sentinel_provenance;

static ResolvedEvent event(EventKind kind, uint32_t tgid, uint64_t start,
                           uint64_t token, uint64_t time) {
    ResolvedEvent resolved;
    resolved.event.kind = static_cast<uint16_t>(kind);
    resolved.event.tgid = tgid;
    resolved.event.pid = tgid;
    resolved.event.uid = 1000;
    resolved.event.observed_ns = time;
    resolved.event.exec_token = token;
    resolved.subject_tgid = tgid;
    resolved.proc_starttime = start;
    resolved.current_exec_token = token;
    resolved.consumed_ns = time + 1000;
    resolved.process_alive = true;
    resolved.mapping.kind = MappingKind::File;
    resolved.mapping.device = 7;
    resolved.mapping.inode = 9;
    return resolved;
}

static ResolvedEvent mapping_event(EventKind kind, uint32_t tgid,
                                   uint64_t address, uint64_t time,
                                   MappingKind mapping_kind,
                                   bool writable = false,
                                   bool verified = false,
                                   bool approved = false) {
    auto resolved = event(kind, tgid, tgid, tgid, time);
    resolved.event.address = address;
    resolved.event.length = 4096;
    resolved.mapping.kind = mapping_kind;
    resolved.mapping.executable = true;
    resolved.mapping.writable = writable;
    resolved.mapping.verified = verified;
    resolved.mapping.administrator_approved = approved;
    return resolved;
}

static void test_lifecycle_duplicates_and_reordering() {
    Model model(4, 2);
    auto exec = event(EventKind::Exec, 10, 100, 1000, 10);
    assert(model.ingest(exec));
    TaskSnapshot snapshot;
    assert(model.snapshot({10, 100, 1000}, snapshot));
    assert(snapshot.code_epoch == 1);
    assert(snapshot.confidence == Confidence::Observed);
    assert(!model.ingest(exec));
    assert(model.counters().duplicates == 1);

    auto mapping = event(EventKind::Mmap, 10, 100, 1000, 20);
    mapping.event.address = 0x1000;
    mapping.event.length = 4096;
    mapping.event.flags = 5;
    assert(model.ingest(mapping));
    assert(model.snapshot({10, 100, 1000}, snapshot));
    assert(snapshot.code_epoch == 2 && snapshot.mapping_count == 1);

    auto old = event(EventKind::Mprotect, 10, 100, 1000, 15);
    assert(!model.ingest(old));
    assert(model.counters().reordered == 1);
    assert(model.snapshot({10, 100, 1000}, snapshot));
    assert(snapshot.code_epoch == 2);
    assert(snapshot.confidence == Confidence::Uncertain);
}

static void test_exit_pid_reuse_and_delayed_events() {
    Model model;
    assert(model.ingest(event(EventKind::Exec, 20, 200, 2000, 10)));
    assert(model.ingest(event(EventKind::Exit, 20, 200, 2000, 30)));
    TaskSnapshot snapshot;
    assert(!model.snapshot({20, 200, 2000}, snapshot));
    assert(!model.ingest(event(EventKind::Mmap, 20, 200, 2000, 25)));
    assert(model.counters().post_exit == 1);
    assert(model.ingest(event(EventKind::Exec, 20, 300, 3000, 40)));
    assert(model.snapshot({20, 300, 3000}, snapshot));
    assert(!model.snapshot({20, 200, 2000}, snapshot));
}

static void test_loss_bounds_and_reconciliation() {
    Model model(2, 1);
    assert(model.ingest(event(EventKind::Exec, 1, 1, 1, 1)));
    assert(model.ingest(event(EventKind::Exec, 2, 2, 2, 2)));
    model.report_dropped(3);
    assert(model.counters().dropped == 3);
    assert(model.uncertain_tasks() == 2);

    std::vector<MappingObservation> mappings(1);
    mappings[0].address = 0x1000;
    mappings[0].length = 4096;
    mappings[0].identity.kind = MappingKind::File;
    assert(model.reconcile({1, 1, 1}, mappings, true, 4));
    TaskSnapshot snapshot;
    assert(model.snapshot({1, 1, 1}, snapshot));
    assert(snapshot.confidence == Confidence::Observed);

    auto extra = event(EventKind::Mmap, 1, 1, 1, 5);
    extra.event.address = 0x2000;
    extra.event.length = 4096;
    extra.mapping.kind = MappingKind::Anonymous;
    assert(model.ingest(extra));
    assert(model.snapshot({1, 1, 1}, snapshot));
    assert(snapshot.mapping_overflow);
    assert(snapshot.confidence == Confidence::Uncertain);

    assert(model.ingest(event(EventKind::Exec, 3, 3, 3, 6)));
    assert(model.live_tasks() == 2);
    assert(model.counters().evicted_tasks == 1);
    assert(model.high_water() == 2);
}

static void test_exec_token_and_unsupported_fail_uncertain() {
    Model model;
    auto mismatch = event(EventKind::Mmap, 4, 4, 4, 1);
    mismatch.current_exec_token = 5;
    assert(!model.ingest(mismatch));
    assert(model.counters().invalid == 1);

    auto unsupported = event(EventKind::Mmap, 5, 5, 5, 2);
    unsupported.resolution_supported = false;
    assert(!model.ingest(unsupported));
    TaskSnapshot snapshot;
    assert(model.snapshot({5, 5, 5}, snapshot));
    assert(snapshot.confidence == Confidence::Unsupported);
}

static void test_global_mapping_bound_is_explicit() {
    Model model(4, 64, 1);
    auto first = event(EventKind::Mmap, 31, 31, 31, 1);
    first.event.address = 0x1000;
    first.event.length = 4096;
    assert(model.ingest(first));
    assert(model.live_mappings() == 1 && model.mapping_high_water() == 1);
    auto second = event(EventKind::Mmap, 32, 32, 32, 2);
    second.event.address = 0x2000;
    second.event.length = 4096;
    assert(model.ingest(second));
    TaskSnapshot snapshot;
    assert(model.snapshot({32, 32, 32}, snapshot));
    assert(snapshot.mapping_overflow);
    assert(snapshot.confidence == Confidence::Uncertain);
    assert(model.counters().mapping_overflows == 1);
    assert(model.live_mappings() == 1);
}

static void test_munmap_only_advances_tracked_executable_state() {
    Model model;
    assert(model.ingest(event(EventKind::Exec, 6, 6, 6, 1)));
    auto unrelated = event(EventKind::Munmap, 6, 6, 6, 2);
    unrelated.event.address = 0x9000;
    unrelated.event.length = 4096;
    assert(!model.ingest(unrelated));
    TaskSnapshot snapshot;
    assert(model.snapshot({6, 6, 6}, snapshot));
    assert(snapshot.code_epoch == 1);

    auto mapping = event(EventKind::Mmap, 6, 6, 6, 3);
    mapping.event.address = 0x1000;
    mapping.event.length = 4096;
    assert(model.ingest(mapping));
    auto removal = event(EventKind::Munmap, 6, 6, 6, 4);
    removal.event.address = 0x1000;
    removal.event.length = 4096;
    assert(model.ingest(removal));
    assert(model.snapshot({6, 6, 6}, snapshot));
    assert(snapshot.code_epoch == 3);
    assert(snapshot.mapping_count == 0);
}

static void test_bounded_identity_safe_lifecycle_pruning() {
    Model model(8, 4);
    assert(model.ingest(event(EventKind::Mmap, 1, 10, 100, 10)));
    assert(model.ingest(event(EventKind::Mmap, 2, 20, 200, 20)));
    assert(model.ingest(event(EventKind::Mmap, 3, 30, 300, 30)));

    const PruneResult first = model.prune(1, 40,
        [](const TaskKey &key) { return key.tgid == 1; });
    assert(first.checked == 1 && first.removed == 0);
    assert(first.candidates == 3 && model.live_tasks() == 3);

    const PruneResult second = model.prune(1, 41,
        [](const TaskKey &) { return false; });
    assert(second.checked == 1 && second.removed == 1);
    assert(second.candidates == 2 && model.live_tasks() == 2);
    TaskSnapshot snapshot;
    assert(!model.snapshot({2, 20, 200}, snapshot));

    // The prune tombstone rejects a delayed event from the retired lifetime.
    assert(!model.ingest(event(EventKind::Mmap, 2, 20, 200, 20)));
    assert(model.counters().post_exit == 1);

    // PID reuse with a different start time and exec token is independent.
    assert(model.ingest(event(EventKind::Mmap, 2, 21, 201, 42)));
    assert(model.snapshot({2, 21, 201}, snapshot));
    const PruneResult zero = model.prune(0, 43,
        [](const TaskKey &) { return false; });
    assert(zero.checked == 0 && zero.removed == 0);
    assert(model.snapshot({2, 21, 201}, snapshot));
    assert(model.counters().pruned_tasks == 1);
}

static void test_audit_only_classification_vocabulary() {
    TaskSnapshot snapshot;

    Model stable;
    assert(stable.ingest(mapping_event(EventKind::Mmap, 40, 0x1000, 10,
                                       MappingKind::File, false, true)));
    assert(stable.snapshot({40, 40, 40}, snapshot));
    assert(snapshot.classification == Classification::StableVerified);

    Model approved;
    assert(approved.ingest(mapping_event(EventKind::Mmap, 41, 0x1000, 10,
                                         MappingKind::File, false, true, true)));
    assert(approved.snapshot({41, 41, 41}, snapshot));
    assert(snapshot.classification == Classification::ApprovedPlugin);

    Model kernel_plus_file;
    assert(kernel_plus_file.ingest(mapping_event(
        EventKind::Mmap, 49, 0x1000, 10, MappingKind::Kernel)));
    assert(kernel_plus_file.ingest(mapping_event(
        EventKind::Mmap, 49, 0x2000, 11, MappingKind::File, false, true)));
    assert(kernel_plus_file.snapshot({49, 49, 49}, snapshot));
    assert(snapshot.classification == Classification::StableVerified);

    Model kernel_only;
    assert(kernel_only.ingest(mapping_event(
        EventKind::Mmap, 50, 0x1000, 10, MappingKind::Kernel)));
    assert(kernel_only.snapshot({50, 50, 50}, snapshot));
    assert(snapshot.classification == Classification::Uncertain);

    Model jit;
    assert(jit.ingest(mapping_event(EventKind::Mprotect, 42, 0x1000, 10,
                                    MappingKind::Anonymous)));
    assert(jit.snapshot({42, 42, 42}, snapshot));
    assert(snapshot.classification == Classification::JitActivity);

    Model memfd;
    assert(memfd.ingest(mapping_event(EventKind::Mmap, 43, 0x1000, 10,
                                      MappingKind::Memfd)));
    assert(memfd.snapshot({43, 43, 43}, snapshot));
    assert(snapshot.classification == Classification::MemfdExecutable);

    Model deleted;
    assert(deleted.ingest(mapping_event(EventKind::Mmap, 44, 0x1000, 10,
                                        MappingKind::Deleted)));
    assert(deleted.snapshot({44, 44, 44}, snapshot));
    assert(snapshot.classification == Classification::DeletedExecutable);

    Model writable;
    assert(writable.ingest(mapping_event(EventKind::Mprotect, 45, 0x1000, 10,
                                         MappingKind::Anonymous, true)));
    assert(writable.snapshot({45, 45, 45}, snapshot));
    assert(snapshot.classification == Classification::WritableExecutable);

    Model changed;
    assert(changed.ingest(mapping_event(EventKind::Mmap, 46, 0x1000, 10,
                                        MappingKind::File, false, true)));
    assert(changed.ingest(event(EventKind::ProcessVmWrite, 46, 46, 46, 11)));
    assert(changed.snapshot({46, 46, 46}, snapshot));
    assert(snapshot.classification == Classification::ChangedCode);
    // External mutation is sticky until a new exec lifetime.
    assert(changed.ingest(mapping_event(EventKind::Mmap, 46, 0x2000, 12,
                                        MappingKind::File, false, true)));
    assert(changed.snapshot({46, 46, 46}, snapshot));
    assert(snapshot.classification == Classification::ChangedCode);

    Model unresolved;
    auto missing = mapping_event(EventKind::Mmap, 47, 0x1000, 10,
                                 MappingKind::Unresolved);
    assert(unresolved.ingest(missing));
    assert(unresolved.snapshot({47, 47, 47}, snapshot));
    assert(snapshot.classification == Classification::Unresolved);

    Model unsupported;
    auto absent = mapping_event(EventKind::Mmap, 48, 0x1000, 10,
                                MappingKind::Unresolved);
    absent.resolution_supported = false;
    assert(!unsupported.ingest(absent));
    assert(unsupported.snapshot({48, 48, 48}, snapshot));
    assert(snapshot.classification == Classification::Unsupported);

    assert(std::string(Model::classification_name(
               Classification::StableVerified)) == "stable-verified");
    assert(std::string(Model::mapping_name(MappingKind::Kernel)) == "kernel");
    assert(std::string(Model::classification_explanation(
               Classification::Uncertain)).find("incomplete") !=
           std::string::npos);
    assert(stable.classification_observations(
               Classification::StableVerified) == 1);
    assert(stable.classified_tasks(Classification::StableVerified) == 1);
}

static void test_bounded_latency_measurement() {
    Model model;
    auto fast = event(EventKind::Exec, 51, 51, 51, 1000000);
    fast.consumed_ns = fast.event.observed_ns;
    assert(model.ingest(fast));
    auto medium = event(EventKind::Mmap, 51, 51, 51, 2000000);
    medium.event.address = 0x1000;
    medium.event.length = 4096;
    medium.mapping.verified = true;
    medium.consumed_ns = medium.event.observed_ns + 3000;
    assert(model.ingest(medium));
    auto slow = event(EventKind::Mmap, 51, 51, 51, 3000000);
    slow.event.address = 0x2000;
    slow.event.length = 4096;
    slow.mapping.verified = true;
    slow.consumed_ns = slow.event.observed_ns + 9000;
    assert(model.ingest(slow));
    const LatencySummary latency = model.latency_summary();
    assert(latency.samples == 3);
    assert(latency.p50_us == 4);
    assert(latency.p95_us == 16 && latency.p99_us == 16);
    assert(latency.max_us == 9);
}

int main() {
    test_lifecycle_duplicates_and_reordering();
    test_exit_pid_reuse_and_delayed_events();
    test_loss_bounds_and_reconciliation();
    test_exec_token_and_unsupported_fail_uncertain();
    test_global_mapping_bound_is_explicit();
    test_munmap_only_advances_tracked_executable_state();
    test_bounded_identity_safe_lifecycle_pruning();
    test_audit_only_classification_vocabulary();
    test_bounded_latency_measurement();
    puts("sentinel provenance epoch tests passed");
    return 0;
}
