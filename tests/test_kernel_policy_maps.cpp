#include "kernel_policy_maps.hpp"
#include "policy_generation.hpp"

#include <cassert>
#include <iostream>
#include <map>
#include <memory>
#include <set>

using sentinel_kernel_policy::Backend;
using sentinel_kernel_policy::FreezeResult;
using sentinel_kernel_policy::Manager;
using sentinel_kernel_policy::OpenResult;
using sentinel_kernel_policy::Snapshot;

namespace {

Snapshot snapshot(uint64_t generation, const std::string &label,
                  std::initializer_list<uint32_t> marks) {
    Snapshot result;
    result.generation = generation;
    result.rules_digest = sentinel_policy_generation::digest("rules-" + label);
    result.marks_digest = sentinel_policy_generation::digest("marks-" + label);
    result.marks.assign(marks.begin(), marks.end());
    return result;
}

class MemoryBackend final : public Backend {
public:
    OpenResult open_active(Snapshot &snapshot, std::string &error) override {
        if (fail == "open") { error = "injected open failure"; return OpenResult::Error; }
        if (unsupported) { error = "injected unsupported backend"; return OpenResult::Unsupported; }
        if (stale_outer) {
            error = "injected stale outer reference";
            return OpenResult::Missing;
        }
        if (!have_active) return OpenResult::Missing;
        snapshot = active;
        return OpenResult::Found;
    }

    int allocate(const Snapshot &, std::string &error) override {
        if (fail == "allocation") { error = "injected allocation failure"; return -1; }
        const int handle = next_handle++;
        maps.emplace(handle, Snapshot{});
        return handle;
    }

    bool populate(int handle, const Snapshot &requested,
                  std::string &error) override {
        maps[handle] = requested;
        if (fail == "population") {
            if (!maps[handle].marks.empty()) maps[handle].marks.pop_back();
            error = "injected population failure";
            return false;
        }
        return true;
    }

    bool validate(int handle, const Snapshot &requested,
                  std::string &error) override {
        if (fail == "validation") { error = "injected validation failure"; return false; }
        if (!same(maps[handle], requested)) {
            error = "incomplete replacement map";
            return false;
        }
        return true;
    }

    FreezeResult freeze(int handle, std::string &error) override {
        if (fail == "freeze") { error = "injected freeze failure"; return FreezeResult::Error; }
        if (fail == "freeze-unsupported") {
            error = "injected freeze unsupported";
            return FreezeResult::Unsupported;
        }
        frozen.insert(handle);
        return FreezeResult::Frozen;
    }

    bool pin(int handle, const Snapshot &requested,
             std::string &error) override {
        if (fail == "pin") { error = "injected pin failure"; return false; }
        assert(frozen.count(handle));
        pins[requested.generation] = maps[handle];
        return true;
    }

    bool switch_active(int handle, const Snapshot &requested,
                       std::string &error) override {
        if (fail == "switch" || fail == "switch-unpin") {
            error = "injected switch failure";
            return false;
        }
        assert(frozen.count(handle));
        active = maps[handle];
        assert(same(active, requested));
        have_active = true;
        ++switches;
        return true;
    }

    bool unpin(uint64_t generation, std::string &error) override {
        if (fail == "unpin" || fail == "switch-unpin") {
            error = "injected unpin failure";
            return false;
        }
        pins.erase(generation);
        return true;
    }

    bool cleanup(uint64_t active_generation, uint64_t previous_generation,
                 std::string &error) override {
        if (fail == "cleanup") { error = "injected cleanup failure"; return false; }
        if (previous_generation == 0) {
            for (const auto &entry : pins)
                if (entry.first < active_generation)
                    previous_generation = entry.first;
        }
        std::vector<uint64_t> stale;
        for (const auto &entry : pins)
            if (entry.first != active_generation &&
                entry.first != previous_generation)
                stale.push_back(entry.first);
        for (uint64_t generation : stale) {
            if (!unpin(generation, error)) return false;
        }
        return true;
    }

    void close_handle(int handle) override {
        closed.insert(handle);
        maps.erase(handle);
        frozen.erase(handle);
    }

    static bool same(const Snapshot &a, const Snapshot &b) {
        return a.generation == b.generation &&
               a.rules_digest == b.rules_digest &&
               a.marks_digest == b.marks_digest && a.marks == b.marks;
    }

    std::string fail;
    bool unsupported = false;
    bool stale_outer = false;
    bool have_active = false;
    Snapshot active;
    std::map<uint64_t, Snapshot> pins;
    std::map<int, Snapshot> maps;
    std::set<int> frozen;
    std::set<int> closed;
    int switches = 0;
    int next_handle = 10;
};

void test_snapshot_parser() {
    const std::string registry =
        "# sentinel append-only mark registry v1\n"
        "next 8\n"
        "mark 0x53000007 L3Vzci9iaW4vYQ==\n"
        "retired 0x53000006\n"
        "mark 0x53000002 L3Vzci9iaW4vYg==\n";
    Snapshot parsed;
    std::string error;
    const std::string rules = sentinel_policy_generation::digest("rules");
    const std::string marks = sentinel_policy_generation::digest(registry);
    assert(sentinel_kernel_policy::make_snapshot(
        9, rules, marks, registry, parsed, error));
    assert(parsed.generation == 9);
    assert((parsed.marks == std::vector<uint32_t>{0x53000002, 0x53000007}));
    assert(!sentinel_kernel_policy::make_snapshot(
        0, rules, marks, registry, parsed, error));
    const std::string duplicate =
        registry + "mark 0x53000007 L2R1cGU=\n";
    assert(!sentinel_kernel_policy::make_snapshot(
        9, rules, sentinel_policy_generation::digest(duplicate),
        duplicate, parsed, error));
    assert(!sentinel_kernel_policy::make_snapshot(
        9, rules, marks,
        "# sentinel append-only mark registry v1\nnext 2\n"
        "mark 0x52000001 L2JhZA==\n", parsed, error));
}

void test_atomic_publication_and_restart() {
    auto backend = std::make_unique<MemoryBackend>();
    MemoryBackend *memory = backend.get();
    Manager manager(std::move(backend));
    std::string error;
    const Snapshot one = snapshot(1, "one", {0x53000001, 0x53000002});
    assert(manager.reconcile(one, error));
    assert(memory->have_active && MemoryBackend::same(memory->active, one));
    assert(memory->pins.count(1) && memory->switches == 1);

    // Reopening an already complete generation is a no-op, not an entry-wise
    // mutation or another outer-map switch.
    assert(manager.reconcile(one, error));
    assert(memory->switches == 1);

    const Snapshot two = snapshot(2, "two", {0x53000001, 0x53000003});
    assert(manager.reconcile(two, error));
    assert(MemoryBackend::same(memory->active, two));
    assert(memory->pins.count(1) && memory->pins.count(2));
    assert(manager.state().previous_generation == 1);

    // A restarted manager discovers the complete active map rather than
    // republishing it or reviving a lower historical generation.
    auto reopened_backend = std::make_unique<MemoryBackend>();
    MemoryBackend *reopened = reopened_backend.get();
    reopened->have_active = true;
    reopened->active = two;
    reopened->pins[1] = one;
    reopened->pins[2] = two;
    Manager restarted(std::move(reopened_backend));
    assert(restarted.reconcile(two, error));
    assert(reopened->switches == 0);
    assert(MemoryBackend::same(reopened->active, two));
    assert(reopened->pins.count(1) && reopened->pins.count(2));
}

void test_every_pre_switch_failure_retains_old_generation() {
    const std::vector<std::string> stages = {
        "allocation", "population", "validation", "freeze",
        "freeze-unsupported", "pin", "switch", "switch-unpin"};
    for (const std::string &stage : stages) {
        auto backend = std::make_unique<MemoryBackend>();
        MemoryBackend *memory = backend.get();
        Manager manager(std::move(backend));
        std::string error;
        const Snapshot old = snapshot(10, "old", {0x53000001, 0x53000002});
        const Snapshot replacement = snapshot(
            11, "replacement", {0x53000003, 0x53000004, 0x53000005});
        assert(manager.reconcile(old, error));
        memory->fail = stage;
        assert(!manager.reconcile(replacement, error));
        assert(MemoryBackend::same(memory->active, old));
        assert(manager.state().active_generation == old.generation);
        assert(manager.state().status ==
               sentinel_kernel_policy::Status::PreviousRetained);
    }
}

void test_post_switch_cleanup_failure_exposes_new_complete_generation() {
    auto backend = std::make_unique<MemoryBackend>();
    MemoryBackend *memory = backend.get();
    Manager manager(std::move(backend));
    std::string error;
    const Snapshot old = snapshot(20, "old", {0x53000009});
    const Snapshot replacement = snapshot(
        21, "new", {0x53000009, 0x5300000a});
    assert(manager.reconcile(old, error));
    memory->fail = "cleanup";
    assert(!manager.reconcile(replacement, error));
    assert(MemoryBackend::same(memory->active, replacement));
    assert(manager.state().active_generation == replacement.generation);
    assert(manager.state().status == sentinel_kernel_policy::Status::Degraded);
    assert(memory->pins.count(old.generation));
    assert(memory->pins.count(replacement.generation));
}

void test_unpin_failure_is_post_switch_degradation() {
    auto backend = std::make_unique<MemoryBackend>();
    MemoryBackend *memory = backend.get();
    Manager manager(std::move(backend));
    std::string error;
    assert(manager.reconcile(snapshot(40, "forty", {0x53000001}), error));
    assert(manager.reconcile(snapshot(41, "forty-one", {0x53000002}), error));
    memory->fail = "unpin";
    const Snapshot current = snapshot(42, "forty-two", {0x53000003});
    assert(!manager.reconcile(current, error));
    assert(MemoryBackend::same(memory->active, current));
    assert(manager.state().status == sentinel_kernel_policy::Status::Degraded);
    assert(memory->pins.count(40));
}

void test_delayed_generation_and_numeric_equality_cannot_revive_history() {
    auto backend = std::make_unique<MemoryBackend>();
    MemoryBackend *memory = backend.get();
    Manager manager(std::move(backend));
    std::string error;
    const Snapshot current = snapshot(31, "current", {0x53000044});
    assert(manager.reconcile(current, error));
    const int switches = memory->switches;

    // The same numeric mark under an older generation and different manifest
    // cannot become current through a delayed worker completion.
    const Snapshot historical = snapshot(30, "historical", {0x53000044});
    assert(!manager.reconcile(historical, error));
    assert(MemoryBackend::same(memory->active, current));
    assert(memory->switches == switches);
}

void test_stale_outer_and_same_number_mismatch() {
    auto backend = std::make_unique<MemoryBackend>();
    MemoryBackend *memory = backend.get();
    memory->have_active = true;
    memory->active = snapshot(50, "stale", {0x53000001});
    memory->stale_outer = true;
    Manager manager(std::move(backend));
    std::string error;
    const Snapshot repaired = snapshot(51, "repaired", {0x53000002});
    assert(manager.reconcile(repaired, error));
    assert(MemoryBackend::same(memory->active, repaired));
    memory->stale_outer = false;

    const int switches = memory->switches;
    const Snapshot conflicting = snapshot(51, "different-bytes", {0x53000002});
    assert(!manager.reconcile(conflicting, error));
    assert(MemoryBackend::same(memory->active, repaired));
    assert(memory->switches == switches);
}

void test_unsupported_first_activation_is_explicit() {
    auto backend = std::make_unique<MemoryBackend>();
    MemoryBackend *memory = backend.get();
    memory->unsupported = true;
    Manager manager(std::move(backend));
    std::string error;
    assert(!manager.reconcile(snapshot(1, "unsupported", {}), error));
    assert(manager.state().active_generation == 0);
    assert(manager.state().status == sentinel_kernel_policy::Status::Unsupported);
}

} // namespace

int main() {
    test_snapshot_parser();
    test_atomic_publication_and_restart();
    test_every_pre_switch_failure_retains_old_generation();
    test_post_switch_cleanup_failure_exposes_new_complete_generation();
    test_unpin_failure_is_post_switch_degradation();
    test_delayed_generation_and_numeric_equality_cannot_revive_history();
    test_stale_outer_and_same_number_mismatch();
    test_unsupported_first_activation_is_explicit();
    std::cout << "sentinel immutable kernel policy map tests passed\n";
    return 0;
}
