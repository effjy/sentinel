#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace sentinel_kernel_policy {

constexpr uint32_t MAP_SCHEMA_VERSION = 1;
constexpr uint32_t METADATA_KEY = 0;
constexpr uint32_t VALUE_METADATA = 1u << 0;
constexpr uint32_t VALUE_REGISTERED_MARK = 1u << 1;
constexpr uint32_t MAX_ACTIVE_MARKS = 1u << 20;

struct Snapshot {
    uint64_t generation = 0;
    std::string rules_digest;
    std::string marks_digest;
    std::vector<uint32_t> marks;
};

// Parse one already-manifest-verified 1.9.6 mark registry into the bounded,
// sorted set represented by an immutable kernel generation.
bool make_snapshot(uint64_t generation, const std::string &rules_digest,
                   const std::string &marks_digest,
                   const std::string &marks_contents, Snapshot &snapshot,
                   std::string &error);

enum class OpenResult { Missing, Found, Unsupported, Error };
enum class FreezeResult { Frozen, Unsupported, Error };

// The manager owns the publication state machine; this narrow interface keeps
// failure ordering testable without requiring BPF privilege in unit tests.
class Backend {
public:
    virtual ~Backend() = default;
    virtual OpenResult open_active(Snapshot &snapshot,
                                   std::string &error) = 0;
    virtual int allocate(const Snapshot &snapshot, std::string &error) = 0;
    virtual bool populate(int handle, const Snapshot &snapshot,
                          std::string &error) = 0;
    virtual bool validate(int handle, const Snapshot &snapshot,
                          std::string &error) = 0;
    virtual FreezeResult freeze(int handle, std::string &error) = 0;
    virtual bool pin(int handle, const Snapshot &snapshot,
                     std::string &error) = 0;
    virtual bool switch_active(int handle, const Snapshot &snapshot,
                               std::string &error) = 0;
    virtual bool unpin(uint64_t generation, std::string &error) = 0;
    virtual bool cleanup(uint64_t active_generation,
                         uint64_t previous_generation,
                         std::string &error) = 0;
    virtual void close_handle(int handle) = 0;
};

enum class Status { Disabled, Unsupported, Ready, PreviousRetained, Degraded };

struct State {
    Status status = Status::Disabled;
    uint64_t requested_generation = 0;
    uint64_t active_generation = 0;
    uint64_t previous_generation = 0;
    size_t active_entries = 0;
    bool frozen = false;
    std::string detail = "not-initialized";
};

const char *status_name(Status status);

class Manager {
public:
    explicit Manager(std::unique_ptr<Backend> backend);
    Manager(const Manager &) = delete;
    Manager &operator=(const Manager &) = delete;

    // A false result is an explicit mirror downgrade, never permission to
    // mutate the previous generation. nftables/NFQUEUE remains authoritative.
    bool reconcile(const Snapshot &requested, std::string &error);
    State state() const;
    bool enabled() const;
    void disable(const std::string &reason);

private:
    std::unique_ptr<Backend> backend_;
    mutable std::mutex mutex_;
    State state_;
};

std::unique_ptr<Backend> make_linux_backend(
    const std::string &pin_directory = "/sys/fs/bpf/sentinel/policy");

// Read-only helper used by `sentinel-daemon --diagnostics`. It does not create,
// pin, freeze, switch, or remove any kernel object.
OpenResult inspect_linux_active(Snapshot &snapshot, std::string &error,
    const std::string &pin_directory = "/sys/fs/bpf/sentinel/policy");

} // namespace sentinel_kernel_policy
