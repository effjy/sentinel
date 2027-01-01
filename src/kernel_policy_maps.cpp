#include "kernel_policy_maps.hpp"

#include "policy_generation.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <set>
#include <sstream>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace sentinel_kernel_policy {
namespace {

struct MapValue {
    uint64_t generation;
    uint32_t schema;
    uint32_t flags;
    uint32_t entry_count;
    uint32_t reserved;
    uint8_t rules_digest[32];
    uint8_t marks_digest[32];
};

static_assert(sizeof(MapValue) == 88, "kernel policy value ABI drift");

int bpf_call(enum bpf_cmd command, union bpf_attr *attributes) {
    return static_cast<int>(syscall(SYS_bpf, command, attributes,
                                    sizeof(*attributes)));
}

bool decode_digest(const std::string &text, uint8_t output[32]) {
    if (!sentinel_policy_generation::lower_sha256(text)) return false;
    auto nibble = [](char ch) -> uint8_t {
        return ch <= '9' ? static_cast<uint8_t>(ch - '0')
                         : static_cast<uint8_t>(ch - 'a' + 10);
    };
    for (size_t i = 0; i < 32; ++i)
        output[i] = static_cast<uint8_t>((nibble(text[i * 2]) << 4) |
                                         nibble(text[i * 2 + 1]));
    return true;
}

std::string encode_digest(const uint8_t input[32]) {
    static const char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(64);
    for (size_t i = 0; i < 32; ++i) {
        result += hex[input[i] >> 4];
        result += hex[input[i] & 0x0f];
    }
    return result;
}

MapValue metadata_value(const Snapshot &snapshot) {
    MapValue value{};
    value.generation = snapshot.generation;
    value.schema = MAP_SCHEMA_VERSION;
    value.flags = VALUE_METADATA;
    value.entry_count = static_cast<uint32_t>(snapshot.marks.size());
    (void)decode_digest(snapshot.rules_digest, value.rules_digest);
    (void)decode_digest(snapshot.marks_digest, value.marks_digest);
    return value;
}

MapValue mark_value(const Snapshot &snapshot) {
    MapValue value{};
    value.generation = snapshot.generation;
    value.schema = MAP_SCHEMA_VERSION;
    value.flags = VALUE_REGISTERED_MARK;
    return value;
}

bool value_matches_metadata(const MapValue &value, const Snapshot &snapshot) {
    return value.generation == snapshot.generation &&
           value.schema == MAP_SCHEMA_VERSION &&
           value.flags == VALUE_METADATA &&
           value.entry_count == snapshot.marks.size() &&
           encode_digest(value.rules_digest) == snapshot.rules_digest &&
           encode_digest(value.marks_digest) == snapshot.marks_digest;
}

bool value_matches_mark(const MapValue &value, const Snapshot &snapshot) {
    static const uint8_t zero[32] = {};
    return value.generation == snapshot.generation &&
           value.schema == MAP_SCHEMA_VERSION &&
           value.flags == VALUE_REGISTERED_MARK && value.entry_count == 0 &&
           value.reserved == 0 &&
           memcmp(value.rules_digest, zero, sizeof(zero)) == 0 &&
           memcmp(value.marks_digest, zero, sizeof(zero)) == 0;
}

std::string generation_name(uint64_t generation) {
    char name[48];
    snprintf(name, sizeof(name), "generation-%020llu",
             static_cast<unsigned long long>(generation));
    return name;
}

bool parse_generation_name(const char *name, uint64_t &generation) {
    static constexpr char prefix[] = "generation-";
    if (strncmp(name, prefix, sizeof(prefix) - 1) != 0) return false;
    const char *number = name + sizeof(prefix) - 1;
    if (strlen(number) != 20) return false;
    uint64_t parsed = 0;
    if (!sentinel_policy_generation::decimal_u64(number, parsed) || parsed == 0)
        return false;
    generation = parsed;
    return true;
}

bool map_info(int fd, bpf_map_info &info) {
    uint32_t length = sizeof(info);
    union bpf_attr attributes{};
    attributes.info.bpf_fd = fd;
    attributes.info.info_len = length;
    attributes.info.info = reinterpret_cast<uint64_t>(&info);
    return bpf_call(BPF_OBJ_GET_INFO_BY_FD, &attributes) == 0;
}

int object_get(const std::string &path) {
    union bpf_attr attributes{};
    attributes.pathname = reinterpret_cast<uint64_t>(path.c_str());
    return bpf_call(BPF_OBJ_GET, &attributes);
}

int map_fd_by_id(uint32_t id) {
    union bpf_attr attributes{};
    attributes.map_id = id;
    return bpf_call(BPF_MAP_GET_FD_BY_ID, &attributes);
}

bool object_pin(int fd, const std::string &path) {
    union bpf_attr attributes{};
    attributes.pathname = reinterpret_cast<uint64_t>(path.c_str());
    attributes.bpf_fd = fd;
    return bpf_call(BPF_OBJ_PIN, &attributes) == 0;
}

bool lookup_value(int fd, uint32_t key, MapValue &value) {
    union bpf_attr attributes{};
    attributes.map_fd = fd;
    attributes.key = reinterpret_cast<uint64_t>(&key);
    attributes.value = reinterpret_cast<uint64_t>(&value);
    return bpf_call(BPF_MAP_LOOKUP_ELEM, &attributes) == 0;
}

bool read_inner_snapshot(int fd, Snapshot &snapshot, std::string &error) {
    bpf_map_info info{};
    if (!map_info(fd, info) || info.type != BPF_MAP_TYPE_HASH ||
        info.key_size != sizeof(uint32_t) || info.value_size != sizeof(MapValue) ||
        info.max_entries == 0 || info.max_entries > MAX_ACTIVE_MARKS + 1) {
        error = "incompatible active inner policy map";
        return false;
    }
    MapValue metadata{};
    if (!lookup_value(fd, METADATA_KEY, metadata) ||
        metadata.schema != MAP_SCHEMA_VERSION ||
        metadata.flags != VALUE_METADATA || metadata.generation == 0 ||
        metadata.entry_count > MAX_ACTIVE_MARKS ||
        info.max_entries != metadata.entry_count + 1) {
        error = "invalid active kernel policy metadata";
        return false;
    }
    Snapshot found;
    found.generation = metadata.generation;
    found.rules_digest = encode_digest(metadata.rules_digest);
    found.marks_digest = encode_digest(metadata.marks_digest);
    uint32_t current = 0;
    bool first = true;
    for (;;) {
        uint32_t next = 0;
        union bpf_attr attributes{};
        attributes.map_fd = fd;
        // A null key starts at the first hash entry. Starting with key zero is
        // incorrect because zero is the metadata key: hash iteration order is
        // unspecified, so entries that precede metadata could be skipped.
        attributes.key = first ? 0 : reinterpret_cast<uint64_t>(&current);
        attributes.next_key = reinterpret_cast<uint64_t>(&next);
        if (bpf_call(BPF_MAP_GET_NEXT_KEY, &attributes) != 0) {
            if (errno != ENOENT) {
                error = "could not enumerate active kernel policy map";
                return false;
            }
            break;
        }
        first = false;
        current = next;
        if (current == METADATA_KEY) continue;
        MapValue value{};
        if (!lookup_value(fd, current, value) ||
            !value_matches_mark(value, found)) {
            error = "invalid active kernel policy mark entry";
            return false;
        }
        found.marks.push_back(current);
        if (found.marks.size() > metadata.entry_count) {
            error = "active kernel policy map has unexpected entries";
            return false;
        }
    }
    std::sort(found.marks.begin(), found.marks.end());
    if (found.marks.size() != metadata.entry_count ||
        !value_matches_metadata(metadata, found)) {
        error = "incomplete active kernel policy generation";
        return false;
    }
    snapshot = std::move(found);
    return true;
}

OpenResult inspect_active_path(const std::string &active_path,
                               Snapshot &snapshot, std::string &error) {
    const int outer = object_get(active_path);
    if (outer < 0) {
        if (errno == ENOENT) return OpenResult::Missing;
        if (errno == ENOSYS || errno == EOPNOTSUPP || errno == EPERM ||
            errno == EACCES) {
            error = strerror(errno);
            return OpenResult::Unsupported;
        }
        error = std::string("open active kernel policy map: ") + strerror(errno);
        return OpenResult::Error;
    }
    bpf_map_info info{};
    if (!map_info(outer, info) || info.type != BPF_MAP_TYPE_ARRAY_OF_MAPS ||
        info.key_size != sizeof(uint32_t) || info.value_size != sizeof(uint32_t) ||
        info.max_entries != 1) {
        close(outer);
        error = "incompatible active outer policy map";
        return OpenResult::Error;
    }
    uint32_t key = 0;
    uint32_t inner_id = 0;
    union bpf_attr attributes{};
    attributes.map_fd = outer;
    attributes.key = reinterpret_cast<uint64_t>(&key);
    attributes.value = reinterpret_cast<uint64_t>(&inner_id);
    const bool found = bpf_call(BPF_MAP_LOOKUP_ELEM, &attributes) == 0;
    close(outer);
    if (!found) {
        error = "active outer policy map has no generation";
        return OpenResult::Error;
    }
    const int inner = map_fd_by_id(inner_id);
    if (inner < 0) {
        error = std::string("open active inner policy map: ") + strerror(errno);
        return OpenResult::Error;
    }
    const bool valid = read_inner_snapshot(inner, snapshot, error);
    close(inner);
    return valid ? OpenResult::Found : OpenResult::Error;
}

class LinuxBackend final : public Backend {
public:
    explicit LinuxBackend(std::string directory)
        : directory_(std::move(directory)), active_path_(directory_ + "/active") {}
    ~LinuxBackend() override { if (outer_fd_ >= 0) close(outer_fd_); }

    OpenResult open_active(Snapshot &snapshot, std::string &error) override {
        if (!ensure_directory(error)) return classify_error(error);
        if (outer_fd_ >= 0) { close(outer_fd_); outer_fd_ = -1; }
        outer_fd_ = object_get(active_path_);
        if (outer_fd_ < 0) {
            if (errno == ENOENT) return OpenResult::Missing;
            return classify_error(error);
        }
        bpf_map_info info{};
        if (!map_info(outer_fd_, info)) {
            error = std::string("inspect active outer policy map: ") +
                    strerror(errno);
            return OpenResult::Error;
        }
        if (info.type != BPF_MAP_TYPE_ARRAY_OF_MAPS ||
            info.key_size != sizeof(uint32_t) ||
            info.value_size != sizeof(uint32_t) || info.max_entries != 1) {
            close(outer_fd_);
            outer_fd_ = -1;
            error = "incompatible active outer policy map";
            return OpenResult::Missing;
        }
        uint32_t key = 0, inner_id = 0;
        union bpf_attr attributes{};
        attributes.map_fd = outer_fd_;
        attributes.key = reinterpret_cast<uint64_t>(&key);
        attributes.value = reinterpret_cast<uint64_t>(&inner_id);
        if (bpf_call(BPF_MAP_LOOKUP_ELEM, &attributes) != 0) {
            close(outer_fd_);
            outer_fd_ = -1;
            error = "active outer policy map has no generation";
            return OpenResult::Missing;
        }
        const int inner = map_fd_by_id(inner_id);
        if (inner < 0) {
            close(outer_fd_);
            outer_fd_ = -1;
            error = "active outer policy map references a missing generation";
            return OpenResult::Missing;
        }
        const bool valid = read_inner_snapshot(inner, snapshot, error);
        close(inner);
        if (!valid) {
            close(outer_fd_);
            outer_fd_ = -1;
            return OpenResult::Missing;
        }
        return OpenResult::Found;
    }

    int allocate(const Snapshot &snapshot, std::string &error) override {
        union bpf_attr attributes{};
        attributes.map_type = BPF_MAP_TYPE_HASH;
        attributes.key_size = sizeof(uint32_t);
        attributes.value_size = sizeof(MapValue);
        // Hash maps reserve bucket memory from max_entries even with
        // BPF_F_NO_PREALLOC. Size each immutable generation exactly to its
        // complete contents instead of charging the one-million-mark parser
        // safety ceiling to every retained generation.
        attributes.max_entries = static_cast<uint32_t>(snapshot.marks.size()) + 1;
        attributes.map_flags = BPF_F_NO_PREALLOC;
        snprintf(attributes.map_name, sizeof(attributes.map_name), "%s",
                 "sentinel_policy");
        const int fd = bpf_call(BPF_MAP_CREATE, &attributes);
        if (fd < 0) error = std::string("allocate kernel policy map: ") + strerror(errno);
        return fd;
    }

    bool populate(int handle, const Snapshot &snapshot,
                  std::string &error) override {
        const MapValue metadata = metadata_value(snapshot);
        if (!update(handle, METADATA_KEY, metadata, error)) return false;
        const MapValue mark = mark_value(snapshot);
        for (uint32_t key : snapshot.marks)
            if (!update(handle, key, mark, error)) return false;
        return true;
    }

    bool validate(int handle, const Snapshot &snapshot,
                  std::string &error) override {
        Snapshot found;
        return read_inner_snapshot(handle, found, error) &&
               exact_snapshot(found, snapshot, error);
    }

    FreezeResult freeze(int handle, std::string &error) override {
        union bpf_attr attributes{};
        attributes.map_fd = handle;
        if (bpf_call(BPF_MAP_FREEZE, &attributes) == 0)
            return FreezeResult::Frozen;
        if (errno == EINVAL || errno == EOPNOTSUPP || errno == ENOSYS) {
            error = "BPF map freeze is unsupported";
            return FreezeResult::Unsupported;
        }
        error = std::string("freeze kernel policy map: ") + strerror(errno);
        return FreezeResult::Error;
    }

    bool pin(int handle, const Snapshot &snapshot,
             std::string &error) override {
        const std::string final_path = directory_ + "/" +
                                       generation_name(snapshot.generation);
        const int existing = object_get(final_path);
        if (existing >= 0) {
            Snapshot found;
            const bool same = read_inner_snapshot(existing, found, error) &&
                              exact_snapshot(found, snapshot, error);
            close(existing);
            return same;
        }
        if (errno != ENOENT) {
            error = std::string("inspect generation pin: ") + strerror(errno);
            return false;
        }
        // BPF_OBJ_PIN rejects path components containing '.', so keep the
        // unpublished name bpffs-compatible until the atomic rename.
        const std::string temporary = final_path + "-new-" +
                                      std::to_string(getpid());
        (void)unlink(temporary.c_str());
        if (!object_pin(handle, temporary)) {
            error = std::string("pin kernel policy generation: ") + strerror(errno);
            return false;
        }
        if (rename(temporary.c_str(), final_path.c_str()) != 0) {
            const int saved = errno;
            (void)unlink(temporary.c_str());
            error = std::string("publish kernel policy generation pin: ") +
                    strerror(saved);
            return false;
        }
        return true;
    }

    bool switch_active(int handle, const Snapshot &,
                       std::string &error) override {
        if (outer_fd_ < 0) {
            union bpf_attr create{};
            create.map_type = BPF_MAP_TYPE_ARRAY_OF_MAPS;
            create.key_size = sizeof(uint32_t);
            create.value_size = sizeof(uint32_t);
            create.max_entries = 1;
            create.inner_map_fd = static_cast<uint32_t>(handle);
            snprintf(create.map_name, sizeof(create.map_name), "%s",
                     "sentinel_active");
            outer_fd_ = bpf_call(BPF_MAP_CREATE, &create);
            if (outer_fd_ < 0) {
                error = std::string("allocate outer policy map: ") + strerror(errno);
                return false;
            }
            if (!switch_fd(handle, error)) return false;
            const std::string temporary = active_path_ + "-new-" +
                                          std::to_string(getpid());
            (void)unlink(temporary.c_str());
            if (!object_pin(outer_fd_, temporary)) {
                error = std::string("pin active outer policy map: ") + strerror(errno);
                return false;
            }
            if (rename(temporary.c_str(), active_path_.c_str()) != 0) {
                const int saved = errno;
                (void)unlink(temporary.c_str());
                error = std::string("publish active outer policy map: ") +
                        strerror(saved);
                return false;
            }
            return true;
        }
        return switch_fd(handle, error);
    }

    bool unpin(uint64_t generation, std::string &error) override {
        if (generation == 0) return true;
        const std::string path = directory_ + "/" + generation_name(generation);
        if (unlink(path.c_str()) == 0 || errno == ENOENT) return true;
        error = std::string("unpin kernel policy generation: ") + strerror(errno);
        return false;
    }

    bool cleanup(uint64_t active_generation, uint64_t previous_generation,
                 std::string &error) override {
        DIR *directory = opendir(directory_.c_str());
        if (!directory) {
            error = std::string("open kernel policy pin directory: ") + strerror(errno);
            return false;
        }
        std::vector<uint64_t> generations;
        errno = 0;
        while (dirent *entry = readdir(directory)) {
            uint64_t generation = 0;
            if (parse_generation_name(entry->d_name, generation))
                generations.push_back(generation);
        }
        const int read_error = errno;
        closedir(directory);
        if (read_error != 0) {
            error = std::string("enumerate kernel policy pins: ") +
                    strerror(read_error);
            return false;
        }
        std::sort(generations.begin(), generations.end());
        if (previous_generation == 0) {
            // A daemon restart does not retain the in-memory predecessor ID.
            // Recover the newest lower pinned generation as the single
            // rollback-safe predecessor instead of deleting every old pin.
            for (uint64_t generation : generations)
                if (generation < active_generation)
                    previous_generation = generation;
        }
        std::vector<uint64_t> stale;
        for (uint64_t generation : generations)
            if (generation != active_generation &&
                generation != previous_generation)
                stale.push_back(generation);
        // Work is bounded even if an administrator copied many stale pins into
        // the private directory. Later reconciliations continue the cleanup.
        static constexpr size_t MAX_UNPINS_PER_PASS = 32;
        const size_t count = std::min(stale.size(), MAX_UNPINS_PER_PASS);
        for (size_t i = 0; i < count; ++i)
            if (!unpin(stale[i], error)) return false;
        if (stale.size() > count) {
            error = "bounded kernel policy cleanup remains pending";
            return false;
        }
        return true;
    }

    void close_handle(int handle) override { if (handle >= 0) close(handle); }

private:
    bool ensure_directory(std::string &error) {
        const size_t slash = directory_.find_last_of('/');
        const std::string parent = slash == 0 ? "/" : directory_.substr(0, slash);
        if (mkdir(parent.c_str(), 0700) != 0 && errno != EEXIST) {
            error = std::string("create kernel policy parent directory: ") +
                    strerror(errno);
            return false;
        }
        if (mkdir(directory_.c_str(), 0700) != 0 && errno != EEXIST) {
            error = std::string("create kernel policy pin directory: ") +
                    strerror(errno);
            return false;
        }
        struct stat info{};
        if (lstat(directory_.c_str(), &info) != 0 || !S_ISDIR(info.st_mode) ||
            info.st_uid != 0 || (info.st_mode & 077) != 0) {
            error = "unsafe kernel policy pin directory";
            errno = EPERM;
            return false;
        }
        return true;
    }

    OpenResult classify_error(std::string &error) {
        if (errno == ENOSYS || errno == EOPNOTSUPP || errno == EPERM ||
            errno == EACCES || errno == EROFS) {
            error = strerror(errno);
            return OpenResult::Unsupported;
        }
        if (error.empty()) error = strerror(errno ? errno : EIO);
        return OpenResult::Error;
    }

    bool update(int handle, uint32_t key, const MapValue &value,
                std::string &error) {
        union bpf_attr attributes{};
        attributes.map_fd = handle;
        attributes.key = reinterpret_cast<uint64_t>(&key);
        attributes.value = reinterpret_cast<uint64_t>(&value);
        attributes.flags = BPF_NOEXIST;
        if (bpf_call(BPF_MAP_UPDATE_ELEM, &attributes) == 0) return true;
        error = std::string("populate kernel policy map: ") + strerror(errno);
        return false;
    }

    bool switch_fd(int handle, std::string &error) {
        uint32_t key = 0;
        uint32_t inner = static_cast<uint32_t>(handle);
        union bpf_attr attributes{};
        attributes.map_fd = outer_fd_;
        attributes.key = reinterpret_cast<uint64_t>(&key);
        attributes.value = reinterpret_cast<uint64_t>(&inner);
        attributes.flags = BPF_ANY;
        if (bpf_call(BPF_MAP_UPDATE_ELEM, &attributes) == 0) return true;
        error = std::string("switch active kernel policy generation: ") +
                strerror(errno);
        return false;
    }

    static bool exact_snapshot(const Snapshot &left, const Snapshot &right,
                               std::string &error) {
        if (left.generation == right.generation &&
            left.rules_digest == right.rules_digest &&
            left.marks_digest == right.marks_digest &&
            left.marks == right.marks)
            return true;
        error = "kernel policy generation validation mismatch";
        return false;
    }

    std::string directory_;
    std::string active_path_;
    int outer_fd_ = -1;
};

} // namespace

bool make_snapshot(uint64_t generation, const std::string &rules_digest,
                   const std::string &marks_digest,
                   const std::string &marks_contents, Snapshot &snapshot,
                   std::string &error) {
    if (generation == 0 ||
        !sentinel_policy_generation::lower_sha256(rules_digest) ||
        !sentinel_policy_generation::lower_sha256(marks_digest) ||
        sentinel_policy_generation::digest(marks_contents) != marks_digest) {
        error = "invalid policy manifest for kernel map generation";
        return false;
    }
    std::istringstream input(marks_contents);
    std::string line;
    if (!std::getline(input, line) ||
        line != "# sentinel append-only mark registry v1") {
        error = "invalid mark registry header for kernel map generation";
        return false;
    }
    bool have_next = false;
    std::set<uint32_t> marks;
    std::set<uint32_t> all_marks;
    while (std::getline(input, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream fields(line);
        std::string kind, mark_text, encoded, trailing;
        fields >> kind;
        if (kind == "next") {
            uint64_t next = 0;
            if (have_next || !(fields >> mark_text) || (fields >> trailing) ||
                !sentinel_policy_generation::decimal_u64(mark_text, next) ||
                next < 1 || next > 0x1000000ULL) {
                error = "invalid next mark ID in kernel map snapshot";
                return false;
            }
            have_next = true;
            continue;
        }
        if (kind == "retired") {
            if (!(fields >> mark_text) || (fields >> trailing)) {
                error = "invalid retired mark in kernel map snapshot";
                return false;
            }
        } else if (kind == "mark") {
            if (!(fields >> mark_text >> encoded) || (fields >> trailing) ||
                encoded.empty()) {
                error = "invalid registered mark in kernel map snapshot";
                return false;
            }
        } else {
            error = "unknown mark registry record in kernel map snapshot";
            return false;
        }
        char *end = nullptr;
        errno = 0;
        const unsigned long parsed = strtoul(mark_text.c_str(), &end, 0);
        if (errno || !end || *end || parsed > UINT32_MAX ||
            (parsed & 0xff000000UL) != 0x53000000UL ||
            (parsed & 0x00ffffffUL) == 0) {
            error = "out-of-range mark in kernel map snapshot";
            return false;
        }
        const uint32_t value = static_cast<uint32_t>(parsed);
        if (!all_marks.insert(value).second) {
            error = "duplicate mark in kernel map snapshot";
            return false;
        }
        if (kind == "mark") marks.insert(value);
        if (marks.size() > MAX_ACTIVE_MARKS) {
            error = "active mark count exceeds immutable kernel map bound";
            return false;
        }
    }
    if (!have_next) {
        error = "mark registry lacks next ID for kernel map snapshot";
        return false;
    }
    snapshot = {};
    snapshot.generation = generation;
    snapshot.rules_digest = rules_digest;
    snapshot.marks_digest = marks_digest;
    snapshot.marks.assign(marks.begin(), marks.end());
    return true;
}

const char *status_name(Status status) {
    switch (status) {
    case Status::Disabled: return "disabled";
    case Status::Unsupported: return "unsupported";
    case Status::Ready: return "ready";
    case Status::PreviousRetained: return "previous-retained";
    case Status::Degraded: return "degraded";
    }
    return "unknown";
}

Manager::Manager(std::unique_ptr<Backend> backend) : backend_(std::move(backend)) {}

bool Manager::reconcile(const Snapshot &requested, std::string &error) {
    std::lock_guard<std::mutex> lock(mutex_);
    state_.requested_generation = requested.generation;
    error.clear();
    if (!backend_) {
        state_.status = Status::Disabled;
        state_.detail = "no-kernel-policy-backend";
        return false;
    }

    Snapshot active;
    const OpenResult opened = backend_->open_active(active, error);
    if (opened == OpenResult::Unsupported) {
        state_.status = Status::Unsupported;
        state_.detail = error.empty() ? "kernel-map-unsupported" : error;
        return false;
    }
    if (opened == OpenResult::Error) {
        state_.status = Status::Degraded;
        state_.detail = error.empty() ? "active-map-invalid" : error;
        return false;
    }
    if (opened == OpenResult::Missing) {
        state_.active_generation = 0;
        state_.active_entries = 0;
        state_.frozen = false;
        error.clear();
    }
    if (opened == OpenResult::Found) {
        state_.active_generation = active.generation;
        state_.active_entries = active.marks.size();
        state_.frozen = true;
        if (active.generation > requested.generation) {
            error = "refusing a delayed historical kernel policy generation";
            state_.status = Status::PreviousRetained;
            state_.detail = error;
            return false;
        }
        if (active.generation == requested.generation) {
            if (active.rules_digest != requested.rules_digest ||
                active.marks_digest != requested.marks_digest ||
                active.marks != requested.marks) {
                error = "active generation number has different policy contents";
                state_.status = Status::Degraded;
                state_.detail = error;
                return false;
            }
            std::string cleanup_error;
            if (!backend_->cleanup(active.generation, state_.previous_generation,
                                   cleanup_error)) {
                state_.status = Status::Degraded;
                state_.detail = cleanup_error;
                error = cleanup_error;
                return false;
            }
            state_.status = Status::Ready;
            state_.detail = "requested-generation-active";
            return true;
        }
    }

    const uint64_t old_generation = opened == OpenResult::Found
        ? active.generation : 0;
    const int handle = backend_->allocate(requested, error);
    if (handle < 0) {
        state_.status = old_generation ? Status::PreviousRetained
                                       : Status::Unsupported;
        state_.detail = error.empty() ? "allocation-failed" : error;
        return false;
    }
    auto fail_before_switch = [&](const char *fallback) {
        backend_->close_handle(handle);
        state_.status = old_generation ? Status::PreviousRetained
                                       : Status::Unsupported;
        state_.detail = error.empty() ? fallback : error;
        return false;
    };
    if (!backend_->populate(handle, requested, error))
        return fail_before_switch("population-failed");
    if (!backend_->validate(handle, requested, error))
        return fail_before_switch("validation-failed");
    const FreezeResult frozen = backend_->freeze(handle, error);
    if (frozen != FreezeResult::Frozen)
        return fail_before_switch(frozen == FreezeResult::Unsupported
            ? "map-freeze-unsupported" : "map-freeze-failed");
    if (!backend_->pin(handle, requested, error))
        return fail_before_switch("generation-pin-failed");
    if (!backend_->switch_active(handle, requested, error)) {
        std::string unpin_error;
        if (!backend_->unpin(requested.generation, unpin_error) &&
            !unpin_error.empty()) {
            if (!error.empty()) error += "; ";
            error += unpin_error;
        }
        return fail_before_switch("outer-switch-failed");
    }
    backend_->close_handle(handle);

    state_.previous_generation = old_generation;
    state_.active_generation = requested.generation;
    state_.active_entries = requested.marks.size();
    state_.frozen = true;
    std::string cleanup_error;
    if (!backend_->cleanup(requested.generation, old_generation, cleanup_error)) {
        state_.status = Status::Degraded;
        state_.detail = cleanup_error;
        error = cleanup_error;
        return false;
    }
    state_.status = Status::Ready;
    state_.detail = "generation-switched-atomically";
    return true;
}

State Manager::state() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return state_;
}

bool Manager::enabled() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return static_cast<bool>(backend_);
}

void Manager::disable(const std::string &reason) {
    std::lock_guard<std::mutex> lock(mutex_);
    backend_.reset();
    state_.status = Status::Disabled;
    state_.detail = reason;
}

std::unique_ptr<Backend> make_linux_backend(const std::string &pin_directory) {
    return std::make_unique<LinuxBackend>(pin_directory);
}

OpenResult inspect_linux_active(Snapshot &snapshot, std::string &error,
                                const std::string &pin_directory) {
    return inspect_active_path(pin_directory + "/active", snapshot, error);
}

} // namespace sentinel_kernel_policy
