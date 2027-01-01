#include "bpf_attribution.h"

#include <linux/bpf.h>
#include <linux/btf.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <sys/user.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

namespace {

struct BpfKey {
    uint32_t family;
    uint32_t uid;
    uint32_t addr[4];
    uint32_t port_be;
    uint32_t protocol;
};

struct BpfValue {
    uint64_t timestamp_ns;
    uint32_t tgid;
    uint32_t pid;
    uint32_t uid;
    char comm[16];
    uint32_t reserved;
    uint64_t exec_epoch;
};

struct BpfCandidateKey {
    BpfKey coarse;
    uint32_t tgid;
};

struct BpfExactKey {
    BpfKey coarse;
    uint32_t src_port;
};

struct BpfPortKey {
    uint32_t uid;
    uint32_t tgid;
    uint32_t src_port;
    uint32_t protocol;
};

struct BpfUdpEntryKey {
    uint32_t uid;
    uint32_t src_port;
    uint32_t protocol;
};

static_assert(sizeof(BpfKey) == 32, "BPF key ABI changed");
static_assert(sizeof(BpfValue) == 48, "BPF value ABI changed");
static_assert(sizeof(BpfCandidateKey) == 36, "candidate BPF key ABI changed");
static_assert(sizeof(BpfExactKey) == 36, "exact BPF key ABI changed");
static_assert(sizeof(BpfPortKey) == 16, "port BPF key ABI changed");
static_assert(sizeof(BpfUdpEntryKey) == 12,
              "UDP entry BPF key ABI changed");

static int bpf_call(enum bpf_cmd cmd, union bpf_attr *attr) {
    return static_cast<int>(syscall(__NR_bpf, cmd, attr, sizeof(*attr)));
}

static struct bpf_insn raw(uint8_t code, uint8_t dst, uint8_t src,
                           int16_t off, int32_t imm) {
    struct bpf_insn i{};
    i.code = code;
    i.dst_reg = dst;
    i.src_reg = src;
    i.off = off;
    i.imm = imm;
    return i;
}

static void mov_reg(std::vector<bpf_insn> &p, uint8_t dst, uint8_t src) {
    p.push_back(raw(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0));
}
static void mov_imm(std::vector<bpf_insn> &p, uint8_t dst, int32_t imm) {
    p.push_back(raw(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm));
}
static void add_imm(std::vector<bpf_insn> &p, uint8_t dst, int32_t imm) {
    p.push_back(raw(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm));
}
static void rsh_imm(std::vector<bpf_insn> &p, uint8_t dst, int32_t imm) {
    p.push_back(raw(BPF_ALU64 | BPF_RSH | BPF_K, dst, 0, 0, imm));
}
static void load_b(std::vector<bpf_insn> &p, uint8_t dst, uint8_t src, int16_t off) {
    p.push_back(raw(BPF_LDX | BPF_MEM | BPF_B, dst, src, off, 0));
}
static void load_h(std::vector<bpf_insn> &p, uint8_t dst, uint8_t src, int16_t off) {
    p.push_back(raw(BPF_LDX | BPF_MEM | BPF_H, dst, src, off, 0));
}
static void load_w(std::vector<bpf_insn> &p, uint8_t dst, uint8_t src, int16_t off) {
    p.push_back(raw(BPF_LDX | BPF_MEM | BPF_W, dst, src, off, 0));
}
static void load_dw(std::vector<bpf_insn> &p, uint8_t dst, uint8_t src, int16_t off) {
    p.push_back(raw(BPF_LDX | BPF_MEM | BPF_DW, dst, src, off, 0));
}
static void store_w(std::vector<bpf_insn> &p, uint8_t dst, int16_t off, uint8_t src) {
    p.push_back(raw(BPF_STX | BPF_MEM | BPF_W, dst, src, off, 0));
}
static size_t jump_eq_imm(std::vector<bpf_insn> &p, uint8_t reg, int32_t imm) {
    const size_t at = p.size();
    p.push_back(raw(BPF_JMP | BPF_JEQ | BPF_K, reg, 0, 0, imm));
    return at;
}
static size_t jump_eq_reg(std::vector<bpf_insn> &p, uint8_t left, uint8_t right) {
    const size_t at = p.size();
    p.push_back(raw(BPF_JMP | BPF_JEQ | BPF_X, left, right, 0, 0));
    return at;
}
static size_t jump_always(std::vector<bpf_insn> &p) {
    const size_t at = p.size();
    p.push_back(raw(BPF_JMP | BPF_JA, 0, 0, 0, 0));
    return at;
}
static void store_imm_w(std::vector<bpf_insn> &p, uint8_t dst, int16_t off,
                        int32_t value) {
    p.push_back(raw(BPF_ST | BPF_MEM | BPF_W, dst, 0, off, value));
}
static void store_dw(std::vector<bpf_insn> &p, uint8_t dst, int16_t off, uint8_t src) {
    p.push_back(raw(BPF_STX | BPF_MEM | BPF_DW, dst, src, off, 0));
}
static void zero_dw(std::vector<bpf_insn> &p, int16_t off) {
    p.push_back(raw(BPF_ST | BPF_MEM | BPF_DW, BPF_REG_10, 0, off, 0));
}
static void helper(std::vector<bpf_insn> &p, int32_t id) {
    p.push_back(raw(BPF_JMP | BPF_CALL, 0, 0, 0, id));
}
static void load_map_fd(std::vector<bpf_insn> &p, uint8_t dst, int fd) {
    p.push_back(raw(BPF_LD | BPF_DW | BPF_IMM, dst, BPF_PSEUDO_MAP_FD, 0, fd));
    p.push_back(raw(0, 0, 0, 0, 0));
}
static constexpr int16_t stack_off(int16_t base, size_t member) {
    return static_cast<int16_t>(static_cast<int>(base) + static_cast<int>(member));
}

static size_t btf_extra_size(const btf_type &type) {
    const uint16_t count = BTF_INFO_VLEN(type.info);
    switch (BTF_INFO_KIND(type.info)) {
    case BTF_KIND_INT: return sizeof(uint32_t);
    case BTF_KIND_ARRAY: return sizeof(btf_array);
    case BTF_KIND_STRUCT:
    case BTF_KIND_UNION: return static_cast<size_t>(count) * sizeof(btf_member);
    case BTF_KIND_ENUM: return static_cast<size_t>(count) * sizeof(btf_enum);
    case BTF_KIND_FUNC_PROTO:
        return static_cast<size_t>(count) * sizeof(btf_param);
    case BTF_KIND_VAR: return sizeof(btf_var);
    case BTF_KIND_DATASEC:
        return static_cast<size_t>(count) * sizeof(btf_var_secinfo);
    case BTF_KIND_DECL_TAG: return sizeof(btf_decl_tag);
    case BTF_KIND_ENUM64:
        return static_cast<size_t>(count) * sizeof(btf_enum64);
    default: return 0;
    }
}

static uint32_t find_vmlinux_func_id(const char *wanted, std::string &error) {
    int fd = open("/sys/kernel/btf/vmlinux", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        error = std::string("open vmlinux BTF: ") + strerror(errno);
        return 0;
    }
    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(sizeof(btf_header))) {
        error = "invalid vmlinux BTF size";
        close(fd);
        return 0;
    }
    std::vector<unsigned char> bytes(static_cast<size_t>(st.st_size));
    size_t used = 0;
    while (used < bytes.size()) {
        const ssize_t n = read(fd, bytes.data() + used, bytes.size() - used);
        if (n > 0) used += static_cast<size_t>(n);
        else if (n < 0 && errno == EINTR) continue;
        else break;
    }
    close(fd);
    if (used != bytes.size()) {
        error = "short read of vmlinux BTF";
        return 0;
    }
    const auto *header = reinterpret_cast<const btf_header *>(bytes.data());
    if (header->magic != BTF_MAGIC || header->version != BTF_VERSION ||
        header->hdr_len > bytes.size()) {
        error = "unsupported vmlinux BTF header";
        return 0;
    }
    const size_t type_begin = header->hdr_len + header->type_off;
    const size_t type_end = type_begin + header->type_len;
    const size_t str_begin = header->hdr_len + header->str_off;
    const size_t str_end = str_begin + header->str_len;
    if (type_begin > type_end || type_end > bytes.size() ||
        str_begin > str_end || str_end > bytes.size()) {
        error = "invalid vmlinux BTF sections";
        return 0;
    }
    size_t at = type_begin;
    uint32_t id = 1;
    while (at < type_end) {
        if (type_end - at < sizeof(btf_type)) break;
        const auto *type = reinterpret_cast<const btf_type *>(bytes.data() + at);
        const size_t record_size = sizeof(*type) + btf_extra_size(*type);
        if (record_size > type_end - at) break;
        if (BTF_INFO_KIND(type->info) == BTF_KIND_FUNC &&
            type->name_off < header->str_len) {
            const char *name = reinterpret_cast<const char *>(
                bytes.data() + str_begin + type->name_off);
            const size_t available = str_end - (str_begin + type->name_off);
            if (memchr(name, '\0', available) && strcmp(name, wanted) == 0)
                return id;
        }
        at += record_size;
        ++id;
    }
    error = std::string("function missing from vmlinux BTF: ") + wanted;
    return 0;
}

// Snapshot the current TGID's exec generation into a connect/send record.
// Processes that predate the hook receive a token on their first observation;
// exec replaces it and process exit removes it before PID reuse.
static void capture_exec_epoch(std::vector<bpf_insn> &p, int exec_map_fd,
                               int16_t value_base) {
    load_map_fd(p, BPF_REG_1, exec_map_fd);
    mov_reg(p, BPF_REG_2, BPF_REG_10);
    add_imm(p, BPF_REG_2,
            stack_off(value_base, offsetof(BpfValue, tgid)));
    helper(p, BPF_FUNC_map_lookup_elem);
    const size_t missing = jump_eq_imm(p, BPF_REG_0, 0);
    load_dw(p, BPF_REG_1, BPF_REG_0, 0);
    store_dw(p, BPF_REG_10,
             stack_off(value_base, offsetof(BpfValue, exec_epoch)), BPF_REG_1);
    const size_t found_done = jump_always(p);

    const size_t initialize = p.size();
    p[missing].off = static_cast<int16_t>(initialize - missing - 1);
    helper(p, BPF_FUNC_ktime_get_ns);
    store_dw(p, BPF_REG_10,
             stack_off(value_base, offsetof(BpfValue, exec_epoch)), BPF_REG_0);
    load_map_fd(p, BPF_REG_1, exec_map_fd);
    mov_reg(p, BPF_REG_2, BPF_REG_10);
    add_imm(p, BPF_REG_2,
            stack_off(value_base, offsetof(BpfValue, tgid)));
    mov_reg(p, BPF_REG_3, BPF_REG_10);
    add_imm(p, BPF_REG_3,
            stack_off(value_base, offsetof(BpfValue, exec_epoch)));
    mov_imm(p, BPF_REG_4, BPF_NOEXIST);
    helper(p, BPF_FUNC_map_update_elem);

    // Another thread can win BPF_NOEXIST. Always reload the authoritative
    // token so every simultaneous connect from one TGID records the same one.
    load_map_fd(p, BPF_REG_1, exec_map_fd);
    mov_reg(p, BPF_REG_2, BPF_REG_10);
    add_imm(p, BPF_REG_2,
            stack_off(value_base, offsetof(BpfValue, tgid)));
    helper(p, BPF_FUNC_map_lookup_elem);
    const size_t reload_missing = jump_eq_imm(p, BPF_REG_0, 0);
    load_dw(p, BPF_REG_1, BPF_REG_0, 0);
    store_dw(p, BPF_REG_10,
             stack_off(value_base, offsetof(BpfValue, exec_epoch)), BPF_REG_1);
    const size_t done = p.size();
    p[found_done].off = static_cast<int16_t>(done - found_done - 1);
    p[reload_missing].off = static_cast<int16_t>(done - reload_missing - 1);
}

static std::vector<bpf_insn> make_program(int map_fd, int candidate_map_fd,
                                          int exact_map_fd, int cookie_map_fd,
                                          int exec_map_fd,
                                          bool ipv6,
                                          bool connected_observation) {
    constexpr int16_t COOKIE = -112;
    constexpr int16_t KEY = -96;
    constexpr int16_t VALUE = -48;
    std::vector<bpf_insn> p;
    p.reserve(64);

    // r6 retains struct bpf_sock_addr *ctx across helper calls.
    mov_reg(p, BPF_REG_6, BPF_REG_1);
    for (int16_t off = COOKIE; off < 0; off += 8) zero_dw(p, off);

    load_w(p, BPF_REG_0, BPF_REG_6,
           static_cast<int16_t>(offsetof(struct bpf_sock_addr, user_family)));
    store_w(p, BPF_REG_10, stack_off(KEY, offsetof(BpfKey, family)), BPF_REG_0);

    helper(p, BPF_FUNC_get_current_uid_gid);
    store_w(p, BPF_REG_10, stack_off(KEY, offsetof(BpfKey, uid)), BPF_REG_0);
    store_w(p, BPF_REG_10, stack_off(VALUE, offsetof(BpfValue, uid)), BPF_REG_0);

    const size_t address_offset = ipv6
        ? offsetof(struct bpf_sock_addr, user_ip6)
        : offsetof(struct bpf_sock_addr, user_ip4);
    const int words = ipv6 ? 4 : 1;
    for (int n = 0; n < words; ++n) {
        load_w(p, BPF_REG_0, BPF_REG_6,
               static_cast<int16_t>(address_offset + n * sizeof(uint32_t)));
        store_w(p, BPF_REG_10, stack_off(KEY, offsetof(BpfKey, addr) +
                                        n * sizeof(uint32_t)), BPF_REG_0);
    }
    load_w(p, BPF_REG_0, BPF_REG_6,
           static_cast<int16_t>(offsetof(struct bpf_sock_addr, user_port)));
    store_w(p, BPF_REG_10, stack_off(KEY, offsetof(BpfKey, port_be)), BPF_REG_0);
    load_w(p, BPF_REG_0, BPF_REG_6,
           static_cast<int16_t>(offsetof(struct bpf_sock_addr, protocol)));
    store_w(p, BPF_REG_10, stack_off(KEY, offsetof(BpfKey, protocol)), BPF_REG_0);

    helper(p, BPF_FUNC_ktime_get_ns);
    store_dw(p, BPF_REG_10, stack_off(VALUE, offsetof(BpfValue, timestamp_ns)), BPF_REG_0);
    helper(p, BPF_FUNC_get_current_pid_tgid);
    store_w(p, BPF_REG_10, stack_off(VALUE, offsetof(BpfValue, pid)), BPF_REG_0);
    mov_reg(p, BPF_REG_7, BPF_REG_0);
    rsh_imm(p, BPF_REG_7, 32);
    store_w(p, BPF_REG_10, stack_off(VALUE, offsetof(BpfValue, tgid)), BPF_REG_7);
    store_w(p, BPF_REG_10,
            stack_off(KEY, offsetof(BpfCandidateKey, tgid)), BPF_REG_7);
    capture_exec_epoch(p, exec_map_fd, VALUE);

    mov_reg(p, BPF_REG_1, BPF_REG_10);
    add_imm(p, BPF_REG_1, stack_off(VALUE, offsetof(BpfValue, comm)));
    mov_imm(p, BPF_REG_2, 16);
    helper(p, BPF_FUNC_get_current_comm);
    if (connected_observation)
        store_imm_w(p, BPF_REG_10,
                    stack_off(VALUE, offsetof(BpfValue, reserved)), 1);

    // Bind the verified task identity to the socket cookie for both connect()
    // and UDP sendmsg(). Return probes join the kernel-selected source port
    // before NFQUEUE; cgroup egress additionally refreshes the exact cookie
    // identity for later packets. This matters for an auto-bound UDP socket:
    // its source port can still be zero here, and destination-only observations
    // can be poisoned by an otherwise harmless stale collision.
    mov_reg(p, BPF_REG_1, BPF_REG_6);
    helper(p, BPF_FUNC_get_socket_cookie);
    store_dw(p, BPF_REG_10, COOKIE, BPF_REG_0);
    const size_t no_cookie = jump_eq_imm(p, BPF_REG_0, 0);
    load_map_fd(p, BPF_REG_1, cookie_map_fd);
    mov_reg(p, BPF_REG_2, BPF_REG_10);
    add_imm(p, BPF_REG_2, COOKIE);
    mov_reg(p, BPF_REG_3, BPF_REG_10);
    add_imm(p, BPF_REG_3, VALUE);
    mov_imm(p, BPF_REG_4, BPF_ANY);
    helper(p, BPF_FUNC_map_update_elem);
    const size_t cookie_done = p.size();
    p[no_cookie].off = static_cast<int16_t>(cookie_done - no_cookie - 1);

    // Keep a collision-safe observation per TGID. The coarse map below remains
    // the O(1) fast path; this secondary map is scanned only after a genuine
    // same-UID/same-destination collision or stale coarse observation.
    load_map_fd(p, BPF_REG_1, candidate_map_fd);
    mov_reg(p, BPF_REG_2, BPF_REG_10);
    add_imm(p, BPF_REG_2, KEY);
    mov_reg(p, BPF_REG_3, BPF_REG_10);
    add_imm(p, BPF_REG_3, VALUE);
    mov_imm(p, BPF_REG_4, BPF_ANY);
    helper(p, BPF_FUNC_map_update_elem);

    // Insert one identity without ever replacing another process. Repeated
    // observations from the same TGID only refresh time; a different TGID
    // poisons the value so userspace must use collision-safe fallbacks.
    auto update_identity = [&](int target_map_fd) {
        load_map_fd(p, BPF_REG_1, target_map_fd);
        mov_reg(p, BPF_REG_2, BPF_REG_10);
        add_imm(p, BPF_REG_2, KEY);
        mov_reg(p, BPF_REG_3, BPF_REG_10);
        add_imm(p, BPF_REG_3, VALUE);
        mov_imm(p, BPF_REG_4, BPF_NOEXIST);
        helper(p, BPF_FUNC_map_update_elem);

        const size_t inserted = jump_eq_imm(p, BPF_REG_0, 0);
        load_map_fd(p, BPF_REG_1, target_map_fd);
        mov_reg(p, BPF_REG_2, BPF_REG_10);
        add_imm(p, BPF_REG_2, KEY);
        helper(p, BPF_FUNC_map_lookup_elem);
        const size_t disappeared = jump_eq_imm(p, BPF_REG_0, 0);
        load_w(p, BPF_REG_8, BPF_REG_0,
               static_cast<int16_t>(offsetof(BpfValue, tgid)));
        load_w(p, BPF_REG_9, BPF_REG_10,
               stack_off(VALUE, offsetof(BpfValue, tgid)));
        const size_t same_process = jump_eq_reg(p, BPF_REG_8, BPF_REG_9);
        store_imm_w(p, BPF_REG_0,
                    static_cast<int16_t>(offsetof(BpfValue, tgid)), 0);
        store_imm_w(p, BPF_REG_0,
                    static_cast<int16_t>(offsetof(BpfValue, pid)), 0);
        const size_t collision_done = jump_always(p);

        const size_t refresh_target = p.size();
        load_dw(p, BPF_REG_1, BPF_REG_10,
                stack_off(VALUE, offsetof(BpfValue, timestamp_ns)));
        store_dw(p, BPF_REG_0,
                 static_cast<int16_t>(offsetof(BpfValue, timestamp_ns)),
                 BPF_REG_1);
        load_dw(p, BPF_REG_1, BPF_REG_10,
                stack_off(VALUE, offsetof(BpfValue, exec_epoch)));
        store_dw(p, BPF_REG_0,
                 static_cast<int16_t>(offsetof(BpfValue, exec_epoch)),
                 BPF_REG_1);

        const size_t done = p.size();
        p[inserted].off = static_cast<int16_t>(done - inserted - 1);
        p[disappeared].off = static_cast<int16_t>(done - disappeared - 1);
        p[same_process].off =
            static_cast<int16_t>(refresh_target - same_process - 1);
        p[collision_done].off =
            static_cast<int16_t>(done - collision_done - 1);
    };

    // At sendmsg time the socket often already owns its local port. This turns
    // the coarse destination observation into an exact UDP flow identity and
    // survives even when a short-lived socket closes before /proc is scanned.
    load_dw(p, BPF_REG_8, BPF_REG_6,
            static_cast<int16_t>(offsetof(struct bpf_sock_addr, sk)));
    const size_t no_socket = jump_eq_imm(p, BPF_REG_8, 0);
    load_w(p, BPF_REG_8, BPF_REG_8,
           static_cast<int16_t>(offsetof(struct bpf_sock, src_port)));
    const size_t no_source_port = jump_eq_imm(p, BPF_REG_8, 0);
    store_w(p, BPF_REG_10,
            stack_off(KEY, offsetof(BpfExactKey, src_port)), BPF_REG_8);
    update_identity(exact_map_fd);
    const size_t exact_done = p.size();
    p[no_socket].off = static_cast<int16_t>(exact_done - no_socket - 1);
    p[no_source_port].off =
        static_cast<int16_t>(exact_done - no_source_port - 1);

    // The first send on an auto-bound socket can still expose port zero. Keep
    // the destination-level map and per-TGID candidates as safe fallbacks.
    update_identity(map_fd);

    mov_imm(p, BPF_REG_0, 1); // never block connect(); this program observes only
    p.push_back(raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
    return p;
}

static std::vector<bpf_insn> make_egress_program(int exact_map_fd,
                                                 int cookie_map_fd) {
    constexpr int16_t COOKIE = -120;
    constexpr int16_t SCRATCH = -112;
    constexpr int16_t KEY = -96;
    constexpr int16_t VALUE = -48;
    std::vector<bpf_insn> p;
    p.reserve(96);

    mov_reg(p, BPF_REG_6, BPF_REG_1); // retain struct __sk_buff *
    for (int16_t off = COOKIE; off < 0; off += 8) zero_dw(p, off);

    // Read the IP protocol byte from the L3 packet. ctx->sk may only be a
    // sock_common at this hook, so direct protocol access is not portable.
    load_w(p, BPF_REG_0, BPF_REG_6,
           static_cast<int16_t>(offsetof(struct __sk_buff, family)));
    const size_t protocol_ipv4 = jump_eq_imm(p, BPF_REG_0, AF_INET);
    const size_t protocol_ipv6 = jump_eq_imm(p, BPF_REG_0, AF_INET6);
    const size_t allow_unknown_protocol_family = jump_always(p);
    const size_t protocol_ipv4_path = p.size();
    p[protocol_ipv4].off = static_cast<int16_t>(
        protocol_ipv4_path - protocol_ipv4 - 1);
    mov_imm(p, BPF_REG_8, 9); // offsetof(iphdr, protocol)
    const size_t protocol_offset_ready_v4 = jump_always(p);
    const size_t protocol_ipv6_path = p.size();
    p[protocol_ipv6].off = static_cast<int16_t>(
        protocol_ipv6_path - protocol_ipv6 - 1);
    mov_imm(p, BPF_REG_8, 6); // offsetof(ipv6hdr, nexthdr)
    const size_t protocol_offset_ready = p.size();
    p[protocol_offset_ready_v4].off = static_cast<int16_t>(
        protocol_offset_ready - protocol_offset_ready_v4 - 1);
    mov_reg(p, BPF_REG_1, BPF_REG_6);
    mov_reg(p, BPF_REG_2, BPF_REG_8);
    mov_reg(p, BPF_REG_3, BPF_REG_10);
    add_imm(p, BPF_REG_3, SCRATCH);
    mov_imm(p, BPF_REG_4, 1);
    helper(p, BPF_FUNC_skb_load_bytes);
    const size_t protocol_loaded = jump_eq_imm(p, BPF_REG_0, 0);
    const size_t allow_protocol_read_failed = jump_always(p);
    const size_t protocol_loaded_path = p.size();
    p[protocol_loaded].off = static_cast<int16_t>(
        protocol_loaded_path - protocol_loaded - 1);
    load_b(p, BPF_REG_0, BPF_REG_10, SCRATCH);
    const size_t enter_tcp = jump_eq_imm(p, BPF_REG_0, IPPROTO_TCP);
    const size_t enter_udp = jump_eq_imm(p, BPF_REG_0, IPPROTO_UDP);
    const size_t allow_other_protocol = jump_always(p);

    // Packets can be emitted from a context where current is not the socket
    // owner. Recover the identity bound synchronously to this socket's cookie
    // by connect() or UDP sendmsg() instead of trusting the egress task.
    const size_t transport_path = p.size();
    p[enter_tcp].off = static_cast<int16_t>(transport_path - enter_tcp - 1);
    p[enter_udp].off = static_cast<int16_t>(transport_path - enter_udp - 1);
    mov_reg(p, BPF_REG_1, BPF_REG_6);
    helper(p, BPF_FUNC_get_socket_cookie);
    store_dw(p, BPF_REG_10, COOKIE, BPF_REG_0);
    const size_t allow_missing_cookie = jump_eq_imm(p, BPF_REG_0, 0);
    load_map_fd(p, BPF_REG_1, cookie_map_fd);
    mov_reg(p, BPF_REG_2, BPF_REG_10);
    add_imm(p, BPF_REG_2, COOKIE);
    helper(p, BPF_FUNC_map_lookup_elem);
    const size_t allow_missing_cookie_identity = jump_eq_imm(p, BPF_REG_0, 0);
    for (int16_t off = 0; off < static_cast<int16_t>(sizeof(BpfValue)); off += 8) {
        load_dw(p, BPF_REG_1, BPF_REG_0, off);
        store_dw(p, BPF_REG_10, static_cast<int16_t>(VALUE + off), BPF_REG_1);
    }

    // The cookie records who called connect(), while this hook proves that
    // the same socket emitted a packet now. Refresh the observation time here
    // so a socket created several seconds before its next request does not
    // become "unresolved" merely because its connect-time timestamp aged out.
    helper(p, BPF_FUNC_ktime_get_ns);
    store_dw(p, BPF_REG_10,
             stack_off(VALUE, offsetof(BpfValue, timestamp_ns)), BPF_REG_0);

    mov_reg(p, BPF_REG_7, BPF_REG_10);
    add_imm(p, BPF_REG_7, VALUE);

    load_w(p, BPF_REG_0, BPF_REG_6,
           static_cast<int16_t>(offsetof(struct __sk_buff, family)));
    store_w(p, BPF_REG_10, stack_off(KEY, offsetof(BpfKey, family)), BPF_REG_0);
    const size_t is_ipv4 = jump_eq_imm(p, BPF_REG_0, AF_INET);
    const size_t is_ipv6 = jump_eq_imm(p, BPF_REG_0, AF_INET6);
    const size_t allow_other_family = jump_always(p);

    const size_t ipv4_path = p.size();
    p[is_ipv4].off = static_cast<int16_t>(ipv4_path - is_ipv4 - 1);
    load_w(p, BPF_REG_0, BPF_REG_6,
           static_cast<int16_t>(offsetof(struct __sk_buff, remote_ip4)));
    store_w(p, BPF_REG_10, stack_off(KEY, offsetof(BpfKey, addr)), BPF_REG_0);
    const size_t address_ready_from_ipv4 = jump_always(p);

    const size_t ipv6_path = p.size();
    p[is_ipv6].off = static_cast<int16_t>(ipv6_path - is_ipv6 - 1);
    for (int n = 0; n < 4; ++n) {
        load_w(p, BPF_REG_0, BPF_REG_6,
               static_cast<int16_t>(offsetof(struct __sk_buff, remote_ip6) +
                                    n * sizeof(uint32_t)));
        store_w(p, BPF_REG_10,
                stack_off(KEY, offsetof(BpfKey, addr) + n * sizeof(uint32_t)),
                BPF_REG_0);
    }
    const size_t address_ready = p.size();
    p[address_ready_from_ipv4].off = static_cast<int16_t>(
        address_ready - address_ready_from_ipv4 - 1);

    load_w(p, BPF_REG_0, BPF_REG_6,
           static_cast<int16_t>(offsetof(struct __sk_buff, remote_port)));
    // __sk_buff.remote_port carries the network-order 16-bit port in the high
    // half of its u32. bpf_sock_addr.user_port and ParsedTransportPacket keep
    // that same network-order value in the low half used by BpfKey.
    rsh_imm(p, BPF_REG_0, 16);
    store_w(p, BPF_REG_10, stack_off(KEY, offsetof(BpfKey, port_be)), BPF_REG_0);
    load_b(p, BPF_REG_0, BPF_REG_10, SCRATCH);
    store_w(p, BPF_REG_10, stack_off(KEY, offsetof(BpfKey, protocol)), BPF_REG_0);
    load_w(p, BPF_REG_0, BPF_REG_6,
           static_cast<int16_t>(offsetof(struct __sk_buff, local_port)));
    const size_t allow_no_port = jump_eq_imm(p, BPF_REG_0, 0);
    store_w(p, BPF_REG_10,
            stack_off(KEY, offsetof(BpfExactKey, src_port)), BPF_REG_0);

    load_w(p, BPF_REG_0, BPF_REG_7,
           static_cast<int16_t>(offsetof(BpfValue, uid)));
    store_w(p, BPF_REG_10, stack_off(KEY, offsetof(BpfKey, uid)), BPF_REG_0);

    // A TCP source port identifies one socket in Sentinel's supported root
    // network namespace. Do not make TCP attribution depend on the remote
    // address representation also matching between cgroup skb and NFQUEUE.
    // UDP exact keys remain destination-scoped.
    load_b(p, BPF_REG_0, BPF_REG_10, SCRATCH);
    const size_t keep_udp_destination =
        jump_eq_imm(p, BPF_REG_0, IPPROTO_UDP);
    for (int n = 0; n < 4; ++n)
        store_imm_w(p, BPF_REG_10,
                    stack_off(KEY, offsetof(BpfKey, addr) +
                                   n * sizeof(uint32_t)), 0);
    store_imm_w(p, BPF_REG_10,
                stack_off(KEY, offsetof(BpfKey, port_be)), 0);
    const size_t exact_key_ready = p.size();
    p[keep_udp_destination].off = static_cast<int16_t>(
        exact_key_ready - keep_udp_destination - 1);

    // This exact key belongs to the socket that emitted this packet. Since the
    // identity came from that same socket cookie, a later reuse safely replaces
    // stale state instead of becoming permanently ambiguous.
    load_map_fd(p, BPF_REG_1, exact_map_fd);
    mov_reg(p, BPF_REG_2, BPF_REG_10);
    add_imm(p, BPF_REG_2, KEY);
    mov_reg(p, BPF_REG_3, BPF_REG_7);
    mov_imm(p, BPF_REG_4, BPF_ANY);
    helper(p, BPF_FUNC_map_update_elem);

    const size_t allow = p.size();
    p[allow_unknown_protocol_family].off = static_cast<int16_t>(
        allow - allow_unknown_protocol_family - 1);
    p[allow_protocol_read_failed].off = static_cast<int16_t>(
        allow - allow_protocol_read_failed - 1);
    p[allow_other_protocol].off = static_cast<int16_t>(
        allow - allow_other_protocol - 1);
    p[allow_missing_cookie].off = static_cast<int16_t>(
        allow - allow_missing_cookie - 1);
    p[allow_missing_cookie_identity].off = static_cast<int16_t>(
        allow - allow_missing_cookie_identity - 1);
    p[allow_other_family].off =
        static_cast<int16_t>(allow - allow_other_family - 1);
    p[allow_no_port].off = static_cast<int16_t>(allow - allow_no_port - 1);
    mov_imm(p, BPF_REG_0, 1);
    p.push_back(raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
    return p;
}

static std::vector<bpf_insn> make_udp_probe_program(int port_map_fd,
                                                     int coarse_map_fd,
                                                     int exec_map_fd) {
    constexpr int16_t SOURCE_PORT = -116;
    constexpr int16_t COARSE_KEY = -112;
    constexpr int16_t KEY = -96;
    constexpr int16_t VALUE = -48;
    // sock_common starts with addrpair (8), hash (4), then dport (2) and
    // skc_num (2). This is the stable socket-common ABI used by inet sockets.
    constexpr int16_t SKC_NUM_OFFSET = 14;
    std::vector<bpf_insn> p;
    p.reserve(96);
    for (int16_t off = -120; off < 0; off += 8) zero_dw(p, off);

    // BTF fentry/fexit contexts retain udp_sendmsg's arguments. Entry captures
    // an already-bound service socket before OUTPUT/NFQUEUE; return captures
    // an auto-bound source port for later packets. ctx[0] is struct sock *sk.
    load_dw(p, BPF_REG_6, BPF_REG_1, 0);
    const size_t no_socket = jump_eq_imm(p, BPF_REG_6, 0);
    mov_reg(p, BPF_REG_1, BPF_REG_10);
    add_imm(p, BPF_REG_1, SOURCE_PORT);
    mov_imm(p, BPF_REG_2, sizeof(uint16_t));
    mov_reg(p, BPF_REG_3, BPF_REG_6);
    add_imm(p, BPF_REG_3, SKC_NUM_OFFSET);
    helper(p, BPF_FUNC_probe_read_kernel);
    const size_t source_read = jump_eq_imm(p, BPF_REG_0, 0);
    const size_t source_read_failed = jump_always(p);
    const size_t source_ready = p.size();
    p[source_read].off = static_cast<int16_t>(source_ready - source_read - 1);
    load_h(p, BPF_REG_8, BPF_REG_10, SOURCE_PORT);
    const size_t no_source_port = jump_eq_imm(p, BPF_REG_8, 0);
    store_w(p, BPF_REG_10,
            stack_off(KEY, offsetof(BpfPortKey, src_port)), BPF_REG_8);
    store_imm_w(p, BPF_REG_10,
                stack_off(KEY, offsetof(BpfPortKey, protocol)), IPPROTO_UDP);
    if (coarse_map_fd >= 0) {
        store_w(p, BPF_REG_10,
                stack_off(COARSE_KEY, offsetof(BpfUdpEntryKey, src_port)),
                BPF_REG_8);
        store_imm_w(p, BPF_REG_10,
                    stack_off(COARSE_KEY,
                              offsetof(BpfUdpEntryKey, protocol)),
                    IPPROTO_UDP);
    }

    helper(p, BPF_FUNC_get_current_uid_gid);
    store_w(p, BPF_REG_10, stack_off(KEY, offsetof(BpfPortKey, uid)), BPF_REG_0);
    if (coarse_map_fd >= 0)
        store_w(p, BPF_REG_10,
                stack_off(COARSE_KEY, offsetof(BpfUdpEntryKey, uid)),
                BPF_REG_0);
    store_w(p, BPF_REG_10, stack_off(VALUE, offsetof(BpfValue, uid)), BPF_REG_0);
    helper(p, BPF_FUNC_get_current_pid_tgid);
    store_w(p, BPF_REG_10, stack_off(VALUE, offsetof(BpfValue, pid)), BPF_REG_0);
    mov_reg(p, BPF_REG_7, BPF_REG_0);
    rsh_imm(p, BPF_REG_7, 32);
    store_w(p, BPF_REG_10, stack_off(KEY, offsetof(BpfPortKey, tgid)), BPF_REG_7);
    store_w(p, BPF_REG_10, stack_off(VALUE, offsetof(BpfValue, tgid)), BPF_REG_7);
    capture_exec_epoch(p, exec_map_fd, VALUE);
    helper(p, BPF_FUNC_ktime_get_ns);
    store_dw(p, BPF_REG_10,
             stack_off(VALUE, offsetof(BpfValue, timestamp_ns)), BPF_REG_0);
    mov_reg(p, BPF_REG_1, BPF_REG_10);
    add_imm(p, BPF_REG_1, stack_off(VALUE, offsetof(BpfValue, comm)));
    mov_imm(p, BPF_REG_2, 16);
    helper(p, BPF_FUNC_get_current_comm);

    load_map_fd(p, BPF_REG_1, port_map_fd);
    mov_reg(p, BPF_REG_2, BPF_REG_10);
    add_imm(p, BPF_REG_2, KEY);
    mov_reg(p, BPF_REG_3, BPF_REG_10);
    add_imm(p, BPF_REG_3, VALUE);
    mov_imm(p, BPF_REG_4, BPF_ANY);
    helper(p, BPF_FUNC_map_update_elem);

    if (coarse_map_fd >= 0) {
        // Keep the O(1) port index collision-safe. A different live task using
        // the same UID/source port poisons the direct value; userspace then
        // walks the TGID-keyed candidate map only on that exceptional path.
        load_map_fd(p, BPF_REG_1, coarse_map_fd);
        mov_reg(p, BPF_REG_2, BPF_REG_10);
        add_imm(p, BPF_REG_2, COARSE_KEY);
        mov_reg(p, BPF_REG_3, BPF_REG_10);
        add_imm(p, BPF_REG_3, VALUE);
        mov_imm(p, BPF_REG_4, BPF_NOEXIST);
        helper(p, BPF_FUNC_map_update_elem);

        const size_t inserted = jump_eq_imm(p, BPF_REG_0, 0);
        load_map_fd(p, BPF_REG_1, coarse_map_fd);
        mov_reg(p, BPF_REG_2, BPF_REG_10);
        add_imm(p, BPF_REG_2, COARSE_KEY);
        helper(p, BPF_FUNC_map_lookup_elem);
        const size_t disappeared = jump_eq_imm(p, BPF_REG_0, 0);
        load_w(p, BPF_REG_8, BPF_REG_0,
               static_cast<int16_t>(offsetof(BpfValue, tgid)));
        load_w(p, BPF_REG_9, BPF_REG_10,
               stack_off(VALUE, offsetof(BpfValue, tgid)));
        const size_t same_process = jump_eq_reg(p, BPF_REG_8, BPF_REG_9);
        store_imm_w(p, BPF_REG_0,
                    static_cast<int16_t>(offsetof(BpfValue, tgid)), 0);
        store_imm_w(p, BPF_REG_0,
                    static_cast<int16_t>(offsetof(BpfValue, pid)), 0);
        const size_t collision_done = jump_always(p);

        const size_t refresh_target = p.size();
        load_dw(p, BPF_REG_1, BPF_REG_10,
                stack_off(VALUE, offsetof(BpfValue, timestamp_ns)));
        store_dw(p, BPF_REG_0,
                 static_cast<int16_t>(offsetof(BpfValue, timestamp_ns)),
                 BPF_REG_1);
        load_dw(p, BPF_REG_1, BPF_REG_10,
                stack_off(VALUE, offsetof(BpfValue, exec_epoch)));
        store_dw(p, BPF_REG_0,
                 static_cast<int16_t>(offsetof(BpfValue, exec_epoch)),
                 BPF_REG_1);

        const size_t coarse_done = p.size();
        p[inserted].off = static_cast<int16_t>(coarse_done - inserted - 1);
        p[disappeared].off =
            static_cast<int16_t>(coarse_done - disappeared - 1);
        p[same_process].off =
            static_cast<int16_t>(refresh_target - same_process - 1);
        p[collision_done].off =
            static_cast<int16_t>(coarse_done - collision_done - 1);
    }

    const size_t done = p.size();
    p[no_socket].off = static_cast<int16_t>(done - no_socket - 1);
    p[source_read_failed].off =
        static_cast<int16_t>(done - source_read_failed - 1);
    p[no_source_port].off = static_cast<int16_t>(done - no_source_port - 1);
    mov_imm(p, BPF_REG_0, 0);
    p.push_back(raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
    return p;
}

// tcp_v4_connect()/tcp_v6_connect() return only after the kernel has selected
// the local ephemeral port. The cgroup connect hook has already established
// the connect-time process generation, but usually sees source port zero; and
// cgroup skb egress can run after OUTPUT/NFQUEUE on some kernels. Capture the
// same synchronous caller here so the first SYN has an exact, port-bound
// identity before userspace is asked for a verdict.
static std::vector<bpf_insn> make_tcp_probe_program(
        int exact_map_fd, int port_map_fd, int exec_map_fd, bool ipv6) {
    constexpr int16_t SOURCE_PORT = -108;
    constexpr int16_t PORT_KEY = -104;
    constexpr int16_t EXACT_KEY = -88;
    constexpr int16_t VALUE = -48;
    constexpr int16_t SKC_NUM_OFFSET = 14;
    std::vector<bpf_insn> p;
    p.reserve(64);
    for (int16_t off = -112; off < 0; off += 8) zero_dw(p, off);

    // fexit ctx[0] is struct sock *sk. A nonzero skc_num is sufficient: failed
    // connects emit no packet, while every later connect that reuses the port
    // replaces this entry synchronously before it can emit its first SYN.
    load_dw(p, BPF_REG_6, BPF_REG_1, 0);
    const size_t no_socket = jump_eq_imm(p, BPF_REG_6, 0);
    mov_reg(p, BPF_REG_1, BPF_REG_10);
    add_imm(p, BPF_REG_1, SOURCE_PORT);
    mov_imm(p, BPF_REG_2, sizeof(uint16_t));
    mov_reg(p, BPF_REG_3, BPF_REG_6);
    add_imm(p, BPF_REG_3, SKC_NUM_OFFSET);
    helper(p, BPF_FUNC_probe_read_kernel);
    const size_t source_read = jump_eq_imm(p, BPF_REG_0, 0);
    const size_t source_read_failed = jump_always(p);
    const size_t source_ready = p.size();
    p[source_read].off = static_cast<int16_t>(source_ready - source_read - 1);
    load_h(p, BPF_REG_8, BPF_REG_10, SOURCE_PORT);
    const size_t no_source_port = jump_eq_imm(p, BPF_REG_8, 0);

    store_imm_w(p, BPF_REG_10,
                stack_off(EXACT_KEY, offsetof(BpfKey, family)),
                ipv6 ? AF_INET6 : AF_INET);
    store_imm_w(p, BPF_REG_10,
                stack_off(EXACT_KEY, offsetof(BpfKey, protocol)), IPPROTO_TCP);
    store_w(p, BPF_REG_10,
            stack_off(EXACT_KEY, offsetof(BpfExactKey, src_port)), BPF_REG_8);
    store_w(p, BPF_REG_10,
            stack_off(PORT_KEY, offsetof(BpfPortKey, src_port)), BPF_REG_8);
    store_imm_w(p, BPF_REG_10,
                stack_off(PORT_KEY, offsetof(BpfPortKey, protocol)), IPPROTO_TCP);

    helper(p, BPF_FUNC_get_current_uid_gid);
    store_w(p, BPF_REG_10, stack_off(EXACT_KEY, offsetof(BpfKey, uid)), BPF_REG_0);
    store_w(p, BPF_REG_10, stack_off(PORT_KEY, offsetof(BpfPortKey, uid)), BPF_REG_0);
    store_w(p, BPF_REG_10, stack_off(VALUE, offsetof(BpfValue, uid)), BPF_REG_0);
    helper(p, BPF_FUNC_get_current_pid_tgid);
    store_w(p, BPF_REG_10, stack_off(VALUE, offsetof(BpfValue, pid)), BPF_REG_0);
    mov_reg(p, BPF_REG_7, BPF_REG_0);
    rsh_imm(p, BPF_REG_7, 32);
    store_w(p, BPF_REG_10, stack_off(PORT_KEY, offsetof(BpfPortKey, tgid)),
            BPF_REG_7);
    store_w(p, BPF_REG_10, stack_off(VALUE, offsetof(BpfValue, tgid)), BPF_REG_7);
    capture_exec_epoch(p, exec_map_fd, VALUE);
    helper(p, BPF_FUNC_ktime_get_ns);
    store_dw(p, BPF_REG_10, stack_off(VALUE, offsetof(BpfValue, timestamp_ns)),
             BPF_REG_0);
    mov_reg(p, BPF_REG_1, BPF_REG_10);
    add_imm(p, BPF_REG_1, stack_off(VALUE, offsetof(BpfValue, comm)));
    mov_imm(p, BPF_REG_2, 16);
    helper(p, BPF_FUNC_get_current_comm);
    store_imm_w(p, BPF_REG_10, stack_off(VALUE, offsetof(BpfValue, reserved)), 1);

    load_map_fd(p, BPF_REG_1, exact_map_fd);
    mov_reg(p, BPF_REG_2, BPF_REG_10);
    add_imm(p, BPF_REG_2, EXACT_KEY);
    mov_reg(p, BPF_REG_3, BPF_REG_10);
    add_imm(p, BPF_REG_3, VALUE);
    mov_imm(p, BPF_REG_4, BPF_ANY);
    helper(p, BPF_FUNC_map_update_elem);

    // A separate diagnostic record lets the privileged runtime test prove the
    // return probe fired; exact_map may also be refreshed by cgroup egress.
    load_map_fd(p, BPF_REG_1, port_map_fd);
    mov_reg(p, BPF_REG_2, BPF_REG_10);
    add_imm(p, BPF_REG_2, PORT_KEY);
    mov_reg(p, BPF_REG_3, BPF_REG_10);
    add_imm(p, BPF_REG_3, VALUE);
    mov_imm(p, BPF_REG_4, BPF_ANY);
    helper(p, BPF_FUNC_map_update_elem);

    const size_t done = p.size();
    p[no_socket].off = static_cast<int16_t>(done - no_socket - 1);
    p[source_read_failed].off =
        static_cast<int16_t>(done - source_read_failed - 1);
    p[no_source_port].off = static_cast<int16_t>(done - no_source_port - 1);
    mov_imm(p, BPF_REG_0, 0);
    p.push_back(raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
    return p;
}


static int create_map(uint32_t key_size, const char *name) {
    union bpf_attr a{};
    a.map_type = BPF_MAP_TYPE_LRU_HASH;
    a.key_size = key_size;
    a.value_size = sizeof(BpfValue);
    a.max_entries = 8192;
    snprintf(a.map_name, sizeof(a.map_name), "%s", name);
    return bpf_call(BPF_MAP_CREATE, &a);
}

static int create_exec_epoch_map() {
    union bpf_attr a{};
    a.map_type = BPF_MAP_TYPE_LRU_HASH;
    a.key_size = sizeof(uint32_t);
    a.value_size = sizeof(uint64_t);
    a.max_entries = 32768;
    snprintf(a.map_name, sizeof(a.map_name), "%s", "sentinel_exec");
    return bpf_call(BPF_MAP_CREATE, &a);
}

static std::vector<bpf_insn> make_exec_epoch_program(int exec_map_fd) {
    constexpr int16_t KEY = -16;
    constexpr int16_t VALUE = -8;
    std::vector<bpf_insn> p;
    zero_dw(p, KEY);
    zero_dw(p, VALUE);
    helper(p, BPF_FUNC_get_current_pid_tgid);
    rsh_imm(p, BPF_REG_0, 32);
    store_w(p, BPF_REG_10, KEY, BPF_REG_0);
    helper(p, BPF_FUNC_ktime_get_ns);
    store_dw(p, BPF_REG_10, VALUE, BPF_REG_0);
    load_map_fd(p, BPF_REG_1, exec_map_fd);
    mov_reg(p, BPF_REG_2, BPF_REG_10);
    add_imm(p, BPF_REG_2, KEY);
    mov_reg(p, BPF_REG_3, BPF_REG_10);
    add_imm(p, BPF_REG_3, VALUE);
    mov_imm(p, BPF_REG_4, BPF_ANY);
    helper(p, BPF_FUNC_map_update_elem);
    mov_imm(p, BPF_REG_0, 0);
    p.push_back(raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
    return p;
}

static std::vector<bpf_insn> make_exit_epoch_program(int exec_map_fd) {
    constexpr int16_t KEY = -8;
    std::vector<bpf_insn> p;
    zero_dw(p, KEY);
    helper(p, BPF_FUNC_get_current_pid_tgid);
    store_w(p, BPF_REG_10, KEY, BPF_REG_0); // low half is the thread PID
    load_w(p, BPF_REG_8, BPF_REG_10, KEY);
    rsh_imm(p, BPF_REG_0, 32);              // high half is the TGID
    const size_t leader_exit = jump_eq_reg(p, BPF_REG_0, BPF_REG_8);
    const size_t done_nonleader = jump_always(p);
    const size_t delete_epoch = p.size();
    p[leader_exit].off = static_cast<int16_t>(delete_epoch - leader_exit - 1);
    store_w(p, BPF_REG_10, KEY, BPF_REG_0);
    load_map_fd(p, BPF_REG_1, exec_map_fd);
    mov_reg(p, BPF_REG_2, BPF_REG_10);
    add_imm(p, BPF_REG_2, KEY);
    helper(p, BPF_FUNC_map_delete_elem);
    const size_t done = p.size();
    p[done_nonleader].off = static_cast<int16_t>(done - done_nonleader - 1);
    mov_imm(p, BPF_REG_0, 0);
    p.push_back(raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
    return p;
}

static int get_pinned_object(const char *path) {
    union bpf_attr a{};
    a.pathname = reinterpret_cast<uint64_t>(path);
    return bpf_call(BPF_OBJ_GET, &a);
}

static bool pin_object(int fd, const char *path) {
    union bpf_attr a{};
    a.pathname = reinterpret_cast<uint64_t>(path);
    a.bpf_fd = fd;
    return bpf_call(BPF_OBJ_PIN, &a) == 0;
}

static bool compatible_map(int fd, uint32_t key_size) {
    struct bpf_map_info info{};
    uint32_t info_len = sizeof(info);
    union bpf_attr a{};
    a.info.bpf_fd = fd;
    a.info.info_len = info_len;
    a.info.info = reinterpret_cast<uint64_t>(&info);
    return bpf_call(BPF_OBJ_GET_INFO_BY_FD, &a) == 0 &&
           info.type == BPF_MAP_TYPE_LRU_HASH && info.key_size == key_size &&
           info.value_size == sizeof(BpfValue) && info.max_entries == 8192;
}

static int open_persistent_map(uint32_t key_size, const char *name,
                               std::string &error) {
    static constexpr const char *PIN_DIR = "/sys/fs/bpf/sentinel";
    bool can_pin = true;
    if (mkdir(PIN_DIR, 0700) != 0 && errno != EEXIST) {
        if (errno != EROFS) {
            error = std::string("create pin directory: ") + strerror(errno);
            return -1;
        }
        can_pin = false;
    }
    const std::string path = std::string(PIN_DIR) + "/" + name;
    int fd = get_pinned_object(path.c_str());
    if (fd >= 0 && compatible_map(fd, key_size)) return fd;
    if (fd >= 0) {
        close(fd);
        if (unlink(path.c_str()) != 0) {
            // ProtectKernelTunables can expose bpffs read-only inside the
            // service namespace. Attribution remains available with a fresh
            // process-lifetime map; existing compatible pins are still reused.
            if (errno != EROFS) {
                error = std::string("replace incompatible pinned map: ") +
                    strerror(errno);
                return -1;
            }
            can_pin = false;
        }
    } else if (errno != ENOENT) {
        error = std::string("open pinned map: ") + strerror(errno);
        return -1;
    }
    fd = create_map(key_size, name);
    if (fd < 0) {
        error = std::string("create persistent map: ") + strerror(errno);
        return -1;
    }
    if (can_pin && !pin_object(fd, path.c_str())) {
        if (errno == EROFS) return fd;
        error = std::string("pin map: ") + strerror(errno);
        close(fd);
        return -1;
    }
    return fd;
}

static int load_program(int map_fd, int candidate_map_fd, int exact_map_fd,
                        int cookie_map_fd, int exec_map_fd, bool ipv6,
                        enum bpf_attach_type attach_type, const char *name,
                        std::string &error) {
    const bool connected_observation =
        attach_type == BPF_CGROUP_INET4_CONNECT ||
        attach_type == BPF_CGROUP_INET6_CONNECT;
    std::vector<bpf_insn> program = make_program(
        map_fd, candidate_map_fd, exact_map_fd, cookie_map_fd, exec_map_fd, ipv6,
        connected_observation);
    std::vector<char> log(256 * 1024, 0);
    static const char license[] = "GPL";
    union bpf_attr a{};
    a.prog_type = BPF_PROG_TYPE_CGROUP_SOCK_ADDR;
    a.expected_attach_type = attach_type;
    a.insn_cnt = static_cast<uint32_t>(program.size());
    a.insns = reinterpret_cast<uint64_t>(program.data());
    a.license = reinterpret_cast<uint64_t>(license);
    a.log_level = 1;
    a.log_buf = reinterpret_cast<uint64_t>(log.data());
    a.log_size = static_cast<uint32_t>(log.size());
    snprintf(a.prog_name, sizeof(a.prog_name), "%s", name);
    int fd = bpf_call(BPF_PROG_LOAD, &a);
    if (fd < 0) {
        error = std::string(strerror(errno));
        if (log[0]) {
            std::string verifier(log.data());
            error += ": " + verifier.substr(0, 1200);
        }
    }
    return fd;
}

static int load_egress_program(int exact_map_fd, int cookie_map_fd,
                               std::string &error) {
    std::vector<bpf_insn> program = make_egress_program(
        exact_map_fd, cookie_map_fd);
    std::vector<char> log(256 * 1024, 0);
    static const char license[] = "GPL";
    union bpf_attr a{};
    a.prog_type = BPF_PROG_TYPE_CGROUP_SKB;
    a.expected_attach_type = BPF_CGROUP_INET_EGRESS;
    a.insn_cnt = static_cast<uint32_t>(program.size());
    a.insns = reinterpret_cast<uint64_t>(program.data());
    a.license = reinterpret_cast<uint64_t>(license);
    a.log_level = 1;
    a.log_buf = reinterpret_cast<uint64_t>(log.data());
    a.log_size = static_cast<uint32_t>(log.size());
    snprintf(a.prog_name, sizeof(a.prog_name), "%s", "sentinel_out");
    int fd = bpf_call(BPF_PROG_LOAD, &a);
    if (fd < 0) {
        error = std::string(strerror(errno));
        if (log[0]) {
            std::string verifier(log.data());
            error += ": " + verifier.substr(0, 1200);
        }
    }
    return fd;
}

static int load_epoch_trace_program(int exec_map_fd, bool process_exit,
                                    std::string &error) {
    std::vector<bpf_insn> program = process_exit
        ? make_exit_epoch_program(exec_map_fd)
        : make_exec_epoch_program(exec_map_fd);
    std::vector<char> log(256 * 1024, 0);
    static const char license[] = "GPL";
    union bpf_attr a{};
    a.prog_type = BPF_PROG_TYPE_RAW_TRACEPOINT;
    a.insn_cnt = static_cast<uint32_t>(program.size());
    a.insns = reinterpret_cast<uint64_t>(program.data());
    a.license = reinterpret_cast<uint64_t>(license);
    a.log_level = 1;
    a.log_buf = reinterpret_cast<uint64_t>(log.data());
    a.log_size = static_cast<uint32_t>(log.size());
    snprintf(a.prog_name, sizeof(a.prog_name), "%s",
             process_exit ? "sentinel_exit" : "sentinel_exec");
    const int fd = bpf_call(BPF_PROG_LOAD, &a);
    if (fd < 0) {
        error = strerror(errno);
        if (log[0]) error += ": " + std::string(log.data()).substr(0, 1200);
    }
    return fd;
}

static int attach_raw_tracepoint(int program_fd, const char *name,
                                 std::string &error) {
    union bpf_attr a{};
    a.raw_tracepoint.name = reinterpret_cast<uint64_t>(name);
    a.raw_tracepoint.prog_fd = program_fd;
    const int fd = bpf_call(BPF_RAW_TRACEPOINT_OPEN, &a);
    if (fd < 0) error = strerror(errno);
    return fd;
}

static int load_udp_probe_program(int port_map_fd, int coarse_map_fd,
                                  int exec_map_fd,
                                  uint32_t function_id,
                                  enum bpf_attach_type attach_type,
                                  const char *name, std::string &error) {
    std::vector<bpf_insn> program =
        make_udp_probe_program(port_map_fd, coarse_map_fd, exec_map_fd);
    std::vector<char> log(256 * 1024, 0);
    static const char license[] = "GPL";
    union bpf_attr a{};
    a.prog_type = BPF_PROG_TYPE_TRACING;
    a.expected_attach_type = attach_type;
    a.attach_btf_id = function_id;
    a.insn_cnt = static_cast<uint32_t>(program.size());
    a.insns = reinterpret_cast<uint64_t>(program.data());
    a.license = reinterpret_cast<uint64_t>(license);
    a.log_level = 1;
    a.log_buf = reinterpret_cast<uint64_t>(log.data());
    a.log_size = static_cast<uint32_t>(log.size());
    snprintf(a.prog_name, sizeof(a.prog_name), "%s", name);
    int fd = bpf_call(BPF_PROG_LOAD, &a);
    if (fd < 0) {
        error = std::string(strerror(errno));
        if (log[0]) error += ": " + std::string(log.data()).substr(0, 1200);
    }
    return fd;
}

static int load_tcp_probe_program(int exact_map_fd, int port_map_fd,
                                  int exec_map_fd, uint32_t function_id,
                                  bool ipv6, const char *name,
                                  std::string &error) {
    std::vector<bpf_insn> program = make_tcp_probe_program(
        exact_map_fd, port_map_fd, exec_map_fd, ipv6);
    std::vector<char> log(256 * 1024, 0);
    static const char license[] = "GPL";
    union bpf_attr a{};
    a.prog_type = BPF_PROG_TYPE_TRACING;
    a.expected_attach_type = BPF_TRACE_FEXIT;
    a.attach_btf_id = function_id;
    a.insn_cnt = static_cast<uint32_t>(program.size());
    a.insns = reinterpret_cast<uint64_t>(program.data());
    a.license = reinterpret_cast<uint64_t>(license);
    a.log_level = 1;
    a.log_buf = reinterpret_cast<uint64_t>(log.data());
    a.log_size = static_cast<uint32_t>(log.size());
    snprintf(a.prog_name, sizeof(a.prog_name), "%s", name);
    const int fd = bpf_call(BPF_PROG_LOAD, &a);
    if (fd < 0) {
        error = std::string(strerror(errno));
        if (log[0]) error += ": " + std::string(log.data()).substr(0, 1200);
    }
    return fd;
}

static int attach_trace_probe(int program_fd, enum bpf_attach_type type,
                              std::string &error) {
    union bpf_attr a{};
    a.link_create.prog_fd = program_fd;
    a.link_create.attach_type = type;
    const int fd = bpf_call(BPF_LINK_CREATE, &a);
    if (fd < 0) error = strerror(errno);
    return fd;
}

static int attach_fexit_probe(int program_fd, std::string &error) {
    return attach_trace_probe(program_fd, BPF_TRACE_FEXIT, error);
}

static int attach_fentry_probe(int program_fd, std::string &error) {
    return attach_trace_probe(program_fd, BPF_TRACE_FENTRY, error);
}

static int attach_program(int cgroup_fd, int program_fd,
                          enum bpf_attach_type type, std::string &error) {
    union bpf_attr a{};
    a.link_create.prog_fd = program_fd;
    a.link_create.target_fd = cgroup_fd;
    a.link_create.attach_type = type;
    const int link_fd = bpf_call(BPF_LINK_CREATE, &a);
    if (link_fd < 0) error = strerror(errno);
    return link_fd;
}

} // namespace

BpfAttributor::~BpfAttributor() { stop(); }

bool BpfAttributor::start(std::string &error, bool persistent) {
    stop();
    error.clear();
    auto open_map = [&](uint32_t key_size, const char *name) {
        return persistent ? open_persistent_map(key_size, name, error)
                          : create_map(key_size, name);
    };
    map_fd_ = open_map(sizeof(BpfKey), "sentinel_conn");
    if (map_fd_ < 0) {
        error = "map creation: " +
            (error.empty() ? std::string(strerror(errno)) : error);
        stop(); return false;
    }
    candidate_map_fd_ = open_map(sizeof(BpfCandidateKey), "sentinel_cand");
    if (candidate_map_fd_ < 0) {
        error = "candidate map creation: " +
            (error.empty() ? std::string(strerror(errno)) : error);
        stop(); return false;
    }
    exact_map_fd_ = open_map(sizeof(BpfExactKey), "sentinel_exact");
    if (exact_map_fd_ < 0) {
        error = "exact map creation: " +
            (error.empty() ? std::string(strerror(errno)) : error);
        stop(); return false;
    }
    port_map_fd_ = open_map(sizeof(BpfPortKey), "sentinel_port");
    if (port_map_fd_ < 0) {
        error = "port map creation: " +
            (error.empty() ? std::string(strerror(errno)) : error);
        stop(); return false;
    }
    udp_entry_map_fd_ = open_map(sizeof(BpfPortKey), "sentinel_uentry");
    if (udp_entry_map_fd_ < 0) {
        error = "UDP entry map creation: " +
            (error.empty() ? std::string(strerror(errno)) : error);
        stop(); return false;
    }
    udp_entry_coarse_map_fd_ =
        open_map(sizeof(BpfUdpEntryKey), "sentinel_uentco");
    if (udp_entry_coarse_map_fd_ < 0) {
        error = "UDP entry index creation: " +
            (error.empty() ? std::string(strerror(errno)) : error);
        stop(); return false;
    }
    cookie_map_fd_ = open_map(sizeof(uint64_t), "sentinel_cookie");
    if (cookie_map_fd_ < 0) {
        error = "socket cookie map creation: " +
            (error.empty() ? std::string(strerror(errno)) : error);
        stop(); return false;
    }
    // This map is deliberately process-lifetime only. Persisting it across a
    // period with no exec hook attached would make its generations stale.
    exec_epoch_map_fd_ = create_exec_epoch_map();
    if (exec_epoch_map_fd_ < 0) {
        error = "exec epoch map creation: " + std::string(strerror(errno));
        stop(); return false;
    }
    exec_prog_fd_ = load_epoch_trace_program(exec_epoch_map_fd_, false, error);
    if (exec_prog_fd_ < 0) {
        error = "exec trace load: " + error; stop(); return false;
    }
    exec_link_fd_ = attach_raw_tracepoint(exec_prog_fd_, "sched_process_exec", error);
    if (exec_link_fd_ < 0) {
        error = "exec trace attach: " + error; stop(); return false;
    }
    exit_prog_fd_ = load_epoch_trace_program(exec_epoch_map_fd_, true, error);
    if (exit_prog_fd_ < 0) {
        error = "exit trace load: " + error; stop(); return false;
    }
    exit_link_fd_ = attach_raw_tracepoint(exit_prog_fd_, "sched_process_exit", error);
    if (exit_link_fd_ < 0) {
        error = "exit trace attach: " + error; stop(); return false;
    }
    const char *cgroup_path = "/sys/fs/cgroup";
#ifdef SENTINEL_BPF_TESTING
    // The privileged runtime harness places itself in a disposable child
    // cgroup. Production builds cannot redirect the root-cgroup attachment.
    static constexpr char TEST_CGROUP_PREFIX[] =
        "/sys/fs/cgroup/sentinel-bpf-test.";
    if (const char *test_path = getenv("SENTINEL_BPF_TEST_CGROUP");
        test_path && strncmp(test_path, TEST_CGROUP_PREFIX,
                             sizeof(TEST_CGROUP_PREFIX) - 1) == 0)
        cgroup_path = test_path;
#endif
    cgroup_fd_ = open(cgroup_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cgroup_fd_ < 0) { error = std::string("open root cgroup: ") + strerror(errno); stop(); return false; }

    prog4_fd_ = load_program(map_fd_, candidate_map_fd_, exact_map_fd_,
                             cookie_map_fd_, exec_epoch_map_fd_, false,
                             BPF_CGROUP_INET4_CONNECT,
                             "sentinel_v4", error);
    if (prog4_fd_ < 0) { error = "connect4 load: " + error; stop(); return false; }
    prog4_link_fd_ = attach_program(cgroup_fd_, prog4_fd_,
                                    BPF_CGROUP_INET4_CONNECT, error);
    if (prog4_link_fd_ < 0) {
        error = "connect4 attach: " + error; stop(); return false;
    }

    prog6_fd_ = load_program(map_fd_, candidate_map_fd_, exact_map_fd_,
                             cookie_map_fd_, exec_epoch_map_fd_, true,
                             BPF_CGROUP_INET6_CONNECT,
                             "sentinel_v6", error);
    if (prog6_fd_ < 0) { error = "connect6 load: " + error; stop(); return false; }
    prog6_link_fd_ = attach_program(cgroup_fd_, prog6_fd_,
                                    BPF_CGROUP_INET6_CONNECT, error);
    if (prog6_link_fd_ < 0) {
        error = "connect6 attach: " + error; stop(); return false;
    }

    // connect4/connect6 cover TCP and connected UDP sockets. The UDP sendmsg
    // hooks also capture connectionless sendto()/sendmsg() traffic.
    udp4_fd_ = load_program(map_fd_, candidate_map_fd_, exact_map_fd_,
                            cookie_map_fd_, exec_epoch_map_fd_, false,
                            BPF_CGROUP_UDP4_SENDMSG,
                            "sentinel_u4", error);
    if (udp4_fd_ < 0) { error = "udp4 sendmsg load: " + error; stop(); return false; }
    udp4_link_fd_ = attach_program(cgroup_fd_, udp4_fd_,
                                   BPF_CGROUP_UDP4_SENDMSG, error);
    if (udp4_link_fd_ < 0) {
        error = "udp4 sendmsg attach: " + error; stop(); return false;
    }

    udp6_fd_ = load_program(map_fd_, candidate_map_fd_, exact_map_fd_,
                            cookie_map_fd_, exec_epoch_map_fd_, true,
                            BPF_CGROUP_UDP6_SENDMSG,
                            "sentinel_u6", error);
    if (udp6_fd_ < 0) { error = "udp6 sendmsg load: " + error; stop(); return false; }
    udp6_link_fd_ = attach_program(cgroup_fd_, udp6_fd_,
                                   BPF_CGROUP_UDP6_SENDMSG, error);
    if (udp6_link_fd_ < 0) {
        error = "udp6 sendmsg attach: " + error; stop(); return false;
    }

    egress_fd_ = load_egress_program(exact_map_fd_, cookie_map_fd_, error);
    if (egress_fd_ < 0) { error = "egress load: " + error; stop(); return false; }
    egress_link_fd_ = attach_program(cgroup_fd_, egress_fd_,
                                     BPF_CGROUP_INET_EGRESS, error);
    if (egress_link_fd_ < 0) {
        error = "egress attach: " + error; stop(); return false;
    }

    const uint32_t udp_sendmsg_id = find_vmlinux_func_id("udp_sendmsg", error);
    if (!udp_sendmsg_id) { error = "udp-send probe BTF: " + error; stop(); return false; }
    const uint32_t udpv6_sendmsg_id = find_vmlinux_func_id("udpv6_sendmsg", error);
    if (!udpv6_sendmsg_id) { error = "udp6-send probe BTF: " + error; stop(); return false; }
    udp_entry_probe4_fd_ = load_udp_probe_program(
        udp_entry_map_fd_, udp_entry_coarse_map_fd_, exec_epoch_map_fd_,
        udp_sendmsg_id,
        BPF_TRACE_FENTRY, "sentinel_ue4", error);
    if (udp_entry_probe4_fd_ < 0) {
        error = "udp-send entry probe load: " + error; stop(); return false;
    }
    udp_entry_probe4_link_fd_ =
        attach_fentry_probe(udp_entry_probe4_fd_, error);
    if (udp_entry_probe4_link_fd_ < 0) {
        error = "udp-send entry probe attach: " + error; stop(); return false;
    }
    udp_probe4_fd_ = load_udp_probe_program(
        port_map_fd_, -1, exec_epoch_map_fd_, udp_sendmsg_id,
        BPF_TRACE_FEXIT, "sentinel_udp4", error);
    if (udp_probe4_fd_ < 0) {
        error = "udp-send probe load: " + error; stop(); return false;
    }
    udp_probe4_link_fd_ = attach_fexit_probe(udp_probe4_fd_, error);
    if (udp_probe4_link_fd_ < 0) {
        error = "udp-send probe attach: " + error; stop(); return false;
    }
    udp_entry_probe6_fd_ = load_udp_probe_program(
        udp_entry_map_fd_, udp_entry_coarse_map_fd_, exec_epoch_map_fd_,
        udpv6_sendmsg_id,
        BPF_TRACE_FENTRY, "sentinel_ue6", error);
    if (udp_entry_probe6_fd_ < 0) {
        error = "udp6-send entry probe load: " + error; stop(); return false;
    }
    udp_entry_probe6_link_fd_ =
        attach_fentry_probe(udp_entry_probe6_fd_, error);
    if (udp_entry_probe6_link_fd_ < 0) {
        error = "udp6-send entry probe attach: " + error; stop(); return false;
    }
    udp_probe6_fd_ = load_udp_probe_program(
        port_map_fd_, -1, exec_epoch_map_fd_, udpv6_sendmsg_id,
        BPF_TRACE_FEXIT, "sentinel_udp6", error);
    if (udp_probe6_fd_ < 0) {
        error = "udp6-send probe load: " + error; stop(); return false;
    }
    udp_probe6_link_fd_ = attach_fexit_probe(udp_probe6_fd_, error);
    if (udp_probe6_link_fd_ < 0) {
        error = "udp6-send probe attach: " + error; stop(); return false;
    }

    const uint32_t tcp_v4_connect_id =
        find_vmlinux_func_id("tcp_v4_connect", error);
    if (!tcp_v4_connect_id) {
        error = "tcp-connect probe BTF: " + error; stop(); return false;
    }
    const uint32_t tcp_v6_connect_id =
        find_vmlinux_func_id("tcp_v6_connect", error);
    if (!tcp_v6_connect_id) {
        error = "tcp6-connect probe BTF: " + error; stop(); return false;
    }
    tcp_probe4_fd_ = load_tcp_probe_program(
        exact_map_fd_, port_map_fd_, exec_epoch_map_fd_, tcp_v4_connect_id,
        false, "sentinel_tcp4", error);
    if (tcp_probe4_fd_ < 0) {
        error = "tcp-connect probe load: " + error; stop(); return false;
    }
    tcp_probe4_link_fd_ = attach_fexit_probe(tcp_probe4_fd_, error);
    if (tcp_probe4_link_fd_ < 0) {
        error = "tcp-connect probe attach: " + error; stop(); return false;
    }
    tcp_probe6_fd_ = load_tcp_probe_program(
        exact_map_fd_, port_map_fd_, exec_epoch_map_fd_, tcp_v6_connect_id,
        true, "sentinel_tcp6", error);
    if (tcp_probe6_fd_ < 0) {
        error = "tcp6-connect probe load: " + error; stop(); return false;
    }
    tcp_probe6_link_fd_ = attach_fexit_probe(tcp_probe6_fd_, error);
    if (tcp_probe6_link_fd_ < 0) {
        error = "tcp6-connect probe attach: " + error; stop(); return false;
    }

    provenance_ = std::make_unique<sentinel_provenance::KernelTelemetry>();
    uint32_t provenance_test_tgid = 0;
#ifdef SENTINEL_BPF_TESTING
    provenance_test_tgid = static_cast<uint32_t>(getpid());
#endif
    std::string provenance_detail;
    if (!provenance_->start(exec_epoch_map_fd_, provenance_test_tgid,
                            provenance_detail)) {
        // Provenance is intentionally optional and audit-only in 1.9.8.
        // Attribution remains fully operational when a syscall ABI, raw
        // tracepoint, ring buffer, or helper is unavailable.
        fprintf(stderr,
                "sentinel-daemon: provenance telemetry unavailable (%s); "
                "firewall attribution remains active\n",
                provenance_detail.c_str());
    }
    return true;
}

void BpfAttributor::stop() {
    if (provenance_) provenance_->stop();
    provenance_.reset();
    if (tcp_probe6_link_fd_ >= 0) close(tcp_probe6_link_fd_);
    if (tcp_probe4_link_fd_ >= 0) close(tcp_probe4_link_fd_);
    if (exit_link_fd_ >= 0) close(exit_link_fd_);
    if (exec_link_fd_ >= 0) close(exec_link_fd_);
    if (udp_entry_probe6_link_fd_ >= 0) close(udp_entry_probe6_link_fd_);
    if (udp_entry_probe4_link_fd_ >= 0) close(udp_entry_probe4_link_fd_);
    if (udp_probe6_link_fd_ >= 0) close(udp_probe6_link_fd_);
    if (udp_probe4_link_fd_ >= 0) close(udp_probe4_link_fd_);
    if (egress_link_fd_ >= 0) close(egress_link_fd_);
    if (udp6_link_fd_ >= 0) close(udp6_link_fd_);
    if (udp4_link_fd_ >= 0) close(udp4_link_fd_);
    if (prog6_link_fd_ >= 0) close(prog6_link_fd_);
    if (prog4_link_fd_ >= 0) close(prog4_link_fd_);
    if (egress_fd_ >= 0) close(egress_fd_);
    if (tcp_probe6_fd_ >= 0) close(tcp_probe6_fd_);
    if (tcp_probe4_fd_ >= 0) close(tcp_probe4_fd_);
    if (udp_entry_probe6_fd_ >= 0) close(udp_entry_probe6_fd_);
    if (udp_entry_probe4_fd_ >= 0) close(udp_entry_probe4_fd_);
    if (udp_probe6_fd_ >= 0) close(udp_probe6_fd_);
    if (udp_probe4_fd_ >= 0) close(udp_probe4_fd_);
    if (udp6_fd_ >= 0) close(udp6_fd_);
    if (udp4_fd_ >= 0) close(udp4_fd_);
    if (prog6_fd_ >= 0) close(prog6_fd_);
    if (prog4_fd_ >= 0) close(prog4_fd_);
    if (exec_prog_fd_ >= 0) close(exec_prog_fd_);
    if (exit_prog_fd_ >= 0) close(exit_prog_fd_);
    if (cgroup_fd_ >= 0) close(cgroup_fd_);
    if (exact_map_fd_ >= 0) close(exact_map_fd_);
    if (port_map_fd_ >= 0) close(port_map_fd_);
    if (udp_entry_map_fd_ >= 0) close(udp_entry_map_fd_);
    if (udp_entry_coarse_map_fd_ >= 0) close(udp_entry_coarse_map_fd_);
    if (cookie_map_fd_ >= 0) close(cookie_map_fd_);
    if (candidate_map_fd_ >= 0) close(candidate_map_fd_);
    if (map_fd_ >= 0) close(map_fd_);
    if (exec_epoch_map_fd_ >= 0) close(exec_epoch_map_fd_);
    exit_link_fd_ = exit_prog_fd_ = exec_link_fd_ = exec_prog_fd_ =
        exec_epoch_map_fd_ = -1;
    tcp_probe6_link_fd_ = tcp_probe4_link_fd_ =
        udp_entry_probe6_link_fd_ = udp_entry_probe4_link_fd_ =
        udp_probe6_link_fd_ = udp_probe4_link_fd_ = egress_link_fd_ =
        udp6_link_fd_ = udp4_link_fd_ = prog6_link_fd_ = prog4_link_fd_ =
        tcp_probe6_fd_ = tcp_probe4_fd_ =
        udp_entry_probe6_fd_ = udp_entry_probe4_fd_ =
        udp_probe6_fd_ = udp_probe4_fd_ =
        egress_fd_ = udp6_fd_ = udp4_fd_ =
        prog6_fd_ = prog4_fd_ = cgroup_fd_ = cookie_map_fd_ =
        udp_entry_coarse_map_fd_ = udp_entry_map_fd_ = port_map_fd_ =
        exact_map_fd_ =
        candidate_map_fd_ = map_fd_ = -1;
}

bool BpfAttributor::provenance_active() const {
    return provenance_ && provenance_->active();
}

int BpfAttributor::provenance_poll_fd() const {
    return provenance_ ? provenance_->poll_fd() : -1;
}

size_t BpfAttributor::drain_provenance_events(
    std::vector<sentinel_provenance::KernelEvent> &events, size_t maximum) {
    return provenance_ ? provenance_->drain(events, maximum) : 0;
}

sentinel_provenance::KernelTransportStats
BpfAttributor::provenance_transport_stats() const {
    return provenance_ ? provenance_->stats()
                       : sentinel_provenance::KernelTransportStats{};
}

std::string BpfAttributor::provenance_status() const {
    return provenance_ ? provenance_->status() : "unavailable";
}

bool BpfAttributor::lookup_candidates(
    const ParsedTransportPacket &packet, uint32_t uid,
    std::vector<BpfProcessIdentity> &identities,
    BpfLookupDiagnostics *diagnostics) {
    identities.clear();
    if (diagnostics) *diagnostics = {};
    if (map_fd_ < 0 || candidate_map_fd_ < 0 || exact_map_fd_ < 0 ||
        port_map_fd_ < 0 || udp_entry_map_fd_ < 0 ||
        udp_entry_coarse_map_fd_ < 0)
        return false;
    BpfKey key{};
    key.family = packet.ipv6 ? AF_INET6 : AF_INET;
    key.uid = uid;
    memcpy(key.addr, packet.dst_addr_words, sizeof(key.addr));
    key.port_be = packet.dst_port_be;
    key.protocol = packet.protocol;
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const uint64_t now = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + ts.tv_nsec;
    auto recent = [&](const BpfValue &value,
                      bool allow_tcp_connect_lifetime = false) {
        static constexpr uint64_t SHORT_OBSERVATION_NS = 3000000000ULL;
        // Linux SYN retries can legitimately arrive well after the short
        // source-port reuse window. Connect evidence remains tied to a live
        // TGID and exec generation, and destination collisions are poisoned
        // or enumerated before policy is applied. Keep it only for the
        // bounded kernel retransmission lifetime; exact TCP port records stay
        // on SHORT_OBSERVATION_NS below.
        static constexpr uint64_t TCP_CONNECT_OBSERVATION_NS =
            180ULL * 1000000000ULL;
        static constexpr uint64_t CONNECTED_UDP_OBSERVATION_NS =
            30ULL * 24ULL * 60ULL * 60ULL * 1000000000ULL;
        uint64_t max_age = SHORT_OBSERVATION_NS;
        if (packet.protocol == IPPROTO_UDP && (value.reserved & 1U))
            max_age = CONNECTED_UDP_OBSERVATION_NS;
        else if (packet.protocol == IPPROTO_TCP &&
                 allow_tcp_connect_lifetime && (value.reserved & 1U))
            max_age = TCP_CONNECT_OBSERVATION_NS;
        return value.tgid && value.uid == uid && value.timestamp_ns <= now &&
               now - value.timestamp_ns <= max_age;
    };
    auto append = [&](const BpfValue &value, const char *source,
                      bool allow_tcp_connect_lifetime = false) {
        if (!recent(value, allow_tcp_connect_lifetime)) return;
        for (const auto &known : identities)
            if (known.tgid == value.tgid) return;
        BpfProcessIdentity identity;
        identity.tgid = value.tgid;
        identity.pid = value.pid;
        identity.uid = value.uid;
        identity.observed_ns = value.timestamp_ns;
        identity.exec_epoch = value.exec_epoch;
        identity.connected_observation = (value.reserved & 1U) != 0;
        identity.observation_source = source ? source : "unknown";
        identity.comm.assign(value.comm, strnlen(value.comm, sizeof(value.comm)));
        identities.push_back(std::move(identity));
    };
    auto erase_key = [](int map_fd, const void *map_key) {
        union bpf_attr deletion{};
        deletion.map_fd = map_fd;
        deletion.key = reinterpret_cast<uint64_t>(map_key);
        (void)bpf_call(BPF_MAP_DELETE_ELEM, &deletion);
    };

    // udp_sendmsg entry runs synchronously in the sending task before the
    // packet can reach OUTPUT/NFQUEUE. For an already-bound service socket it
    // supplies a fresh UID/TGID/source-port/exec-generation identity even when
    // the destination-level cgroup observation is absent or still names a
    // process that exited long ago. The collision-safe coarse index keeps the
    // normal path O(1); only a stale/collided port walks the bounded candidate
    // map, which is healed after one unique fresh sender is recovered.
    if (packet.protocol == IPPROTO_UDP && packet.src_port != 0) {
        if (diagnostics) diagnostics->udp_entry_port_checked = true;
        BpfUdpEntryKey entry_key{uid, packet.src_port, IPPROTO_UDP};
        BpfValue direct{};
        union bpf_attr direct_lookup{};
        direct_lookup.map_fd = udp_entry_coarse_map_fd_;
        direct_lookup.key = reinterpret_cast<uint64_t>(&entry_key);
        direct_lookup.value = reinterpret_cast<uint64_t>(&direct);
        if (bpf_call(BPF_MAP_LOOKUP_ELEM, &direct_lookup) == 0) {
            if (diagnostics) diagnostics->udp_entry_port_hit = true;
            if (recent(direct)) {
                append(direct, "udp-entry-port-map");
                if (diagnostics)
                    diagnostics->udp_entry_port_matches = identities.size();
                return !identities.empty();
            }
            erase_key(udp_entry_coarse_map_fd_, &entry_key);
        }

        if (diagnostics) diagnostics->udp_entry_candidate_scan = true;
        BpfPortKey previous{}, next{};
        bool have_previous = false;
        BpfValue recovered{};
        constexpr size_t MAX_ENTRY_MAP_WALK = 8192;
        constexpr size_t MAX_ENTRY_MATCHES = 64;
        for (size_t walked = 0; walked < MAX_ENTRY_MAP_WALK; ++walked) {
            union bpf_attr next_attr{};
            next_attr.map_fd = udp_entry_map_fd_;
            next_attr.key = have_previous
                ? reinterpret_cast<uint64_t>(&previous) : 0;
            next_attr.next_key = reinterpret_cast<uint64_t>(&next);
            if (bpf_call(BPF_MAP_GET_NEXT_KEY, &next_attr) != 0) break;

            if (next.uid == uid && next.src_port == packet.src_port &&
                next.protocol == IPPROTO_UDP) {
                BpfValue entry{};
                union bpf_attr entry_lookup{};
                entry_lookup.map_fd = udp_entry_map_fd_;
                entry_lookup.key = reinterpret_cast<uint64_t>(&next);
                entry_lookup.value = reinterpret_cast<uint64_t>(&entry);
                if (bpf_call(BPF_MAP_LOOKUP_ELEM, &entry_lookup) == 0 &&
                    entry.tgid == next.tgid && recent(entry)) {
                    append(entry, "udp-entry-port-map");
                    recovered = entry;
                    if (identities.size() > MAX_ENTRY_MATCHES) {
                        identities.clear();
                        break;
                    }
                }
            }
            previous = next;
            have_previous = true;
        }
        if (diagnostics)
            diagnostics->udp_entry_port_matches = identities.size();
        if (identities.size() == 1) {
            union bpf_attr heal{};
            heal.map_fd = udp_entry_coarse_map_fd_;
            heal.key = reinterpret_cast<uint64_t>(&entry_key);
            heal.value = reinterpret_cast<uint64_t>(&recovered);
            heal.flags = BPF_ANY;
            (void)bpf_call(BPF_MAP_UPDATE_ELEM, &heal);
        }
        if (!identities.empty()) return true;
    }

    // Prefer the source-port key captured from ctx->sk. Unlike the destination
    // map, this remains unambiguous when several applications use the same
    // QUIC/CDN endpoint. Any stale or poisoned exact record fails closed into
    // the /proc tuple fallback instead of trusting a different coarse sender.
    uint32_t stale_exact_tgid = 0;
    if (packet.src_port != 0) {
        if (diagnostics) diagnostics->exact_checked = true;
        BpfExactKey exact_key{key, packet.src_port};
        if (packet.protocol == IPPROTO_TCP) {
            memset(exact_key.coarse.addr, 0, sizeof(exact_key.coarse.addr));
            exact_key.coarse.port_be = 0;
        }
        BpfValue exact{};
        union bpf_attr exact_lookup{};
        exact_lookup.map_fd = exact_map_fd_;
        exact_lookup.key = reinterpret_cast<uint64_t>(&exact_key);
        exact_lookup.value = reinterpret_cast<uint64_t>(&exact);
        if (bpf_call(BPF_MAP_LOOKUP_ELEM, &exact_lookup) == 0) {
            if (diagnostics) diagnostics->exact_hit = true;
            if (recent(exact)) {
                append(exact, "exact-port-map");
                // NFQUEUE may already hold several packets from one UDP burst.
                // Keep this short-lived tuple observation so one packet cannot
                // consume the identity needed by its queued siblings. The
                // cgroup egress hook replaces it before a reused tuple's next
                // packet reaches netfilter, and recent() bounds the fallback.
                return !identities.empty();
            }
            erase_key(exact_map_fd_, &exact_key);
            // A short UDP sendmsg observation can expire while the durable
            // connect observation remains authoritative. Accept the coarse
            // UDP value below only if it names this exact same TGID. A stale
            // TCP source-port record is different: ephemeral ports are
            // routinely reused, and cgroup skb egress may run only after an
            // OUTPUT NFQUEUE verdict. It therefore cannot veto the fresh
            // connect-time candidate for the new socket.
            if (packet.protocol == IPPROTO_UDP && !exact.tgid)
                return false;
            if (packet.protocol == IPPROTO_UDP)
                stale_exact_tgid = exact.tgid;
        }
    }

    BpfValue coarse{};
    union bpf_attr lookup{};
    lookup.map_fd = map_fd_;
    lookup.key = reinterpret_cast<uint64_t>(&key);
    lookup.value = reinterpret_cast<uint64_t>(&coarse);
    const bool have_coarse = bpf_call(BPF_MAP_LOOKUP_ELEM, &lookup) == 0;
    if (diagnostics) diagnostics->coarse_hit = have_coarse;
    if (have_coarse && recent(coarse, true)) {
        if (stale_exact_tgid && coarse.tgid != stale_exact_tgid) return false;
        append(coarse, "destination-map", true);
        return true;
    }
    if (have_coarse) erase_key(map_fd_, &key);
    if (stale_exact_tgid) return false;

    // A poisoned/stale coarse observation means several same-UID processes
    // reached the same destination or an established UDP stream left old
    // state behind. Enumerate the per-TGID index only on this exceptional path.
    BpfCandidateKey previous{}, next{};
    if (diagnostics) diagnostics->candidate_scan = true;
    bool have_previous = false;
    constexpr size_t MAX_MAP_WALK = 8192;
    constexpr size_t MAX_MATCHES = 64;
    for (size_t walked = 0; walked < MAX_MAP_WALK; ++walked) {
        union bpf_attr next_attr{};
        next_attr.map_fd = candidate_map_fd_;
        next_attr.key = have_previous
            ? reinterpret_cast<uint64_t>(&previous) : 0;
        next_attr.next_key = reinterpret_cast<uint64_t>(&next);
        if (bpf_call(BPF_MAP_GET_NEXT_KEY, &next_attr) != 0) break;

        BpfValue candidate{};
        union bpf_attr candidate_lookup{};
        candidate_lookup.map_fd = candidate_map_fd_;
        candidate_lookup.key = reinterpret_cast<uint64_t>(&next);
        candidate_lookup.value = reinterpret_cast<uint64_t>(&candidate);
        if (memcmp(&next.coarse, &key, sizeof(key)) == 0 &&
            bpf_call(BPF_MAP_LOOKUP_ELEM, &candidate_lookup) == 0) {
            if (recent(candidate, true)) {
                append(candidate, "candidate-map", true);
                if (identities.size() > MAX_MATCHES) {
                    identities.clear();
                    break;
                }
            }
        }
        previous = next;
        have_previous = true;
    }

    // Connected UDP reaches udp_sendmsg only after the kernel assigns its
    // implicit source port. A pre-netfilter kprobe records that port by TGID;
    // use it to select one sender from same-destination candidates.
    if (packet.protocol == IPPROTO_UDP && packet.src_port != 0 &&
        identities.size() > 1) {
        if (diagnostics) diagnostics->port_checked = true;
        std::vector<BpfProcessIdentity> port_matches;
        for (BpfProcessIdentity identity : identities) {
            BpfPortKey port_key{uid, identity.tgid, packet.src_port,
                                IPPROTO_UDP};
            BpfValue port_value{};
            union bpf_attr port_lookup{};
            port_lookup.map_fd = port_map_fd_;
            port_lookup.key = reinterpret_cast<uint64_t>(&port_key);
            port_lookup.value = reinterpret_cast<uint64_t>(&port_value);
            if (bpf_call(BPF_MAP_LOOKUP_ELEM, &port_lookup) == 0) {
                if (port_value.tgid == identity.tgid && recent(port_value)) {
                    identity.observation_source += "+udp-port-return-map";
                    port_matches.push_back(identity);
                } else
                    erase_key(port_map_fd_, &port_key);
            }
        }
        if (diagnostics) diagnostics->port_matches = port_matches.size();
        if (port_matches.size() == 1) identities = std::move(port_matches);
    }
    // Candidate observations are intentionally retained. NFQUEUE can deliver
    // the packet before udp_sendmsg's fexit records an auto-bound port, and
    // the daemon retries attribution for 500 ms. Removing candidates on the
    // first ambiguous lookup would make that return-time observation useless.
    // The LRU bound and timestamp checks expire unused entries safely.
    return !identities.empty();
}

bool BpfAttributor::exec_epoch_matches(uint32_t tgid,
                                       uint64_t expected_epoch) const {
    uint64_t current = 0;
    if (!current_exec_epoch(tgid, current))
        return expected_epoch == 0;
    return current == expected_epoch;
}

bool BpfAttributor::current_exec_epoch(uint32_t tgid, uint64_t &epoch) const {
    if (exec_epoch_map_fd_ < 0 || !tgid) return false;
    epoch = 0;
    union bpf_attr lookup{};
    lookup.map_fd = exec_epoch_map_fd_;
    lookup.key = reinterpret_cast<uint64_t>(&tgid);
    lookup.value = reinterpret_cast<uint64_t>(&epoch);
    return bpf_call(BPF_MAP_LOOKUP_ELEM, &lookup) == 0;
}

bool BpfAttributor::lookup(const ParsedTransportPacket &packet, uint32_t uid,
                           BpfProcessIdentity &identity) {
    std::vector<BpfProcessIdentity> identities;
    if (!lookup_candidates(packet, uid, identities) || identities.size() != 1)
        return false;
    identity = std::move(identities.front());
    return true;
}

#ifdef SENTINEL_BPF_TESTING
bool BpfAttributor::has_port_observation(uint32_t uid, uint32_t tgid,
                                         uint16_t src_port) {
    if (port_map_fd_ < 0 || !src_port) return false;
    BpfPortKey key{uid, tgid, src_port, IPPROTO_UDP};
    BpfValue value{};
    union bpf_attr lookup{};
    lookup.map_fd = port_map_fd_;
    lookup.key = reinterpret_cast<uint64_t>(&key);
    lookup.value = reinterpret_cast<uint64_t>(&value);
    return bpf_call(BPF_MAP_LOOKUP_ELEM, &lookup) == 0 &&
           value.uid == uid && value.tgid == tgid;
}

bool BpfAttributor::has_udp_entry_observation(uint32_t uid, uint32_t tgid,
                                              uint16_t src_port) {
    if (udp_entry_map_fd_ < 0 || !src_port) return false;
    BpfPortKey key{uid, tgid, src_port, IPPROTO_UDP};
    BpfValue value{};
    union bpf_attr lookup{};
    lookup.map_fd = udp_entry_map_fd_;
    lookup.key = reinterpret_cast<uint64_t>(&key);
    lookup.value = reinterpret_cast<uint64_t>(&value);
    return bpf_call(BPF_MAP_LOOKUP_ELEM, &lookup) == 0 &&
           value.uid == uid && value.tgid == tgid;
}

bool BpfAttributor::has_tcp_port_observation(uint32_t uid, uint32_t tgid,
                                             uint16_t src_port) {
    if (port_map_fd_ < 0 || !src_port) return false;
    BpfPortKey key{uid, tgid, src_port, IPPROTO_TCP};
    BpfValue value{};
    union bpf_attr lookup{};
    lookup.map_fd = port_map_fd_;
    lookup.key = reinterpret_cast<uint64_t>(&key);
    lookup.value = reinterpret_cast<uint64_t>(&value);
    return bpf_call(BPF_MAP_LOOKUP_ELEM, &lookup) == 0 &&
           value.uid == uid && value.tgid == tgid;
}

bool BpfAttributor::has_cookie_observation(uint64_t cookie, uint32_t uid,
                                           uint32_t tgid) {
    if (cookie_map_fd_ < 0 || !cookie) return false;
    BpfValue value{};
    union bpf_attr lookup{};
    lookup.map_fd = cookie_map_fd_;
    lookup.key = reinterpret_cast<uint64_t>(&cookie);
    lookup.value = reinterpret_cast<uint64_t>(&value);
    return bpf_call(BPF_MAP_LOOKUP_ELEM, &lookup) == 0 &&
           value.uid == uid && value.tgid == tgid;
}

bool BpfAttributor::has_exact_observation(
        const ParsedTransportPacket &packet, uint32_t uid, uint32_t tgid) {
    if (exact_map_fd_ < 0 || !packet.src_port || !tgid) return false;
    BpfKey coarse{};
    coarse.family = packet.ipv6 ? AF_INET6 : AF_INET;
    coarse.uid = uid;
    memcpy(coarse.addr, packet.dst_addr_words, sizeof(coarse.addr));
    coarse.port_be = packet.dst_port_be;
    coarse.protocol = packet.protocol;
    if (packet.protocol == IPPROTO_TCP) {
        memset(coarse.addr, 0, sizeof(coarse.addr));
        coarse.port_be = 0;
    }
    BpfExactKey key{coarse, packet.src_port};
    BpfValue value{};
    union bpf_attr lookup{};
    lookup.map_fd = exact_map_fd_;
    lookup.key = reinterpret_cast<uint64_t>(&key);
    lookup.value = reinterpret_cast<uint64_t>(&value);
    return bpf_call(BPF_MAP_LOOKUP_ELEM, &lookup) == 0 &&
           value.uid == uid && value.tgid == tgid;
}

bool BpfAttributor::age_tcp_exact_observation(
        const ParsedTransportPacket &packet, uint32_t uid,
        uint64_t age_ns, bool clear_owner) {
    if (exact_map_fd_ < 0 || packet.protocol != IPPROTO_TCP ||
        !packet.src_port)
        return false;
    BpfKey coarse{};
    coarse.family = packet.ipv6 ? AF_INET6 : AF_INET;
    coarse.uid = uid;
    coarse.protocol = IPPROTO_TCP;
    BpfExactKey key{coarse, packet.src_port};
    BpfValue value{};
    union bpf_attr lookup{};
    lookup.map_fd = exact_map_fd_;
    lookup.key = reinterpret_cast<uint64_t>(&key);
    lookup.value = reinterpret_cast<uint64_t>(&value);
    if (bpf_call(BPF_MAP_LOOKUP_ELEM, &lookup) != 0) return false;
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const uint64_t now = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
                         static_cast<uint64_t>(ts.tv_nsec);
    value.timestamp_ns = age_ns < now ? now - age_ns : 1;
    if (clear_owner) {
        value.tgid = 0;
        value.pid = 0;
    }
    union bpf_attr update{};
    update.map_fd = exact_map_fd_;
    update.key = reinterpret_cast<uint64_t>(&key);
    update.value = reinterpret_cast<uint64_t>(&value);
    update.flags = BPF_EXIST;
    return bpf_call(BPF_MAP_UPDATE_ELEM, &update) == 0;
}

bool BpfAttributor::age_tcp_connect_observation(
        const ParsedTransportPacket &packet, uint32_t uid, uint32_t tgid,
        uint64_t age_ns) {
    if (map_fd_ < 0 || candidate_map_fd_ < 0 ||
        packet.protocol != IPPROTO_TCP || !tgid)
        return false;
    BpfKey key{};
    key.family = packet.ipv6 ? AF_INET6 : AF_INET;
    key.uid = uid;
    memcpy(key.addr, packet.dst_addr_words, sizeof(key.addr));
    key.port_be = packet.dst_port_be;
    key.protocol = IPPROTO_TCP;
    BpfCandidateKey candidate_key{key, tgid};
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const uint64_t now = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
                         static_cast<uint64_t>(ts.tv_nsec);
    const uint64_t aged = age_ns < now ? now - age_ns : 1;
    auto age_value = [&](int map_fd, const void *map_key) {
        BpfValue value{};
        union bpf_attr lookup{};
        lookup.map_fd = map_fd;
        lookup.key = reinterpret_cast<uint64_t>(map_key);
        lookup.value = reinterpret_cast<uint64_t>(&value);
        if (bpf_call(BPF_MAP_LOOKUP_ELEM, &lookup) != 0) return false;
        value.timestamp_ns = aged;
        union bpf_attr update{};
        update.map_fd = map_fd;
        update.key = reinterpret_cast<uint64_t>(map_key);
        update.value = reinterpret_cast<uint64_t>(&value);
        update.flags = BPF_EXIST;
        return bpf_call(BPF_MAP_UPDATE_ELEM, &update) == 0;
    };
    return age_value(map_fd_, &key) &&
           age_value(candidate_map_fd_, &candidate_key);
}

bool BpfAttributor::drop_udp_destination_observations(
        const ParsedTransportPacket &packet, uint32_t uid, uint32_t tgid) {
    if (candidate_map_fd_ < 0 || exact_map_fd_ < 0 ||
        packet.protocol != IPPROTO_UDP || !packet.src_port || !tgid)
        return false;
    BpfKey coarse{};
    coarse.family = packet.ipv6 ? AF_INET6 : AF_INET;
    coarse.uid = uid;
    memcpy(coarse.addr, packet.dst_addr_words, sizeof(coarse.addr));
    coarse.port_be = packet.dst_port_be;
    coarse.protocol = IPPROTO_UDP;
    BpfCandidateKey candidate{coarse, tgid};
    union bpf_attr delete_candidate{};
    delete_candidate.map_fd = candidate_map_fd_;
    delete_candidate.key = reinterpret_cast<uint64_t>(&candidate);
    if (bpf_call(BPF_MAP_DELETE_ELEM, &delete_candidate) != 0) return false;

    BpfExactKey exact{coarse, packet.src_port};
    union bpf_attr delete_exact{};
    delete_exact.map_fd = exact_map_fd_;
    delete_exact.key = reinterpret_cast<uint64_t>(&exact);
    if (bpf_call(BPF_MAP_DELETE_ELEM, &delete_exact) != 0 && errno != ENOENT)
        return false;
    return true;
}

#endif
