#include "provenance_bpf.hpp"

#include <linux/bpf.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <unistd.h>

#include <atomic>
#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace sentinel_provenance {
namespace {

constexpr uint32_t RING_BYTES = 1u << 20;
constexpr uint32_t MAX_PENDING = 8192;
constexpr uint32_t RING_BUSY = 1u << 31;
constexpr uint32_t RING_DISCARD = 1u << 30;
constexpr uint32_t RING_LENGTH_MASK = ~(RING_BUSY | RING_DISCARD);

struct TransportCounters {
    uint64_t emitted;
    uint64_t dropped;
};

struct RingHeader {
    uint32_t length;
    uint32_t page_offset;
};

static int bpf_call(enum bpf_cmd command, union bpf_attr *attribute) {
    return static_cast<int>(
        syscall(__NR_bpf, command, attribute, sizeof(*attribute)));
}

static bpf_insn raw(uint8_t code, uint8_t destination, uint8_t source,
                    int16_t offset, int32_t immediate) {
    bpf_insn instruction{};
    instruction.code = code;
    instruction.dst_reg = destination;
    instruction.src_reg = source;
    instruction.off = offset;
    instruction.imm = immediate;
    return instruction;
}

static void mov_reg(std::vector<bpf_insn> &program, uint8_t destination,
                    uint8_t source) {
    program.push_back(raw(BPF_ALU64 | BPF_MOV | BPF_X, destination, source,
                          0, 0));
}

static void mov_imm(std::vector<bpf_insn> &program, uint8_t destination,
                    int32_t immediate) {
    program.push_back(raw(BPF_ALU64 | BPF_MOV | BPF_K, destination, 0, 0,
                          immediate));
}

static void add_imm(std::vector<bpf_insn> &program, uint8_t destination,
                    int32_t immediate) {
    program.push_back(raw(BPF_ALU64 | BPF_ADD | BPF_K, destination, 0, 0,
                          immediate));
}

static void and_imm(std::vector<bpf_insn> &program, uint8_t destination,
                    int32_t immediate) {
    program.push_back(raw(BPF_ALU64 | BPF_AND | BPF_K, destination, 0, 0,
                          immediate));
}

static void rsh_imm(std::vector<bpf_insn> &program, uint8_t destination,
                    int32_t immediate) {
    program.push_back(raw(BPF_ALU64 | BPF_RSH | BPF_K, destination, 0, 0,
                          immediate));
}

static void load_h(std::vector<bpf_insn> &program, uint8_t destination,
                   uint8_t source, int16_t offset) {
    program.push_back(raw(BPF_LDX | BPF_MEM | BPF_H, destination, source,
                          offset, 0));
}

static void load_dw(std::vector<bpf_insn> &program, uint8_t destination,
                    uint8_t source, int16_t offset) {
    program.push_back(raw(BPF_LDX | BPF_MEM | BPF_DW, destination, source,
                          offset, 0));
}

static void store_h(std::vector<bpf_insn> &program, uint8_t destination,
                    int16_t offset, uint8_t source) {
    program.push_back(raw(BPF_STX | BPF_MEM | BPF_H, destination, source,
                          offset, 0));
}

static void store_w(std::vector<bpf_insn> &program, uint8_t destination,
                    int16_t offset, uint8_t source) {
    program.push_back(raw(BPF_STX | BPF_MEM | BPF_W, destination, source,
                          offset, 0));
}

static void store_dw(std::vector<bpf_insn> &program, uint8_t destination,
                     int16_t offset, uint8_t source) {
    program.push_back(raw(BPF_STX | BPF_MEM | BPF_DW, destination, source,
                          offset, 0));
}

static void store_imm_w(std::vector<bpf_insn> &program, uint8_t destination,
                        int16_t offset, int32_t immediate) {
    program.push_back(raw(BPF_ST | BPF_MEM | BPF_W, destination, 0, offset,
                          immediate));
}

static void zero_dw(std::vector<bpf_insn> &program, int16_t offset) {
    program.push_back(raw(BPF_ST | BPF_MEM | BPF_DW, BPF_REG_10, 0, offset,
                          0));
}

static void helper(std::vector<bpf_insn> &program, int32_t identifier) {
    program.push_back(raw(BPF_JMP | BPF_CALL, 0, 0, 0, identifier));
}

static void load_map_fd(std::vector<bpf_insn> &program, uint8_t destination,
                        int descriptor) {
    program.push_back(raw(BPF_LD | BPF_DW | BPF_IMM, destination,
                          BPF_PSEUDO_MAP_FD, 0, descriptor));
    program.push_back(raw(0, 0, 0, 0, 0));
}

static size_t jump_eq_imm(std::vector<bpf_insn> &program, uint8_t reg,
                          int32_t immediate) {
    const size_t at = program.size();
    program.push_back(raw(BPF_JMP | BPF_JEQ | BPF_K, reg, 0, 0, immediate));
    return at;
}

static size_t jump_ne_imm(std::vector<bpf_insn> &program, uint8_t reg,
                          int32_t immediate) {
    const size_t at = program.size();
    program.push_back(raw(BPF_JMP | BPF_JNE | BPF_K, reg, 0, 0, immediate));
    return at;
}

static size_t jump_sge_imm(std::vector<bpf_insn> &program, uint8_t reg,
                           int32_t immediate) {
    const size_t at = program.size();
    program.push_back(raw(BPF_JMP | BPF_JSGE | BPF_K, reg, 0, 0, immediate));
    return at;
}

static size_t jump_always(std::vector<bpf_insn> &program) {
    const size_t at = program.size();
    program.push_back(raw(BPF_JMP | BPF_JA, 0, 0, 0, 0));
    return at;
}

static void patch(std::vector<bpf_insn> &program, size_t jump, size_t target) {
    program[jump].off = static_cast<int16_t>(target - jump - 1);
}

static constexpr int16_t member_offset(int16_t base, size_t member) {
    return static_cast<int16_t>(static_cast<int>(base) +
                                static_cast<int>(member));
}

static void atomic_add(std::vector<bpf_insn> &program, uint8_t destination,
                       int16_t offset, uint8_t source) {
    program.push_back(raw(BPF_STX | BPF_XADD | BPF_DW, destination, source,
                          offset, 0));
}

#if defined(__x86_64__)
static constexpr size_t SYSCALL_ARGUMENT_OFFSETS[] = {
    offsetof(user_regs_struct, rdi), offsetof(user_regs_struct, rsi),
    offsetof(user_regs_struct, rdx), offsetof(user_regs_struct, r10),
    offsetof(user_regs_struct, r8), offsetof(user_regs_struct, r9),
};
#endif

static size_t probe_register(std::vector<bpf_insn> &program,
                             int16_t destination_offset,
                             size_t register_offset) {
    mov_reg(program, BPF_REG_1, BPF_REG_10);
    add_imm(program, BPF_REG_1, destination_offset);
    mov_imm(program, BPF_REG_2, sizeof(uint64_t));
    mov_reg(program, BPF_REG_3, BPF_REG_8);
    add_imm(program, BPF_REG_3, static_cast<int32_t>(register_offset));
    helper(program, BPF_FUNC_probe_read_kernel);
    return jump_ne_imm(program, BPF_REG_0, 0);
}

static void counter_add(std::vector<bpf_insn> &program, int counter_map_fd,
                        int16_t field_offset) {
    constexpr int16_t KEY = -144;
    zero_dw(program, KEY);
    load_map_fd(program, BPF_REG_1, counter_map_fd);
    mov_reg(program, BPF_REG_2, BPF_REG_10);
    add_imm(program, BPF_REG_2, KEY);
    helper(program, BPF_FUNC_map_lookup_elem);
    const size_t absent = jump_eq_imm(program, BPF_REG_0, 0);
    mov_imm(program, BPF_REG_1, 1);
    atomic_add(program, BPF_REG_0, field_offset, BPF_REG_1);
    patch(program, absent, program.size());
}

static std::vector<bpf_insn> make_enter_program(int pending_map_fd,
                                                int exec_map_fd,
                                                uint32_t test_tgid) {
    constexpr int16_t ARGS = -48;
    constexpr int16_t EVENT = -128;
    constexpr int16_t KEY = -136;
    std::vector<bpf_insn> program;

#if !defined(__x86_64__)
    mov_imm(program, BPF_REG_0, 0);
    program.push_back(raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
    return program;
#else
    mov_reg(program, BPF_REG_6, BPF_REG_1);
    size_t wrong_test_tgid = 0;
    if (test_tgid != 0) {
        helper(program, BPF_FUNC_get_current_pid_tgid);
        rsh_imm(program, BPF_REG_0, 32);
        wrong_test_tgid = jump_ne_imm(
            program, BPF_REG_0, static_cast<int32_t>(test_tgid));
    }

    load_dw(program, BPF_REG_5, BPF_REG_6, 8);
    const size_t mmap_jump = jump_eq_imm(program, BPF_REG_5, __NR_mmap);
    const size_t mprotect_jump = jump_eq_imm(program, BPF_REG_5, __NR_mprotect);
    const size_t munmap_jump = jump_eq_imm(program, BPF_REG_5, __NR_munmap);
    const size_t ptrace_jump = jump_eq_imm(program, BPF_REG_5, __NR_ptrace);
    const size_t process_write_jump =
        jump_eq_imm(program, BPF_REG_5, __NR_process_vm_writev);
    const size_t unrecognized = jump_always(program);

    const size_t mmap_label = program.size();
    mov_imm(program, BPF_REG_7, static_cast<int32_t>(EventKind::Mmap));
    const size_t mmap_common = jump_always(program);
    const size_t mprotect_label = program.size();
    mov_imm(program, BPF_REG_7, static_cast<int32_t>(EventKind::Mprotect));
    const size_t mprotect_common = jump_always(program);
    const size_t munmap_label = program.size();
    mov_imm(program, BPF_REG_7, static_cast<int32_t>(EventKind::Munmap));
    const size_t munmap_common = jump_always(program);
    const size_t ptrace_label = program.size();
    mov_imm(program, BPF_REG_7, static_cast<int32_t>(EventKind::Ptrace));
    const size_t ptrace_common = jump_always(program);
    const size_t process_write_label = program.size();
    mov_imm(program, BPF_REG_7,
            static_cast<int32_t>(EventKind::ProcessVmWrite));
    const size_t process_write_common = jump_always(program);

    const size_t common = program.size();
    load_dw(program, BPF_REG_8, BPF_REG_6, 0);
    std::vector<size_t> read_failures;
    for (size_t i = 0; i < 6; ++i)
        read_failures.push_back(probe_register(
            program, static_cast<int16_t>(ARGS + i * sizeof(uint64_t)),
            SYSCALL_ARGUMENT_OFFSETS[i]));

    const size_t mmap_exec_check = jump_eq_imm(
        program, BPF_REG_7, static_cast<int32_t>(EventKind::Mmap));
    const size_t mprotect_exec_check = jump_eq_imm(
        program, BPF_REG_7, static_cast<int32_t>(EventKind::Mprotect));
    const size_t non_mapping = jump_always(program);
    const size_t check_exec = program.size();
    load_dw(program, BPF_REG_0, BPF_REG_10, ARGS + 16);
    and_imm(program, BPF_REG_0, PROT_EXEC);
    const size_t executable = jump_ne_imm(program, BPF_REG_0, 0);
    const size_t not_executable = jump_always(program);
    const size_t accepted = program.size();

    for (int16_t offset = EVENT; offset < EVENT + 80; offset += 8)
        zero_dw(program, offset);
    store_imm_w(program, BPF_REG_10,
                member_offset(EVENT, offsetof(KernelEvent, schema)), EVENT_SCHEMA);
    store_h(program, BPF_REG_10, member_offset(EVENT, offsetof(KernelEvent, kind)),
            BPF_REG_7);
    load_dw(program, BPF_REG_0, BPF_REG_10, ARGS + 16);
    store_h(program, BPF_REG_10, member_offset(EVENT, offsetof(KernelEvent, flags)),
            BPF_REG_0);

    helper(program, BPF_FUNC_get_current_pid_tgid);
    mov_reg(program, BPF_REG_9, BPF_REG_0);
    store_w(program, BPF_REG_10, member_offset(EVENT, offsetof(KernelEvent, pid)),
            BPF_REG_0);
    rsh_imm(program, BPF_REG_0, 32);
    store_w(program, BPF_REG_10, member_offset(EVENT, offsetof(KernelEvent, tgid)),
            BPF_REG_0);
    store_w(program, BPF_REG_10, KEY, BPF_REG_0);
    helper(program, BPF_FUNC_get_current_uid_gid);
    store_w(program, BPF_REG_10, member_offset(EVENT, offsetof(KernelEvent, uid)),
            BPF_REG_0);
    helper(program, BPF_FUNC_ktime_get_ns);
    store_dw(program, BPF_REG_10,
             member_offset(EVENT, offsetof(KernelEvent, observed_ns)), BPF_REG_0);

    load_map_fd(program, BPF_REG_1, exec_map_fd);
    mov_reg(program, BPF_REG_2, BPF_REG_10);
    add_imm(program, BPF_REG_2, KEY);
    helper(program, BPF_FUNC_map_lookup_elem);
    const size_t missing_token = jump_eq_imm(program, BPF_REG_0, 0);
    load_dw(program, BPF_REG_1, BPF_REG_0, 0);
    store_dw(program, BPF_REG_10,
             member_offset(EVENT, offsetof(KernelEvent, exec_token)), BPF_REG_1);
    const size_t token_ready = jump_always(program);
    const size_t initialize_token = program.size();
    helper(program, BPF_FUNC_ktime_get_ns);
    store_dw(program, BPF_REG_10,
             member_offset(EVENT, offsetof(KernelEvent, exec_token)), BPF_REG_0);
    load_map_fd(program, BPF_REG_1, exec_map_fd);
    mov_reg(program, BPF_REG_2, BPF_REG_10);
    add_imm(program, BPF_REG_2, KEY);
    mov_reg(program, BPF_REG_3, BPF_REG_10);
    add_imm(program, BPF_REG_3,
            member_offset(EVENT, offsetof(KernelEvent, exec_token)));
    mov_imm(program, BPF_REG_4, BPF_NOEXIST);
    helper(program, BPF_FUNC_map_update_elem);
    load_map_fd(program, BPF_REG_1, exec_map_fd);
    mov_reg(program, BPF_REG_2, BPF_REG_10);
    add_imm(program, BPF_REG_2, KEY);
    helper(program, BPF_FUNC_map_lookup_elem);
    const size_t token_still_missing = jump_eq_imm(program, BPF_REG_0, 0);
    load_dw(program, BPF_REG_1, BPF_REG_0, 0);
    store_dw(program, BPF_REG_10,
             member_offset(EVENT, offsetof(KernelEvent, exec_token)), BPF_REG_1);
    const size_t token_done = program.size();

    load_dw(program, BPF_REG_0, BPF_REG_10, ARGS);
    store_dw(program, BPF_REG_10, member_offset(EVENT, offsetof(KernelEvent, address)),
             BPF_REG_0);
    load_dw(program, BPF_REG_0, BPF_REG_10, ARGS + 8);
    store_dw(program, BPF_REG_10, member_offset(EVENT, offsetof(KernelEvent, length)),
             BPF_REG_0);
    load_dw(program, BPF_REG_0, BPF_REG_10, ARGS);
    store_dw(program, BPF_REG_10, member_offset(EVENT, offsetof(KernelEvent, argument0)),
             BPF_REG_0);
    load_dw(program, BPF_REG_0, BPF_REG_10, ARGS + 8);
    store_dw(program, BPF_REG_10, member_offset(EVENT, offsetof(KernelEvent, argument1)),
             BPF_REG_0);
    const size_t not_mmap_aux = jump_ne_imm(
        program, BPF_REG_7, static_cast<int32_t>(EventKind::Mmap));
    load_dw(program, BPF_REG_0, BPF_REG_10, ARGS + 32);
    store_dw(program, BPF_REG_10, member_offset(EVENT, offsetof(KernelEvent, argument0)),
             BPF_REG_0);
    load_dw(program, BPF_REG_0, BPF_REG_10, ARGS + 24);
    store_dw(program, BPF_REG_10, member_offset(EVENT, offsetof(KernelEvent, argument1)),
             BPF_REG_0);
    patch(program, not_mmap_aux, program.size());

    // The exec map above is TGID-keyed, while syscall enter/exit correlation
    // is per thread. Replace the temporary 32-bit TGID key with the complete
    // pid_tgid value before updating the pending map.
    store_dw(program, BPF_REG_10, KEY, BPF_REG_9);
    load_map_fd(program, BPF_REG_1, pending_map_fd);
    mov_reg(program, BPF_REG_2, BPF_REG_10);
    add_imm(program, BPF_REG_2, KEY);
    mov_reg(program, BPF_REG_3, BPF_REG_10);
    add_imm(program, BPF_REG_3, EVENT);
    mov_imm(program, BPF_REG_4, BPF_ANY);
    helper(program, BPF_FUNC_map_update_elem);
    const size_t completed = jump_always(program);

    const size_t exit = program.size();
    mov_imm(program, BPF_REG_0, 0);
    program.push_back(raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    patch(program, mmap_jump, mmap_label);
    patch(program, mprotect_jump, mprotect_label);
    patch(program, munmap_jump, munmap_label);
    patch(program, ptrace_jump, ptrace_label);
    patch(program, process_write_jump, process_write_label);
    patch(program, unrecognized, exit);
    patch(program, mmap_common, common);
    patch(program, mprotect_common, common);
    patch(program, munmap_common, common);
    patch(program, ptrace_common, common);
    patch(program, process_write_common, common);
    for (size_t failure : read_failures) patch(program, failure, exit);
    patch(program, mmap_exec_check, check_exec);
    patch(program, mprotect_exec_check, check_exec);
    patch(program, non_mapping, accepted);
    patch(program, executable, accepted);
    patch(program, not_executable, exit);
    patch(program, missing_token, initialize_token);
    patch(program, token_ready, token_done);
    patch(program, token_still_missing, exit);
    patch(program, completed, exit);
    if (test_tgid != 0) patch(program, wrong_test_tgid, exit);
    return program;
#endif
}

static std::vector<bpf_insn> make_exit_program(int pending_map_fd,
                                               int event_map_fd,
                                               int counter_map_fd) {
    constexpr int16_t KEY = -8;
    std::vector<bpf_insn> program;
    zero_dw(program, KEY);
    mov_reg(program, BPF_REG_6, BPF_REG_1);
    helper(program, BPF_FUNC_get_current_pid_tgid);
    store_dw(program, BPF_REG_10, KEY, BPF_REG_0);
    load_map_fd(program, BPF_REG_1, pending_map_fd);
    mov_reg(program, BPF_REG_2, BPF_REG_10);
    add_imm(program, BPF_REG_2, KEY);
    helper(program, BPF_FUNC_map_lookup_elem);
    const size_t absent = jump_eq_imm(program, BPF_REG_0, 0);
    mov_reg(program, BPF_REG_7, BPF_REG_0);
    load_dw(program, BPF_REG_8, BPF_REG_6, 8);
    const size_t succeeded = jump_sge_imm(program, BPF_REG_8, 0);
    const size_t failed = jump_always(program);
    const size_t emit = program.size();
    load_h(program, BPF_REG_0, BPF_REG_7, offsetof(KernelEvent, kind));
    const size_t not_process_write = jump_ne_imm(
        program, BPF_REG_0,
        static_cast<int32_t>(EventKind::ProcessVmWrite));
    const size_t positive_write = jump_ne_imm(program, BPF_REG_8, 0);
    const size_t zero_write = jump_always(program);
    const size_t reserve = program.size();
    load_map_fd(program, BPF_REG_1, event_map_fd);
    mov_imm(program, BPF_REG_2, sizeof(KernelEvent));
    mov_imm(program, BPF_REG_3, 0);
    helper(program, BPF_FUNC_ringbuf_reserve);
    const size_t full = jump_eq_imm(program, BPF_REG_0, 0);
    mov_reg(program, BPF_REG_9, BPF_REG_0);
    for (int16_t offset = 0; offset < static_cast<int16_t>(sizeof(KernelEvent));
         offset += 8) {
        load_dw(program, BPF_REG_0, BPF_REG_7, offset);
        store_dw(program, BPF_REG_9, offset, BPF_REG_0);
    }
    store_dw(program, BPF_REG_9, offsetof(KernelEvent, result), BPF_REG_8);
    load_h(program, BPF_REG_0, BPF_REG_7, offsetof(KernelEvent, kind));
    const size_t not_mmap = jump_ne_imm(
        program, BPF_REG_0, static_cast<int32_t>(EventKind::Mmap));
    store_dw(program, BPF_REG_9, offsetof(KernelEvent, address), BPF_REG_8);
    patch(program, not_mmap, program.size());
    mov_reg(program, BPF_REG_1, BPF_REG_9);
    mov_imm(program, BPF_REG_2, 0);
    helper(program, BPF_FUNC_ringbuf_submit);
    counter_add(program, counter_map_fd,
                offsetof(TransportCounters, emitted));
    const size_t submitted = jump_always(program);
    const size_t dropped = program.size();
    counter_add(program, counter_map_fd,
                offsetof(TransportCounters, dropped));
    const size_t after_drop = jump_always(program);

    const size_t erase = program.size();
    load_map_fd(program, BPF_REG_1, pending_map_fd);
    mov_reg(program, BPF_REG_2, BPF_REG_10);
    add_imm(program, BPF_REG_2, KEY);
    helper(program, BPF_FUNC_map_delete_elem);
    const size_t exit = program.size();
    mov_imm(program, BPF_REG_0, 0);
    program.push_back(raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    patch(program, absent, exit);
    patch(program, succeeded, emit);
    patch(program, failed, erase);
    patch(program, not_process_write, reserve);
    patch(program, positive_write, reserve);
    patch(program, zero_write, erase);
    patch(program, full, dropped);
    patch(program, submitted, erase);
    patch(program, after_drop, erase);
    return program;
}

static int create_map(uint32_t type, uint32_t key_size, uint32_t value_size,
                      uint32_t maximum, const char *name) {
    union bpf_attr attribute{};
    attribute.map_type = type;
    attribute.key_size = key_size;
    attribute.value_size = value_size;
    attribute.max_entries = maximum;
    snprintf(attribute.map_name, sizeof(attribute.map_name), "%s", name);
    return bpf_call(BPF_MAP_CREATE, &attribute);
}

static int load_raw_program(const std::vector<bpf_insn> &program,
                            const char *name, std::string &detail) {
    std::vector<char> log(256u << 10, 0);
    static const char license[] = "GPL";
    union bpf_attr attribute{};
    attribute.prog_type = BPF_PROG_TYPE_RAW_TRACEPOINT;
    attribute.insn_cnt = static_cast<uint32_t>(program.size());
    attribute.insns = reinterpret_cast<uint64_t>(program.data());
    attribute.license = reinterpret_cast<uint64_t>(license);
    attribute.log_level = 1;
    attribute.log_buf = reinterpret_cast<uint64_t>(log.data());
    attribute.log_size = static_cast<uint32_t>(log.size());
    snprintf(attribute.prog_name, sizeof(attribute.prog_name), "%s", name);
    const int descriptor = bpf_call(BPF_PROG_LOAD, &attribute);
    if (descriptor < 0) {
        detail = strerror(errno);
        if (log[0]) detail += ": " + std::string(log.data()).substr(0, 1600);
    }
    return descriptor;
}

static int attach_raw(int program_fd, const char *name, std::string &detail) {
    union bpf_attr attribute{};
    attribute.raw_tracepoint.name = reinterpret_cast<uint64_t>(name);
    attribute.raw_tracepoint.prog_fd = program_fd;
    const int descriptor = bpf_call(BPF_RAW_TRACEPOINT_OPEN, &attribute);
    if (descriptor < 0) detail = strerror(errno);
    return descriptor;
}

static uint64_t load_acquire_u64(const void *address) {
    return __atomic_load_n(static_cast<const uint64_t *>(address),
                           __ATOMIC_ACQUIRE);
}

static uint32_t load_acquire_u32(const void *address) {
    return __atomic_load_n(static_cast<const uint32_t *>(address),
                           __ATOMIC_ACQUIRE);
}

static void store_release_u64(void *address, uint64_t value) {
    __atomic_store_n(static_cast<uint64_t *>(address), value, __ATOMIC_RELEASE);
}

} // namespace

KernelTelemetry::~KernelTelemetry() { stop(); }

bool KernelTelemetry::map_ring(std::string &detail) {
    page_size_ = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    if (page_size_ == 0 || ring_size_ == 0) {
        detail = "invalid page or ring size";
        return false;
    }
    consumer_map_ = mmap(nullptr, page_size_, PROT_READ | PROT_WRITE,
                         MAP_SHARED, event_map_fd_, 0);
    if (consumer_map_ == MAP_FAILED) {
        consumer_map_ = nullptr;
        detail = "map ring consumer: " + std::string(strerror(errno));
        return false;
    }
    producer_map_size_ = page_size_ + ring_size_ * 2;
    producer_map_ = mmap(nullptr, producer_map_size_, PROT_READ, MAP_SHARED,
                         event_map_fd_, static_cast<off_t>(page_size_));
    if (producer_map_ == MAP_FAILED) {
        producer_map_ = nullptr;
        detail = "map ring producer: " + std::string(strerror(errno));
        unmap_ring();
        return false;
    }
    return true;
}

void KernelTelemetry::unmap_ring() {
    if (producer_map_) munmap(producer_map_, producer_map_size_);
    if (consumer_map_) munmap(consumer_map_, page_size_);
    producer_map_ = consumer_map_ = nullptr;
    producer_map_size_ = page_size_ = 0;
}

bool KernelTelemetry::start(int exec_epoch_map_fd, uint32_t test_tgid,
                            std::string &detail) {
    stop();
    detail.clear();
#if !defined(__x86_64__)
    status_ = "unsupported-syscall-abi";
    detail = status_;
    return false;
#else
    ring_size_ = RING_BYTES;
    event_map_fd_ = create_map(BPF_MAP_TYPE_RINGBUF, 0, 0, RING_BYTES,
                               "sent_prov_evt");
    if (event_map_fd_ < 0) {
        detail = "event ring creation: " + std::string(strerror(errno));
        status_ = "unsupported: " + detail;
        stop();
        status_ = "unsupported: " + detail;
        return false;
    }
    pending_map_fd_ = create_map(BPF_MAP_TYPE_LRU_HASH, sizeof(uint64_t),
                                 sizeof(KernelEvent), MAX_PENDING,
                                 "sent_prov_pend");
    if (pending_map_fd_ < 0) {
        detail = "pending map creation: " + std::string(strerror(errno));
        stop(); status_ = "unsupported: " + detail; return false;
    }
    counter_map_fd_ = create_map(BPF_MAP_TYPE_ARRAY, sizeof(uint32_t),
                                 sizeof(TransportCounters), 1,
                                 "sent_prov_cnt");
    if (counter_map_fd_ < 0) {
        detail = "counter map creation: " + std::string(strerror(errno));
        stop(); status_ = "unsupported: " + detail; return false;
    }
    if (!map_ring(detail)) {
        stop(); status_ = "unsupported: " + detail; return false;
    }
    enter_prog_fd_ = load_raw_program(
        make_enter_program(pending_map_fd_, exec_epoch_map_fd,
                           test_tgid),
        "sent_prov_in", detail);
    if (enter_prog_fd_ < 0) {
        detail = "sys-enter load: " + detail;
        stop(); status_ = "unsupported: " + detail; return false;
    }
    enter_link_fd_ = attach_raw(enter_prog_fd_, "sys_enter", detail);
    if (enter_link_fd_ < 0) {
        detail = "sys-enter attach: " + detail;
        stop(); status_ = "unsupported: " + detail; return false;
    }
    exit_prog_fd_ = load_raw_program(
        make_exit_program(pending_map_fd_, event_map_fd_, counter_map_fd_),
        "sent_prov_out", detail);
    if (exit_prog_fd_ < 0) {
        detail = "sys-exit load: " + detail;
        stop(); status_ = "unsupported: " + detail; return false;
    }
    exit_link_fd_ = attach_raw(exit_prog_fd_, "sys_exit", detail);
    if (exit_link_fd_ < 0) {
        detail = "sys-exit attach: " + detail;
        stop(); status_ = "unsupported: " + detail; return false;
    }
    status_ = "ready:exec,mmap-exec,mprotect-exec,munmap,ptrace,process-vm-write";
    return true;
#endif
}

void KernelTelemetry::stop() {
    if (exit_link_fd_ >= 0) close(exit_link_fd_);
    if (enter_link_fd_ >= 0) close(enter_link_fd_);
    if (exit_prog_fd_ >= 0) close(exit_prog_fd_);
    if (enter_prog_fd_ >= 0) close(enter_prog_fd_);
    unmap_ring();
    if (counter_map_fd_ >= 0) close(counter_map_fd_);
    if (pending_map_fd_ >= 0) close(pending_map_fd_);
    if (event_map_fd_ >= 0) close(event_map_fd_);
    event_map_fd_ = pending_map_fd_ = counter_map_fd_ = -1;
    enter_prog_fd_ = enter_link_fd_ = exit_prog_fd_ = exit_link_fd_ = -1;
    ring_size_ = 0;
    consumed_ = queue_high_water_bytes_ = 0;
    status_ = "stopped";
}

size_t KernelTelemetry::drain(std::vector<KernelEvent> &events,
                              size_t maximum) {
    if (!consumer_map_ || !producer_map_ || maximum == 0) return 0;
    auto *consumer = static_cast<unsigned char *>(consumer_map_);
    auto *producer = static_cast<unsigned char *>(producer_map_);
    auto *data = producer + page_size_;
    uint64_t consumer_position = load_acquire_u64(consumer);
    const uint64_t producer_position = load_acquire_u64(producer);
    const uint64_t occupied = producer_position - consumer_position;
    queue_high_water_bytes_ = std::max(queue_high_water_bytes_, occupied);
    size_t drained = 0;
    while (consumer_position < producer_position && drained < maximum) {
        auto *header = reinterpret_cast<RingHeader *>(
            data + (consumer_position & (ring_size_ - 1)));
        const uint32_t raw_length = load_acquire_u32(&header->length);
        if (raw_length & RING_BUSY) break;
        const uint32_t length = raw_length & RING_LENGTH_MASK;
        const uint64_t record_size =
            (sizeof(RingHeader) + length + 7u) & ~uint64_t{7};
        if (length == sizeof(KernelEvent) && !(raw_length & RING_DISCARD)) {
            KernelEvent event;
            memcpy(&event, reinterpret_cast<unsigned char *>(header) +
                               sizeof(RingHeader), sizeof(event));
            events.push_back(event);
            ++drained;
            ++consumed_;
        }
        consumer_position += record_size;
    }
    store_release_u64(consumer, consumer_position);
    return drained;
}

KernelTransportStats KernelTelemetry::stats() const {
    KernelTransportStats result;
    result.consumed = consumed_;
    result.queue_high_water_bytes = queue_high_water_bytes_;
    if (consumer_map_ && producer_map_) {
        const uint64_t consumer = load_acquire_u64(consumer_map_);
        const uint64_t producer = load_acquire_u64(producer_map_);
        result.queue_occupancy_bytes = producer >= consumer
            ? std::min<uint64_t>(producer - consumer, ring_size_) : ring_size_;
    }
    if (counter_map_fd_ < 0) return result;
    uint32_t key = 0;
    TransportCounters counters{};
    union bpf_attr attribute{};
    attribute.map_fd = counter_map_fd_;
    attribute.key = reinterpret_cast<uint64_t>(&key);
    attribute.value = reinterpret_cast<uint64_t>(&counters);
    if (bpf_call(BPF_MAP_LOOKUP_ELEM, &attribute) == 0) {
        result.emitted = counters.emitted;
        result.dropped = counters.dropped;
    }
    return result;
}

} // namespace sentinel_provenance
