# Sentinel 1.9.8 executable-provenance telemetry design

## Boundary

Version 1.9.8 is audit-only. Provenance events and epochs cannot allow, deny,
revoke, save or delete a rule, activate a mark, alter a prompt, or change the
nftables/NFQUEUE transaction. The existing attribution exec token remains the
packet-identity continuity primitive; a provenance epoch is only evidence that
the observed code state changed.

All kernel events are fixed-size, string-free metadata. They exclude command
lines, paths, packet data, cgroups, and destinations. Userspace resolves a
mapping to device/inode and one raw mapping category only while PID lifetime
and the existing exec token still match. Any race, event loss, unsupported
hook, restart gap, bound overflow, or reconciliation failure produces explicit
uncertainty.

## Hook and capability matrix

| Mechanism | 1.9.8 observation | Status / fallback |
|---|---|---|
| `execve()` completion and task exit | existing `sched_process_exec` / `sched_process_exit` raw tracepoints maintain the shared exec-token map; exit is not forwarded into the provenance ring | Required by attribution today. Userspace retires stale model entries through bounded exact-identity pruning. |
| `mmap(PROT_EXEC)` | raw `sys_enter` + successful `sys_exit`, correlated in a bounded per-thread map | Supported on declared syscall ABIs; post-event `/proc` identity races become unresolved. |
| `mprotect(PROT_EXEC)` | same enter/exit correlation | Observed; whether execute was newly added is inferred only from bounded prior/reconciled mapping state. |
| executable `munmap` | same enter/exit correlation | Observed to retire bounded mapping state. |
| W+X mapping or transition | `PROT_WRITE|PROT_EXEC` syscall arguments | Direct flag observation, not a security classification. |
| memfd, deleted, file-backed, anonymous mapping | protected `/proc/<pid>/map_files`/maps reconciliation | Best effort; stable device/inode is recorded when available, otherwise unresolved. |
| JIT creation/recompilation | anonymous executable mapping and execute-adding transitions | Partial raw observation only; JIT meaning/classification is deferred to 1.9.9. Writes while memory remains W+X are not individually visible. |
| ptrace and `process_vm_writev` | successful syscall enter/exit metadata | Observable within the host PID namespace; kernel-internal and other writing mechanisms remain unsupported. |
| BPF LSM | not required | The reference host has `CONFIG_BPF_LSM=y` but `bpf` is not active in the LSM list. No `CAP_SYS_ADMIN` is added. |

The production unit retains its existing `CAP_BPF` and `CAP_PERFMON` set. New
programs attach through raw tracepoints and do not attach to a cgroup; privileged
tests still run only through the disposable-child-cgroup/private-bpffs wrapper,
and test builds filter raw events to the exact test TGID.

## Ordering, bounds, and restart semantics

- Kernel events use a fixed-capacity 1 MiB ring buffer. Reserve failure
  increments a kernel counter; userspace marks all affected provenance unknown.
- In-flight syscall correlation uses a bounded LRU map keyed by thread ID.
- Userspace retains at most 32,768 live PID-lifetime/exec-token task states and
  64 executable mapping observations per task, with an additional global
  196,608-observation ceiling so simultaneous per-task maxima cannot exceed
  the declared memory budget. Either ceiling produces explicit uncertainty.
- Duplicate events are idempotent. Reordered, delayed post-exit, PID-reused,
  exec-token-mismatched, evicted, or malformed events cannot become current.
- Once per second, userspace examines at most 128 model identities in exact
  round-robin order. A task remains current only when both its `/proc` start
  time and BPF exec token match its stored key. Retired keys are tombstoned, so
  delayed events cannot remove or recreate a PID-reused current lifetime. A
  complete pass over a fixed 32,768-entry population therefore takes at most
  256 seconds without an unbounded process-table scan or a new kernel event
  stream.
- Daemon restart begins with no provenance authority. A connection-relevant
  task is reconciled lazily in one bounded `/proc/<tgid>/maps` pass only after
  its PID lifetime and current exec token match; confidence remains uncertain
  when that pass is incomplete or overflows. Restart never imports provenance
  authority, and reconciliation runs after the packet verdict.

## Daemon and audit interface

The daemon polls the optional ring alongside its existing descriptors and
drains at most 1,024 events per pass. `/run/sentinel-provenance-status` is a
root-owned mode-0600, bounded, derived status snapshot. `--diagnostics` exposes
the supported hook set, live observed-task and high-water counts, queue
occupancy and high water, emitted/consumed/model totals,
duplicate/reordered/dropped/invalid counts, bounded lifecycle-prune totals and
last-pass progress, uncertain tasks, and the last reconciliation result.

Decision records contain only epoch, confidence, executable-mapping count and
overflow state. Provenance-change records contain event kind, actor and subject
TGIDs, epoch/confidence, raw mapping category, device/inode, executable/writable
bits, and syscall protection flags. They contain no paths, command lines,
packet payloads, cgroups, or network destinations. Existing attribution and
bounded attribution-diagnostic fields identify the connect/send observation
path and stale/dead/exec-invalid reason.

## Predeclared budgets

- Verdict/prompt/rule/mark/revocation/nftables trace differences from the
  matched 1.9.7 control caused by telemetry: **0**.
- Fail-open decisions, telemetry-created authority, silent event loss, or live
  root-cgroup interference: **0**.
- Below-capacity deterministic fixture loss: **0**; forced overflow must expose
  the exact cumulative dropped count and uncertainty.
- Saved TCP/UDP throughput regression: at most **10%**.
- Interactive p50/p95 regression: at most **15%**; p99: at most **20%**.
- Steady daemon RSS increase: at most **16 MiB**; peak userspace plus kernel
  telemetry storage: at most **32 MiB**.
- Matched steady daemon CPU increase: at most **15%**.
- Kernel-event-to-daemon observation p95: at most **50 ms**; p99: at most
  **250 ms** below capacity.
- Restart reconciliation overhead: at most **1 second** beyond matched 1.9.7,
  with uncertainty visible until completion.

The historical 1.9.7 record in `BENCHMARK-1.9.7.md` is context only. A fresh,
immediately adjacent 1.9.7 control and 1.9.8 candidate run remain required.
