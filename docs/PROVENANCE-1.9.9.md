# Sentinel 1.9.9 provenance classification

## Security boundary

Classification is audit-only. It is produced after kernel telemetry is drained
and is exposed only in private audit records, diagnostics, and sanitized replay
exports. No classification value is an input to packet verdicts, prompts,
rules, marks, revocation, saved authority, or nftables transactions. Missing,
lost, conflicting, reordered, unsupported, or overflowing evidence is never
promoted to stable evidence.

## Classification vocabulary

| Classification | Meaning |
|---|---|
| `stable-verified` | Every retained executable file mapping was bound through `/proc/<tgid>/map_files` to its observed device/inode identity. |
| `changed-code` | A successful external `ptrace` or `process_vm_writev` mutation was observed in the current exec lifetime. |
| `writable-executable` | An observed executable mapping was also writable. |
| `memfd-executable` | Executable code was backed by a memfd object. |
| `deleted-executable` | An executable file mapping was observed after its pathname was deleted. |
| `approved-plugin` | A verified mapping identity matched an administrator-configured plugin file. This label grants no authority. |
| `jit-activity` | Anonymous executable memory consistent with JIT activity was observed. It does not identify a language or prove intent. |
| `unsupported` | A required kernel or resolution mechanism was unavailable. |
| `unresolved` | An executable mapping identity could not be resolved. |
| `uncertain` | Evidence was incomplete, conflicting, reordered, overflowing, or lost. |

Kernel-provided executable mappings such as `[vdso]`, `[vsyscall]`, `[vectors]`,
and `[sigpage]` are recorded as mapping kind `kernel`. They are not JIT evidence.
They are neutral alongside verified file mappings, but kernel mappings alone
cannot establish `stable-verified`.

Risk-relevant observations take precedence over benign labels. External mutation
is sticky until a new exec token. W+X, deleted, memfd, and JIT observations are
therefore not hidden by an approved-plugin label. This is a compact primary
classification, not a complete behavioral verdict.

## Visibility matrix

Sentinel observes successful `mmap(PROT_EXEC)`, execute-adding `mprotect`,
executable `munmap`, `ptrace`, and `process_vm_writev` transitions on supported
declared syscall ABIs. The existing exec-token mechanism separates exec
lifetimes. Userspace can classify file, anonymous, memfd, deleted, executable,
and writable mapping evidence when the corresponding bounded event and `/proc`
state remain available.

Sentinel does not observe semantic `dlopen` intent, interpreter script contents,
individual JIT writes while a mapping remains W+X, kernel or device/DMA writes,
GPU code, code in another PID namespace it cannot resolve, or every possible
code-loading mechanism. A mapping may disappear before userspace resolves it.
Kernel support, permission denial, ring loss, PID/exec races, restart gaps, and
mapping bounds are explicit uncertainty rather than inferred safety.

## Administrator-approved plugins

`SENTINEL_PROVENANCE_APPROVED_PLUGINS` accepts at most 64 colon-separated,
existing canonical absolute file paths. At startup the daemon records each
file's device/inode identity. A runtime mapping receives `approved-plugin` only
after the mapped object is independently descriptor-bound to that identity.
Changing or replacing the configured file does not make the replacement match
the startup identity. Invalid configuration disables this optional label and is
reported; it never weakens firewall enforcement.

## Diagnostics and measurement

`sentinel-daemon --diagnostics` reports current and cumulative classification
counts, ring occupancy and loss, bounded p50/p95/p99/max event-drain delay,
daemon CPU time, peak RSS, and reconciliation state. Percentiles are conservative
power-of-two microsecond bucket upper bounds. CPU and peak RSS describe the
whole daemon and must be compared using adjacent snapshots on the same busy
host; they are not attribution to provenance alone.

Drain latency is timestamped once when a bounded ring-buffer batch is dequeued,
before mapping resolution or classification. All requested addresses for one
process in that batch share one bounded `/proc/<tgid>/maps` scan. Thus the
latency histogram measures kernel-to-userspace delivery and does not charge an
event for classification work performed on earlier events in the same batch.

The acceptance budgets carried forward from 1.9.8 are zero silent loss or
enforcement differences, zero drops below capacity, p95 event delay at most
50 ms and p99 at most 250 ms below capacity, at most 15% matched daemon CPU
regression, and at most 16 MiB steady RSS increase. Workload measurements are
host-relative and must record concurrent load; a busy desktop is valid evidence
but not a clean-host benchmark.

## Privacy-safe replay export

The installed sanitizer emits deterministic JSON Lines containing only a
declared workload class, event/classification categories, booleans, bounded
syscall flags, a generated sequence, and bucketed latency. It omits timestamps,
PIDs, UIDs, paths, command lines, device/inode identities, payloads, cgroups,
and destinations:

```sh
sudo /usr/local/libexec/sentinel-export-provenance-replay \
  --workload browser /var/log/sentinel/audit.jsonl \
  > provenance-browser.jsonl
```

Allowed workload labels are `browser`, `language-runtime`, `electron`, `game`,
`package-upgrade`, `native`, `service`, `plugin-jit`, and `other`. Review an
export before sharing it. The corpus is simulation input for 1.9.12 and cannot
be imported into the firewall.
