# Sentinel features

This document summarizes the features implemented in Sentinel 2.0.1. Sentinel
combines live system vitals, a per-process outbound firewall, and continuous
security-posture monitoring in one GTK4 application for Linux.

## Unified desktop application

- A GTK4 sidebar with Overview, Firewall, Posture and four resource views.
- Ctrl+1 through Ctrl+7 shortcuts and a persistent daemon connection indicator.
- Session totals, searchable connection activity and rules, copyable event
  details and expandable executable identities.
- Activity keeps the latest 1,000 entries in memory. The table updates in
  batches, with immediate handling for connection requests.
- Disconnects clear pending prompts, program pickers and rule rows. The
  controller reloads the rules from the daemon when it reconnects.
- Severity filters affect the display. Exports include the last complete
  scan, with matching counts, findings and scan time, even while offline.
- An optional `make preview` build with sample data and no daemon connection.
- Automatic reconnection to the privileged services after a restart.
- StatusNotifierItem system tray with optional login startup, automatic
  re-registration after panel restarts and a visible fallback without a tray.
- Three-process separation:
  - `sentinel` is the unprivileged desktop interface.
  - `sentinel-daemon` is the narrow privileged firewall broker.
  - `sentinel-monitor` runs posture checks in a separate restricted service.

## Live system vitals

- One-second CPU, memory, disk, and network updates from `/proc` and `/sys`.
- Total and per-core CPU activity.
- Celsius/Fahrenheit temperature display.
- Memory and swap usage.
- Per-filesystem capacity and live disk I/O.
- Network upload/download activity and connection information.
- Smooth auto-scaling Cairo graphs.
- No root privileges required by the Vitals page.

## Per-process outbound firewall

- Controls new host-originated IPv4 and IPv6 TCP and UDP flows through
  nftables and NFQUEUE.
- Fails closed when attribution is unsafe, the controller is absent, a prompt
  expires, a packet is malformed, or enforcement cannot make a safe decision.
- Interactive decisions:
  - allow once;
  - deny once;
  - always allow the displayed destination;
  - always allow the program globally;
  - always deny the program.
- Closing a prompt is treated as a one-time denial.
- Executable-wide denies immediately revoke already-approved connections.
- Live decision activity with timestamps, attribution, and decision reasons.
- Saved-rule manager with stable rule IDs and safe deletion.
- Manual global-allow and program-block actions through an executable picker.
- Explicit handling for essential local-network control traffic while unknown
  new IP protocols, unsafe fragments, and unsupported new traffic fail closed.

## Strong process attribution

- eBPF observation at TCP connect and UDP send boundaries captures UID,
  PID/TGID, source port, kernel command, and an exec-generation token before
  NFQUEUE decides the packet.
- Exact full-tuple and source-port correlation for normal TCP and UDP paths.
- UDP auto-bind return observation and a collision-safe source-port index.
- Bounded candidate handling for inherited, shared-port, destination-changing,
  and long-lived UDP/QUIC traffic.
- PID lifetime, executable inode, UID, and exec token are rechecked around
  `/proc/<pid>/exe` resolution to resist PID reuse and `execve()` races.
- Strong observations can be continued through a bounded local-endpoint cache
  only while the exact process identity remains unchanged.
- `/proc` fallback has deliberately limited authority: ordinary fallback can
  name a prompt or enforce a denial but cannot create or consume a permanent
  allow.
- Ambiguous candidates are retained and rejected rather than guessed.
- Unresolved retry diagnostics are bounded to first and terminal evidence,
  with an aggregate attempt count instead of per-10-ms journal flooding.

## Executable and rule integrity

- Permanent allows are pinned to the executable's SHA-256 digest.
- Replacing a trusted binary causes a new prompt instead of inheriting its
  previous allow.
- Optional strict `fs-verity-sha256` allow identity pins the kernel-measured
  digest plus executable device and inode.
- Missing fs-verity support, protection loss, replacement, or measurement
  uncertainty cannot silently fall back for a strict rule.
- Executable blocks remain path-wide so they continue to apply across normal
  software updates.
- Private mode-0600 rule and connection-mark stores.
- Atomic rule-store writes with `fsync()`, rename, and directory synchronization.
- Automatic fail-closed migration of older rule formats to stable-ID v3.

## Collision-safe connection marks

- Append-only mark registry with collision checking and permanent retirement
  of historical numeric marks.
- A mark is never allowed merely because it shares Sentinel's reserved prefix.
- New marks become eligible only after durable persistence and successful
  activation in the exact nftables `issued_marks` set.
- Mark persistence and activation run asynchronously so unrelated NFQUEUE
  traffic and prompt deadlines continue.
- Work for the same executable coalesces behind one bounded activation job.
- Failed activation, timeout, shutdown, or queue exhaustion resolves affected
  packets as explicit denials.
- Runtime nftables-generation publication waits for exact durable/live issued
  and blocked-mark equality; a pending or failed activation cannot falsely
  advance the active marker.

## Policy generations and restart safety

- Rules and marks are committed together through a hashed generation manifest.
- A durable monotonic generation floor prevents rollback to an old generation
  number.
- Diagnostics distinguish requested, nftables-active, and kernel-active policy
  generations.
- The optional immutable BPF policy mirror is populated and validated off-path,
  frozen, pinned, and atomically published; nftables/NFQUEUE remains the sole
  verdict authority.
- A normal daemon restart preserves the fail-closed nftables boundary until its
  replacement is ready.
- Bounded restart handoff retains exact socket and digest evidence for existing
  connections without granting authority to create new rules.
- Interrupted or unprovable mark state causes conservative mark rotation and
  tombstoning rather than reuse.
- Unexpected NFQUEUE failures preserve fail-closed policy while systemd
  restarts the daemon.

## Authenticated controller boundary

- Mode-0600 Unix control socket bound to an explicitly configured desktop UID.
- `SO_PEERCRED` validation plus canonical executable-path and mapping checks.
- Controller executable and loaded mappings must come from root-owned,
  non-writable locations.
- Dynamic-loader/module injection environments and traced controllers are
  rejected.
- Requires Yama `ptrace_scope=2` or stricter unless an exact dedicated
  SELinux/AppArmor peer label is configured.
- The GUI makes itself non-dumpable, and a second controller cannot evict the
  authenticated first controller.
- The posture relay uses a separate root-only, bounded, one-way protocol that
  cannot issue firewall commands.

## Audit and executable-provenance telemetry

- Private structured JSON audit records for decisions, rule changes, lifecycle
  events, enforcement overrides, and selected security evidence.
- Rate-limited audit output with bounded rotation.
- Privacy controls can reduce or omit executable and destination fields.
- Packet payloads are not written to the audit log.
- Audit-only executable-provenance epochs observe supported executable
  `mmap`, `mprotect`, `munmap`, `ptrace`, and `process_vm_writev` transitions.
- Fixed-size, string-free kernel provenance events omit paths, command lines,
  packet data, cgroups, and destinations.
- Explicit duplicate, reorder, invalid, loss, overflow, uncertainty, and
  reconciliation counters.
- Bounded per-task and global mapping state with exact PID/starttime/exec-token
  identity.
- Round-robin lifecycle pruning retires stale task state without PID-reuse or
  delayed-event confusion.
- Audit-only 1.9.9 classifications distinguish verified file mappings,
  externally changed code, W+X, memfd/deleted execution, approved plugins, JIT
  activity, unsupported mechanisms, unresolved evidence, and uncertainty.
- Diagnostics expose current/cumulative classification counts, power-of-two
  p50/p95/p99/max drain delay, daemon CPU time, and peak RSS.
- A deterministic sanitizer exports workload-labelled replay data without
  timestamps, process identities, paths, command lines, payloads, or destinations.
- Provenance is strictly observational in 1.9.9: it cannot allow, deny, revoke,
  save a rule, activate a mark, alter a prompt, or change nftables policy.

## Continuous security-posture monitoring

- Periodic root-capable posture scans with severity summaries and expandable
  **Observed / Advice / Fix** findings.
- Detects changes such as new listening ports, failed services, SUID binaries,
  SSH/sudo configuration issues, kernel settings, and mandatory-access-control
  posture.
- Live diff feed reports both newly observed problems and cleared findings.
- Push-based process-exec watcher highlights execution from suspicious temporary
  locations and deleted executables.
- Push-based authentication watcher reports SSH activity, repeated failures,
  sudo/su use, and account or group changes.
- Bounded alert history is replayed after GUI reconnection.
- **Scan now** shows progress and prevents duplicate requests. Interrupted
  scans leave the previous report intact. You can retry after 90 seconds if
  no report arrives.
- Plain-text report export and optional PDF export through a validated
  root-owned `pdflatex` executable.
- Unsupported watchers degrade visibly without disabling the firewall.

## Isolation and hardening

- Firewall and posture responsibilities are split between separately sandboxed
  systemd services.
- The posture monitor has no firewall/BPF capabilities and cannot access
  Sentinel's private policy or pinned BPF state.
- Narrow firewall capabilities use `CAP_BPF` and `CAP_PERFMON` rather than
  broad `CAP_SYS_ADMIN` on supported systems.
- Bounded queues, protocol frames, histories, scanner output, and subprocess
  deadlines limit resource amplification.
- Production binaries are built as PIE with RELRO, immediate binding,
  non-executable stack, stack-protector, and fortified libc calls.
- Root-private diagnostics expose startup phase, NFQUEUE failure classification,
  policy generations, queue health, attribution evidence, and provenance state.

## Scope boundaries

- Sentinel controls traffic originating in the host network namespace. Docker,
  Podman, VM, forwarded, or separately namespaced traffic requires policy at
  that namespace or forwarding boundary.
- A local proxy is the network originator visible to Sentinel; the original
  client is not inferred without authenticated evidence.
- An executable allow is a delegatable capability. Interpreters, package tools,
  plugin hosts, and proxies may be driven by other local processes, so global
  allows for them require careful review.
- X11 permits broader desktop input synthesis than Wayland; an exact MAC label
  offers a stronger controller boundary where available.
- Optional kernel features report explicit unsupported/degraded states. They do
  not create an allow fallback.
- Sentinel complements system hardening, application sandboxing, and network
  perimeter controls; it does not replace them.

For installation, operation, diagnostics, and recovery procedures, see
[README.md](README.md), [SECURITY.md](SECURITY.md), and
[docs/RECOVERY.md](docs/RECOVERY.md).
