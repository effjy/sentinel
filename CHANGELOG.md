# Sentinel changelog

[First installation](INSTALLATION.md) · [Upgrade and rollback](docs/RECOVERY.md) · [Security policy](SECURITY.md)

The version numbers below follow the application releases. Some maintenance
builds share a product version and have distinct archive names.

## 2.0.1 · Maintenance

- Clear incomplete messages and outdated rules on disconnect. Ignore delayed
  actions from closed rule rows, file pickers and prompts.
- Validate each posture report before updating the display or exports. Show
  progress for **Scan now** and disable unavailable actions while offline.
- Batch activity updates and reuse visible rows. Add isolated GTK regressions,
  [performance measurements](docs/BENCHMARK-2.0.1.md) and updated
  [upgrade and recovery steps](docs/RECOVERY.md).
- Keep the 2.0.0 design, tray startup, firewall policy format and enforcement behavior.

## 2.0.0 · Revamp

- Redesigned the GTK4 desktop, shield icon, resource charts and connection
  dialog. The header shows the daemon connection state across views.
- Added session counts, searchable activity and rules, expandable identity
  details, posture filters and an optional offline preview.
- Carries forward the 1.9.9 Chrome latency and NFQUEUE fixes. Firewall policy,
  decision scopes, service units and saved-rule formats remain unchanged.
  The `revamp-tray` build adds per-user login support and restores the tray icon after a panel restart.

## 1.9.9 maintenance candidate

- Kept kernel-provided `[vdso]`, `[vsyscall]`, `[vectors]`, and `[sigpage]`
  executable mappings separate from anonymous/JIT evidence. Kernel mappings
  are neutral when verified file mappings are present and cannot alone produce
  `stable-verified`.
- Timestamped every drained provenance batch at dequeue, before `/proc`
  resolution, so the reported latency measures kernel-event delivery rather
  than time spent classifying earlier events in the same batch.
- Resolved all mapping-event addresses through one bounded `/proc` scan per
  process and batch, reducing repeated audit-only work during mapping storms.
- Corrected bundle forward compatibility: the installed activator authenticates
  and preflights the root-private payload, then its authenticated staged
  replacement performs activation and can install newly declared managed files.
  This also installs the replay exporter omitted by the first 1.9.9 upgrade.
- Added focused classification, batched-resolution, replay, and bundle-handoff
  regression coverage. Firewall enforcement and the product version remain
  unchanged.

## 1.9.9

- Added a deterministic, bounded, audit-only provenance classifier for verified
  mappings, external code mutation, W+X, memfd/deleted execution, approved
  plugins, JIT activity, unsupported mechanisms, unresolved evidence, and
  uncertainty. Every value has a stable name and human explanation.
- Bound optional administrator-approved plugin labels to verified device/inode
  mapping identity. Labels never grant network authority.
- Correlated connection audit records with current epoch classification while
  preserving identical firewall rule matching and verdict inputs.
- Added current/cumulative class counts, p50/p95/p99/max drain-delay buckets,
  daemon CPU time, and peak RSS to root-only diagnostics.
- Added a deterministic replay sanitizer with fixed workload labels. It removes
  timestamps, PIDs, UIDs, paths, command lines, file identities, payloads,
  cgroups, and destinations for future 1.9.12 simulation corpora.
- Documented observed and invisible mechanisms, uncertainty behavior,
  classification precedence, measurement interpretation, and predeclared
  resource budgets. Enforcement remains the 1.9.8-hotfix path.

### Chrome connection latency fix

The `1.9.9-chromefix` build includes the earlier NFQUEUE correction. A burst
of connections from a large executable used to make the firewall read the
entire file for each new flow. Other programs, including the DNS resolver,
waited in the same queue.

For a qualifying process the daemon can reuse its verified SHA-256 for
up to 60 seconds from measurement. Each connection still needs fresh
attribution and its own policy decision. [The identity checks](SECURITY.md#executable-digest-reuse)
describe when a fresh measurement is required. The original `chromefix`
bundle used product and wire version 1.9.9. Current releases include the fix.
Use the [current installation instructions](INSTALLATION.md) for 2.0.1.

### NFQUEUE correction

This candidate handles authenticated kernel control replies separately from
queued packet messages. A complete `ENOENT` reply for a verdict on a packet
that has left this queue is counted and recorded, and enforcement continues.
Malformed messages and other kernel errors still stop enforcement fail closed.
The old parser could reject a normal 52-byte error reply without setting
`errno`; Sentinel then reported the fallback `EBADMSG`.

See [NFQUEUE correction](docs/NFQUEUE-NFQFIX.md) for the reproduction,
validation and installation handoff. The original 1.9.9 artifact used
the `nfqfix` suffix.

## 1.9.8-hotfix artifact

- Replaced privileged installation from a desktop-user-writable tree with a
  deterministic install bundle. Root activation now requires an independently
  authenticated archive, a root-private extraction, a complete payload
  manifest, root-owned files and non-writable root-owned ancestors. Direct
  root `make install` is unsupported and refused; the mutable source-tree
  activation helper is deliberately non-executable.
- Added a trusted root-side bundle installer so subsequent authenticated
  upgrades need one command while retaining private intake, archive-layout and
  manifest checks, preflight, rollback, and health validation.
- Centralized release privacy names and made both source archives and SBOM
  generation fail when `RESTORE.md`, `ROADMAP.md`, or `FINDINGS.md` is present
  at any source-tree depth. Regression fixtures cover every name at root and
  nested locations.
- Bound delegated posture replies to a monitor-local EXEC observation ID in
  addition to PID lifetime, invalidating delayed results after a later observed
  EXEC. The UI and journal now describe the evidence accurately as a current
  process image observed after an EXEC event, not exact event-image identity.
- Rejected the documented `GIO_MODULE_DIR`, `GDK_PIXBUF_MODULE_FILE`, and
  `GDK_PIXBUF_MODULEDIR` controller injection surfaces in addition to the
  existing loader-environment checks.
- Opened each scanner helper once with `O_NOFOLLOW`, validated the descriptor
  and every ancestor, then executed that same descriptor with `fexecve()`.
  Removed the `/usr/local/bin/docker` privileged fallback.

## 1.9.8

- Maintenance correction: decode normal `NLMSG_DONE` proc-connector envelopes,
  validate the kernel subscription acknowledgment, and expose watcher failure
  or message-loss state in the monitor journal without affecting firewall policy.
- Maintenance correction: retain the monitor's narrow capability set while
  resolving permission-denied user-process executable paths through a bounded,
  rate-limited private relay request. PID start time prevents PID reuse and a
  monitor-local observation ID rejects replies superseded by a later EXEC for
  that PID. Because proc connector events carry no executable identity, the
  result is reported as a post-event current-image observation rather than an
  exact EXEC-event identity. Resolver frames cannot express firewall rules,
  marks, or verdicts.
- Maintenance correction: count the complete reliable root-filesystem SUID
  result before limiting its displayed path list.
- Maintenance correction: inspect `/proc/1/mountinfo` with bounded parsing for
  `/tmp`, `/var/tmp`, and `/dev/shm`, so the monitor reports the host view rather
  than its `PrivateTmp` service namespace and reports uncertainty explicitly.

- Added an optional 1 MiB BPF ring-buffer transport for successful executable
  `mmap`, execute-adding `mprotect`, `munmap`, `ptrace`, and
  `process_vm_writev` events, using the existing exec/exit token lifecycle.
- Added a bounded, deterministic provenance model tied to TGID, `/proc`
  starttime, and exec token, with explicit duplicate, reorder, loss, overflow,
  PID-reuse, post-exit, and unsupported states.
- Added a 128-task-per-second round-robin lifecycle prune. It retains a model
  task only while both its exact `/proc` start time and current BPF exec token
  still match, tombstones retired lifetimes against delayed events, and exposes
  prune progress/counters without forwarding exit events into the audit ring.
- Bounded unresolved-attribution journal evidence to the first and terminal
  attempt for each queued packet. Intermediate 10 ms retries remain silent;
  terminal records include the aggregate attempt count.
- Made runtime nftables-generation publication conditional on exact equality
  between durable and live issued marks and between desired and live blocked
  marks. Failed or pending mark activation cannot advance the active marker.
- Added audit-only connection epoch/confidence fields, privacy-safe change
  records, root-only diagnostics counters, and bounded lazy restart
  reconciliation. Provenance remains mechanically absent from all verdict,
  prompt, rule, mark, revocation, and nftables decisions.
- Added deterministic state-machine tests, daemon rule-equivalence coverage,
  and isolated privileged fixtures for executable mapping, self process-write,
  and ptrace transitions. Classification remains deferred to 1.9.9.

## 1.9.7

- Corrected the daemon's systemd mount sandbox so the immutable policy mirror
  can publish beneath `/sys/fs/bpf`. Kernel-control trees remain explicitly
  read-only while only the existing bpffs allow-list stays writable.

- Added complete immutable BPF policy-map generations derived from the verified
  1.9.6 manifest and append-only registered-mark set. Each candidate is built
  off-path, enumerated and validated, frozen, pinned, and published by one
  atomic outer-map reference switch.
- Retained the preceding complete generation through bounded, restart-safe pin
  garbage collection. Delayed lower generations, same-number/different-content
  maps, stale outer references, and partial candidates cannot become active.
- Added explicit requested, active nftables, and active kernel-map generations
  to diagnostics and private audit records. Unsupported map freezing or any
  publication failure is a visible downgrade that leaves nftables/NFQUEUE
  authoritative and retains the old complete map.
- Added deterministic model-backed failure injection for allocation,
  population, validation, freeze, pin, switch, unpin, cleanup, restart, and
  delayed-generation boundaries. Release verification results are intentionally
  not claimed until the test pause is lifted.

## 1.9.6

- Added an atomic policy manifest binding the exact rule and append-only mark
  snapshots to a monotonic durable generation, plus a non-rollback floor.
- Added startup reconciliation between durable state, the last installed
  generation, nftables issued marks, and conntrack authority. Rollback contents
  receive a new number; historical marks are tombstoned and cannot pass through
  the established-flow exemption.
- Bound audit decisions, rule changes, rule snapshots, and restart-handoff
  identities to their policy generation. The Rules view displays it.
- Added durable-state failure injection and an isolated rollback regression
  that injects a historical conntrack mark and proves it is denied.
- Provisioned `/var/lib/sentinel` with systemd `StateDirectory=sentinel`, making
  the generation floor writable inside the daemon's `ProtectSystem=strict`
  sandbox. Pre-commit environment failures fail closed without creating a
  misleading persistent uncertainty marker.
- Kept fs-verity optional and unchanged; it is not required by this schema.

## 1.9.5

- Added explicit `sha256` and opt-in `fs-verity-sha256` permanent-allow
  identities. Strict rules pin the measured digest and executable inode and
  never downgrade when support, protection, measurement, or continuity is lost.
- Added a per-prompt strict-identity selector, Rules-view identity migration,
  and the optional `SENTINEL_FSVERITY_POLICY=required` profile. Compatibility
  SHA-256 remains the default.
- Added rollback-compatible identity metadata, atomic persistence/migration,
  bounded protocol validation, and identity-specific private audit fields.
  Sentinel 1.9.4 ignores the metadata and sees the fs-verity digest as a
  nonmatching SHA pin, so rollback fails closed.
- Extended the disposable ext4 regression to enforce the real kernel digest,
  inode continuity, immutability, copy-loss rejection, replacement rejection,
  and strict/compatibility separation.

## 1.9.4

- Added descriptor-bound `FS_IOC_MEASURE_VERITY` discovery without enabling
  verity or changing application files, SHA-256 rule matching, or packet
  verdicts.
- Added bounded fs-verity status, algorithm, digest, errno, and filesystem
  telemetry to prompts, audit records, the Rules view, and posture findings.
- Distinguished measured, non-verity, unsupported kernel, unsupported
  filesystem, unsupported mount/superblock, measurement failure, executable
  replacement, and observed same-content copy-loss states.
- Added a disposable private-mount ext4 runtime regression proving real kernel
  measurement, retained-descriptor continuity, copy-loss classification, and
  replacement classification, plus explicit firewall-equivalence coverage.

## 1.9.3

- Added BTF fentry probes for IPv4/IPv6 `udp_sendmsg` that bind an
  already-assigned UDP source port to the sending UID, TGID, and kernel exec
  generation before OUTPUT/NFQUEUE. A restarted service can therefore replace
  a dead long-lived destination candidate without falling back to a redundant
  ordinary-`/proc` prompt.
- Added an O(1), collision-safe UDP source-port index. Only a genuinely stale
  or shared port triggers the existing bounded candidate pattern; multiple
  fresh senders remain ambiguous and fail closed rather than using last-writer
  wins.
- Kept the UDP send-return probe for auto-bound sockets and retained all 1.9.2
  rule, mark, nftables, diagnostics, and `/proc` authority boundaries.
- Added an isolated privileged service-restart regression and an inherited
  shared-port ambiguity regression.

## 1.9.2

- Replaced the generic NFQUEUE error with privacy-safe classification for
  receive, truncation, netlink parsing, missing headers/payloads, verdict
  delivery and socket poll failures while preserving fail-closed restart
  behavior.
- Switched queue reads to bounded `recvmsg(MSG_TRUNC)`, enlarged the receive
  buffer, and preserved the exact return value and immediate `errno`.
- Added a bounded diagnostic ring, atomic mode-0600 last-failure report,
  `sentinel-daemon --diagnostics`, queue/counter snapshots and systemd startup
  phases.
- Added attribution-source, age, liveness and exec-generation diagnostics for
  stale candidates and `prompt-rule-not-saved`, without expanding ordinary
  post-connect `/proc` authority.
- Added warning-clean unit tests for datagram truncation, report bounds/privacy,
  candidate summaries and failure storms, plus privileged startup-failure
  persistence/retrieval coverage in the isolated firewall suite.
- Retained 1.9.1 rule, mark, nftables and verdict semantics. The actual stale
  service/UDP identity repair remains scoped to 1.9.3.

## 1.9.1

- Added a privileged passive-FTP conntrack-helper regression. It proves a
  helper-created RELATED TCP data flow is denied without a controller, reaches
  the normal prompt path, and leaves the stamp chain only with an issued mark.
- Added a reproducible isolated benchmark for saved TCP/UDP flows, interactive
  decisions, UDP destination churn, prompt backpressure, restart migration,
  and daemon CPU/RSS changes, together with host and toolchain metadata.
- Isolated the privileged eBPF runtime harness from an installed Sentinel
  daemon. It now uses a disposable child cgroup, private mount namespace and
  private bpffs; production builds cannot redirect their root-cgroup attach.
- Hardened release generation so source archives always have one versioned
  top-level directory and private `RESTORE.md` material is excluded from both
  archives and SPDX source SBOMs.
- Retained the 1.9.0 enforcement semantics; this release changes validation and
  release evidence rather than packet policy.

## 1.9.0

- Closed the pre-`main()` traced-launch controller gap. A non-root controller
  now requires Yama `ptrace_scope >= 2` or a configured dedicated MAC label;
  current `TracerPid`, executable path, and mapping checks remain mandatory.
- Narrowed the conntrack `RELATED` exemption to ICMP/ICMPv6 errors. Related
  TCP/UDP data flows now cross NFQUEUE, attribution, and issued-mark enforcement
  just like ordinary new flows.
- Preserved the replacement no-bypass nftables policy when mark-worker startup
  or systemd readiness notification fails during a restart handoff. First-time
  activation failures still remove the newly introduced policy.

## 1.8.9

- Captured the kernel-selected TCP source port synchronously at
  `tcp_v4_connect` / `tcp_v6_connect` return and bound it to the connecting
  task's UID, TGID, executable generation, and address family before NFQUEUE.
  This closes first-SYN attribution misses when several applications share one
  CDN endpoint and cgroup egress runs after OUTPUT, while retaining fail-closed
  port-reuse, exec, PID-lifetime, and `/proc` authority boundaries.

## 1.8.8

- Bound UDP `sendmsg` identity to the socket cookie and refreshed that exact
  identity at cgroup egress. The UDP send-return probe retains pre-NFQUEUE
  source-port disambiguation for auto-bound sockets. Ordinary post-connect
  `/proc` attribution remains unable to consume or create permanent allows.

## 1.8.7

- Retained strong eBPF identity for a live local transport endpoint, so
  rapid destination-changing UDP relay discovery can reuse previously verified
  process evidence without falling back to prompts. PID lifetime changes,
  process/port reuse, exec, endpoint changes, and executable identity changes
  remain fail-closed.

## 1.8.6

- Added a bounded, digest-pinned socket identity snapshot for fail-closed daemon
  handoffs. Long-running applications with sockets opened before an upgrade can
  consume the exact allow that existed at snapshot time without granting general
  post-connect `/proc` attribution permission or creating new permanent rules.

## 1.8.5

- Restored saved allow rules for post-connect `proc-root` attribution when the
  attributed process is explicitly UID 0. Ordinary `/proc` attribution remains
  ineligible, while root-owned raw-socket services such as NetworkManager DHCP
  can persist their prompted decisions again.

## 1.8.4

- Prevented ordinary post-connect `/proc` attribution from consuming or
  creating saved allow rules; permanent allows now require connect-time kernel
  identity evidence outside the explicit pre-activation migration path.
- Added digest-backed deny rules and safe legacy migration so an unlinked or
  atomically replaced running executable remains denied only when its retained
  image verifies against the stored digest.

## 1.8.3

- Separated durable connection-mark allocation from live nftables activation.
  An existing path/mark mapping is no longer treated as proof that the mark is
  active in `issued_marks`; a transient activation failure is retried and
  reconciled without restarting the daemon.
- Moved first-time allow mark persistence and nftables activation to a bounded
  worker queue. Only packets waiting for that executable's mark remain held;
  NFQUEUE reception, unrelated verdicts, controller disconnects, and prompt
  deadlines continue on the main enforcement loop.
- Coalesced concurrent packets for one executable behind a single activation,
  added a wake pipe and a 16-second affected-packet deadline, and made failure,
  timeout, and shutdown resolve deferred packets as explicit denies. An allow
  event is emitted only after both durable and live-kernel mark state are valid.
- Added fault-injection coverage for one-time nftables activation failure,
  retry without restart, nonblocking worker dispatch, and concurrent waiter
  coalescing.

## 1.8.2

- Preserved the established-flow migration lane across daemon replacements.
  Dormant and rate-limited connections that predate first activation can no
  longer become permanently unmarked after a crash or normal service restart.
- Removed user-invocable package tools from the first-install allowlist. On the
  first 1.8.2 daemon start, matching automatic `apt`, `apt-get`, APT method,
  `dpkg`, and `snap` allows from older installations are retired once. An
  administrator can knowingly add one again afterward.
- Documented that executable allows are delegatable network capabilities,
  added unit coverage for both security fixes, and added isolated integration
  coverage for dormant-flow restart revalidation.

## 1.8.1

- Hardened manually-created global rules against pathname races. Sentinel now
  canonicalizes the selected executable and validates/hash-pins a permanent
  allow from one open file descriptor, rechecking the same inode and metadata
  before committing the rule. Manual deny rules use the same canonical path
  validation, and legacy unpinned allows are migrated through the same verifier.
- Tightened TCP/UDP packet parsing to the lengths declared by IPv4/IPv6 rather
  than trusting trailing NFQUEUE capture bytes. Unsupported IPv6 jumbograms,
  invalid TCP data offsets, malformed UDP lengths, truncated extension headers,
  and transport headers outside the declared IP packet now fail closed. Valid
  first IP fragments remain supported without misinterpreting later fragments.
- Added regression coverage for symlinked executable selection, FD-bound hashing
  across pathname replacement, IPv4/IPv6 declared-length inconsistencies, TCP
  header-length errors, UDP length errors, and fragment-aware UDP parsing.
- Removed the obsolete pre-1.8.1 pathname hash cache after manual-rule hashing
  moved to the same-FD executable verifier. This also keeps the daemon test build
  warning-clean under `-Wall -Wextra -Werror`.

## 1.8.0

- Removed production shell execution and PATH-based tool lookup. The root
  scanner and daemon now invoke constrained, root-owned absolute executables
  with explicit argv/environment/descriptor sets and bounded failure behavior;
  PDF export invokes `pdflatex` directly with shell escape disabled.
- Enabled and verified release ELF hardening (stack protector, fortified libc,
  PIE, full RELRO/NOW and non-executable stack), added deterministic fuzz-smoke
  plus a libFuzzer harness, and checked in CI for normal, sanitizer, fuzz,
  nftables, systemd, staged-install and isolated privileged integration gates.
- Documented vulnerability reporting and release/recovery policy, added SPDX
  SBOM/checksum release tooling, and made staged upgrades retain a checksummed
  last-known-good rollback snapshot including policy and mark state.
- Persistent bounded decision auditing introduced during the 1.7.x hardening
  work is now treated as part of the supported release baseline and documented
  alongside its privacy and rotation controls.

## 1.7.9

- Submitted NFQUEUE verdicts before synchronous audit, journald, rule-store,
  and GUI work. An allowed DNS or HTTPS packet can no longer time out merely
  because observability or permanent-rule persistence is slow. Verbose
  decisions now include source endpoints and measured queue latency.
- Moved executable-file SHA-256 verification to OpenSSL EVP. Large hash-pinned
  applications such as Codex no longer spend seconds in the first-connection
  NFQUEUE decision while retaining the same inode and metadata race checks.

## 1.7.8

- Retained the verified executable image from attribution through saved-rule
  matching. A short-lived process can no longer lose its SHA-pinned global
  allow and produce a false prompt merely because it exits before hashing.

## 1.7.7

- Retained live, exec-bound TCP connect identity for the bounded SYN
  retransmission lifetime. Exact source-port evidence remains short-lived, so
  delayed retries no longer become `?` without weakening port-reuse safety.

## 1.7.6

- Fixed the remaining TCP port-reuse failure where a stale collision entry
  with no owner was erased but still prevented lookup of a fresh executable
  candidate. This could alternate Codex global-rule allows with unresolved
  denies during parallel MCP startup connections.

## 1.7.5

- Fixed TCP ephemeral-port reuse incorrectly suppressing a fresh eBPF process
  candidate. Executable-wide allows now remain reachable when NFQUEUE sees a
  new Codex connection before cgroup egress replaces the old port record.

## 1.7.4

- Stopped presenting unusable prompts for connections whose originating
  process cannot be resolved. They now fail closed silently while resolved
  retries continue to use executable-wide rules normally.

## 1.7.3

- Restored executable-wide permanent allows for exact `/proc` socket-owner
  fallback. “Always allow this program” now applies to every protocol,
  destination and port even when an individual connection lacks eBPF evidence.

## 1.7.2

- Migrated the legacy unknown-executable mark defect to a permanent retired-ID
  tombstone, preserving the append-only no-reuse invariant across upgrades.
- Prevented unknown executables from receiving persistent connection marks.
- Made direct installation restart and verify the daemon, and return failure
  instead of printing a success message after a failed service activation.

## 1.7.1

- Fixed permanent allows for short-lived helpers by retaining a verified
  descriptor to the connect-time executable until the prompt is answered.
- Coalesced queued prompts after a permanent decision so one burst cannot keep
  presenting stale “Always allow” dialogs after the rule has been saved.

## 1.7.0

- Made the rule store private (`0600`) and daemon-owned. The GUI now receives a
  count- and size-bounded snapshot over its authenticated controller session
  and never opens the on-disk policy file.
- Added stable 128-bit rule IDs and ID-based deletion, strict rule and snapshot
  bounds, atomic v1/v2-to-v3 migration, rollback-on-failure tests, and persistent
  rule-ID correlation in the security audit trail.

## 1.6.0

- Added bounded, rate-limited revalidation of unmarked TCP/UDP connections that
  predate initial firewall activation. Exact current owners can consume saved
  allows without reconnecting; denial and all failure paths persist a
  fail-closed conntrack state while queue and prompt occupancy remain bounded.
- Extended the isolated firewall and nftables preflight coverage for the
  pre-activation migration lane and restart-orphan behavior.

## 1.5.0

- Replaced path-derived marks with an append-only, collision-checked private
  registry and exact nftables issued-ID membership checks. Unknown or merely
  prefix-shaped marks no longer enter the approved fast path.
- Removed the non-TCP/UDP accept-all rule. Only required link-local IGMP and
  IPv6 discovery/membership control traffic is exempt; other new protocols and
  unsafe fragments fail closed.
- Made the host-output, forwarded/network-namespace, and local-proxy boundaries
  explicit in the UI, documentation, policy tests, and integration harness.

## 1.4.1

- Bound SHA-pinned saved decisions and delayed permanent allows to the exact
  connect-time TGID, exec generation, process lifetime, executable path, and
  inode, failing closed across exec, exit, and PID-reuse races.

## 1.4.0

- Split the privileged monolith into a narrow firewall broker and an isolated
  posture scanner/event monitor with independent systemd capability,
  filesystem, device, address-family, and syscall restrictions.
- Added a root-only, executable-authenticated posture relay with strict frame
  and size validation. The relay cannot submit firewall verdicts or mutate the
  rule store.
- Updated staged installation and rollback handling for the new monitor
  service, and added regression and ELF-boundary checks for the privilege split.
- Fixed startup under the reduced capability set by applying the control
  socket's mode before transferring it to the configured desktop user.
- Removed the redundant in-unit control-socket health probe, which could not
  access the GUI-owned mode-0600 socket after capability reduction. Readiness
  remains gated by `Type=notify`, and staged activation still performs the
  privileged end-to-end health check.
- Made installation explicitly warn when a running GUI must be relaunched so
  executable-inode authentication does not reject the replaced process.

## 1.3.6

- Closed the normal-restart enforcement gap. systemd now gives the daemon a
  restart-specific signal, causing the old process to preserve its no-bypass
  nftables queue until the replacement has opened NFQUEUE and atomically
  installed the new policy. A real service stop still removes the policy.
- Bound connect-time attribution to kernel exec-generation tokens, preventing
  `execve()` and PID reuse from substituting an allowed executable, while
  safely composing ambiguous eBPF evidence with exact `/proc` socket owners.
- Restored saved-rule handling for exact root-owned `/proc` socket matches
  (`proc-root`), consistent with Sentinel's existing trusted-root model.

## 1.3.5

- Added an **Always allow this program** choice directly to connection prompts.
  It creates an explicit hash-pinned global rule covering all protocols,
  destinations and ports, while retaining the destination-scoped choice.
- Kept short-lived exact UDP/source-port evidence reusable across every packet
  already queued from one QUIC burst, rather than letting the first packet
  consume the identity needed by its siblings.
- Stopped old connected-UDP records for exited processes from vetoing a fresh,
  unique live sender; recent or genuinely conflicting candidates still fail
  closed.
- Moved UDP source-port capture from `udp_sendmsg` entry to its BTF `fexit`.
  Auto-bound QUIC sockets still have port zero on entry; the return hook sees
  the assigned ephemeral port and can disambiguate Discord from another
  same-UID application contacting the same Cloudflare endpoint.
- Added a privileged regression that verifies a genuinely unbound UDP socket
  starts at port zero and produces an exact TGID/source-port observation after
  its first `sendto()`. Kernel function IDs are discovered from vmlinux BTF at
  runtime, without adding a libbpf or clang dependency.

## 1.3.4

- Added the initial pre-netfilter `udp_sendmsg` attribution probe and
  source-port/TGID map. This handled already-bound UDP sockets but did not yet
  capture auto-bound sockets whose source port was zero at function entry.
- Added a privileged regression reproducing the Discord-versus-Python
  Cloudflare collision. Ambiguous or stale observations continue to fail
  closed instead of selecting an arbitrary executable.

## 1.3.3

- Persisted Sentinel's validated attribution maps under
  `/sys/fs/bpf/sentinel`, preserving process observations across daemon
  restarts instead of orphaning already-connected UDP sockets.
- Gave connected UDP observations a bounded 30-day lifetime while retaining
  the strict three-second window for ordinary sends. Cross-process collisions
  still poison the observation and fall back safely.
- Added source endpoints and targeted miss diagnostics to unresolved prompts;
  expanded tests for dormant connected UDP and exact connected `/proc` lookup.

## 1.3.2

- Added a collision-safe, source-port-aware eBPF map for exact UDP attribution.
  Short-lived QUIC sockets can now retain their originating executable even
  when several same-UID applications contact the same CDN endpoint and the
  socket closes before the `/proc` retry.
- Kept the per-TGID candidate and exact `/proc` paths as fail-closed fallbacks;
  source-port collisions are poisoned rather than assigned to an arbitrary
  process.

## 1.3.1

- Refreshed repeated eBPF UDP observations so long-lived QUIC senders do not
  lose process provenance after the attribution window.
- Preserved per-process candidates when same-UID applications contact the same
  UDP endpoint. Helpers belonging to one executable now produce an exact
  application path; genuinely different or vanished executables remain
  ambiguous and fall back safely instead of being guessed.

## 1.3.0

- Made prompt-created permanent allows least-privilege rules scoped to the
  observed protocol, destination address and port. Kept global allows as an
  explicit advanced operation and added a backward-compatible v2 rule format.
- Added per-executable conntrack marking and a deny set checked before approved
  flow reuse. Permanent denies now block already-established traffic on its
  next packet and persist across daemon restarts.
- Migrated bundled path-only exceptions to hash-pinned, service-port scopes and
  made legacy/global policy clearly visible in the GUI.
- Preserved connections that predate firewall activation, including the GUI's
  own network session, while requiring every newly approved TCP/UDP flow to
  carry a Sentinel mark before it can leave the host. Kept loopback traffic
  exempt in both output stages so local DNS resolver requests continue working.
- Added `START_SERVICE=0` for fail-safe upgrades that install a new build
  without unexpectedly activating the firewall before validation.

## 1.2.0

- Extended per-process enforcement to IPv4/IPv6 UDP, including QUIC, with
  strict UDP parsing, burst-safe cgroup UDP `sendmsg` attribution, and a
  UID-checked unconnected-socket `/proc` fallback that rejects real ambiguity.
- Made policy installation atomic and enforcement-loop recovery fail closed;
  unexpected NFQUEUE failures preserve the queue rule and are always restarted
  by systemd instead of removing the firewall and exiting successfully.

- Authenticated the control peer by installed executable, trusted executable
  mappings, injection-sensitive environment, trace state, and optional
  `SO_PEERSEC`, in addition to its pinned UID. The GUI is non-dumpable and a
  second controller can no longer evict the active one.
- Made eBPF collisions explicitly ambiguous with exact-tuple fallback, held
  executable descriptors while hashing, and prohibited failed hashes from
  becoming permanent unpinned allows.
- Made daemon output nonblocking and bounded, rule persistence atomic and
  acknowledged, protocol fields strictly decoded, and long-lived caches/UI
  feeds bounded. Posture alert history now survives GUI disconnects.
- Added cancellable, deadline- and output-bounded scanner subprocesses with
  captured diagnostics and incomplete-check findings. Scan cadence is measured
  from completion, preventing a slow scan from creating continuous load.
- Diffed finding evidence as well as severity; corrected disk-encryption,
  UFW/firewalld-policy, sysctl-remediation, sensitive-file, mount, disk-I/O,
  route, thermal-sensor, and CPU-counter edge cases.
- Moved PDF generation off the GTK thread, bounded both LaTeX passes, hardened
  the systemd service, and expanded strict parser/hash/scanner and privileged
  IPv4/IPv6 eBPF collision tests.

## 1.1.0

- Added dependency-free cgroup `connect4`/`connect6` eBPF attribution, including
  PID/TGID, UID, executable, command line and cgroup in firewall prompts, with
  a full-tuple asynchronous `/proc` fallback. The service capability set
  includes `CAP_PERFMON` for kernels that require it while loading these hooks.
- Made queued-packet handling fail closed, validated nftables/NFQUEUE setup,
  parsed IPv6 extension headers, enabled NFQUEUE UID metadata and prevented a
  losing second daemon from removing the active daemon's firewall table.
- Strengthened executable hash caching with inode, ctime and nanosecond metadata
  and hash-through-`/proc/<pid>/exe` identity.
- Fixed stale prompts, daemon disconnect polling, shutdown thread lifetime,
  inactive-UFW classification, specific-address listener detection, network
  counter underflow and unsafe hardcoded control UID installation.
- Added core regression tests, sanitizer coverage and privileged IPv4/IPv6 eBPF
  runtime tests.

## 1.0.6 (patch)

- Replaced the once-per-scan `timedatectl` subprocess with a bounded direct
  query to `org.freedesktop.timedate1` on the system bus. Sentinel still checks
  the same `NTPSynchronized` property, but no longer creates a short-lived
  process every 60 seconds that can race host process monitors while exiting.
  An unavailable system-bus result is now reported separately from a verified
  unsynchronised clock.

## 1.0.5 (patch)

- Fixed a flood of `g_spawn_sync() … ECHILD … waitpid()` warnings from the
  daemon. The daemon set `SIGCHLD` to `SIG_IGN` to auto-reap the long-lived
  `journalctl` auth-watch child, but that disposition also made the kernel
  reap the short-lived children spawned by the posture scanner's `run_cmd()`
  (`ss`, `apt-get -s`, …) before `g_spawn_sync()` could `waitpid()` for them —
  so every scan logged a burst of ECHILD warnings and lost each command's exit
  status. `SIGCHLD` is now left at its default and the `journalctl` child is
  reaped explicitly (in `drain_auth_watch()` on EOF and at shutdown).

- Fixed the auth/login monitor: `journalctl` was already being filtered for
  the `su` identifier, but no handler matched those lines, so failed/successful
  `su` attempts were silently dropped instead of alerting. `su` now gets the
  same brute-force tracking as SSH (5+ failed `su` attempts to the same target
  user within 60s raises a HIGH alert), plus a LOW alert on a successful `su`.

## 1.0.5

- **Process-exec monitor**: a new always-on watcher subscribes to the kernel's
  proc-connector (`NETLINK_CONNECTOR`) and alerts the instant a process is
  executed from a suspicious path (`/tmp`, `/var/tmp`, `/dev/shm`, …) or from
  an already-deleted binary — common droppers/memory-resident-malware
  patterns a periodic scan would miss entirely.
- **Auth/login monitor**: a new always-on watcher tails the systemd journal
  for `sshd`/`sudo`/`su`/`useradd`/`userdel`/`groupadd`/`usermod` and alerts
  live on SSH logins, possible SSH brute-force bursts, sudo invocations, and
  account creation/removal/modification.
- Both watchers feed the existing Posture tab's "Changes (live)" feed
  alongside scan-diff alerts, and degrade gracefully (daemon keeps running)
  if the kernel feature or `journalctl` isn't available; either can be
  disabled with `SENTINEL_DISABLE_EXEC_WATCH=1` / `SENTINEL_DISABLE_AUTH_WATCH=1`.
- The `PALERT` wire message gained an optional trailing detail field (still
  backward-compatible with the 3-field form) so these watcher events can
  carry a one-line detail (path/PID/user/command) in the feed.

## 1.0.2 and earlier

- Initial unification of Pulse (vitals), Warden (firewall) and Envision
  (posture) into Sentinel, with the posture scan turned into a continuous,
  diffed, real-time monitor.
