# How Sentinel decides a connection

[User guide](USAGE.md) · [Enforcement boundary](#firewall-enforcement-boundary) · [Security policy](../SECURITY.md)

The firewall broker makes the decision. The desktop can answer a prompt,
and the posture monitor can report a change. Only the broker can give the
kernel a packet verdict.

```mermaid
flowchart TD
    Out["New outbound TCP or UDP flow"] -->|"nftables output hook"| Queue["NFQUEUE 0"]
    Queue --> Broker["sentinel-daemon"]
    Identity["eBPF and process evidence"] --> Broker
    Rules["Saved rules"] --> Broker
    Broker -->|"Needs a decision"| UI["Authenticated GTK controller"]
    UI -->|"User choice"| Broker
    Broker -->|"Verdict"| Kernel["Kernel accepts or drops the packet"]
    Monitor["sentinel-monitor"] -->|"Posture events"| Broker
```

The diagram follows queued flows. Loopback traffic, established connections,
migration, and local control traffic have specific handling described below.
The monitor channel carries no firewall commands.

## Three processes

The desktop uses `/run/sentinel.sock`. The posture service uses its own
root-only relay at `/run/sentinel-monitor.sock`.

| Component | Runs as | Job |
|---|---|---|
| **`sentinel-daemon`** | root (systemd) | A narrow firewall broker: nftables, NFQUEUE, eBPF/connect attribution, authenticated decisions, and the private rule store. Its posture relay accepts bounded snapshot/alert frames plus PID-lifetime/observation-bound current-image requests from the pinned monitor executable; firewall commands are not valid on that socket. |
| **`sentinel-monitor`** | root without firewall/BPF capabilities (systemd) | Runs posture scans and the process/auth watchers in a separate capability, filesystem, device, address-family, and syscall sandbox. It cannot access `/etc/sentinel` or `/sys/fs/bpf`; on `/proc/<pid>/exe` permission denial it may request only a bounded executable path from the authenticated daemon relay. Report rendering remains in the unprivileged GUI. |
| **`sentinel`** | your user (GTK4) | The desktop interface. The Firewall page owns the socket and is the I/O hub: firewall traffic drives its prompt/log, and posture frames on the same socket are forwarded to the Posture page. Resource monitoring needs no privileges and just reads `/proc`/`/sys`. |

## Connection marks and policy generations

When a new TCP or UDP flow has no matching allow, Sentinel denies it if the
controller is absent or the prompt expires. New queued flows are also dropped
while the NFQUEUE listener is unavailable. Unexpected enforcement failures preserve the queued
policy while systemd relaunches the daemon, and policy replacement is one
atomic nftables transaction. Approved flows receive a collision-checked ID
from the private append-only `/etc/sentinel/marks.conf` registry. The nftables
fast path accepts exact registered IDs, never a value that merely shares a
reserved prefix. IDs remain bound to their original executable and are never
reassigned; registry loss or corruption after migration prevents startup. A
new ID is not eligible for an allow until its registry snapshot has been
durably written and nftables confirms that the ID is live in `issued_marks`.
Those are tracked as separate states, so a transient nftables failure is
retried without reusing or falsely accepting the ID. First-time persistence
and activation run on a worker: packets for the same executable coalesce behind
one job while unrelated NFQUEUE work and prompt deadlines continue. The queue
holds at most 4,096 affected packets, and failure, shutdown, or the 16-second
activation deadline resolves them as explicit denies.

The exact bytes of `rules.conf` and `marks.conf` are committed together in a
private generation manifest, while a non-rollback monotonic floor under
`/var/lib/sentinel` prevents an old generation number from becoming current
again. Startup publishes an active-generation marker only after the nftables
transaction succeeds. If rollback or an interrupted transition leaves no proof
that existing conntrack marks belong to the loaded generation, Sentinel assigns
fresh marks, permanently tombstones the historical values, and drops every
Sentinel-prefixed mark not in the current `issued_marks` set before the generic
established-flow exemption. Audit decisions and restart handoff identities are
bound to the durable generation. Sentinel 1.9.7 additionally mirrors each
verified manifest and its complete registered-mark set into a fresh BPF hash
map. The replacement is populated and validated off-path, frozen, pinned, and
then published through one atomic array-of-maps reference update. The preceding
complete generation remains pinned for bounded restart recovery. This mirror is
diagnostic groundwork only: nftables/NFQUEUE remains the sole verdict authority,
and an unsupported freeze or failed publication retains the previous complete
map without creating an allow fallback.

An executable-wide deny is checked before approved-flow reuse, so it revokes
existing traffic immediately and remains effective across daemon restarts.
Allow-rules are pinned to the binary's **SHA-256**
(tamper-evident). A failed or unstable hash can never create an unpinned
permanent allow. The daemon writes its rule store with `fsync()` plus atomic
rename and acknowledges persistence failures to the GUI.

## Controller identity

The control socket is mode `0600`, owned by the explicit
`SENTINEL_ALLOW_UID`, and every client is checked with `SO_PEERCRED`. UID is
not treated as controller identity: the peer must be the canonical
root-owned/non-writable `SENTINEL_CONTROLLER_EXE`, its executable mappings
must come from root-owned/non-writable paths, its startup environment must not
contain dynamic-loader/module injection settings, and it must not be traced.
When a package upgrade atomically replaces a mapped system library, the daemon
verifies a trusted replacement at the same root-controlled path and filesystem
device before continuing to trust it; unrelated deleted mappings remain rejected.
The GUI makes itself non-dumpable. A second controller is rejected instead of
evicting the first. Deployments with SELinux/AppArmor can additionally pin an
exact `SO_PEERSEC` label using `SENTINEL_CONTROLLER_PEERSEC`.
Because a same-UID parent can trace and alter a child before the child's
`main()` makes it non-dumpable, the daemon also requires either
`kernel.yama.ptrace_scope=2` (or stricter) or that exact MAC label before it
accepts a non-root controller. Scope 0/1 is rejected rather than treating a
current `TracerPid` value of zero as proof that the process was never traced.

The posture re-scan runs as root, so privileged checks such as `/etc/shadow`,
sudoers, and the bounded root-filesystem SUID inventory have the required access.
The SUID inventory deliberately uses `find / -xdev`: it counts every reliable
result on the root filesystem and displays at most the first 40 paths.

## Process attribution

Process attribution is captured by tiny cgroup-v2 programs on the `connect4` /
`connect6` hooks and the UDP `sendmsg` hooks (for connectionless datagrams).
They record the originating PID/TGID,
UID and kernel command before NFQUEUE sees the first packet. The daemon adds the
executable, complete command line and cgroup to the prompt. Repeated UDP events
refresh their observation so long-lived QUIC sessions do not become stale.
For already-bound UDP sockets, Sentinel captures the sending UID, TGID,
source port and exec generation synchronously at `udp_sendmsg` entry, before
the packet can reach NFQUEUE. This lets a restarted DNS/NTP-style service
replace a dead destination-level identity without relying on post-connect
`/proc`. A collision-safe O(1) port index handles the normal path; a bounded
candidate walk is used only after a real stale/collided port and retains every
fresh sender, so inherited or shared-port traffic remains ambiguous rather
than being guessed. Sentinel also captures the assigned source port at UDP
send return after Linux auto-bind has selected it, preserving coverage for
short-lived unbound sockets and later packets. When a source port is
unavailable, Sentinel retains every destination candidate; helpers that
resolve to one executable are safely shown as that application, while
different executables remain deliberately ambiguous. A unique
UID/source-port socket supplies an additional safe `/proc` fallback. Sentinel
uses the kernel `bpf()` ABI directly, so clang and libbpf are not build
dependencies. The systemd unit grants the narrowly scoped `CAP_BPF` and
`CAP_PERFMON` capabilities needed to load these programs on supported kernels.
Each observation also carries a kernel-maintained exec-generation token that
is checked on both sides of the `/proc/<pid>/exe` read, preventing `execve()`
or PID reuse from substituting a different executable before policy is applied.
When destination-level eBPF evidence is ambiguous, an exact full-tuple `/proc`
socket owner can safely disambiguate it as long as the matching connect-time
exec token is unchanged. Strong eBPF evidence is also retained in a bounded
local-endpoint cache. A later flow from the same protocol, UID, source address,
and source port may recover that evidence only while the PID lifetime,
executable path/inode, and BPF exec generation are unchanged. This supports
rapid destination-changing UDP relay traffic without scanning `/proc` on the
strong packet fast path.

TCP attribution additionally captures the kernel-assigned source port at the
return of `tcp_v4_connect` / `tcp_v6_connect`. This hook runs synchronously in
the connecting task after ephemeral-port selection and writes an exact
UID/family/source-port identity before the first SYN reaches Sentinel's
NFQUEUE decision. The socket-cookie egress join remains an independent refresh
path for later packets. Port reuse replaces the exact entry from the new
connect operation, while PID lifetime, executable inode, UID, and kernel
exec-generation checks continue to gate saved-rule use.

An ordinary post-connect `/proc` attribution may still name the application in
a prompt and may enforce a deny, but it cannot consume or create a permanent
allow. There are three deliberately narrow exceptions: UID-0 `proc-root`
attribution; exact saved-allow revalidation of established traffic; and a
bounded restart-handoff snapshot that can consume only the exact digest-pinned
allow captured for that socket and cannot create a new rule. These boundaries
avoid turning a racy post-connect process lookup into general allow authority.

### Reading the attribution labels

| Label | Meaning and saved-allow authority |
|---|---|
| `ebpf` / `ebpf-proc` | Strong connect/send evidence, optionally exact-tuple disambiguated; saved allows are eligible. |
| `ebpf-socket` | Bounded continuation of earlier strong evidence for the same local endpoint and unchanged process identity; saved allows are eligible. |
| `proc-revalidation` | Exact established-flow revalidation during policy activation/replacement; saved allows are eligible. |
| `proc-root` | Post-connect fallback explicitly bound to UID 0; saved allows are eligible. |
| `proc-handoff` | Exact socket/digest captured during a real restart handoff; it may consume only that allow and cannot create one. |
| `proc` | Ordinary post-connect fallback; useful for prompts and denies, but cannot consume or create a saved allow. |

## Executable identity

Sentinel measures fs-verity identity through the same already-open
executable descriptor used for SHA-256 validation. Prompts, audit records, the
Rules view, and posture findings distinguish a kernel-measured digest, a file
without verity, unsupported kernel/filesystem/mount states, measurement failure,
path replacement, and an observed same-content copy that lost verity. This is
observational unless a strict rule is selected. Sentinel never enables verity
or modifies application files. Package upgrades
normally replace an inode; backup, restore, and plain copy tools may omit
fs-verity metadata.

Version 1.9.5 retains ordinary SHA-256 rules as the default compatibility
identity and adds an explicit, opt-in `fs-verity-sha256` allow identity. A
strict rule pins the kernel-measured digest plus executable device/inode and
requires all of them through the retained connection-time descriptor. Missing
support, protection loss, measurement uncertainty, digest change, or inode
replacement cannot fall back to SHA-256 and prompts again. The Rules view can
migrate an unchanged allow in either direction atomically. Set
`SENTINEL_FSVERITY_POLICY=required` in `/etc/sentinel/sentinel.conf` only for an
explicit strict profile; it leaves compatibility rules stored but inactive.
The default is `optional`, so systems without fs-verity behave like 1.9.4.

## Firewall enforcement boundary

Sentinel enforces traffic generated in the host network namespace at the
`inet` output hook. New TCP and UDP flows are attributed and queued. Related
ICMP errors are retained through conntrack; IPv4 IGMP with TTL 1 and the IPv6
hop-limit-255 MLD/router/neighbor-discovery messages required for local network
operation are narrowly exempt. New ICMP echo/diagnostic traffic, raw IP,
malformed or unattributable fragments, and unknown extension chains fail closed.

On the first activation after Sentinel was explicitly stopped, established
unmarked host-originated TCP/UDP flows enter a one-packet migration lane.
Reply-direction traffic for inbound connections remains outside Sentinel's
output-originator boundary. The authenticated
controller starts migration immediately; if it never attaches, a 10-second
grace period prevents indefinite bypass. Admission is limited to 64 flows per
second with a 64-flow burst, so at most 1,344 migration decisions can be held
during the 20-second prompt window—well below the 4,096-packet pending and
NFQUEUE limits. For a ready backlog of *N* active flows, admission completes in
at most `ceil(max(0, N - 64) / 64)` seconds, and each admitted decision finishes
within another 20 seconds. Dormant flows become eligible on their first later
outbound packet. Exact current `/proc` socket ownership, process lifetime, and
executable inode/hash let known saved software retain its connection. A deny,
timeout, controller loss, malformed packet, or attribution failure stamps the
flow rejected. Only each rate-limited admitted flow pauses during its bounded
decision window; excess established flows remain connected until admission, so
activation cannot queue or stop the whole host at once. Loopback and already
issued connections take priority and never enter the migration lane.

Forwarded Docker, Podman, VM, or routed-namespace traffic, and traffic
originating inside a separate network namespace, is **not covered**. The
Firewall page displays this boundary; apply policy inside those namespaces or
at their forward hook when needed. Local proxy traffic is attributed to the
proxy, which is the network originator visible to the kernel. Sentinel does not
claim the original client identity unless an authenticated mechanism conveys it.

The daemon's client socket is nonblocking. Complete protocol lines are held in
a bounded 2 MiB queue, and a controller that stops reading is disconnected
without stalling NFQUEUE. Posture alerts are retained in a 200-entry daemon
history and replayed on reconnect; the GUI also bounds its activity and change
feeds. Scanner subprocesses have 30-second deadlines, a 1 MiB combined-output
limit, process-group cancellation on shutdown, and explicit incomplete-check
findings instead of silently interpreting command failure as clean.

Firewall decisions and security-relevant controller and policy events are also
written as structured JSON lines to the private
`/var/log/sentinel/audit.jsonl`. The audit trail is rate-limited and rotates at
8 MiB with four files retained by default. It excludes command lines, cgroups
and packet payloads. Executable and destination fields can be reduced or
omitted with the privacy settings documented in `/etc/sentinel/sentinel.conf`.
Audit decision and rule-change records include bounded `fsverity_status`,
algorithm, digest, errno, and filesystem-magic fields. Audit I/O or fs-verity
measurement failure is reported but never changes a firewall verdict.
Version 1.9.9 turns the 1.9.8 executable-provenance epochs into a bounded,
human-explained classification vocabulary and reports classification counts,
drain-delay percentiles, daemon CPU time, and peak RSS. It remains strictly
audit-only: it cannot authorize traffic, revoke authority, or alter a rule,
mark, prompt, verdict, or nftables transaction. See
[`docs/PROVENANCE-1.9.9.md`](PROVENANCE-1.9.9.md) for exact visibility and
privacy boundaries.

## Controller threat model

Sentinel protects the root control protocol from arbitrary applications that
merely share the desktop UID. The installed GUI and all executable libraries it
loads must remain root-owned and non-writable; the staged installer establishes that
layout. Root remains trusted because root can already replace the daemon,
controller, rules, and service configuration.

On an X11 desktop, another GUI application may be able to synthesize input into
the real Sentinel window; that is a desktop-wide X11 isolation limitation, not
a Unix-socket authentication bypass. Prefer Wayland for GUI isolation or set
`SENTINEL_CONTROLLER_PEERSEC` under a mandatory-access-control policy when
Sentinel is used as a serious enforcement boundary. The proc-connector exec
watch is also best-effort: a very short-lived task may exit before `/proc`
identity is read. Firewall attribution does not rely on that watcher; it uses
the separate connect-time eBPF path and exact-tuple fallback.
