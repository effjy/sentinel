# Security policy

## Supported versions

Sentinel is security-sensitive software. Security fixes are provided for the
latest minor release line only. The current line is 2.0.x.
Older releases should be upgraded before reporting a suspected defect unless
the defect itself blocks upgrading.

## Threat model and enforcement boundary

Sentinel's root daemon is an outbound TCP/UDP enforcement broker. It treats the
local root account, the kernel, and root-owned installed binaries/configuration
as trusted. The desktop controller is not trusted merely because it has the
same UID as the user: the daemon also pins the installed controller executable
and can optionally require a MAC peer label. Non-root controller authentication
also requires either Yama `kernel.yama.ptrace_scope >= 2` or an exact dedicated
MAC label. This prevents a hostile same-UID parent from altering the controller
before its early `PR_SET_DUMPABLE=0` and then detaching before authentication.

The firewall is intended to fail closed for new traffic when the controller is
absent or attribution cannot be established. Persistent allow rules remain
available without the GUI. A newly allocated connection mark is not accepted
until both its append-only registry record is durable and its live nftables
`issued_marks` membership is confirmed; persistence or activation failure
denies only the affected packets. Process attribution is based on connect-time
and UDP-send eBPF when available. Those observations are bound to socket
cookies. TCP source ports are joined synchronously at kernel connect return.
For already-bound UDP sockets, send-entry evidence joins the current task to
the source port before NFQUEUE through a collision-safe index; send return
retains auto-bind coverage. UDP tuples are also joined at egress, which
refreshes TCP observations as well.
The exact durable rule and mark bytes are bound to a monotonic policy
generation. A root-owned floor outside rollback prevents generation-number
reuse, and the active marker is published only after nftables installation.
Rollback or an interrupted transition rotates active executable marks into
permanent tombstones. nftables accepts only current `issued_marks` and drops
every other value in Sentinel's reserved mark namespace before established-flow
handling, so historical conntrack state cannot regain authority through numeric
equality. Audit and restart-handoff authorization are generation-bound.
Malformed, mixed, missing-required, or uncertain policy state fails closed.
Sentinel 1.9.7 publishes a non-authoritative kernel mirror only as one complete
frozen generation. A candidate inner map contains the verified manifest
identity and every registered active mark, is validated before publication,
and becomes visible through one array-of-maps reference update. The previous
complete generation remains pinned for bounded recovery. Allocation,
population, validation, freeze, pin, or switch failure cannot expose a partial
map; unsupported map freezing or publication failure is reported and leaves
the prior generation in place. nftables/NFQUEUE remains the sole packet-verdict
authority in 1.9.7, so the mirror cannot bypass prompting, attribution,
issued-mark membership, revocation, or the stale-mark guard.
Sentinel 1.9.8 adds optional audit-only executable-provenance telemetry. Its
bounded raw-syscall events are tied to TGID lifetime and the existing exec
token, and mapping resolution records categories plus device/inode without
paths. Loss, races, unsupported hooks, restart gaps, and bound overflow become
explicit uncertainty. Provenance state is never consulted by packet verdict,
prompt, rule, mark, revocation, or nftables code; security classification is
not part of 1.9.8. Sentinel 1.9.9 classifies that evidence with a bounded,
documented vocabulary and reports latency/resource measurements. Classification
and administrator plugin labels remain mechanically absent from enforcement;
telemetry failure retains the 1.9.8-hotfix enforcement path. Exact visibility,
uncertainty, precedence, and privacy-safe replay behavior are documented in
`docs/PROVENANCE-1.9.9.md`.
fs-verity discovery remains observational for ordinary `sha256` rules. An
explicit `fs-verity-sha256` allow instead pins the kernel-measured digest and
the executable device/inode observed through the same stable descriptor.
Absence, measurement failure, digest change, copy loss, or replacement cannot
downgrade that rule to SHA-256. Strict enforcement is opt-in per rule or through
`SENTINEL_FSVERITY_POLICY=required`; compatibility SHA-256 remains the default.
Sentinel does not enable verity or modify application files. The base rule line
stores the fs-verity digest so Sentinel 1.9.4 rollback fails closed if it ignores
the accompanying identity metadata.
Ordinary post-connect `/proc` evidence cannot consume or create saved allows.
The posture scanner is a separate service with a smaller capability set and
cannot issue NFQUEUE verdicts or modify Sentinel's rule store. If that sandbox
cannot read a user process's `/proc/<pid>/exe`, it may ask the authenticated
daemon relay only for a bounded executable path tied to the process PID and
start time. The daemon verifies that lifetime before and after lookup; the
monitor matches it again and rejects a reply superseded by a later observed
EXEC for that PID. Linux proc connector does not supply the executable inode or
Sentinel's BPF exec token, so delegated resolution is a post-event current-image
observation, not proof of the exact image that caused the connector event.
Requests are count-, rate-, size-, and timeout-bounded and are parsed separately
from firewall commands.
Scanner subprocesses are selected from a fixed absolute allowlist. Sentinel
opens each executable once with `O_NOFOLLOW`, verifies the opened regular file
is executable, root-owned and not group/world writable, validates every path
ancestor, and invokes that same descriptor with a constructed environment.
User-administrable `/usr/local/bin` is not searched by the privileged scanner.

### Executable digest reuse

The 1.9.9-chromefix daemon keeps at most 128 SHA-256 measurements in memory.
Each slot expires 60 seconds after measurement. A hit never extends that
deadline. The first check of a large program can still delay the queue.

Only a linked, root-owned regular executable on an ext-family filesystem
without group or other write permission qualifies. Every lookup uses a
verified descriptor and requires the same path, device, inode, mode, owner,
group, size, nanosecond mtime and ctime. The daemon also checks the UID,
TGID, process start time, live nonzero eBPF exec token and policy generation.
It checks descriptor metadata again after obtaining the digest. A miss,
collision, unsupported filesystem or unavailable live identity uses the
existing full descriptor hash path. An exited helper cannot seed the cache.

Rule matching, deny precedence, fs-verity requirements, revocation, mark
checks and per-packet verdicts run independently of digest reuse. The cache
holds no file descriptors or verdicts and disappears on restart.

### Installation

Installation is also an explicit privilege boundary. Never execute `make` as
root from a desktop-user-owned source tree. Sentinel's supported hotfix intake
builds a payload without privilege, copies its archive into root-private
storage, verifies an independently recorded outer SHA-256, verifies the inner
file manifest, and activates only the resulting root-owned stage. This protects
the interval after artifact review; producing a trusted artifact on a host
already compromised at the build-user level still requires an independent
build/signing environment. The source-tree activation helper is non-executable;
only its manifest-bound copy inside the authenticated payload is a supported
root entry point. After the first bootstrap, the installed root-owned
`/usr/local/sbin/sentinel-install-bundle` front end performs the private copy,
outer-digest check and constrained extraction from an explicit bundle path and
independently obtained digest; it never trusts an adjacent checksum file. The
installed activator first verifies and preflights the complete root-private
payload. Only then may the manifest-bound staged activator preflight again and
activate its declared file set, allowing authenticated future bundles to add a
managed file without an older activator silently omitting it.
Conntrack-related ICMP/ICMPv6 errors are retained, but a distinct TCP/UDP flow
classified `RELATED` is still queued, attributed, and marked; helper-created
expectations do not bypass the new-flow boundary.

An executable allow is a delegatable network capability. It authenticates the
executable image that originates a new flow, not the process that supplied its
arguments, configuration, plugins, input, or launch request. Do not allow an
interpreter, helper, proxy, plugin host, or user-invocable command unless every
local process able to drive it may safely inherit the saved network scope.

Sentinel does not claim to defend against a compromised kernel or root account.
On X11, another desktop application may be able to synthesize GUI input; use
Wayland and/or a MAC policy when desktop isolation is part of the security
boundary.

## NFQUEUE control replies in the nfqfix candidate

The receiver verifies the netlink sender is the kernel, validates all message
boundaries, and separates packet events from control replies. Only a complete,
uncapped `ENOENT` reply for the current queue's single-packet verdict request
with a supported verdict header is recoverable. The kernel reports this when
the packet has already left the queue; no retry or replacement verdict is sent.
Queue loss (`ENODEV`), owner mismatch (`EPERM`), malformed messages, and other
errors remain fatal. Counters and bounded protocol metadata preserve evidence
without logging packet payloads. Firewall bypass remains disabled.

## Reporting a vulnerability

Please use the repository's **GitHub Security Advisory / private vulnerability
reporting** channel when available. Do not open a public issue for an
unpatched vulnerability and do not include secrets, packet payloads, or other
users' private data in a report.

A useful report includes the affected version, platform/kernel, reproduction
steps, expected and observed behavior, security impact, and any minimal test
case. Please state whether the issue can cause an allow/deny bypass, controller
authentication failure, privilege escalation, policy loss, or audit loss.

## Response expectations

The project targets acknowledgement within 7 days and an initial severity and
reproduction assessment within 14 days. Fix and disclosure timing depends on
impact and complexity. Critical enforcement bypasses should be handled as
coordinated fixes before public technical details are published.

## Security updates

Security releases should use a signed Git tag, release checksums, an SBOM, and
a changelog entry describing impact and upgrade urgency without publishing
weaponizable detail before users have an update path. Release artifacts can be
prepared with `scripts/release-artifacts`.
