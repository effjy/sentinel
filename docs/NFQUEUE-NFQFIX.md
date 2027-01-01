# 1.9.9 NFQUEUE maintenance correction

This candidate was derived from the checksum-verified 1.9.9-maintenance source
archive. Its artifact identity is `1.9.9-nfqfix`; the product version, policy
schema, and wire protocol remain 1.9.9. Accepted maintenance artifacts are
preserved. This candidate has not been installed on the host.

## Evidence and limits

The October 5 failure record reported a 52-byte datagram, 24 successful
datagrams, no callback verdict failure, and a generic `EBADMSG`. It did not
retain the netlink header or an actual kernel error code. Similar failures
predate the package upgrade. The upgrade also replaced Mesa libraries still
mapped by the running GUI, explaining the separate deleted-mapping controller
authentication rejection. A reboot refreshes those mappings and loads the new
kernel, but it does not correct the daemon's control-message handling.

An isolated network namespace on the running `7.0.0-34-generic` kernel reproduced
the following result using the installed netfilter libraries:

```text
send verdict result=32 errno=0
received=52 kernel_sender=0 type=2 len=52 flags=0 seq=0
kernel_error=-2 original_type=769 original_len=32
legacy parser result=-1 errno=0
```

The request was `NF_DROP` for an absent packet ID. The kernel correctly returned
`NLMSG_ERROR(-ENOENT)`, echoing the verdict request. The deprecated
`nfnl_handle_packet()` path tries to dispatch that control message as a
subsystem event, returns `-1`, and does not set `errno`. Sentinel's old fallback
then labels it `EBADMSG` and stops the daemon. The original saved datagram cannot
be identified conclusively from its byte count; this reproduction establishes
a real bug matching that failure pattern rather than proving its historical
payload.

The [kernel verdict handler](https://github.com/torvalds/linux/blob/v7.0/net/netfilter/nfnetlink_queue.c)
returns `ENOENT` when the packet ID is absent. Queue loss is `ENODEV` and an
owner mismatch is `EPERM`.
The [libnfnetlink source](https://android.googlesource.com/platform/external/libnfnetlink/+/refs/heads/o-preview/src/libnfnetlink.c)
shows the distinction between its legacy packet parser and error-aware paths;
the installed library's disassembly and the reproduction confirm that behavior
on this host.

## Correction

- Verify the sender address identifies a unicast kernel netlink message.
- Validate every message boundary before dispatching the datagram, including
  trailing bytes, and process mixed packet/control messages separately.
- Dispatch actual NFQUEUE packet events through the existing callback.
- Consume successful ACKs without treating them as packets.
- Recover only a complete, uncapped `ENOENT` reply for a supported single-packet
  verdict request targeting the current queue. Check the echoed generic header,
  request flags, and verdict/mark attribute lengths and uniqueness.
- Count and record the vanished packet ID without sending a retry verdict.
- Keep other kernel errors and malformed messages fatal, preserving the real
  error and bounded protocol metadata without packet payloads or addresses.

No queue bypass or fail-open option is added. No allow rule, mark authority,
attribution decision, controller authentication rule, or policy format changes.

## Focused regression

The regression failed against the old handling path before the correction.
Synthetic checks cover stale replies, ACKs, multiple messages, incorrect queues,
configuration replies, corrupted attributes, every truncated prefix, trailing
bytes, positive error values, and nonrecoverable kernel errors. A deterministic
20,000-mutation decoder smoke test supports address and undefined-behavior
sanitizer checks. Leak scanning requires an environment without ptrace.

The privileged runtime runner creates a fresh network namespace and refuses to
run its nftables fixture in the parent namespace:

```sh
make .build/tests/sentinel-test-daemon
chmod 0755 .build/tests/sentinel-test-daemon
sudo -- tests/run-nfq-runtime .build/tests/sentinel-test-daemon
```

It queues and drops a real UDP packet, repeats its drop verdict to obtain a
52-byte stale reply, repeats a marked accept verdict to obtain a 60-byte stale
reply, and proves a fresh packet is still processed and denied. An invalid
verdict returns `EINVAL` and remains fatal. The test changes no host firewall,
service, rule store, or policy state.

## Artifacts and installation

Completed candidate checks on October 5, 2026:

- All eight existing unit suites, production builds without warnings, ELF
  hardening for all three binaries, and systemd unit verification.
- Existing and NFQUEUE fuzz smoke, 20,000 mutations each.
- Address/undefined-behavior sanitizer checks for the new decoder and changed
  datagram receiver. LeakSanitizer was disabled because this execution
  environment uses ptrace, including outside the filesystem sandbox.
- Real-kernel NFQUEUE regression in a private network namespace, including
  stale drop/marked-accept replies, continued denial, and fatal `EINVAL`.
- Full firewall integration in private mount/PID/network namespaces, including
  allow/deny, IPv4/IPv6, RELATED-flow attribution, controller disconnection,
  timeout and prompt burst, revocation, interrupted activation, rollback,
  private audit records, and registry-loss fail-closed diagnostics.
- Release privacy/determinism, authenticated install-bundle, and provenance
  replay regression suites.

The candidate still requires installation and an ordinary-workload soak before
it can replace the previous accepted checkpoint. No host install, service
restart, or live firewall change was performed by this task.

The inherited firewall integration harness assumed that earlier live policy
edits left the activation generation uncommitted. Both the unchanged verified
maintenance binary and the candidate failed that assumption, because current
code publishes the generation after complete live-set reconciliation. The
candidate harness now explicitly removes the derived activation marker after
the test crash, within its private `/run` mount, so the existing rotation and
tombstone assertions exercise their intended interrupted-activation condition.
Production policy-generation handling is unchanged.

Build and prepare artifacts as the unprivileged user:

```sh
make -j2 all test-unit verify-hardening verify-units fuzz-smoke
SENTINEL_ARTIFACT_SUFFIX=nfqfix scripts/release-artifacts
SENTINEL_ARTIFACT_SUFFIX=nfqfix scripts/prepare-install-bundle
```

Use the independently recorded install-bundle SHA-256 and the root-private
authenticated intake in [RECOVERY.md](RECOVERY.md). An uninstalled host requires
the bootstrap intake because the trusted installer frontend has been removed.
Never execute `sudo make install` in the user-owned source tree.
