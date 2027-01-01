# Upgrade, rollback, and disaster recovery

For a new computer, use the [first installation guide](../INSTALLATION.md).

## Safe upgrade path

Use the **2.0.1 maintenance** bundle for this release. It keeps the 2.0.0
tray behavior, existing policy format and the earlier Chrome and NFQUEUE fixes.
Run build commands from the source root. Keep the verified
`2.0.0-revamp-tray` installer available for software rollback.

Activation restarts the services. After it succeeds, quit the previous
controller from the tray and launch `/usr/local/bin/sentinel --start-in-tray`
as the desktop user. The daemon authenticates the installed controller.
Opening the old process again will leave prompts unavailable. Open the new
window from the tray and confirm **Daemon connected**. For login startup,
keep the [per-user autostart entry](USAGE.md#system-tray) in place.

Check the installed version, both services and the controller connection.

```sh
/usr/local/bin/sentinel --version
systemctl is-active sentinel-daemon.service sentinel-monitor.service
systemctl show sentinel-daemon.service -p StatusText --value
sudo /usr/local/sbin/sentinel-daemon --health
sudo nft list table inet sentinel >/dev/null
```

Expect 2.0.1, two active services and an authenticated controller. During
reconnection the desktop clears rule rows and pending decisions. An offline
report reflects the displayed scan time. Wait for a complete scan before
using its findings to assess the current state.

### Compatibility

The historical [1.9.9 NFQUEUE correction](NFQUEUE-NFQFIX.md) is included in 2.0.1.
The source and install artifacts have the `nfqfix` suffix while the product
version and policy format remain 1.9.9. Kernel error replies now report their
real error code. The `stale_verdicts` counter records recoverable missing-packet
replies; this is operational evidence, never permission to change queue bypass
or weaken the policy.

Sentinel 2.0.1 requires either `kernel.yama.ptrace_scope=2` (or stricter) or a
dedicated `SENTINEL_CONTROLLER_PEERSEC` label before the non-root GUI can
authenticate. Confirm one of those protections before activation; the installer
does not silently change this host-wide debugging policy.

### Bundle installation

1. Build and test as an unprivileged user. Never invoke `sudo make` from the
   desktop-user-owned source tree.
2. Build the complete install payload without privilege:

   ```sh
   make -j1 all
   SENTINEL_ARTIFACT_SUFFIX=maintenance scripts/prepare-install-bundle
   ```

3. Record the printed archive SHA-256 through a trusted review or handoff. Do
   not treat the adjacent, same-UID-writable `.sha256` file as independent
   authentication.
4. On systems that already have `sentinel-install-bundle`, install with one
   command. Replace `<EXPECTED_SHA256>` with the independently recorded digest:

   ```sh
   sudo /usr/local/sbin/sentinel-install-bundle \
     "$PWD/dist/2.0.1-maintenance/sentinel-2.0.1-maintenance-install.tar.gz" \
     '<EXPECTED_SHA256>'
   ```

   The trusted installed command performs the root-private copy, digest check,
   archive-layout validation, extraction, manifest validation, preflight,
   activation, health checks, and temporary-stage cleanup. The digest remains
   mandatory: the adjacent, user-writable `.sha256` file is not a trust anchor.
   The installed activator authenticates and preflights the payload first; its
   manifest-bound staged replacement then preflights again and activates the
   new release's declared managed files.

5. Bootstrap only: an older installation that does not yet provide that command
   must use the following expanded intake once. Copy, authenticate, and extract
   the bundle into root-private storage:

   ```sh
   bundle="$PWD/dist/2.0.1-maintenance/sentinel-2.0.1-maintenance-install.tar.gz"
   expected='<EXPECTED_SHA256>'
   sudo install -d -m 0700 /var/lib/sentinel/install-staging
   sudo install -m 0600 -- "$bundle" \
     /var/lib/sentinel/install-staging/hotfix.tar.gz
   printf '%s  %s\n' "$expected" \
     /var/lib/sentinel/install-staging/hotfix.tar.gz |
     sudo sha256sum -c -
   sudo install -d -m 0700 /var/lib/sentinel/install-staging/hotfix
   sudo tar -xzf /var/lib/sentinel/install-staging/hotfix.tar.gz \
     -C /var/lib/sentinel/install-staging/hotfix
   ```

   A race or partial copy from the mutable user path fails the expected-digest
   check before any bundled code is executed as root.
6. Complete the bootstrap using only the authenticated, root-owned helper:

   ```sh
   stage=/var/lib/sentinel/install-staging/hotfix/sentinel-install
   sudo "$stage/usr/local/libexec/sentinel-install-staged" \
     --preflight-only "$stage"
   sudo "$stage/usr/local/libexec/sentinel-install-staged" "$stage"
   ```

   After this activation, use the single command in step 4 for later bundles.

Version 1.9.8 preserves the 1.9.6 durable schema, every 1.9.5 rule identity,
and the append-only durable mark format. On first startup of that schema it
atomically binds the exact rule and mark bytes
to `/etc/sentinel/policy.conf` and creates a monotonic, non-rollback floor at
`/var/lib/sentinel/policy-generation`. After nftables is installed it records
the active generation in `/run/sentinel-policy-generation`. Do not copy, edit,
or restore these files independently. A mismatch fails closed; verified old
rule contents are intentionally republished under a newer generation.
The service unit provisions `/var/lib/sentinel` as a root-private systemd
`StateDirectory`; do not replace that directive with a broad writable-system
exception. A failure before any generation commit fails closed but does not
create `.policy-uncertain`.

Version 1.9.7 also publishes a frozen kernel mirror under
`/sys/fs/bpf/sentinel/policy`. `active` is the single outer-map reference;
versioned `generation-*` pins retain the current and immediately preceding
complete inner maps. These objects are derived caches, never durable policy and
never the packet-verdict authority. Do not copy or restore them as a rollback
substitute. At startup Sentinel rebuilds the requested generation from the
verified manifest, atomically replaces a missing or stale reference, and
removes older pins through bounded garbage collection. If map freezing or
publication is unsupported, diagnostics reports the downgrade and
nftables/NFQUEUE remains authoritative.

`sudo sentinel-daemon --diagnostics` reports
`requested_policy_generation`, `active_nft_policy_generation`,
`active_kernel_policy_generation`, and `kernel_policy_status` separately. A
difference is evidence to investigate, not permission to edit the manifest,
runtime marker, nftables set, or BPF pins independently.

Version 1.9.9 creates `/run/sentinel-provenance-status` as a root-only derived
diagnostic snapshot. It is neither durable policy nor rollback state and may be
removed while the service is stopped; the daemon recreates it. Missing hooks,
event loss, restart gaps, or incomplete `/proc` reconciliation must appear as
unsupported, unavailable, or uncertain. Never treat an observed provenance
classification as authorization. Rollback simply discards this derived status;
the durable rule, mark, and policy-generation formats are unchanged.

To create a privacy-minimized workload replay after an observation period:

```sh
sudo /usr/local/libexec/sentinel-export-provenance-replay \
  --workload browser /var/log/sentinel/audit.jsonl \
  > provenance-browser.jsonl
```

Use the closest fixed workload label documented in `PROVENANCE-1.9.9.md` and
review the resulting JSON Lines before sharing it.

Version 1.9.5 added optional `fs-verity-sha256` identity metadata beside a
rollback-compatible base rule. Ordinary rules retain 1.9.4 behavior. A strict
rule requires the measured digest and device/inode and never falls back when
support, protection, measurement, or continuity is lost. Its
diagnostic record at
`/var/log/sentinel/last-failure.json` is root-only operational evidence, not
policy state; it intentionally survives a service restart and is not restored
from a rollback snapshot. Inspect it with `sudo sentinel-daemon --diagnostics`.
The conntrack-helper test and benchmark run in isolated mount, PID, and network
namespaces and do not require activation of the staged installation.

The eBPF runtime test is also safe to run while Sentinel is installed: its
runner creates a disposable child cgroup, private mount namespace and private
bpffs, filters raw provenance events to the exact test TGID, then verifies
cleanup. Do not bypass `tests/run-bpf-runtime-test` by
executing its root test binary directly against the root cgroup.

The fs-verity runtime regression uses a disposable verity-enabled ext4 image in
a private mount namespace. Build it with `make fsverity-runtime-build`, then run
only the wrapper printed by that target. It never enables verity on an installed
application. A plain file copy or restore may lose verity even when its contents
retain the same SHA-256; package upgrades commonly replace the inode. Sentinel
1.9.5 reports those states for compatibility rules and enforces them only for
an explicitly strict rule or profile.

The default `SENTINEL_FSVERITY_POLICY=optional` keeps SHA-256 rules active and
allows per-rule selection. `required` leaves existing SHA-256 rules stored but
inactive and permits permanent allows only for measurable SHA-256 fs-verity
files. Do not enable the required profile on an unsupported root filesystem.

Rule identity changes are written atomically. On rollback, Sentinel 1.9.4
ignores the metadata. A strict rule's base hash is deliberately its fs-verity
digest rather than an ordinary content hash, so it fails closed instead of
silently downgrading; compatibility rules continue to work. Re-authorize or
migrate strict rules explicitly after rollback rather than editing the metadata.

Operating-system upgrades can replace a program covered by a SHA-256-pinned
allow rule. Sentinel intentionally prompts again for the new executable image.
Package-manager replacement of a root-owned library mapped by the running GUI
is supported, but if the controller reports that it is disconnected after an
upgrade, close and relaunch Sentinel before changing or uninstalling firewall
state. The daemon journal (`journalctl -u sentinel-daemon.service`) records the
exact rejected mapping or decision reason.

The staged installer creates a private last-known-good snapshot under
`/var/lib/sentinel/rollback/` before replacing managed files and retains the newest
three snapshots. The snapshot includes all three binaries, both systemd units,
the installed desktop/icon/preflight files, controller configuration, rule
store, policy manifest, mark registry, the mark-registry migration marker
(`/etc/sentinel/.marks-required`), and the one-time 1.8.2 starter-policy marker
(`/etc/sentinel/.starter-policy-1.8.2`). It also captures the emergency
`/etc/sentinel/.policy-uncertain` marker when present. A SHA-256 manifest is written before
activation.

## Roll back the last successful upgrade

To return from 2.0.1 to the previous desktop and keep current rules, repeat
step 4 with the archived `sentinel-2.0.0-revamp-tray-install.tar.gz` and its
independently verified digest. Relaunch the matching desktop controller and
repeat the health checks, expecting 2.0.0.

Restoring a snapshot also restores earlier rule contents. Check the snapshot
date and any intervening rule changes first. For this recovery path, use
`scripts/rollback-last` only from a reviewed, authenticated source release
extracted into a root-owned private directory. Never run a script from a
desktop-writable checkout as root.

The rollback helper verifies the snapshot checksum manifest before restoring
it, stops the current daemon, restores the previous software and rule contents,
reloads systemd, and starts the previous daemon if it was installed. It
deliberately preserves the current append-only `marks.conf`,
`.marks-required`, and `/var/lib/sentinel/policy-generation`; rolling those
records backward could reuse a historical conntrack identity. It removes
`policy.conf`, allowing 1.9.6 or newer to bind the restored rules and current
registry as a fresh generation above the floor. It then checks service health and confirms
the Sentinel nftables table exists.

If automated rollback cannot restore connectivity, boot into a trusted local
console, stop `sentinel-daemon`, restore the newest verified snapshot manually,
then run `systemctl daemon-reload` and start the daemon. Do not delete
`/etc/sentinel/rules.conf`, `/etc/sentinel/marks.conf`,
`/etc/sentinel/.marks-required`, or `/etc/sentinel/.starter-policy-1.8.2`
during recovery unless you intentionally want to discard policy/mark history.

If `/etc/sentinel/.policy-uncertain` exists, Sentinel detected a rule-store/
kernel-state transaction it could not safely roll back. The daemon installs an
emergency loopback-only policy and refuses to load `rules.conf`. Restore a
verified rollback snapshot (preferred), or inspect and repair `rules.conf` and
`marks.conf` from a trusted local console. Remove `.policy-uncertain` only after
that repair, then restart `sentinel-daemon` and verify its health and active
nftables table. Removing the marker without repairing policy can re-enable an
unintended saved allow.

## Uninstall

The `uninstall` target runs with root privileges. Use only a reviewed, root-owned
copy of the Makefile in a trusted directory. Never run it as root from a
user-writable checkout. The target stops both services and removes the three Sentinel binaries,
both units, desktop/icon/preflight files, attribution pins, and immutable policy
map pins. A normal
daemon stop removes the Sentinel nftables table. If the daemon had already
failed, verify with `sudo nft list table inet sentinel` and remove a confirmed
stale table with `sudo nft delete table inet sentinel`. The target intentionally
leaves `/etc/sentinel` intact so uninstall/reinstall does not silently destroy
firewall policy.

## Release verification

Verify the release checksum file before installation. When a detached signature
is published, verify the signature with the maintainer's independently obtained
public key before trusting the checksums. Compare the release version with
`SENTINEL_VERSION` in `src/sentinel_proto.h`.
