# Using Sentinel

[First installation](../INSTALLATION.md) · [System tray](#system-tray) · [Recovery](RECOVERY.md) · [Security policy](../SECURITY.md)

Launch **Sentinel** from your application menu, or run `sentinel` from a
terminal. Use the sidebar or **Ctrl+1** through **Ctrl+7** in sidebar order.

## Overview and resources

[See the overview](../screenshot.png) · [Activity](firewall.png) · [Saved rules](rules.png) · [Posture](posture.png)

- Select **Overview** for system activity and firewall decisions since the
  current desktop session began. The counters include older decisions that
  have left the activity list.
- Select a tile or sidebar item for **Processor**, **Memory**, **Storage** or
  **Network**. The charts show the last minute of readings, updated once per
  second from `/proc` and `/sys`.
- Switch **°C / °F** on Overview or Processor. Both views update together.

## Firewall

![Example connection request for Firefox with five choices](request.png)

*The example uses preview data.*

- The **status line** at the top shows whether the GUI is connected to
  `sentinel-daemon`. If the daemon isn't running it retries automatically.
- When a new TCP or UDP flow needs your decision, a dialog identifies the
  program and destination. The choices have different scopes.

  - **Allow once** / **Deny once** — a one-off flow decision, not remembered.
  - **Always allow this destination** — pins the executable hash and only the
    displayed protocol, destination address and port.
  - **Always allow this program** — pins the executable hash and allows all of
    its protocols, destination addresses and ports. This is useful for apps
    such as Discord that legitimately use many changing service endpoints.
  - **Always deny this program** — blocks every new flow from the executable
    and immediately revokes its already-approved connections.
    Closing the dialog has the same effect as **Deny once**.

- The **Activity** sub-tab streams every allow/deny the daemon makes, with a
  timestamp and the reason (`rule`, `prompt`, `no-ui-default`, …).
  It keeps the newest 1,000 entries and refreshes the table in short batches.
  Connection prompts are handled immediately. Search filters both Activity and
  Rules. Hover over a program to see its path. **Copy log** copies matching
  activity rows with full paths to the clipboard on request.
- When the controller disconnects, Sentinel clears the displayed rules, closes
  old prompts and cancels pending program selections. The activity history stays
  available. Rule actions resume after the daemon greets the new connection.
- Expand an identity in **Rules** to inspect the full executable path, saved
  digest, current fs-verity information, rule ID and policy generation.
- The **Rules** sub-tab lists everything you've saved and lets you **Forget** a
  rule. You can also pre-decide without waiting for a prompt: **Allow
  globally…** (an explicitly marked advanced operation) or **Block a program…**
  opens a file picker.
- Allow-rules are pinned to the binary's **SHA-256**, so replacing a trusted
  program at the same path re-prompts you; block-rules are path-only so a block
  keeps applying across updates. The private `0600` store at
  `/etc/sentinel/rules.conf` is read, validated and changed only by the daemon.
  The Rules page receives a bounded snapshot through its authenticated session
  and deletes entries by stable rule ID. Manage policy through Sentinel rather
  than editing the internal persistence format. Existing v1/v2 stores are
  atomically migrated to the stable-ID v3 format at startup. Directly-created
  permanent allows require a readable executable and valid SHA-256; unpinned
  starter rules are hash-pinned on first load, and missing binaries are removed
  instead of creating a path-only bypass.
  Connection identifiers are stored separately in private
  `/etc/sentinel/marks.conf`; do not delete that registry while policy or
  conntrack state may survive. Sentinel deliberately refuses to start if the
  registry disappears after migration.

  An executable allow is a **delegatable capability**, not proof of who asked
  the executable to connect: another same-user process may launch an allowed
  command with chosen arguments/configuration or otherwise drive its public
  interface. For that reason Sentinel does not automatically allow
  user-invocable package tools. Only create such a rule when every local process
  that can invoke or control that executable may safely inherit its network
  scope. This limitation also applies to interpreters, plugin hosts, local
  proxies, and other programs designed to execute or relay work for callers.

## Posture

- Select a severity to filter findings. Select it again to show all. PDF and
  text reports include the full scan.
- The **severity cards** (Critical / High / Medium / Low / OK) and the
  **Findings** list refresh on every scan; the monitor re-scans every
  `SENTINEL_SCAN_INTERVAL` seconds (default 60). Click any finding to expand its
  **Observed / Advice / Fix** detail; fixes are copy-paste shell commands.
- The **Live changes** feed on the right lights up the moment your posture
  changes — a new listening port, a failed service, a fresh SUID binary — and
  also notes when a previously-flagged problem **clears**. The same feed also
  carries the two push-based watchers: a suspicious process exec (path,
  PID, parent PID, command) and auth/login events (SSH logins, brute-force
  bursts, sudo invocations, account changes) — both shown the instant they
  happen, with a one-line detail underneath. The last 200 alerts are replayed
  after reconnect, and the visible feed retains at most 500 rows.
- **Scan now** requests a scan and shows progress until the next complete
  report arrives. A scan already in progress can supply that report. A failed
  request, incomplete report or 90-second timeout lets you retry. The button
  stays disabled while offline or waiting for results.
- The timestamp, counts and findings change together. If a scan is interrupted
  or the daemon goes offline, you can still export the last complete report.
  The timestamp tells you when that scan ran.
- **Save PDF** renders a formatted report with `pdflatex`; **Save text** writes
  a plain-text copy. (See the [PDF prerequisites](../INSTALLATION.md#2-install-prerequisites-while-networking-is-available).)

## System tray

To start in the tray at sign-in, install the optional startup entry as the
desktop user from the repository root after installing Sentinel.

```sh
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
install -m 0644 sentinel-autostart.desktop "${XDG_CONFIG_HOME:-$HOME/.config}/autostart/sentinel.desktop"
```

The entry runs `/usr/local/bin/sentinel --start-in-tray`. Connection prompts
remain active even when the main window is hidden. If the panel does not
register the icon within about 12 seconds, Sentinel opens its window. The
regular application menu opens the window immediately. Disable the Sentinel
entry in MATE Startup Applications to turn off login startup for this account.

Closing or minimizing the window **hides it to the tray** (if your desktop has
an SNI-capable tray) so the firewall keeps answering prompts and the posture
feed keeps running in the background. Left-click the tray icon — or its **Show
Sentinel** menu entry — to restore it, and **Quit Sentinel** to exit. If no tray
is present, the window simply closes as usual.

## Controlling the daemon

The last command below deliberately stops enforcement and disables startup.
Run only the command you intend to use. For recovery, follow the
[local console procedure](../INSTALLATION.md#if-something-goes-wrong).

```sh
sudo systemctl status sentinel-daemon sentinel-monitor
sudo systemctl restart sentinel-monitor       # after changing the scan interval
sudo systemctl disable --now sentinel-daemon  # stops both enforcement and monitoring
```

After an upgrade or attribution-related change, check the live baseline. The
output can include private paths and destinations. Keep it local.

```sh
sudo systemctl is-active sentinel-daemon sentinel-monitor
sudo systemctl show sentinel-daemon -p MainPID -p NRestarts
sudo journalctl -u sentinel-daemon --since '-10 min' --no-pager
sudo tail -n 100 /var/log/sentinel/audit.jsonl
```

A healthy startup line reports the expected version and `eBPF on`. Repeated
starts, `NFQUEUE packet handling failed`, enforcement failures, or bursts of
`prompt-rule-not-saved` and `timeout-default` are warning signs. Installing a
new GUI binary changes its inode; quit and relaunch any already-running GUI so
the daemon's executable-identity check can authenticate it.

## Startup and NFQUEUE diagnostics

Since version 1.9.2 Sentinel preserves the exact NFQUEUE failure class, return
value, `errno`, receive/truncation lengths, poll flags, startup phase, handoff identifier,
bounded queue counters, and privacy-safe attribution context. The most recent
failure is stored as a root-only mode-0600 JSON record at:

```text
/var/log/sentinel/last-failure.json
```

Inspect current health and that record with:

```sh
sudo sentinel-daemon --diagnostics
```

The report never includes packet payloads or command lines. Attribution misses
also record whether evidence came from the exact-port, destination, candidate,
UDP send-entry, or UDP port-return map, together with bounded age, liveness and
exec-generation results. These diagnostics do not grant additional authority
to `/proc`, make a fatal NFQUEUE error recoverable, or alter packet verdicts. Systemd status now
shows configuration, queue, policy, attribution, handoff and steady-state
startup phases.
Version 1.9.7 also prints `requested_policy_generation`,
`active_nft_policy_generation`, `active_kernel_policy_generation`, and
`kernel_policy_status`. `ready` means the outer BPF reference exposes the exact
requested manifest and complete registered-mark set. `generation-mismatch`,
`not-published`, `unsupported`, or `invalid` is an explicit diagnostic-mirror
downgrade; nftables/NFQUEUE remains authoritative and no allow fallback is
created.
Version 1.9.9 additionally reports `provenance_*` fields for supported hooks,
live task/epoch state, bounded queue occupancy/high water, event loss and
ordering, uncertainty, and reconciliation. The root-only derived snapshot is
`/run/sentinel-provenance-status`; deleting it does not change policy and the
daemon recreates it. Unsupported telemetry reports unavailable or uncertain
while retaining the exact 1.9.8-hotfix enforcement path. It also reports
current and cumulative classification counts, conservative p50/p95/p99/max
drain-delay buckets, whole-daemon CPU time, and peak RSS.

## Service settings

The monitor reads `SENTINEL_SCAN_INTERVAL` in seconds. The supplied
[`sentinel-monitor.service`](../systemd/sentinel-monitor.service) uses 60 seconds.
Use a systemd override for local changes. The monitor also accepts
`SENTINEL_DISABLE_EXEC_WATCH=1` and `SENTINEL_DISABLE_AUTH_WATCH=1` for its
individual watchers. Reload systemd and restart the monitor after changes.

The broker reads the installed `/etc/sentinel/sentinel.conf` for the controller
UID, executable and optional security label. See the [configuration template](../sentinel.default.conf)
and [controller requirements](../INSTALLATION.md#4-prepare-desktop-authentication).
The standalone Warden firewall also uses NFQUEUE 0. Only one service can own that queue.
