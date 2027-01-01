# Building and testing Sentinel

[Contributing](../CONTRIBUTING.md) · [Architecture](ARCHITECTURE.md) · [Packaging](RELEASES.md)

Use a regular user for builds and desktop tests. Ubuntu 24.04 LTS on amd64
is the target of the [installation guide](../INSTALLATION.md). Package names
for other distributions are starting points. Check library versions locally.

## Prerequisites

You need C and C++17 compilers, `make`, `pkg-config`, `glib-compile-resources`, the **GTK 4.12+** development
headers, **OpenSSL** development headers, and the **libnetfilter_queue** / **libmnl**
headers plus **nftables** for the firewall backend. PDF export on the Posture tab additionally needs
`pdflatex` (TeX Live).

**Ubuntu 24.04 Desktop**

```sh
sudo apt update
sudo apt install build-essential pkg-config \
                 libgtk-4-dev libglib2.0-dev-bin libssl-dev libnetfilter-queue-dev \
                 libnfnetlink-dev libmnl-dev nftables python3 xvfb xauth
# Optional — only for "Save PDF" on the Posture tab:
sudo apt install texlive-latex-base texlive-latex-extra
```

**Fedora / RHEL package names**

```sh
sudo dnf install gcc-c++ make pkgconf-pkg-config \
                 gtk4-devel openssl-devel libnetfilter_queue-devel libmnl-devel nftables
# Optional — for PDF export:
sudo dnf install texlive-scheme-basic texlive-tcolorbox texlive-geometry
```

**Arch / Manjaro package names**

```sh
sudo pacman -S --needed base-devel gtk4 openssl libnetfilter_queue libmnl nftables
# Optional — for PDF export:
sudo pacman -S texlive-basic texlive-latexextra
```

| Dependency | Why it's needed |
| --- | --- |
| `g++` / `make` / `pkg-config` | build the C++17 sources |
| `gtk4` (`libgtk-4-dev`) | the graphical interface; the daemon does not link GTK |
| OpenSSL (`libssl-dev`) | optimized SHA-256 hashing for executable identity pinning |
| `libnetfilter_queue` + `libmnl` | the daemon diverts new outbound connections to **NFQUEUE** to decide on them |
| `nftables` (the `nft` command) | the daemon atomically manages the policy that feeds NFQUEUE; an intentional service stop removes it, while a restart handoff preserves enforcement until replacement |
| `pdflatex` (TeX Live) — optional | renders the Posture report to PDF (uses `tcolorbox`, `geometry`, `xcolor`) |

For safe PDF rendering, Sentinel invokes `/usr/bin/pdflatex` or
`/usr/local/bin/pdflatex` directly and accepts it only when it resolves to a
root-owned executable that is not group- or world-writable. On a normal package-
managed Linux installation this is the expected ownership.

The StatusNotifierItem tray needs no additional appindicator library.

## Compile

From the project directory:

```sh
make
```

This produces **three** binaries next to the `Makefile`:

- **`sentinel`** — the unprivileged GTK4 GUI (Vitals + Firewall + Posture).
- **`sentinel-daemon`** — the privileged firewall broker.
- **`sentinel-monitor`** — the isolated posture scanner and event monitor.

Use **`make preview`** to explore the interface without installation. This
separate desktop app displays live vitals alongside sample firewall and
posture data. It never starts a controller connection or registers a tray icon.
The **Sample request** button opens a simulated connection prompt. Closing the
preview leaves the installed controller running. For fully simulated screenshots
run `.build/sentinel-preview --sample-vitals` after building the preview.

The normal controller requires installation for authentication. Use
`./sentinel --version` to check the local build. The `make clean` target
removes the binaries; `make icons/sentinel.png` rasterizes the icon if you have
`rsvg-convert`, `inkscape` or `convert` installed (otherwise the SVG is used).

## Checks

```sh
make verify-hardening verify-units
make test-release-artifacts test-install-bundle test-provenance-replay
```

The first line checks the binaries and unit definitions. The second tests
source packaging, the staged installer and the replay exporter. The packaging
test copies the working directory. Start in a clean checkout without local
reports or configuration files.

Ordinary tests compile and run entirely from the repository-owned `.build`
directory:

```sh
make test
```

With the GTK development dependencies, Xvfb and xauth installed, run the
desktop checks as your regular user.

```sh
make test-ui
```

These tests use a virtual display, a private clipboard and local socket pairs.
They exercise reconnection, incomplete scans, report exports, prompt handling
and a [10,000-event activity test](BENCHMARK-2.0.1.md). They leave the
running firewall and its policy alone.

AddressSanitizer and UndefinedBehaviorSanitizer builds use separate artifact
directories and do not replace the normal Sentinel binaries. They also run
entirely as the invoking user:

```sh
make test-sanitize
```

## Optional kernel and integration tests

Use a disposable test host with a local console. Review the privileged runners
before using them. Keep these tests separate from ordinary builds.

The eBPF runtime test needs kernel privileges only while it runs. Compile it as
your normal user, then invoke the narrow runner separately; the runner validates
and pins the exact artifact inodes before executing them.

```sh
make bpf-runtime-build
sudo -- tests/run-bpf-runtime-test "$(pwd)/.build/tests"
```

The immutable policy-map runtime test is separate from attribution. Its narrow
runner enters a private mount namespace and mounts a private bpffs before it
creates, freezes, pins, switches, reopens, and garbage-collects three map
generations. It cannot see or modify an installed Sentinel daemon's pins:

```sh
make kernel-policy-runtime-build
sudo -- tests/run-kernel-policy-runtime \
  "$(pwd)/.build/tests/sentinel-test-kernel-policy-runtime"
```

The fs-verity runtime test creates a disposable verity-enabled ext4 image in a
private mount namespace. It never enables verity on an installed application;
it also proves strict-rule matching, immutability, rename continuity, copy loss,
and replacement failure:

```sh
make fsverity-runtime-build
sudo -- tests/run-fsverity-runtime \
  "$(pwd)/.build/tests/sentinel-test-fsverity-runtime"
```

The complete firewall path has a privileged integration suite. It creates new
mount, PID, and network namespaces, verifies the network-namespace boundary
before touching nftables, and gives the test namespaces no default route. The
host firewall, routes, service, sockets, rules, and internet connection are not
used or modified.

```sh
make firewall-integration-build
sudo -- tests/run-firewall-integration \
  "$(pwd)/sentinel-daemon" \
  "$(pwd)/.build/tests/sentinel-integration-peer"
```

The suite covers TCP and UDP on port 443 over IPv4 and IPv6, loopback DNS,
unsupported ICMP, unknown prefix-shaped marks, the explicit separate-network-
namespace boundary, allow-once, scoped and global allows, persistent deny, immediate revocation,
prompt timeout, controller disconnect, a 128-flow held-prompt burst, daemon
crash/restart handoff, pre-activation connections, and cleanup after success,
failure, timeout, or signals. It also proves identity, fs-verity, and 1.9.7
policy-generation fields reach the private audit log, rollback numbers stay
monotonic, and historical marks remain non-authoritative.

## Reproducible firewall benchmark

The benchmark reuses the privileged isolated firewall integration environment;
it never changes the installed service or host nftables policy. Build as the
normal user, then run the narrow privileged wrapper from a local terminal:

```sh
make firewall-benchmark-build
sudo -- tests/run-firewall-benchmark \
  "$(pwd)/sentinel-daemon" \
  "$(pwd)/.build/tests/sentinel-integration-peer" | tee benchmark-2.0.1.txt
```

The report records kernel, distribution, architecture, CPU, memory, compiler,
nftables, dependency, BPF-policy and Yama metadata. It measures saved-rule
TCP/UDP flows, interactive decision latency, UDP destination churn, the bounded
128-flow prompt burst, restart migration, and daemon CPU/RSS deltas. Results are
end-to-end host observations, not enforcement thresholds or claims about other
hardware. Run on an otherwise idle local test host for comparisons.

See the [2.0.1 desktop activity test](BENCHMARK-2.0.1.md) for a separate
measurement of the GTK event table. Historical data includes the
[1.9.7 firewall baseline](BENCHMARK-1.9.7.md) and
[1.9.8 provenance measurements](BENCHMARK-1.9.8.md).

## Source map

| Area | Files |
| --- | --- |
| Application window, charts and tray | [main.cpp](../src/main.cpp), [ui.cpp](../src/ui.cpp), [vitals.cpp](../src/vitals.cpp), [tray.cpp](../src/tray.cpp), [UI resources](../ui/) |
| Desktop prompts and rules | [firewall.cpp](../src/firewall.cpp), [rule snapshots](../src/rule_snapshot.hpp) |
| Firewall service and wire protocol | [daemon.cpp](../src/daemon.cpp), [firewall core](../src/firewall_core.h), [protocol](../src/sentinel_proto.h) |
| Process and executable identity | [BPF attribution](../src/bpf_attribution.cpp), [executable identity](../src/executable_identity.h), [fs-verity](../src/fs_verity.h) |
| Policy and audit | [generations](../src/policy_generation.hpp), [kernel maps](../src/kernel_policy_maps.cpp), [audit](../src/audit.cpp), [diagnostics](../src/runtime_diagnostics.cpp) |
| Posture monitoring | [monitor.cpp](../src/monitor.cpp), [scan.cpp](../src/scan.cpp), [posture.cpp](../src/posture.cpp), [report.cpp](../src/report.cpp) |
| Installation | [systemd units](../systemd/), [helpers](../scripts/), [starter rules](../rules.default.conf), [configuration](../sentinel.default.conf) |
