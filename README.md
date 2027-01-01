<p align="center">
  <img src="icons/sentinel.svg" width="84" alt="">
</p>
<h1 align="center">Sentinel</h1>
<p align="center"><strong>A per-application outbound firewall for the Linux desktop</strong></p>
<p align="center">
  <a href="CHANGELOG.md">2.0.1</a> &nbsp;·&nbsp; C++17 &nbsp;·&nbsp; GTK 4 &nbsp;·&nbsp; nftables &amp; NFQUEUE &nbsp;·&nbsp; <a href="LICENSE">MIT</a>
</p>
<p align="center">
  <a href="#try-the-preview">Try the preview</a> &nbsp;·&nbsp;
  <a href="INSTALLATION.md">Install on Ubuntu</a> &nbsp;·&nbsp;
  <a href="docs/USAGE.md">User guide</a> &nbsp;·&nbsp;
  <a href="SECURITY.md">Security</a>
</p>

When an application tries to reach the network, Sentinel shows you the
executable and where it wants to connect. Decide once, save a rule for that
destination, or block the program. The activity log tells you which rule or
decision let a connection through.

[![Sentinel showing allowed and denied connections, destinations and reasons in the Firewall activity view](docs/firewall.png)](docs/firewall.png)

<p align="center">
  <a href="screenshot.png">Overview</a> &nbsp;·&nbsp;
  <a href="docs/rules.png">Saved rules</a> &nbsp;·&nbsp;
  <a href="docs/request.png">Connection request</a> &nbsp;·&nbsp;
  <a href="docs/posture.png">Security posture</a><br>
  <sub>All screenshots use sample data.</sub>
</p>

## A decision in practice

In the [sample request](docs/request.png), Firefox wants to open a TCP
connection to <code>192.0.2.84</code> on port <code>443</code>.

| Choose | What happens |
| --- | --- |
| **Allow once** or **Deny once** | Decide this flow. The next new flow gets its own decision. |
| **Always allow this destination** | Remember this executable, protocol, address and port. Another address can still trigger a prompt. |
| **Always allow this program** | Allow the same executable across destinations and ports. Other applications that can drive it may inherit that access. |
| **Always deny this program** | Block the program by path and revoke its existing approvals. |

By default, saved allows pin the executable’s SHA-256. An update that changes
the binary can prompt again. Inspect or forget a decision in **Firewall → Rules**.

## Try the preview

On Ubuntu 24.04 Desktop, run these commands from a graphical session as your
normal user. The preview uses live resource readings and simulated firewall
and posture events. It leaves the installed services and firewall policy alone.

```bash
sudo apt update
sudo apt install git build-essential pkg-config libgtk-4-dev libglib2.0-dev-bin libssl-dev
git clone https://github.com/effjy/sentinel.git
cd sentinel
make preview
```

Select **Sample request** to try the dialog. For simulated resource readings
too, close the preview and run `.build/sentinel-preview --sample-vitals`.

## Install and operate

> [!WARNING]
> Activate Sentinel from a local desktop with a recovery path. Once filtering
> starts, new connections without a matching allow can be denied while the
> controller is offline or a request times out. Keep the guide available offline.

Start with the [first installation guide](INSTALLATION.md) for Ubuntu 24.04
LTS on amd64. If Sentinel is already installed, use the
[upgrade and recovery guide](docs/RECOVERY.md).

- **Firewall** controls new TCP and UDP flows over IPv4 and IPv6 in the host
  network namespace. Forwarded VM and container traffic and traffic originating
  in other network namespaces fall outside its scope. A local proxy appears as
  the connecting process.
- **Overview** tracks CPU, memory, storage and network usage once a second.
  Open a resource tile for recent history.
- **Posture** shows findings, live changes and the last complete scan. Export
  a text report or use the optional PDF renderer.

## Explore the project

[![Ubuntu build and tests](https://github.com/effjy/sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/effjy/sentinel/actions/workflows/ci.yml)

| Goal | Start here |
| --- | --- |
| Manage prompts, tray startup and reports | [User guide](docs/USAGE.md) · [Feature list](FEATURES.md) |
| Understand how a decision reaches the kernel | [Architecture](docs/ARCHITECTURE.md) · [Threat model](SECURITY.md) |
| Build and test a change | [Contributing](CONTRIBUTING.md) · [Development guide](docs/DEVELOPMENT.md) |
| Check release details | [Changelog](CHANGELOG.md) · [Activity benchmark](docs/BENCHMARK-2.0.1.md) · [Packaging](docs/RELEASES.md) |

Please [report security issues privately](SECURITY.md#reporting-a-vulnerability).
Keep personal rules, connection logs and system reports out of public issues.

Created by [Jean-François Lachance-Caumartin](https://github.com/effjy) · [MIT License](LICENSE)
