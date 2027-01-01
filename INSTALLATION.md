# Install Sentinel 2.0.1 on Ubuntu 24.04 Desktop

[Preview only](README.md#try-the-preview) · [Upgrade an existing installation](docs/RECOVERY.md) · [Troubleshooting](#if-something-goes-wrong)

Use this for a **first installation on Ubuntu 24.04 LTS Desktop, amd64**.
The default route builds an installer for the signed-in desktop account.
If you already have the original maintenance files, you can use an
[independently verified installer](#3b-use-the-original-maintenance-kit) for UID 1000.

> [!WARNING]
> Work from a **local desktop** with administrator access. Activation starts
> outbound filtering immediately. An offline controller or expired prompt can
> leave new connections blocked. Save this page and the [recovery guide](docs/RECOVERY.md)
> offline before you start. Avoid a first install through a remote-only session.

## 1. Check your system

Sign in as the person who will answer the firewall prompts. Use the same
**Bash** terminal throughout and stop at any failed check. Begin in a reviewed
copy of the source tree. If you already cloned it for the preview, skip the
clone and enter that directory.

```bash
git clone https://github.com/effjy/sentinel.git
cd sentinel
```

If needed, install Git first with `sudo apt install git`. An extracted source
tree with the original executable permissions also works.

```bash
source_dir="$PWD"
name=sentinel-2.0.1-maintenance
grep '^#define SENTINEL_VERSION' src/sentinel_proto.h
sudo -v
. /etc/os-release
echo "$PRETTY_NAME"
dpkg --print-architecture
id -u
cat /proc/1/comm
stat -fc %T /sys/fs/cgroup
findmnt --mountpoint /sys/fs/bpf -n -o FSTYPE
```

Expect version `2.0.1`, Ubuntu 24.04, `amd64`, the desktop user's nonzero
numeric ID, `systemd`, `cgroup2fs` and `bpf`. If these differ, check the
target system before proceeding.

## 2. Install prerequisites while networking is available

Use a normal Ubuntu kernel with nftables and NFQUEUE support. Sentinel owns
the `inet sentinel` table and uses NFQUEUE 0. If another product already uses
that queue, or the machine contains an earlier Sentinel installation, stop
and resolve that first. For an upgrade, see the [recovery guide](docs/RECOVERY.md).

```bash
sudo apt update
sudo apt install nftables libnetfilter-queue1 libnfnetlink0 libmnl0 \
  libgtk-4-1 libglib2.0-0t64 libssl3t64 libstdc++6 \
  procps kmod util-linux coreutils tar gzip
sudo modprobe nfnetlink_queue
sudo modprobe nft_queue
sudo nft list tables
sudo cat /proc/net/netfilter/nfnetlink_queue
```

Other table names can be present. An empty queue listing is normal.
If a row starts with queue number `0`, check which service owns it before
continuing. Leave the other firewall tables and services in place. Sentinel
loads its own table. You do not need to enable the standalone nftables service.

See the Ubuntu [NFQUEUE runtime package](https://packages.ubuntu.com/noble/libnetfilter-queue1) for package details.

**Optional PDF reports** require TeX Live. Text reports work without it.

```bash
sudo apt install texlive-latex-base texlive-latex-extra
```

## 3. Choose one installation bundle

Both routes set `bundle` and `expected`. Keep the terminal open.

### 3A. Build from source for your account

Build as the intended desktop user. The packaging script pins that user’s UID.
Review the checkout before building and use a clean working tree.

```bash
sudo apt install build-essential pkg-config libgtk-4-dev libglib2.0-dev-bin \
  libssl-dev libnetfilter-queue-dev libnfnetlink-dev libmnl-dev
cd "$source_dir"
pkg-config --atleast-version=4.12 gtk4 && echo "GTK development files OK"
make -j2 all
./sentinel --version
make verify-hardening verify-units
SENTINEL_ARTIFACT_SUFFIX=maintenance scripts/prepare-install-bundle
bundle="$source_dir/dist/2.0.1-maintenance/$name-install.tar.gz"
```

Expect `Sentinel 2.0.1` and the installer path and SHA-256. Review the build
and retain the printed digest separately. Supply those 64 hexadecimal digits
below. Confirm the integrity of your build environment before trusting its
output. A checksum sitting beside a mutable archive cannot authenticate it.

```bash
read -r -p "Reviewed SHA-256 of your new installation bundle: " expected
```

Use your own digest even if a prebuilt archive has the same name. The UID,
toolchain or icon renderer can change the result. Continue at **step 4**.

### 3B. Use the original maintenance kit

This route applies only to Ubuntu 24.04 amd64 with desktop **UID 1000** and
the four [original maintenance files](docs/RELEASES.md#original-maintenance-kit).
A Git checkout contains source code and no prebuilt installer.

The original kit is unsigned. Its checksums detect transfer errors. Confirm
the installer digest with the maintainer or another trusted record obtained
separately before proceeding. Use the directory containing the four files.

```bash
read -r -p "Absolute path to the original maintenance kit: " kit
(cd "$kit" && sha256sum -c SHA256SUMS-2.0.1-maintenance)
bundle="$kit/$name-install.tar.gz"
expected=214a7fd1be5b10f967e990f86e099b0c1cee1edd99b3024733b5a120a8244f03
```

Expect **three OK lines**. The maintainer's source archive and GitHub's
automatically generated snapshots have different contents and digests.

## 4. Prepare desktop authentication

The daemon checks the desktop user's ID, the installed program and how the
program was launched. This guide uses the kernel's Yama protection.

```bash
sysctl kernel.yama.ptrace_scope
```

- **2 or 3** — leave the value in place. Continue at step 5.
- **0 or 1** — note the original value. Read the change below before applying it.
- **Missing setting** — stop here. A dedicated SELinux or AppArmor controller
  label is an alternative for an administrator who can configure one.
  See [Sentinel's security policy](SECURITY.md).

Setting 2 restricts ordinary debugging and tracing **across the computer**.
It can affect development tools. If you accept that change and the current
value is 0 or 1, create a new local setting and apply just that file. If the
file already exists, review it first.

```bash
printf '%s\n' 'kernel.yama.ptrace_scope = 2' | sudo tee /etc/sysctl.d/99-zz-sentinel.conf
sudo sysctl -p /etc/sysctl.d/99-zz-sentinel.conf
sysctl kernel.yama.ptrace_scope
```

Confirm the result is 2. Check again after reboot because other local settings
can override it. See the [Linux Yama documentation](https://docs.kernel.org/admin-guide/LSM/Yama.html)
and [systemd configuration order](https://www.freedesktop.org/software/systemd/man/latest/sysctl.d.html).

## 5. Verify and prepare the first installation

The normal upgrade command is installed during this first setup. For now,
use the bundle's own installer from a root-owned private directory. Never
run `sudo make install` from the source folder. Keep the original installation
archive compressed until its private copy passes verification.

Copy this whole block. It verifies the private copy before extraction, checks
the desktop UID, and tests the service definitions and nftables transaction
without starting the firewall. It sets `ready` only after a successful check.

```bash
ready=
prepare_sentinel() (
  set -euo pipefail
  if [[ $(id -u) == 0 || ! -f "$bundle" || ! "$expected" =~ ^[a-fA-F0-9]{64}$ ]]; then
    echo "Check the desktop user, bundle path and SHA-256 from step 3." >&2
    exit 1
  fi
  base=/var/lib/sentinel/install-staging
  sudo install -d -m 0700 /var/lib/sentinel "$base"
  inbox=$(sudo mktemp -d "$base/first.XXXXXXXX")
  trap 'sudo find "$inbox" -xdev -depth -delete' EXIT
  echo "Private staging directory: $inbox" >&2
  sudo install -m 0600 -- "$bundle" "$inbox/bundle.tar.gz"
  printf '%s  %s\n' "$expected" "$inbox/bundle.tar.gz" | sudo sha256sum -c - >&2
  sudo tar --no-same-owner --no-same-permissions -xzf "$inbox/bundle.tar.gz" -C "$inbox"
  stage="$inbox/sentinel-install"
  if ! sudo grep -Fxq "SENTINEL_ALLOW_UID=$(id -u)" "$stage/etc/sentinel/sentinel.conf"; then
    echo "Desktop UID mismatch. Rebuild with step 3B." >&2
    exit 1
  fi
  sudo "$stage/usr/local/libexec/sentinel-install-staged" --preflight-only "$stage" >&2
  trap - EXIT
  printf '%s\n' "$stage"
)
ready=$(prepare_sentinel)
```

Look for **bundle.tar.gz: OK** and **staged unit and nftables preflight passed**.
If either is missing, stop. Check the bundle selection, trusted digest,
desktop account and error messages before retrying.

## 6. Activate the firewall and open the desktop app

**Filtering starts here.** Stay at the local desktop. The installer starts
both services, checks their health and enables the daemon at boot. It also
installs the upgrade command for future use. Keep the snapshot location
printed at the end.

```bash
sudo "${ready:?Complete step 5 first}/usr/local/libexec/sentinel-install-staged" "$ready"
```

Wait for **activation and health checks passed**. Then open **Sentinel** from
the application menu or run this as your normal user, without `sudo`.

```bash
/usr/local/bin/sentinel &
```

The window should show **Daemon connected**. In **Firewall → Rules** review
the starter entries for DNS, DHCP and time synchronization. The installer
contains only starter rules. Open a familiar application
that needs network access. Check its name and destination, then choose
**Allow once** if you recognize the request. Look for the decision under
**Firewall → Activity**. Check **Posture** for the first completed scan.

## 7. Check the installation

```bash
/usr/local/bin/sentinel --version
systemctl is-enabled sentinel-daemon.service
systemctl is-active sentinel-daemon.service sentinel-monitor.service
systemctl show sentinel-daemon.service -p StatusText --value
sudo /usr/local/sbin/sentinel-daemon --health && echo "Health check passed"
sudo nft list table inet sentinel >/dev/null && echo "Sentinel table present"
```

Expect **2.0.1**, **enabled**, two **active** lines, an authenticated controller
and both success messages. The daemon starts the monitor automatically. The
monitor can be active without being enabled separately.

Once these checks pass, remove just the temporary first-install directory.
This leaves the original archives, installed files and rollback snapshots intact.

```bash
if [[ "$ready" =~ ^/var/lib/sentinel/install-staging/first\.[[:alnum:]]{8}/sentinel-install$ ]]; then
  sudo find "${ready%/sentinel-install}" -xdev -depth -delete
  unset ready
fi
```

## 8. Start in the system tray at login

The firewall starts at boot. The **desktop app** needs its own login entry
to answer prompts automatically. To enable tray startup, run this once
as your desktop user.

```bash
autostart="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
mkdir -p "$autostart"
install -m 0644 "$source_dir/sentinel-autostart.desktop" "$autostart/sentinel.desktop"
```

At your next sign-in, look for the tray icon. If the desktop has no compatible
tray, Sentinel opens its window after about 12 seconds. After the first reboot
repeat step 7's health checks and confirm the Yama setting from step 4.
You can disable the login entry in your desktop's Startup Applications panel.

## If something goes wrong

| Symptom | What to check |
| --- | --- |
| Checksum failure | Stop. Get a fresh copy from a trusted source and confirm the digest independently. |
| Missing module, failed preflight or NFQUEUE error | Check the kernel's nftables and NFQUEUE support and whether another program owns queue 0. Keep existing firewall rules intact. |
| Desktop disconnected | Compare `id -u` with `sudo grep '^SENTINEL_ALLOW_UID=' /etc/sentinel/sentinel.conf`. Check step 4. Quit old instances from the tray and start `/usr/local/bin/sentinel` as that user. |
| Missing library or incompatible executable | Check Ubuntu version and architecture, complete step 2 and use the local build in step 3B on a supported system. |
| Networking fails after activation | Open the installed desktop app first and look for a pending prompt. Check the services and logs below. |

```bash
sudo journalctl -b -u sentinel-daemon.service -u sentinel-monitor.service -n 80 --no-pager
sudo /usr/local/sbin/sentinel-daemon --diagnostics
```

If activation fails, the installer attempts to restore the previous state.
On a new system there is no older Sentinel binary to return to. If a successful
installation still prevents essential connectivity, use the **local console**
to stop Sentinel deliberately. This removes Sentinel's filtering and stops
monitoring until restarted. Other firewall software remains responsible for
its own rules.

```bash
sudo systemctl stop sentinel-daemon.service
```

After resolving the issue, run `sudo systemctl start sentinel-daemon.service`,
open the desktop app and repeat step 7. Keep the policy files under
`/etc/sentinel` and the state under `/var/lib/sentinel` together. For later
upgrades and recovery, use the [release recovery guide](docs/RECOVERY.md).
