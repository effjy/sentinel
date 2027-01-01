# Packaging Sentinel

[First installation](../INSTALLATION.md) · [Recovery](RECOVERY.md) · [Release history](../CHANGELOG.md)

## Original maintenance kit

Sentinel reports product version **2.0.1**. The original kit uses the
`maintenance` suffix to distinguish its files. Its installer targets
Ubuntu 24.04 Desktop, amd64, with desktop UID 1000. These four files belong
together, separate from the Git source tree.

| File | Purpose |
| --- | --- |
| `sentinel-2.0.1-maintenance.tar.gz` | Original source snapshot, including the original documentation |
| `sentinel-2.0.1-maintenance.spdx.json` | SPDX 2.3 inventory of all 639 files in that source snapshot |
| `sentinel-2.0.1-maintenance-install.tar.gz` | Prebuilt programs, services, helper scripts, starter policy and icons |
| `SHA256SUMS-2.0.1-maintenance` | SHA-256 values for the three files above |

The original set is unsigned. Compare against an independently trusted record
before installing. In the directory containing all four files, run
`sha256sum -c SHA256SUMS-2.0.1-maintenance`. Expect three successful checks.

```text
468bd95c057b2faaf217660a4c7b79dd351e1dac77c3589857bddaab1dc585d1  sentinel-2.0.1-maintenance.tar.gz
7ce95a14f20f15cd26ab579a3acccc6871a5007d994ebaa4df235ecf0c60eb5c  sentinel-2.0.1-maintenance.spdx.json
214a7fd1be5b10f967e990f86e099b0c1cee1edd99b3024733b5a120a8244f03  sentinel-2.0.1-maintenance-install.tar.gz
```

This repository reorganizes the documentation and includes project files for
contributors. Its archives have different digests. Generate a fresh inventory
for each new source archive. GitHub’s automatic source downloads also differ
from the maintainer’s original kit.

## Prepare a new candidate

Start in a clean checkout at a reviewed commit. The release script packages
the working directory and can pick up untracked files even when Git ignores
them. Keep local rules, reports and build notes outside it. Run the
[build and test checks](DEVELOPMENT.md#checks) first.

The following example writes a distinct candidate under `dist/` without
installing it. The install bundle records the UID of the account that builds
it. Check the intended desktop UID before sharing any installer.

```bash
export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
export SENTINEL_ARTIFACT_SUFFIX=candidate
make -j2 all
scripts/release-artifacts
scripts/prepare-install-bundle
(
  cd dist/2.0.1-candidate &&
  sha256sum sentinel-2.0.1-candidate.tar.gz \
            sentinel-2.0.1-candidate.spdx.json \
            sentinel-2.0.1-candidate-install.tar.gz > SHA256SUMS-2.0.1-candidate &&
  sha256sum -c SHA256SUMS-2.0.1-candidate
)
```

The source helper’s own `SHA256SUMS` covers the source archive and inventory.
Use the separate three-file manifest above for the complete set. Review
the archive contents and the identity of the intended desktop account.
Follow the [security release policy](../SECURITY.md#security-updates) to sign
the final tag and complete manifest. Publish the reviewed files as release
assets and distribute the signing key fingerprint independently. Never
reuse an existing filename for changed bytes.
