#!/bin/sh
set -eu

fail() { echo "release artifact test: $*" >&2; exit 1; }
root=$(/usr/bin/realpath -e "$(/usr/bin/dirname "$0")/..")
version=$(/usr/bin/sed -n 's/^#define SENTINEL_VERSION[[:space:]]*"\([^"]*\)"/\1/p' "$root/src/sentinel_proto.h")
[ -n "$version" ] || fail "missing version"
tmp=$(/usr/bin/mktemp -d /tmp/sentinel-release-test.XXXXXX)
cleanup() {
    case "$tmp" in /tmp/sentinel-release-test.*) /usr/bin/rm -rf -- "$tmp" ;; esac
}
trap cleanup EXIT HUP INT TERM

source_copy="$tmp/sentinel-$version"
/usr/bin/cp -a -- "$root" "$source_copy"
/usr/bin/mkdir -p "$source_copy/docs/private"
for private_path in RESTORE.md ROADMAP.md FINDINGS.md \
                    docs/RESTORE.md docs/ROADMAP.md private/FINDINGS.md; do
    case "$private_path" in
        private/*) fixture="$source_copy/docs/$private_path" ;;
        *) fixture="$source_copy/$private_path" ;;
    esac
    /usr/bin/printf '%s\n' 'private release fixture' > "$fixture"
    if SOURCE_DATE_EPOCH=0 "$source_copy/scripts/release-artifacts" \
            "$source_copy" "$tmp/private-out" >/dev/null 2>&1; then
        fail "release accepted private file: $private_path"
    fi
    if SOURCE_DATE_EPOCH=0 "$source_copy/scripts/make-sbom" \
            "$source_copy" "$tmp/private.spdx.json" >/dev/null 2>&1; then
        fail "SBOM accepted private file: $private_path"
    fi
    /usr/bin/rm -f -- "$fixture"
done
/usr/bin/rmdir "$source_copy/docs/private"
/usr/bin/mkdir "$tmp/out-a" "$tmp/out-b"
SOURCE_DATE_EPOCH=0 "$source_copy/scripts/release-artifacts" "$source_copy" "$tmp/out-a"
SOURCE_DATE_EPOCH=0 "$source_copy/scripts/release-artifacts" "$source_copy" "$tmp/out-b"

for out in "$tmp/out-a" "$tmp/out-b"; do
    archive="$out/sentinel-$version.tar.gz"
    sbom="$out/sentinel-$version.spdx.json"
    /usr/bin/gzip -t "$archive"
    (cd "$out" && /usr/bin/sha256sum -c SHA256SUMS >/dev/null)
    /usr/bin/tar -tzf "$archive" | /usr/bin/awk -v prefix="sentinel-$version/" '
        index($0, prefix) != 1 { bad=1 }
        /(^|\/)(RESTORE|ROADMAP|FINDINGS)\.md$/ { bad=1 }
        END { exit bad }
    ' || fail "archive layout or privacy exclusion failed"
    /usr/bin/python3 -c '
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc["spdxVersion"] == "SPDX-2.3"
private = {"RESTORE.md", "ROADMAP.md", "FINDINGS.md"}
assert all(not private.intersection(entry["fileName"].split("/")) for entry in doc["files"])
' "$sbom" || fail "SBOM structure or privacy exclusion failed"
done

/usr/bin/cmp "$tmp/out-a/sentinel-$version.tar.gz" "$tmp/out-b/sentinel-$version.tar.gz"
/usr/bin/cmp "$tmp/out-a/sentinel-$version.spdx.json" "$tmp/out-b/sentinel-$version.spdx.json"
/usr/bin/cmp "$tmp/out-a/SHA256SUMS" "$tmp/out-b/SHA256SUMS"

# A maintenance artifact keeps the product version while receiving a distinct,
# validated filename, extraction prefix, SPDX identity, and checksum set.
/usr/bin/mkdir "$tmp/out-maint-a" "$tmp/out-maint-b"
SOURCE_DATE_EPOCH=0 SENTINEL_ARTIFACT_SUFFIX=maintenance \
    "$source_copy/scripts/release-artifacts" "$source_copy" "$tmp/out-maint-a"
SOURCE_DATE_EPOCH=0 SENTINEL_ARTIFACT_SUFFIX=maintenance \
    "$source_copy/scripts/release-artifacts" "$source_copy" "$tmp/out-maint-b"
for out in "$tmp/out-maint-a" "$tmp/out-maint-b"; do
    /usr/bin/gzip -t "$out/sentinel-$version-maintenance.tar.gz"
    (cd "$out" && /usr/bin/sha256sum -c SHA256SUMS >/dev/null)
    /usr/bin/tar -tzf "$out/sentinel-$version-maintenance.tar.gz" |
        /usr/bin/awk -v prefix="sentinel-$version-maintenance/" '
            index($0, prefix) != 1 { bad=1 }
            /(^|\/)(RESTORE|ROADMAP|FINDINGS)\.md$/ { bad=1 }
            END { exit bad }
        ' || fail "maintenance archive layout or privacy exclusion failed"
    /usr/bin/python3 -c '
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc["name"] == "Sentinel " + sys.argv[2] + " source SBOM"
assert doc["packages"][0]["versionInfo"] == sys.argv[3]
assert sys.argv[2] in doc["documentNamespace"]
' "$out/sentinel-$version-maintenance.spdx.json" "$version-maintenance" "$version" \
        || fail "maintenance SBOM identity failed"
done
/usr/bin/cmp "$tmp/out-maint-a/sentinel-$version-maintenance.tar.gz" \
    "$tmp/out-maint-b/sentinel-$version-maintenance.tar.gz"
/usr/bin/cmp "$tmp/out-maint-a/sentinel-$version-maintenance.spdx.json" \
    "$tmp/out-maint-b/sentinel-$version-maintenance.spdx.json"
/usr/bin/cmp "$tmp/out-maint-a/SHA256SUMS" "$tmp/out-maint-b/SHA256SUMS"
if SENTINEL_ARTIFACT_SUFFIX='../bad' "$source_copy/scripts/release-artifacts" \
        "$source_copy" "$tmp/out-invalid" >/dev/null 2>&1; then
    fail "unsafe maintenance suffix accepted"
fi
echo "sentinel release artifact tests passed"
