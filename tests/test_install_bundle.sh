#!/bin/sh
set -eu

fail() { echo "install bundle test: $*" >&2; exit 1; }
root=$(/usr/bin/realpath -e "$(/usr/bin/dirname "$0")/..")
version=$(/usr/bin/sed -n 's/^#define SENTINEL_VERSION[[:space:]]*"\([^"]*\)"/\1/p' \
    "$root/src/sentinel_proto.h")
[ -n "$version" ] || fail "missing product version"
tmp=$(/usr/bin/mktemp -d /tmp/sentinel-install-bundle-test.XXXXXX)
cleanup() {
    case "$tmp" in /tmp/sentinel-install-bundle-test.*) /usr/bin/rm -rf -- "$tmp" ;; esac
}
trap cleanup EXIT HUP INT TERM

for output in "$tmp/a" "$tmp/b"; do
    /usr/bin/mkdir -p -- "$output"
    SOURCE_DATE_EPOCH=0 SENTINEL_ARTIFACT_SUFFIX=hotfix \
        "$root/scripts/prepare-install-bundle" "$root" "$output" >/dev/null
done
archive=sentinel-$version-hotfix-install.tar.gz
/usr/bin/cmp "$tmp/a/$archive" "$tmp/b/$archive" || fail "bundle is not deterministic"
/usr/bin/tar -tzf "$tmp/a/$archive" | /usr/bin/awk '
    index($0, "sentinel-install/") != 1 { bad=1 }
    /(^|\/)(RESTORE|ROADMAP|FINDINGS)\.md$/ { bad=1 }
    /(^|\/)(mimeinfo|icon-theme)\.cache$/ { bad=1 }
    END { exit bad }
' || fail "unsafe bundle layout or content"
/usr/bin/tar -tvzf "$tmp/a/$archive" | /usr/bin/awk '
    $2 != "0/0" { bad=1 }
    END { exit bad }
' || fail "bundle headers are not root-owned"
/usr/bin/mkdir "$tmp/extracted"
/usr/bin/tar -xzf "$tmp/a/$archive" -C "$tmp/extracted"
stage="$tmp/extracted/sentinel-install"
(
    cd "$stage"
    /usr/bin/sha256sum -c MANIFEST.sha256 >/dev/null
) || fail "payload manifest did not verify"
[ -x "$stage/usr/local/libexec/sentinel-install-staged" ] ||
    fail "authenticated activation helper missing"
[ -x "$stage/usr/local/libexec/sentinel-export-provenance-replay" ] ||
    fail "provenance replay sanitizer missing"
[ -x "$stage/usr/local/sbin/sentinel-install-bundle" ] ||
    fail "trusted bundle installer missing"
/bin/sh -n "$stage/usr/local/sbin/sentinel-install-bundle" ||
    fail "trusted bundle installer has invalid shell syntax"
/usr/bin/grep -Fq '"$installed_activator" --preflight-only "$stage"' \
    "$stage/usr/local/sbin/sentinel-install-bundle" ||
    fail "installed activator does not authenticate the staged payload"
/usr/bin/grep -Fq '"$staged_activator" "$stage"' \
    "$stage/usr/local/sbin/sentinel-install-bundle" ||
    fail "authenticated staged activator is not used for forward-compatible activation"
echo "sentinel install bundle tests passed"
