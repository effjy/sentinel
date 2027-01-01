#!/bin/sh
set -eu

fail() { echo "provenance replay test: $*" >&2; exit 1; }
root=$(/usr/bin/realpath -e "$({ /usr/bin/dirname "$0"; })/..")
tmp=$(/usr/bin/mktemp -d /tmp/sentinel-provenance-replay.XXXXXX)
cleanup() { case "$tmp" in /tmp/sentinel-provenance-replay.*) /usr/bin/rm -rf -- "$tmp" ;; esac; }
trap cleanup EXIT HUP INT TERM

/usr/bin/printf '%s\n' \
  '{"schema":1,"ts_unix_ms":99,"event":"connection_decision","executable":"/secret/ignore"}' \
  '{"schema":1,"ts_unix_ms":100,"event":"provenance_epoch","kind":"mmap-exec","actor_tgid":"42","subject_tgid":"43","classification":"jit-activity","confidence":"observed","classification_explanation":"private","mapping_kind":"anonymous","mapping_device":"8","mapping_inode":"9","mapping_executable":"true","mapping_writable":"false","mapping_verified":"false","mapping_administrator_approved":"false","latency_us":"3","syscall_flags":"5","path":"/home/user/private"}' \
  '{"schema":1,"event":"provenance_epoch","kind":"mmap-exec","classification":"stable-verified","confidence":"observed","mapping_kind":"kernel","mapping_executable":"true","latency_us":"1"}' \
  'not-json' > "$tmp/audit.jsonl"

"$root/scripts/export-provenance-replay" --workload browser "$tmp/audit.jsonl" > "$tmp/out"
[ "$(/usr/bin/wc -l < "$tmp/out")" -eq 3 ] || fail "unexpected record count"
/usr/bin/grep -Fq '"workload":"browser"' "$tmp/out" || fail "metadata missing"
/usr/bin/grep -Fq '"latency_upper_us":"4"' "$tmp/out" || fail "latency was not bucketed"
/usr/bin/grep -Fq '"classification":"jit-activity"' "$tmp/out" || fail "classification missing"
/usr/bin/grep -Fq '"mapping_kind":"kernel"' "$tmp/out" || fail "kernel mapping category missing"
if /usr/bin/grep -Eq 'secret|private|tgid|inode|device|ts_unix|"path"|"executable":' "$tmp/out"; then
    fail "private or identifying material escaped sanitizer"
fi
if "$root/scripts/export-provenance-replay" --workload arbitrary "$tmp/audit.jsonl" >/dev/null 2>&1; then
    fail "arbitrary workload label accepted"
fi
echo "sentinel provenance replay tests passed"
