#!/bin/sh
set -eu

project_dir=$(/usr/bin/realpath "$(dirname "$0")/..")
sandbox=$(/usr/bin/mktemp -d /tmp/sentinel-build-path-regression.XXXXXX)
victim=$sandbox/symlink-target
marker="sentinel-regression-$$"
old_names="
/tmp/sentinel-test-core
/tmp/sentinel-test-scan
/tmp/sentinel-test-daemon
/tmp/sentinel-test-report
/tmp/sentinel-test-bpf-runtime
/tmp/sentinel-bpf-connector
"
created=""
existing=""

cleanup() {
    for path in $created; do
        if [ -L "$path" ]; then
            [ "$(/usr/bin/readlink -- "$path")" = "$victim" ] && /usr/bin/unlink -- "$path"
        elif [ -f "$path" ] && [ "$(/usr/bin/head -n 1 -- "$path")" = "$marker" ]; then
            /usr/bin/unlink -- "$path"
        fi
    done
    /usr/bin/rm -rf -- "$sandbox"
}
trap cleanup EXIT HUP INT TERM

printf '%s\n' "$marker" > "$victim"
index=0
for path in $old_names; do
    if [ -e "$path" ] || [ -L "$path" ]; then
        # A hostile/pre-existing fixture is equally useful: snapshot it and
        # prove the workflow leaves it byte-for-byte (or link-for-link) alone.
        snapshot=$sandbox/existing-$index
        if [ -L "$path" ]; then
            printf 'link\n%s\n' "$(/usr/bin/readlink -- "$path")" > "$snapshot"
        elif [ -f "$path" ]; then
            printf 'file\n' > "$snapshot"
            /usr/bin/cp -- "$path" "$snapshot.data"
        else
            echo "error: old build path has unsupported type: $path" >&2
            exit 1
        fi
        existing="$existing $index:$path"
        index=$((index + 1))
        continue
    fi
    if [ $((index % 2)) -eq 0 ]; then
        (set -C; printf '%s\n' "$marker" > "$path")
    else
        /usr/bin/ln -s -- "$victim" "$path"
    fi
    created="$created $path"
    index=$((index + 1))
done

/usr/bin/make -C "$project_dir" --no-print-directory \
    BUILD_DIR="$sandbox/build" test-unit

[ "$(/usr/bin/head -n 1 -- "$victim")" = "$marker" ] || {
    echo "error: test workflow followed an old /tmp symlink" >&2
    exit 1
}
for path in $created; do
    if [ -L "$path" ]; then
        [ "$(/usr/bin/readlink -- "$path")" = "$victim" ] || exit 1
    else
        [ "$(/usr/bin/head -n 1 -- "$path")" = "$marker" ] || exit 1
    fi
done
for item in $existing; do
    index=${item%%:*}
    path=${item#*:}
    snapshot=$sandbox/existing-$index
    kind=$(/usr/bin/head -n 1 -- "$snapshot")
    if [ "$kind" = link ]; then
        [ -L "$path" ] || exit 1
        expected=$(/usr/bin/sed -n '2p' "$snapshot")
        [ "$(/usr/bin/readlink -- "$path")" = "$expected" ] || exit 1
    else
        [ -f "$path" ] && /usr/bin/cmp -s -- "$path" "$snapshot.data" || exit 1
    fi
done
echo "old /tmp build-path regression passed"
