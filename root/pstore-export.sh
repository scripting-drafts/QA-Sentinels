#!/usr/bin/env bash
# Export panic lines and traces from root-only EFI pstore archives.
#
# systemd-pstore moves /sys/fs/pstore to /var/lib/systemd/pstore/<epoch/10>
# during the next boot. Those files are root-only, so the unprivileged sentinel
# cannot read them. This script writes the panic/oops lines to
# var/pstore/<dir>/summary.txt and a bounded window around the last panic to
# var/pstore/<dir>/trace.txt, owned by the repository owner and mode 0600.
#
# install.sh installs qa-pstore-export.service, which runs this after
# systemd-pstore at boot. The same export can be run manually from the
# repository root:
#   sudo ./root/pstore-export.sh --refresh
#
# --refresh re-scans recorded boots after the export, so a boot previously
# marked archive:root-only is upgraded to archive:panic.

set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${QA_PSTORE_ARCHIVE_DIR:-/var/lib/systemd/pstore}"
DST="${QA_PSTORE_EXPORT_DIR:-$ROOT/var/pstore}"
REFRESH=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --refresh) REFRESH=1 ;;
        -h|--help)
            sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

if [ "$(id -u)" -ne 0 ]; then
    echo "pstore-export: must run as root" >&2
    exit 1
fi

OWNER="$(stat -c '%u:%g' "$ROOT")"
OWNER_NAME="$(stat -c '%U' "$ROOT")"
PATTERN='Kernel panic|Oops:|BUG: unable|general protection fault|stack-protector|Watchdog detected|hard LOCKUP|soft lockup'

mkdir -p "$DST"
chown "$OWNER" "$DST"
chmod 0700 "$DST"

summary="$(mktemp)"
full="$(mktemp)"
trace="$(mktemp)"
trap 'rm -f "$summary" "$full" "$trace"' EXIT

TRACE_BEFORE=200
TRACE_AFTER=1000

for dir in "$SRC"/*; do
    [ -d "$dir" ] || continue
    name="$(basename "$dir")"
    : > "$summary"
    : > "$full"
    : > "$trace"

    # Prefer the decoded dmesg.txt; fall back to the raw EFI records.
    if [ -f "$dir/dmesg.txt" ]; then
        cat "$dir/dmesg.txt" >> "$full"
    else
        for part in "$dir"/dmesg-*; do
            [ -f "$part" ] || continue
            cat "$part" >> "$full"
        done
    fi

    grep -aE "$PATTERN" "$full" >> "$summary" || true
    [ -s "$summary" ] || continue

    # Keep the stack around the last panic/oops signature rather than only the
    # matching line. A panic ends the record, so the frames are usually after
    # the anchor; the leading window keeps the preceding context.
    anchor="$(grep -anE "$PATTERN" "$full" | tail -n 1 | cut -d: -f1 || true)"
    if [ -n "$anchor" ]; then
        start=$((anchor - TRACE_BEFORE))
        if [ "$start" -lt 1 ]; then
            start=1
        fi
        end=$((anchor + TRACE_AFTER))
        sed -n "${start},${end}p" "$full" > "$trace"
    else
        tail -n 500 "$full" > "$trace"
    fi

    mkdir -p "$DST/$name"
    chown "$OWNER" "$DST/$name"
    chmod 0700 "$DST/$name"
    install -m 0600 -o "${OWNER%%:*}" -g "${OWNER#*:}" "$summary" "$DST/$name/summary.txt"
    if [ -s "$trace" ]; then
        install -m 0600 -o "${OWNER%%:*}" -g "${OWNER#*:}" "$trace" "$DST/$name/trace.txt"
    else
        rm -f "$DST/$name/trace.txt"
    fi
done

if [ "$REFRESH" -eq 1 ] && [ -x "$ROOT/bin/qa" ]; then
    OWNER_HOME="$(getent passwd "$OWNER_NAME" | cut -d: -f6)"
    if command -v runuser >/dev/null 2>&1; then
        if ! runuser -u "$OWNER_NAME" -- env HOME="$OWNER_HOME" \
            "$ROOT/bin/qa" boots --refresh; then
            echo "pstore-export: export done, but boot refresh failed" >&2
        fi
    else
        echo "pstore-export: run as $OWNER_NAME: $ROOT/bin/qa boots --refresh" >&2
    fi
fi
