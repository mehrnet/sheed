#!/usr/bin/env bash
# Regression test for scripts/prune-wal.sh.
#
# Guards the size/free-space loop against the SIGPIPE bug where `head -1` under
# `set -o pipefail` aborts the pruner after a single deletion.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCHIVE="$(mktemp -d)"
trap 'rm -rf "$ARCHIVE"' EXIT

for i in 1 2 3 4; do
  dd if=/dev/zero of="$ARCHIVE/0000000100000000000000$(printf '%02X' "$i")" \
    bs=1024 count=8 status=none
done

SHEED_WAL_ARCHIVE_DIR="$ARCHIVE" \
SHEED_WAL_RETENTION_DAYS=7 \
SHEED_WAL_MAX_BYTES=9000 \
SHEED_MIN_FREE_BYTES=0 \
SHEED_WAL_KEEP_SEGMENTS=1 \
  "$ROOT/scripts/prune-wal.sh"

count="$(find "$ARCHIVE" -maxdepth 1 -type f -name '000000*' | wc -l)"
[ "$count" -eq 1 ] || {
  echo "expected the pruner to stop at its 1-segment floor, got $count" >&2
  exit 1
}

echo "prune-wal regression passed"
