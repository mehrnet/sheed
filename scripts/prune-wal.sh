#!/usr/bin/env bash
# Delete archived WAL segments older than the retention window.
#
# Keep this window longer than the oldest base backup; otherwise PITR from that
# backup cannot replay to the present.
set -euo pipefail

ARCHIVE="${SHEED_WAL_ARCHIVE_DIR:-/srv/sheed/panel/wal-archive}"
DAYS="${SHEED_WAL_RETENTION_DAYS:-21}"
MAX_BYTES="${SHEED_WAL_MAX_BYTES:-0}"
MIN_FREE_BYTES="${SHEED_MIN_FREE_BYTES:-0}"
KEEP_SEGMENTS="${SHEED_WAL_KEEP_SEGMENTS:-2}"

[ -d "$ARCHIVE" ] || {
  echo "WAL archive not found: $ARCHIVE" >&2
  exit 2
}
[ "$DAYS" -ge 7 ] || {
  echo "SHEED_WAL_RETENTION_DAYS must be at least 7" >&2
  exit 2
}
[ "$KEEP_SEGMENTS" -ge 1 ] || {
  echo "SHEED_WAL_KEEP_SEGMENTS must be at least 1" >&2
  exit 2
}

archive_bytes() {
  du -sb "$ARCHIVE" 2>/dev/null | cut -f1
}
free_bytes() {
  df -B1 --output=avail "$ARCHIVE" 2>/dev/null | tail -1 | tr -d ' '
}
oldest_segment() {
  # Use sed, not `head`, so `sort` is not killed by SIGPIPE under `pipefail`
  # (which would abort this script mid-prune).
  find "$ARCHIVE" -maxdepth 1 -type f -name '000000*' -printf '%T@ %p\n' 2>/dev/null \
    | sort -n | sed -n '1s/^[^ ]* //p'
}

deleted="$(find "$ARCHIVE" -maxdepth 1 -type f -name '000000*' -mtime +"$DAYS" -print -delete | wc -l)"
size_limited=0
while :; do
  count="$(find "$ARCHIVE" -maxdepth 1 -type f -name '000000*' 2>/dev/null | wc -l)"
  [ "$count" -gt "$KEEP_SEGMENTS" ] || break
  bytes="$(archive_bytes)"
  free="$(free_bytes)"
  over_size=0
  under_free=0
  [ "$MAX_BYTES" -gt 0 ] && [ "$bytes" -gt "$MAX_BYTES" ] && over_size=1
  [ "$MIN_FREE_BYTES" -gt 0 ] && [ "$free" -lt "$MIN_FREE_BYTES" ] && under_free=1
  [ "$over_size" -eq 1 ] || [ "$under_free" -eq 1 ] || break
  oldest="$(oldest_segment)"
  [ -n "$oldest" ] || break
  rm -f -- "$oldest"
  deleted=$((deleted + 1))
  size_limited=$((size_limited + 1))
done
echo "pruned $deleted WAL segments ($size_limited by size/free cap) from $ARCHIVE"
echo "wal bytes $(archive_bytes), free bytes $(free_bytes)"
if [ "$MIN_FREE_BYTES" -gt 0 ] && [ "$(free_bytes)" -lt "$MIN_FREE_BYTES" ]; then
  echo "WAL archive is at its $KEEP_SEGMENTS-segment floor and disk is still below SHEED_MIN_FREE_BYTES" >&2
  exit 1
fi
