#!/usr/bin/env bash
# Delete archived WAL segments older than the retention window.
#
# Keep this window longer than the oldest base backup; otherwise PITR from that
# backup cannot replay to the present.
set -euo pipefail

ARCHIVE="${SHEED_WAL_ARCHIVE_DIR:-/srv/sheed/panel/wal-archive}"
DAYS="${SHEED_WAL_RETENTION_DAYS:-21}"

[ -d "$ARCHIVE" ] || {
  echo "WAL archive not found: $ARCHIVE" >&2
  exit 2
}
[ "$DAYS" -ge 7 ] || {
  echo "SHEED_WAL_RETENTION_DAYS must be at least 7" >&2
  exit 2
}

deleted="$(find "$ARCHIVE" -maxdepth 1 -type f -name '000000*' -mtime +"$DAYS" -print -delete | wc -l)"
echo "pruned $deleted WAL segments older than $DAYS days from $ARCHIVE"
