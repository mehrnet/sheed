#!/usr/bin/env bash
# Weekly PostgreSQL base backup for point-in-time recovery.
#
# WAL segments are archived separately by PostgreSQL (`archive_command`). Keep
# at least one base backup older than the oldest WAL segment you may need.
set -euo pipefail

DEST="${SHEED_PG_BASEBACKUP_DIR:-/srv/sheed/pg-basebackups}"
KEEP="${SHEED_PG_BASEBACKUP_KEEP:-4}"
SOCKET_DIR="${SHEED_PG_SOCKET_DIR:-/var/run/postgresql}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
TMP="$DEST/.tmp-$STAMP"

command -v pg_basebackup >/dev/null 2>&1 || {
  echo "pg_basebackup is required" >&2
  exit 2
}

mkdir -p "$DEST"
trap 'rm -rf "$TMP"' EXIT
pg_basebackup \
  --host "$SOCKET_DIR" \
  --pgdata "$TMP" \
  --format tar \
  --gzip \
  --wal-method none \
  --checkpoint fast \
  --label "sheed $STAMP"
mv "$TMP" "$DEST/base-$STAMP"
trap - EXIT

find "$DEST" -mindepth 1 -maxdepth 1 -type d -name 'base-*' -printf '%T@ %p\n' \
  | sort -nr \
  | tail -n +"$((KEEP + 1))" \
  | cut -d' ' -f2- \
  | xargs -r rm -rf

echo "base backup: $DEST/base-$STAMP"
