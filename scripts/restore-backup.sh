#!/usr/bin/env bash
# Verify and restore a sheed custom-format PostgreSQL dump.
#
# Usage:
#   scripts/restore-backup.sh --backup /var/backups/sheed-20260101.dump \
#     --database postgres://user:pass@host:5432/sheed_lab --yes
#
# The script refuses to run without --yes because pg_restore --clean drops
# existing objects in the target database.
set -euo pipefail

BACKUP=""
DATABASE=""
CONFIRM=0

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --backup) BACKUP="${2:?--backup needs a value}"; shift 2 ;;
    --database) DATABASE="${2:?--database needs a value}"; shift 2 ;;
    --yes) CONFIRM=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$BACKUP" ] || [ -z "$DATABASE" ]; then
  usage >&2
  exit 2
fi
if [ ! -f "$BACKUP" ]; then
  echo "backup not found: $BACKUP" >&2
  exit 2
fi
DECRYPTED=""
if [ "${BACKUP%.gpg}" != "$BACKUP" ]; then
  command -v gpg >/dev/null 2>&1 || {
    echo "gpg is required to restore an encrypted backup" >&2
    exit 2
  }
  DECRYPTED="$(mktemp "${TMPDIR:-/tmp}/sheed-restore.XXXXXX.dump")"
  trap 'rm -f "$DECRYPTED"' EXIT
  echo "==> decrypting backup"
  gpg --batch --yes --output "$DECRYPTED" --decrypt "$BACKUP"
  BACKUP="$DECRYPTED"
fi
MANIFEST="${BACKUP}.manifest.json"
if [ -f "$MANIFEST" ]; then
  command -v sha256sum >/dev/null 2>&1 || {
    echo "sha256sum is required to verify $MANIFEST" >&2
    exit 2
  }
  EXPECTED="$(sed -n 's/.*"sha256"[[:space:]]*:[[:space:]]*"\([0-9a-f]*\)".*/\1/p' "$MANIFEST" | head -n1)"
  if [ -z "$EXPECTED" ]; then
    echo "backup manifest has no sha256: $MANIFEST" >&2
    exit 2
  fi
  ACTUAL="$(sha256sum "$BACKUP" | awk '{print $1}')"
  if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "backup checksum mismatch: expected $EXPECTED got $ACTUAL" >&2
    exit 2
  fi
  echo "==> manifest checksum verified"
fi
if [ "$CONFIRM" -ne 1 ]; then
  echo "refusing to restore without --yes; this will drop existing objects in the target database" >&2
  exit 2
fi
for tool in pg_restore psql; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "missing required tool: $tool" >&2
    exit 2
  }
done

echo "==> verifying dump"
pg_restore --list "$BACKUP" >/dev/null

echo "==> checking target database"
psql "$DATABASE" -Atqc 'SELECT current_database()' >/dev/null

echo "==> restoring (this replaces objects in the target database)"
pg_restore \
  --clean \
  --if-exists \
  --no-owner \
  --no-privileges \
  --dbname "$DATABASE" \
  "$BACKUP"

echo "==> restore complete; run the panel readiness probe and a subscription smoke test"
