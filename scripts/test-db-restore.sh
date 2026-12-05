#!/usr/bin/env bash
# Backup/restore drill: migrate a scratch DB, dump it, restore it, and prove
# the restored database is usable and invariant-clean.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MIGRATIONS="$ROOT/crates/sheed-store/migrations"

: "${DATABASE_URL:?set DATABASE_URL to a maintenance database}"
for tool in psql createdb dropdb pg_dump pg_restore; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing $tool" >&2; exit 2; }
done

SERVER_URL="${DATABASE_URL%/*}"
MAINTENANCE_URL="$DATABASE_URL"
SUFFIX="$$_${RANDOM}"
SOURCE_DB="sheed_restore_source_$SUFFIX"
RESTORE_DB="sheed_restore_target_$SUFFIX"
SOURCE_URL="$SERVER_URL/$SOURCE_DB"
RESTORE_URL="$SERVER_URL/$RESTORE_DB"
DUMP="$(mktemp "${TMPDIR:-/tmp}/sheed-restore-XXXXXX.dump")"
RESTORE_SQL="$(mktemp "${TMPDIR:-/tmp}/sheed-restore-XXXXXX.sql")"

cleanup() {
  dropdb --if-exists --maintenance-db="$MAINTENANCE_URL" "$SOURCE_DB" >/dev/null 2>&1 || true
  dropdb --if-exists --maintenance-db="$MAINTENANCE_URL" "$RESTORE_DB" >/dev/null 2>&1 || true
  rm -f "$DUMP" "$RESTORE_SQL"
}
trap cleanup EXIT

createdb --maintenance-db="$MAINTENANCE_URL" "$SOURCE_DB"
echo "restore drill: migrating $SOURCE_DB"
for migration in "$MIGRATIONS"/*.sql; do
  psql -q -v ON_ERROR_STOP=1 -d "$SOURCE_URL" -f "$migration" >/dev/null
done

psql -q -v ON_ERROR_STOP=1 -d "$SOURCE_URL" <<'SQL'
INSERT INTO panel_users
    (id, username, password_hash, role, permissions, own_permissions, created_at)
VALUES
    (1, 'restore-owner', 'hash', 'owner', '["*"]'::jsonb, '[]'::jsonb, 1);
INSERT INTO subscriptions
    (id, user_id, managed_by, name, control_version, state, updated_at)
VALUES
    (9001, 9001, 1, 'restore-user', 1, decode('00', 'hex'), 2);
SQL

DATABASE_URL="$SOURCE_URL" "$ROOT/scripts/check-db-invariants.sh"
SOURCE_COUNTS="$(psql "$SOURCE_URL" -Atqc "SELECT (SELECT count(*) FROM panel_users) || ':' || (SELECT count(*) FROM subscriptions)")"

echo "restore drill: dumping $SOURCE_DB"
pg_dump --format=custom --no-owner --no-privileges -d "$SOURCE_URL" -f "$DUMP"
pg_restore --list "$DUMP" >/dev/null

createdb --maintenance-db="$MAINTENANCE_URL" "$RESTORE_DB"
echo "restore drill: restoring into $RESTORE_DB"
# CI may install a newer client than the postgres:16 service. Newer pg_dump
# emits settings such as `transaction_timeout` that older servers reject, so
# apply the custom dump through pg_restore's SQL output and drop only those
# client-version preamble lines.
pg_restore --no-owner --no-privileges --file="$RESTORE_SQL" "$DUMP"
grep -v -e '^SET transaction_timeout' -e '^\\restrict' -e '^\\unrestrict' "$RESTORE_SQL" \
  | psql -q -v ON_ERROR_STOP=1 -d "$RESTORE_URL" >/dev/null
DATABASE_URL="$RESTORE_URL" "$ROOT/scripts/check-db-invariants.sh"

RESTORE_COUNTS="$(psql "$RESTORE_URL" -Atqc "SELECT (SELECT count(*) FROM panel_users) || ':' || (SELECT count(*) FROM subscriptions)")"
if [ "$SOURCE_COUNTS" != "$RESTORE_COUNTS" ]; then
  echo "restored row counts differ: source=$SOURCE_COUNTS restored=$RESTORE_COUNTS" >&2
  exit 1
fi
if [ "$(psql "$RESTORE_URL" -Atqc "SELECT count(*) FROM panel_users WHERE username = 'restore-owner'")" != "1" ]; then
  echo "restored owner row is missing" >&2
  exit 1
fi
if [ "$(psql "$RESTORE_URL" -Atqc "SELECT count(*) FROM subscriptions WHERE id = 9001 AND managed_by = 1")" != "1" ]; then
  echo "restored subscription ownership is wrong" >&2
  exit 1
fi

echo "restore drill passed: source=$SOURCE_COUNTS restored=$RESTORE_COUNTS"
