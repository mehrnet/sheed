#!/usr/bin/env bash
# Verify that the current migration chain upgrades real pre-existing data.
#
# Usage:
#   DATABASE_URL=postgres://... scripts/test-migration-upgrade.sh --base-version 42
#   DATABASE_URL=postgres://... scripts/test-migration-upgrade.sh --base-version 38
#
# The database URL should point at a maintenance database; the script creates
# and drops an isolated scratch database.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MIGRATIONS="$ROOT/crates/sheed-store/migrations"
BASE_VERSION=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --base-version) BASE_VERSION="${2:?--base-version needs a value}"; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$BASE_VERSION" ]; then
  echo "usage: $0 --base-version <migration-number>" >&2
  exit 2
fi
if ! [[ "$BASE_VERSION" =~ ^[0-9]+$ ]]; then
  echo "--base-version must be a number" >&2
  exit 2
fi

: "${DATABASE_URL:?set DATABASE_URL to a maintenance database}"
command -v psql >/dev/null 2>&1 || { echo "missing psql" >&2; exit 2; }
command -v createdb >/dev/null 2>&1 || { echo "missing createdb" >&2; exit 2; }
command -v dropdb >/dev/null 2>&1 || { echo "missing dropdb" >&2; exit 2; }

SERVER_URL="${DATABASE_URL%/*}"
MAINTENANCE_URL="$DATABASE_URL"
DB_NAME="sheed_migration_${BASE_VERSION}_$$_${RANDOM}"
DB_URL="$SERVER_URL/$DB_NAME"

cleanup() {
  dropdb --if-exists --maintenance-db="$MAINTENANCE_URL" "$DB_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

createdb --maintenance-db="$MAINTENANCE_URL" "$DB_NAME"
echo "migration upgrade: base ${BASE_VERSION} -> latest in ${DB_NAME}"

apply_range() {
  local lower="$1" upper="$2" file version
  for file in "$MIGRATIONS"/*.sql; do
    version="$(basename "$file")"
    version=$((10#${version%%_*}))
    if [ "$version" -ge "$lower" ] && [ "$version" -le "$upper" ]; then
      psql -q -v ON_ERROR_STOP=1 -d "$DB_URL" -f "$file" >/dev/null
    fi
  done
}

mapfile -t migration_files < <(printf '%s\n' "$MIGRATIONS"/*.sql | sort)
latest="$(basename "${migration_files[-1]}")"
latest=$((10#${latest%%_*}))
if [ "$BASE_VERSION" -ge "$latest" ]; then
  echo "base version must be below latest migration $latest" >&2
  exit 2
fi

apply_range 1 "$BASE_VERSION"

case "$BASE_VERSION" in
  38)
    psql -q -v ON_ERROR_STOP=1 -d "$DB_URL" <<'SQL'
INSERT INTO panel_users
    (id, username, password_hash, role, disabled, created_at, password_changed_at)
VALUES
    (1, 'owner', 'hash', 'owner', FALSE, 1, 1),
    (2, 'admin', 'hash', 'admin', FALSE, 2, 2),
    (3, 'viewer', 'hash', 'viewer', FALSE, 3, 3);
INSERT INTO api_tokens
    (user_id, token_hash, name, kind, created_at, expires_at)
VALUES
    (2, decode(repeat('ab', 32), 'hex'), 'legacy-token', 'api', 4, NULL);
INSERT INTO subscriptions
    (id, user_id, name, control_version, state, next_event_at, updated_at)
VALUES
    (9001, 9001, 'legacy-user', 1, decode('00', 'hex'), NULL, 5);
SQL
    ;;
  42)
    psql -q -v ON_ERROR_STOP=1 -d "$DB_URL" <<'SQL'
INSERT INTO panel_users
    (id, username, password_hash, role, disabled, permissions, created_at, password_changed_at)
VALUES
    (1, 'owner', 'hash', 'owner', FALSE, '["*"]'::jsonb, 1, 1),
    (2, 'admin', 'hash', 'admin', FALSE, '["subscriptions.read"]'::jsonb, 2, 2);
INSERT INTO api_tokens
    (user_id, token_hash, name, kind, description, permissions, created_at, updated_at)
VALUES
    (2, decode(repeat('ab', 32), 'hex'), 'legacy-token', 'api',
     'legacy token', NULL, 4, 4);
INSERT INTO subscriptions
    (id, user_id, name, control_version, state, next_event_at, updated_at)
VALUES
    (9001, 9001, 'legacy-user', 1, decode('00', 'hex'), NULL, 5);
SQL
    ;;
  *)
    echo "no fixture for base version $BASE_VERSION" >&2
    exit 2
    ;;
esac

apply_range "$((BASE_VERSION + 1))" "$latest"

echo "checking backfills and constraints"
psql -v ON_ERROR_STOP=1 -d "$DB_URL" <<'SQL'
DO $$
DECLARE
    owner_permissions jsonb;
    owner_own jsonb;
    admin_role text;
    admin_permissions jsonb;
    viewer_role text;
    viewer_permissions jsonb;
    token_permissions jsonb;
    token_own jsonb;
    token_description text;
    subscription_manager bigint;
    role_constraint text;
BEGIN
    SELECT permissions, own_permissions INTO owner_permissions, owner_own
    FROM panel_users WHERE id = 1;
    IF owner_permissions <> '["*"]'::jsonb THEN
        RAISE EXCEPTION 'owner permissions were not backfilled: %', owner_permissions;
    END IF;
    IF owner_own <> '[]'::jsonb THEN
        RAISE EXCEPTION 'owner own permissions should be empty: %', owner_own;
    END IF;

    SELECT role, permissions INTO admin_role, admin_permissions
    FROM panel_users WHERE id = 2;
    IF admin_role <> 'admin' THEN
        RAISE EXCEPTION 'legacy admin role was not normalized: %', admin_role;
    END IF;
    IF admin_permissions IS NULL OR jsonb_array_length(admin_permissions) = 0 THEN
        RAISE EXCEPTION 'legacy admin permissions were not backfilled';
    END IF;

    IF EXISTS (SELECT 1 FROM panel_users WHERE id = 3) THEN
        SELECT role, permissions INTO viewer_role, viewer_permissions
        FROM panel_users WHERE id = 3;
        IF viewer_role <> 'admin' THEN
            RAISE EXCEPTION 'legacy viewer role was not normalized: %', viewer_role;
        END IF;
        IF viewer_permissions IS NULL OR jsonb_array_length(viewer_permissions) = 0 THEN
            RAISE EXCEPTION 'legacy viewer permissions were not backfilled';
        END IF;
    END IF;

    SELECT permissions, own_permissions, description
      INTO token_permissions, token_own, token_description
    FROM api_tokens WHERE name = 'legacy-token';
    IF token_permissions IS NOT NULL THEN
        RAISE EXCEPTION 'legacy token should inherit permissions, got %', token_permissions;
    END IF;
    IF token_own <> '[]'::jsonb THEN
        RAISE EXCEPTION 'legacy token own permissions should be empty: %', token_own;
    END IF;
    IF length(token_description) > 0 AND token_description <> 'legacy token' THEN
        RAISE EXCEPTION 'legacy token description was not preserved: %', token_description;
    END IF;

    SELECT s.managed_by INTO subscription_manager FROM subscriptions s WHERE s.id = 9001;
    IF subscription_manager IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'legacy subscription was not assigned to the owner: %', subscription_manager;
    END IF;

    SELECT pg_get_constraintdef(oid) INTO role_constraint
    FROM pg_constraint
    WHERE conrelid = 'panel_users'::regclass AND conname = 'panel_users_role_check';
    IF role_constraint IS NULL OR role_constraint NOT LIKE '%owner%admin%' THEN
        RAISE EXCEPTION 'role check constraint missing or wrong: %', role_constraint;
    END IF;
END $$;
SQL

DATABASE_URL="$DB_URL" "$ROOT/scripts/check-db-invariants.sh"
echo "migration upgrade passed: base ${BASE_VERSION} -> latest"
