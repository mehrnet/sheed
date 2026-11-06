#!/usr/bin/env bash
# Start a disposable local Postgres cluster for sheed tests.
# Usage: ./scripts/dev-postgres.sh
set -euo pipefail

PGDATA=${PGDATA:-/tmp/sheed-pg}
PORT=${PORT:-55432}
DB=${DB:-sheed_test}
USER=${USER:-sheed}

if ! command -v initdb >/dev/null || ! command -v pg_ctl >/dev/null; then
    echo "Postgres client/server binaries are required (initdb, pg_ctl)." >&2
    exit 1
fi

if [ ! -f "$PGDATA/PG_VERSION" ]; then
    echo "Initializing $PGDATA"
    initdb -D "$PGDATA" -A trust -U "$USER" --no-locale -E UTF8 >/dev/null
fi

if ! pg_isready -h 127.0.0.1 -p "$PORT" -U "$USER" >/dev/null 2>&1; then
    echo "Starting Postgres on 127.0.0.1:$PORT"
    pg_ctl -D "$PGDATA" -o "-p $PORT -k /tmp -h 127.0.0.1" \
        -l "$PGDATA/postgres.log" start >/dev/null
fi

until pg_isready -h 127.0.0.1 -p "$PORT" -U "$USER" >/dev/null 2>&1; do
    sleep 0.2
done

createdb -h 127.0.0.1 -p "$PORT" -U "$USER" "$DB" 2>/dev/null || true

echo "export DATABASE_URL=postgres://$USER@127.0.0.1:$PORT/$DB"
