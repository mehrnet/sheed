#!/usr/bin/env bash
# Start/stop a disposable panel instance for Playwright E2E tests.
#
# Usage:
#   DATABASE_URL=postgres://... scripts/e2e-panel.sh start
#   source /tmp/sheed-e2e.env
#   scripts/e2e-panel.sh stop
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${SHEED_E2E_BINARY:-$ROOT/target/debug/sheed-panel}"
PORT="${SHEED_E2E_PORT:-55430}"
ENV_FILE="${SHEED_E2E_ENV_FILE:-/tmp/sheed-e2e.env}"
PASSWORD="${SHEED_E2E_PASSWORD:-e2e-owner-password}"
COMMAND="${1:-}"

start() {
  : "${DATABASE_URL:?set DATABASE_URL to a maintenance database}"
  command -v curl >/dev/null 2>&1 || { echo "missing curl" >&2; exit 2; }
  [ -x "$BIN" ] || { echo "missing panel binary: $BIN" >&2; exit 2; }

  SERVER_URL="${DATABASE_URL%/*}"
  DB_NAME="sheed_e2e_$$_${RANDOM}"
  DB_URL="$SERVER_URL/$DB_NAME"
  INSTANCE="$(mktemp -d "${TMPDIR:-/tmp}/sheed-e2e-XXXXXX")"
  TOKEN_FILE="$INSTANCE/api.token"
  LOG_FILE="$INSTANCE/panel.log"

  createdb --maintenance-db="$DATABASE_URL" "$DB_NAME"

  "$BIN" -C "$INSTANCE" init \
    --name sheed-e2e \
    --database-url "$DB_URL" \
    --generate-certs --force >/dev/null
  "$BIN" -C "$INSTANCE" --save-token "$TOKEN_FILE" setup \
    --username root --password "$PASSWORD" >/dev/null

  nohup "$BIN" -C "$INSTANCE" serve \
    --api-listen "127.0.0.1:$PORT" --no-control \
    >"$LOG_FILE" 2>&1 &
  PANEL_PID=$!

  cleanup_failed_start() {
    kill "$PANEL_PID" >/dev/null 2>&1 || true
    dropdb --if-exists --maintenance-db="$DATABASE_URL" "$DB_NAME" >/dev/null 2>&1 || true
    rm -rf "$INSTANCE"
  }
  trap cleanup_failed_start EXIT

  for _ in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:$PORT/readyz" >/dev/null 2>&1; then
      trap - EXIT
      cat > "$ENV_FILE" <<EOF
SHEED_E2E_URL=http://127.0.0.1:$PORT
SHEED_E2E_TOKEN=$(cat "$TOKEN_FILE")
SHEED_E2E_PASSWORD=$PASSWORD
SHEED_E2E_INSTANCE=$INSTANCE
SHEED_E2E_DB=$DB_NAME
SHEED_E2E_SERVER=$SERVER_URL
SHEED_E2E_PID=$PANEL_PID
EOF
      chmod 600 "$ENV_FILE"
      echo "panel ready at http://127.0.0.1:$PORT"
      return 0
    fi
    if ! kill -0 "$PANEL_PID" >/dev/null 2>&1; then
      echo "panel exited during startup:" >&2
      tail -50 "$LOG_FILE" >&2 || true
      exit 1
    fi
    sleep 1
  done
  echo "panel did not become ready" >&2
  tail -50 "$LOG_FILE" >&2 || true
  exit 1
}

stop() {
  if [ -f "$ENV_FILE" ]; then
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    if [ -n "${SHEED_E2E_PID:-}" ]; then
      kill "$SHEED_E2E_PID" >/dev/null 2>&1 || true
    fi
    if [ -n "${SHEED_E2E_DB:-}" ] && [ -n "${SHEED_E2E_SERVER:-}" ]; then
      dropdb --if-exists --maintenance-db="$SHEED_E2E_SERVER" "$SHEED_E2E_DB" >/dev/null 2>&1 || true
    fi
    if [ -n "${SHEED_E2E_INSTANCE:-}" ]; then
      rm -rf "$SHEED_E2E_INSTANCE"
    fi
    rm -f "$ENV_FILE"
  fi
  echo "e2e panel stopped"
}

case "$COMMAND" in
  start) start ;;
  stop) stop ;;
  *) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
