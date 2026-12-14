#!/usr/bin/env bash
# Safely replace the sheed panel binary over SSH.
#
# A database backup is requested through the running panel before the service
# is stopped. The new binary must answer /readyz before it is accepted; on any
# failure the previous binary/config are restored.
#
# Usage:
#   scripts/deploy-panel.sh \
#     --host root@panel.example \
#     --binary target/x86_64-unknown-linux-musl/release/sheed-panel \
#     --instance /srv/sheed/panel \
#     --panel-url http://127.0.0.1:54330 \
#     --token-file /srv/sheed/panel/secrets/api.token
set -euo pipefail

HOST=""
BINARY=""
INSTANCE="/srv/sheed/panel"
PANEL_URL="http://127.0.0.1:54330"
TOKEN_FILE="/srv/sheed/panel/secrets/api.token"
UNIT="sheed-panel"
REMOTE_BIN="/usr/local/bin/sheed-panel"
WAIT_SECONDS=60

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --host) HOST="${2:?--host needs a value}"; shift 2 ;;
    --binary) BINARY="${2:?--binary needs a value}"; shift 2 ;;
    --instance) INSTANCE="${2:?--instance needs a value}"; shift 2 ;;
    --panel-url) PANEL_URL="${2:?--panel-url needs a value}"; shift 2 ;;
    --token-file) TOKEN_FILE="${2:?--token-file needs a value}"; shift 2 ;;
    --unit) UNIT="${2:?--unit needs a value}"; shift 2 ;;
    --remote-bin) REMOTE_BIN="${2:?--remote-bin needs a value}"; shift 2 ;;
    --wait) WAIT_SECONDS="${2:?--wait needs a value}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$HOST" ] || [ -z "$BINARY" ]; then
  usage >&2
  exit 2
fi
if [ ! -f "$BINARY" ]; then
  echo "binary not found: $BINARY" >&2
  exit 2
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REMOTE_STAGE="/tmp/sheed.stage.$$"
echo "==> copying $BINARY to $HOST:$REMOTE_STAGE"
scp -q "$BINARY" "$HOST:$REMOTE_STAGE"
trap 'ssh -o BatchMode=yes "$HOST" "rm -f \"$REMOTE_STAGE\"" >/dev/null 2>&1 || true' EXIT

ssh -o BatchMode=yes "$HOST" "bash -s -- '$INSTANCE' '$REMOTE_STAGE' '$UNIT' '$REMOTE_BIN' '$PANEL_URL' '$TOKEN_FILE' '$STAMP' '$WAIT_SECONDS'" <<'REMOTE'
set -euo pipefail
INSTANCE=$1
STAGE=$2
UNIT=$3
REMOTE_BIN=$4
PANEL_URL=$5
TOKEN_FILE=$6
STAMP=$7
WAIT_SECONDS=$8
CONFIG_FILE="$INSTANCE/sheed.toml"
PREV_BIN="$REMOTE_BIN.prev-$STAMP"
PREV_CONFIG="$CONFIG_FILE.prev-$STAMP"

restore() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "!! deployment failed; restoring previous panel binary" >&2
    systemctl stop "$UNIT" >/dev/null 2>&1 || true
    if [ -f "$PREV_BIN" ]; then
      cp -p "$PREV_BIN" "$REMOTE_BIN" || true
    fi
    if [ -f "$PREV_CONFIG" ]; then
      cp -p "$PREV_CONFIG" "$CONFIG_FILE" || true
    fi
    systemctl start "$UNIT" >/dev/null 2>&1 || true
  fi
  rm -f "$STAGE"
  exit "$status"
}
trap restore EXIT

if [ ! -f "$CONFIG_FILE" ]; then
  echo "missing panel config: $CONFIG_FILE" >&2
  exit 1
fi
chmod 0755 "$STAGE"

if [ -r "$TOKEN_FILE" ] && [ -s "$TOKEN_FILE" ]; then
  token="$(cat "$TOKEN_FILE")"
  echo "==> requesting pre-deploy database backup"
  curl -fsS "$PANEL_URL/api/v1/actions/system.backup" \
    -H "Authorization: Bearer $token" \
    -H "Content-Type: application/json" \
    -d "{\"label\":\"pre-deploy-$STAMP\"}" >/dev/null
else
  echo "!! no readable panel API token at $TOKEN_FILE; refusing to deploy without a backup" >&2
  exit 1
fi

cp -p "$CONFIG_FILE" "$PREV_CONFIG"
cp -p "$REMOTE_BIN" "$PREV_BIN"
systemctl stop "$UNIT"
install -m 0755 "$STAGE" "$REMOTE_BIN"
systemctl start "$UNIT"

deadline=$((SECONDS + WAIT_SECONDS))
while [ "$SECONDS" -lt "$deadline" ]; do
  if systemctl is-active --quiet "$UNIT" && curl -fsS "$PANEL_URL/readyz" >/dev/null 2>&1; then
    rm -f "$PREV_BIN"
    trap - EXIT
    echo "==> panel is ready"
    exit 0
  fi
  sleep 1
done

echo "panel did not become ready within ${WAIT_SECONDS}s" >&2
journalctl -u "$UNIT" -n 60 --no-pager >&2 || true
exit 1
REMOTE
