#!/usr/bin/env bash
# Safely replace a sheed-node binary over SSH.
#
# The new binary must pass `check` against the existing node configuration
# before the running service is touched. The previous binary and config are
# restored automatically if the service fails to come back.
#
# Usage:
#   scripts/deploy-node.sh --host root@example --binary target/.../sheed-node
#
# Optional:
#   --config /srv/sheed/node       remote node directory
#   --unit sheed-node              systemd unit
#   --wait 60                      seconds to wait for a healthy start
#   --path-prefix DIR              prepend DIR to PATH for preflight/status
#
# Panel verification (optional):
#   SHEED_PANEL_URL=https://panel.example \
#   SHEED_API_TOKEN=... \
#   SHEED_NODE_ID=01... \
#   scripts/deploy-node.sh ...
#
# If all three panel variables are set, the script also waits for
# `policy_matches: true` before reporting success.
set -euo pipefail

HOST=""
BINARY=""
CONFIG="/srv/sheed/node"
UNIT="sheed-node"
WAIT_SECONDS=60
REMOTE_BIN="/usr/local/bin/sheed-node"
PATH_PREFIX=""

usage() {
  sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --host) HOST="${2:?--host needs a value}"; shift 2 ;;
    --binary) BINARY="${2:?--binary needs a value}"; shift 2 ;;
    --config) CONFIG="${2:?--config needs a value}"; shift 2 ;;
    --unit) UNIT="${2:?--unit needs a value}"; shift 2 ;;
    --wait) WAIT_SECONDS="${2:?--wait needs a value}"; shift 2 ;;
    --remote-bin) REMOTE_BIN="${2:?--remote-bin needs a value}"; shift 2 ;;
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
TMP="/tmp/sheed-node.deploy.$$"
REMOTE_STAGE="/tmp/sheed-node.stage.$$"

echo "==> copying $BINARY to $HOST:$REMOTE_STAGE"
scp -q "$BINARY" "$HOST:$REMOTE_STAGE"
trap 'ssh -o BatchMode=yes "$HOST" "rm -f \"$REMOTE_STAGE\"" >/dev/null 2>&1 || true' EXIT

echo "==> preflight against $CONFIG (no service changes)"
ssh -o BatchMode=yes "$HOST" "bash -s -- '$CONFIG' '$REMOTE_STAGE' '$UNIT' '$REMOTE_BIN' '$STAMP' '$WAIT_SECONDS' '$PATH_PREFIX'" <<'REMOTE'
set -euo pipefail
CONFIG=$1
STAGE=$2
UNIT=$3
REMOTE_BIN=$4
STAMP=$5
WAIT_SECONDS=$6
PATH_PREFIX=$7
if [ -n "$PATH_PREFIX" ]; then
  export PATH="$PATH_PREFIX:$PATH"
fi
CONFIG_FILE="$CONFIG/sheed-node.toml"
PREV_BIN="$REMOTE_BIN.prev-$STAMP"
PREV_CONFIG="$CONFIG_FILE.prev-$STAMP"
BACKED_UP=0

restore() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "!! deployment failed; restoring previous binary" >&2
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
  echo "missing node config: $CONFIG_FILE" >&2
  exit 1
fi
chmod 0755 "$STAGE"
"$STAGE" -C "$CONFIG" check
cp -p "$CONFIG_FILE" "$PREV_CONFIG"
cp -p "$REMOTE_BIN" "$PREV_BIN"
BACKED_UP=1

systemctl stop "$UNIT"
install -m 0755 "$STAGE" "$REMOTE_BIN"
systemctl start "$UNIT"

deadline=$((SECONDS + WAIT_SECONDS))
while [ "$SECONDS" -lt "$deadline" ]; do
  if systemctl is-active --quiet "$UNIT"; then
    if "$REMOTE_BIN" -C "$CONFIG" status 2>/dev/null | grep -q "state: running"; then
      break
    fi
  fi
  sleep 1
done
if ! systemctl is-active --quiet "$UNIT"; then
  echo "service $UNIT did not become active" >&2
  journalctl -u "$UNIT" -n 40 --no-pager >&2 || true
  exit 1
fi
if ! "$REMOTE_BIN" -C "$CONFIG" status 2>/dev/null | grep -q "state: running"; then
  echo "node status did not report a running process" >&2
  journalctl -u "$UNIT" -n 40 --no-pager >&2 || true
  exit 1
fi

rm -f "$PREV_BIN"
trap - EXIT
echo "==> service $UNIT is active"
REMOTE

if [ -n "${SHEED_PANEL_URL:-}" ] && [ -n "${SHEED_API_TOKEN:-}" ] && [ -n "${SHEED_NODE_ID:-}" ]; then
  echo "==> waiting for panel policy acknowledgement"
  deadline=$((SECONDS + WAIT_SECONDS))
  while [ "$SECONDS" -lt "$deadline" ]; do
    state="$(curl -fsS "$SHEED_PANEL_URL/api/v1/actions/nodes.list" \
      -H "Authorization: Bearer $SHEED_API_TOKEN" \
      -H "Content-Type: application/json" \
      -d '{}' | python3 -c '
import json, sys
node_id = sys.argv[1]
for node in json.load(sys.stdin).get("nodes", []):
    if node.get("node_id") == node_id:
        print("true" if node.get("policy_matches") else "false")
        break
else:
    print("missing")
' "$SHEED_NODE_ID")"
    if [ "$state" = "true" ]; then
      echo "==> node policy matches"
      exit 0
    fi
    sleep 2
  done
  echo "!! node did not acknowledge the expected policy within ${WAIT_SECONDS}s" >&2
  exit 1
fi
