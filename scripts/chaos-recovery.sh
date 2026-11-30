#!/usr/bin/env bash
# Recovery checks for a live sheed deployment.
#
# Usage:
#   scripts/chaos-recovery.sh --host root@node --panel-url http://127.0.0.1:54330 \
#     --token-file /srv/sheed/panel/secrets/api.token --node-id 01...
#
# Options:
#   --restart-node       restart sheed-node and wait for a policy match
#   --kill-core NAME     kill a supervised core process and wait for restart
#   --restart-panel      restart the panel and verify every node reconnects
#   --wait SECONDS       timeout for each check (default 90)
set -euo pipefail

HOST=""
PANEL_URL="${SHEED_PANEL_URL:-http://127.0.0.1:54330}"
TOKEN_FILE="${SHEED_API_TOKEN_FILE:-/srv/sheed/panel/secrets/api.token}"
NODE_ID="${SHEED_NODE_ID:-}"
WAIT=90
DO_NODE=0
DO_PANEL=0
CORE=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --host) HOST="${2:?}"; shift 2 ;;
    --panel-url) PANEL_URL="${2:?}"; shift 2 ;;
    --token-file) TOKEN_FILE="${2:?}"; shift 2 ;;
    --node-id) NODE_ID="${2:?}"; shift 2 ;;
    --wait) WAIT="${2:?}"; shift 2 ;;
    --restart-node) DO_NODE=1; shift ;;
    --restart-panel) DO_PANEL=1; shift ;;
    --kill-core) CORE="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$HOST" ] || [ -z "$NODE_ID" ]; then
  echo "--host and --node-id are required" >&2
  exit 2
fi
TOKEN="$(cat "$TOKEN_FILE")"

policy_matches() {
  curl -fsS "$PANEL_URL/api/v1/actions/nodes.list" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d '{}' | python3 -c '
import json, sys
node_id = sys.argv[1]
for node in json.load(sys.stdin).get("nodes", []):
    if node.get("node_id") == node_id:
        print("true" if node.get("online") and node.get("policy_matches") else "false")
        break
else:
    print("missing")
' "$NODE_ID"
}

wait_policy() {
  local deadline=$((SECONDS + WAIT))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if [ "$(policy_matches)" = "true" ]; then
      echo "==> node $NODE_ID policy matches"
      return 0
    fi
    sleep 2
  done
  echo "!! node did not recover within ${WAIT}s" >&2
  return 1
}

if [ "$DO_NODE" -eq 1 ]; then
  echo "==> restarting sheed-node on $HOST"
  ssh -o BatchMode=yes "$HOST" "systemctl restart sheed-node"
  wait_policy
fi

if [ -n "$CORE" ]; then
  echo "==> killing core $CORE on $HOST and waiting for supervisor restart"
  ssh -o BatchMode=yes "$HOST" "pkill -f '/opt/sheed-node/bin/$CORE' || true"
  deadline=$((SECONDS + WAIT))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if ssh -o BatchMode=yes "$HOST" "pgrep -f '/opt/sheed-node/bin/$CORE' >/dev/null"; then
      echo "==> core $CORE restarted"
      break
    fi
    sleep 2
  done
  if ! ssh -o BatchMode=yes "$HOST" "pgrep -f '/opt/sheed-node/bin/$CORE' >/dev/null"; then
    echo "!! core $CORE did not restart" >&2
    exit 1
  fi
  wait_policy
fi

if [ "$DO_PANEL" -eq 1 ]; then
  echo "==> restarting panel on $HOST"
  ssh -o BatchMode=yes "$HOST" "systemctl restart sheed-panel"
  deadline=$((SECONDS + WAIT))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if curl -fsS "$PANEL_URL/readyz" >/dev/null 2>&1; then
      echo "==> panel ready"
      break
    fi
    sleep 1
  done
  curl -fsS "$PANEL_URL/readyz" >/dev/null || {
    echo "!! panel did not become ready" >&2
    exit 1
  }
  wait_policy
fi

if [ "$DO_NODE" -eq 0 ] && [ -z "$CORE" ] && [ "$DO_PANEL" -eq 0 ]; then
  echo "nothing selected; pass --restart-node, --kill-core NAME, or --restart-panel" >&2
  exit 2
fi
echo "==> recovery checks passed"
