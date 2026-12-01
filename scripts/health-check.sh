#!/usr/bin/env bash
# Local/external health check for a sheed deployment.
#
# Run from the panel host or a trusted external monitor. Exits non-zero and
# optionally POSTs a JSON webhook when a check fails.
set -euo pipefail

PANEL_URL="${SHEED_PANEL_URL:-http://127.0.0.1:54330}"
TOKEN_FILE="${SHEED_API_TOKEN_FILE:-/srv/sheed/panel/secrets/api.token}"
BACKUP_DIR="${SHEED_BACKUP_DIR:-/srv/sheed/panel/backups}"
TLS_CERT="${SHEED_TLS_CERT:-/etc/letsencrypt/live/padid-test.mehrnet.com/fullchain.pem}"
MAX_BACKUP_AGE="${SHEED_MAX_BACKUP_AGE_SECS:-172800}"
MAX_DISK_PERCENT="${SHEED_MAX_DISK_PERCENT:-90}"
MAX_BLACKHOLED="${SHEED_MAX_BLACKHOLED_ROUTES:-50}"
FAIL=0
DETAILS=()

fail() {
  FAIL=1
  DETAILS+=("$1")
  echo "FAIL: $1" >&2
}

pass() { echo "ok:   $1"; }

for endpoint in /healthz /readyz; do
  if curl -fsS --max-time 5 "$PANEL_URL$endpoint" >/dev/null 2>&1; then
    pass "$endpoint"
  else
    fail "$endpoint"
  fi
done

if [ -r "$TOKEN_FILE" ] && [ -s "$TOKEN_FILE" ]; then
  token="$(cat "$TOKEN_FILE")"
  if nodes="$(curl -fsS --max-time 10 "$PANEL_URL/api/v1/actions/nodes.list" \
      -H "Authorization: Bearer $token" \
      -H "Content-Type: application/json" -d '{}' 2>/dev/null)"; then
    if ! printf '%s' "$nodes" | python3 -c '
import json, sys
limit = int(sys.argv[1])
data = json.load(sys.stdin).get("nodes", [])
problems = []
for node in data:
    node_id = node.get("node_id")
    if not node.get("online"):
        problems.append(f"{node_id}: offline")
    if node.get("policy_matches") is not True:
        problems.append(f"{node_id}: policy mismatch")
    if node.get("last_error"):
        error = node.get("last_error") or ""
        problems.append("{}: {}".format(node_id, error[:120]))
    if (node.get("blackholed_routes") or 0) > limit:
        problems.append(f"{node_id}: too many blackholed routes")
if problems:
    print("; ".join(problems))
    sys.exit(1)
' "$MAX_BLACKHOLED" >/dev/null; then
      fail "node health"
    else
      pass "node health"
    fi
  else
    fail "nodes.list"
  fi
else
  echo "warn: no readable API token; skipping node health" >&2
fi

if [ -d "$BACKUP_DIR" ]; then
  newest="$(find "$BACKUP_DIR" -maxdepth 1 -type f \( -name 'sheed-*.dump' -o -name 'sheed-*.dump.gpg' \) -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -1 | cut -d' ' -f2-)"
  if [ -n "$newest" ]; then
    age=$(( $(date +%s) - $(stat -c %Y "$newest") ))
    if [ "$age" -gt "$MAX_BACKUP_AGE" ]; then
      fail "last backup is ${age}s old"
    else
      pass "backup age ${age}s"
    fi
  else
    fail "no backup files in $BACKUP_DIR"
  fi
else
  fail "backup directory missing: $BACKUP_DIR"
fi

if [ -r "$TLS_CERT" ]; then
  if openssl x509 -checkend $((30 * 86400)) -noout -in "$TLS_CERT" >/dev/null 2>&1; then
    pass "TLS certificate valid for 30 days"
  else
    fail "TLS certificate expires within 30 days"
  fi
else
  echo "warn: TLS certificate not readable: $TLS_CERT" >&2
fi

while read -r percent mount; do
  percent="${percent%\%}"
  if [ "${percent:-0}" -gt "$MAX_DISK_PERCENT" ]; then
    fail "disk $mount is ${percent}% full"
  else
    pass "disk $mount ${percent}%"
  fi
done < <(df -P / /srv 2>/dev/null | awk 'NR>1 {print $5, $6}' | sort -u)

if [ -n "${SHEED_HEALTH_WEBHOOK:-}" ] && [ "$FAIL" -ne 0 ]; then
  payload="$(python3 -c 'import json,sys; print(json.dumps({"service":"sheed","status":"failed","details":sys.argv[1:]}))' "${DETAILS[@]}")"
  curl -fsS --max-time 5 -H 'Content-Type: application/json' -d "$payload" "$SHEED_HEALTH_WEBHOOK" >/dev/null || true
fi

[ "$FAIL" -eq 0 ]
