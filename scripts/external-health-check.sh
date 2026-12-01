#!/usr/bin/env bash
# Off-box probe for the public sheed panel.
#
# Install this on a host that is independent of the panel. It checks the public
# HTTPS endpoints, certificate lifetime, and optional control-port reachability.
# Set SHEED_HEALTH_WEBHOOK to POST failures to an external alerting service.
set -euo pipefail

PUBLIC_URL="${SHEED_PUBLIC_URL:-https://padid-test.mehrnet.com}"
CONTROL_HOST="${SHEED_CONTROL_HOST:-}"
CONTROL_PORT="${SHEED_CONTROL_PORT:-54331}"
MAX_CERT_DAYS="${SHEED_MIN_CERT_DAYS:-14}"
FAIL=0
DETAILS=()

fail() {
  FAIL=1
  DETAILS+=("$1")
  echo "FAIL: $1" >&2
}

pass() { echo "ok:   $1"; }

hostport="${PUBLIC_URL#*://}"
hostport="${hostport%%/*}"
host="${hostport%%:*}"
port="${hostport##*:}"
if [ "$port" = "$host" ]; then
  port=443
fi

for endpoint in /healthz /readyz /; do
  if curl -fsS --max-time 10 "$PUBLIC_URL$endpoint" >/dev/null 2>&1; then
    pass "$endpoint"
  else
    fail "$endpoint"
  fi
done

if end_date="$(timeout 15 openssl s_client -connect "$host:$port" -servername "$host" </dev/null 2>/dev/null \
    | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)"; then
  if end_epoch="$(date -d "$end_date" +%s 2>/dev/null)"; then
    remaining=$(( (end_epoch - $(date +%s)) / 86400 ))
    if [ "$remaining" -lt "$MAX_CERT_DAYS" ]; then
      fail "certificate expires in ${remaining} days"
    else
      pass "certificate expires in ${remaining} days"
    fi
  else
    fail "could not parse certificate expiry"
  fi
else
  fail "TLS handshake"
fi

if [ -n "$CONTROL_HOST" ]; then
  if timeout 5 bash -c "</dev/tcp/$CONTROL_HOST/$CONTROL_PORT" 2>/dev/null; then
    pass "control port reachable"
  else
    fail "control port unreachable"
  fi
fi

if [ -n "${SHEED_HEALTH_WEBHOOK:-}" ] && [ "$FAIL" -ne 0 ]; then
  payload="$(python3 -c 'import json,sys; print(json.dumps({"service":"sheed-external","status":"failed","details":sys.argv[1:]}))' "${DETAILS[@]}")"
  curl -fsS --max-time 10 -H 'Content-Type: application/json' -d "$payload" "$SHEED_HEALTH_WEBHOOK" >/dev/null || true
fi

[ "$FAIL" -eq 0 ]
