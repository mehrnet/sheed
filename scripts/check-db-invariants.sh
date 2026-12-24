#!/usr/bin/env bash
# Check database invariants that must hold before/after a deployment.
#
# Usage:
#   DATABASE_URL=postgres://... scripts/check-db-invariants.sh
set -euo pipefail

: "${DATABASE_URL:?set DATABASE_URL to the panel database}"
command -v psql >/dev/null 2>&1 || {
  echo "missing required tool: psql" >&2
  exit 2
}

FAIL=0
check() {
  local label="$1"
  local sql="$2"
  local value
  value="$(psql "$DATABASE_URL" -Atqc "$sql")"
  if [ "$value" != "0" ] && [ -n "$value" ]; then
    echo "FAIL: $label = $value" >&2
    FAIL=1
  else
    echo "ok:   $label"
  fi
}

check "panel accounts with invalid roles" \
  "SELECT count(*) FROM panel_users WHERE role NOT IN ('owner', 'admin')"

check "subscriptions with a missing managing admin" \
  "SELECT count(*) FROM subscriptions s LEFT JOIN panel_users u ON u.id = s.managed_by WHERE s.managed_by IS NOT NULL AND u.id IS NULL"

check "duplicate route fwmarks" \
  "SELECT count(*) FROM (SELECT fwmark FROM subscription_routes GROUP BY fwmark HAVING count(*) > 1) AS duplicates"

check "duplicate subscription tokens" \
  "SELECT count(*) FROM (SELECT subscription_token FROM subscriptions WHERE subscription_token IS NOT NULL GROUP BY subscription_token HAVING count(*) > 1) AS duplicates"

check "assignments without a subscription or node" \
  "SELECT count(*) FROM assignments a LEFT JOIN subscriptions s ON s.id = a.subscription_id LEFT JOIN nodes n ON n.id = a.node_id WHERE s.id IS NULL OR n.id IS NULL"

check "inbound users without an inbound or subscription" \
  "SELECT count(*) FROM inbound_users iu LEFT JOIN inbounds i ON i.id = iu.inbound_id LEFT JOIN subscriptions s ON s.id = iu.subscription_id WHERE i.id IS NULL OR s.id IS NULL"

check "duplicate listener ports on one node" \
  "SELECT count(*) FROM (SELECT node_id, port FROM inbound_listener_groups GROUP BY node_id, port HAVING count(*) > 1) AS duplicates"

check "listener groups whose outbound is not assigned to the node" \
  "SELECT count(*) FROM inbound_listener_groups g LEFT JOIN outbound_nodes o ON o.outbound_id = g.outbound_id AND o.node_id = g.node_id WHERE o.outbound_id IS NULL"

check "duplicate non-empty listener addresses on one node" \
  "SELECT count(*) FROM (SELECT node_id, address FROM inbound_listener_groups WHERE address <> '' GROUP BY node_id, address HAVING count(*) > 1) AS duplicates"

check "subscriptions with suspiciously short public tokens" \
  "SELECT count(*) FROM subscriptions WHERE subscription_token IS NOT NULL AND length(subscription_token) < 32"

check "routes whose outbound does not exist" \
  "SELECT count(*) FROM subscription_routes r LEFT JOIN outbounds o ON o.id = r.outbound_id WHERE o.id IS NULL"

check "provisioned inbound users outside their access group" \
  "SELECT count(*) FROM inbound_users iu JOIN subscriptions s ON s.id = iu.subscription_id WHERE iu.provisioned_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM access_group_inbounds agi WHERE agi.access_group_id = s.access_group_id AND agi.inbound_id = iu.inbound_id)"

check "subscription routes whose inbound is outside their access group" \
  "SELECT count(*) FROM subscription_routes r JOIN subscriptions s ON s.id = r.subscription_id WHERE s.access_group_id IS NOT NULL AND r.inbound_id <> '' AND NOT EXISTS (SELECT 1 FROM access_group_inbounds agi WHERE agi.access_group_id = s.access_group_id AND agi.inbound_id = r.inbound_id)"

check "subscription routes whose outbound is outside their access group" \
  "SELECT count(*) FROM subscription_routes r JOIN subscriptions s ON s.id = r.subscription_id WHERE s.access_group_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM access_group_outbounds ago WHERE ago.access_group_id = s.access_group_id AND ago.outbound_id = r.outbound_id)"

check "inbound node links without an inbound or node" \
  "SELECT count(*) FROM inbound_nodes i LEFT JOIN inbounds b ON b.id = i.inbound_id LEFT JOIN nodes n ON n.id = i.node_id WHERE b.id IS NULL OR n.id IS NULL"

check "outbound node links without an outbound or node" \
  "SELECT count(*) FROM outbound_nodes o LEFT JOIN outbounds b ON b.id = o.outbound_id LEFT JOIN nodes n ON n.id = o.node_id WHERE b.id IS NULL OR n.id IS NULL"

check "listener groups whose inbound is not assigned to the node" \
  "SELECT count(*) FROM inbound_listener_groups g LEFT JOIN inbound_nodes i ON i.node_id = g.node_id AND i.inbound_id = g.inbound_id WHERE i.inbound_id IS NULL"

if [ "$FAIL" -ne 0 ]; then
  echo "database invariants failed" >&2
  exit 1
fi
echo "database invariants passed"
