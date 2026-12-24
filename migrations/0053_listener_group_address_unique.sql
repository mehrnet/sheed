-- Listener group addresses were allocated by separate pool queries before the
-- per-node allocation transaction was introduced. Keep one deterministic row
-- for any legacy duplicate subnet, then prevent future duplicates.
DELETE FROM inbound_listener_groups older
USING inbound_listener_groups kept
WHERE older.node_id = kept.node_id
  AND older.address <> ''
  AND older.address = kept.address
  AND (older.inbound_id, older.outbound_id) > (kept.inbound_id, kept.outbound_id);

CREATE UNIQUE INDEX IF NOT EXISTS inbound_listener_groups_address
    ON inbound_listener_groups (node_id, address)
    WHERE address <> '';
