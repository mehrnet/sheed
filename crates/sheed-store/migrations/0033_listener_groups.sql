-- Shared-port egress groups.
--
-- One listener per protocol per egress group. The group key is
-- (node, inbound, outbound). The panel owns the port and, for tunnel
-- protocols, the per-group subnet so client links and node listeners agree.

CREATE SEQUENCE IF NOT EXISTS listener_port_seq AS BIGINT START WITH 20000;

CREATE TABLE IF NOT EXISTS inbound_listener_groups (
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    outbound_id TEXT NOT NULL REFERENCES outbounds(id) ON DELETE CASCADE,
    port INTEGER NOT NULL,
    -- Server address for tunnel protocols (WireGuard/OpenVPN); empty for
    -- process-global protocols (Shadowsocks/Hysteria 2).
    address TEXT NOT NULL DEFAULT '',
    created_at BIGINT NOT NULL,
    PRIMARY KEY (node_id, inbound_id, outbound_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS inbound_listener_groups_port
    ON inbound_listener_groups (node_id, port);

CREATE INDEX IF NOT EXISTS inbound_listener_groups_inbound
    ON inbound_listener_groups (inbound_id);

CREATE INDEX IF NOT EXISTS inbound_listener_groups_outbound
    ON inbound_listener_groups (outbound_id);
