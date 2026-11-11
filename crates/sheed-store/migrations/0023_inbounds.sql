-- Panel-owned data-plane inbounds and per-subscription credentials.
--
-- An inbound is a protocol/listen definition (WireGuard, VLESS, OpenVPN, ...)
-- assigned to nodes. User credentials are stored per inbound/subscription and
-- are pushed to the assigned nodes as JSON documents. The panel is the only
-- authority; nodes render and apply the desired state.

CREATE TABLE IF NOT EXISTS inbounds (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    settings JSONB NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    generation BIGINT NOT NULL DEFAULT 1,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS inbounds_protocol ON inbounds (protocol);

CREATE TABLE IF NOT EXISTS inbound_nodes (
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    PRIMARY KEY (inbound_id, node_id)
);

CREATE INDEX IF NOT EXISTS inbound_nodes_node ON inbound_nodes (node_id);

CREATE TABLE IF NOT EXISTS inbound_users (
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    credentials JSONB NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (inbound_id, subscription_id)
);

CREATE INDEX IF NOT EXISTS inbound_users_subscription
    ON inbound_users (subscription_id);
