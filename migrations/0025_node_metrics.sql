-- Node metric rollups uploaded by nodes after a reconnect.
--
-- Samples are cumulative counters keyed by boot id and minute. The primary key
-- makes uploads idempotent: replaying a batch cannot double count.

CREATE TABLE IF NOT EXISTS node_metrics_1m (
    node_id TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    minute BIGINT NOT NULL,
    scope TEXT NOT NULL,
    key TEXT NOT NULL,
    metric TEXT NOT NULL,
    value BIGINT NOT NULL,
    received_at BIGINT NOT NULL,
    PRIMARY KEY (node_id, boot_id, minute, scope, key, metric)
);

CREATE INDEX IF NOT EXISTS node_metrics_1m_node_minute
    ON node_metrics_1m (node_id, minute);

CREATE INDEX IF NOT EXISTS node_metrics_1m_minute
    ON node_metrics_1m (minute);

CREATE TABLE IF NOT EXISTS node_metrics_5m (
    node_id TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    bucket BIGINT NOT NULL,
    scope TEXT NOT NULL,
    key TEXT NOT NULL,
    metric TEXT NOT NULL,
    value BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (node_id, boot_id, bucket, scope, key, metric)
);

CREATE INDEX IF NOT EXISTS node_metrics_5m_node_bucket
    ON node_metrics_5m (node_id, bucket);

CREATE TABLE IF NOT EXISTS node_metrics_1h (
    node_id TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    bucket BIGINT NOT NULL,
    scope TEXT NOT NULL,
    key TEXT NOT NULL,
    metric TEXT NOT NULL,
    value BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (node_id, boot_id, bucket, scope, key, metric)
);

CREATE INDEX IF NOT EXISTS node_metrics_1h_node_bucket
    ON node_metrics_1h (node_id, bucket);
