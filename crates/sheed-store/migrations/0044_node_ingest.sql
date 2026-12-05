-- Durable staging for node diagnostics and (later) metrics.
--
-- The control actor acknowledges a batch only after it is committed here. A
-- background processor drains the queue into the journal/rollups at a bounded
-- rate, so a reconnect storm cannot block control traffic or the data plane.
CREATE TABLE IF NOT EXISTS node_ingest (
    id           BIGSERIAL PRIMARY KEY,
    node_id      TEXT NOT NULL,
    boot_id      TEXT NOT NULL DEFAULT '',
    first_seq    BIGINT NOT NULL DEFAULT 0,
    last_seq     BIGINT NOT NULL DEFAULT 0,
    kind         TEXT NOT NULL,
    payload      BYTEA NOT NULL,
    records      INTEGER NOT NULL,
    received_at  BIGINT NOT NULL,
    processed_at BIGINT
);

CREATE UNIQUE INDEX IF NOT EXISTS node_ingest_dedup
    ON node_ingest (node_id, boot_id, first_seq)
    WHERE boot_id <> '';

CREATE INDEX IF NOT EXISTS node_ingest_pending
    ON node_ingest (processed_at, id)
    WHERE processed_at IS NULL;

CREATE INDEX IF NOT EXISTS node_ingest_node_pending
    ON node_ingest (node_id, processed_at, id)
    WHERE processed_at IS NULL;
