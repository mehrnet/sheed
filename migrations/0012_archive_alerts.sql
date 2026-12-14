-- Archive lookup indexes and durable alert state.

CREATE INDEX IF NOT EXISTS journal_archive_actor
    ON journal_archive (actor, id DESC);
CREATE INDEX IF NOT EXISTS journal_archive_level
    ON journal_archive (level, id DESC);
CREATE INDEX IF NOT EXISTS journal_archive_request
    ON journal_archive (request_id)
    WHERE request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS journal_archive_source_id
    ON journal_archive (source_id)
    WHERE source_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS alert_state (
    rule TEXT PRIMARY KEY,
    last_fired_at BIGINT NOT NULL,
    status TEXT NOT NULL,
    acknowledged_at BIGINT,
    acknowledged_by TEXT
);
