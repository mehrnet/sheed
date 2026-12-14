-- Observability hardening for the unified journal.
--
-- Adds request/actor attribution, outcome fields, and a tamper-evident hash
-- chain. Existing rows keep NULL hashes and are treated as a legacy prefix by
-- the verifier.

ALTER TABLE journal ADD COLUMN IF NOT EXISTS request_id TEXT;
ALTER TABLE journal ADD COLUMN IF NOT EXISTS actor_ip TEXT;
ALTER TABLE journal ADD COLUMN IF NOT EXISTS user_agent TEXT;
ALTER TABLE journal ADD COLUMN IF NOT EXISTS auth_method TEXT;
ALTER TABLE journal ADD COLUMN IF NOT EXISTS status TEXT;
ALTER TABLE journal ADD COLUMN IF NOT EXISTS duration_ms BIGINT;
ALTER TABLE journal ADD COLUMN IF NOT EXISTS error_code TEXT;
ALTER TABLE journal ADD COLUMN IF NOT EXISTS prev_hash TEXT;
ALTER TABLE journal ADD COLUMN IF NOT EXISTS entry_hash TEXT;

ALTER TABLE jobs ADD COLUMN IF NOT EXISTS request_id TEXT;

CREATE INDEX IF NOT EXISTS journal_level_id ON journal (level, id DESC);
CREATE INDEX IF NOT EXISTS journal_actor_id ON journal (actor, id DESC);
CREATE INDEX IF NOT EXISTS journal_created_at ON journal (created_at DESC);
CREATE INDEX IF NOT EXISTS journal_request_id ON journal (request_id) WHERE request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS journal_entry_hash ON journal (entry_hash) WHERE entry_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS jobs_request_id ON jobs (request_id) WHERE request_id IS NOT NULL;

-- Journal rows are append-only. Deletes are only allowed for the retention
-- worker, which sets `sheed.journal_maintenance` on its transaction.
CREATE OR REPLACE FUNCTION sheed_journal_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE'
       AND current_setting('sheed.journal_maintenance', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'journal is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS sheed_journal_guard ON journal;
CREATE TRIGGER sheed_journal_guard
    BEFORE UPDATE OR DELETE ON journal
    FOR EACH ROW EXECUTE FUNCTION sheed_journal_guard();

-- Retention keeps an immutable copy of pruned rows so audit history can still
-- be exported after the hot table is trimmed.
CREATE TABLE IF NOT EXISTS journal_archive (
    id BIGINT NOT NULL,
    source TEXT NOT NULL,
    source_id TEXT,
    level TEXT NOT NULL,
    message TEXT NOT NULL,
    context JSONB,
    actor TEXT,
    request_id TEXT,
    actor_ip TEXT,
    user_agent TEXT,
    auth_method TEXT,
    status TEXT,
    duration_ms BIGINT,
    error_code TEXT,
    prev_hash TEXT,
    entry_hash TEXT,
    created_at BIGINT NOT NULL,
    archived_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS journal_archive_created_at ON journal_archive (created_at DESC);
CREATE INDEX IF NOT EXISTS journal_archive_source ON journal_archive (source, id DESC);
