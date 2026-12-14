-- Client attribution for requests, jobs, and the journal.
--
-- `request_contexts` is the central lookup used by the control actor when it
-- journals dispatches caused by an earlier HTTP request. Jobs carry their own
-- copy so job logs remain attributable after the request context is pruned.

ALTER TABLE journal ADD COLUMN IF NOT EXISTS client_type TEXT;
ALTER TABLE journal ADD COLUMN IF NOT EXISTS client_version TEXT;
ALTER TABLE journal_archive ADD COLUMN IF NOT EXISTS client_type TEXT;
ALTER TABLE journal_archive ADD COLUMN IF NOT EXISTS client_version TEXT;

ALTER TABLE jobs ADD COLUMN IF NOT EXISTS actor_ip TEXT;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS user_agent TEXT;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS client_type TEXT;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS client_version TEXT;

CREATE TABLE IF NOT EXISTS request_contexts (
    request_id TEXT PRIMARY KEY,
    actor TEXT,
    actor_ip TEXT,
    user_agent TEXT,
    client_type TEXT,
    client_version TEXT,
    created_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS request_contexts_created
    ON request_contexts (created_at DESC);
