-- Software update settings, cached release metadata, update jobs, and node
-- reported software versions.

ALTER TABLE nodes ADD COLUMN IF NOT EXISTS software_version TEXT;
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS software_version_at BIGINT;

CREATE TABLE IF NOT EXISTS update_settings (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    mirror_url TEXT,
    latest_version TEXT,
    latest_tag TEXT,
    release_url TEXT,
    published_at TEXT,
    checked_at BIGINT,
    release_assets JSONB,
    updated_at BIGINT NOT NULL DEFAULT 0
);

INSERT INTO update_settings (singleton, updated_at)
VALUES (TRUE, 0)
ON CONFLICT (singleton) DO NOTHING;

CREATE TABLE IF NOT EXISTS update_jobs (
    id BIGSERIAL PRIMARY KEY,
    target TEXT NOT NULL CHECK (target IN ('panel', 'node')),
    node_id TEXT,
    from_version TEXT,
    target_version TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'queued',
            'preparing',
            'downloading',
            'verifying',
            'installing',
            'restarting',
            'completed',
            'failed'
        )
    ),
    progress INTEGER NOT NULL DEFAULT 0 CHECK (progress >= 0 AND progress <= 100),
    message TEXT,
    error TEXT,
    asset_name TEXT,
    source_url TEXT,
    bytes_total BIGINT,
    bytes_downloaded BIGINT NOT NULL DEFAULT 0,
    requested_by TEXT,
    request_id TEXT,
    created_at BIGINT NOT NULL,
    started_at BIGINT,
    finished_at BIGINT,
    updated_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS update_jobs_recent
    ON update_jobs (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS update_jobs_node
    ON update_jobs (node_id, created_at DESC, id DESC)
    WHERE node_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS update_jobs_one_active
    ON update_jobs (target, COALESCE(node_id, ''))
    WHERE status NOT IN ('completed', 'failed');
