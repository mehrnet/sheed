CREATE TABLE IF NOT EXISTS idempotency_keys (
    key TEXT PRIMARY KEY,
    action_id TEXT NOT NULL,
    actor TEXT,
    request_id TEXT,
    status TEXT NOT NULL,
    response_status INTEGER,
    response_body JSONB,
    error_code TEXT,
    error_message TEXT,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idempotency_created
    ON idempotency_keys (created_at);
