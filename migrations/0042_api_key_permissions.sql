-- API keys can inherit their owning admin's permissions or carry a
-- restricted permission set. NULL means inherit.
ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';

ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS permissions JSONB;

ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS updated_at BIGINT NOT NULL DEFAULT 0;

COMMENT ON COLUMN api_tokens.permissions IS
    'JSON array of permission scopes for an API key; NULL inherits the owning admin.';

CREATE INDEX IF NOT EXISTS api_tokens_user_created
    ON api_tokens (user_id, created_at DESC);
