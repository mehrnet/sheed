ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS expires_at BIGINT;

COMMENT ON COLUMN api_tokens.expires_at IS
    'Unix seconds after which the token is rejected; NULL means no expiry.';
