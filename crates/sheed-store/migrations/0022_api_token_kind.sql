ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'api';

-- Browser logins were historically stored in api_tokens with the name
-- "login". Keep them usable as sessions but stop counting them as API
-- tokens in the account settings screen.
UPDATE api_tokens
SET kind = 'session'
WHERE name = 'login' AND kind = 'api';

CREATE INDEX IF NOT EXISTS api_tokens_user_kind
    ON api_tokens (user_id, kind);
