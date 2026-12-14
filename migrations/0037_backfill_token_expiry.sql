-- Enforce expiry on tokens created before the expiry column existed.
UPDATE api_tokens
SET expires_at = created_at + 90 * 24 * 3600
WHERE kind = 'api' AND expires_at IS NULL;

UPDATE api_tokens
SET expires_at = created_at + 30 * 24 * 3600
WHERE kind = 'session' AND expires_at IS NULL;
