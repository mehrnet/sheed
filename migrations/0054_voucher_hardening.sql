-- Voucher redemption history now stores only a SHA-256 digest of the voucher
-- token. Legacy rows keep their raw token until the panel's startup backfill
-- hashes and clears it; new rows never write the raw token.
ALTER TABLE redemptions ADD COLUMN IF NOT EXISTS token_hash BYTEA;
ALTER TABLE redemptions ALTER COLUMN token DROP NOT NULL;
ALTER TABLE redemptions DROP CONSTRAINT IF EXISTS redemptions_token_check;
ALTER TABLE redemptions DROP CONSTRAINT IF EXISTS redemptions_token_hash_length;
ALTER TABLE redemptions
    ADD CONSTRAINT redemptions_token_hash_length
    CHECK (token_hash IS NULL OR octet_length(token_hash) = 32);
ALTER TABLE redemptions DROP CONSTRAINT IF EXISTS redemptions_token_present;
ALTER TABLE redemptions
    ADD CONSTRAINT redemptions_token_present
    CHECK (token IS NOT NULL OR token_hash IS NOT NULL);

-- Shared, DB-backed voucher attempt limiter. Keys are SHA-256 hashed before
-- insertion so actor IPs and admin ids are not stored verbatim in this table.
CREATE TABLE IF NOT EXISTS voucher_rate_limits (
    scope TEXT NOT NULL,
    key_hash BYTEA NOT NULL CHECK (octet_length(key_hash) = 32),
    window_started_at BIGINT NOT NULL,
    failures INTEGER NOT NULL CHECK (failures >= 0),
    blocked_until BIGINT NOT NULL DEFAULT 0 CHECK (blocked_until >= 0),
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (scope, key_hash)
);

CREATE INDEX IF NOT EXISTS voucher_rate_limits_updated
    ON voucher_rate_limits (updated_at);
