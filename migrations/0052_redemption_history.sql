-- Stable keyset cursor for admin redemption history queries. The existing
-- (provider_id, order_id) primary key still enforces single-use claims.
ALTER TABLE redemptions ADD COLUMN IF NOT EXISTS id BIGSERIAL;
CREATE UNIQUE INDEX IF NOT EXISTS redemptions_id ON redemptions (id);
