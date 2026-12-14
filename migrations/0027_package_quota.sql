-- Defaults a package carries when it is granted to a subscription.
--
-- `quota_gb = 0` means the package is access-only (no data allowance).
-- `duration_h = 0` and `device_limit = 0` mean "no default" / unlimited.
-- These are catalog defaults; enforcement is per package instance.

ALTER TABLE packages ADD COLUMN IF NOT EXISTS quota_gb BIGINT NOT NULL DEFAULT 0;
ALTER TABLE packages ADD COLUMN IF NOT EXISTS duration_h INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packages ADD COLUMN IF NOT EXISTS device_limit INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packages ADD COLUMN IF NOT EXISTS burnable BOOLEAN NOT NULL DEFAULT FALSE;
