-- Provisioning templates store byte quotas and relative validity policies;
-- the resulting subscription quota stores an absolute expiry timestamp.
-- quota_bytes: NULL = access-only (no quota), 0 = unlimited data, >0 = bytes.
-- validity_seconds: NULL = never expires, >0 = seconds from application.

ALTER TABLE provisioning_templates
    ADD COLUMN quota_bytes BIGINT,
    ADD COLUMN validity_seconds BIGINT;

UPDATE provisioning_templates
SET quota_bytes = CASE
        WHEN quota_gb > 0 THEN quota_gb * 1073741824
        ELSE NULL
    END,
    validity_seconds = CASE
        WHEN quota_gb > 0 AND duration_h = 0 THEN 720::bigint * 3600
        WHEN quota_gb > 0 THEN duration_h::bigint * 3600
        ELSE NULL
    END;

ALTER TABLE provisioning_templates DROP COLUMN quota_gb;
ALTER TABLE provisioning_templates DROP COLUMN duration_h;
