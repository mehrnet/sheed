ALTER TABLE panel_users
    ADD COLUMN IF NOT EXISTS password_changed_at BIGINT;

UPDATE panel_users
SET password_changed_at = created_at
WHERE password_changed_at IS NULL;
