-- Own-vs-all data scopes and subscription ownership.
ALTER TABLE panel_users
    ADD COLUMN IF NOT EXISTS own_permissions JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS own_permissions JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE subscriptions
    ADD COLUMN IF NOT EXISTS managed_by BIGINT REFERENCES panel_users(id) ON DELETE SET NULL;

-- Existing subscriptions belong to the owner. New subscriptions are assigned to
-- the admin that creates them.
UPDATE subscriptions
SET managed_by = (
    SELECT id FROM panel_users WHERE role = 'owner' ORDER BY id LIMIT 1
)
WHERE managed_by IS NULL;

CREATE INDEX IF NOT EXISTS subscriptions_managed_by
    ON subscriptions (managed_by, id);
