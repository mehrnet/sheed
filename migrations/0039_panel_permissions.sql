ALTER TABLE panel_users
    ADD COLUMN IF NOT EXISTS permissions JSONB NOT NULL DEFAULT '[]'::jsonb;

UPDATE panel_users
SET permissions = '["*"]'::jsonb
WHERE role = 'owner' AND permissions = '[]'::jsonb;

UPDATE panel_users
SET permissions = '["subscriptions.read","subscriptions.write","vouchers.write","nodes.read","nodes.write","system.read","audit.read"]'::jsonb
WHERE role = 'admin' AND permissions = '[]'::jsonb;

UPDATE panel_users
SET permissions = '["subscriptions.read","nodes.read","system.read","audit.read"]'::jsonb
WHERE role = 'viewer' AND permissions = '[]'::jsonb;

UPDATE panel_users
SET role = 'member'
WHERE role NOT IN ('owner', 'member');
