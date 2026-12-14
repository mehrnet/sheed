-- Subscriptions now own one Access Group and one public subscription token.
-- Packages stay temporarily as issuance records and keep the same identity.

ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS access_group_id TEXT;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS subscription_token TEXT;

UPDATE subscriptions s
SET access_group_id = chosen.access_group_id,
    subscription_token = chosen.token
FROM (
    SELECT DISTINCT ON (p.subscription_id)
        p.subscription_id,
        p.access_group_id,
        p.token
    FROM packages p
    WHERE NOT p.revoked
      AND p.access_group_id IS NOT NULL
    ORDER BY p.subscription_id, p.created_at, p.package_id
) chosen
WHERE s.id = chosen.subscription_id
  AND s.access_group_id IS NULL;

ALTER TABLE subscriptions
    ADD CONSTRAINT subscriptions_access_group_fkey
    FOREIGN KEY (access_group_id) REFERENCES access_groups(access_group_id) ON DELETE RESTRICT;

CREATE INDEX IF NOT EXISTS subscriptions_access_group
    ON subscriptions (access_group_id);

CREATE UNIQUE INDEX IF NOT EXISTS subscriptions_subscription_token_key
    ON subscriptions (subscription_token)
    WHERE subscription_token IS NOT NULL;
