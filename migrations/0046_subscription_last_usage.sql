-- Last time a subscription actually transferred billable bytes, as reported by
-- a node. Null means the subscription has not reported usage since the field
-- was introduced.
ALTER TABLE subscriptions
    ADD COLUMN IF NOT EXISTS last_usage_at BIGINT;

CREATE INDEX IF NOT EXISTS subscriptions_last_usage
    ON subscriptions (last_usage_at DESC NULLS LAST);
