-- A public user can own several channel subscriptions (Eco, Pro, Max), each
-- with its own fwmark, routes, packages, and billing state. Existing
-- subscriptions start as their own user.

ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS user_id BIGINT;
UPDATE subscriptions SET user_id = id WHERE user_id IS NULL;
ALTER TABLE subscriptions ALTER COLUMN user_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS subscriptions_user
    ON subscriptions (user_id);
