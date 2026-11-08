ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS name TEXT;

CREATE INDEX IF NOT EXISTS subscriptions_name
    ON subscriptions (lower(name))
    WHERE name IS NOT NULL;
