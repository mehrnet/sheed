-- Frozen Marzban API v0.8.4 compatibility facade mapping.
-- A Marzban username maps one-to-one to a fixed-billing sheed subscription.
CREATE TABLE IF NOT EXISTS marzban_users (
    username TEXT PRIMARY KEY CHECK (length(username) BETWEEN 3 AND 32),
    subscription_id BIGINT NOT NULL UNIQUE REFERENCES subscriptions(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'disabled', 'on_hold')),
    data_limit_reset_strategy TEXT NOT NULL DEFAULT 'no_reset'
        CHECK (data_limit_reset_strategy IN ('no_reset', 'day', 'week', 'month', 'year')),
    note TEXT,
    proxies JSONB NOT NULL DEFAULT '{}'::jsonb,
    inbounds JSONB NOT NULL DEFAULT '{}'::jsonb,
    on_hold_timeout BIGINT,
    on_hold_expire_duration BIGINT,
    next_plan JSONB,
    auto_delete_in_days INTEGER,
    reset_used_traffic BIGINT NOT NULL DEFAULT 0 CHECK (reset_used_traffic >= 0),
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS marzban_users_subscription
    ON marzban_users (subscription_id);
