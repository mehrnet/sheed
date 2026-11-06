CREATE TABLE IF NOT EXISTS subscriptions (
    id BIGINT PRIMARY KEY,
    control_version BIGINT NOT NULL,
    state BYTEA NOT NULL,
    next_event_at BIGINT,
    updated_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS subscriptions_next_event
    ON subscriptions (next_event_at)
    WHERE next_event_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS assignments (
    node_id BIGINT NOT NULL,
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, subscription_id)
);

CREATE INDEX IF NOT EXISTS assignments_subscription
    ON assignments (subscription_id);

CREATE TABLE IF NOT EXISTS redemptions (
    provider_id INTEGER NOT NULL,
    order_id BIGINT NOT NULL,
    subscription_id BIGINT NOT NULL,
    token BYTEA NOT NULL CHECK (octet_length(token) = 64),
    redeemed_at BIGINT NOT NULL,
    PRIMARY KEY (provider_id, order_id)
);

CREATE INDEX IF NOT EXISTS redemptions_subscription
    ON redemptions (subscription_id);

CREATE SEQUENCE IF NOT EXISTS subscription_id_seq;
