-- Devices observed from subscription requests. `hwid` is the client-provided
-- x-hwid; rows are scoped to a subscription and refreshed on every request.
CREATE TABLE IF NOT EXISTS subscription_devices (
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    hwid TEXT NOT NULL,
    device_os TEXT NOT NULL DEFAULT '',
    ver_os TEXT NOT NULL DEFAULT '',
    device_model TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    first_seen_at BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL,
    PRIMARY KEY (subscription_id, hwid)
);

CREATE INDEX IF NOT EXISTS subscription_devices_last_seen
    ON subscription_devices (subscription_id, last_seen_at DESC);
