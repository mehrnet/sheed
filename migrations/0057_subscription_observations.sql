-- Subscription observability: bounded usage and source-IP access windows.
--
-- Usage windows are hourly buckets updated atomically with billing reports.
-- IP access windows are direct node observations keyed by the natural window
-- identity so retried node uploads are idempotent. Both tables are pruned by
-- the panel retention job.

DROP TABLE IF EXISTS subscription_devices;

ALTER TABLE provisioning_templates
    DROP COLUMN IF EXISTS device_limit;

UPDATE subscription_page_settings
SET settings = settings - 'enforce_device_limit'
WHERE settings ? 'enforce_device_limit';

UPDATE subscription_user_pages
SET settings = settings - 'enforce_device_limit'
WHERE settings ? 'enforce_device_limit';

CREATE TABLE IF NOT EXISTS subscription_usage_windows (
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    started_at BIGINT NOT NULL,
    ended_at BIGINT NOT NULL,
    bytes BIGINT NOT NULL CHECK (bytes >= 0),
    PRIMARY KEY (subscription_id, started_at)
);

CREATE INDEX IF NOT EXISTS subscription_usage_windows_recent
    ON subscription_usage_windows (subscription_id, started_at DESC);

CREATE TABLE IF NOT EXISTS subscription_ip_windows (
    node_id TEXT NOT NULL,
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    ip INET NOT NULL,
    started_at BIGINT NOT NULL,
    ended_at BIGINT NOT NULL,
    bytes BIGINT NOT NULL CHECK (bytes >= 0),
    PRIMARY KEY (node_id, subscription_id, protocol, ip, started_at)
);

CREATE INDEX IF NOT EXISTS subscription_ip_windows_recent
    ON subscription_ip_windows (subscription_id, ended_at DESC);
