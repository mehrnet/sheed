-- Package grants: one activated package on one subscription.
--
-- The catalog package defines access bindings and default terms. A grant is the
-- per-subscription instance: it has its own public id, its own billing package
-- (quota/validity/roaming), and its own subscription URL.

CREATE TABLE IF NOT EXISTS package_grants (
    grant_id TEXT PRIMARY KEY,
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    package_id TEXT NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
    -- Billing package instance that holds this grant's quota.
    billing_package_id BIGINT,
    -- Bearer token for the public subscription URL.
    token TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (subscription_id, package_id)
);

CREATE INDEX IF NOT EXISTS package_grants_subscription
    ON package_grants (subscription_id);

CREATE INDEX IF NOT EXISTS package_grants_package
    ON package_grants (package_id);
