-- Bytes consumed after a quota was exhausted. Kept outside the billing
-- snapshot so old postcard states remain readable. A positive value means the
-- quota is negative by that many bytes.
CREATE TABLE IF NOT EXISTS subscription_quota_overage (
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    quota_id BIGINT NOT NULL,
    bytes BIGINT NOT NULL CHECK (bytes >= 0),
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (subscription_id, quota_id)
);
