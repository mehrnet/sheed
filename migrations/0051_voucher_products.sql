-- Voucher products map a voucher's (provider_id, product_id) pair to the one
-- Access Group a redeemed subscription must use. A mismatched voucher cannot
-- bootstrap or top up a subscription with another Access Group.

CREATE TABLE IF NOT EXISTS voucher_products (
    provider_id INTEGER NOT NULL CHECK (provider_id BETWEEN 0 AND 65535),
    product_id INTEGER NOT NULL CHECK (product_id BETWEEN 0 AND 65535),
    access_group_id TEXT NOT NULL REFERENCES access_groups(access_group_id) ON DELETE RESTRICT,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (provider_id, product_id)
);

CREATE INDEX IF NOT EXISTS voucher_products_access_group
    ON voucher_products (access_group_id);
