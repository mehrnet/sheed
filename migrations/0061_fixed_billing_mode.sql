-- Per-subscription billing mode. Stacked keeps the existing multi-quota
-- behavior; fixed exposes one mutable quota #0 only.
ALTER TABLE subscriptions
    ADD COLUMN billing_mode TEXT NOT NULL DEFAULT 'stacked'
    CHECK (billing_mode IN ('stacked', 'fixed'));
