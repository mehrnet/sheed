-- Rename the access catalog, issued packages, and quota ownership.
--
-- User template: reusable inbounds/outbounds and default quota terms.
-- Package: one template issued to one subscription, with its own URL and
--          materialized inbounds/outbounds.
-- Quota: one billing allowance under a package.

-- The old catalog table becomes user_templates.
ALTER TABLE packages RENAME TO user_templates;
ALTER TABLE package_inbounds RENAME TO user_template_inbounds;
ALTER TABLE package_outbounds RENAME TO user_template_outbounds;
ALTER TABLE subscription_packages RENAME TO subscription_templates;

-- The old grant table becomes packages.
ALTER TABLE package_grants RENAME TO packages;

-- Catalog columns.
ALTER TABLE user_templates RENAME COLUMN id TO template_id;
ALTER TABLE user_template_inbounds RENAME COLUMN package_id TO template_id;
ALTER TABLE user_template_outbounds RENAME COLUMN package_id TO template_id;
ALTER TABLE subscription_templates RENAME COLUMN package_id TO template_id;

-- Package columns. Rename the old template reference before turning grant_id
-- into the public package id.
ALTER TABLE packages RENAME COLUMN package_id TO template_id;
ALTER TABLE packages RENAME COLUMN grant_id TO package_id;
ALTER TABLE packages RENAME COLUMN billing_package_id TO initial_quota_id;

-- Snapshot the template metadata used for display and quota defaults. Issued
-- packages are materialized and must keep working even if their template is
-- later edited or deleted.
ALTER TABLE packages ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT '';
ALTER TABLE packages ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';
ALTER TABLE packages ADD COLUMN IF NOT EXISTS quota_gb BIGINT NOT NULL DEFAULT 0;
ALTER TABLE packages ADD COLUMN IF NOT EXISTS duration_h INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packages ADD COLUMN IF NOT EXISTS device_limit INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packages ADD COLUMN IF NOT EXISTS burnable BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE packages p
SET name = t.name,
    description = t.description,
    quota_gb = t.quota_gb,
    duration_h = t.duration_h,
    device_limit = t.device_limit,
    burnable = t.burnable
FROM user_templates t
WHERE t.template_id = p.template_id;

-- A package is a materialized copy, not a child row. Deleting a user template
-- must not delete packages already issued from it.
ALTER TABLE packages DROP CONSTRAINT IF EXISTS package_grants_package_id_fkey;

-- Preserve old index names as public names. Index renames are independent of
-- the table renames above.
ALTER INDEX IF EXISTS packages_pkey RENAME TO user_templates_pkey;
ALTER INDEX IF EXISTS package_inbounds_pkey RENAME TO user_template_inbounds_pkey;
ALTER INDEX IF EXISTS package_inbounds_inbound RENAME TO user_template_inbounds_inbound;
ALTER INDEX IF EXISTS package_outbounds_pkey RENAME TO user_template_outbounds_pkey;
ALTER INDEX IF EXISTS package_outbounds_outbound RENAME TO user_template_outbounds_outbound;
ALTER INDEX IF EXISTS subscription_packages_pkey RENAME TO subscription_templates_pkey;
ALTER INDEX IF EXISTS subscription_packages_package RENAME TO subscription_templates_template;
ALTER INDEX IF EXISTS package_grants_pkey RENAME TO packages_pkey;
ALTER INDEX IF EXISTS package_grants_subscription RENAME TO packages_subscription;
ALTER INDEX IF EXISTS package_grants_package RENAME TO packages_template;

-- Materialize each package's inbounds and outbounds from its template. Later
-- template edits do not silently change already-issued packages.
CREATE TABLE IF NOT EXISTS package_inbounds (
    package_id TEXT NOT NULL REFERENCES packages(package_id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (package_id, inbound_id)
);

CREATE INDEX IF NOT EXISTS package_inbounds_inbound
    ON package_inbounds (inbound_id);

CREATE TABLE IF NOT EXISTS package_outbounds (
    package_id TEXT NOT NULL REFERENCES packages(package_id) ON DELETE CASCADE,
    outbound_id TEXT NOT NULL REFERENCES outbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (package_id, outbound_id)
);

CREATE INDEX IF NOT EXISTS package_outbounds_outbound
    ON package_outbounds (outbound_id);

-- Preserve subscriptions that had a template access binding without a grant.
INSERT INTO packages (
    package_id, subscription_id, template_id, token, created_at, revoked
)
SELECT
    'legacy-' || md5(st.subscription_id::text || ':' || st.template_id),
    st.subscription_id,
    st.template_id,
    md5(random()::text || clock_timestamp()::text)
        || md5(random()::text || st.subscription_id::text),
    (extract(epoch FROM now()))::bigint,
    FALSE
FROM subscription_templates st
LEFT JOIN packages p
    ON p.subscription_id = st.subscription_id
   AND p.template_id = st.template_id
WHERE p.package_id IS NULL
ON CONFLICT (subscription_id, template_id) DO NOTHING;

INSERT INTO package_inbounds (package_id, inbound_id)
SELECT p.package_id, ti.inbound_id
FROM packages p
JOIN user_template_inbounds ti ON ti.template_id = p.template_id
ON CONFLICT DO NOTHING;

INSERT INTO package_outbounds (package_id, outbound_id)
SELECT p.package_id, to_.outbound_id
FROM packages p
JOIN user_template_outbounds to_ ON to_.template_id = p.template_id
ON CONFLICT DO NOTHING;

-- Quotas are billing packages. Keep their package ownership explicit; old
-- direct top-ups without a package stay unmapped and are shown under the
-- subscription's canonical package.
CREATE TABLE IF NOT EXISTS quota_packages (
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    quota_id BIGINT NOT NULL,
    package_id TEXT NOT NULL REFERENCES packages(package_id) ON DELETE CASCADE,
    PRIMARY KEY (subscription_id, quota_id)
);

CREATE INDEX IF NOT EXISTS quota_packages_package
    ON quota_packages (package_id);

INSERT INTO quota_packages (subscription_id, quota_id, package_id)
SELECT subscription_id, initial_quota_id, package_id
FROM packages
WHERE initial_quota_id IS NOT NULL
ON CONFLICT (subscription_id, quota_id) DO NOTHING;

ALTER TABLE packages DROP COLUMN initial_quota_id;
DROP TABLE subscription_templates;
