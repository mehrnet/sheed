-- Access Groups own access (inbounds/outbounds). Provisioning Templates are
-- creation presets that reference one Access Group plus default quota terms.

CREATE TABLE IF NOT EXISTS access_groups (
    access_group_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS access_group_inbounds (
    access_group_id TEXT NOT NULL REFERENCES access_groups(access_group_id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (access_group_id, inbound_id)
);

CREATE INDEX IF NOT EXISTS access_group_inbounds_inbound
    ON access_group_inbounds (inbound_id);

CREATE TABLE IF NOT EXISTS access_group_outbounds (
    access_group_id TEXT NOT NULL REFERENCES access_groups(access_group_id) ON DELETE CASCADE,
    outbound_id TEXT NOT NULL REFERENCES outbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (access_group_id, outbound_id)
);

CREATE INDEX IF NOT EXISTS access_group_outbounds_outbound
    ON access_group_outbounds (outbound_id);

-- Preserve existing user templates as provisioning templates. Production was
-- empty at migration time, but this keeps upgrades from older deployments
-- working by creating one access group per existing template.
INSERT INTO access_groups (access_group_id, name, description, enabled, created_at, updated_at)
SELECT template_id, name, description, enabled, created_at, updated_at
FROM user_templates
ON CONFLICT (access_group_id) DO NOTHING;

INSERT INTO access_group_inbounds (access_group_id, inbound_id)
SELECT template_id, inbound_id FROM user_template_inbounds
ON CONFLICT DO NOTHING;

INSERT INTO access_group_outbounds (access_group_id, outbound_id)
SELECT template_id, outbound_id FROM user_template_outbounds
ON CONFLICT DO NOTHING;

ALTER TABLE user_templates RENAME TO provisioning_templates;
ALTER TABLE provisioning_templates ADD COLUMN access_group_id TEXT;
UPDATE provisioning_templates SET access_group_id = template_id;
ALTER TABLE provisioning_templates ALTER COLUMN access_group_id SET NOT NULL;
ALTER TABLE provisioning_templates
    ADD CONSTRAINT provisioning_templates_access_group_fkey
    FOREIGN KEY (access_group_id) REFERENCES access_groups(access_group_id) ON DELETE RESTRICT;

CREATE INDEX IF NOT EXISTS provisioning_templates_access_group
    ON provisioning_templates (access_group_id);

DROP TABLE user_template_inbounds;
DROP TABLE user_template_outbounds;

-- Materialize the template's access group on already-issued packages so they
-- remain independently inspectable after the template is edited or removed.
ALTER TABLE packages ADD COLUMN IF NOT EXISTS access_group_id TEXT;
UPDATE packages p
SET access_group_id = t.access_group_id
FROM provisioning_templates t
WHERE t.template_id = p.template_id;

CREATE INDEX IF NOT EXISTS packages_access_group ON packages (access_group_id);

ALTER TABLE packages
    ADD CONSTRAINT packages_access_group_fkey
    FOREIGN KEY (access_group_id) REFERENCES access_groups(access_group_id) ON DELETE SET NULL;
