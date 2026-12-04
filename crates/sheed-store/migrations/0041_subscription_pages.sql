-- Admin-managed subscription page templates and per-user overrides.
CREATE TABLE IF NOT EXISTS subscription_templates (
    template_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS subscription_page_settings (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    default_template_id TEXT REFERENCES subscription_templates(template_id) ON DELETE SET NULL,
    settings JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at BIGINT NOT NULL
);

INSERT INTO subscription_page_settings (singleton, settings, updated_at)
VALUES (TRUE, '{}'::jsonb, 0)
ON CONFLICT (singleton) DO NOTHING;

CREATE TABLE IF NOT EXISTS subscription_user_pages (
    user_id BIGINT PRIMARY KEY REFERENCES subscriptions(id) ON DELETE CASCADE,
    template_id TEXT REFERENCES subscription_templates(template_id) ON DELETE SET NULL,
    settings JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at BIGINT NOT NULL
);
