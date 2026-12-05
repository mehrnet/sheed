-- Revision log for subscription-page replicas.
--
-- Only presentation-relevant changes are recorded. Usage reports and quota
-- state bump `subscriptions.control_version`, but they are intentionally not
-- part of the replica projection.
CREATE TABLE IF NOT EXISTS replica_changes (
    revision BIGSERIAL PRIMARY KEY,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    created_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS replica_changes_revision ON replica_changes (revision);

CREATE OR REPLACE FUNCTION sheed_replica_touch() RETURNS trigger AS $$
DECLARE
    v_kind TEXT;
    v_key TEXT;
BEGIN
    IF TG_TABLE_NAME = 'packages' THEN
        v_kind := 'package';
        v_key := COALESCE(NEW.package_id, OLD.package_id);
    ELSIF TG_TABLE_NAME = 'subscriptions' THEN
        v_kind := 'subscription';
        v_key := COALESCE(NEW.id, OLD.id)::text;
    ELSIF TG_TABLE_NAME = 'subscription_user_pages' THEN
        v_kind := 'user';
        v_key := COALESCE(NEW.user_id, OLD.user_id)::text;
    ELSIF TG_TABLE_NAME = 'subscription_templates' THEN
        v_kind := 'template';
        v_key := COALESCE(NEW.template_id, OLD.template_id);
    ELSIF TG_TABLE_NAME = 'subscription_page_settings' THEN
        v_kind := 'default';
        v_key := 'default';
    ELSE
        RETURN COALESCE(NEW, OLD);
    END IF;
    INSERT INTO replica_changes (kind, key, created_at)
    VALUES (v_kind, v_key, (extract(epoch FROM clock_timestamp()))::bigint);
    RETURN COALESCE(NEW, OLD);
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS replica_packages_touch ON packages;
CREATE TRIGGER replica_packages_touch
    AFTER INSERT OR UPDATE OR DELETE ON packages
    FOR EACH ROW EXECUTE FUNCTION sheed_replica_touch();

DROP TRIGGER IF EXISTS replica_subscriptions_touch ON subscriptions;
CREATE TRIGGER replica_subscriptions_touch
    AFTER INSERT OR UPDATE OF name, user_id OR DELETE ON subscriptions
    FOR EACH ROW EXECUTE FUNCTION sheed_replica_touch();

DROP TRIGGER IF EXISTS replica_user_pages_touch ON subscription_user_pages;
CREATE TRIGGER replica_user_pages_touch
    AFTER INSERT OR UPDATE OR DELETE ON subscription_user_pages
    FOR EACH ROW EXECUTE FUNCTION sheed_replica_touch();

DROP TRIGGER IF EXISTS replica_templates_touch ON subscription_templates;
CREATE TRIGGER replica_templates_touch
    AFTER INSERT OR UPDATE OR DELETE ON subscription_templates
    FOR EACH ROW EXECUTE FUNCTION sheed_replica_touch();

DROP TRIGGER IF EXISTS replica_defaults_touch ON subscription_page_settings;
CREATE TRIGGER replica_defaults_touch
    AFTER INSERT OR UPDATE OR DELETE ON subscription_page_settings
    FOR EACH ROW EXECUTE FUNCTION sheed_replica_touch();
-- A replica needs a non-zero baseline generation so "have 0" unambiguously
-- means "send me the full projection" even when the panel has no packages yet.
INSERT INTO replica_changes (kind, key, created_at)
SELECT 'baseline', 'init', (extract(epoch FROM clock_timestamp()))::bigint
WHERE NOT EXISTS (SELECT 1 FROM replica_changes);
