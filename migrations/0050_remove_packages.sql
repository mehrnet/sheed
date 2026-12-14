-- Collapse packages into subscriptions.
--
-- A subscription now owns exactly one Access Group, one public token, and all
-- of its quotas. Legacy public URLs were `/sub/{package_id}/{token}`; we keep
-- them working by storing that exact path suffix in subscription_token so the
-- wildcard `/sub/{*token}` route resolves it unchanged.

CREATE TEMP TABLE sheed_legacy_subscription_urls AS
SELECT DISTINCT ON (p.subscription_id)
    p.subscription_id,
    p.package_id,
    p.token,
    p.access_group_id
FROM packages p
WHERE NOT p.revoked
ORDER BY p.subscription_id, p.created_at, p.package_id;

UPDATE subscriptions s
SET access_group_id = COALESCE(s.access_group_id, chosen.access_group_id),
    subscription_token = chosen.package_id || '/' || chosen.token
FROM sheed_legacy_subscription_urls chosen
WHERE s.id = chosen.subscription_id;

-- Replica nodes store token hashes and display metadata keyed by one
-- subscription token, so package rows no longer exist. Force connected
-- replicas to take a fresh snapshot once.
DELETE FROM replica_changes WHERE kind = 'package';
INSERT INTO replica_changes (kind, key, created_at)
VALUES ('reset', 'packages-removed', (extract(epoch FROM clock_timestamp()))::bigint);

DROP TRIGGER IF EXISTS replica_packages_touch ON packages;

CREATE OR REPLACE FUNCTION sheed_replica_touch() RETURNS trigger AS $$
DECLARE
    v_kind TEXT;
    v_key TEXT;
BEGIN
    IF TG_TABLE_NAME = 'subscriptions' THEN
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

DROP TRIGGER IF EXISTS replica_subscriptions_touch ON subscriptions;
CREATE TRIGGER replica_subscriptions_touch
    AFTER INSERT
        OR UPDATE OF name, user_id, subscription_token, access_group_id
        OR DELETE ON subscriptions
    FOR EACH ROW EXECUTE FUNCTION sheed_replica_touch();

DROP TABLE IF EXISTS quota_packages;
DROP TABLE IF EXISTS package_inbounds;
DROP TABLE IF EXISTS package_outbounds;
DROP TABLE IF EXISTS packages;
DROP TABLE IF EXISTS subscription_inbounds;
DROP TABLE IF EXISTS subscription_outbounds;
