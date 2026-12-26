-- Monotonic per-node policy generations. Node policy content can change
-- without any inbound/outbound row generation increasing (for example after a
-- route, assignment, or entitlement change), and row generations can decrease
-- when rows are deleted. The master therefore stores the content hash and
-- increments this generation whenever the policy content actually changes.
CREATE TABLE IF NOT EXISTS node_policy_versions (
    node_id TEXT PRIMARY KEY,
    generation BIGINT NOT NULL CHECK (generation > 0),
    content_hash BYTEA NOT NULL CHECK (octet_length(content_hash) = 8)
);

-- Commit-ordered replica change revisions. A BIGSERIAL allocates a value
-- before commit, so readers could observe a higher revision before a lower
-- revision committed and then skip the lower change forever. Serializing the
-- increment through one row guarantees that revision order matches commit
-- order: a transaction cannot allocate the next revision until the previous
-- holder commits or rolls back.
CREATE TABLE IF NOT EXISTS replica_revision_state (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    revision BIGINT NOT NULL CHECK (revision >= 0)
);

INSERT INTO replica_revision_state (id, revision)
SELECT 1, COALESCE(MAX(revision), 0) FROM replica_changes
ON CONFLICT (id) DO UPDATE
SET revision = GREATEST(replica_revision_state.revision, EXCLUDED.revision);

CREATE OR REPLACE FUNCTION sheed_next_replica_revision() RETURNS BIGINT AS $$
DECLARE
    next_revision BIGINT;
BEGIN
    UPDATE replica_revision_state
    SET revision = revision + 1
    WHERE id = 1
    RETURNING revision INTO next_revision;
    IF next_revision IS NULL THEN
        INSERT INTO replica_revision_state (id, revision)
        VALUES (1, 1)
        ON CONFLICT (id) DO UPDATE
        SET revision = replica_revision_state.revision + 1
        RETURNING revision INTO next_revision;
    END IF;
    RETURN next_revision;
END;
$$ LANGUAGE plpgsql;

-- Access Group metadata is part of the replica projection, so renaming or
-- describing a group must force affected replicas to resync.
CREATE OR REPLACE FUNCTION sheed_replica_touch() RETURNS trigger AS $$
DECLARE
    v_kind TEXT;
    v_key TEXT;
BEGIN
    IF TG_TABLE_NAME = 'access_groups' THEN
        INSERT INTO replica_changes (revision, kind, key, created_at)
        VALUES (sheed_next_replica_revision(), 'reset', 'access-group',
                (extract(epoch FROM clock_timestamp()))::bigint);
        RETURN COALESCE(NEW, OLD);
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
    INSERT INTO replica_changes (revision, kind, key, created_at)
    VALUES (sheed_next_replica_revision(), v_kind, v_key,
            (extract(epoch FROM clock_timestamp()))::bigint);
    RETURN COALESCE(NEW, OLD);
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS replica_access_groups_touch ON access_groups;
CREATE TRIGGER replica_access_groups_touch
    AFTER UPDATE OF name, description OR DELETE ON access_groups
    FOR EACH ROW EXECUTE FUNCTION sheed_replica_touch();
