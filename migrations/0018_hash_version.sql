-- The hash payload gained client_type/client_version in migration 0011.
-- Tag older rows as version 1 and rows written after that migration as
-- version 2 so verification can use the correct canonical payload.

ALTER TABLE journal ADD COLUMN IF NOT EXISTS hash_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE journal_archive ADD COLUMN IF NOT EXISTS hash_version INTEGER NOT NULL DEFAULT 1;

-- Schema migrations may update immutable rows inside a maintenance scope.
CREATE OR REPLACE FUNCTION sheed_journal_guard() RETURNS trigger AS $$
BEGIN
    IF current_setting('sheed.journal_maintenance', true) = 'on' THEN
        RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
    END IF;
    RAISE EXCEPTION 'journal is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION sheed_journal_archive_guard() RETURNS trigger AS $$
BEGIN
    IF current_setting('sheed.journal_maintenance', true) = 'on' THEN
        RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
    END IF;
    RAISE EXCEPTION 'journal archive is append-only';
END;
$$ LANGUAGE plpgsql;

SET LOCAL sheed.journal_maintenance = 'on';

DO $$
DECLARE
    cutoff bigint := 0;
BEGIN
    IF to_regclass('_sqlx_migrations') IS NOT NULL THEN
        SELECT COALESCE(extract(epoch FROM installed_on)::bigint, 0)
        INTO cutoff
        FROM _sqlx_migrations
        WHERE version = 11;
    END IF;
    UPDATE journal SET hash_version = 2 WHERE created_at >= cutoff;
    UPDATE journal_archive SET hash_version = 2 WHERE created_at >= cutoff;
END $$;
