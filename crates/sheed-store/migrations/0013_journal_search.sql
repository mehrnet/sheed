-- Full-text search indexes for the hot journal and the archive.
CREATE INDEX IF NOT EXISTS journal_search
    ON journal USING GIN (
        to_tsvector('simple'::regconfig, message || ' ' || coalesce(context::text, ''))
    );

CREATE INDEX IF NOT EXISTS journal_archive_search
    ON journal_archive USING GIN (
        to_tsvector('simple'::regconfig, message || ' ' || coalesce(context::text, ''))
    );

CREATE INDEX IF NOT EXISTS journal_source_id
    ON journal (source_id)
    WHERE source_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS journal_actor_ip
    ON journal (actor_ip)
    WHERE actor_ip IS NOT NULL;
