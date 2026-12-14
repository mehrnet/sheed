-- The archive is immutable once a row has been written. Retention only inserts
-- into it; nothing in the application updates or deletes archived rows.
CREATE OR REPLACE FUNCTION sheed_journal_archive_guard() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'journal archive is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS sheed_journal_archive_guard ON journal_archive;
CREATE TRIGGER sheed_journal_archive_guard
    BEFORE UPDATE OR DELETE ON journal_archive
    FOR EACH ROW EXECUTE FUNCTION sheed_journal_archive_guard();
