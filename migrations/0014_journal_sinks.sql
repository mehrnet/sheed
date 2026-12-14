CREATE TABLE IF NOT EXISTS journal_sink_state (
    name TEXT PRIMARY KEY,
    cursor BIGINT NOT NULL
);
