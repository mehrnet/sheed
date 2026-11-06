CREATE TABLE IF NOT EXISTS nodes (
    id BIGINT PRIMARY KEY,
    token_hash BYTEA NOT NULL CHECK (octet_length(token_hash) = 32),
    cert_fingerprint BYTEA NOT NULL CHECK (octet_length(cert_fingerprint) = 32),
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    created_at BIGINT NOT NULL,
    last_seen_at BIGINT
);
