CREATE TABLE IF NOT EXISTS cas_scoped_objects (
    account_id TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    blake3_hash TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    expires_at TIMESTAMPTZ NOT NULL,
    disk_path TEXT NOT NULL,
    PRIMARY KEY (account_id, scope_id, blake3_hash)
);

CREATE INDEX IF NOT EXISTS idx_cas_scoped_objects_expires_at
    ON cas_scoped_objects (expires_at);
