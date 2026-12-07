-- Phase 1b-2: account-scoped v3 encrypted object store, signed submitter claims, and advisory AOK head.
CREATE TABLE IF NOT EXISTS account_objects (
    account_id TEXT NOT NULL,
    object_id TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    expires_at TIMESTAMPTZ NOT NULL,
    last_touched_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    disk_path TEXT NOT NULL,
    PRIMARY KEY (account_id, object_id)
);

CREATE INDEX IF NOT EXISTS idx_account_objects_expires_at
    ON account_objects (expires_at ASC, last_touched_at ASC);

CREATE TABLE IF NOT EXISTS submitter_claims (
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    claim_json JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, device_id)
);

CREATE TABLE IF NOT EXISTS compute_aok_head (
    account_id TEXT PRIMARY KEY,
    key_id TEXT NOT NULL,
    prev_key_id TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
