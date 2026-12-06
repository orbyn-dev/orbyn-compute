-- Orbyn Compute Hub Unit 4: shard action-cache columns and E2E encrypted action_cache table.

ALTER TABLE shards
    ADD COLUMN use_action_cache BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN action_key_hash TEXT NOT NULL DEFAULT '',
    ADD COLUMN cache_hit BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN cached_from_job_id TEXT,
    ADD COLUMN cached_wrapped_keys_json JSONB,
    ADD COLUMN cached_submitter_device_id TEXT;

CREATE TABLE action_cache (
    account_id TEXT NOT NULL,
    action_key_hash TEXT NOT NULL,
    source_job_id TEXT NOT NULL,
    source_submitter_device_id TEXT NOT NULL,
    source_wrapped_keys_json JSONB NOT NULL,
    output_digest_json JSONB,
    exit_code INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (account_id, action_key_hash)
);

CREATE INDEX idx_action_cache_expires_at ON action_cache (expires_at);
