-- Orbyn Compute Hub initial Postgres 17 schema.

CREATE TABLE nodes (
    device_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    name TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL CHECK (role IN ('client', 'node', 'both')),
    status TEXT NOT NULL CHECK (status IN ('offline', 'connecting', 'ready', 'paused', 'draining', 'revoked')),
    capabilities_json JSONB NOT NULL,
    active_budget_json JSONB NOT NULL,
    last_heartbeat_at TIMESTAMPTZ,
    session_checked_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_nodes_account_status ON nodes (account_id, status);

CREATE TABLE jobs (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    submitter_device_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('single', 'fanout', 'dag')),
    priority TEXT NOT NULL CHECK (priority IN ('background', 'batch', 'interactive')),
    retry_policy TEXT NOT NULL CHECK (retry_policy IN ('idempotent', 'at_most_once')),
    failure_policy TEXT NOT NULL CHECK (failure_policy IN ('fail_fast', 'continue_on_error')),
    queue_timeout_secs BIGINT NOT NULL CHECK (queue_timeout_secs >= 0),
    state TEXT NOT NULL CHECK (state IN ('waiting_for_node', 'queued', 'running', 'completed', 'failed', 'cancelled', 'timed_out')),
    manifest_digest_json JSONB,
    sealed_manifest TEXT NOT NULL,
    wrapped_keys_json JSONB NOT NULL,
    wrapped_key_recipients JSONB NOT NULL,
    idempotency_key TEXT,
    waiting_deadline_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX idx_jobs_account_idempotency
    ON jobs (account_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX idx_jobs_account_state ON jobs (account_id, state);
CREATE INDEX idx_jobs_waiting_deadline
    ON jobs (waiting_deadline_at)
    WHERE state = 'waiting_for_node' AND waiting_deadline_at IS NOT NULL;

CREATE TABLE shards (
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    shard_id TEXT NOT NULL,
    shard_index INTEGER NOT NULL,
    shard_key_hash TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL CHECK (state IN (
        'waiting_for_node',
        'queued',
        'leased',
        'staging',
        'running',
        'uploading',
        'completed',
        'failed',
        'skipped',
        'unknown_outcome',
        'cancelled',
        'timed_out'
    )),
    constraints_json JSONB NOT NULL,
    deps_remaining_count INTEGER NOT NULL DEFAULT 0,
    estimated_ms BIGINT NOT NULL DEFAULT 0,
    attempt INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 2,
    lease_id BIGINT,
    assigned_device_id TEXT,
    output_digest_json JSONB,
    exit_code INTEGER,
    PRIMARY KEY (job_id, shard_id)
);

CREATE INDEX idx_shards_ready_dequeue
    ON shards (state, deps_remaining_count, estimated_ms DESC, shard_index ASC, shard_id ASC)
    WHERE state = 'queued' AND deps_remaining_count = 0;

CREATE INDEX idx_shards_job_state ON shards (job_id, state);

CREATE TABLE shard_edges (
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    parent_shard_id TEXT NOT NULL,
    child_shard_id TEXT NOT NULL,
    PRIMARY KEY (job_id, parent_shard_id, child_shard_id),
    FOREIGN KEY (job_id, parent_shard_id) REFERENCES shards(job_id, shard_id) ON DELETE CASCADE,
    FOREIGN KEY (job_id, child_shard_id) REFERENCES shards(job_id, shard_id) ON DELETE CASCADE
);

CREATE TABLE leases (
    lease_id BIGSERIAL PRIMARY KEY,
    job_id TEXT NOT NULL,
    shard_id TEXT NOT NULL,
    device_id TEXT NOT NULL REFERENCES nodes(device_id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    released_at TIMESTAMPTZ,
    FOREIGN KEY (job_id, shard_id) REFERENCES shards(job_id, shard_id) ON DELETE CASCADE
);

CREATE INDEX idx_leases_active_expiry
    ON leases (expires_at)
    WHERE released_at IS NULL;

CREATE INDEX idx_leases_device_active
    ON leases (device_id)
    WHERE released_at IS NULL;

CREATE TABLE cas_objects (
    account_id TEXT NOT NULL,
    blake3_hash TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    expires_at TIMESTAMPTZ NOT NULL,
    disk_path TEXT NOT NULL,
    PRIMARY KEY (account_id, blake3_hash)
);

CREATE INDEX idx_cas_objects_expires_at ON cas_objects (expires_at);

CREATE TABLE shard_duration_stats (
    account_id TEXT NOT NULL,
    shard_key_hash TEXT NOT NULL,
    ema_duration_ms BIGINT NOT NULL CHECK (ema_duration_ms >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, shard_key_hash)
);

CREATE TABLE sealed_logs (
    id BIGSERIAL PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    shard_id TEXT NOT NULL,
    lease_id BIGINT NOT NULL,
    seq BIGINT NOT NULL,
    sealed_frame_b64 TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (job_id, shard_id, lease_id, seq)
);

CREATE INDEX idx_sealed_logs_job_cursor ON sealed_logs (job_id, id);
