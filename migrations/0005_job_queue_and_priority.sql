-- Unit 7: durable priority queue ranking, queue pause state, and priority + FIFO ordering index.

ALTER TABLE jobs
    ADD COLUMN priority_rank SMALLINT NOT NULL DEFAULT 1
    CHECK (priority_rank BETWEEN 0 AND 2);

UPDATE jobs
SET priority_rank = CASE priority
    WHEN 'interactive' THEN 2
    WHEN 'batch' THEN 1
    ELSE 0
END;

CREATE INDEX idx_jobs_account_queue_order
    ON jobs (account_id, state, priority_rank DESC, created_at ASC);

CREATE TABLE account_queue_state (
    account_id TEXT PRIMARY KEY,
    paused BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
