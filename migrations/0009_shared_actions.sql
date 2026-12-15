-- Only a successful worker execution contributes a duration. Reuse is not a zero-time sample.
ALTER TABLE shards ADD COLUMN duration_ms BIGINT CHECK (duration_ms >= 0);

-- Waiting jobs keep their own shard rows. The active shard is the durable owner of
-- the execution until completion, cancellation, revocation or lease recovery.
CREATE INDEX idx_shards_inflight_action ON shards (action_key_hash, job_id)
    WHERE use_action_cache AND action_key_hash <> ''
      AND state IN ('leased', 'staging', 'running', 'uploading');

CREATE INDEX idx_shards_pending_action ON shards (action_key_hash, job_id)
    WHERE use_action_cache AND action_key_hash <> '' AND deps_remaining_count = 0
      AND state IN ('queued', 'waiting_for_node');

-- Use the actual source envelopes. A new recipient or submitter must run independently.
CREATE FUNCTION action_covers_devices(envelopes JSONB, recipients JSONB, submitter TEXT)
RETURNS BOOLEAN LANGUAGE SQL IMMUTABLE STRICT AS $$
    SELECT jsonb_path_query_array(envelopes, '$[*].device_id') @>
           (recipients || jsonb_build_array(submitter))
$$;

-- One eligibility rule for submission, lease-time rechecks and recovery after restart.
CREATE VIEW reusable_shard_actions AS
SELECT j.account_id, s.job_id, s.shard_id, a.source_job_id, a.source_submitter_device_id,
       a.source_wrapped_keys_json, a.output_digest_json
FROM shards s
JOIN jobs j ON j.id = s.job_id
JOIN action_cache a ON a.account_id = j.account_id AND a.action_key_hash = s.action_key_hash
WHERE s.use_action_cache AND s.action_key_hash <> '' AND s.deps_remaining_count = 0
  AND s.state IN ('queued', 'waiting_for_node')
  AND a.exit_code = 0 AND a.expires_at > now()
  AND action_covers_devices(a.source_wrapped_keys_json, j.wrapped_key_recipients, j.submitter_device_id)
  AND (a.output_digest_json IS NULL OR EXISTS (
      SELECT 1 FROM cas_scoped_objects c
      WHERE c.account_id = a.account_id AND c.scope_id = a.source_job_id
        AND c.blake3_hash = a.output_digest_json->>'blake3_hex' AND c.expires_at > now()
  ) OR EXISTS (
      SELECT 1 FROM cas_objects c
      WHERE c.account_id = a.account_id
        AND c.blake3_hash = a.output_digest_json->>'blake3_hex' AND c.expires_at > now()
  ));
