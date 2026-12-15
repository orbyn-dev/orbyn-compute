-- A cancelled subscriber can still own the encryption context of an active
-- execution. The lease stays fenced by its original job, shard and device.
ALTER TABLE shards ADD COLUMN subscriber_detached BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX idx_detached_active_shards ON shards (job_id, shard_id)
    WHERE subscriber_detached AND lease_id IS NOT NULL;

-- Match the same account, action and envelope coverage as lease election.
-- Another shard in the cancelled job cannot keep the execution alive.
CREATE VIEW shared_action_subscribers AS
SELECT owner.job_id, owner.shard_id, follower.job_id AS follower_job_id
FROM shards owner
JOIN jobs source ON source.id = owner.job_id
JOIN shards follower ON follower.action_key_hash = owner.action_key_hash
                    AND follower.job_id <> owner.job_id
JOIN jobs subscriber ON subscriber.id = follower.job_id
                    AND subscriber.account_id = source.account_id
WHERE owner.use_action_cache AND owner.action_key_hash <> ''
  AND owner.state IN ('leased', 'staging', 'running', 'uploading')
  AND follower.use_action_cache AND follower.action_key_hash <> ''
  AND follower.state IN ('queued', 'waiting_for_node')
  AND follower.deps_remaining_count = 0
  AND action_covers_devices(source.wrapped_keys_json, subscriber.wrapped_key_recipients,
                            subscriber.submitter_device_id);
