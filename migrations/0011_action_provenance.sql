-- A policy epoch survives reconnects but never a revocation or policy change.
-- A UUID also distinguishes deletion and re-registration with the same device ID.
ALTER TABLE nodes ADD COLUMN cache_epoch UUID NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE leases ADD COLUMN producer_epoch UUID;
ALTER TABLE action_cache ADD COLUMN producer_lease_id BIGINT;

-- Exclude utilization, warm cache and battery telemetry from policy identity.
CREATE FUNCTION execution_capabilities(c JSONB) RETURNS JSONB
LANGUAGE SQL IMMUTABLE STRICT AS $$
    SELECT jsonb_build_array(c->'os', c->'arch', c->'runtimes', c->'allow_shell',
                            c->'has_container_runtime', c->'supported_manifest_versions',
                            c->'gpu_devices', c->'cpu_cores', c->'total_memory_bytes', c->'total_vram_bytes')
$$;

CREATE FUNCTION rotate_cache_epoch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status = 'revoked' OR OLD.account_id <> NEW.account_id
       OR OLD.role <> NEW.role OR OLD.platform <> NEW.platform
       OR OLD.active_budget_json <> NEW.active_budget_json
       OR execution_capabilities(OLD.capabilities_json) <> execution_capabilities(NEW.capabilities_json) THEN
        NEW.cache_epoch := gen_random_uuid();
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER rotate_cache_epoch BEFORE UPDATE ON nodes
FOR EACH ROW EXECUTE FUNCTION rotate_cache_epoch();

-- Keep the existing envelope, scope, CAS and expiry checks. Older writers leave
-- no matching lease, so an upgrade requires fresh execution, never a backfill.
ALTER VIEW reusable_shard_actions RENAME TO action_cache_candidates;
CREATE VIEW reusable_shard_actions AS
SELECT candidate.*, l.device_id AS producer_device_id, l.producer_epoch
FROM action_cache_candidates candidate
JOIN shards target ON target.job_id = candidate.job_id AND target.shard_id = candidate.shard_id
JOIN action_cache a ON a.account_id = candidate.account_id AND a.action_key_hash = target.action_key_hash
JOIN leases l ON l.lease_id = a.producer_lease_id AND l.job_id = candidate.source_job_id
JOIN shards source ON source.job_id = l.job_id AND source.shard_id = l.shard_id
JOIN nodes n ON n.device_id = l.device_id AND n.account_id = candidate.account_id
WHERE l.released_at = a.created_at AND l.producer_epoch = n.cache_epoch
  AND source.action_key_hash = target.action_key_hash AND source.constraints_json = target.constraints_json
  AND n.status = 'ready' AND n.role IN ('node', 'both')
  AND n.last_heartbeat_at > statement_timestamp() - interval '30 seconds'
  AND n.session_checked_at > statement_timestamp() - interval '60 seconds'
  AND n.active_budget_json->'sharing_enabled' = 'true'::jsonb
  AND NOT EXISTS (SELECT FROM scoped_workers w WHERE w.worker_device_id = n.device_id);
