-- No backfill. A pre-upgrade outcome has no trustworthy phase timestamps.
ALTER TABLE shards
    ADD COLUMN ready_since TIMESTAMPTZ,
    ADD COLUMN queue_ms BIGINT,
    ADD COLUMN worker_timings JSONB,
    ADD COLUMN first_failure_at TIMESTAMPTZ,
    ADD COLUMN delivery TEXT CHECK (delivery IN ('executed', 'joined', 'reused')),
    ADD COLUMN producer_device_id TEXT;

CREATE FUNCTION measure_shard_transitions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state IN ('queued','waiting_for_node') AND NEW.deps_remaining_count = 0 THEN
        IF TG_OP = 'INSERT' OR OLD.deps_remaining_count > 0
           OR OLD.state NOT IN ('queued','waiting_for_node') THEN
            NEW.ready_since := clock_timestamp();
            NEW.queue_ms := NULL;
        END IF;
    ELSIF NEW.state = 'leased' AND NEW.ready_since IS NOT NULL THEN
        NEW.queue_ms := floor(extract(epoch FROM (clock_timestamp() - NEW.ready_since)) * 1000);
    ELSIF NEW.state IN ('failed','unknown_outcome','timed_out') THEN
        NEW.first_failure_at := coalesce(NEW.first_failure_at, clock_timestamp());
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER measure_shard_transitions BEFORE INSERT OR UPDATE OF state, deps_remaining_count
    ON shards FOR EACH ROW EXECUTE FUNCTION measure_shard_transitions();
