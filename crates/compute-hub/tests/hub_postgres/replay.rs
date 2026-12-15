//! Repeatable SQL-backed control-plane replay. See docs/replay.md for workload and limits.
use super::*;
use compute_contracts::LeaseGrant;
use futures_util::future::{join_all, try_join_all};
use sqlx::postgres::PgConnectOptions;
use std::time::Instant;

const ACCOUNT: &str = "replay";
const WORKER: &str = "machine";
const SLOTS: u32 = 8;
const TRIALS: usize = 10;
const INPUT_BYTES: usize = 256 * 1024;

fn percentile(samples: &[u64], percent: usize) -> Option<u64> {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    sorted
        .get((sorted.len() * percent).div_ceil(100).checked_sub(1)?)
        .copied()
}

#[test]
fn nearest_rank_preserves_empty_samples() {
    assert_eq!(percentile(&[], 95), None);
    assert_eq!(percentile(&[3, 1, 2, 4], 50), Some(2));
    assert_eq!(percentile(&[3, 1, 2, 4], 95), Some(4));
}

#[derive(Default)]
struct Samples {
    elapsed: Vec<u64>,
    queue: Vec<u64>,
    staging: Vec<u64>,
    execution: Vec<u64>,
    upload: Vec<u64>,
    leased: Vec<u64>,
}

impl Samples {
    fn report(&self, clients: u32, case: &str) {
        for (name, samples) in [
            ("batch", &self.elapsed),
            ("queue", &self.queue),
            ("staging", &self.staging),
            ("execution", &self.execution),
            ("upload", &self.upload),
            ("reserved", &self.leased),
        ] {
            if let (Some(p50), Some(p95)) = (percentile(samples, 50), percentile(samples, 95)) {
                println!(
                    "timing,{clients},{case},{name},{},{p50},{p95}",
                    samples.len()
                );
            }
        }
    }
}

fn micros(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).expect("replay duration")
}

fn request(case: &str, index: u32) -> SubmitJobRequest {
    let label = match case {
        "cold" | "warm" => "root-v1".to_owned(),
        "dependency" => format!("root-v2-target-{}", index % 4),
        _ => format!("{case}-{index}"),
    };
    let mut req = sample_submit_request(
        vec![WORKER.into(), "client".into()],
        60,
        None,
        ShardConstraints {
            min_cpu_cores: 1,
            ..ShardConstraints::default()
        },
        RetryPolicy::Idempotent,
    );
    let shard = &mut req.job.shards[0];
    shard.use_action_cache = true;
    shard.action_key_hash = blake3::hash(label.as_bytes()).to_hex().to_string();
    req
}

async fn submit(pool: &PgPool, clients: u32, case: &str) -> Vec<String> {
    try_join_all((0..clients).map(|i| db::submit_job(pool, ACCOUNT, "client", request(case, i))))
        .await
        .expect("admit batch")
        .into_iter()
        .map(|(job, new)| {
            assert!(new);
            job.job_id
        })
        .collect()
}

async fn execute(state: &HubState, lease: LeaseGrant, key: String) -> [u64; 3] {
    let advance = |next| {
        db::update_shard_progress(
            &state.pool,
            WORKER,
            &lease.job_id,
            &lease.shard_id,
            lease.lease_id,
            next,
        )
    };
    advance(ShardState::Staging).await.expect("stage");
    let start = Instant::now();
    let bytes = key.as_bytes().repeat(INPUT_BYTES / key.len());
    let staging = micros(start);
    advance(ShardState::Running).await.expect("run");
    let start = Instant::now();
    let digest = tokio::task::spawn_blocking(move || blake3::hash(&bytes))
        .await
        .expect("hash task");
    let execution = micros(start);
    advance(ShardState::Uploading).await.expect("upload");
    let start = Instant::now();
    let output = CasDigest {
        blake3_hex: blake3::hash(digest.as_bytes()).to_hex().to_string(),
        size_bytes: 32,
    };
    state
        .cas
        .put_chunk_in_scope(
            &state.pool,
            ACCOUNT,
            Some(&lease.job_id),
            &output.blake3_hex,
            digest.as_bytes(),
        )
        .await
        .expect("write synthetic scoped result");
    let upload = micros(start);
    db::complete_shard(
        &state.pool,
        WORKER,
        &lease.job_id,
        &lease.shard_id,
        lease.lease_id,
        Some(output),
        execution.div_ceil(1000),
    )
    .await
    .expect("complete");
    [staging, execution, upload]
}

async fn run_case(
    state: &HubState,
    rx: &mut tokio::sync::mpsc::Receiver<NodeServerMessage>,
    samples: &mut Samples,
    clients: u32,
    case: &str,
    trial: usize,
) {
    let pool = &state.pool;
    let live = state.live_nodes.connected_device_ids();
    db::set_queue_paused(pool, ACCOUNT, true, 64, &live)
        .await
        .expect("pause");
    let start = Instant::now();
    let superseded = if case == "superseded" {
        let old = submit(pool, clients, "old").await;
        for (job, targets) in try_join_all(old.iter().map(|id| db::cancel_job(pool, ACCOUNT, id)))
            .await
            .expect("cancel stale revisions")
        {
            assert_eq!(job.state, JobState::Cancelled);
            assert!(targets.is_empty());
        }
        clients
    } else {
        0
    };
    let jobs = submit(pool, clients, case).await;
    assert_eq!(
        scheduler::schedule_once(state).await.expect("paused pass"),
        0
    );
    db::set_queue_paused(pool, ACCOUNT, false, 64, &live)
        .await
        .expect("resume");
    let mut idle = 0_i64;
    for _ in 0..=clients {
        let grants = scheduler::schedule_once(state).await.expect("schedule");
        assert!(grants <= u64::from(SLOTS));
        let pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(DISTINCT s.action_key_hash) FROM shards s
             WHERE s.job_id = ANY($1) AND s.state = 'queued'
               AND NOT EXISTS (SELECT 1 FROM shards active WHERE active.job_id = ANY($1)
                 AND active.action_key_hash = s.action_key_hash AND active.state = 'leased')",
        )
        .bind(&jobs)
        .fetch_one(pool)
        .await
        .expect("outstanding work");
        idle += pending.min(i64::from(SLOTS) - i64::try_from(grants).expect("grants"));
        if grants == 0 {
            assert_eq!(pending, 0, "eligible work stalled");
            break;
        }
        let tasks = (0..grants).map(|_| {
            let NodeServerMessage::LeaseAssign { lease, shard, .. } = rx.try_recv().expect("grant")
            else {
                panic!("unexpected control message");
            };
            execute(state, *lease, shard.action_key_hash)
        });
        for [staging, execution, upload] in join_all(tasks).await {
            samples.staging.push(staging);
            samples.execution.push(execution);
            samples.upload.push(upload);
        }
    }
    let elapsed = micros(start);
    samples.elapsed.push(elapsed);
    let (verified, hits, retries): (i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE state = 'completed'), COUNT(*) FILTER (WHERE cache_hit),
                COALESCE(SUM(GREATEST(attempt - 1, 0)), 0)::bigint FROM shards WHERE job_id = ANY($1)"
    ).bind(&jobs).fetch_one(pool).await.expect("outcomes");
    let leases: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT (EXTRACT(EPOCH FROM l.created_at - j.created_at) * 1000000)::bigint,
                (EXTRACT(EPOCH FROM l.released_at - l.created_at) * 1000000)::bigint
         FROM leases l JOIN jobs j ON j.id = l.job_id WHERE l.job_id = ANY($1)",
    )
    .bind(&jobs)
    .fetch_all(pool)
    .await
    .expect("lease cost");
    let executed = leases.len();
    assert_eq!(verified, i64::from(clients));
    assert_eq!(executed as i64 + hits, verified);
    let reserved: u64 = leases
        .into_iter()
        .map(|(queued, leased)| {
            samples
                .queue
                .push(u64::try_from(queued).expect("queue time"));
            u64::try_from(leased).expect("reserved time")
        })
        .sum();
    samples.leased.push(reserved);
    let (shared, cached) = if case == "warm" { (0, hits) } else { (hits, 0) };
    println!(
        "trial,{clients},{case},{trial},{elapsed},{executed},{shared},{cached},{superseded},{retries},{idle},{reserved},{}",
        executed * 32
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "dedicated Postgres server with CREATE SCHEMA permission, see docs/replay.md"]
async fn fleet_replay() {
    let _guard = db_guard().lock().await;
    let url = std::env::var("DATABASE_URL").expect("disposable DATABASE_URL");
    let options = url.parse::<PgConnectOptions>().expect("database options");
    let admin = PgPool::connect_with(options.clone())
        .await
        .expect("connect");
    sqlx::query("CREATE SCHEMA compute_replay")
        .execute(&admin)
        .await
        .expect("fresh replay schema");
    let pool = PgPool::connect_with(options.options([("search_path", "compute_replay")]))
        .await
        .expect("isolated replay pool");
    migrate(&pool).await.expect("replay migrations");
    let state = HubState::new(
        test_config(url, temp_cas_dir("replay")),
        pool.clone(),
        Arc::new(MockSessionVerifier::new()),
    );
    let mut budget = ready_budget(true);
    budget.max_concurrent_leases = SLOTS;
    db::upsert_connected_node(
        &pool,
        ACCOUNT,
        WORKER,
        None,
        DeviceRole::Node,
        &ready_caps(),
        budget.clone(),
    )
    .await
    .expect("worker");
    let (_, mut rx, _) = state
        .live_nodes
        .register(ACCOUNT, WORKER)
        .expect("connect worker");
    let cases = ["cold", "warm", "independent", "dependency", "superseded"];
    for clients in [1, 5, 10, 20, 50] {
        let mut samples = cases.map(|_| Samples::default());
        for trial in 1..=TRIALS {
            sqlx::query(
                "TRUNCATE jobs, action_cache, shard_duration_stats, cas_scoped_objects CASCADE",
            )
            .execute(&pool)
            .await
            .expect("reset replay data");
            // The simulated worker has no heartbeat or session recheck loop.
            db::update_node_heartbeat(
                &pool,
                WORKER,
                DeviceRole::Node,
                None,
                &ready_caps(),
                budget.clone(),
            )
            .await
            .expect("synthetic heartbeat");
            db::touch_node_session_checked(&pool, WORKER)
                .await
                .expect("synthetic recheck");
            for (case, sample) in cases.iter().zip(&mut samples) {
                run_case(&state, &mut rx, sample, clients, case, trial).await;
            }
        }
        for (case, sample) in cases.iter().zip(&samples) {
            sample.report(clients, case);
        }
    }
    pool.close().await;
    sqlx::query("DROP SCHEMA compute_replay CASCADE")
        .execute(&admin)
        .await
        .expect("cleanup replay schema");
    std::fs::remove_dir_all(state.cas.root()).expect("remove synthetic CAS");
}
