use super::*;

async fn execute(pool: &PgPool, key: &str) {
    let req = shared_action(key, &["client", "node", "backup"]);
    let (job, _) = db::submit_job(pool, "acct", "client", req)
        .await
        .expect("submit original");
    let lease = db::grant_lease_for_ready_shard(pool, &job.job_id, "s1", "node", 30)
        .await
        .expect("elect worker")
        .expect("lease");
    for state in [ShardState::Staging, ShardState::Running] {
        db::update_shard_progress(pool, "node", &job.job_id, "s1", lease.lease_id, state)
            .await
            .expect("advance shard");
    }
    db::complete_shard(pool, "node", &job.job_id, "s1", lease.lease_id, None, 45)
        .await
        .expect("complete");
}

async fn hit(pool: &PgPool, key: &str) -> bool {
    let req = shared_action(key, &["client", "node", "backup"]);
    let (job, _) = db::submit_job(pool, "acct", "client", req)
        .await
        .expect("submit follower");
    job.shards[0].cache_hit
}

#[tokio::test]
#[ignore = "needs disposable DATABASE_URL"]
async fn completed_action_requires_current_producer_after_restart() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    register_action_worker(&pool, "acct", "node").await;
    register_action_worker(&pool, "acct", "backup").await;
    execute(&pool, "build").await;
    pool.close().await;
    let pool = PgPool::connect(&url).await.expect("reconnect");
    assert!(hit(&pool, "build").await);
    db::revoke_node_and_leases(&pool, "node")
        .await
        .expect("revoke");
    assert!(!hit(&pool, "build").await);
    register_action_worker(&pool, "acct", "node").await;
    assert!(!hit(&pool, "build").await);
}

#[tokio::test]
#[ignore = "needs disposable DATABASE_URL"]
async fn completed_action_rejects_legacy_policy_changes_and_scoped_workers() {
    let _guard = db_guard().lock().await;
    let (_, pool) = setup_clean_db().await;
    register_action_worker(&pool, "acct", "node").await;
    register_action_worker(&pool, "acct", "backup").await;
    execute(&pool, "legacy").await;
    sqlx::query("UPDATE action_cache SET producer_lease_id = NULL")
        .execute(&pool)
        .await
        .expect("simulate legacy entry");
    assert!(!hit(&pool, "legacy").await);
    execute(&pool, "policy").await;
    sqlx::query("UPDATE nodes SET role = 'both'")
        .execute(&pool)
        .await
        .expect("change policy");
    assert!(!hit(&pool, "policy").await);
    execute(&pool, "scoped").await;
    sqlx::query("INSERT INTO scoped_workers
         (worker_device_id, account_id, issuer_device_id, worker_signing_key_b64, worker_agreement_key_b64,
          issuer_signing_key_b64, cert_json, expires_at, revoked_at, created_at)
         VALUES ('node','acct','issuer','key','agreement','issuer-key','{}',now()+interval '1 hour',NULL,now())").execute(&pool).await.expect("register scoped worker");
    assert!(!hit(&pool, "scoped").await);
    execute(&pool, "scoped-only").await;
    assert!(!hit(&pool, "scoped-only").await);
    sqlx::query("DELETE FROM scoped_workers")
        .execute(&pool)
        .await
        .expect("remove scoped worker");
    assert!(!hit(&pool, "scoped-only").await);
}

#[tokio::test]
#[ignore = "needs disposable DATABASE_URL"]
async fn completed_action_rechecks_freshness_capabilities_and_pending_revocation() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    register_action_worker(&pool, "acct", "node").await;
    register_action_worker(&pool, "acct", "backup").await;
    execute(&pool, "fresh").await;
    pool.close().await;
    let pool = PgPool::connect(&url).await.expect("restart");
    for stale in [
        "UPDATE nodes SET last_heartbeat_at = now() - interval '2 minutes' WHERE device_id = 'node'",
        "UPDATE nodes SET session_checked_at = now() - interval '2 minutes' WHERE device_id = 'node'",
    ] {
        sqlx::query(stale)
            .execute(&pool)
            .await
            .expect("stale worker");
        assert!(!hit(&pool, "fresh").await);
        register_action_worker(&pool, "acct", "node").await;
    }
    let mut tx = pool.begin().await.expect("start revocation");
    sqlx::query("UPDATE nodes SET status = 'revoked' WHERE device_id = 'node'")
        .execute(&mut *tx)
        .await
        .expect("hold revocation lock");
    assert!(!hit(&pool, "fresh").await);
    tx.rollback().await.expect("restore worker");
    let mut caps = ready_caps();
    caps.cpu_usage_percent = Some(71);
    db::update_node_heartbeat(
        &pool,
        "node",
        DeviceRole::Node,
        None,
        &caps,
        ready_budget(true),
    )
    .await
    .expect("telemetry");
    assert!(hit(&pool, "fresh").await);
    caps.allow_shell = !caps.allow_shell;
    db::update_node_heartbeat(
        &pool,
        "node",
        DeviceRole::Node,
        None,
        &caps,
        ready_budget(true),
    )
    .await
    .expect("policy change");
    assert!(!hit(&pool, "fresh").await);
}
