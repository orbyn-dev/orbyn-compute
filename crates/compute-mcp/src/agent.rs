//! CLI and MCP share a single candidate verification and cost reporting path.
mod diagnostics;
use crate::{
    JobKeyStore, McpError, McpHubBackend, TaskRegistry,
    protocol::ToolDefinition,
    tools::{handle_compute_fanout, is_terminal_job_state},
};
use compute_contracts::{JobState, JobStatusResponse, ShardSpec, ShardState};
use compute_core::optimization::{self, Estimate};
use compute_node::changes::{self, ChangeRequest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::PathBuf, time::Duration};

pub fn definitions() -> Vec<ToolDefinition> {
    let estimate = json!({"type":"object","required":["work_ms"],"properties":{
        "work_ms":{"type":"integer","minimum":1},"setup_ms":{"type":"integer","minimum":0},
        "queue_ms":{"type":"integer","minimum":0},"transfer_ms":{"type":"integer","minimum":0},
        "target_ms":{"type":"integer","minimum":1},"max_shards":{"type":"integer","minimum":1,"maximum":64},
        "preference":{"enum":["balanced","fastest","economy","idle_only"]}}});
    let job = json!({"type":"object","required":["job_id"],"properties":{"job_id":{"type":"string"},"timeout_secs":{"type":"integer","minimum":1,"maximum":3600}}});
    [
        ("compute_change","Open, checkpoint, compose, inspect, expire or export a local change. Export creates a local review branch.",json!({"type":"object","required":["dir","request"],"properties":{"dir":{"type":"string"},"request":{"type":"object","required":["op"],"properties":{"op":{"enum":["open","checkpoint","compose","inspect","export","expire"]}}}}})),
        ("compute_verify","Verify pinned revisions. Policy maps check names to command, digest-pinned image, os and arch. The built-in thread_budget reads workers and threads with a limit of eight.",json!({"type":"object","required":["dir","candidate"],"properties":{"dir":{"type":"string"},"candidate":{"type":"string"},"compare_base":{"type":"boolean"},"detach":{"type":"boolean"},"resume":{"type":"string"},"policy":{"type":"object"},"timeout_secs":{"type":"integer","minimum":1,"maximum":3600}}})),
        ("compute_wait","Wait up to the deadline for a submitted job. A timeout does not cancel shared work.",job.clone()),
        ("compute_explain","Report per-shard execution, reuse, cost and outcome.",job),
        ("compute_estimate","Estimate latency and worker time for available fleet capacity.",estimate.clone()),
        ("compute_optimize","Select the lowest worker time meeting a latency target.",estimate),
        ("compute_efficiency","Summarize execution time and reuse for up to 100 recent jobs.",json!({"type":"object","properties":{"limit":{"type":"integer","minimum":1,"maximum":100}}})),
    ].into_iter().map(|(name,description,input_schema)|ToolDefinition{name:name.into(),description:description.into(),input_schema}).collect()
}

fn invalid(reason: &str) -> McpError {
    McpError::InvalidParams(reason.into())
}
fn timeout() -> u64 {
    300
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobQuery {
    job_id: String,
    #[serde(default = "timeout")]
    timeout_secs: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification {
    dir: PathBuf,
    candidate: String,
    #[serde(default)]
    detach: bool,
    #[serde(default)]
    compare_base: bool,
    #[serde(default)]
    resume: Option<String>,
    #[serde(default)]
    policy: BTreeMap<String, Check>,
    #[serde(default = "timeout")]
    timeout_secs: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Check {
    #[serde(default)]
    deterministic: bool,
    image: String,
    command: Vec<String>,
    os: String,
    arch: String,
}

fn deadline(seconds: u64) -> Result<tokio::time::Instant, McpError> {
    if !(1..=3600).contains(&seconds) {
        return Err(invalid("timeout_secs must be 1..=3600"));
    }
    Ok(tokio::time::Instant::now() + Duration::from_secs(seconds))
}
fn summary(job: &JobStatusResponse) -> Value {
    let shards:Vec<_>=job.shards.iter().map(|s|json!({"id":s.shard_id,"state":s.state,"attempt":s.attempt,
        "worker":s.assigned_device_id,"duration_ms":s.duration_ms,"cached":s.cache_hit,"source":s.cached_from_job_id,"reuse":if s.cache_hit {"matching_action"} else {"no_hit_reported"},
        "timings":s.timings,"queue_ms":s.queue_ms,"first_failure_ms":s.first_failure_ms,
        "delivery":s.delivery,"producer_device_id":s.producer_device_id,
        "output":s.output_digest,"exit_code":s.exit_code})).collect();
    json!({"job_id":job.job_id,"state":job.state,"terminal":is_terminal_job_state(job.state),
        "passed":job.state==JobState::Completed && !shards.is_empty() && job.shards.iter().all(|s|s.state==ShardState::Completed && s.exit_code==Some(0)),
        "worker_ms":job.shards.iter().filter(|s|!s.cache_hit).filter_map(|s|s.duration_ms).fold(0u64,u64::saturating_add),
        "shards":shards})
}
async fn wait(
    backend: &dyn McpHubBackend,
    id: &str,
    end: tokio::time::Instant,
    verify: Option<&Verification>,
) -> Result<Value, McpError> {
    loop {
        if let Some(v) = verify
            && let Err(e) = validate(v).await
        {
            return Err(e);
        }
        let Ok(result) = tokio::time::timeout_at(end, backend.get_job(id)).await else {
            return Ok(json!({"job_id":id,"passed":false,"terminal":false,"timed_out":true}));
        };
        let job = result?;
        if job.job_id != id {
            return Err(invalid("mismatched Hub job ID"));
        }
        if tokio::time::Instant::now() >= end {
            let mut response = summary(&job);
            response["passed"] = json!(false);
            response["terminal"] = json!(false);
            response["timed_out"] = json!(true);
            return Ok(response);
        }
        if is_terminal_job_state(job.state) {
            return Ok(summary(&job));
        }
        tokio::time::sleep_until(end.min(tokio::time::Instant::now() + Duration::from_millis(500)))
            .await;
    }
}

async fn validate(v: &Verification) -> Result<changes::Candidate, McpError> {
    let (root, id) = (v.dir.clone(), v.candidate.clone());
    Ok(
        tokio::task::spawn_blocking(move || changes::validate_candidate(&root, &id))
            .await
            .map_err(|e| McpError::Internal(e.to_string()))??,
    )
}
fn budget(dir: &std::path::Path) -> Result<Value, McpError> {
    let read = |name: &str| -> Result<u64, McpError> {
        let path = dir.join(name);
        if std::fs::metadata(&path)?.len() > 32 {
            return Err(invalid("oversized thread budget input"));
        }
        std::fs::read_to_string(path)?
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| invalid("expected positive worker and thread counts"))
    };
    let total = read("workers")?
        .checked_mul(read("threads")?)
        .ok_or_else(|| invalid("thread count overflow"))?;
    Ok(json!({"check":"thread_budget","observed":total,"limit":8,"passed":total<=8}))
}

// The generic uploader excludes build metadata. A tracked entry at one of
// those paths would make its workspace differ from the claimed Git tree.
fn ensure_complete_upload(root: &std::path::Path) -> Result<(), McpError> {
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for item in std::fs::read_dir(dir)? {
            let entry = item?;
            let ty = entry.file_type()?;
            if ty.is_symlink()
                || [".git", "target", "node_modules", ".orbyn", ".orbyn-deps"]
                    .iter()
                    .any(|n| entry.file_name() == *n)
            {
                return Err(invalid(
                    "a tracked path is excluded by the workspace uploader",
                ));
            }
            if ty.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    Ok(())
}

fn origin(backend: &dyn McpHubBackend) -> Result<String, McpError> {
    let identity = backend.load_identity()?;
    let origin_digest = blake3::hash(&serde_json::to_vec(&(
        &identity.account_id,
        &identity.device_id,
        &identity.hub_url,
        &identity.engine_url,
    ))?)
    .to_hex()
    .to_string();
    Ok(origin_digest)
}

// Git metadata alone must never authorize cancellation of an arbitrary Hub job.
fn authenticate(
    key: &compute_crypto::JobKey,
    id: &str,
    saved: &changes::Subscription,
) -> Result<String, McpError> {
    let payload = serde_json::to_vec(&(
        "compute-subscription-v1",
        id,
        &saved.job_id,
        &saved.origin_digest,
        &saved.request_digest,
    ))?;
    Ok(blake3::keyed_hash(key.as_bytes(), &payload)
        .to_hex()
        .to_string())
}

fn quarantine_marker(keys: &JobKeyStore, origin: &str) -> Result<PathBuf, McpError> {
    let root = keys
        .audit_dir
        .as_ref()
        .ok_or_else(|| invalid("deterministic verification requires persistent client storage"))?;
    std::fs::create_dir_all(root).map_err(|_| invalid("cannot open verification storage"))?;
    let probe = root.join(format!("verification-{}.probe", uuid::Uuid::new_v4()));
    quarantine(&probe)?;
    std::fs::remove_file(probe).map_err(|_| invalid("cannot clear verification storage probe"))?;
    Ok(root.join(format!("verification-{origin}.blocked")))
}

fn blocked(marker: &std::path::Path) -> Result<bool, McpError> {
    match std::fs::symlink_metadata(marker) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(invalid("cannot read verification quarantine")),
    }
}

fn quarantine(marker: &std::path::Path) -> Result<(), McpError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x80000000); // FILE_FLAG_WRITE_THROUGH
    }
    match options.open(marker) {
        Ok(file) => {
            file.sync_all()
                .map_err(|_| invalid("cannot sync verification quarantine"))?;
            #[cfg(unix)]
            std::fs::File::open(
                marker
                    .parent()
                    .ok_or_else(|| invalid("missing storage directory"))?,
            )
            .and_then(|d| d.sync_all())
            .map_err(|_| invalid("cannot sync verification directory"))?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => Err(invalid("cannot persist verification quarantine")),
    }
}

fn row<'a>(report: &'a Value, entry: &Value) -> Option<&'a Value> {
    report["shards"]
        .as_array()?
        .iter()
        .find(|s| s["id"] == entry["id"])
}

fn complete(report: &Value, names: &[Value]) -> bool {
    report["terminal"] == true
        && report["shards"]
            .as_array()
            .is_some_and(|rows| rows.len() == names.len())
        && names
            .iter()
            .all(|n| row(report, n).is_some_and(|s| s["exit_code"].is_i64()))
}

fn uncached(report: &Value) -> bool {
    report["shards"].as_array().is_some_and(|rows| {
        rows.iter()
            .all(|s| s["cached"] == false && s["source"].is_null())
    })
}

async fn track(
    keys: &JobKeyStore,
    v: &Verification,
    id: &str,
    digest: &str,
    origin: &str,
    persistent: bool,
) -> Result<String, McpError> {
    let mut saved = changes::Subscription {
        authentication: String::new(),
        job_id: id.into(),
        request_digest: digest.into(),
        origin_digest: origin.into(),
    };
    let key = keys
        .get(id)
        .await
        .ok_or_else(|| invalid("missing verification key"))?;
    saved.authentication = authenticate(&key, &v.candidate, &saved)?;
    if persistent {
        let root = keys
            .audit_dir
            .as_ref()
            .ok_or_else(|| invalid("persistent job key storage required"))?;
        let stored = compute_node::client::FileJobKeyStore::new(root)
            .load_key(id)?
            .ok_or_else(|| invalid("job key persistence failed"))?;
        if authenticate(&stored, &v.candidate, &saved)? != saved.authentication {
            return Err(invalid("persisted job key mismatch"));
        }
    }
    Ok(changes::subscribe(&v.dir, &v.candidate, &saved)?)
}

async fn cancel_unconfirmed(backend: &dyn McpHubBackend, id: &str) -> Option<Value> {
    backend.cancel_job(id).await.err().map(
        |_| json!({"job_id":id,"cancellation_unconfirmed":true,"passed":false,"advisory":true}),
    )
}

async fn verify(
    backend: &dyn McpHubBackend,
    keys: &JobKeyStore,
    tasks: &TaskRegistry,
    v: Verification,
) -> Result<Value, McpError> {
    let end = deadline(v.timeout_secs)?;
    let (root, id) = (v.dir.clone(), v.candidate.clone());
    let snapshot = tokio::task::spawn_blocking(move || changes::materialize(&root, &id))
        .await
        .map_err(|e| McpError::Internal(e.to_string()))??;
    let candidate = &snapshot.candidate;
    if candidate.checks.is_empty() {
        return Err(invalid("candidate has no checks"));
    }
    let mut checks = Vec::new();
    let mut shards = Vec::new();
    let mut names = Vec::new();
    for name in &candidate.checks {
        if name == "thread_budget" {
            let mut result = budget(snapshot.path())?;
            if result["passed"] == false && candidate.revisions.len() > 1 {
                let root = v.dir.clone();
                let pinned = candidate.clone();
                let detail = tokio::task::spawn_blocking(move || {
                    let mut passing = Vec::new();
                    let mut unresolved = Vec::new();
                    for (i, tip) in pinned.revisions.iter().enumerate() {
                        if i >= 8 || pinned.dependencies.iter().any(|edge| edge[1] == *tip) {
                            unresolved.push(tip);
                            continue;
                        }
                        match changes::budget_inputs(&root, &pinned.id, tip) {
                            Ok([a, b]) if a.saturating_mul(b) <= 8 => passing.push([tip]),
                            Ok(_) => (),
                            Err(_) => unresolved.push(tip),
                        }
                    }
                    json!({"passing_subsets":passing,"unresolved":unresolved})
                })
                .await
                .map_err(|e| McpError::Internal(e.to_string()))?;
                result["passing_subsets"] = detail["passing_subsets"].clone();
                result["unresolved"] = detail["unresolved"].clone();
            }
            checks.push(result);
            continue;
        }
        let c = v
            .policy
            .get(name)
            .ok_or_else(|| invalid("missing policy for a required check"))?;
        if !c.image.rsplit_once("@sha256:").is_some_and(|(name, d)| {
            !name.is_empty() && d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit())
        }) || c.os.is_empty()
            || c.arch.is_empty()
            || c.command.is_empty()
        {
            return Err(invalid(
                "verification needs explicit os, arch, command and immutable image",
            ));
        }
        let id = format!("check-{}", shards.len());
        names.push(json!({"id":id,"check":name,"image":c.image,"os":c.os,"arch":c.arch}));
        shards.push(json!({"id":id,"use_action_cache":c.deterministic,"command":c.command,"image":c.image,"no_warm_cache":true,
            "constraints":{"os":c.os,"arch":c.arch,"sandbox":"container","network_bridge":false,"timeout_secs":v.timeout_secs}}));
    }
    let mut passed = checks.iter().all(|c| c["passed"] == true);
    let mut remote = Value::Null;
    let mut subscription = None;
    let mut audit = Value::Null;
    let deterministic = !shards.is_empty() && shards.iter().all(|s| s["use_action_cache"] == true);
    let bound_origin = if shards.is_empty() {
        None
    } else {
        Some(origin(backend)?)
    };
    let marker = if deterministic {
        Some(quarantine_marker(
            keys,
            bound_origin
                .as_deref()
                .ok_or_else(|| invalid("missing verification origin"))?,
        )?)
    } else {
        None
    };
    let quarantined = marker.as_deref().map(blocked).transpose()?.unwrap_or(false);
    if quarantined || !deterministic {
        for shard in &mut shards {
            shard["use_action_cache"] = json!(false);
        }
    }
    let request_digest = blake3::hash(&serde_json::to_vec(&(
        "compute-verify-v4",
        v.compare_base,
        quarantined,
        &bound_origin,
        candidate,
        &v.policy,
        v.timeout_secs,
    ))?)
    .to_hex()
    .to_string();
    if v.resume.is_some() && (shards.is_empty() || v.detach) {
        return Err(invalid("resume requires remote checks and cannot detach"));
    }
    if !shards.is_empty() && passed {
        ensure_complete_upload(snapshot.path())?;
        if tokio::time::Instant::now() >= end {
            return Err(invalid("verification deadline elapsed before submission"));
        }
        validate(&v).await?;
        let origin_digest = origin(backend)?;
        if bound_origin.as_ref() != Some(&origin_digest) {
            return Err(invalid("verification origin changed"));
        }
        let job_id = if let Some(key) = &v.resume {
            let saved = changes::resume(&v.dir, &v.candidate, key)?;
            if saved.request_digest != request_digest || saved.origin_digest != origin_digest {
                return Err(invalid("subscription policy or origin changed"));
            }
            let secret = keys
                .get(&saved.job_id)
                .await
                .ok_or_else(|| invalid("missing verification key"))?;
            if saved.authentication != authenticate(&secret, &v.candidate, &saved)? {
                return Err(invalid("unauthenticated subscription"));
            }
            subscription = Some(key.clone());
            saved.job_id
        } else {
            let (task, _) = handle_compute_fanout(
                backend, keys, tasks,
                json!({"sync_root":snapshot.path(),"shards":shards,
                "no_warm_cache":true,"use_action_cache":false,"failure_policy":"continue_on_error"}),
            ).await?;
            match track(
                keys,
                &v,
                &task.job_id,
                &request_digest,
                &origin_digest,
                v.detach || deterministic,
            )
            .await
            {
                Ok(key) => subscription = Some(key),
                Err(e) => {
                    if let Some(failure) = cancel_unconfirmed(backend, &task.job_id).await {
                        return Ok(failure);
                    }
                    return Err(e);
                }
            }
            task.job_id
        };
        if v.detach {
            return Ok(
                json!({"candidate":candidate,"subscription":subscription,"job_id":job_id,"request_digest":request_digest,"pending":true,"passed":false,"advisory":true}),
            );
        }
        remote = match wait(backend, &job_id, end, Some(&v)).await {
            Ok(report) => report,
            Err(e) => {
                if let Some(failure) = cancel_unconfirmed(backend, &job_id).await {
                    return Ok(failure);
                }
                return Err(e);
            }
        };
        passed = remote["passed"] == true && complete(&remote, &names);
        if !deterministic || quarantined {
            passed &= uncached(&remote);
        } else if remote["terminal"] == true && tokio::time::Instant::now() < end {
            validate(&v).await?;
            if origin(backend)? != origin_digest {
                return Err(invalid("verification origin changed"));
            }
            for shard in &mut shards {
                shard["use_action_cache"] = json!(false);
            }
            let (fresh, _) = handle_compute_fanout(backend, keys, tasks,
                json!({"sync_root":snapshot.path(),"shards":shards,
                "no_warm_cache":true,"use_action_cache":false,"failure_policy":"continue_on_error"}),
            ).await?;
            if fresh.job_id == job_id {
                return Err(invalid("audit requires a distinct job"));
            }
            let audit_digest = format!("audit-{request_digest}");
            let audit_subscription =
                match track(keys, &v, &fresh.job_id, &audit_digest, &origin_digest, true).await {
                    Ok(key) => key,
                    Err(e) => {
                        if let Some(failure) = cancel_unconfirmed(backend, &fresh.job_id).await {
                            return Ok(failure);
                        }
                        return Err(e);
                    }
                };
            let independent = match wait(backend, &fresh.job_id, end, Some(&v)).await {
                Ok(report) => report,
                Err(e) => {
                    if let Some(failure) = cancel_unconfirmed(backend, &fresh.job_id).await {
                        return Ok(failure);
                    }
                    return Err(e);
                }
            };
            if independent["terminal"] != true
                && let Some(failure) = cancel_unconfirmed(backend, &fresh.job_id).await
            {
                return Ok(failure);
            }
            let comparable = complete(&remote, &names)
                && complete(&independent, &names)
                && uncached(&independent);
            let same = comparable
                && remote["state"] == independent["state"]
                && names.iter().all(|entry| {
                    match (row(&remote, entry), row(&independent, entry)) {
                        (Some(a), Some(b)) => {
                            a["state"] == b["state"] && a["exit_code"] == b["exit_code"]
                        }
                        _ => false,
                    }
                });
            if independent["terminal"] == true && !same {
                quarantine(
                    marker
                        .as_deref()
                        .ok_or_else(|| invalid("missing quarantine storage"))?,
                )?;
            }
            passed &= same && independent["passed"] == true;
            audit = json!({"subscription":audit_subscription,"independent":independent,"matched":same,"comparable":comparable});
        } else {
            passed = false;
        }
        if origin(backend)? != origin_digest {
            return Err(invalid("verification origin changed"));
        }
    }
    let now_blocked = marker.as_deref().map(blocked).transpose()?.unwrap_or(false);
    if now_blocked != quarantined {
        passed = false;
    }
    let missing: Vec<_> = names
        .iter()
        .filter(|n| {
            row(&remote, n).is_none_or(|r| r["exit_code"].is_null())
                || (deterministic
                    && !quarantined
                    && row(&audit["independent"], n).is_none_or(|r| r["exit_code"].is_null()))
        })
        .map(|n| &n["check"])
        .collect();
    let first_failure = names
        .iter()
        .find(|n| {
            [&remote, &audit["independent"]].iter().any(|report| {
                row(report, n)
                    .is_some_and(|r| r["exit_code"].as_i64().is_some_and(|code| code != 0))
            })
        })
        .map(|n| &n["check"]);
    let mut failure_location = None;
    let mut comparison = Value::Null;
    if let Some(entry) = names.iter().find(|n| Some(&n["check"]) == first_failure) {
        let report = if audit["independent"]["terminal"] == true {
            &audit["independent"]
        } else {
            &remote
        };
        if row(report, entry).is_some_and(|r| r["exit_code"].as_i64().is_some_and(|c| c != 0)) {
            failure_location =
                diagnostics::location(backend, keys, snapshot.path(), report, entry, end).await;
            if v.compare_base
                && deterministic
                && !now_blocked
                && audit["matched"] == true
                && tokio::time::Instant::now() < end
            {
                let scope = diagnostics::Comparison {
                    backend,
                    keys,
                    tasks,
                    v: &v,
                    end,
                    digest: &request_digest,
                    origin: bound_origin
                        .as_deref()
                        .ok_or_else(|| invalid("missing origin"))?,
                    names: &names,
                    shards: &shards,
                    previous: [&remote, &audit["independent"]],
                };
                comparison = scope
                    .run(entry, failure_location.as_ref())
                    .await
                    .unwrap_or_else(|_| json!({"unavailable":true}));
            }
        }
    }
    let current = validate(&v).await?;
    if current.tree != candidate.tree
        || current.base != candidate.base
        || current.revisions != candidate.revisions
    {
        return Err(invalid("candidate changed during verification"));
    }
    let timed_out = tokio::time::Instant::now() >= end;
    passed &= !timed_out;
    let digest = blake3::hash(&serde_json::to_vec(&(
        &request_digest,
        &checks,
        &remote,
        &audit,
        &failure_location,
        &comparison,
        now_blocked,
        passed,
    ))?);
    Ok(
        json!({"candidate":candidate,"subscription":subscription,"request_digest":request_digest,"evidence_digest":digest.to_hex().as_str(),"local":checks,"policy":names,"remote":remote,"audit":audit,"quarantined":now_blocked,"timed_out":timed_out,"missing_checks":missing,"failure_location":failure_location,"base_comparison":comparison,"first_failed_check":first_failure,"passed":passed,"advisory":true}),
    )
}

pub async fn dispatch(
    backend: &dyn McpHubBackend,
    keys: &JobKeyStore,
    tasks: &TaskRegistry,
    name: &str,
    args: Value,
) -> Result<Value, McpError> {
    match name {
        "compute_change" => {
            #[derive(Deserialize)]
            struct Input {
                dir: PathBuf,
                request: ChangeRequest,
            }
            let input: Input = serde_json::from_value(args)?;
            let (response, obsolete) = tokio::task::spawn_blocking(move || {
                let before = matches!(input.request, ChangeRequest::Expire { .. });
                let mut obsolete = if before {
                    changes::affected_subscriptions(&input.dir, &input.request)?
                } else {
                    Vec::new()
                };
                let response = changes::execute(&input.dir, input.request.clone())?;
                if matches!(input.request, ChangeRequest::Checkpoint { .. })
                    && matches!(response, changes::ChangeResponse::Revision { .. })
                {
                    obsolete = changes::affected_subscriptions(&input.dir, &input.request)?;
                }
                Ok::<_, compute_node::NodeError>((response, obsolete))
            })
            .await
            .map_err(|e| McpError::Internal(e.to_string()))??;
            let mut value = serde_json::to_value(response)?;
            if !obsolete.is_empty() {
                let current = origin(backend).ok();
                let mut pending = 0;
                for (id, saved) in obsolete {
                    if current.as_ref() != Some(&saved.origin_digest)
                        || !keys.get(&saved.job_id).await.is_some_and(|key| {
                            authenticate(&key, &id, &saved)
                                .is_ok_and(|mac| mac == saved.authentication)
                        })
                    {
                        pending += 1;
                        continue;
                    }
                    let result = tokio::time::timeout(Duration::from_secs(5), async {
                        let job = backend.get_job(&saved.job_id).await?;
                        if !is_terminal_job_state(job.state) {
                            backend.cancel_job(&saved.job_id).await?;
                        }
                        Ok::<_, McpError>(())
                    })
                    .await;
                    if !matches!(result, Ok(Ok(()))) {
                        pending += 1;
                    }
                }
                value["unconfirmed_cancellations"] = json!(pending);
            }
            Ok(value)
        }
        "compute_verify" => verify(backend, keys, tasks, serde_json::from_value(args)?).await,
        "compute_estimate" | "compute_optimize" => {
            let input: Estimate = serde_json::from_value(args)?;
            let fleet = backend.list_nodes().await?;
            let capacity = optimization::live_capacity(&fleet.nodes, &ShardSpec::default());
            let plan = optimization::recommend(&input, &capacity)
                .ok_or_else(|| invalid("positive work and available capacity required"))?;
            Ok(serde_json::to_value(plan)?)
        }
        "compute_explain" | "compute_wait" => {
            let q: JobQuery = serde_json::from_value(args)?;
            if q.job_id.is_empty() {
                return Err(invalid("missing job_id"));
            }
            if name == "compute_explain" {
                return Ok(summary(&backend.get_job(&q.job_id).await?));
            }
            wait(backend, &q.job_id, deadline(q.timeout_secs)?, None).await
        }
        "compute_efficiency" => {
            let limit = args
                .get("limit")
                .map(|n| n.as_u64().unwrap_or(0))
                .unwrap_or(20);
            if !(1..=100).contains(&limit) {
                return Err(invalid("limit must be 1..=100"));
            }
            let jobs = backend.list_jobs(Some(limit as usize)).await?.jobs;
            let (mut cached, mut measured, mut unknown, mut worker_ms) = (0u64, 0u64, 0u64, 0u64);
            for job in jobs.iter().take(limit as usize) {
                for s in backend.get_job(&job.job_id).await?.shards {
                    if s.cache_hit {
                        cached += 1;
                    } else if let Some(ms) = s.duration_ms {
                        worker_ms = worker_ms.saturating_add(ms);
                        measured += 1;
                    } else {
                        unknown += 1;
                    }
                }
            }
            Ok(
                json!({"jobs":jobs.len().min(limit as usize),"reused":cached,"measured":measured,"unmeasured":unknown,"worker_ms":worker_ms}),
            )
        }
        _ => Err(McpError::MethodNotFound(name.into())),
    }
}
