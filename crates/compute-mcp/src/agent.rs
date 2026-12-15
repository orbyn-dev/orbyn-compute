//! CLI and MCP share a single candidate verification and cost reporting path.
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
        ("compute_verify","Verify pinned revisions. Policy maps check names to command, digest-pinned image, os and arch. The built-in thread_budget reads workers and threads with a limit of eight.",json!({"type":"object","required":["dir","candidate"],"properties":{"dir":{"type":"string"},"candidate":{"type":"string"},"detach":{"type":"boolean"},"resume":{"type":"string"},"policy":{"type":"object"},"timeout_secs":{"type":"integer","minimum":1,"maximum":3600}}})),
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
        "worker":s.assigned_device_id,"duration_ms":s.duration_ms,"cached":s.cache_hit,"source":s.cached_from_job_id,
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
            backend.cancel_job(id).await?;
            return Err(e);
        }
        let Ok(result) = tokio::time::timeout_at(end, backend.get_job(id)).await else {
            return Ok(json!({"job_id":id,"passed":false,"terminal":false,"timed_out":true}));
        };
        let job = result?;
        if job.job_id != id {
            return Err(invalid("mismatched Hub job ID"));
        }
        if is_terminal_job_state(job.state) {
            return Ok(summary(&job));
        }
        if tokio::time::Instant::now() >= end {
            let mut response = summary(&job);
            response["timed_out"] = json!(true);
            return Ok(response);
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
    let request_digest = blake3::hash(&serde_json::to_vec(&(
        "compute-verify-v1",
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
            let mut saved = changes::Subscription {
                authentication: String::new(),
                job_id: task.job_id.clone(),
                request_digest: request_digest.clone(),
                origin_digest,
            };
            let Some(key) = keys.get(&task.job_id).await else {
                backend.cancel_job(&task.job_id).await?;
                return Err(invalid("missing verification key"));
            };
            saved.authentication = authenticate(&key, &v.candidate, &saved)?;
            match changes::subscribe(&v.dir, &v.candidate, &saved) {
                Ok(key) => subscription = Some(key),
                Err(e) => {
                    backend.cancel_job(&task.job_id).await?;
                    return Err(e.into());
                }
            }
            task.job_id
        };
        if v.detach {
            return Ok(
                json!({"candidate":candidate,"subscription":subscription,"job_id":job_id,"request_digest":request_digest,"pending":true,"passed":false,"advisory":true}),
            );
        }
        remote = wait(backend, &job_id, end, Some(&v)).await?;
        passed = remote["passed"] == true
            && remote["shards"].as_array().is_some_and(|rows| {
                rows.len() == names.len()
                    && names
                        .iter()
                        .all(|entry| rows.iter().any(|r| r["id"] == entry["id"]))
            });
    }
    let current = validate(&v).await?;
    if current.tree != candidate.tree
        || current.base != candidate.base
        || current.revisions != candidate.revisions
    {
        return Err(invalid("candidate changed during verification"));
    }
    let digest = blake3::hash(&serde_json::to_vec(&(
        &request_digest,
        &checks,
        &remote,
        passed,
    ))?);
    Ok(
        json!({"candidate":candidate,"subscription":subscription,"request_digest":request_digest,"evidence_digest":digest.to_hex().as_str(),"local":checks,"policy":names,"remote":remote,"passed":passed,"advisory":true}),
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
