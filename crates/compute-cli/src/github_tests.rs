use super::*;
use axum::{Json, Router, body::Bytes, http::Uri};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BASE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OTHER: &str = "cccccccccccccccccccccccccccccccccccccccc";

fn args() -> Args {
    Args {
        repository: "sample/project".into(),
        event: "pull_request".into(),
        payload: PathBuf::new(),
        workflow_id: 11,
        run_id: 22,
        app_id: 33,
        check_id: None,
        supersede: None,
    }
}

fn payload() -> Value {
    json!({"repository":{"full_name":"sample/project"},"action":"synchronize","number":7,
        "pull_request":{"head":{"sha":HEAD},"base":{"ref":"main","sha":BASE}}})
}

fn workflow() -> Value {
    json!({"id":22,"workflow_id":11,"repository":{"full_name":"sample/project"},
        "event":"pull_request","head_sha":HEAD,"path":WORKFLOW,"run_attempt":2,"run_number":77,
        "pull_requests":[{"number":7,"head":{"sha":HEAD},"base":{"ref":"main","sha":BASE}}],
        "status":"completed","conclusion":"success"})
}

#[test]
fn rejects_mismatched_repository_event_workflow_ref_and_commit() {
    let args = args();
    let payload = payload();
    let target = Target::parse(&args, &payload).expect("valid PR");
    assert_eq!(target.validate_run(&workflow()).expect("valid run"), 2);
    for path in [
        "/event",
        "/repository/full_name",
        "/head_sha",
        "/workflow_id",
        "/path",
        "/pull_requests/0/head/sha",
        "/pull_requests/0/base/sha",
        "/pull_requests/0/number",
    ] {
        let mut run = workflow();
        *run.pointer_mut(path).expect("fixture field") = json!(OTHER);
        assert!(target.validate_run(&run).is_err(), "{path}");
    }
    for path in [
        "/repository/full_name",
        "/action",
        "/pull_request/head/sha",
        "/pull_request/base/ref",
    ] {
        let mut bad = payload.clone();
        *bad.pointer_mut(path).expect("fixture field") = json!("../bad");
        assert!(Target::parse(&args, &bad).is_err(), "{path}");
    }
}

#[test]
fn merge_groups_require_exact_queue_branch_and_disallow_supersession() {
    let mut args = args();
    args.event = "merge_group".into();
    let event = json!({"repository":{"full_name":"sample/project"},"action":"checks_requested",
        "merge_group":{"head_sha":HEAD,"base_sha":BASE,"head_ref":"refs/heads/gh-readonly-queue/main/pr-7",
        "base_ref":"refs/heads/main"}});
    let target = Target::parse(&args, &event).expect("valid group");
    let mut run = workflow();
    run["event"] = json!("merge_group");
    run["pull_requests"] = json!([]);
    run["head_branch"] = json!("gh-readonly-queue/main/pr-7");
    assert!(target.validate_run(&run).is_ok());
    run["head_branch"] = json!("gh-readonly-queue/main/pr-8");
    assert!(target.validate_run(&run).is_err());
    args.supersede = Some(42);
    assert!(Target::parse(&args, &event).is_err());
}

#[test]
fn cancellation_only_accepts_older_same_app_and_pr() {
    let args = args();
    let event = payload();
    let target = Target::parse(&args, &event).expect("valid PR");
    let mut check = json!({"id":1,"app":{"id":33},"name":NAME,"head_sha":OTHER,"status":"in_progress",
        "external_id":format!("orbyn:11:7:20:1:{OTHER}:{BASE}")});
    assert!(target.supersedable(&check, 1).is_ok());
    check["app"]["id"] = json!(99);
    assert!(target.supersedable(&check, 1).is_err());
    check["app"]["id"] = json!(33);
    for identity in ["11:8:20", "11:7:23", "99:7:20"] {
        check["external_id"] = json!(format!("orbyn:{identity}:1:{OTHER}:{BASE}"));
        assert!(target.supersedable(&check, 1).is_err());
    }
}

#[derive(Clone, Copy, Debug)]
enum Scenario {
    Success,
    MovedBase,
    MovedHead,
    ChangedWorkflow,
    Superseded,
    Skipped,
    NewAttempt,
    Failed,
    Pending,
}

#[tokio::test]
async fn only_current_complete_evidence_can_publish_success() {
    for scenario in [
        Scenario::Success,
        Scenario::MovedBase,
        Scenario::MovedHead,
        Scenario::ChangedWorkflow,
        Scenario::Superseded,
        Scenario::Skipped,
        Scenario::NewAttempt,
        Scenario::Failed,
        Scenario::Pending,
    ] {
        let args = args();
        let event = payload();
        let target = Target::parse(&args, &event).expect("valid PR");
        let writes = Arc::new(Mutex::new(Vec::new()));
        let captured = writes.clone();
        let reads = Arc::new(AtomicUsize::new(0));
        let app = Router::new().fallback(move |method: Method, uri:Uri, body:Bytes| {
            let writes = captured.clone();
            let reads = reads.clone();
            async move {
                let pass = reads.load(Ordering::SeqCst);
                let result = match uri.path() {
                    "/git/ref/heads/main" => {
                        let moved = matches!(scenario,Scenario::MovedBase) && pass > 0;
                        json!({"object":{"sha":if moved {OTHER} else {BASE}}})
                    }
                    "/pulls/7" => {
                        let moved = matches!(scenario,Scenario::MovedHead) && pass > 0;
                        json!({"state":"open","head":{"sha":if moved {OTHER} else {HEAD}},
                            "base":{"sha":BASE,"ref":"main","repo":{"full_name":"sample/project"}}})
                    }
                    "/contents/.github/workflows/compute.yml" => {
                        let contents = if matches!(scenario,Scenario::ChangedWorkflow) {b"changed".as_slice()} else {APPROVED};
                        json!({"type":"file","encoding":"base64","content":STANDARD.encode(contents)})
                    }
                    "/actions/workflows/11/runs" => {
                        reads.fetch_add(1,Ordering::SeqCst);
                        let mut run = workflow();
                        if matches!(scenario,Scenario::NewAttempt) && pass > 0 { run["run_attempt"] = json!(3); }
                        if matches!(scenario,Scenario::Failed) { run["conclusion"] = json!("failure"); }
                        if matches!(scenario,Scenario::Pending) { run["status"] = json!("in_progress"); run["conclusion"] = Value::Null; }
                        let mut runs = vec![run];
                        if matches!(scenario,Scenario::Superseded) {
                            let mut newer = workflow();
                            newer["id"] = json!(23);
                            newer["run_number"] = json!(78);
                            runs.push(newer);
                        }
                        json!({"total_count":runs.len(),"workflow_runs":runs})
                    }
                    "/actions/runs/22/attempts/2/jobs" => {
                        let mut entries = ["Rust and Postgres","Desktop and Web"].map(|name|
                            json!({"name":name,"status":"completed","conclusion":"success","head_sha":HEAD,"run_id":22}));
                        if matches!(scenario,Scenario::Skipped) {entries[0]["conclusion"] = json!("skipped");}
                        json!({"total_count":2,"jobs":entries})
                    }
                    "/check-runs" | "/check-runs/44" => {
                        let body:Value = serde_json::from_slice(&body).expect("check mutation");
                        writes.lock().expect("capture").push((method,body.clone()));
                        json!({"id":44,"app":{"id":33},"head_sha":HEAD,"name":NAME,
                            "external_id":format!("orbyn:11:7:22:2:{HEAD}:{BASE}"),"status":body["status"],"conclusion":body["conclusion"]})
                    }
                    other => panic!("unexpected request {other}"),
                };
                Json(result)
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listen");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        let result = Api {
            client: Client::new(),
            url,
        }
        .reconcile(&target)
        .await;
        server.abort();
        let _ = server.await;
        let writes = writes.lock().expect("writes");
        let successes = writes
            .iter()
            .filter(|(method, body)| *method == Method::PATCH && body["conclusion"] == "success")
            .count();
        assert_eq!(
            successes,
            usize::from(matches!(scenario, Scenario::Success)),
            "{scenario:?}: {result:?}"
        );
        match scenario {
            Scenario::Success => assert_eq!(result.expect("success"), (44, "success")),
            Scenario::Failed => assert_eq!(result.expect("failed check"), (44, "failure")),
            Scenario::Pending => assert_eq!(result.expect("in progress"), (44, "in_progress")),
            _ => assert!(result.is_err(), "{scenario:?}"),
        }
    }
}
