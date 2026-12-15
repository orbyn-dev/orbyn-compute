//! Best-effort diagnostics cannot promote a failing candidate.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use compute_crypto::SealedPayload;
use std::path::Path;

fn signature(root: &Path, text: &str) -> Option<Value> {
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let Some(rest) = line.strip_prefix("error[E") else {
            continue;
        };
        let (code, _) = rest.split_once("]:")?;
        if code.len() != 4 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let span = lines.next()?.trim().strip_prefix("--> ")?;
        let mut fields = span.rsplitn(3, ':');
        let column = fields.next()?.parse::<u32>().ok()?;
        let line = fields.next()?.parse::<u32>().ok()?;
        let path = fields.next()?;
        if line == 0
            || column == 0
            || path.len() > 256
            || !path.ends_with(".rs")
            || path.split('/').any(|s| {
                s.is_empty()
                    || s.starts_with('.')
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
            || !root.join(path).is_file()
        {
            return None;
        }
        return Some(json!({"code":format!("E{code}"),"path":path,"line":line,"column":column}));
    }
    None
}

fn contiguous(attempt: Option<u64>, frames: impl Iterator<Item = (u64, u64)>) -> bool {
    if attempt != Some(1) {
        return false;
    }
    let mut lease = None;
    for (i, (current, seq)) in frames.enumerate() {
        if current == 0 || lease.is_some_and(|l| l != current) || seq != i as u64 + 1 {
            return false;
        }
        lease = Some(current);
    }
    lease.is_some()
}

pub(super) async fn location(
    backend: &dyn McpHubBackend,
    keys: &JobKeyStore,
    root: &Path,
    report: &Value,
    entry: &Value,
    end: tokio::time::Instant,
) -> Option<Value> {
    let job = report["job_id"].as_str()?;
    let shard = entry["id"].as_str()?;
    let key = keys.get(job).await?;
    let page = tokio::time::timeout_at(end, backend.get_logs(job, None))
        .await
        .ok()?
        .ok()?;
    if page.job_id != job
        || page.has_more
        || page.frames.len() > 256
        || !contiguous(
            row(report, entry)?["attempt"].as_u64(),
            page.frames
                .iter()
                .filter(|f| f.shard_id == shard)
                .map(|f| (f.lease_id, f.seq)),
        )
    {
        return None;
    }
    let mut bytes = Vec::new();
    for frame in page.frames.iter().filter(|f| f.shard_id == shard) {
        if frame.sealed_frame_b64.len() > 100_000 {
            return None;
        }
        let data = B64.decode(frame.sealed_frame_b64.trim()).ok()?;
        let sealed = SealedPayload::from_bytes(&data).ok()?;
        let clear = key
            .open_log_frame(job, shard, frame.lease_id, frame.seq, &sealed)
            .ok()?;
        if bytes.len() + clear.len() > 65536 {
            return None;
        }
        bytes.extend_from_slice(&clear);
    }
    signature(root, std::str::from_utf8(&bytes).ok()?)
}

pub(super) struct Comparison<'a> {
    pub backend: &'a dyn McpHubBackend,
    pub keys: &'a JobKeyStore,
    pub tasks: &'a TaskRegistry,
    pub v: &'a Verification,
    pub end: tokio::time::Instant,
    pub digest: &'a str,
    pub origin: &'a str,
    pub names: &'a [Value],
    pub shards: &'a [Value],
    pub previous: [&'a Value; 2],
}

impl Comparison<'_> {
    pub async fn run(
        &self,
        entry: &Value,
        candidate_location: Option<&Value>,
    ) -> Result<Value, McpError> {
        let (root, id) = (self.v.dir.clone(), self.v.candidate.clone());
        let base = tokio::task::spawn_blocking(move || changes::materialize_base(&root, &id))
            .await
            .map_err(|e| McpError::Internal(e.to_string()))??;
        ensure_complete_upload(base.path())?;
        let current = validate(self.v).await?;
        if current.base != base.candidate.base
            || origin(self.backend)? != self.origin
            || tokio::time::Instant::now() >= self.end
        {
            return Err(invalid("base comparison unavailable"));
        }
        let mut shards = self.shards.to_vec();
        for shard in &mut shards {
            shard["use_action_cache"] = json!(false);
        }
        let (job,_)=handle_compute_fanout(self.backend,self.keys,self.tasks,json!({"sync_root":base.path(),"shards":shards,"no_warm_cache":true,"use_action_cache":false,"failure_policy":"continue_on_error"})).await?;
        let id = &job.job_id;
        if self.previous.iter().any(|r| r["job_id"] == *id) {
            return Err(invalid("base job must be independent"));
        }
        let result=async {
            let subscription=track(self.keys,self.v,id,&format!("base-{}",self.digest),self.origin,true).await?;
            let report=wait(self.backend,id,self.end,Some(self.v)).await?;
            if !complete(&report,self.names) || !uncached(&report) || origin(self.backend)?!=self.origin {return Err(invalid("base evidence incomplete"));}
            let failed=row(&report,entry).is_some_and(|s|s["exit_code"].as_i64().is_some_and(|c|c!=0));
            let span=if failed {location(self.backend,self.keys,base.path(),&report,entry,self.end).await} else {None};
            let same=candidate_location.zip(span.as_ref()).map(|(a,b)|a==b);
            Ok(json!({"base":current.base,"subscription":subscription,"report":report,"same_check_failed":failed,"location":span,"same_rust_diagnostic":same}))
        }.await;
        if result.is_err() {
            let unconfirmed = self.backend.cancel_job(id).await.is_err();
            return Ok(
                json!({"unavailable":true,"job_id":id,"cancellation_unconfirmed":unconfirmed}),
            );
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_initial_contiguous_single_lease_is_eligible() {
        assert!(contiguous(Some(1), [(8, 1), (8, 2)].into_iter()));
        for attempt in [None, Some(0), Some(2)] {
            assert!(!contiguous(attempt, [(8, 1)].into_iter()));
        }
        for frames in [
            vec![],
            vec![(8, 0)],
            vec![(8, 2)],
            vec![(8, 1), (8, 3)],
            vec![(8, 1), (9, 2)],
            vec![(8, 1), (8, 1)],
        ] {
            assert!(!contiguous(Some(1), frames.into_iter()));
        }
    }

    #[test]
    fn reports_only_existing_relative_rust_locations() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let hit = signature(
            root,
            "error[E0308]: private text\n --> src/agent.rs:5:7\nsecret",
        )
        .expect("span");
        assert_eq!(
            hit,
            json!({"code":"E0308","path":"src/agent.rs","line":5,"column":7})
        );
        for path in [
            "../compute-mcp/src/agent.rs",
            "/src/agent.rs",
            "src/missing.rs",
            "src/../src/agent.rs",
            "src/agent.rs?secret",
        ] {
            assert!(signature(root, &format!("error[E0308]: private\n --> {path}:5:7")).is_none());
        }
    }
}
