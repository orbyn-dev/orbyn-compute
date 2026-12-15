//! Local, pinned changes over Git. No checkout, execution or publication is performed.
mod git;
mod snapshot;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::NodeError;
use git::{Repo, Scratch};
pub use snapshot::MaterializedCandidate;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChangeRequest {
    Open {
        base: String,
        goal: String,
        checks: Vec<String>,
    },
    Checkpoint {
        change_id: String,
        expected_tip: String,
        token: String,
        paths: Vec<String>,
    },
    Compose {
        base: String,
        revisions: Vec<String>,
        #[serde(default)]
        dependencies: Vec<[String; 2]>,
    },
    Inspect {
        id: String,
    },
    Expire {
        id: String,
    },
    Export {
        candidate: String,
        expected_base: String,
        branch: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ChangeResponse {
    Revision { revision: Revision },
    Candidate { candidate: Candidate },
    Stale { current_tip: String },
    Conflict { paths: Vec<String> },
    Exported { branch: String, commit: String },
    Expired { id: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Revision {
    pub change_id: String,
    pub tip: String,
    pub base: String,
    pub goal: String,
    pub checks: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Candidate {
    pub id: String,
    pub base: String,
    pub tree: String,
    pub revisions: Vec<String>,
    pub dependencies: Vec<[String; 2]>,
    pub checks: Vec<String>,
}

// Metadata lives in private commit messages. The commit's parents retain all pinned inputs.
#[derive(Serialize, Deserialize)]
struct Record {
    revision: Revision,
    base_ref: String,
    request_hash: Option<String>,
}

type Result<T> = std::result::Result<T, NodeError>;
fn invalid(reason: &str) -> NodeError {
    NodeError::InvalidInput(reason.into())
}

fn check_id(id: &str) -> Result<()> {
    if Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id) {
        Ok(())
    } else {
        Err(invalid("expected a canonical change or candidate UUID"))
    }
}

fn change_ref(id: &str) -> String {
    format!("refs/orbyn/changes/{id}")
}
fn candidate_ref(id: &str) -> String {
    format!("refs/orbyn/candidates/{id}")
}

impl Repo {
    fn record(&self, tip: &str) -> Result<Record> {
        self.check_oid(tip)?;
        let mut record: Record = self.metadata(tip)?;
        check_id(&record.revision.change_id)?;
        self.check_oid(&record.revision.base)?;
        self.check_base_ref(&record.base_ref)?;
        record.revision.tip = tip.into();
        Ok(record)
    }

    fn open(&self, base: String, goal: String, checks: Vec<String>) -> Result<ChangeResponse> {
        if goal.trim().is_empty()
            || goal.len() > 2048
            || checks.is_empty()
            || checks.len() > 64
            || checks.iter().any(|s| s.trim().is_empty() || s.len() > 256)
        {
            return Err(invalid(
                "provide a short goal and 1–64 nonempty check names",
            ));
        }
        let (base_ref, base) = self.resolve_base(&base)?;
        let mut record = Record {
            revision: Revision {
                change_id: Uuid::new_v4().to_string(),
                tip: String::new(),
                base,
                goal,
                checks,
            },
            base_ref,
            request_hash: None,
        };
        let revision = &record.revision;
        let tree = self.tree(&revision.base)?;
        let tip = self.commit(&tree, &[&revision.base], &serde_json::to_vec(&record)?)?;
        self.transaction(&format!(
            "verify {} {}\ncreate {} {tip}\n",
            record.base_ref,
            revision.base,
            change_ref(&revision.change_id)
        ))?;
        record.revision.tip = tip;
        Ok(ChangeResponse::Revision {
            revision: record.revision,
        })
    }

    fn replay(&self, token_ref: &str, hash: &str) -> Result<Option<ChangeResponse>> {
        let Some(tip) = self.find(token_ref)? else {
            return Ok(None);
        };
        let record = self.record(&tip)?;
        if record.request_hash.as_deref() != Some(hash) {
            return Err(invalid(
                "checkpoint token was already used for another request",
            ));
        }
        Ok(Some(ChangeResponse::Revision {
            revision: record.revision,
        }))
    }

    fn checkpoint(
        &self,
        id: String,
        expected: String,
        token: String,
        mut paths: Vec<String>,
    ) -> Result<ChangeResponse> {
        check_id(&id)?;
        self.check_oid(&expected)?;
        if token.is_empty() || token.len() > 256 || paths.is_empty() || paths.len() > 4096 {
            return Err(invalid(
                "provide a short checkpoint token and 1–4096 explicit paths",
            ));
        }
        paths.sort();
        let token_ref = format!(
            "refs/orbyn/tokens/{id}/{}",
            blake3::hash(token.as_bytes()).to_hex()
        );
        let hash = blake3::hash(&serde_json::to_vec(&(&expected, &paths))?)
            .to_hex()
            .to_string();
        if let Some(response) = self.replay(&token_ref, &hash)? {
            return Ok(response);
        }
        let reference = change_ref(&id);
        let current_tip = self.required(&reference)?;
        if current_tip != expected {
            return Ok(ChangeResponse::Stale { current_tip });
        }
        let mut record = self.record(&expected)?;
        if record.revision.change_id != id {
            return Err(invalid("inconsistent change metadata"));
        }
        self.check_current_base(&record)?;
        let tree = self.snapshot(&expected, &paths)?;
        record.revision.tip.clear();
        record.request_hash = Some(hash.clone());
        let tip = self.commit(&tree, &[&expected], &serde_json::to_vec(&record)?)?;
        let update = format!(
            "verify {} {}\nupdate {reference} {tip} {expected}\ncreate {token_ref} {tip}\n",
            record.base_ref, record.revision.base
        );
        if let Err(error) = self.transaction(&update) {
            if let Some(response) = self.replay(&token_ref, &hash)? {
                return Ok(response);
            }
            let current_tip = self.required(&reference)?;
            if current_tip != expected {
                return Ok(ChangeResponse::Stale { current_tip });
            }
            return Err(error);
        }
        record.revision.tip = tip;
        Ok(ChangeResponse::Revision {
            revision: record.revision,
        })
    }

    fn check_current_base(&self, record: &Record) -> Result<()> {
        if self.required(&record.base_ref)? != record.revision.base {
            return Err(invalid("stale base: open a change against the new base"));
        }
        Ok(())
    }

    fn compose(
        &self,
        base: String,
        revisions: Vec<String>,
        dependencies: Vec<[String; 2]>,
    ) -> Result<ChangeResponse> {
        if revisions.is_empty() || revisions.len() > 32 || dependencies.len() > 496 {
            return Err(invalid(
                "compose accepts 1–32 pinned revisions and at most 496 edges",
            ));
        }
        let base = if self.check_oid(&base).is_ok() {
            base
        } else {
            self.resolve_base(&base)?.1
        };
        let position = |tip: &String| revisions.iter().position(|r| r == tip);
        for [before, after] in &dependencies {
            if !matches!((position(before), position(after)), (Some(a), Some(b)) if a < b) {
                return Err(invalid("missing or out-of-order revision dependency"));
            }
        }
        let mut candidate = Candidate {
            id: Uuid::new_v4().to_string(),
            base,
            tree: String::new(),
            revisions,
            dependencies,
            checks: Vec::new(),
        };
        let (checks, guards) = self.inputs(&candidate)?;
        candidate.checks = checks;
        let mut combined = candidate.revisions[0].clone();
        for next in &candidate.revisions[1..] {
            let tree = match self.merge(&combined, next)? {
                Ok(tree) => tree,
                Err(paths) => return Ok(ChangeResponse::Conflict { paths }),
            };
            combined = self.commit(&tree, &[&combined, next], b"Compose local checkpoints")?;
        }
        candidate.tree = self.tree(&combined)?;
        let pin = self.commit(
            &candidate.tree,
            &[&combined],
            &serde_json::to_vec(&candidate)?,
        )?;
        self.transaction(&format!(
            "{guards}create {} {pin}\n",
            candidate_ref(&candidate.id)
        ))?;
        Ok(ChangeResponse::Candidate { candidate })
    }

    // Validate now and again atomically with the ref write to close the stale-export race.
    fn inputs(&self, candidate: &Candidate) -> Result<(Vec<String>, String)> {
        let mut guards = BTreeMap::new();
        let mut checks = Vec::new();
        let mut seen = HashSet::new();
        for tip in &candidate.revisions {
            let record = self.record(tip)?;
            let revision = record.revision;
            let reference = change_ref(&revision.change_id);
            if revision.base != candidate.base || self.required(&record.base_ref)? != candidate.base
            {
                return Err(invalid("stale or incompatible candidate base"));
            }
            if self.required(&reference)? != *tip || guards.insert(reference, tip.clone()).is_some()
            {
                return Err(invalid("stale or duplicate change revision"));
            }
            guards.insert(record.base_ref, revision.base);
            for check in revision.checks {
                if seen.insert(check.clone()) {
                    checks.push(check);
                }
            }
        }
        let verify = guards
            .into_iter()
            .map(|(name, oid)| format!("verify {name} {oid}\n"))
            .collect();
        Ok((checks, verify))
    }

    fn candidate(&self, id: &str) -> Result<(Candidate, String)> {
        check_id(id)?;
        let reference = candidate_ref(id);
        let pin = self.required(&reference)?;
        let candidate: Candidate = self.metadata(&pin)?;
        if candidate.id != id
            || candidate.tree != self.tree(&pin)?
            || candidate.revisions.is_empty()
        {
            return Err(invalid("inconsistent candidate metadata"));
        }
        let (checks, mut guards) = self.inputs(&candidate)?;
        if checks != candidate.checks {
            return Err(invalid("inconsistent candidate checks"));
        }
        guards.push_str(&format!("verify {reference} {pin}\n"));
        Ok((candidate, guards))
    }

    fn export(&self, id: String, expected: String, branch: String) -> Result<ChangeResponse> {
        let (candidate, guards) = self.candidate(&id)?;
        if expected != candidate.base {
            return Err(invalid("export base differs from candidate"));
        }
        let reference = format!("refs/heads/{branch}");
        self.check_base_ref(&reference)?;
        let commit = self.commit(&candidate.tree, &[&expected], b"Review composed changes")?;
        if self.tree(&commit)? != candidate.tree {
            return Err(invalid("export tree mismatch"));
        }
        self.transaction(&format!("{guards}create {reference} {commit}\n"))?;
        Ok(ChangeResponse::Exported { branch, commit })
    }

    fn expire(&self, id: String) -> Result<ChangeResponse> {
        check_id(&id)?;
        let reference = change_ref(&id);
        let mut deletes = String::new();
        if let Some(tip) = self.find(&reference)? {
            deletes.push_str(&format!("delete {reference} {tip}\n"));
            let prefix = format!("refs/orbyn/tokens/{id}/");
            for token in self.refs(&prefix)?.lines() {
                deletes.push_str(&format!("delete {token}\n"));
            }
        } else {
            let reference = candidate_ref(&id);
            for pin in self
                .refs(&format!("refs/orbyn/verifications/{id}/"))?
                .lines()
            {
                deletes.push_str(&format!("delete {pin}\n"));
            }
            deletes.push_str(&format!(
                "delete {reference} {}\n",
                self.required(&reference)?
            ));
        }
        self.transaction(&deletes)?;
        Ok(ChangeResponse::Expired { id })
    }
}

/// Run on a blocking thread. The caller controls repository access and export authority.
pub fn execute(root: &Path, request: ChangeRequest) -> Result<ChangeResponse> {
    let repo = Repo::new(root)?;
    match request {
        ChangeRequest::Open { base, goal, checks } => repo.open(base, goal, checks),
        ChangeRequest::Checkpoint {
            change_id,
            expected_tip,
            token,
            paths,
        } => repo.checkpoint(change_id, expected_tip, token, paths),
        ChangeRequest::Compose {
            base,
            revisions,
            dependencies,
        } => repo.compose(base, revisions, dependencies),
        ChangeRequest::Inspect { id } => {
            check_id(&id)?;
            if let Some(tip) = repo.find(&change_ref(&id))? {
                Ok(ChangeResponse::Revision {
                    revision: repo.record(&tip)?.revision,
                })
            } else {
                Ok(ChangeResponse::Candidate {
                    candidate: repo.candidate(&id)?.0,
                })
            }
        }
        ChangeRequest::Expire { id } => repo.expire(id),
        ChangeRequest::Export {
            candidate,
            expected_base,
            branch,
        } => repo.export(candidate, expected_base, branch),
    }
}

/// Reject expired pins, moving bases and superseded inputs before trusting evidence.
pub fn validate_candidate(root: &Path, candidate: &str) -> Result<Candidate> {
    Ok(Repo::new(root)?.candidate(candidate)?.0)
}

/// Materialize only immutable Git blobs, ignoring checkout filters and archive substitutions.
pub fn materialize(root: &Path, candidate: &str) -> Result<MaterializedCandidate> {
    let repo = Repo::new(root)?;
    let (candidate, _) = repo.candidate(candidate)?;
    repo.materialize(candidate)
}

/// Extract the candidate's pinned base with the same blob and path safeguards.
pub fn materialize_base(root: &Path, id: &str) -> Result<MaterializedCandidate> {
    let repo = Repo::new(root)?;
    let (mut candidate, _) = repo.candidate(id)?;
    candidate.tree = repo.tree(&candidate.base)?;
    repo.materialize(candidate)
}

/// Read a bounded scalar input from a pinned revision for local diagnostics.
/// Never accept a free-form Git revision expression or a working-tree path.
pub fn budget_inputs(root: &Path, candidate_id: &str, tip: &str) -> Result<[u64; 2]> {
    let repo = Repo::new(root)?;
    let (candidate, _) = repo.candidate(candidate_id)?;
    if !candidate.revisions.iter().any(|id| id == tip) {
        return Err(invalid("revision outside candidate"));
    }
    let read = |name: &str| -> Result<u64> {
        let object = format!("{tip}:{name}");
        let bytes = git::checked(repo.isolated().args(["cat-file", "blob", &object]), &[], 32)?;
        git::text(bytes)?
            .trim()
            .parse()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| invalid("invalid thread budget input"))
    };
    Ok([read("workers")?, read("threads")?])
}

/// Persist a local subscription in the same ref transaction as candidate validation.
/// No credentials, paths, command lines or job keys are written to Git.
#[derive(Serialize, Deserialize)]
pub struct Subscription {
    pub authentication: String,
    pub request_digest: String,
    pub job_id: String,
    pub origin_digest: String,
}

pub fn subscribe(root: &Path, id: &str, subscription: &Subscription) -> Result<String> {
    let repo = Repo::new(root)?;
    let (candidate, guards) = repo.candidate(id)?;
    let key = Uuid::new_v4().to_string();
    let pin = repo.commit(
        &candidate.tree,
        &[&candidate.base],
        &serde_json::to_vec(subscription)?,
    )?;
    repo.transaction(&format!(
        "{guards}create refs/orbyn/verifications/{id}/{key} {pin}\n"
    ))?;
    Ok(key)
}

pub fn resume(root: &Path, id: &str, key: &str) -> Result<Subscription> {
    check_id(key)?;
    let repo = Repo::new(root)?;
    let (candidate, _) = repo.candidate(id)?;
    let pin = repo.required(&format!("refs/orbyn/verifications/{id}/{key}"))?;
    if repo.tree(&pin)? != candidate.tree {
        return Err(invalid("verification tree mismatch"));
    }
    repo.metadata(&pin)
}

/// Find subscriptions invalidated by a specific local mutation. The caller must
/// authenticate records before using any job ID for a remote operation.
pub fn affected_subscriptions(
    root: &Path,
    request: &ChangeRequest,
) -> Result<Vec<(String, Subscription)>> {
    let repo = Repo::new(root)?;
    let (expired, old) = match request {
        ChangeRequest::Checkpoint { expected_tip, .. } => (None, Some(expected_tip.clone())),
        ChangeRequest::Expire { id } => {
            check_id(id)?;
            (Some(id), repo.find(&change_ref(id))?)
        }
        _ => return Ok(Vec::new()),
    };
    let mut result = Vec::new();
    let pins = repo.refs("refs/orbyn/verifications/")?;
    if pins.is_empty() {
        return Ok(result);
    }
    let mut selected = HashSet::new();
    if let Some(id) = expired {
        selected.insert(id.clone());
    }
    if let Some(tip) = old {
        for row in repo.refs("refs/orbyn/candidates/")?.lines() {
            if let Some((_, pin)) = row.split_once(' ')
                && let Ok(c) = repo.metadata::<Candidate>(pin)
                && c.revisions.contains(&tip)
            {
                selected.insert(c.id);
            }
        }
    }
    for row in pins.lines() {
        if let Some((reference, pin)) = row.split_once(' ')
            && let Some(id) = reference.split('/').nth(3)
            && selected.contains(id)
            && let Ok(saved) = repo.metadata::<Subscription>(pin)
        {
            result.push((id.to_owned(), saved));
        }
    }
    Ok(result)
}
