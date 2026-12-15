//! One reconciliation per trusted event. Never check out or run candidate code here.
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Client, Method, header};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const NAME: &str = "Orbyn Compute";
const WORKFLOW: &str = ".github/workflows/compute.yml";
const APPROVED: &[u8] = include_bytes!("../../../.github/workflows/compute.yml");

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Trusted owner/repo allowlist entry, independent of the event.
    #[arg(long)]
    repository: String,
    #[arg(long, value_parser = ["pull_request", "merge_group"])]
    event: String,
    /// Authenticated webhook delivery from a trusted coordinator.
    #[arg(long)]
    payload: PathBuf,
    #[arg(long)]
    workflow_id: u64,
    #[arg(long)]
    run_id: u64,
    #[arg(long)]
    app_id: u64,
    /// Update a previously created check for this exact run attempt.
    #[arg(long)]
    check_id: Option<u64>,
    /// Cancel an older in-progress Orbyn check for this same PR.
    #[arg(long)]
    supersede: Option<u64>,
}

fn field<'a>(value: &'a Value, path: &str) -> Result<&'a str> {
    value
        .pointer(path)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("missing GitHub field {path}").into())
}

fn number(value: &Value, path: &str) -> Result<u64> {
    value
        .pointer(path)
        .and_then(Value::as_u64)
        .filter(|id| *id > 0)
        .ok_or_else(|| format!("missing GitHub identifier {path}").into())
}

fn oid(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn valid_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with('.')
                && !part.contains("..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
        })
}

struct Target<'a> {
    args: &'a Args,
    sha: &'a str,
    base: &'a str,
    base_branch: &'a str,
    group_branch: Option<&'a str>,
    pr: Option<u64>,
}

impl<'a> Target<'a> {
    fn parse(args: &'a Args, event: &'a Value) -> Result<Self> {
        if !valid_path(&args.repository)
            || args.repository.split('/').count() != 2
            || field(event, "/repository/full_name")? != args.repository
            || args.workflow_id == 0
            || args.run_id == 0
            || args.app_id == 0
        {
            return Err("unexpected repository or missing GitHub IDs".into());
        }
        let target = match (args.event.as_str(), field(event, "/action")?) {
            ("pull_request", "opened" | "reopened" | "synchronize" | "ready_for_review") => Self {
                args,
                sha: field(event, "/pull_request/head/sha")?,
                base: field(event, "/pull_request/base/sha")?,
                base_branch: field(event, "/pull_request/base/ref")?,
                group_branch: None,
                pr: Some(number(event, "/number")?),
            },
            ("merge_group", "checks_requested") if args.supersede.is_none() => Self {
                args,
                sha: field(event, "/merge_group/head_sha")?,
                base: field(event, "/merge_group/base_sha")?,
                base_branch: field(event, "/merge_group/base_ref")?
                    .strip_prefix("refs/heads/")
                    .ok_or("invalid merge base ref")?,
                group_branch: Some(
                    field(event, "/merge_group/head_ref")?
                        .strip_prefix("refs/heads/")
                        .ok_or("invalid merge group ref")?,
                ),
                pr: None,
            },
            _ => return Err("unsupported event, action or merge group supersession".into()),
        };
        if !oid(target.sha)
            || !oid(target.base)
            || !valid_path(target.base_branch)
            || target.group_branch.is_some_and(|branch| {
                !valid_path(branch) || !branch.starts_with("gh-readonly-queue/")
            })
        {
            return Err("invalid candidate SHA or ref".into());
        }
        Ok(target)
    }

    fn associated(&self, run: &Value) -> bool {
        if let Some(pr) = self.pr {
            run["pull_requests"].as_array().is_some_and(|prs| {
                prs.iter().any(|item| {
                    item["number"] == pr
                        && item["head"]["sha"] == self.sha
                        && item["base"]["sha"] == self.base
                        && item["base"]["ref"] == self.base_branch
                })
            })
        } else {
            run["head_branch"].as_str() == self.group_branch
        }
    }

    fn validate_run(&self, run: &Value) -> Result<u64> {
        if run["id"] != self.args.run_id
            || run["workflow_id"] != self.args.workflow_id
            || run["repository"]["full_name"] != self.args.repository
            || run["event"] != self.args.event
            || run["head_sha"] != self.sha
            || run["path"] != WORKFLOW
            || !self.associated(run)
        {
            return Err("workflow run does not match the approved candidate".into());
        }
        number(run, "/run_attempt")
    }

    fn identity(&self, attempt: u64) -> String {
        format!(
            "orbyn:{}:{}:{}:{}:{}:{}",
            self.args.workflow_id,
            self.pr.unwrap_or_default(),
            self.args.run_id,
            attempt,
            self.sha,
            self.base
        )
    }

    fn check(&self, check: &Value, id: u64, attempt: u64) -> Result<()> {
        if check["id"] != id
            || check["name"] != NAME
            || check["app"]["id"] != self.args.app_id
            || check["head_sha"] != self.sha
            || check["external_id"] != self.identity(attempt)
        {
            return Err("check does not belong to this App, candidate and attempt".into());
        }
        Ok(())
    }

    fn supersedable(&self, check: &Value, id: u64) -> Result<()> {
        let pr = self.pr.ok_or("cannot supersede merge group checks")?;
        let fields: Vec<_> = field(check, "/external_id")?.split(':').collect();
        let ["orbyn", workflow, previous_pr, run, attempt, sha, base] = fields.as_slice() else {
            return Err("unrecognized check identity".into());
        };
        if check["id"] != id
            || check["name"] != NAME
            || check["app"]["id"] != self.args.app_id
            || check["status"] != "in_progress"
            || workflow.parse::<u64>()? != self.args.workflow_id
            || previous_pr.parse::<u64>()? != pr
            || run.parse::<u64>()? >= self.args.run_id
            || attempt.parse::<u64>()? == 0
            || check["head_sha"] != *sha
            || !oid(sha)
            || !oid(base)
            || *sha == self.sha
        {
            return Err("only an older in-progress check for the same PR can be superseded".into());
        }
        Ok(())
    }
}

struct Api {
    client: Client,
    url: String,
}

impl Api {
    async fn request(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        let mut request = self.client.request(method, format!("{}/{path}", self.url));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await?;
        if !response.status().is_success() {
            return Err(format!("GitHub API returned {}", response.status()).into());
        }
        Ok(response.json().await?)
    }

    async fn get(&self, path: &str) -> Result<Value> {
        self.request(Method::GET, path, None).await
    }

    async fn candidate(&self, target: &Target<'_>) -> Result<()> {
        let base = self
            .get(&format!("git/ref/heads/{}", target.base_branch))
            .await?;
        if base["object"]["sha"] != target.base {
            return Err("base moved".into());
        }
        if let Some(pr) = target.pr {
            let current = self.get(&format!("pulls/{pr}")).await?;
            if current["state"] != "open"
                || current["head"]["sha"] != target.sha
                || current["base"]["sha"] != target.base
                || current["base"]["ref"] != target.base_branch
                || current["base"]["repo"]["full_name"] != target.args.repository
            {
                return Err("PR closed or changed".into());
            }
        } else if let Some(branch) = target.group_branch {
            let head = self.get(&format!("git/ref/heads/{branch}")).await?;
            if head["object"]["sha"] != target.sha {
                return Err("merge group moved".into());
            }
        }
        Ok(())
    }

    async fn source(&self, target: &Target<'_>) -> Result<()> {
        for sha in [target.base, target.sha] {
            let file = self.get(&format!("contents/{WORKFLOW}?ref={sha}")).await?;
            if file["type"] != "file"
                || file["encoding"] != "base64"
                || STANDARD.decode(field(&file, "/content")?.replace(['\n', '\r'], ""))? != APPROVED
            {
                return Err("workflow differs from the trusted coordinator build".into());
            }
        }
        Ok(())
    }

    async fn latest(&self, target: &Target<'_>) -> Result<Value> {
        let args = target.args;
        let list = self
            .get(&format!(
                "actions/workflows/{}/runs?event={}&head_sha={}&per_page=100",
                args.workflow_id, args.event, target.sha
            ))
            .await?;
        let runs = list["workflow_runs"].as_array().ok_or("missing run list")?;
        if list["total_count"].as_u64() != Some(runs.len() as u64) {
            return Err("incomplete workflow run history".into());
        }
        let latest = runs
            .iter()
            .filter(|run| target.associated(run))
            .max_by_key(|run| run["run_number"].as_u64())
            .ok_or("no matching workflow runs")?;
        target.validate_run(latest)?;
        number(latest, "/run_number")?;
        Ok(latest.clone())
    }

    async fn evidence(&self, target: &Target<'_>, attempt: u64) -> Result<()> {
        let jobs = self
            .get(&format!(
                "actions/runs/{}/attempts/{attempt}/jobs?per_page=100",
                target.args.run_id
            ))
            .await?;
        let entries = jobs["jobs"].as_array().ok_or("missing workflow jobs")?;
        if jobs["total_count"] != 2
            || entries.len() != 2
            || !["Rust and Postgres", "Desktop and Web"].iter().all(|name| {
                entries.iter().any(|job| {
                    job["name"] == *name
                        && job["status"] == "completed"
                        && job["conclusion"] == "success"
                        && job["head_sha"] == target.sha
                        && job["run_id"] == target.args.run_id
                })
            })
        {
            return Err("required job evidence is missing, skipped or failed".into());
        }
        Ok(())
    }

    async fn reconcile(&self, target: &Target<'_>) -> Result<(u64, &'static str)> {
        let args = target.args;
        self.candidate(target).await?;
        self.source(target).await?;
        let run = self.latest(target).await?;
        let attempt = target.validate_run(&run)?;
        let check = if let Some(id) = args.check_id {
            self.get(&format!("check-runs/{id}")).await?
        } else {
            self.request(Method::POST,"check-runs",Some(json!({
                "name":NAME,"head_sha":target.sha,"status":"in_progress","external_id":target.identity(attempt),
                "details_url":format!("https://github.com/{}/actions/runs/{}/attempts/{attempt}",args.repository,args.run_id)
            }))).await?
        };
        let id = number(&check, "/id")?;
        target.check(&check, args.check_id.unwrap_or(id), attempt)?;
        if check["status"] != "in_progress" {
            return Err("check is no longer in progress".into());
        }
        if let Some(old_id) = args.supersede {
            let previous = self.get(&format!("check-runs/{old_id}")).await?;
            target.supersedable(&previous, old_id)?;
            self.candidate(target).await?;
            self.request(
                Method::PATCH,
                &format!("check-runs/{old_id}"),
                Some(json!({"status":"completed","conclusion":"cancelled"})),
            )
            .await?;
        }
        if run["status"] != "completed" {
            return Ok((id, "in_progress"));
        }
        let conclusion = if run["conclusion"] == "success" {
            self.evidence(target, attempt).await?;
            "success"
        } else {
            "failure"
        };
        let latest = self.latest(target).await?;
        if latest["run_attempt"] != attempt
            || latest["status"] != "completed"
            || latest["conclusion"] != run["conclusion"]
        {
            return Err("workflow attempt has changed".into());
        }
        self.candidate(target).await?;
        let result = self
            .request(
                Method::PATCH,
                &format!("check-runs/{id}"),
                Some(json!({
                    "status":"completed","conclusion":conclusion
                })),
            )
            .await?;
        target.check(&result, id, attempt)?;
        if result["status"] != "completed" || result["conclusion"] != conclusion {
            return Err("GitHub did not confirm the requested result".into());
        }
        Ok((id, conclusion))
    }
}

pub async fn run(args: Args) -> Result<ExitCode> {
    let payload: Value = serde_json::from_slice(&std::fs::read(&args.payload)?)?;
    let target = Target::parse(&args, &payload)?;
    let token = zeroize::Zeroizing::new(std::env::var("ORBYN_GITHUB_APP_TOKEN")?);
    if token.trim().is_empty() {
        return Err("missing installation token".into());
    }
    let mut auth = header::HeaderValue::from_str(&format!("Bearer {}", token.as_str()))?;
    auth.set_sensitive(true);
    let mut headers = header::HeaderMap::new();
    headers.insert(header::AUTHORIZATION, auth);
    headers.insert(
        header::ACCEPT,
        header::HeaderValue::from_static("application/vnd.github+json"),
    );
    headers.insert(
        "x-github-api-version",
        header::HeaderValue::from_static("2022-11-28"),
    );
    let api = Api {
        client: Client::builder()
            .user_agent("orbyn-compute")
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .build()?,
        url: format!("https://api.github.com/repos/{}", args.repository),
    };
    let (id, status) = api.reconcile(&target).await?;
    println!(
        "{}",
        json!({"check_id":id,"status":status,"sha":target.sha})
    );
    Ok(if status == "success" {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[cfg(test)]
#[path = "github_tests.rs"]
mod tests;
