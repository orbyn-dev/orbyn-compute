//! Verify the user-facing protocol with real processes and a disposable Git repository.
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};
use uuid::Uuid;

const ENGINEERING_REF: &str = "refs/orbyn/checkpoints/thread-1/run-1/compute/start";

struct Repo(PathBuf);

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Repo {
    fn create() -> Self {
        let path = std::env::temp_dir().join(format!("compute-cli-{}", Uuid::new_v4()));
        fs::create_dir(&path).expect("create fixture");
        let repo = Self(path);
        repo.git(&["init", "--template=", "-b", "main"]);
        for name in ["workers", "threads"] {
            fs::write(repo.0.join(name), "2").expect("initial budget");
        }
        repo.git(&["add", "workers", "threads"]);
        repo.git(&["commit", "-m", "base"]);
        repo.git(&["update-ref", ENGINEERING_REF, "HEAD"]);
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(&self.0)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@localhost",
                "-c",
                "commit.gpgSign=false",
            ])
            .args(args)
            .output()
            .expect("Git fixture");
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("Git output")
            .trim()
            .to_owned()
    }

    fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_orbyn-compute"))
            .current_dir(&self.0)
            .arg("--config-dir")
            .arg(self.0.join("test-config"))
            .args(args)
            .output()
            .expect("launch CLI")
    }

    fn change(&self, request: Value) -> Value {
        let output = self.cli(&["change", "--dir", ".", &request.to_string()]);
        assert!(
            output.status.success(),
            "{request}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("change response")
    }

    fn edit(&self, file: &str) -> Value {
        let opened = self.change(json!({"op":"open","base":"HEAD","goal":"increase concurrency","checks":["thread_budget"]}));
        let revision = &opened["revision"];
        fs::write(self.0.join(file), "4").expect("change budget");
        self.change(json!({"op":"checkpoint","change_id":revision["change_id"],
            "expected_tip":revision["tip"],"token":file,"paths":[file]}))["revision"]
            .clone()
    }

    fn compose(&self, base: &str, revisions: Value) -> Value {
        self.change(json!({"op":"compose","base":base,"revisions":revisions}))["candidate"].clone()
    }

    fn verify(&self, candidate: &Value) -> Output {
        self.cli(&[
            "verify",
            "--dir",
            ".",
            candidate["id"].as_str().expect("candidate ID"),
        ])
    }
}

#[test]
fn real_cli_detects_combined_budget_failure_and_preserves_engineering_refs() {
    let repo = Repo::create();
    let base = repo.git(&["rev-parse", "HEAD"]);
    let a = repo.edit("workers");
    let b = repo.edit("threads");
    let combined = repo.compose(&base, json!([a["tip"], b["tip"]]));
    // A new process recovers the pin and sees the committed inputs, even after both files change.
    fs::write(repo.0.join("workers"), "1").expect("unrelated live edit");
    fs::write(repo.0.join("threads"), "1").expect("unrelated live edit");
    for (candidate, total) in [
        (repo.compose(&base, json!([a["tip"]])), 8),
        (repo.compose(&base, json!([b["tip"]])), 8),
        (combined.clone(), 16),
    ] {
        let output = repo.verify(&candidate);
        assert_eq!(
            output.status.success(),
            total <= 8,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout).expect("verification JSON");
        assert_eq!(result["passed"], total <= 8);
        assert_eq!(result["local"][0]["observed"], total);
        assert_eq!(result["local"][0]["limit"], 8);
        if total == 16 {
            assert_eq!(
                result["local"][0]["passing_subsets"],
                json!([[a["tip"]], [b["tip"]]])
            );
            assert_eq!(result["local"][0]["unresolved"], json!([]));
        }
        assert_eq!(result["candidate"]["tree"], candidate["tree"]);
        assert_eq!(result["advisory"], true);
    }
    repo.change(
        json!({"op":"checkpoint","change_id":a["change_id"],"expected_tip":a["tip"],
        "paths":["workers"],"token":"next"}),
    );
    let stale = repo.verify(&combined);
    assert!(!stale.status.success());
    assert!(
        String::from_utf8_lossy(&stale.stderr).contains("stale"),
        "{stale:?}"
    );
    repo.change(json!({"op":"expire","id":combined["id"]}));
    repo.change(json!({"op":"expire","id":a["change_id"]}));
    assert_eq!(repo.git(&["rev-parse", ENGINEERING_REF]), base);
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), base);
    assert_eq!(repo.git(&["diff", "--cached", "--name-only"]), "");
    assert_eq!(
        fs::read(repo.0.join("workers")).expect("working file"),
        b"1"
    );
}

#[test]
fn cli_rejects_bad_check_policy_and_invalid_planning_requests() {
    let repo = Repo::create();
    let opened =
        repo.change(json!({"op":"open","base":"main","goal":"test","checks":["integration"]}));
    let revision = &opened["revision"];
    let candidate = repo.compose(
        revision["base"].as_str().expect("base"),
        json!([revision["tip"]]),
    );
    let missing = repo.verify(&candidate);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing policy"));
    for command in ["optimize", "estimate"] {
        let output = repo.cli(&[command, "invalid-json"]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("expected value"));
    }
}
