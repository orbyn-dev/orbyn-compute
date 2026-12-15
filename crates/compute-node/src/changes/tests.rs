use super::*;
use std::fs;
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@localhost",
            "-c",
            "commit.gpgSign=false",
        ])
        .args(args)
        .output()
        .expect("run fixture Git");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("fixture operation succeeds")
        .trim_end()
        .to_owned()
}

fn fixture() -> Scratch {
    let dir = Scratch::new().expect("fixture operation succeeds");
    git(&dir.0, &["init", "--template=", "-b", "main"]);
    for (name, value) in [
        ("workers", "2"),
        ("threads", "2"),
        ("untouched", "base"),
        (".gitignore", "ignored\n"),
        (
            ".gitattributes",
            "threads export-ignore\nworkers filter=forbidden merge=forbidden\n",
        ),
    ] {
        fs::write(dir.0.join(name), value).expect("fixture operation succeeds");
    }
    git(&dir.0, &["add", "."]);
    git(&dir.0, &["commit", "-m", "base"]);
    git(
        &dir.0,
        &["config", "filter.forbidden.clean", "touch filter-ran; cat"],
    );
    git(
        &dir.0,
        &["config", "merge.forbidden.driver", "touch driver-ran"],
    );
    dir
}

fn open(root: &Path) -> Revision {
    let request: ChangeRequest = serde_json::from_str(
        r#"{"op":"open","base":"HEAD","goal":"test","checks":["thread_budget"]}"#,
    )
    .expect("fixture operation succeeds");
    let ChangeResponse::Revision { revision } =
        execute(root, request).expect("fixture operation succeeds")
    else {
        panic!("expected revision")
    };
    revision
}

fn request(revision: &Revision, path: &str, token: &str) -> ChangeRequest {
    ChangeRequest::Checkpoint {
        change_id: revision.change_id.clone(),
        expected_tip: revision.tip.clone(),
        token: token.into(),
        paths: vec![path.into()],
    }
}

fn edit(root: &Path, revision: &Revision, file: &str, content: &str) -> Revision {
    fs::write(root.join(file), content).expect("fixture operation succeeds");
    let ChangeResponse::Revision { revision } =
        execute(root, request(revision, file, content)).expect("fixture operation succeeds")
    else {
        panic!("expected checkpoint")
    };
    revision
}

fn compose(root: &Path, revisions: &[&Revision]) -> ChangeResponse {
    execute(
        root,
        ChangeRequest::Compose {
            base: revisions[0].base.clone(),
            revisions: revisions.iter().map(|r| r.tip.clone()).collect(),
            dependencies: Vec::new(),
        },
    )
    .expect("fixture operation succeeds")
}

fn candidate(root: &Path, revisions: &[&Revision]) -> Candidate {
    let ChangeResponse::Candidate { candidate } = compose(root, revisions) else {
        panic!("expected candidate")
    };
    candidate
}

fn export(candidate: &Candidate) -> ChangeRequest {
    ChangeRequest::Export {
        candidate: candidate.id.clone(),
        expected_base: candidate.base.clone(),
        branch: "review/composed".into(),
    }
}

#[test]
fn isolated_checkpoints_expose_budget_conflict_without_checkout_or_filters() {
    let dir = fixture();
    let root = &dir.0;
    fs::write(root.join("untouched"), "staged").expect("fixture operation succeeds");
    git(
        root,
        &["-c", "filter.forbidden.clean=cat", "add", "untouched"],
    );
    assert!(!root.join("filter-ran").exists());
    let index = fs::read(root.join(".git/index")).expect("fixture operation succeeds");
    let a = edit(root, &open(root), "workers", "4");
    let b = edit(root, &open(root), "threads", "4");
    fs::write(root.join("threads"), "99").expect("fixture operation succeeds");
    let combined = candidate(root, &[&a, &b]);
    assert_eq!(combined.checks, ["thread_budget"]);
    for (revision, total) in [
        (candidate(root, &[&a]), 8),
        (candidate(root, &[&b]), 8),
        (combined.clone(), 16),
    ] {
        let snapshot = materialize(root, &revision.id).expect("fixture operation succeeds");
        let read = |name: &str| {
            fs::read_to_string(snapshot.path().join(name)).expect("fixture operation succeeds")
        };
        assert_eq!(read("untouched"), "base");
        assert_eq!(
            read("workers")
                .parse::<i32>()
                .expect("fixture operation succeeds")
                * read("threads")
                    .parse::<i32>()
                    .expect("fixture operation succeeds"),
            total
        );
        assert!(!snapshot.path().join(".git").exists());
    }
    let ChangeResponse::Exported { commit, .. } =
        execute(root, export(&combined)).expect("fixture operation succeeds")
    else {
        panic!("expected local export")
    };
    assert_eq!(
        git(root, &["rev-parse", "review/composed^{tree}"]),
        combined.tree
    );
    assert_eq!(
        git(root, &["rev-parse", &format!("{commit}^")]),
        combined.base
    );
    assert!(
        execute(root, export(&combined)).is_err(),
        "never replace an existing review branch"
    );
    assert_eq!(git(root, &["rev-parse", "HEAD"]), a.base);
    assert_eq!(
        fs::read(root.join(".git/index")).expect("fixture operation succeeds"),
        index
    );
    assert_eq!(
        fs::read_to_string(root.join("threads")).expect("fixture operation succeeds"),
        "99"
    );
    assert!(!root.join("filter-ran").exists());
}

#[test]
fn two_writers_get_one_tip_and_retries_recover_without_recapturing_files() {
    let dir = fixture();
    let root = &dir.0;
    let first = open(root);
    fs::write(root.join("workers"), "4").expect("fixture operation succeeds");
    let left = request(&first, "workers", "left");
    let right = request(&first, "workers", "right");
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| execute(root, left.clone()).expect("fixture operation succeeds"));
        let b = scope.spawn(|| execute(root, right.clone()).expect("fixture operation succeeds"));
        (
            a.join().expect("fixture operation succeeds"),
            b.join().expect("fixture operation succeeds"),
        )
    });
    let (winner, retry, stale) = match (a, b) {
        (ChangeResponse::Revision { revision }, ChangeResponse::Stale { current_tip }) => {
            (revision, left, current_tip)
        }
        (ChangeResponse::Stale { current_tip }, ChangeResponse::Revision { revision }) => {
            (revision, right, current_tip)
        }
        pair => panic!("unexpected race {pair:?}"),
    };
    assert_eq!(winner.tip, stale);
    let latest = edit(root, &winner, "workers", "8");
    let ChangeResponse::Revision { revision } =
        execute(root, retry).expect("fixture operation succeeds")
    else {
        panic!("expected idempotent replay")
    };
    assert_eq!(revision.tip, winner.tip);
    let ChangeResponse::Revision { revision } = execute(
        root,
        ChangeRequest::Inspect {
            id: first.change_id.clone(),
        },
    )
    .expect("fixture operation succeeds") else {
        panic!("expected tip")
    };
    assert_eq!(revision.tip, latest.tip);
    assert!(execute(root, request(&winner, "threads", "8")).is_err());
    execute(
        root,
        ChangeRequest::Expire {
            id: latest.change_id.clone(),
        },
    )
    .expect("fixture operation succeeds");
    assert!(execute(root, request(&winner, "workers", "8")).is_err());
    assert!(git(root, &["for-each-ref", "refs/orbyn/"]).is_empty());
}

#[test]
fn composition_reports_conflicts_and_refuses_missing_dependencies() {
    let dir = fixture();
    let root = &dir.0;
    let a = edit(root, &open(root), "workers", "4");
    let b = edit(root, &open(root), "workers", "6");
    let ChangeResponse::Conflict { paths } = compose(root, &[&a, &b]) else {
        panic!("expected conflict")
    };
    assert_eq!(paths, ["workers"]);
    assert!(!root.join("driver-ran").exists());
    let request = ChangeRequest::Compose {
        base: a.base.clone(),
        revisions: vec![b.tip.clone()],
        dependencies: vec![[a.tip, b.tip]],
    };
    assert!(execute(root, request).is_err());
}

#[test]
fn stale_or_expired_inputs_never_export_or_validate() {
    let dir = fixture();
    let root = &dir.0;
    let a = edit(root, &open(root), "workers", "4");
    let old = candidate(root, &[&a]);
    let b = edit(root, &a, "threads", "3");
    assert!(validate_candidate(root, &old.id).is_err());
    assert!(execute(root, export(&old)).is_err());
    let expired = candidate(root, &[&b]);
    execute(
        root,
        ChangeRequest::Expire {
            id: expired.id.clone(),
        },
    )
    .expect("fixture operation succeeds");
    assert!(materialize(root, &expired.id).is_err());
    let next = candidate(root, &[&b]);
    git(root, &["commit", "--allow-empty", "-m", "advance"]);
    assert!(validate_candidate(root, &next.id).is_err());
    assert!(execute(root, export(&next)).is_err());
    assert!(
        execute(
            root,
            ChangeRequest::Open {
                base: a.base,
                goal: "stale".into(),
                checks: vec!["budget".into()]
            }
        )
        .is_err()
    );
}

#[test]
fn only_explicit_unambiguous_files_can_be_added_or_deleted() {
    let dir = fixture();
    let root = &dir.0;
    let a = open(root);
    fs::write(root.join("ignored"), "do not upload").expect("fixture operation succeeds");
    for path in [
        ".git/config",
        "../outside",
        "./workers",
        "missing",
        "ignored",
        "workers/../threads",
    ] {
        assert!(execute(root, request(&a, path, "bad")).is_err(), "{path}");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("workers", root.join("link"))
            .expect("fixture operation succeeds");
        assert!(execute(root, request(&a, "link", "bad")).is_err());
    }
    fs::remove_file(root.join("workers")).expect("fixture operation succeeds");
    fs::write(root.join("new file"), "new").expect("fixture operation succeeds");
    let ChangeResponse::Revision { revision } = execute(
        root,
        ChangeRequest::Checkpoint {
            change_id: a.change_id,
            expected_tip: a.tip,
            token: "delta".into(),
            paths: vec!["workers".into(), "new file".into()],
        },
    )
    .expect("fixture operation succeeds") else {
        panic!("expected checkpoint")
    };
    let snapshot =
        materialize(root, &candidate(root, &[&revision]).id).expect("fixture operation succeeds");
    assert!(!snapshot.path().join("workers").exists());
    assert_eq!(
        fs::read(snapshot.path().join("new file")).expect("fixture operation succeeds"),
        b"new"
    );
}
