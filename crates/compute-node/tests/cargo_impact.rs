//! Compare predictions to independent Cargo invocations on controlled local inputs.
use compute_core::affected::{AffectedPlanOptions, plan_affected_tests};
use compute_node::affected::scan_affected_workspace;
use std::{fs, path::Path, process::Command};
use uuid::Uuid;

fn fixture(root: &Path) {
    fs::create_dir_all(root).expect("create workspace");
    fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
members = ["scheduler","caller","adapter","unrelated"]
resolver = "2"
[workspace.dependencies]
engine = { package="scheduler",path="scheduler" }
"#,
    )
    .expect("workspace");
    for (name, deps) in [
        ("scheduler", ""),
        ("caller", "[dependencies]\nengine.workspace=true"),
        (
            "adapter",
            "[target.'cfg(windows)'.build-dependencies]\ncaller={path='../caller'}\n[dependencies]\nengine={workspace=true, optional=true}\n[features]\nfast=['dep:engine']",
        ),
        ("unrelated", ""),
    ] {
        let dir = root.join(name);
        fs::create_dir_all(dir.join("src")).expect("mkdir");
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n{deps}\n"),
        )
        .expect("manifest");
        fs::write(dir.join("src/lib.rs"), "").expect("src");
    }
}

fn run(root: &Path, target: &str, args: &[String]) -> bool {
    let output = Command::new(env!("CARGO"))
        .current_dir(root)
        .args(args)
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_TARGET_DIR", root.join(target))
        .output()
        .expect("run Cargo");
    if !output.status.success() {
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("caller_contract ... FAILED"),
            "unexpected failure: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    output.status.success()
}

#[test]
fn scheduler_caller_shadow_matches_full_workspace_on_separate_and_composed_edits() {
    let root = std::env::temp_dir().join(format!("compute-impact-{}", Uuid::new_v4()));
    fixture(&root);
    let inventory = scan_affected_workspace(&root).expect("inventory");
    let plan = |paths: &[&str]| {
        plan_affected_tests(
            &paths.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            &inventory,
            &AffectedPlanOptions::default(),
        )
        .expect("plan")
    };
    for input in [
        "caller/build.rs",
        "schema.proto",
        "scheduler/src/generated.rs",
        "caller/Cargo.toml",
        "Cargo.lock",
    ] {
        let all = plan(&[input]);
        assert!(all.fallback_full_suite);
        assert_eq!(all.affected_targets.len(), 4);
    }
    assert_eq!(plan(&["caller/src/lib.rs"]).affected_targets.len(), 2);
    for (slots, max, changed, expected) in [
        (2, 2, vec!["scheduler/src/lib.rs"], true),
        (1, 1, vec!["caller/src/lib.rs"], true),
        (
            2,
            1,
            vec!["scheduler/src/lib.rs", "caller/src/lib.rs"],
            false,
        ),
        (2, 1, vec!["scheduler/src/lib.rs"], false),
    ] {
        fs::write(
            root.join("scheduler/src/lib.rs"),
            format!("pub fn slots()->u32{{{slots}}}"),
        )
        .expect("scheduler");
        fs::write(
            root.join("caller/src/lib.rs"),
            format!("#[test] fn caller_contract(){{assert!(engine::slots() <= {max});}}"),
        )
        .expect("caller");
        let prediction = plan(&changed);
        assert!(!prediction.fallback_full_suite);
        assert!(
            !prediction
                .affected_targets
                .iter()
                .any(|t| t.target == "unrelated")
        );
        let mut passed = true;
        for target in prediction.affected_targets {
            passed &= run(&root, "target/predicted", &target.command[1..]);
        }
        let full = run(
            &root,
            "target/independent",
            &["test".into(), "--workspace".into()],
        );
        assert_eq!(full, expected);
        assert_eq!(passed, full);
    }
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn nested_workspaces_resolve_aliases_locally_and_external_targets_fall_back() {
    let root = std::env::temp_dir().join(format!("compute-nested-{}", Uuid::new_v4()));
    fixture(&root);
    let nested = root.join("desktop");
    fs::create_dir_all(nested.join("app/src")).expect("mkdir");
    fs::write(nested.join("Cargo.toml"),"[workspace]\nmembers=['app']\n[workspace.dependencies]\nengine={package='unrelated',path='../unrelated'}").expect("nested");
    let manifest = nested.join("app/Cargo.toml");
    let base =
        "[package]\nname='desktop'\nversion='0.1.0'\n[dependencies]\nengine.workspace=true\n";
    fs::write(&manifest, base).expect("app");
    let graph = || {
        scan_affected_workspace(&root)
            .expect("inventory")
            .cargo_dependents
    };
    let edges = graph().expect("resolved");
    assert_eq!(edges["unrelated"], ["desktop"]);
    assert!(!edges["scheduler"].iter().any(|s| s == "desktop"));
    for target in ["[lib]", "[[bin]]", "[[test]]"] {
        fs::write(
            &manifest,
            format!("{base}{target}\npath='../../scheduler/src/lib.rs'"),
        )
        .expect("external path");
        assert!(graph().is_none());
    }
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn unchanged_sources_are_reindexed_after_edge_change_and_failed_scan() {
    use compute_node::snapshots::SnapshotStore;
    let root = std::env::temp_dir().join(format!("compute-snapshot-{}", Uuid::new_v4()));
    let ws = root.join("ws");
    fixture(&ws);
    let store = SnapshotStore::for_config_dir(&root.join("cfg"));
    let path = "scheduler/src/lib.rs".to_string();
    let snapshot = || {
        store
            .record_workspace_snapshot(&ws, &[(path.clone(), false, vec![])], 0, 0)
            .expect("record");
        let state = store
            .load()
            .expect("load")
            .workspaces
            .into_values()
            .next()
            .expect("workspace");
        (
            state.inventory_digest,
            state
                .file_test_index
                .affected_targets_for_paths(std::slice::from_ref(&path)),
        )
    };
    let manifest = ws.join("unrelated/Cargo.toml");
    let previous = fs::read_to_string(&manifest).expect("manifest");
    let first = snapshot();
    assert_eq!(first.1.len(), 3);
    fs::write(
        &manifest,
        format!("{previous}\n[dependencies]\nscheduler={{path='../scheduler'}}"),
    )
    .expect("edge");
    let second = snapshot();
    assert_ne!(first.0, second.0);
    assert_eq!(second.1.len(), 4);
    fs::write(&manifest, "[broken").expect("broken");
    assert_eq!(snapshot(), (None, vec![]));
    fs::write(&manifest, previous).expect("repair");
    assert_eq!(snapshot(), first);
    fs::remove_dir_all(root).expect("cleanup");
}
