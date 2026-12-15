//! Read declarative dependencies only. Discovery never invokes Cargo or build scripts.
use super::*;
use std::collections::BTreeMap;
use toml::Value;

fn manifest(path: &Path) -> Option<Value> {
    std::fs::read_to_string(path).ok()?.parse().ok()
}

// Cargo inherits from the nearest workspace, which may be virtual. Do not
// assume a dependency alias has the same meaning in two nested workspaces.
fn workspace_for(root: &Path, dir: &str) -> Option<Value> {
    let mut here = root.join(dir);
    loop {
        let file = here.join("Cargo.toml");
        if file.is_file() {
            let doc = manifest(&file)?;
            if doc.get("patch").is_some() || doc.get("replace").is_some() {
                return None;
            }
            if doc.get("workspace").is_some() {
                return Some(doc);
            }
        }
        if here == root || !here.pop() || !here.starts_with(root) {
            break;
        }
    }
    Some(Value::Table(Default::default()))
}

fn external_target(doc: &Value) -> bool {
    let paths = doc.get("lib").into_iter().chain(
        ["bin", "test", "bench", "example"]
            .into_iter()
            .filter_map(|key| doc.get(key)?.as_array())
            .flatten(),
    );
    paths
        .filter_map(|target| target.get("path"))
        .any(|path| !matches!(path.as_str(), Some("src/main.rs" | "src/lib.rs")))
}

pub(super) fn reverse_edges(
    root: &Path,
    inv: &AffectedWorkspaceInventory,
) -> Option<BTreeMap<String, Vec<String>>> {
    let mut edges: BTreeMap<_, Vec<_>> = inv
        .cargo_crates
        .iter()
        .map(|c| (c.name.clone(), vec![]))
        .collect();
    if edges.len() != inv.cargo_crates.len() {
        return None;
    }
    for c in &inv.cargo_crates {
        let doc = manifest(&root.join(&c.manifest_path))?;
        let workspace = workspace_for(root, &c.dir)?;
        if doc.get("package")?.get("name")?.as_str()? != c.name
            || external_target(&doc)
            || doc.get("package")?.get("workspace").is_some()
            || doc.get("patch").is_some()
            || doc.get("replace").is_some()
            || doc
                .get("package")?
                .get("build")
                .is_some_and(|v| v.as_str().is_some_and(|s| s != "build.rs"))
        {
            return None;
        }
        let targets = doc
            .get("target")
            .and_then(Value::as_table)
            .into_iter()
            .flat_map(|t| t.values());
        for section in std::iter::once(&doc).chain(targets) {
            for kind in [
                "dependencies",
                "build-dependencies",
                "dev-dependencies",
                "build_dependencies",
                "dev_dependencies",
            ] {
                let Some(deps) = section.get(kind) else {
                    continue;
                };
                for (alias, raw) in deps.as_table()? {
                    let spec = if raw.get("workspace").and_then(Value::as_bool) == Some(true) {
                        workspace
                            .get("workspace")?
                            .get("dependencies")?
                            .get(alias)?
                    } else {
                        raw
                    };
                    // Include optional and target-specific edges even when inactive on this host.
                    let name = spec.get("package").and_then(Value::as_str).unwrap_or(alias);
                    if let Some(users) = edges.get_mut(name) {
                        users.push(c.name.clone());
                    } else if spec.get("path").is_some() {
                        return None;
                    }
                }
            }
        }
    }
    Some(edges)
}
