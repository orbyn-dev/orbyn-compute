//! Cross-OS detection and one-click `mcpServers` configuration for desktop AI clients
//! (`claude_desktop`, `cursor`, `windsurf`, `antigravity`).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::error::NodeError;
use crate::platform::set_restrictive_file_permissions;
use crate::service::resolve_daemon_executable;

const MCP_ENTRY_KEY: &str = "orbyn-compute";

/// Status of a supported AI client's local MCP configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpClientStatus {
    pub id: String,
    pub name: String,
    pub config_path: String,
    pub detected: bool,
    pub configured: bool,
    pub detail: String,
}

struct McpClientSpec {
    id: &'static str,
    name: &'static str,
}

const SUPPORTED_CLIENTS: &[McpClientSpec] = &[
    McpClientSpec {
        id: "claude_desktop",
        name: "Claude Desktop",
    },
    McpClientSpec {
        id: "cursor",
        name: "Cursor",
    },
    McpClientSpec {
        id: "windsurf",
        name: "Windsurf",
    },
    McpClientSpec {
        id: "antigravity",
        name: "Antigravity",
    },
];

/// Base directories used for resolving client MCP config paths.
#[derive(Clone, Debug)]
pub struct McpBaseDirs {
    pub home_dir: PathBuf,
    pub app_config_dir: PathBuf,
}

impl McpBaseDirs {
    /// Resolves host base directories (`home_dir` + OS app config directory).
    pub fn host() -> Result<Self, NodeError> {
        let home_dir = dirs::home_dir().ok_or_else(|| {
            NodeError::InvalidInput("cannot determine user home directory".into())
        })?;
        #[cfg(target_os = "macos")]
        let app_config_dir = home_dir.join("Library").join("Application Support");
        #[cfg(not(target_os = "macos"))]
        let app_config_dir = dirs::config_dir().unwrap_or_else(|| home_dir.join(".config"));
        Ok(Self {
            home_dir,
            app_config_dir,
        })
    }
}

fn find_spec(client_id: &str) -> Result<&'static McpClientSpec, NodeError> {
    SUPPORTED_CLIENTS
        .iter()
        .find(|spec| spec.id == client_id)
        .ok_or_else(|| {
            NodeError::InvalidInput(format!(
                "unsupported MCP client `{client_id}`; expected one of: claude_desktop, cursor, windsurf, antigravity"
            ))
        })
}

fn client_paths(spec: &McpClientSpec, dirs: &McpBaseDirs) -> (PathBuf, PathBuf, PathBuf) {
    match spec.id {
        "claude_desktop" => {
            let dir = dirs.app_config_dir.join("Claude");
            let file = dir.join("claude_desktop_config.json");
            (dirs.app_config_dir.clone(), dir, file)
        }
        "cursor" => {
            let dir = dirs.home_dir.join(".cursor");
            let file = dir.join("mcp.json");
            (dirs.home_dir.clone(), dir, file)
        }
        "windsurf" => {
            let dir = dirs.home_dir.join(".codeium").join("windsurf");
            let file = dir.join("mcp_config.json");
            (dirs.home_dir.clone(), dir, file)
        }
        "antigravity" => {
            let dir = dirs.home_dir.join(".gemini").join("antigravity");
            let file = dir.join("mcp_config.json");
            (dirs.home_dir.clone(), dir, file)
        }
        _ => unreachable!("client_id validated by find_spec"),
    }
}

fn ensure_safe_mcp_hierarchy(base_dir: &Path, target_file: &Path) -> Result<bool, NodeError> {
    match fs::symlink_metadata(base_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(NodeError::InvalidInput(format!(
                    "refusing symlink MCP base directory `{}`",
                    base_dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(NodeError::InvalidInput(format!(
                    "MCP base path `{}` is not a directory",
                    base_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(NodeError::Io {
                context: "stat MCP base directory",
                source: err,
            });
        }
    }

    let rel = target_file.strip_prefix(base_dir).map_err(|_| {
        NodeError::InvalidInput(format!(
            "MCP config `{}` escapes base directory `{}`",
            target_file.display(),
            base_dir.display()
        ))
    })?;
    let components: Vec<_> = rel.components().collect();
    if components.is_empty() {
        return Err(NodeError::InvalidInput(format!(
            "invalid MCP config path `{}`",
            target_file.display()
        )));
    }

    let mut cursor = base_dir.to_path_buf();
    for (idx, comp) in components.iter().enumerate() {
        let std::path::Component::Normal(part) = comp else {
            return Err(NodeError::InvalidInput(format!(
                "unsafe component in MCP config path `{}`",
                target_file.display()
            )));
        };
        cursor.push(part);
        let is_last = idx + 1 == components.len();
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(NodeError::InvalidInput(format!(
                        "refusing symlink in MCP config path `{}`",
                        cursor.display()
                    )));
                }
                if is_last {
                    if !meta.is_file() {
                        return Err(NodeError::InvalidInput(format!(
                            "MCP config path `{}` exists and is not a regular file",
                            cursor.display()
                        )));
                    }
                    return Ok(true);
                } else if !meta.is_dir() {
                    return Err(NodeError::InvalidInput(format!(
                        "MCP config parent `{}` exists and is not a directory",
                        cursor.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(false);
            }
            Err(err) => {
                return Err(NodeError::Io {
                    context: "stat MCP config hierarchy",
                    source: err,
                });
            }
        }
    }
    Ok(false)
}

fn read_json_object(base_dir: &Path, path: &Path) -> Result<(bool, Map<String, Value>), NodeError> {
    let exists = ensure_safe_mcp_hierarchy(base_dir, path)?;
    if !exists {
        return Ok((false, Map::new()));
    }
    let raw = fs::read_to_string(path).map_err(|source| NodeError::Io {
        context: "read MCP config file",
        source,
    })?;
    if raw.trim().is_empty() {
        return Ok((true, Map::new()));
    }
    let parsed: Value = serde_json::from_str(&raw).map_err(|err| {
        NodeError::InvalidInput(format!(
            "existing MCP config `{}` is not valid JSON: {err}",
            path.display()
        ))
    })?;
    let obj = parsed.as_object().cloned().ok_or_else(|| {
        NodeError::InvalidInput(format!(
            "existing MCP config `{}` must have a JSON object at top level",
            path.display()
        ))
    })?;
    Ok((true, obj))
}

fn write_json_atomic(
    base_dir: &Path,
    path: &Path,
    root: &Map<String, Value>,
) -> Result<(), NodeError> {
    let _ = ensure_safe_mcp_hierarchy(base_dir, path)?;
    let parent = path.parent().ok_or_else(|| {
        NodeError::InvalidInput(format!("MCP config `{}` has no parent dir", path.display()))
    })?;
    fs::create_dir_all(parent).map_err(|source| NodeError::Io {
        context: "create MCP config directory",
        source,
    })?;
    let _ = ensure_safe_mcp_hierarchy(base_dir, path)?;

    let mut bytes = serde_json::to_vec_pretty(&Value::Object(root.clone()))?;
    bytes.push(b'\n');

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("mcp-config.json");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", Uuid::new_v4()));

    let write_res = (|| -> Result<(), NodeError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|source| NodeError::Io {
                context: "create temp MCP config",
                source,
            })?;
        file.write_all(&bytes).map_err(|source| NodeError::Io {
            context: "write temp MCP config",
            source,
        })?;
        file.sync_all().map_err(|source| NodeError::Io {
            context: "sync temp MCP config",
            source,
        })?;
        set_restrictive_file_permissions(&tmp_path)?;
        fs::rename(&tmp_path, path).map_err(|source| NodeError::Io {
            context: "replace MCP config file",
            source,
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn inspect_client(spec: &McpClientSpec, dirs: &McpBaseDirs) -> McpClientStatus {
    let (base_dir, detect_dir, config_path) = client_paths(spec, dirs);
    let path_str = config_path.to_string_lossy().into_owned();
    let dir_exists = fs::symlink_metadata(&detect_dir).is_ok();

    match read_json_object(&base_dir, &config_path) {
        Ok((file_exists, root)) => {
            let detected = file_exists || dir_exists;
            let configured = root
                .get("mcpServers")
                .and_then(Value::as_object)
                .is_some_and(|servers| servers.contains_key(MCP_ENTRY_KEY));
            let detail = if configured {
                format!("Configured in {path_str}")
            } else if detected {
                format!("Detected ({path_str})")
            } else {
                format!("Not detected ({path_str})")
            };
            McpClientStatus {
                id: spec.id.to_owned(),
                name: spec.name.to_owned(),
                config_path: path_str,
                detected,
                configured,
                detail,
            }
        }
        Err(err) => McpClientStatus {
            id: spec.id.to_owned(),
            name: spec.name.to_owned(),
            config_path: path_str,
            detected: true,
            configured: false,
            detail: err.to_string(),
        },
    }
}

fn resolved_command_string() -> String {
    match resolve_daemon_executable() {
        Ok(path) => path.to_string_lossy().into_owned(),
        Err(_) => MCP_ENTRY_KEY.to_owned(),
    }
}

/// Lists all supported desktop AI clients and their current `orbyn-compute` MCP configuration state.
pub fn list_mcp_clients() -> Result<Vec<McpClientStatus>, NodeError> {
    let dirs = McpBaseDirs::host()?;
    Ok(list_mcp_clients_with_dirs(&dirs))
}

/// Testable core of [`list_mcp_clients`] using explicit [`McpBaseDirs`].
pub fn list_mcp_clients_with_dirs(dirs: &McpBaseDirs) -> Vec<McpClientStatus> {
    SUPPORTED_CLIENTS
        .iter()
        .map(|spec| inspect_client(spec, dirs))
        .collect()
}

/// Installs or updates the `"orbyn-compute"` MCP server entry for `client_id`.
pub fn configure_mcp_client(client_id: &str) -> Result<McpClientStatus, NodeError> {
    let dirs = McpBaseDirs::host()?;
    let command = resolved_command_string();
    configure_mcp_client_with_dirs(client_id, &dirs, &command)
}

/// Testable core of [`configure_mcp_client`] using explicit [`McpBaseDirs`] and command binary.
pub fn configure_mcp_client_with_dirs(
    client_id: &str,
    dirs: &McpBaseDirs,
    command: &str,
) -> Result<McpClientStatus, NodeError> {
    let spec = find_spec(client_id)?;
    let trimmed_cmd = command.trim();
    if trimmed_cmd.is_empty() {
        return Err(NodeError::InvalidInput(
            "MCP command path must not be empty".into(),
        ));
    }

    let (base_dir, _, config_path) = client_paths(spec, dirs);
    let (_, mut root) = read_json_object(&base_dir, &config_path)?;

    let servers_val = root
        .entry("mcpServers".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers = servers_val.as_object_mut().ok_or_else(|| {
        NodeError::InvalidInput(format!(
            "existing MCP config `{}` has non-object `mcpServers` field",
            config_path.display()
        ))
    })?;

    servers.insert(
        MCP_ENTRY_KEY.to_owned(),
        serde_json::json!({
            "command": trimmed_cmd,
            "args": ["mcp"],
        }),
    );

    write_json_atomic(&base_dir, &config_path, &root)?;
    Ok(inspect_client(spec, dirs))
}

/// Removes the `"orbyn-compute"` MCP server entry for `client_id`, preserving all other config.
pub fn remove_mcp_client(client_id: &str) -> Result<McpClientStatus, NodeError> {
    let dirs = McpBaseDirs::host()?;
    remove_mcp_client_with_dirs(client_id, &dirs)
}

/// Testable core of [`remove_mcp_client`] using explicit [`McpBaseDirs`].
pub fn remove_mcp_client_with_dirs(
    client_id: &str,
    dirs: &McpBaseDirs,
) -> Result<McpClientStatus, NodeError> {
    let spec = find_spec(client_id)?;
    let (base_dir, _, config_path) = client_paths(spec, dirs);
    let (exists, mut root) = read_json_object(&base_dir, &config_path)?;
    if !exists {
        return Ok(inspect_client(spec, dirs));
    }

    if let Some(servers_val) = root.get_mut("mcpServers") {
        let servers = servers_val.as_object_mut().ok_or_else(|| {
            NodeError::InvalidInput(format!(
                "existing MCP config `{}` has non-object `mcpServers` field",
                config_path.display()
            ))
        })?;
        if servers.remove(MCP_ENTRY_KEY).is_some() {
            write_json_atomic(&base_dir, &config_path, &root)?;
        }
    }

    Ok(inspect_client(spec, dirs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dirs(tag: &str) -> (PathBuf, McpBaseDirs) {
        let root = std::env::temp_dir().join(format!("orbyn-mcp-setup-{tag}-{}", Uuid::new_v4()));
        let home_dir = root.join("home");
        let app_config_dir = root.join("appdata");
        fs::create_dir_all(&home_dir).expect("mkdir home");
        fs::create_dir_all(&app_config_dir).expect("mkdir appdata");
        (
            root,
            McpBaseDirs {
                home_dir,
                app_config_dir,
            },
        )
    }

    #[test]
    fn lists_all_four_clients_and_preserves_existing_json_on_configure_and_remove() {
        let (root, dirs) = temp_dirs("preserve");

        // Pre-seed Claude Desktop config with unrelated keys & another MCP server.
        let claude_dir = dirs.app_config_dir.join("Claude");
        fs::create_dir_all(&claude_dir).expect("mkdir claude");
        let claude_path = claude_dir.join("claude_desktop_config.json");
        fs::write(
            &claude_path,
            r#"{
  "theme": "dark",
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem"]
    }
  }
}
"#,
        )
        .expect("seed claude config");

        let initial = list_mcp_clients_with_dirs(&dirs);
        assert_eq!(initial.len(), 4);
        let claude = initial
            .iter()
            .find(|c| c.id == "claude_desktop")
            .expect("claude entry");
        assert!(claude.detected);
        assert!(!claude.configured);

        // Configure claude_desktop -> adds orbyn-compute while preserving theme & filesystem.
        let configured =
            configure_mcp_client_with_dirs("claude_desktop", &dirs, "/opt/orbyn/orbyn-compute")
                .expect("configure claude");
        assert!(configured.configured);

        let updated_raw: Value =
            serde_json::from_str(&fs::read_to_string(&claude_path).expect("read updated"))
                .expect("parse updated");
        assert_eq!(updated_raw["theme"], "dark");
        assert_eq!(updated_raw["mcpServers"]["filesystem"]["command"], "npx");
        assert_eq!(
            updated_raw["mcpServers"]["orbyn-compute"]["command"],
            "/opt/orbyn/orbyn-compute"
        );
        assert_eq!(
            updated_raw["mcpServers"]["orbyn-compute"]["args"],
            serde_json::json!(["mcp"])
        );

        // Remove claude_desktop -> removes only orbyn-compute, preserving filesystem.
        let removed = remove_mcp_client_with_dirs("claude_desktop", &dirs).expect("remove claude");
        assert!(!removed.configured);
        let after_remove: Value =
            serde_json::from_str(&fs::read_to_string(&claude_path).expect("read after remove"))
                .expect("parse after remove");
        assert_eq!(after_remove["theme"], "dark");
        assert_eq!(after_remove["mcpServers"]["filesystem"]["command"], "npx");
        assert!(after_remove["mcpServers"].get("orbyn-compute").is_none());

        // Configure Cursor from scratch (directory did not exist yet).
        let cursor = configure_mcp_client_with_dirs("cursor", &dirs, "orbyn-compute")
            .expect("configure cursor");
        assert!(cursor.detected);
        assert!(cursor.configured);
        assert!(dirs.home_dir.join(".cursor").join("mcp.json").is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_unknown_client_and_malformed_json_without_clobbering() {
        let (root, dirs) = temp_dirs("malformed");
        assert!(matches!(
            configure_mcp_client_with_dirs("unknown_ide", &dirs, "orbyn-compute"),
            Err(NodeError::InvalidInput(_))
        ));

        let cursor_dir = dirs.home_dir.join(".cursor");
        fs::create_dir_all(&cursor_dir).expect("mkdir cursor");
        let cursor_path = cursor_dir.join("mcp.json");
        let broken = "{ not valid json";
        fs::write(&cursor_path, broken).expect("write malformed");

        let err = configure_mcp_client_with_dirs("cursor", &dirs, "orbyn-compute")
            .expect_err("malformed json must error");
        assert!(matches!(err, NodeError::InvalidInput(_)));
        assert_eq!(
            fs::read_to_string(&cursor_path).expect("read intact"),
            broken
        );

        let listed = list_mcp_clients_with_dirs(&dirs);
        let cursor = listed.iter().find(|c| c.id == "cursor").expect("cursor");
        assert!(cursor.detected);
        assert!(!cursor.configured);
        assert!(cursor.detail.contains("not valid JSON"));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_target_config_file() {
        use std::os::unix::fs::symlink;

        let (root, dirs) = temp_dirs("symlink");
        let decoy = root.join("decoy.json");
        fs::write(&decoy, "{}").expect("write decoy");

        let windsurf_dir = dirs.home_dir.join(".codeium").join("windsurf");
        fs::create_dir_all(&windsurf_dir).expect("mkdir windsurf");
        let windsurf_path = windsurf_dir.join("mcp_config.json");
        symlink(&decoy, &windsurf_path).expect("create symlink");

        let err = configure_mcp_client_with_dirs("windsurf", &dirs, "orbyn-compute")
            .expect_err("symlink config file must be refused");
        assert!(matches!(err, NodeError::InvalidInput(_)));
        assert_eq!(fs::read_to_string(&decoy).expect("read decoy"), "{}");

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_parent_directory_without_writing_outside_base_dir() {
        use std::os::unix::fs::symlink;

        let (root, dirs) = temp_dirs("parent-symlink");
        let outside_dir = root.join("outside");
        fs::create_dir_all(&outside_dir).expect("mkdir outside");

        let cursor_symlink = dirs.home_dir.join(".cursor");
        symlink(&outside_dir, &cursor_symlink).expect("symlink parent dir");

        let err = configure_mcp_client_with_dirs("cursor", &dirs, "orbyn-compute")
            .expect_err("symlinked parent dir must be refused");
        assert!(matches!(err, NodeError::InvalidInput(_)));
        assert!(!outside_dir.join("mcp.json").exists());

        let listed = list_mcp_clients_with_dirs(&dirs);
        let cursor = listed.iter().find(|c| c.id == "cursor").expect("cursor");
        assert!(!cursor.configured);
        assert!(cursor.detail.contains("refusing symlink"));

        let _ = fs::remove_dir_all(&root);
    }
}
