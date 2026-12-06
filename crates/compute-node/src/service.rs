//! Cross-OS background service definition and install/uninstall/status helpers.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::NodeError;

/// Structured OS login-service installation state shared by CLI and Desktop IPC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatusView {
    pub installed: bool,
    pub platform: String,
    pub detail: String,
}

/// Generated OS service artifact description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceDefinition {
    pub kind: &'static str,
    pub path: Option<PathBuf>,
    pub contents: String,
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn systemd_escape_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\n' | '\r' | '\0' => {}
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out
}

fn validate_service_path(path: &Path) -> Result<(), NodeError> {
    let s = path.to_string_lossy();
    if s.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) {
        return Err(NodeError::InvalidInput(
            "service binary path contains forbidden control characters".into(),
        ));
    }
    Ok(())
}

/// Generates a `systemd --user` unit file for Linux.
pub fn render_systemd_unit(binary_path: &Path) -> String {
    let escaped = systemd_escape_quoted(&binary_path.to_string_lossy());
    format!(
        "[Unit]\n\
Description=Orbyn Compute Node Daemon\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart=\"{escaped}\" node start\n\
Restart=on-failure\n\
RestartSec=5\n\
\n\
[Install]\n\
WantedBy=default.target\n",
    )
}

/// Generates a `launchd` LaunchAgent plist for macOS.
pub fn render_launchd_plist(binary_path: &Path, log_dir: &Path) -> String {
    let bin_xml = xml_escape(&binary_path.to_string_lossy());
    let stdout_log = xml_escape(&log_dir.join("node.stdout.log").to_string_lossy());
    let stderr_log = xml_escape(&log_dir.join("node.stderr.log").to_string_lossy());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>dev.orbyn.compute</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{bin_xml}</string>\n\
    <string>node</string>\n\
    <string>start</string>\n\
  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <true/>\n\
  <key>StandardOutPath</key>\n\
  <string>{stdout_log}</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{stderr_log}</string>\n\
</dict>\n\
</plist>\n",
    )
}

/// Generates the Windows `sc.exe` command arguments to register `OrbynCompute`.
pub fn windows_sc_create_args(binary_path: &Path) -> Vec<String> {
    vec![
        "create".into(),
        "OrbynCompute".into(),
        format!("binPath= \"{}\" node start", binary_path.display()),
        "start=".into(),
        "auto".into(),
    ]
}

/// Computes the OS-native service definition without mutating system state.
pub fn build_service_definition(binary_path: &Path, data_dir: &Path) -> ServiceDefinition {
    if cfg!(target_os = "macos") {
        let home = dirs::home_dir().unwrap_or_else(|| data_dir.to_path_buf());
        let path = home
            .join("Library")
            .join("LaunchAgents")
            .join("dev.orbyn.compute.plist");
        ServiceDefinition {
            kind: "launchd",
            path: Some(path),
            contents: render_launchd_plist(binary_path, data_dir),
        }
    } else if cfg!(target_os = "windows") {
        ServiceDefinition {
            kind: "windows_service",
            path: None,
            contents: format!("sc.exe {}", windows_sc_create_args(binary_path).join(" ")),
        }
    } else {
        let cfg_dir = dirs::config_dir().unwrap_or_else(|| data_dir.to_path_buf());
        let path = cfg_dir
            .join("systemd")
            .join("user")
            .join("orbyn-compute.service");
        ServiceDefinition {
            kind: "systemd_user",
            path: Some(path),
            contents: render_systemd_unit(binary_path),
        }
    }
}

/// Installs the user-level OS service for `orbyn-compute node start`.
pub fn install_service(
    binary_path: &Path,
    data_dir: &Path,
) -> Result<ServiceDefinition, NodeError> {
    validate_service_path(binary_path)?;
    validate_service_path(data_dir)?;
    let def = build_service_definition(binary_path, data_dir);
    if let Some(path) = &def.path {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| NodeError::Io {
                context: "create service directory",
                source,
            })?;
        }
        std::fs::write(path, def.contents.as_bytes()).map_err(|source| NodeError::Io {
            context: "write service definition",
            source,
        })?;
    }

    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        let _ = Command::new("systemctl")
            .args(["--user", "enable", "--now", "orbyn-compute.service"])
            .status();
    }
    #[cfg(target_os = "macos")]
    if let Some(path) = &def.path {
        let _ = Command::new("launchctl")
            .args(["load", "-w"])
            .arg(path)
            .status();
    }
    #[cfg(target_os = "windows")]
    {
        let args = windows_sc_create_args(binary_path);
        let status = Command::new("sc.exe")
            .args(&args)
            .status()
            .map_err(|source| NodeError::Io {
                context: "invoke sc.exe create",
                source,
            })?;
        if !status.success() {
            return Err(NodeError::Service("sc.exe create failed".into()));
        }
    }
    Ok(def)
}

/// Uninstalls the user-level OS service.
pub fn uninstall_service(data_dir: &Path) -> Result<(), NodeError> {
    let def = build_service_definition(Path::new("orbyn-compute"), data_dir);
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", "orbyn-compute.service"])
            .status();
    }
    #[cfg(target_os = "macos")]
    if let Some(path) = &def.path {
        let _ = Command::new("launchctl")
            .args(["unload", "-w"])
            .arg(path)
            .status();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("sc.exe")
            .args(["delete", "OrbynCompute"])
            .status();
    }
    if let Some(path) = &def.path
        && path.exists()
    {
        std::fs::remove_file(path).map_err(|source| NodeError::Io {
            context: "remove service definition",
            source,
        })?;
    }
    Ok(())
}

fn resolve_daemon_executable_from(
    current_exe: Option<&Path>,
    path_env: Option<&std::ffi::OsStr>,
    fallback_dirs: &[PathBuf],
    exe_name: &str,
) -> Result<PathBuf, NodeError> {
    if let Some(current) = current_exe {
        let is_cli = current
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| {
                name.eq_ignore_ascii_case("orbyn-compute")
                    || name.eq_ignore_ascii_case("orbyn-compute.exe")
            });
        if is_cli && current.is_file() {
            return Ok(current.to_path_buf());
        }
        if let Some(dir) = current.parent() {
            let sibling = dir.join(exe_name);
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }

    if let Some(raw_path) = path_env {
        for dir in std::env::split_paths(raw_path) {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    for dir in fallback_dirs {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    Err(NodeError::Service(format!(
        "could not locate `{exe_name}` binary on PATH; install `orbyn-compute` first"
    )))
}

/// Resolves the `orbyn-compute` CLI binary path so GUI/Desktop installs register the daemon CLI
/// rather than launching a second GUI window on login.
pub fn resolve_daemon_executable() -> Result<PathBuf, NodeError> {
    let exe_name = if cfg!(windows) {
        "orbyn-compute.exe"
    } else {
        "orbyn-compute"
    };
    let current = std::env::current_exe().ok();
    let path_env = std::env::var_os("PATH");
    let mut fallback_dirs = Vec::new();
    if let Some(home) = dirs::home_dir() {
        fallback_dirs.push(home.join(".cargo").join("bin"));
        fallback_dirs.push(home.join(".local").join("bin"));
    }
    #[cfg(not(windows))]
    {
        fallback_dirs.push(PathBuf::from("/opt/homebrew/bin"));
        fallback_dirs.push(PathBuf::from("/usr/local/bin"));
    }
    resolve_daemon_executable_from(
        current.as_deref(),
        path_env.as_deref(),
        &fallback_dirs,
        exe_name,
    )
}

/// Checks OS service installation status with structured fields for GUI/IPC callers.
pub fn service_status_report(data_dir: &Path) -> ServiceStatusView {
    let def = build_service_definition(Path::new("orbyn-compute"), data_dir);
    let platform = def.kind.to_string();
    if let Some(path) = &def.path {
        let installed = path.exists();
        let detail = if installed {
            format!("installed ({}: {})", def.kind, path.display())
        } else {
            format!("not installed ({})", def.kind)
        };
        ServiceStatusView {
            installed,
            platform,
            detail,
        }
    } else {
        #[cfg(target_os = "windows")]
        {
            let installed = matches!(
                Command::new("sc.exe")
                    .args(["query", "OrbynCompute"])
                    .output(),
                Ok(out) if out.status.success()
            );
            let detail = if installed {
                format!("installed ({platform})")
            } else {
                format!("not installed ({platform})")
            };
            ServiceStatusView {
                installed,
                platform,
                detail,
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            ServiceStatusView {
                installed: false,
                platform: platform.clone(),
                detail: format!("not installed ({platform})"),
            }
        }
    }
}

/// Checks OS service installation status as a human-readable summary.
pub fn service_status(data_dir: &Path) -> String {
    service_status_report(data_dir).detail
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_cross_os_service_definitions() {
        let bin = Path::new("/usr/local/bin/orbyn-compute");
        let unit = render_systemd_unit(bin);
        assert!(unit.contains("ExecStart=\"/usr/local/bin/orbyn-compute\" node start"));

        let plist = render_launchd_plist(bin, Path::new("/tmp/orbyn"));
        assert!(plist.contains("dev.orbyn.compute"));
        assert!(plist.contains("<string>/usr/local/bin/orbyn-compute</string>"));

        let sc_args = windows_sc_create_args(Path::new(r"C:\Program Files\orbyn-compute.exe"));
        assert_eq!(sc_args[0], "create");
        assert_eq!(sc_args[1], "OrbynCompute");
    }

    #[test]
    fn escapes_launchd_xml_and_systemd_unit_characters() {
        let evil_bin = Path::new(r#"/opt/a&b<c>"d'e\f%g/orbyn-compute"#);
        let evil_dir = Path::new("/tmp/x&y<z>");
        let plist = render_launchd_plist(evil_bin, evil_dir);
        assert!(plist.contains("&amp;"), "{plist}");
        assert!(plist.contains("&lt;"), "{plist}");
        assert!(plist.contains("&gt;"), "{plist}");
        assert!(plist.contains("&quot;"), "{plist}");
        assert!(plist.contains("&apos;"), "{plist}");

        let newline_bin = Path::new("/tmp/a\nExecStart=/bin/sh/orbyn-compute");
        let unit = render_systemd_unit(newline_bin);
        assert!(!unit.contains("\nExecStart=/bin/sh"), "{unit}");
        let escaped_unit = render_systemd_unit(evil_bin);
        assert!(escaped_unit.contains(r#"\"d'e\\f%%g"#), "{escaped_unit}");
    }

    #[test]
    fn service_status_report_and_resolve_daemon_executable_work() {
        let dir = std::env::temp_dir().join(format!("orbyn-svc-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let report = service_status_report(&dir);
        assert!(!report.platform.is_empty());
        assert!(!report.detail.is_empty());

        let bin_dir = dir.join("bin");
        std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
        let exe_name = if cfg!(windows) {
            "orbyn-compute.exe"
        } else {
            "orbyn-compute"
        };
        let fake_cli = bin_dir.join(exe_name);
        std::fs::write(&fake_cli, b"cli").expect("write fake cli");

        let joined_path = std::env::join_paths([&bin_dir]).expect("join paths");
        let resolved =
            resolve_daemon_executable_from(None, Some(joined_path.as_os_str()), &[], exe_name)
                .expect("resolve from PATH");
        assert_eq!(resolved, fake_cli);

        let fallback_resolved =
            resolve_daemon_executable_from(None, None, std::slice::from_ref(&bin_dir), exe_name)
                .expect("resolve from fallback dir");
        assert_eq!(fallback_resolved, fake_cli);

        let missing = resolve_daemon_executable_from(None, None, &[], exe_name)
            .expect_err("missing binary must error");
        assert!(missing.to_string().contains("could not locate"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
