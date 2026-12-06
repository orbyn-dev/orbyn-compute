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

/// Generates a `systemd --user` unit file for Linux.
pub fn render_systemd_unit(binary_path: &Path) -> String {
    format!(
        "[Unit]\n\
Description=Orbyn Compute Node Daemon\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart=\"{}\" node start\n\
Restart=on-failure\n\
RestartSec=5\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        binary_path.display()
    )
}

/// Generates a `launchd` LaunchAgent plist for macOS.
pub fn render_launchd_plist(binary_path: &Path, log_dir: &Path) -> String {
    let stdout_log = log_dir.join("node.stdout.log");
    let stderr_log = log_dir.join("node.stderr.log");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>dev.orbyn.compute</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{}</string>\n\
    <string>node</string>\n\
    <string>start</string>\n\
  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <true/>\n\
  <key>StandardOutPath</key>\n\
  <string>{}</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{}</string>\n\
</dict>\n\
</plist>\n",
        binary_path.display(),
        stdout_log.display(),
        stderr_log.display()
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

/// Resolves the `orbyn-compute` CLI binary path so GUI/Desktop installs register the daemon CLI
/// rather than launching a second GUI window on login.
pub fn resolve_daemon_executable() -> Result<PathBuf, NodeError> {
    let exe_name = if cfg!(windows) {
        "orbyn-compute.exe"
    } else {
        "orbyn-compute"
    };

    if let Ok(current) = std::env::current_exe() {
        let is_cli = current
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| {
                name.eq_ignore_ascii_case("orbyn-compute")
                    || name.eq_ignore_ascii_case("orbyn-compute.exe")
            });
        if is_cli && current.is_file() {
            return Ok(current);
        }
        if let Some(dir) = current.parent() {
            let sibling = dir.join(exe_name);
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }

    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    #[cfg(not(windows))]
    {
        let mut fallback_dirs = Vec::new();
        if let Some(home) = dirs::home_dir() {
            fallback_dirs.push(home.join(".local").join("bin"));
            fallback_dirs.push(home.join(".cargo").join("bin"));
        }
        fallback_dirs.push(PathBuf::from("/opt/homebrew/bin"));
        fallback_dirs.push(PathBuf::from("/usr/local/bin"));
        for dir in fallback_dirs {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    Err(NodeError::Service(format!(
        "could not locate `{exe_name}` binary on PATH; install `orbyn-compute` first"
    )))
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
}
