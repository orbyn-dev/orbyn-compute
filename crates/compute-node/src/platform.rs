//! Safe cross-OS hardware probing, standard paths, and permission helpers (`unsafe_code = "forbid"`).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use compute_contracts::{NodeBudget, NodeCapabilities};
use sysinfo::{Disks, System};

use crate::error::NodeError;

/// Canonical lowercase OS name (`"linux"`, `"macos"`, `"windows"`).
pub const fn current_os() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

/// Canonical architecture string (`"x86_64"`, `"aarch64"`, etc.).
pub const fn current_arch() -> &'static str {
    std::env::consts::ARCH
}

/// Default local data directory for CAS blobs and node state.
pub fn default_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("orbyn-compute")
}

/// Default local config directory for `node-policy.toml` and `identity.json`.
pub fn default_config_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(default_data_dir)
        .join("orbyn-compute")
}

/// Default local IPC endpoint (Unix domain socket on Unix, user-scoped Named Pipe on Windows).
pub fn default_ipc_endpoint() -> String {
    #[cfg(unix)]
    {
        let base = dirs::runtime_dir().unwrap_or_else(std::env::temp_dir);
        base.join("orbyn-compute-daemon.sock")
            .to_string_lossy()
            .into_owned()
    }
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME")
            .unwrap_or_else(|_| "user".to_string())
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect::<String>();
        format!(r"\\.\pipe\orbyn-compute-{user}")
    }
}

/// Restricts file permissions (`0600` on Unix; preserves user-profile ACLs on Windows).
pub fn set_restrictive_file_permissions(path: &Path) -> Result<(), NodeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(path, perms).map_err(|source| NodeError::Io {
            context: "set 0600 permissions",
            source,
        })?;
    }
    #[cfg(windows)]
    {
        let _ = path;
    }
    Ok(())
}

/// Queries free disk bytes on the filesystem hosting `path` using safe `sysinfo::Disks`.
pub fn host_free_disk_bytes(path: &Path) -> u64 {
    let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let disks = Disks::new_with_refreshed_list();
    let mut best_match: Option<(usize, u64)> = None;
    for disk in disks.list() {
        let mount = disk.mount_point();
        if target.starts_with(mount) {
            let len = mount.as_os_str().len();
            if best_match.is_none_or(|(best_len, _)| len > best_len) {
                best_match = Some((len, disk.available_space()));
            }
        }
    }
    best_match
        .map(|(_, space)| space)
        .or_else(|| disks.list().first().map(|d| d.available_space()))
        .unwrap_or(0)
}

/// Probes local CPU cores, RAM, and runtime capabilities without `unsafe`.
pub fn probe_capabilities(
    docker_available: bool,
    warm_cas_digests: Vec<String>,
    disk_pressure: bool,
) -> NodeCapabilities {
    let mut sys = System::new();
    sys.refresh_cpu_all();
    sys.refresh_memory();

    let cpu_cores = u32::try_from(sys.cpus().len().max(1)).unwrap_or(u32::MAX);
    let total_memory_bytes = sys.total_memory();
    let mut runtimes = Vec::new();
    if docker_available {
        runtimes.push("docker".to_string());
    }
    runtimes.push("process".to_string());

    NodeCapabilities {
        os: current_os().to_string(),
        arch: current_arch().to_string(),
        runtimes,
        cpu_cores,
        total_memory_bytes,
        gpu_devices: Vec::new(),
        total_vram_bytes: 0,
        on_battery: false,
        user_idle: false,
        disk_pressure,
        has_container_runtime: docker_available,
        warm_cas_digests,
        lan_endpoint: None,
    }
}

/// Checks if `docker info` succeeds within 5 seconds.
pub async fn check_docker_available() -> bool {
    let cmd = tokio::process::Command::new("docker")
        .arg("info")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    matches!(
        tokio::time::timeout(Duration::from_secs(5), cmd).await,
        Ok(Ok(status)) if status.success()
    )
}

/// Clamps live `NodeBudget` free headroom to physical host capacity.
pub fn clamp_budget_to_host(budget: &NodeBudget, caps: &NodeCapabilities) -> NodeBudget {
    let mut out = budget.clone();
    out.max_cpu_cores = out.max_cpu_cores.min(caps.cpu_cores);
    out.free_cpu_cores = out.free_cpu_cores.min(out.max_cpu_cores);
    if caps.total_memory_bytes > 0 {
        out.max_memory_bytes = out.max_memory_bytes.min(caps.total_memory_bytes);
        out.free_memory_bytes = out.free_memory_bytes.min(out.max_memory_bytes);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_host_cpu_ram_and_disk_cleanly() {
        let caps = probe_capabilities(false, vec![], false);
        assert!(caps.cpu_cores >= 1);
        assert!(caps.total_memory_bytes > 0);
        assert!(["linux", "macos", "windows"].contains(&caps.os.as_str()));
        let free = host_free_disk_bytes(&std::env::temp_dir());
        assert!(free > 0);
    }
}
