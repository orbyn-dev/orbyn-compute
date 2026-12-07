//! Safe cross-OS hardware probing, standard paths, and permission helpers (`unsafe_code = "forbid"`).

use std::collections::VecDeque;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(not(target_os = "macos"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use compute_contracts::{
    MANIFEST_VERSION_V1, MANIFEST_VERSION_V2, MANIFEST_VERSION_V3, NodeBudget, NodeCapabilities,
    TelemetrySample,
};
use sysinfo::{Disks, System};

use crate::error::NodeError;

const SUBPROCESS_TIMEOUT: Duration = Duration::from_millis(1500);
const TELEMETRY_CACHE_TTL: Duration = Duration::from_millis(900);
const TELEMETRY_HISTORY_INTERVAL: Duration = Duration::from_secs(5);
const TELEMETRY_HISTORY_MAX_POINTS: usize = 90;
const MAX_SUBPROCESS_STDOUT_BYTES: usize = 512 * 1024;
const MIB: u64 = 1024 * 1024;

static SYSTEM_PROBE: OnceLock<Mutex<CachedTelemetryProbe>> = OnceLock::new();
static TELEMETRY_HISTORY: OnceLock<Mutex<TelemetryHistoryBuffer>> = OnceLock::new();

#[cfg(target_os = "macos")]
static MACOS_GPU_CACHE: OnceLock<Vec<String>> = OnceLock::new();

#[cfg(not(target_os = "macos"))]
static NVIDIA_SMI_MISSING: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GpuTelemetry {
    pub gpu_devices: Vec<String>,
    pub total_vram_bytes: u64,
    pub gpu_usage_percent: Option<u8>,
    pub vram_used_bytes: Option<u64>,
}

#[derive(Clone)]
struct OsTelemetrySnapshot {
    cpu_cores: u32,
    total_memory_bytes: u64,
    memory_used_bytes: Option<u64>,
    cpu_usage_percent: Option<u8>,
    gpu: GpuTelemetry,
}

struct CachedTelemetryProbe {
    sys: System,
    last_sampled: Option<(Instant, OsTelemetrySnapshot)>,
}

#[derive(Default)]
struct TelemetryHistoryBuffer {
    samples: VecDeque<TelemetrySample>,
    last_recorded: Option<Instant>,
}

fn telemetry_history_buffer() -> &'static Mutex<TelemetryHistoryBuffer> {
    TELEMETRY_HISTORY.get_or_init(|| Mutex::new(TelemetryHistoryBuffer::default()))
}

fn compute_memory_usage_percent(total_bytes: u64, used_bytes: Option<u64>) -> u8 {
    let Some(used) = used_bytes else {
        return 0;
    };
    if total_bytes == 0 {
        return 0;
    }
    let pct = (u128::from(used) * 100) / u128::from(total_bytes);
    pct.min(100) as u8
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn push_history_sample(buf: &mut TelemetryHistoryBuffer, sample: TelemetrySample, now: Instant) {
    let should_record = match buf.last_recorded {
        None => true,
        Some(prev) => now.saturating_duration_since(prev) >= TELEMETRY_HISTORY_INTERVAL,
    };
    if !should_record {
        return;
    }
    if buf.samples.len() >= TELEMETRY_HISTORY_MAX_POINTS {
        buf.samples.pop_front();
    }
    buf.samples.push_back(sample);
    buf.last_recorded = Some(now);
}

fn maybe_record_telemetry_sample(snapshot: &OsTelemetrySnapshot) {
    let sample = TelemetrySample {
        timestamp_unix_ms: now_unix_ms(),
        cpu_usage_percent: snapshot.cpu_usage_percent.unwrap_or(0),
        memory_usage_percent: compute_memory_usage_percent(
            snapshot.total_memory_bytes,
            snapshot.memory_used_bytes,
        ),
        gpu_usage_percent: snapshot.gpu.gpu_usage_percent,
    };
    let mut guard = telemetry_history_buffer()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    push_history_sample(&mut guard, sample, Instant::now());
}

/// Returns the bounded ring-buffer snapshot (up to 90 recent telemetry samples).
pub fn telemetry_history_snapshot() -> Vec<TelemetrySample> {
    let guard = telemetry_history_buffer()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.samples.iter().copied().collect()
}

fn cached_system() -> &'static Mutex<CachedTelemetryProbe> {
    SYSTEM_PROBE.get_or_init(|| {
        let mut sys = System::new();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        Mutex::new(CachedTelemetryProbe {
            sys,
            last_sampled: None,
        })
    })
}

fn run_bounded_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<Option<String>, std::io::ErrorKind> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.kind())?;

    // Drain stdout concurrently so outputs larger than OS pipe buffers cannot deadlock wait.
    let stdout_handle = child.stdout.take().map(|mut stdout| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if buf.len() < MAX_SUBPROCESS_STDOUT_BYTES {
                            let take = n.min(MAX_SUBPROCESS_STDOUT_BYTES - buf.len());
                            buf.extend_from_slice(&chunk[..take]);
                        }
                    }
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        })
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let output = stdout_handle.and_then(|h| h.join().ok());
    match status {
        Some(s) if s.success() => Ok(output),
        _ => Ok(None),
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_macos_displays(output: &str) -> Vec<String> {
    let mut models = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Chipset Model:") {
            let model = rest.trim();
            if !model.is_empty() && !models.iter().any(|existing| existing == model) {
                models.push(model.to_string());
            }
        }
    }
    models
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn parse_nvidia_smi_csv(output: &str) -> GpuTelemetry {
    let mut devices = Vec::new();
    let mut total_vram_mib: u64 = 0;
    let mut used_vram_mib: u64 = 0;
    let mut saw_used_vram = false;
    let mut util_sum: u32 = 0;
    let mut util_count: u32 = 0;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if parts.is_empty() || parts[0].is_empty() {
            continue;
        }
        devices.push(parts[0].to_string());
        if let Some(total_mib) = parts.get(1).and_then(|s| s.parse::<u64>().ok()) {
            total_vram_mib = total_vram_mib.saturating_add(total_mib);
        }
        if let Some(used_mib) = parts.get(2).and_then(|s| s.parse::<u64>().ok()) {
            used_vram_mib = used_vram_mib.saturating_add(used_mib);
            saw_used_vram = true;
        }
        if let Some(util) = parts.get(3).and_then(|s| s.parse::<u32>().ok()) {
            util_sum = util_sum.saturating_add(util.min(100));
            util_count = util_count.saturating_add(1);
        }
    }

    let gpu_usage_percent = util_sum
        .saturating_add(util_count / 2)
        .checked_div(util_count)
        .map(|avg| u8::try_from(avg.min(100)).unwrap_or(100));

    GpuTelemetry {
        gpu_devices: devices,
        total_vram_bytes: total_vram_mib.saturating_mul(MIB),
        gpu_usage_percent,
        vram_used_bytes: saw_used_vram.then(|| used_vram_mib.saturating_mul(MIB)),
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_gpus() -> Vec<String> {
    if let Ok(Some(brand)) = run_bounded_command(
        "sysctl",
        &["-n", "machdep.cpu.brand_string"],
        SUBPROCESS_TIMEOUT,
    ) {
        let trimmed = brand.trim();
        if trimmed.starts_with("Apple ") {
            return vec![trimmed.to_string()];
        }
    }
    if let Ok(Some(profiler)) = run_bounded_command(
        "system_profiler",
        &["SPDisplaysDataType"],
        SUBPROCESS_TIMEOUT,
    ) {
        let models = parse_macos_displays(&profiler);
        if !models.is_empty() {
            return models;
        }
    }
    Vec::new()
}

fn probe_gpu_telemetry() -> GpuTelemetry {
    #[cfg(target_os = "macos")]
    {
        let gpu_devices = MACOS_GPU_CACHE.get_or_init(detect_macos_gpus).clone();
        GpuTelemetry {
            gpu_devices,
            total_vram_bytes: 0,
            gpu_usage_percent: None,
            vram_used_bytes: None,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        if NVIDIA_SMI_MISSING.load(Ordering::Relaxed) {
            return GpuTelemetry::default();
        }
        match run_bounded_command(
            "nvidia-smi",
            &[
                "--query-gpu=name,memory.total,memory.used,utilization.gpu",
                "--format=csv,noheader,nounits",
            ],
            SUBPROCESS_TIMEOUT,
        ) {
            Ok(Some(out)) => parse_nvidia_smi_csv(&out),
            Ok(None) => GpuTelemetry::default(),
            Err(std::io::ErrorKind::NotFound) => {
                NVIDIA_SMI_MISSING.store(true, Ordering::Relaxed);
                GpuTelemetry::default()
            }
            Err(_) => GpuTelemetry::default(),
        }
    }
}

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

/// Probes local CPU cores, RAM, live telemetry, and runtime capabilities without `unsafe`.
pub fn probe_capabilities(
    docker_available: bool,
    warm_cas_digests: Vec<String>,
    disk_pressure: bool,
) -> NodeCapabilities {
    let snapshot = {
        let mut probe = cached_system().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((sampled_at, cached)) = probe.last_sampled.as_ref()
            && sampled_at.elapsed() < TELEMETRY_CACHE_TTL
        {
            cached.clone()
        } else {
            probe.sys.refresh_cpu_usage();
            probe.sys.refresh_memory();

            let cpu_cores = u32::try_from(probe.sys.cpus().len().max(1)).unwrap_or(u32::MAX);
            let total_memory_bytes = probe.sys.total_memory();
            let memory_used_bytes = Some(probe.sys.used_memory());
            let cpu_raw = probe.sys.global_cpu_usage();
            let cpu_usage_percent = if cpu_raw.is_finite() {
                Some(cpu_raw.round().clamp(0.0, 100.0) as u8)
            } else {
                None
            };
            let gpu = probe_gpu_telemetry();
            let fresh = OsTelemetrySnapshot {
                cpu_cores,
                total_memory_bytes,
                memory_used_bytes,
                cpu_usage_percent,
                gpu,
            };
            probe.last_sampled = Some((Instant::now(), fresh.clone()));
            fresh
        }
    };
    maybe_record_telemetry_sample(&snapshot);

    let mut runtimes = Vec::new();
    if docker_available {
        runtimes.push("docker".to_string());
    }
    runtimes.push("process".to_string());

    NodeCapabilities {
        os: current_os().to_string(),
        arch: current_arch().to_string(),
        runtimes,
        cpu_cores: snapshot.cpu_cores,
        total_memory_bytes: snapshot.total_memory_bytes,
        gpu_devices: snapshot.gpu.gpu_devices,
        total_vram_bytes: snapshot.gpu.total_vram_bytes,
        on_battery: false,
        user_idle: false,
        disk_pressure,
        has_container_runtime: docker_available,
        warm_cas_digests,
        lan_endpoint: None,
        cpu_usage_percent: snapshot.cpu_usage_percent,
        memory_used_bytes: snapshot.memory_used_bytes,
        gpu_usage_percent: snapshot.gpu.gpu_usage_percent,
        vram_used_bytes: snapshot.gpu.vram_used_bytes,
        active_lease_count: None,
        in_quiet_hours: false,
        wol_mac_address: None,
        allow_shell: false,
        supported_manifest_versions: vec![
            MANIFEST_VERSION_V1,
            MANIFEST_VERSION_V2,
            MANIFEST_VERSION_V3,
        ],
        cache_tier_stats: None,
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
        let _ = probe_capabilities(false, vec![], false);
        std::thread::sleep(Duration::from_millis(50));
        let caps = probe_capabilities(false, vec![], false);
        assert!(caps.cpu_cores >= 1);
        assert!(caps.total_memory_bytes > 0);
        assert!(caps.memory_used_bytes.is_some());
        assert!(caps.cpu_usage_percent.is_some_and(|p| p <= 100));
        assert!(["linux", "macos", "windows"].contains(&caps.os.as_str()));
        let free = host_free_disk_bytes(&std::env::temp_dir());
        assert!(free > 0);
    }

    #[test]
    fn parses_nvidia_smi_and_macos_display_outputs() {
        let single = parse_nvidia_smi_csv("NVIDIA GeForce RTX 4090, 24564, 4096, 37\n");
        assert_eq!(single.gpu_devices, vec!["NVIDIA GeForce RTX 4090"]);
        assert_eq!(single.total_vram_bytes, 24_564 * MIB);
        assert_eq!(single.vram_used_bytes, Some(4096 * MIB));
        assert_eq!(single.gpu_usage_percent, Some(37));

        let multi = parse_nvidia_smi_csv(
            "NVIDIA A100-SXM4-80GB, 81920, 10240, 80\nNVIDIA A100-SXM4-80GB, 81920, 20480, 40\n",
        );
        assert_eq!(multi.gpu_devices.len(), 2);
        assert_eq!(multi.total_vram_bytes, 163_840 * MIB);
        assert_eq!(multi.vram_used_bytes, Some(30_720 * MIB));
        assert_eq!(multi.gpu_usage_percent, Some(60));

        let na = parse_nvidia_smi_csv("Tesla T4, 15360, [N/A], [Not Supported]\n");
        assert_eq!(na.gpu_devices, vec!["Tesla T4"]);
        assert_eq!(na.total_vram_bytes, 15_360 * MIB);
        assert_eq!(na.vram_used_bytes, None);
        assert_eq!(na.gpu_usage_percent, None);

        let displays = parse_macos_displays(
            "Graphics/Displays:\n  Apple M4 Pro:\n    Chipset Model: Apple M4 Pro\n    Type: GPU\n",
        );
        assert_eq!(displays, vec!["Apple M4 Pro"]);
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_command_drains_large_stdout_without_pipe_deadlock() {
        let out = run_bounded_command(
            "sh",
            &[
                "-c",
                "dd if=/dev/zero bs=1024 count=96 2>/dev/null | tr '\\0' 'a'",
            ],
            Duration::from_secs(2),
        )
        .expect("spawn ok")
        .expect("output present");
        assert_eq!(out.len(), 96 * 1024);
    }

    #[test]
    fn telemetry_history_ring_buffer_caps_at_90_points_and_throttles_5s() {
        let mut buf = TelemetryHistoryBuffer::default();
        let base = Instant::now();
        for i in 0..100u64 {
            let sample = TelemetrySample {
                timestamp_unix_ms: i64::try_from(i).unwrap_or(0),
                cpu_usage_percent: u8::try_from(i % 100).unwrap_or(0),
                memory_usage_percent: compute_memory_usage_percent(100, Some(50)),
                gpu_usage_percent: Some(25),
            };
            push_history_sample(&mut buf, sample, base + Duration::from_secs(i * 6));
        }
        assert_eq!(buf.samples.len(), TELEMETRY_HISTORY_MAX_POINTS);
        assert_eq!(buf.samples.front().expect("front").timestamp_unix_ms, 10);
        assert_eq!(buf.samples.back().expect("back").timestamp_unix_ms, 99);

        push_history_sample(
            &mut buf,
            TelemetrySample::default(),
            base + Duration::from_secs(99 * 6 + 2),
        );
        assert_eq!(buf.samples.len(), TELEMETRY_HISTORY_MAX_POINTS);
        assert_eq!(
            buf.samples
                .back()
                .expect("back unchanged")
                .timestamp_unix_ms,
            99
        );
    }
}
