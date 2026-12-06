//! Cross-OS user-idle and battery power probes (`#![forbid(unsafe_code)]`) for `idle-only` preemption.

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// Synchronous probe for host user-idle duration and battery power state.
pub trait IdleProbe: Send + Sync {
    /// Seconds since last local user input, or `None` when the host probe is unavailable.
    fn idle_secs(&self) -> Option<u64>;
    /// Returns `true` when the host is currently running on battery power.
    fn on_battery(&self) -> bool;
}

/// Real cross-OS [`IdleProbe`] using safe OS commands and sysfs without `unsafe`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsIdleProbe;

impl IdleProbe for OsIdleProbe {
    fn idle_secs(&self) -> Option<u64> {
        os_idle_secs()
    }

    fn on_battery(&self) -> bool {
        os_on_battery()
    }
}

/// Deterministic in-memory [`IdleProbe`] for unit and integration tests.
#[derive(Debug, Default)]
pub struct MockIdleProbe {
    idle_secs: Mutex<Option<u64>>,
    on_battery: AtomicBool,
}

impl MockIdleProbe {
    pub fn new(idle_secs: Option<u64>, on_battery: bool) -> Self {
        Self {
            idle_secs: Mutex::new(idle_secs),
            on_battery: AtomicBool::new(on_battery),
        }
    }

    pub fn set_idle_secs(&self, idle_secs: Option<u64>) {
        if let Ok(mut guard) = self.idle_secs.lock() {
            *guard = idle_secs;
        }
    }

    pub fn set_on_battery(&self, on_battery: bool) {
        self.on_battery.store(on_battery, Ordering::SeqCst);
    }
}

impl IdleProbe for MockIdleProbe {
    fn idle_secs(&self) -> Option<u64> {
        self.idle_secs.lock().ok().and_then(|g| *g)
    }

    fn on_battery(&self) -> bool {
        self.on_battery.load(Ordering::SeqCst)
    }
}

/// Parses `HIDIdleTime` (nanoseconds) from `ioreg -c IOHIDSystem` output into whole seconds.
pub fn parse_ioreg_hid_idle_secs(stdout: &str) -> Option<u64> {
    for line in stdout.lines() {
        if line.contains("HIDIdleTime")
            && let Some((_, rhs)) = line.split_once('=')
        {
            let digits: String = rhs
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(nanos) = digits.parse::<u64>() {
                return Some(nanos / 1_000_000_000);
            }
        }
    }
    None
}

/// Parses `pmset -g batt` output, returning `true` when drawing from `'Battery Power'`.
pub fn parse_pmset_on_battery(stdout: &str) -> bool {
    stdout.to_ascii_lowercase().contains("'battery power'")
}

/// Reads Linux `/sys/class/power_supply` entries and returns `true` if any battery is `Discharging`.
pub fn linux_power_supply_on_battery(power_supply_dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(power_supply_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if let Ok(kind) = std::fs::read_to_string(dir.join("type"))
            && !kind.trim().eq_ignore_ascii_case("Battery")
        {
            continue;
        }
        if let Ok(status) = std::fs::read_to_string(dir.join("status"))
            && status.trim().eq_ignore_ascii_case("Discharging")
        {
            return true;
        }
    }
    false
}

/// Parses PowerShell `(Get-CimInstance -ClassName Win32_Battery).BatteryStatus` output.
/// Status `1` indicates discharging (on battery).
pub fn parse_windows_battery_status(stdout: &str) -> bool {
    stdout.lines().any(|line| line.trim() == "1")
}

#[cfg(target_os = "macos")]
fn os_idle_secs() -> Option<u64> {
    let output = std::process::Command::new("ioreg")
        .args(["-c", "IOHIDSystem", "-d", "4"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_ioreg_hid_idle_secs(&stdout)
}

#[cfg(target_os = "macos")]
fn os_on_battery() -> bool {
    let Ok(output) = std::process::Command::new("pmset")
        .args(["-g", "batt"])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_pmset_on_battery(&stdout)
}

#[cfg(target_os = "linux")]
fn os_idle_secs() -> Option<u64> {
    if std::env::var_os("DISPLAY").is_some()
        && let Ok(output) = std::process::Command::new("xprintidle").output()
        && output.status.success()
        && let Ok(ms) = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<u64>()
    {
        return Some(ms / 1000);
    }
    None
}

#[cfg(target_os = "linux")]
fn os_on_battery() -> bool {
    linux_power_supply_on_battery(Path::new("/sys/class/power_supply"))
}

#[cfg(target_os = "windows")]
fn os_idle_secs() -> Option<u64> {
    None
}

#[cfg(target_os = "windows")]
fn os_on_battery() -> bool {
    let Ok(output) = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-CimInstance -ClassName Win32_Battery).BatteryStatus",
        ])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_windows_battery_status(&stdout)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn os_idle_secs() -> Option<u64> {
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn os_on_battery() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn mock_idle_probe_updates_atomically() {
        let probe = MockIdleProbe::new(Some(600), false);
        assert_eq!(probe.idle_secs(), Some(600));
        assert!(!probe.on_battery());

        probe.set_idle_secs(Some(0));
        probe.set_on_battery(true);
        assert_eq!(probe.idle_secs(), Some(0));
        assert!(probe.on_battery());

        probe.set_idle_secs(None);
        assert_eq!(probe.idle_secs(), None);
    }

    #[test]
    fn parses_macos_ioreg_and_pmset_outputs() {
        let ioreg = r#"
    | |   "HIDIdleTime" = 42500000000
"#;
        assert_eq!(parse_ioreg_hid_idle_secs(ioreg), Some(42));
        assert_eq!(parse_ioreg_hid_idle_secs("no idle key"), None);

        assert!(parse_pmset_on_battery(
            "Now drawing from 'Battery Power'\n -InternalBattery-0 85%; discharging"
        ));
        assert!(!parse_pmset_on_battery(
            "Now drawing from 'AC Power'\n -InternalBattery-0 100%; charged"
        ));
    }

    #[test]
    fn parses_linux_sysfs_and_windows_battery_status() {
        let dir = std::env::temp_dir().join(format!("orbyn-batt-test-{}", Uuid::new_v4()));
        let bat = dir.join("BAT0");
        let ac = dir.join("AC");
        std::fs::create_dir_all(&bat).expect("mkdir bat");
        std::fs::create_dir_all(&ac).expect("mkdir ac");
        std::fs::write(ac.join("type"), "Mains\n").expect("write ac type");
        std::fs::write(ac.join("status"), "Discharging\n").expect("write ac status");
        std::fs::write(bat.join("type"), "Battery\n").expect("write bat type");
        std::fs::write(bat.join("status"), "Charging\n").expect("write bat status");
        assert!(!linux_power_supply_on_battery(&dir));

        std::fs::write(bat.join("status"), "Discharging\n").expect("write bat discharging");
        assert!(linux_power_supply_on_battery(&dir));
        let _ = std::fs::remove_dir_all(&dir);

        assert!(parse_windows_battery_status("1\r\n"));
        assert!(!parse_windows_battery_status("2\r\n"));
        assert!(!parse_windows_battery_status(""));
    }

    #[test]
    fn os_idle_probe_does_not_panic() {
        let probe = OsIdleProbe;
        let _ = probe.idle_secs();
        let _ = probe.on_battery();
    }
}
