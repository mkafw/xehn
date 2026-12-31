//! Locations of the bundled third-party sidecars, Linux binary names, and working directory.

use std::path::PathBuf;
use std::process::Command;

/// Platform filename of the mihomo core binary.
pub fn mihomo_bin_name() -> &'static str {
    "mihomo"
}

/// Platform filename of the Psiphon sidecar binary.
pub fn psiphon_bin_name() -> &'static str {
    "psiphon"
}

/// Platform filename of the system curl binary.
pub fn curl_bin_name() -> &'static str {
    "curl"
}

/// Null sink path accepted by `curl -o`.
pub fn null_device() -> &'static str {
    "/dev/null"
}

/// Compatibility hook (no-op on Linux).
pub fn hide_window(_cmd: &mut Command) {}

fn is_core_dir(dir: &std::path::Path) -> bool {
    dir.join("geosite.dat").is_file() || dir.join(mihomo_bin_name()).is_file()
}

/// Directory holding bundled core assets (geo files, `mihomo` / `psiphon`).
///
/// Search order:
/// 1. `XEHN_CORE_DIR` override,
/// 2. `core/` next to the shell executable (installed layout),
/// 3. `<data_dir>/core` (data layout),
/// 4. system share fallback locations.
pub fn core_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XEHN_CORE_DIR") {
        let dir = PathBuf::from(dir);
        if dir.is_dir() {
            return Some(dir);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let cand = dir.join("core");
        if is_core_dir(&cand) {
            return Some(cand);
        }
    }
    let data = crate::data_dir().join("core");
    if is_core_dir(&data) {
        return Some(data);
    }
    [
        PathBuf::from("/usr/local/share/xehn/core"),
        PathBuf::from("/usr/share/xehn/core"),
    ]
    .into_iter()
    .find(|cand| is_core_dir(cand))
}

/// Directory where generated configs and core logs are written.
pub fn work_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XEHN_WORK_DIR") {
        return PathBuf::from(dir);
    }
    crate::data_dir().join("core")
}
