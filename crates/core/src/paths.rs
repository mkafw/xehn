//! Locations of the bundled third-party sidecars, platform binary names, and working directory.

use std::path::PathBuf;
use std::process::Command;

/// Platform filename of the mihomo core binary.
pub fn mihomo_bin_name() -> &'static str {
    #[cfg(windows)]
    {
        "mihomo.exe"
    }
    #[cfg(not(windows))]
    {
        "mihomo"
    }
}

/// Platform filename of the Psiphon sidecar binary.
pub fn psiphon_bin_name() -> &'static str {
    #[cfg(windows)]
    {
        "psiphon.exe"
    }
    #[cfg(not(windows))]
    {
        "psiphon"
    }
}

/// Platform filename of the system curl binary.
pub fn curl_bin_name() -> &'static str {
    #[cfg(windows)]
    {
        "curl.exe"
    }
    #[cfg(not(windows))]
    {
        "curl"
    }
}

/// Null sink path accepted by `curl -o`.
pub fn null_device() -> &'static str {
    #[cfg(windows)]
    {
        "NUL"
    }
    #[cfg(not(windows))]
    {
        "/dev/null"
    }
}

/// Suppress console window creation for child processes on Windows.
pub fn hide_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = cmd;
}

fn is_core_dir(dir: &std::path::Path) -> bool {
    dir.join("xcore-run.exe").is_file()
        || dir.join("wintun.dll").is_file()
        || dir.join("geosite.dat").is_file()
        || dir.join(mihomo_bin_name()).is_file()
}

/// Directory holding bundled core assets (geo files, `mihomo` / `psiphon`,
/// and Windows `wintun.dll` / `xcore-run.exe`).
///
/// Search order:
/// 1. `XEHN_CORE_DIR` override,
/// 2. `core/` next to the shell executable (installed layout),
/// 3. `<data_dir>/core` (data layout),
/// 4. platform-specific fallback locations.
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
    #[cfg(windows)]
    {
        let dev = PathBuf::from(r"D:\work\xhwarp\warp-client\core");
        if is_core_dir(&dev) {
            return Some(dev);
        }
    }
    #[cfg(not(windows))]
    {
        for cand in [
            PathBuf::from("/usr/local/share/xehn/core"),
            PathBuf::from("/usr/share/xehn/core"),
        ] {
            if is_core_dir(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

/// Directory where generated configs and core logs are written.
pub fn work_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XEHN_WORK_DIR") {
        return PathBuf::from(dir);
    }
    crate::data_dir().join("core")
}
