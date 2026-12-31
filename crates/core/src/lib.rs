//! Shared identity, paths, constants and the Phase 3 engine layer
//! (sidecar supervision, unified outbound control plane, mihomo config
//! writing and HTTP health probes) for the XEHN Rust shell.

pub mod config;
pub mod delay;
pub mod drivers;
pub mod engine;
pub mod geo;
pub mod health;
pub mod host;
pub mod helper;
pub mod http;
pub mod mihomo;
pub mod outbound;
pub mod paths;
pub mod psiphon;
pub mod regions;
pub mod route64;
pub mod scanner;
pub mod settings;
pub mod sidecar;
pub mod sub;
pub mod usque;
pub mod vpngate;
pub mod warpconf;
pub mod warpreg;

pub use engine::{Engine, EngineConfig};
pub use outbound::{ExitInfo, ExitKind, HealthReport, OutboundManager, RetryPolicy, SwitchReport};

use std::path::PathBuf;

/// Product name shown in the UI and log lines.
pub const APP_NAME: &str = "XEHN";
/// Shell version (workspace package version).
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Explicit AppUserModelID so the taskbar groups our window under our own icon
/// instead of a generic host icon.
pub const APP_USER_MODEL_ID: &str = "XEHN.Shell";
/// Native window title (same as the Go client's `mw.SetTitle`).
pub const WINDOW_TITLE: &str = "XEHN VPN Client";

/// Per-user data directory (`%LOCALAPPDATA%\XEHN` on Windows,
/// `$XDG_DATA_HOME/XEHN` or `~/.local/share/XEHN` on Unix).
pub fn data_dir() -> PathBuf {
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(std::env::temp_dir);
    base.join(APP_NAME)
}

/// Directory holding the rolling log file.
pub fn log_dir() -> PathBuf {
    data_dir().join("logs")
}
