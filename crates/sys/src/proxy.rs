//! Linux system proxy management (`gsettings` + runtime state file fallback).

use std::path::PathBuf;
use std::process::Command;

use serde::{Deserialize, Serialize};

/// Pre-change proxy values, restored verbatim on disconnect.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySnapshot {
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub override_list: String,
    #[serde(default)]
    pub enable: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_config_url: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub auto_detect: u32,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

#[derive(Clone, Debug, Default)]
struct ProxyValues {
    server: String,
    override_list: String,
    enable: u32,
    auto_config_url: String,
    auto_detect: u32,
}

impl From<&ProxySnapshot> for ProxyValues {
    fn from(s: &ProxySnapshot) -> Self {
        Self {
            server: s.server.clone(),
            override_list: s.override_list.clone(),
            enable: s.enable,
            auto_config_url: s.auto_config_url.clone(),
            auto_detect: s.auto_detect,
        }
    }
}

fn state_file() -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("xehn-proxy-state.json")
}

fn gsettings_get(schema: &str, key: &str) -> Option<String> {
    let out = Command::new("gsettings")
        .args(["get", schema, key])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Some(s.trim_matches('\'').to_string())
}

fn gsettings_set(schema: &str, key: &str, val: &str) -> bool {
    Command::new("gsettings")
        .args(["set", schema, key, val])
        .status()
        .is_ok_and(|s| s.success())
}

/// Read the machine proxy settings exactly as they are now.
pub fn read_proxy_snapshot() -> ProxySnapshot {
    if let Some(mode) = gsettings_get("org.gnome.system.proxy", "mode") {
        if mode == "manual" {
            let host = gsettings_get("org.gnome.system.proxy.http", "host").unwrap_or_default();
            let port = gsettings_get("org.gnome.system.proxy.http", "port").unwrap_or_default();
            let server = if !host.is_empty() && port != "0" && !port.is_empty() {
                format!("{host}:{port}")
            } else {
                String::new()
            };
            return ProxySnapshot {
                server,
                enable: 1,
                ..ProxySnapshot::default()
            };
        }
        return ProxySnapshot::default();
    }
    std::fs::read_to_string(state_file())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Notify the OS shell that proxy settings changed (no-op on Linux).
pub fn notify_proxy_change() {}

fn apply_proxy_values(v: &ProxyValues) -> Result<(), String> {
    let snap = ProxySnapshot {
        server: v.server.clone(),
        override_list: v.override_list.clone(),
        enable: v.enable,
        auto_config_url: v.auto_config_url.clone(),
        auto_detect: v.auto_detect,
    };
    if let Ok(json) = serde_json::to_string(&snap) {
        let _ = std::fs::write(state_file(), json);
    }
    if v.enable == 1 && !v.server.is_empty() {
        if let Some((host, port)) = v.server.rsplit_once(':') {
            let _ = gsettings_set("org.gnome.system.proxy", "mode", "'manual'");
            let _ = gsettings_set("org.gnome.system.proxy.http", "host", host);
            let _ = gsettings_set("org.gnome.system.proxy.http", "port", port);
            let _ = gsettings_set("org.gnome.system.proxy.https", "host", host);
            let _ = gsettings_set("org.gnome.system.proxy.https", "port", port);
            let _ = gsettings_set("org.gnome.system.proxy.socks", "host", host);
            let _ = gsettings_set("org.gnome.system.proxy.socks", "port", port);
        }
    } else {
        let _ = gsettings_set("org.gnome.system.proxy", "mode", "'none'");
    }
    Ok(())
}

/// Point the system proxy at `127.0.0.1:<port>` and return the snapshot to
/// restore on disconnect.
pub fn set_system_proxy(port: u16) -> Result<ProxySnapshot, String> {
    let mut snap = read_proxy_snapshot();
    let server = format!("127.0.0.1:{port}");
    if snap.server == server {
        snap.server.clear();
        snap.enable = 0;
        snap.override_list = snap
            .override_list
            .trim_start_matches("<local>;")
            .trim_start_matches("<local>")
            .to_string();
    }
    let bypass = if snap.override_list.is_empty() || snap.override_list.contains("<local>") {
        "<local>".to_string()
    } else {
        format!("<local>;{}", snap.override_list)
    };
    let values = ProxyValues {
        server,
        override_list: bypass,
        enable: 1,
        auto_config_url: String::new(),
        auto_detect: 0,
    };
    apply_proxy_values(&values)?;
    Ok(snap)
}

/// Restore the values captured by [`set_system_proxy`].
pub fn unset_system_proxy(snap: &ProxySnapshot) -> Result<(), String> {
    apply_proxy_values(&ProxyValues::from(snap))
}

/// Disable the machine proxy outright (the watchdog's last resort).
pub fn clear_system_proxy() -> Result<(), String> {
    apply_proxy_values(&ProxyValues::default())
}

/// Whether the machine proxy is enabled and pointing at `127.0.0.1:<port>`.
pub fn system_proxy_enabled_at(port: u16) -> bool {
    let snap = read_proxy_snapshot();
    snap.enable == 1 && snap.server.eq_ignore_ascii_case(&format!("127.0.0.1:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_and_restore_roundtrip() {
        let original = read_proxy_snapshot();
        let port = 17899u16;
        let set_res = set_system_proxy(port);
        let enabled_after_set = system_proxy_enabled_at(port);
        let readback = read_proxy_snapshot();
        if let Ok(snap) = &set_res {
            let _ = unset_system_proxy(snap);
        }
        let _ = unset_system_proxy(&original);
        let after = read_proxy_snapshot();
        assert!(set_res.is_ok(), "set_system_proxy failed: {set_res:?}");
        assert!(enabled_after_set, "readback after set: {readback:?}");
        assert_eq!(after.enable, original.enable);
        assert_eq!(after.server, original.server);
    }
}
