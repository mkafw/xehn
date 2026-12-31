//! Host DNS guard snapshot contract (on Linux, mihomo TUN handles DNS hijack directly).

use std::path::Path;

use serde::{Deserialize, Serialize};

pub const TUN_DNS_V4: &str = "198.18.0.2";
pub const TUN_DNS_V6: &str = "fdfe:dcba:9876::2";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AdapterDns {
    pub index: u32,
    pub alias: String,
    #[serde(default)]
    pub v4: Vec<String>,
    #[serde(default)]
    pub v6: Vec<String>,
    #[serde(default = "default_true")]
    pub up: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DnsGuardSnapshot {
    pub resolver: String,
    pub adapters: Vec<AdapterDns>,
}

/// Save a snapshot file.
pub fn save_snapshot(path: &Path, snap: &DnsGuardSnapshot) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(snap).map_err(|e| format!("encode dns snapshot: {e}"))?;
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &json).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))
}

/// Load a snapshot file if present.
pub fn load_snapshot(path: &Path) -> Option<DnsGuardSnapshot> {
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

pub fn snapshot_adapters() -> Result<Vec<AdapterDns>, String> {
    Ok(Vec::new())
}

pub fn guard_dns(
    _resolver_v4: &str,
    _resolver_v6: &str,
    _snapshot_path: &Path,
) -> Result<usize, String> {
    Err("Linux TUN 由 mihomo 内核接管 DNS".into())
}

pub fn restore_dns(snapshot_path: &Path) -> Result<(), String> {
    if snapshot_path.exists() {
        let _ = std::fs::remove_file(snapshot_path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_serde_roundtrip() {
        let dir = std::env::temp_dir().join(format!("xehnext-dnsguard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("dns-guard.json");
        let snap = DnsGuardSnapshot {
            resolver: "198.18.0.2".into(),
            adapters: vec![AdapterDns {
                index: 12,
                alias: "WLAN".into(),
                v4: vec!["192.168.1.1".into()],
                v6: vec!["fe80::1".into()],
                up: true,
            }],
        };
        save_snapshot(&file, &snap).unwrap();
        let loaded = load_snapshot(&file).expect("load");
        assert_eq!(loaded.resolver, "198.18.0.2");
        assert_eq!(loaded.adapters.len(), 1);
        assert_eq!(loaded.adapters[0].alias, "WLAN");
        assert_eq!(loaded.adapters[0].v4, vec!["192.168.1.1"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
