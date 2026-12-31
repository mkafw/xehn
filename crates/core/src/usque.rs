//! Bridge to the pure-Rust `usque-engine` binary (`GeorgeXie2333/usque-app`)
//! for running Cloudflare WARP MASQUE / WireGuard without an external Go core
//! when `usque-engine` is present on Linux.

use std::path::{Path, PathBuf};

use crate::warpconf::WarpAccount;

/// Locate an existing `usque-engine` binary (`XEHN_USQUE_BIN`, `<core_dir>/usque-engine`,
/// `~/repos/usque-app/target/release/usque-engine`, or `PATH`).
pub fn resolve_usque_engine(core_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("XEHN_USQUE_BIN") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Some(p);
        }
    }
    let bin_name = if cfg!(windows) {
        "usque-engine.exe"
    } else {
        "usque-engine"
    };
    if let Some(dir) = core_dir {
        let cand = dir.join(bin_name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let cand = PathBuf::from(home)
            .join("repos/usque-app/target/release")
            .join(bin_name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    which_in_path(bin_name)
}

fn which_in_path(bin_name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(bin_name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Export a minimal `usque-engine` JSON configuration file from XEHN's
/// `WarpAccount` so `usque-engine --config <file> --validate-only` or runtime
/// launch can consume the same WARP identity.
pub fn render_usque_profile_json(acct: &WarpAccount, mixed_port: u16, sni: &str) -> serde_json::Value {
    let masque = acct.masque.as_ref();
    serde_json::json!({
        "schema_version": 31,
        "network": {
            "socks5_port": mixed_port,
            "http_port": mixed_port.saturating_add(1),
            "sni": sni,
        },
        "warp": {
            "id": acct.id,
            "ipv4": acct.ipv4,
            "ipv6": acct.ipv6,
            "masque_ipv4": masque.map(|m| m.ipv4.as_str()).unwrap_or(""),
            "masque_ipv6": masque.map(|m| m.ipv6.as_str()).unwrap_or(""),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_usque_profile_summary() {
        let acct = WarpAccount {
            id: "dev-1".into(),
            token: "tok".into(),
            private_key: "priv".into(),
            peer_public_key: "pub".into(),
            ipv4: "172.16.0.2".into(),
            ipv6: "2606:4700:110::2".into(),
            masque: None,
        };
        let v = render_usque_profile_json(&acct, 7890, "consumer-masque.cloudflareclient.com");
        assert_eq!(v["network"]["socks5_port"], 7890);
        assert_eq!(v["warp"]["id"], "dev-1");
    }
}
