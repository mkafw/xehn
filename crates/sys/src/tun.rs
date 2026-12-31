//! Residual Linux TUN adapter discovery and cleanup.

use std::path::Path;

pub fn is_own_tun_alias(alias: &str, prefixes: &[&str]) -> bool {
    let a = alias.trim().to_ascii_lowercase();
    if a.is_empty() {
        return false;
    }
    for raw in prefixes {
        let p = raw.trim().to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        if a == p {
            return true;
        }
        if let Some(rest) = a.strip_prefix(&p)
            && let Some(ch) = rest.chars().next()
            && (ch == '-' || ch == ' ' || ch == '_' || ch.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

/// Default adapter name prefixes owned by XEHN.
pub const OWN_TUN_PREFIXES: &[&str] = &["XEHN-XCore", "XEHN-Diag", "XEHN"];

pub fn list_own_tun_adapters(prefixes: &[&str]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return Ok(out);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_own_tun_alias(&name, prefixes) && !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
}

pub fn reap_own_tun_adapters(
    _unused: Option<&Path>,
    prefixes: &[&str],
    log: &mut dyn FnMut(&str),
) -> usize {
    let stale = match list_own_tun_adapters(prefixes) {
        Ok(list) => list,
        Err(e) => {
            log(&format!("tun-reap: enumerate failed: {e}"));
            return 0;
        }
    };
    let mut reaped = 0usize;
    for name in stale {
        let ok = std::process::Command::new("ip")
            .args(["link", "delete", &name])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            log(&format!("tun-reap: removed residual adapter {name}"));
            reaped += 1;
        }
    }
    reaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_only_own_tun_prefixes() {
        assert!(is_own_tun_alias("XEHN", OWN_TUN_PREFIXES));
        assert!(is_own_tun_alias("XEHN-XCore", OWN_TUN_PREFIXES));
        assert!(is_own_tun_alias("xehn-diag", OWN_TUN_PREFIXES));
        assert!(is_own_tun_alias("XEHN 2", OWN_TUN_PREFIXES));
        assert!(!is_own_tun_alias("WLAN", OWN_TUN_PREFIXES));
        assert!(!is_own_tun_alias("Ethernet", OWN_TUN_PREFIXES));
        assert!(!is_own_tun_alias("Tailscale", OWN_TUN_PREFIXES));
        assert!(!is_own_tun_alias("XEHNHelper", OWN_TUN_PREFIXES));
        assert!(!is_own_tun_alias("", OWN_TUN_PREFIXES));
    }
}
