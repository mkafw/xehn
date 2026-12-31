//! Route64 (`https://manager.route64.org/`, AS212895) WireGuard IPv6 tunnel integration.
//!
//! Supports:
//! * Importing standard Route64 WireGuard `.conf` files (`[Interface]` + `[Peer]`),
//!   including `/64` transfer nets and routed `/56` prefixes.
//! * Deterministic/rotating `/64` lane IPv6 address derivation inside the tunnel prefix.
//! * DynDNS endpoint updates via `https://manager.route64.org/nic/update` (`dyndns2`).
//! * Rendering standalone or WARP-chained `mihomo` WireGuard configurations with
//!   optional DNS64/NAT64 resolvers for IPv4-to-IPv6 access.

use std::path::PathBuf;

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::config::{RenderOptions, go_quote};
use crate::warpconf::{self, WarpAccount, WarpProto};

/// Public DNS64 resolvers compatible with Route64 IPv6-only tunnels (NAT64 `64:ff9b::/96`).
pub const DNS64_SERVERS: &[&str] = &[
    "2a00:1098:2b::1",
    "2a00:1098:2c::1",
    "2a01:4f8:c2c:123f::1",
];

/// Route64 DynDNS update endpoint.
pub const ROUTE64_DYNDNS_URL: &str = "https://manager.route64.org/nic/update";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Route64Profile {
    /// Human label (optional).
    #[serde(default)]
    pub name: String,
    /// WireGuard interface private key (base64).
    pub private_key: String,
    /// Interface IPv4 address if dual-stack (rare on Route64).
    #[serde(default)]
    pub address_v4: String,
    /// Tunnel transfer IPv6 address (typically `<transfer>/64` ending in `::2/64`).
    pub address_v6: String,
    /// Optional routed `/56` or `/64` IPv6 prefix assigned by Route64 for lane rotation.
    #[serde(default)]
    pub routed_prefix: String,
    /// Peer public key (base64).
    pub peer_public_key: String,
    /// Optional preshared key (base64).
    #[serde(default)]
    pub preshared_key: String,
    /// Endpoint host (IPv4/IPv6/domain).
    pub endpoint_host: String,
    /// Endpoint UDP port.
    pub endpoint_port: u16,
    /// WireGuard MTU (Route64 default is typically 1280 or 1420).
    #[serde(default = "default_mtu")]
    pub mtu: i32,
    /// Keepalive interval in seconds.
    #[serde(default = "default_keepalive")]
    pub keepalive: u16,
    /// Allowed IPs list from the `.conf`.
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    /// Enable DNS64 resolvers when using Route64 standalone for IPv4 destinations.
    #[serde(default)]
    pub dns64: bool,
    /// Optional DynDNS hostname for `/nic/update`.
    #[serde(default)]
    pub dyndns_host: String,
}

fn default_mtu() -> i32 {
    1280
}

fn default_keepalive() -> u16 {
    25
}

impl Route64Profile {
    /// Parse a Route64 WireGuard `.conf` exported from `manager.route64.org`.
    pub fn parse_wg_conf(raw: &str) -> Result<Self, String> {
        let mut prof = Route64Profile {
            name: "Route64".into(),
            mtu: 1280,
            keepalive: 25,
            ..Default::default()
        };
        let mut section = "";
        for raw_line in raw.lines() {
            let line = raw_line
                .split('#')
                .next()
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim();
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match (section.to_ascii_lowercase().as_str(), key.as_str()) {
                ("interface", "privatekey") => prof.private_key = val.to_string(),
                ("interface", "address") => {
                    for part in val.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                        if part.contains(':') {
                            prof.address_v6 = part.to_string();
                        } else {
                            prof.address_v4 = part.to_string();
                        }
                    }
                }
                ("interface", "mtu") => {
                    if let Ok(m) = val.parse::<i32>()
                        && m >= 576
                    {
                        prof.mtu = m;
                    }
                }
                ("peer", "publickey") => prof.peer_public_key = val.to_string(),
                ("peer", "presharedkey") => prof.preshared_key = val.to_string(),
                ("peer", "endpoint") => {
                    let (host, port) = parse_host_port(val)?;
                    prof.endpoint_host = host;
                    prof.endpoint_port = port;
                }
                ("peer", "allowedips") => {
                    prof.allowed_ips = val
                        .split(',')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .map(ToString::to_string)
                        .collect();
                }
                ("peer", "persistentkeepalive") => {
                    if let Ok(k) = val.parse::<u16>() {
                        prof.keepalive = k;
                    }
                }
                _ => {}
            }
        }
        if prof.private_key.is_empty() {
            return Err("Route64 .conf 缺少 [Interface] PrivateKey".into());
        }
        if prof.address_v6.is_empty() && prof.address_v4.is_empty() {
            return Err("Route64 .conf 缺少 [Interface] Address".into());
        }
        if prof.peer_public_key.is_empty() {
            return Err("Route64 .conf 缺少 [Peer] PublicKey".into());
        }
        if prof.endpoint_host.is_empty() || prof.endpoint_port == 0 {
            return Err("Route64 .conf 缺少有效的 [Peer] Endpoint".into());
        }
        if prof.allowed_ips.is_empty() {
            prof.allowed_ips = vec!["::/0".to_string()];
        }
        Ok(prof)
    }

    /// Derive an IPv6 address inside `routed_prefix` (or fallback `address_v6` `/64`)
    /// for lane `lane_index` (useful for rotating IPv6 egress lanes).
    pub fn derive_lane_ip(&self, lane_index: u64) -> Option<String> {
        let source = if !self.routed_prefix.trim().is_empty() {
            self.routed_prefix.trim()
        } else {
            self.address_v6.trim()
        };
        let (addr_str, prefix_len) = match source.split_once('/') {
            Some((a, p)) => (a.trim(), p.trim().parse::<u8>().unwrap_or(64)),
            None => (source, 64),
        };
        let ip: std::net::Ipv6Addr = addr_str.parse().ok()?;
        let raw = u128::from(ip);
        let mask: u128 = if prefix_len == 0 {
            0
        } else if prefix_len >= 128 {
            u128::MAX
        } else {
            !((1u128 << (128 - prefix_len)) - 1)
        };
        let net = raw & mask;
        // Mix lane_index into the host/subnet bits (stay away from ::0 and ::1).
        let host_bits = (lane_index as u128).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (lane_index as u128);
        let host_id = (host_bits & !mask).max(2);
        let derived = std::net::Ipv6Addr::from(net | host_id);
        Some(derived.to_string())
    }
}

fn parse_host_port(ep: &str) -> Result<(String, u16), String> {
    let ep = ep.trim();
    if let Some(rest) = ep.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
        && let Some(port_str) = after.strip_prefix(':')
    {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("无效端口: {ep}"))?;
        return Ok((host.to_string(), port));
    }
    let (host, port_str) = ep
        .rsplit_once(':')
        .ok_or_else(|| format!("Endpoint 缺少端口: {ep}"))?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("无效端口: {ep}"))?;
    Ok((host.to_string(), port))
}

/// Default storage path (`<data_dir>/route64.json`, overridden by `XEHN_ROUTE64_PROFILE`).
pub fn profile_path() -> PathBuf {
    if let Some(p) = std::env::var_os("XEHN_ROUTE64_PROFILE") {
        return PathBuf::from(p);
    }
    crate::data_dir().join("route64.json")
}

pub fn load_profile() -> Result<Route64Profile, String> {
    let p = profile_path();
    let raw = std::fs::read_to_string(&p)
        .map_err(|e| format!("读取 Route64 配置失败 {}: {e}", p.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("解析 Route64 配置失败: {e}"))
}

pub fn save_profile(prof: &Route64Profile) -> Result<PathBuf, String> {
    let p = profile_path();
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let raw = serde_json::to_string_pretty(prof).map_err(|e| format!("序列化失败: {e}"))?;
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, raw).map_err(|e| format!("写临时文件失败: {e}"))?;
    std::fs::rename(&tmp, &p).map_err(|e| format!("保存 Route64 配置失败: {e}"))?;
    Ok(p)
}

/// Call `https://manager.route64.org/nic/update` (`dyndns2` Basic Auth) to sync
/// the local consumer endpoint IP with Route64.
pub fn update_dyndns(
    hostname: &str,
    username: &str,
    api_key: &str,
    myip: Option<&str>,
) -> Result<String, String> {
    let host = hostname.trim();
    if host.is_empty() {
        return Err("DynDNS hostname 不能为空".into());
    }
    let creds = base64::engine::general_purpose::STANDARD
        .encode(format!("{}:{}", username.trim(), api_key.trim()));
    let mut url = format!("{ROUTE64_DYNDNS_URL}?hostname={host}");
    if let Some(ip) = myip.map(str::trim).filter(|s| !s.is_empty()) {
        url.push_str("&myip=");
        url.push_str(ip);
    }
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(15))
        .build();
    let resp = agent
        .get(&url)
        .set("Authorization", &format!("Basic {creds}"))
        .set("User-Agent", "xehn-route64/0.1")
        .call()
        .map_err(|e| format!("Route64 DynDNS 请求失败: {e}"))?;
    let body = resp
        .into_string()
        .map_err(|e| format!("读取 Route64 DynDNS 响应失败: {e}"))?;
    Ok(body.trim().to_string())
}

#[derive(Clone, Debug)]
pub struct Route64RenderOpts {
    pub mixed_port: u16,
    pub api_port: u16,
    /// Optional lane index (`Some(n)` overrides the tunnel IPv6 with `derive_lane_ip(n)`).
    pub lane: Option<u64>,
    /// Optional WARP account to chain behind Route64 (`Route64 IPv6 -> WARP IPv6 endpoint`).
    pub chain_warp: Option<(WarpAccount, WarpProto, String)>,
    pub routing: Option<RenderOptions>,
}

/// Render a mihomo configuration using Route64 (standalone IPv6/DNS64 or
/// chained with a WARP outbound via `dialer-proxy`).
pub fn render_mihomo_config(
    prof: &Route64Profile,
    opts: &Route64RenderOpts,
) -> Result<String, String> {
    let local_v6 = opts
        .lane
        .and_then(|idx| prof.derive_lane_ip(idx))
        .unwrap_or_else(|| {
            prof.address_v6
                .split('/')
                .next()
                .unwrap_or(&prof.address_v6)
                .to_string()
        });
    let local_v4 = prof
        .address_v4
        .split('/')
        .next()
        .unwrap_or(&prof.address_v4)
        .to_string();

    let mut b = String::new();
    b.push_str("# generated by xehn (route64)\n");
    b.push_str(&format!(
        "mixed-port: {}\nallow-lan: false\nbind-address: 127.0.0.1\nmode: rule\nlog-level: info\nipv6: true\nexternal-controller: 127.0.0.1:{}\ntcp-concurrent: true\nunified-delay: true\n",
        opts.mixed_port, opts.api_port
    ));
    b.push_str("dns:\n  enable: true\n  ipv6: true\n  cache-algorithm: arc\n  respect-rules: true\n  proxy-server-nameserver:\n    - https://223.6.6.6/dns-query\n    - https://1.12.12.12/dns-query\n  nameserver:\n");
    if prof.dns64 && opts.chain_warp.is_none() {
        for d in DNS64_SERVERS {
            b.push_str(&format!("    - {d}\n"));
        }
    } else {
        b.push_str("    - https://[2606:4700:4700::1111]/dns-query#ROUTE64\n");
        b.push_str("    - https://[2606:4700:4700::1001]/dns-query#ROUTE64\n");
    }

    b.push_str("proxies:\n");
    b.push_str("  - name: \"ROUTE64\"\n    type: wireguard\n");
    b.push_str(&format!("    private-key: {}\n", go_quote(&prof.private_key)));
    if !local_v4.is_empty() {
        b.push_str(&format!("    ip: {}\n", go_quote(&local_v4)));
    }
    if !local_v6.is_empty() {
        b.push_str(&format!("    ipv6: {}\n", go_quote(&local_v6)));
    }
    b.push_str("    peers:\n");
    b.push_str(&format!(
        "      - server: {}\n        port: {}\n",
        go_quote(&prof.endpoint_host),
        prof.endpoint_port
    ));
    b.push_str(&format!(
        "        public-key: {}\n",
        go_quote(&prof.peer_public_key)
    ));
    if !prof.preshared_key.trim().is_empty() {
        b.push_str(&format!(
            "        pre-shared-key: {}\n",
            go_quote(&prof.preshared_key)
        ));
    }
    let allowed_yaml = prof
        .allowed_ips
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(", ");
    b.push_str(&format!(
        "        allowed-ips: [{allowed_yaml}]\n        persistent-keepalive: {}\n",
        prof.keepalive
    ));
    b.push_str(&format!(
        "    mtu: {}\n    udp: true\n    remote-dns-resolve: true\n    dns:\n",
        prof.mtu
    ));
    if prof.dns64 && opts.chain_warp.is_none() {
        for d in DNS64_SERVERS {
            b.push_str(&format!("      - {d}\n"));
        }
    } else {
        b.push_str("      - 2606:4700:4700::1111\n      - 2606:4700:4700::1001\n");
    }

    let mut egress = "ROUTE64";
    if let Some((acct, proto, ep)) = &opts.chain_warp {
        let ep_v6 = if ep.trim().is_empty() {
            warpconf::default_endpoint_for(proto.to_owned(), "v6")
        } else {
            ep.clone()
        };
        let warp_yaml = warpconf::render_warp_config(
            acct,
            *proto,
            &ep_v6,
            "v6",
            (prof.mtu - 80).max(1120),
            opts.mixed_port,
            opts.api_port,
        )?;
        // Extract the WARP proxy entry and attach `dialer-proxy: "ROUTE64"`.
        if let Some(idx) = warp_yaml.find("proxies:\n") {
            let after = &warp_yaml[idx + "proxies:\n".len()..];
            if let Some(end) = after.find("\nproxy-groups:") {
                let mut block = after[..end].to_string();
                block.push_str("\n    dialer-proxy: \"ROUTE64\"\n");
                b.push_str(&block);
                egress = "WARP";
            }
        }
    }

    b.push_str("proxy-groups:\n");
    if egress == "WARP" {
        b.push_str("  - name: WARP\n    type: select\n    proxies:\n      - \"ROUTE64\"\n");
    }
    b.push_str("  - name: EXIT\n    type: select\n    proxies:\n");
    b.push_str(&format!("      - \"{}\"\n", egress));
    b.push_str("rules:\n");
    if let Some(rt) = &opts.routing {
        b.push_str("  - MATCH,EXIT\n");
        return Ok(warpconf::apply_routing_rules(&b, rt, "EXIT", &[]));
    }
    b.push_str("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n");
    b.push_str("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n");
    b.push_str("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n");
    b.push_str("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n");
    b.push_str("  - MATCH,EXIT\n");
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CONF: &str = "
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 2a0f:85c1:b01:123::2/64
MTU = 1280

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = 193.26.156.10:51820
AllowedIPs = ::/0
PersistentKeepalive = 25
";

    #[test]
    fn parse_route64_conf_and_derive_lanes() {
        let mut prof = Route64Profile::parse_wg_conf(SAMPLE_CONF).expect("parse conf");
        assert_eq!(prof.endpoint_host, "193.26.156.10");
        assert_eq!(prof.endpoint_port, 51820);
        assert_eq!(prof.address_v6, "2a0f:85c1:b01:123::2/64");
        assert_eq!(prof.mtu, 1280);

        prof.routed_prefix = "2a0f:85c1:b02::/56".into();
        let lane1 = prof.derive_lane_ip(1).expect("lane 1");
        let lane2 = prof.derive_lane_ip(2).expect("lane 2");
        assert!(lane1.starts_with("2a0f:85c1:b02:"));
        assert_ne!(lane1, lane2);
    }

    #[test]
    fn render_route64_mihomo_yaml() {
        let mut prof = Route64Profile::parse_wg_conf(SAMPLE_CONF).expect("parse conf");
        prof.dns64 = true;
        let yaml = render_mihomo_config(
            &prof,
            &Route64RenderOpts {
                mixed_port: 7890,
                api_port: 9090,
                lane: Some(7),
                chain_warp: None,
                routing: None,
            },
        )
        .expect("render");
        assert!(yaml.contains("type: wireguard"));
        assert!(yaml.contains("193.26.156.10"));
        assert!(yaml.contains("2a00:1098:2b::1"));
        assert!(yaml.contains("ipv6: true"));
    }
}
