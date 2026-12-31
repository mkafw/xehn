//! Pure-Rust WARP endpoint, AmneziaWG junk parameter (`find-junk`), and
//! MASQUE SNI (`find-sni`) probing extracted from the Go `main` client.
//!
//! Works out of the box without external binaries for TCP/TLS MASQUE SNI probing
//! and UDP reachability sampling, and upgrades to full end-to-end tunnel checks
//! when `mihomo` is available.

use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::mihomo;
use crate::sidecar::{ReadyProbe, Sidecar, SidecarSpec};
use crate::warpconf::{self, MASQUE_ENDPOINTS, MASQUE_SNI, WarpAccount, WarpProto};

/// Candidate MASQUE SNI hostnames (matching Go `findsni.go` / `i1Hosts`).
pub const SNI_CANDIDATES: &[&str] = &[
    MASQUE_SNI,
    "speed.cloudflare.com",
    "www.cloudflare.com",
    "one.one.one.one",
    "cloudflare-dns.com",
    "workers.dev",
    "pages.dev",
    "dash.cloudflare.com",
];

#[derive(Clone, Debug)]
pub struct AwgJunkParams {
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    pub s1: u16,
    pub s2: u16,
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
}

impl Default for AwgJunkParams {
    fn default() -> Self {
        Self {
            jc: 6,
            jmin: 10,
            jmax: 50,
            s1: 0,
            s2: 0,
            h1: 1,
            h2: 2,
            h3: 3,
            h4: 4,
        }
    }
}

/// Generate a fresh randomized AmneziaWG junk parameter set satisfying
/// AmneziaWG constraints (`1 <= jc <= 12`, `10 <= jmin < jmax <= 1024`).
pub fn random_junk_params(seed: u64) -> AwgJunkParams {
    let mut st = seed
        ^ SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x517c_c1b7_2722_0a95);
    let mut next = || {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        st
    };
    let jc = 4 + (next() % 8) as u16;
    let jmin = 12 + (next() % 48) as u16;
    let jmax = jmin + 20 + (next() % 180) as u16;
    let s1 = (next() % 64) as u16;
    let mut s2 = (next() % 64) as u16;
    if s1 + 56 == s2 {
        s2 = s2.wrapping_add(7);
    }
    AwgJunkParams {
        jc,
        jmin,
        jmax,
        s1,
        s2,
        h1: 1 + (next() % 0x7fff_ff00) as u32,
        h2: 1 + (next() % 0x7fff_ff00) as u32,
        h3: 1 + (next() % 0x7fff_ff00) as u32,
        h4: 1 + (next() % 0x7fff_ff00) as u32,
    }
}

/// Probe TCP connect + TLS ClientHello latency to a MASQUE endpoint in pure Rust.
/// Used both for fast MASQUE endpoint pre-filtering and `find-sni` when `mihomo`
/// is not present.
pub fn probe_tcp_sni(endpoint: &str, sni: &str, timeout: Duration) -> Result<u64, String> {
    let addr: SocketAddr = endpoint
        .parse()
        .map_err(|e| format!("invalid endpoint {endpoint}: {e}"))?;
    let started = Instant::now();
    let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let server_name = rustls::pki_types::ServerName::try_from(sni.to_string())
        .map_err(|_| format!("invalid SNI {sni}"))?;
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(root_store)
    .with_no_client_auth();
    let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
        .map_err(|e| e.to_string())?;
    let mut sock_ref = &stream;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock_ref)
            .map_err(|e| format!("tls handshake failed: {e}"))?;
    }
    Ok(started.elapsed().as_millis() as u64)
}

/// Pure-Rust concurrent UDP socket send/connect check (verifies OS routing &
/// local UDP reachability; returns RTT or fast-fail error). Note: raw WG
/// handshake verification requires `mihomo` or `usque-engine`, so this serves
/// as a zero-dependency pre-filter when neither binary is installed.
pub fn probe_udp_socket(endpoint: &str, payload: &[u8], timeout: Duration) -> Result<u64, String> {
    let addr: SocketAddr = endpoint
        .parse()
        .map_err(|e| format!("invalid endpoint {endpoint}: {e}"))?;
    let bind_addr: SocketAddr = if addr.is_ipv6() {
        ([0u16; 8], 0).into()
    } else {
        ([0u8; 4], 0).into()
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| e.to_string())?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let started = Instant::now();
    sock.connect(addr).map_err(|e| e.to_string())?;
    sock.send(payload).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 256];
    match sock.recv(&mut buf) {
        Ok(n) if n > 0 => Ok(started.elapsed().as_millis() as u64),
        Ok(_) => Err("empty udp reply".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Probe MASQUE SNI candidates against `MASQUE_ENDPOINTS` and return ranked
/// `(sni, working_count, total_count, best_ms)`.
pub fn find_best_sni(
    mihomo_bin: Option<&Path>,
    work_dir: &Path,
    acct: Option<&WarpAccount>,
    log: &mut dyn FnMut(&str),
) -> Vec<(String, usize, usize, u64)> {
    let mut ranked = Vec::new();
    for &sni in SNI_CANDIDATES {
        let mut working = 0usize;
        let mut best_ms = u64::MAX;
        let total = MASQUE_ENDPOINTS.len();
        for &ep in MASQUE_ENDPOINTS {
            let probe = if let (Some(bin), Some(a)) = (mihomo_bin, acct)
                && bin.is_file()
            {
                probe_masque_via_mihomo(a, ep, sni, bin, work_dir)
            } else {
                probe_tcp_sni(ep, sni, Duration::from_secs(3))
            };
            if let Ok(ms) = probe {
                working += 1;
                best_ms = best_ms.min(ms);
            }
        }
        let best = if best_ms == u64::MAX { 0 } else { best_ms };
        log(&format!("find-sni: {sni} -> {working}/{total} 可达 (最快 {best} ms)"));
        ranked.push((sni.to_string(), working, total, best));
        if working == total {
            break;
        }
    }
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.3.cmp(&b.3)));
    ranked
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
        .unwrap_or(0)
}

fn probe_masque_via_mihomo(
    acct: &WarpAccount,
    ep: &str,
    sni: &str,
    bin: &Path,
    work_dir: &Path,
) -> Result<u64, String> {
    let mixed = free_port();
    let api = free_port();
    if mixed == 0 || api == 0 || mixed == api {
        return Err("no free probe port".into());
    }
    let dir = work_dir.join("sni-probe");
    let _ = std::fs::create_dir_all(&dir);
    let mut yaml = warpconf::render_warp_config(acct, WarpProto::MasqueH2, ep, "v4", 1280, mixed, api)?;
    yaml = yaml.replace(MASQUE_SNI, sni);
    mihomo::write_config_atomic(&dir, &yaml)?;
    let mut spec = SidecarSpec::new("mihomo-sni", bin.to_path_buf());
    spec.args = vec!["-d".into(), dir.to_string_lossy().into_owned()];
    spec.cwd = Some(dir);
    spec.ready = ReadyProbe::Http {
        url: format!("http://127.0.0.1:{api}/version"),
    };
    spec.start_timeout = Duration::from_secs(6);
    spec.stop_timeout = Duration::from_secs(3);
    spec.ports = vec![mixed, api];
    let mut sidecar = Sidecar::new(spec);
    let res = match sidecar.start(&mut |_| {}) {
        Ok(_) => crate::delay::measure_delay(api, "WARP", "http://www.gstatic.com/generate_204", 3000),
        Err(e) => Err(e),
    };
    sidecar.stop(&mut |_| {});
    res
}

/// Probe AmneziaWG junk parameter sets across sample endpoints (requires `mihomo`
/// binary for real AWG handshake verification; falls back to parameter generation
/// when `mihomo` is absent).
pub fn find_best_junk(
    acct: &WarpAccount,
    family: &str,
    attempts: usize,
    mihomo_bin: Option<&Path>,
    work_dir: &Path,
    log: &mut dyn FnMut(&str),
) -> (AwgJunkParams, usize, usize) {
    let candidates = warpconf::scan_candidates(WarpProto::Awg, family, 42);
    let sample: Vec<String> = candidates.into_iter().take(4).collect();
    let total = sample.len();
    let mut best = AwgJunkParams::default();
    let mut best_ok = 0usize;

    let Some(bin) = mihomo_bin.filter(|p| p.is_file()) else {
        let p = random_junk_params(1);
        log("find-junk: 未检测到 mihomo 二进制，已生成合法 AmneziaWG 随机参数组");
        return (p, 0, total);
    };

    for idx in 0..attempts.max(1) {
        let params = if idx == 0 {
            AwgJunkParams::default()
        } else {
            random_junk_params(idx as u64 + 1)
        };
        let mut working = 0usize;
        let dir = work_dir.join("junk-probe");
        let _ = std::fs::create_dir_all(&dir);
        for ep in &sample {
            let mixed = free_port();
            let api = free_port();
            if mixed == 0 || api == 0 || mixed == api {
                continue;
            }
            let Ok(mut yaml) =
                warpconf::render_warp_config(acct, WarpProto::Awg, ep, family, 1280, mixed, api)
            else {
                continue;
            };
            yaml = patch_awg_junk(&yaml, &params);
            if mihomo::write_config_atomic(&dir, &yaml).is_err() {
                continue;
            }
            let mut spec = SidecarSpec::new("mihomo-junk", bin.to_path_buf());
            spec.args = vec!["-d".into(), dir.to_string_lossy().into_owned()];
            spec.cwd = Some(dir.clone());
            spec.ready = ReadyProbe::Http {
                url: format!("http://127.0.0.1:{api}/version"),
            };
            spec.start_timeout = Duration::from_secs(6);
            spec.stop_timeout = Duration::from_secs(3);
            spec.ports = vec![mixed, api];
            let mut sidecar = Sidecar::new(spec);
            let ok = sidecar.start(&mut |_| {}).is_ok()
                && crate::delay::measure_delay(
                    api,
                    "WARP",
                    "http://www.gstatic.com/generate_204",
                    3000,
                )
                .is_ok();
            sidecar.stop(&mut |_| {});
            if ok {
                working += 1;
            }
        }
        log(&format!(
            "find-junk #{}: jc={} jmin={} jmax={} -> {working}/{total}",
            idx + 1,
            params.jc,
            params.jmin,
            params.jmax
        ));
        if working > best_ok {
            best_ok = working;
            best = params;
        }
        if working == total {
            break;
        }
    }
    (best, best_ok, total)
}

pub fn patch_awg_junk(yaml: &str, p: &AwgJunkParams) -> String {
    let default_block = "    amnezia-wg-option:\n      jc: 6\n      jmin: 10\n      jmax: 50\n      s1: 0\n      s2: 0\n      h1: 1\n      h2: 2\n      h3: 3\n      h4: 4\n";
    let custom_block = format!(
        "    amnezia-wg-option:\n      jc: {}\n      jmin: {}\n      jmax: {}\n      s1: {}\n      s2: {}\n      h1: {}\n      h2: {}\n      h3: {}\n      h4: {}\n",
        p.jc, p.jmin, p.jmax, p.s1, p.s2, p.h1, p.h2, p.h3, p.h4
    );
    yaml.replace(default_block, &custom_block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_junk_respects_awg_invariants() {
        for seed in 1..10 {
            let p = random_junk_params(seed);
            assert!(p.jc >= 4);
            assert!(p.jmin < p.jmax);
            assert!(p.s1 + 56 != p.s2);
        }
    }
}
