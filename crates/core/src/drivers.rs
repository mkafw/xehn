//! Concrete exit drivers for the unified outbound layer.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::http;
use crate::mihomo;
use crate::outbound::{ExitDriver, ExitKind};
use crate::warpconf::{self, WarpAccount, WarpProto};
use crate::sidecar::{ReadyProbe, Sidecar, SidecarSpec};
use crate::sidecar::SidecarEvent;

/// Probe target used by every exit's health check.
#[derive(Clone, Debug)]
pub struct ProbeTarget {
    pub url: String,
}

impl ProbeTarget {
    pub fn probe_direct(&self, deadline: Instant) -> Result<u64, String> {
        let started = Instant::now();
        let code = http::probe_url_direct(&self.url, deadline)?;
        if http::is_ok_status(code) {
            Ok(started.elapsed().as_millis() as u64)
        } else {
            Err(format!("HTTP {code}"))
        }
    }

    pub fn probe_via_proxy(&self, proxy_port: u16, deadline: Instant) -> Result<u64, String> {
        let started = Instant::now();
        let code = http::probe_url_via_http_proxy(proxy_port, &self.url, deadline)?;
        if http::is_ok_status(code) {
            Ok(started.elapsed().as_millis() as u64)
        } else {
            Err(format!("HTTP {code}"))
        }
    }
}

/// `direct` exit: no tunnel, the health probe goes straight out.
pub struct DirectExit {
    target: ProbeTarget,
    enabled: bool,
}

impl DirectExit {
    pub fn new(target: ProbeTarget) -> Self {
        Self {
            target,
            enabled: false,
        }
    }
}

impl ExitDriver for DirectExit {
    fn kind(&self) -> ExitKind {
        ExitKind::Direct
    }
    fn available(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn start(&mut self, _deadline: Instant, _log: &mut dyn FnMut(&str)) -> Result<(), String> {
        self.enabled = true;
        Ok(())
    }
    fn stop(&mut self, _log: &mut dyn FnMut(&str)) {
        self.enabled = false;
    }
    fn health(&mut self, deadline: Instant) -> Result<u64, String> {
        if !self.enabled {
            return Err("direct exit not started".into());
        }
        self.target.probe_direct(deadline)
    }
    fn is_running(&self) -> bool {
        self.enabled
    }
}

/// Static description of the mihomo sidecar exit.
#[derive(Clone, Debug)]
pub struct MihomoSpec {
    pub binary: PathBuf,
    pub work_dir: PathBuf,
    pub mixed_port: u16,
    pub api_port: u16,
    /// Complete config.yaml handed to mihomo (Phase 4's generator fills this).
    pub config_yaml: String,
    pub gogc: Option<String>,
    pub gomemlimit: Option<String>,
}

/// `mihomo` exit: managed mihomo sidecar with a generated config, health
/// checked through the mixed port.
pub struct MihomoExit {
    spec: MihomoSpec,
    target: ProbeTarget,
    sidecar: Sidecar,
    /// Optional proxy/group name: health goes through mihomo's REST delay API
    /// (`/proxies/<name>/delay?timeout=`) instead of the mixed-port inbound.
    /// The inbound has a hard 5 s timeout, too short for cold WARP handshakes
    /// (AWG/MASQUE); the REST API honours the requested timeout.
    health_via_api: Option<String>,
}

impl MihomoExit {
    pub fn new(spec: MihomoSpec, target: ProbeTarget) -> Self {
        let mut ss = SidecarSpec::new("mihomo", spec.binary.clone());
        ss.args = vec!["-d".into(), spec.work_dir.to_string_lossy().into_owned()];
        ss.cwd = Some(spec.work_dir.clone());
        ss.log_path = Some(spec.work_dir.join("mihomo.log"));
        ss.ready = ReadyProbe::Http {
            url: format!("http://127.0.0.1:{}/version", spec.api_port),
        };
        ss.start_timeout = Duration::from_secs(15);
        ss.stop_timeout = Duration::from_secs(5);
        ss.ports = vec![spec.mixed_port, spec.api_port];
        let mut env = vec![("SKIP_SYSTEM_IPV6_CHECK".to_string(), "1".to_string())];
        if let Some(v) = &spec.gogc {
            env.push(("GOGC".into(), v.clone()));
        }
        if let Some(v) = &spec.gomemlimit {
            env.push(("GOMEMLIMIT".into(), v.clone()));
        }
        ss.env = env;
        Self {
            spec,
            target,
            sidecar: Sidecar::new(ss),
            health_via_api: None,
        }
    }

    /// Route health probes through the REST delay API for `group` (e.g. the
    /// WARP select group) instead of the mixed-port inbound.
    pub fn prefer_delay_api(&mut self, group: &str) {
        self.health_via_api = Some(group.to_string());
    }

    /// Override the probe URL (e.g. an IP-literal endpoint so health checks do
    /// not depend on tunnel DNS while the exit is jittering).
    pub fn set_health_url(&mut self, url: &str) {
        self.target.url = url.to_string();
    }

    pub fn pid(&self) -> Option<u32> {
        self.sidecar.pid()
    }

    /// Replace the YAML handed to the sidecar on the next start (WARP retry
    /// endpoint rotation).
    pub fn set_config_yaml(&mut self, yaml: String) {
        self.spec.config_yaml = yaml;
    }

    fn write_config(&self) -> Result<(), String> {
        mihomo::write_config_atomic(&self.spec.work_dir, &self.spec.config_yaml)
    }
}

/// Extract the wintun device name when the rendered config enables TUN.
fn tun_device_from_yaml(yaml: &str) -> Option<String> {
    let mut in_tun = false;
    let mut enabled = false;
    let mut device: Option<String> = None;
    for line in yaml.lines() {
        if line == "tun:" {
            in_tun = true;
            continue;
        }
        if !in_tun {
            continue;
        }
        if !line.starts_with("  ") {
            break;
        }
        let t = line.trim();
        if t == "enable: true" {
            enabled = true;
        } else if let Some(rest) = t.strip_prefix("device:") {
            let name = rest.trim().trim_matches('"');
            if !name.is_empty() {
                device = Some(name.to_string());
            }
        }
    }
    if !enabled {
        return None;
    }
    Some(device.unwrap_or_else(|| "XEHN".to_string()))
}

impl ExitDriver for MihomoExit {
    fn kind(&self) -> ExitKind {
        ExitKind::Mihomo
    }
    fn available(&mut self) -> Result<(), String> {
        if self.spec.binary.is_file() {
            Ok(())
        } else {
            Err(format!("mihomo binary not found: {}", self.spec.binary.display()))
        }
    }
    fn start(&mut self, _deadline: Instant, log: &mut dyn FnMut(&str)) -> Result<(), String> {
        self.write_config()?;
        let pid = self.sidecar.start(log)?;
        // With TUN enabled mihomo's REST API answers before the wintun adapter
        // and auto-routes exist (~1 s later, providers start right after).
        // Wait for the adapter + default route here so the health probe and DNS
        // guard never race a half-initialised tunnel.
        if let Some(device) = tun_device_from_yaml(&self.spec.config_yaml) {
            log(&format!(
                "mihomo: waiting for TUN adapter {device} (pid {pid})"
            ));
            if let Err(e) =
                xehnext_sys::proc::wait_tun_ready(&device, Duration::from_secs(8))
            {
                self.sidecar.stop(log);
                return Err(e);
            }
            // Give the provider graph (SUB-BASE/SUB-EXIT/WARP) a moment to
            // finish its initial load after the adapter is up.
            std::thread::sleep(Duration::from_millis(350));
        }
        // `/version` answers ~25 ms before mihomo binds `mixed-port`; wait
        // for the inbound listener before `health()` probes it.
        if self.spec.mixed_port > 0 {
            let port_deadline = Instant::now() + Duration::from_secs(3);
            while !xehnext_sys::proc::port_accepts(self.spec.mixed_port) {
                if !self.sidecar.is_running() || Instant::now() >= port_deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        Ok(())
    }
    fn stop(&mut self, log: &mut dyn FnMut(&str)) {
        self.sidecar.stop(log);
    }
    fn health(&mut self, deadline: Instant) -> Result<u64, String> {
        if !self.sidecar.is_running() {
            return Err("mihomo is not running".into());
        }
        if let Some(group) = self.health_via_api.clone() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let budget_ms = remaining.as_millis() as u32;
            if budget_ms < 1500 {
                return Err("deadline exceeded".into());
            }
            // measure_delay adds 2 s of client-side slack on top of the
            // timeout we hand to mihomo; keep the whole call inside `deadline`.
            let query_ms = budget_ms.saturating_sub(2000).clamp(1000, 30_000);
            let started = Instant::now();
            crate::delay::measure_delay(
                self.spec.api_port,
                &group,
                &self.target.url,
                query_ms,
            )?;
            return Ok(started.elapsed().as_millis() as u64);
        }
        self.target.probe_via_proxy(self.spec.mixed_port, deadline)
    }
    fn is_running(&self) -> bool {
        self.sidecar.is_running()
    }
    fn tick(&mut self, log: &mut dyn FnMut(&str)) {
        for ev in self.sidecar.tick(log) {
            match ev {
                SidecarEvent::Restarted { pid, attempt } => {
                    log(&format!("mihomo: auto-restarted pid {pid} (attempt {attempt})"));
                }
                SidecarEvent::GaveUp { reason } => {
                    log(&format!("mihomo: supervisor gave up: {reason}"));
                }
                _ => {}
            }
        }
    }
}

/// Static configuration for the OpenVPN exit (single or chained mihomo core).
pub struct OpenVpnExitConfig {
    pub spec: MihomoSpec,
    pub target: ProbeTarget,
}

enum OpenVpnBase {
    Warp {
        acct: WarpAccount,
        proto: WarpProto,
        family: String,
        mtu: i32,
        mixed_port: u16,
        api_port: u16,
    },
    Subscription {
        template: crate::config::RenderOptions,
    },
}

struct OpenVpnRotation {
    base: OpenVpnBase,
    base_candidates: Vec<String>,
    base_idx: usize,
    /// `(id, label, base64 profile)` in priority order; each attempt advances
    /// to the next relay (Go tries several VPN Gate relays per connect).
    relays: Vec<(String, String, String)>,
    relay_idx: usize,
    started: bool,
}

/// Health probe URL for the OpenVPN exit: an IP literal so it needs no DNS
/// lookup through the (possibly jittering) tunnel, and Cloudflare answers 204.
const OVPN_HEALTH_URL: &str = "http://1.1.1.1/generate_204";

/// One curl download window through the proxy port: `(http_code, bytes, secs)`.
/// curl exit code 28 (timeout) still carries a valid partial sample in `-w`;
/// the caller ignores the exit code on purpose.
fn curl_download_probe(proxy_port: u16, url: &str, max_time: &str) -> (u16, f64, f64) {
    let mut cmd = std::process::Command::new(crate::paths::curl_bin_name());
    let mut args: Vec<String> = vec![
        "-sS".into(),
        "-L".into(),
        "--http1.1".into(),
        "-m".into(),
        max_time.into(),
        "-x".into(),
        format!("http://127.0.0.1:{proxy_port}"),
        "-o".into(),
        crate::paths::null_device().into(),
        "-w".into(),
        "%{http_code} %{size_download} %{time_total}".into(),
    ];
    if url.contains("speed.cloudflare.com") {
        args.push("-H".into());
        args.push("Referer: https://speed.cloudflare.com".into());
    }
    args.push(url.to_string());
    cmd.args(&args);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    crate::paths::hide_window(&mut cmd);
    let Ok(out) = cmd.output() else {
        return (0, 0.0, 0.0);
    };
    let s = String::from_utf8_lossy(&out.stdout);
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 3 {
        return (0, 0.0, 0.0);
    }
    (
        parts[0].parse::<u16>().unwrap_or(0),
        parts[1].parse::<f64>().unwrap_or(0.0),
        parts[2].parse::<f64>().unwrap_or(0.0),
    )
}

/// Stage 1: short burst download (up to 3 MB / 5 s) -- quick dead/slow gate.
fn probe_openvpn_burst_bps(mixed_port: u16) -> Option<f64> {
    for url in [
        "https://speed.cloudflare.com/__down?bytes=3000000",
        "https://cachefly.cachefly.net/1mb.test",
    ] {
        let (code, bytes, secs) = curl_download_probe(mixed_port, url, "5");
        if code == 200 && bytes >= 20_000.0 && secs > 0.0 {
            return Some(bytes * 8.0 / secs);
        }
    }
    None
}

/// Stage 2: steady-state sampling. Three consecutive 2 s windows of a large
/// download: the first is warm-up, the last two give sustained throughput
/// (min, i.e. worst steady window) and the stability ratio (min/max; 0 means a
/// window stalled). Returns `(steady_bps, jitter)`; `None` when no host
/// delivered any data.
fn probe_openvpn_steady(mixed_port: u16) -> Option<(f64, f64)> {
    const WINDOWS: usize = 3;
    for url in [
        "https://speed.cloudflare.com/__down?bytes=100000000",
        "https://cachefly.cachefly.net/10mb.test",
    ] {
        let mut samples: Vec<f64> = Vec::with_capacity(WINDOWS);
        for _ in 0..WINDOWS {
            let (code, bytes, secs) = curl_download_probe(mixed_port, url, "2");
            if code == 200 && bytes >= 20_000.0 && secs > 0.0 {
                samples.push(bytes * 8.0 / secs);
            } else {
                samples.push(0.0);
            }
        }
        if samples.iter().all(|s| *s <= 0.0) {
            continue;
        }
        let steady_min = samples[1..].iter().cloned().fold(f64::INFINITY, f64::min);
        let steady_max = samples[1..].iter().cloned().fold(0.0, f64::max);
        let jitter = if steady_max > 0.0 {
            (steady_min / steady_max).clamp(0.0, 1.0)
        } else {
            0.0
        };
        return Some((steady_min, jitter));
    }
    None
}

/// Lightweight in-session throughput sample (1.5 MB / 4 s) used by the health
/// loop to catch a relay that stays reachable but collapses in bandwidth.
fn probe_openvpn_session_bps(mixed_port: u16) -> Option<f64> {
    for url in [
        "https://speed.cloudflare.com/__down?bytes=1500000",
        "https://cachefly.cachefly.net/1mb.test",
    ] {
        let (code, bytes, secs) = curl_download_probe(mixed_port, url, "4");
        if code == 200 && bytes >= 20_000.0 && secs > 0.0 {
            return Some(bytes * 8.0 / secs);
        }
    }
    None
}

/// Basic reachability proof through the exit (independent of the speed hosts):
/// a tiny plain-HTTP request that must return 2xx/3xx.
fn probe_openvpn_http_ok(mixed_port: u16) -> bool {
    let mut cmd = std::process::Command::new(crate::paths::curl_bin_name());
    cmd.args([
        "-sS",
        "-o",
        crate::paths::null_device(),
        "-m",
        "4",
        "-x",
        &format!("http://127.0.0.1:{mixed_port}"),
        "-w",
        "%{http_code}",
        "http://www.gstatic.com/generate_204",
    ]);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    crate::paths::hide_window(&mut cmd);
    let Ok(out) = cmd.output() else {
        return false;
    };
    let s = String::from_utf8_lossy(&out.stdout);
    let code = s.trim();
    code == "200" || code == "204" || code == "301" || code == "302"
}

/// OpenVPN exit: mihomo's native `openvpn` outbound chained behind the WARP
/// base via `dialer-proxy` (or behind the subscription node in subscription
/// mode). Each attempt rotates to the next relay candidate (and WARP base
/// endpoint only in Auto mode), verifies the base and a real download through
/// the tunnel, remembers throughput and skips slow relays.
pub struct OpenVpnExit {
    inner: MihomoExit,
    rotation: Option<OpenVpnRotation>,
    routing: Option<WarpRouting>,
}

impl OpenVpnExit {
    pub fn new(cfg: OpenVpnExitConfig) -> Self {
        let mut inner = MihomoExit::new(cfg.spec, cfg.target);
        inner.prefer_delay_api("OPENVPN");
        inner.set_health_url(OVPN_HEALTH_URL);
        Self {
            inner,
            rotation: None,
            routing: None,
        }
    }

    pub fn with_routing(
        mut self,
        opts: crate::config::RenderOptions,
        egress: &str,
        prefix: Vec<String>,
    ) -> Self {
        self.routing = Some(WarpRouting {
            opts,
            egress: egress.to_string(),
            prefix,
        });
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_warp_rotation(
        mut self,
        acct: WarpAccount,
        proto: WarpProto,
        family: String,
        mtu: i32,
        mixed_port: u16,
        api_port: u16,
        candidates: Vec<String>,
        relays: Vec<(String, String, String)>,
    ) -> Self {
        if !relays.is_empty() {
            self.rotation = Some(OpenVpnRotation {
                base: OpenVpnBase::Warp {
                    acct,
                    proto,
                    family,
                    mtu,
                    mixed_port,
                    api_port,
                },
                base_candidates: candidates,
                base_idx: 0,
                relays,
                relay_idx: 0,
                started: false,
            });
        }
        self
    }

    pub fn with_subscription_rotation(
        mut self,
        template: crate::config::RenderOptions,
        relays: Vec<(String, String, String)>,
    ) -> Self {
        if !relays.is_empty() {
            self.rotation = Some(OpenVpnRotation {
                base: OpenVpnBase::Subscription { template },
                base_candidates: Vec::new(),
                base_idx: 0,
                relays,
                relay_idx: 0,
                started: false,
            });
        }
        self
    }

    pub fn set_health_group(&mut self, group: &str) {
        self.inner.prefer_delay_api(group);
    }

    fn advance(rot: &mut OpenVpnRotation) {
        if rot.relays.len() > 1 {
            rot.relay_idx = (rot.relay_idx + 1) % rot.relays.len();
        }
        if rot.base_candidates.len() > 1 {
            rot.base_idx = (rot.base_idx + 1) % rot.base_candidates.len();
        }
    }

    fn api_port(rot: &OpenVpnRotation) -> u16 {
        match &rot.base {
            OpenVpnBase::Warp { api_port, .. } => *api_port,
            OpenVpnBase::Subscription { template } => template.api_port,
        }
    }

    fn base_group(rot: &OpenVpnRotation) -> &'static str {
        match &rot.base {
            OpenVpnBase::Warp { .. } => "WARP",
            OpenVpnBase::Subscription { .. } => "SUB-BASE",
        }
    }

    fn render_current(
        rot: &OpenVpnRotation,
        routing: Option<&WarpRouting>,
    ) -> Result<(String, String, String), String> {
        let (id, label, profile) = rot.relays[rot.relay_idx].clone();
        let (base_label, yaml) = match &rot.base {
            OpenVpnBase::Warp {
                acct,
                proto,
                family,
                mtu,
                mixed_port,
                api_port,
            } => {
                let ep = rot
                    .base_candidates
                    .get(rot.base_idx)
                    .cloned()
                    .unwrap_or_default();
                let y = warpconf::render_openvpn_config(
                    acct,
                    *proto,
                    &ep,
                    family,
                    *mtu,
                    *mixed_port,
                    *api_port,
                    &profile,
                )?;
                let y = match routing {
                    Some(rt) => rt.apply(y),
                    None => y,
                };
                (ep, y)
            }
            OpenVpnBase::Subscription { template } => {
                let mut t = template.clone();
                let active = t.active_proxy.clone();
                let cap = ((if t.mtu <= 0 { 1280 } else { t.mtu }) - 120).max(576);
                let ov = crate::vpngate::render_openvpn_exit_yaml(
                    "OpenVPN Exit",
                    &profile,
                    &active,
                    cap,
                    30,
                )?;
                t.openvpn_proxy_yaml = ov;
                t.openvpn_mode = true;
                let y = crate::config::render_subscription_config(&t)?;
                (active, y)
            }
        };
        Ok((id, format!("{label} via {base_label}"), yaml))
    }
}

impl ExitDriver for OpenVpnExit {
    fn kind(&self) -> ExitKind {
        ExitKind::OpenVpn
    }
    fn available(&mut self) -> Result<(), String> {
        self.inner.available()
    }
    fn start(&mut self, deadline: Instant, log: &mut dyn FnMut(&str)) -> Result<(), String> {
        let Some(rot) = self.rotation.as_mut() else {
            return self.inner.start(deadline, log);
        };
        let first_call = !rot.started;
        rot.started = true;
        if first_call
            && let OpenVpnBase::Warp { proto, family, .. } = &rot.base
        {
            let fresh = crate::warpreg::ranked_candidates(*proto, family, "");
            if !fresh.is_empty() {
                rot.base_candidates = fresh;
            }
        }
        let tries = rot.relays.len().clamp(1, 3);
        let mut use_current = first_call;
        let mut last_err = "no openvpn relay tried".to_string();
        for attempt in 0..tries {
            if Instant::now() >= deadline {
                last_err = "deadline exceeded".to_string();
                break;
            }
            if !use_current {
                Self::advance(rot);
            }
            use_current = false;
            let routing = self.routing.clone();
            let (id, desc, yaml) = match Self::render_current(rot, routing.as_ref()) {
                Ok(v) => v,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            log(&format!(
                "openvpn: relay {}/{} {desc}",
                rot.relay_idx + 1,
                rot.relays.len()
            ));
            let is_udp_relay = yaml.contains("proto: \"udp\"");
            self.inner.set_config_yaml(yaml);
            let start_res = self.inner.start(deadline, log);
            if let Err(e) = start_res {
                log(&format!("openvpn: relay {id} start failed: {e}"));
                crate::vpngate::mark_relay_failed(&id);
                self.inner.stop(log);
                last_err = e;
                continue;
            }
            // First prove the UNDERLAY (selected WARP protocol / subscription
            // node) itself works. If the base is down, do not blame or mark
            // the relay: rotate the base endpoint on the next attempt.
            let api = Self::api_port(rot);
            let group = Self::base_group(rot);
            if let Err(e) = crate::delay::measure_delay(
                api,
                group,
                "http://www.gstatic.com/generate_204",
                5000,
            ) {
                log(&format!(
                    "openvpn: 前置 {group} 不可用（{e}），不使用该底座，稍后换端点重试"
                ));
                self.inner.stop(log);
                return Err(format!("前置 {group} 不可用: {e}"));
            }
            // Wait for the OpenVPN handshake through the REST delay API: the
            // mixed-port inbound has a hard 5 s cap, shorter than a cold
            // OpenVPN handshake (TCP 7-28 s, UDP retries can also exceed 5 s).
            // This also warms the tunnel before the download probes below.
            // UDP relays are capped at 15 s in the rendered config, so their
            // gate uses 17 s instead of the TCP 32 s.
            let handshake_wait = if is_udp_relay {
                Duration::from_secs(17)
            } else {
                Duration::from_secs(32)
            };
            let health_res = self.inner.health(Instant::now() + handshake_wait);
            if let Err(e) = health_res {
                log(&format!("openvpn: relay {id} handshake not ready: {e}"));
                crate::vpngate::mark_relay_failed(&id);
                self.inner.stop(log);
                last_err = format!("relay {id} handshake failed: {e}");
                continue;
            }
            let mixed_port = self.inner.spec.mixed_port;
            match probe_openvpn_burst_bps(mixed_port) {
                Some(burst) => {
                    // Stage 2 only runs when the burst passes the floor (or the
                    // relay is pinned, where switching is not an option anyway).
                    let (steady, jitter) = if burst >= crate::vpngate::OPENVPN_MIN_BPS {
                        probe_openvpn_steady(mixed_port).unwrap_or((burst, 1.0))
                    } else {
                        (burst, 1.0)
                    };
                    crate::vpngate::remember_relay_quality(&id, burst, steady, jitter);
                    log(&format!(
                        "openvpn: relay {id} verified, burst {:.2} Mbps, steady {:.2} Mbps, stability {:.2}",
                        burst * 8.0 / 1e6,
                        steady * 8.0 / 1e6,
                        jitter
                    ));
                    let poor = steady < crate::vpngate::OPENVPN_MIN_BPS
                        || steady < crate::vpngate::OPENVPN_STEADY_MIN_BPS
                            && jitter < crate::vpngate::OPENVPN_JITTER_MIN
                        || jitter < 0.3;
                    if poor && attempt + 1 < tries {
                        log(&format!(
                            "openvpn: relay {id} 速度/稳定性不足（稳态 {:.2} Mbps，稳定性 {:.2}，阈值 {:.0} Mbps），尝试下一个",
                            steady * 8.0 / 1e6,
                            jitter,
                            crate::vpngate::OPENVPN_STEADY_MIN_BPS * 8.0 / 1e6
                        ));
                        self.inner.stop(log);
                        last_err = format!("relay {id} slow/unstable");
                        continue;
                    }
                    if poor {
                        log(&format!(
                            "openvpn: relay {id} 质量偏低（稳态 {:.2} Mbps，稳定性 {:.2}），固定节点保持不变",
                            steady * 8.0 / 1e6,
                            jitter
                        ));
                    }
                    return Ok(());
                }
                None => {
                    if probe_openvpn_http_ok(mixed_port) {
                        log(&format!(
                            "openvpn: relay {id} reachable (speed host unavailable, speed unknown)"
                        ));
                        return Ok(());
                    }
                    log(&format!(
                        "openvpn: relay {id} carried no data in 5 s, trying next"
                    ));
                    crate::vpngate::mark_relay_failed(&id);
                    self.inner.stop(log);
                    last_err = format!("relay {id} download probe failed");
                    continue;
                }
            }
        }
        Err(last_err)
    }
    fn stop(&mut self, log: &mut dyn FnMut(&str)) {
        self.inner.stop(log);
    }
    fn health(&mut self, deadline: Instant) -> Result<u64, String> {
        self.inner.health(deadline)
    }
    fn is_running(&self) -> bool {
        self.inner.is_running()
    }
    fn tick(&mut self, log: &mut dyn FnMut(&str)) {
        self.inner.tick(log);
    }
    fn tun_self_dns(&self) -> bool {
        false
    }
    fn current_relay(&self) -> Option<String> {
        self.rotation.as_ref().and_then(|r| {
            r.relays
                .get(r.relay_idx)
                .map(|(id, _, _)| id.clone())
        })
    }
    fn bandwidth(&mut self) -> Option<f64> {
        probe_openvpn_session_bps(self.inner.spec.mixed_port)
    }
}

/// Static launch parameters for the Psiphon exit (WARP base + local socks5).
pub struct PsiphonExitConfig {
    pub spec: MihomoSpec,
    pub target: ProbeTarget,
    pub exe_path: PathBuf,
    pub data_dir: PathBuf,
    pub base_config: PathBuf,
    pub region: String,
    pub socks_port: u16,
    pub underlay_port: u16,
}

struct PsiphonRotation {
    acct: WarpAccount,
    proto: WarpProto,
    family: String,
    mtu: i32,
    mixed_port: u16,
    api_port: u16,
    candidates: Vec<String>,
    next: usize,
    started_once: bool,
    current: String,
}

/// Psiphon exit: external psiphon.exe as localhost SOCKS5, its own server dials
/// riding the WARP base rendered in the same mihomo core.
pub struct PsiphonExit {
    inner: MihomoExit,
    proc: Option<crate::psiphon::PsiphonProcess>,
    routing: Option<WarpRouting>,
    exe_path: PathBuf,
    data_dir: PathBuf,
    base_config: PathBuf,
    region: String,
    socks_port: u16,
    underlay_port: u16,
    rotation: Option<PsiphonRotation>,
}

impl PsiphonExit {
    pub fn new(cfg: PsiphonExitConfig) -> Self {
        let mut inner = MihomoExit::new(cfg.spec, cfg.target);
        inner.prefer_delay_api("PSIPHON");
        Self {
            inner,
            proc: None,
            routing: None,
            exe_path: cfg.exe_path,
            data_dir: cfg.data_dir,
            base_config: cfg.base_config,
            region: cfg.region,
            socks_port: cfg.socks_port,
            underlay_port: cfg.underlay_port,
            rotation: None,
        }
    }

    pub fn with_routing(
        mut self,
        opts: crate::config::RenderOptions,
        egress: &str,
        prefix: Vec<String>,
    ) -> Self {
        self.routing = Some(WarpRouting {
            opts,
            egress: egress.to_string(),
            prefix,
        });
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_rotation(
        mut self,
        acct: WarpAccount,
        proto: WarpProto,
        family: String,
        mtu: i32,
        mixed_port: u16,
        api_port: u16,
        candidates: Vec<String>,
        initial: String,
    ) -> Self {
        if !candidates.is_empty() {
            let current = if initial.is_empty() {
                candidates[0].clone()
            } else {
                initial
            };
            self.rotation = Some(PsiphonRotation {
                acct,
                proto,
                family,
                mtu,
                mixed_port,
                api_port,
                candidates,
                next: 1,
                started_once: false,
                current,
            });
        }
        self
    }

    fn render_for(&mut self, ep: &str) -> Result<(), String> {
        let rot = self
            .rotation
            .as_ref()
            .ok_or_else(|| "psiphon rotation missing".to_string())?;
        let yaml = warpconf::render_psiphon_config(
            &rot.acct,
            rot.proto,
            ep,
            &rot.family,
            rot.mtu,
            rot.mixed_port,
            rot.api_port,
            self.socks_port,
            self.underlay_port,
        )?;
        let yaml = match &self.routing {
            Some(rt) => rt.apply(yaml),
            None => yaml,
        };
        self.inner.set_config_yaml(yaml);
        Ok(())
    }

    pub fn pid(&self) -> Option<u32> {
        self.inner.pid()
    }

    /// Override the proxy-group used for the REST delay health probe
    /// (subscription mode names its exit group `SUB-EXIT`).
    pub fn set_health_group(&mut self, group: &str) {
        self.inner.prefer_delay_api(group);
    }
}

impl ExitDriver for PsiphonExit {
    fn kind(&self) -> ExitKind {
        ExitKind::Psiphon
    }
    fn available(&mut self) -> Result<(), String> {
        if !self.exe_path.is_file() {
            return Err(format!("psiphon.exe 不存在: {}", self.exe_path.display()));
        }
        if !self.base_config.is_file() {
            return Err(format!(
                "Psiphon client.config 不存在: {}",
                self.base_config.display()
            ));
        }
        self.inner.available()
    }
    fn start(&mut self, deadline: Instant, log: &mut dyn FnMut(&str)) -> Result<(), String> {
        let mut ep_to_render: Option<String> = None;
        if let Some(rot) = self.rotation.as_mut() {
            if !rot.started_once {
                let fresh = crate::warpreg::ranked_candidates(rot.proto, &rot.family, "");
                if !fresh.is_empty() {
                    rot.candidates = fresh;
                    rot.current = rot.candidates[0].clone();
                    rot.next = 1;
                }
                rot.started_once = true;
            } else if rot.next < rot.candidates.len() {
                rot.current = rot.candidates[rot.next].clone();
                rot.next += 1;
            }
            ep_to_render = Some(rot.current.clone());
        }
        if let Some(ep) = ep_to_render {
            if let Err(e) = self.render_for(&ep) {
                log(&format!("psiphon: render base endpoint {ep} failed: {e}"));
                return Err(e);
            }
            log(&format!("psiphon: base endpoint {ep}"));
        }
        if let Some(mut p) = self.proc.take() {
            p.stop();
        }
        // Start the WARP/subscription underlay core BEFORE psiphon.exe: psiphon's
        // very first server-list fetch dials its upstream SOCKS immediately, and
        // a refused connection there makes it back off for tens of seconds.
        let base_res = self.inner.start(deadline, log);
        if let Err(e) = base_res {
            log(&format!("psiphon: base core start failed: {e}"));
            return Err(e);
        }
        let launch = crate::psiphon::PsiphonLaunch {
            exe_path: self.exe_path.clone(),
            data_dir: self.data_dir.clone(),
            base_config: self.base_config.clone(),
            upstream: format!("socks5://127.0.0.1:{}", self.underlay_port),
            socks_port: self.socks_port,
            egress_region: self.region.clone(),
        };
        let mut proc = match crate::psiphon::PsiphonProcess::start(&launch) {
            Ok(p) => p,
            Err(e) => {
                log(&format!("psiphon: {e}"));
                self.inner.stop(log);
                return Err(e);
            }
        };
        log(&format!("psiphon: started pid {}", proc.pid()));
        let remain = deadline.saturating_duration_since(Instant::now());
        // First launch downloads the server list through the WARP underlay
        // before a tunnel can be built; give it up to 65 s (Go's connect path
        // likewise budgets tens of seconds for Psiphon).
        let wait = remain
            .min(Duration::from_secs(65))
            .max(Duration::from_secs(3));
        if let Err(e) = proc.wait_ready(self.socks_port, wait, log) {
            log(&format!("psiphon: {e}"));
            proc.stop();
            self.inner.stop(log);
            return Err(e);
        }
        self.proc = Some(proc);
        Ok(())
    }
    fn stop(&mut self, log: &mut dyn FnMut(&str)) {
        self.inner.stop(log);
        if let Some(mut p) = self.proc.take() {
            p.stop();
        }
    }
    fn health(&mut self, deadline: Instant) -> Result<u64, String> {
        let alive = match self.proc.as_mut() {
            Some(p) => p.is_running(),
            None => false,
        };
        if !alive {
            return Err("psiphon.exe 未运行或已退出".into());
        }
        self.inner.health(deadline)
    }
    fn is_running(&self) -> bool {
        let p_ok = self
            .proc
            .as_ref()
            .map(|p| xehnext_sys::proc::pid_alive(p.pid()))
            .unwrap_or(false);
        self.inner.is_running() && p_ok
    }
    fn tick(&mut self, log: &mut dyn FnMut(&str)) {
        self.inner.tick(log);
    }
    fn tun_self_dns(&self) -> bool {
        false
    }
}

/// Placeholder exit whose availability reason explains why it is not wired yet
/// (WARP engine arrives in Phase 7, Psiphon in a later phase).
pub struct StubExit {
    kind: ExitKind,
    reason: String,
}

impl StubExit {
    pub fn new(kind: ExitKind, reason: &str) -> Self {
        Self {
            kind,
            reason: reason.into(),
        }
    }
}

impl ExitDriver for StubExit {
    fn kind(&self) -> ExitKind {
        self.kind
    }
    fn available(&mut self) -> Result<(), String> {
        Err(self.reason.clone())
    }
    fn start(&mut self, _deadline: Instant, _log: &mut dyn FnMut(&str)) -> Result<(), String> {
        Err(self.reason.clone())
    }
    fn stop(&mut self, _log: &mut dyn FnMut(&str)) {}
    fn health(&mut self, _deadline: Instant) -> Result<u64, String> {
        Err(self.reason.clone())
    }
    fn is_running(&self) -> bool {
        false
    }
}

/// `warp` exit (Phase 7): WARP rendered into a mihomo config (WireGuard /
/// AmneziaWG / MASQUE outbound) running in the same supervised mihomo
/// sidecar; health-checked through the mixed port like the mihomo exit.
pub struct WarpRotation {
    acct: WarpAccount,
    proto: WarpProto,
    family: String,
    mtu: i32,
    mixed_port: u16,
    api_port: u16,
    /// Endpoint list; index 0 is the already-rendered initial endpoint.
    candidates: Vec<String>,
    next: usize,
    started_once: bool,
    current: String,
}

/// Routing preset applied to re-rendered WARP-family configs on endpoint
/// rotation (Engine::new already applied it to the initial config; without this
/// a rotated endpoint would silently revert to the built-in global rules).
#[derive(Clone)]
pub struct WarpRouting {
    pub opts: crate::config::RenderOptions,
    pub egress: String,
    pub prefix: Vec<String>,
}

impl WarpRouting {
    pub fn apply(&self, yaml: String) -> String {
        warpconf::apply_routing_rules(&yaml, &self.opts, &self.egress, &self.prefix)
    }
}

pub struct WarpExit {
    inner: MihomoExit,
    rotation: Option<WarpRotation>,
    routing: Option<WarpRouting>,
}

impl WarpExit {
    pub fn new(spec: MihomoSpec, target: ProbeTarget) -> Self {
        let mut inner = MihomoExit::new(spec, target);
        // WARP handshakes are cold and slower than 5 s on some paths; use the
        // delay API rather than the inbound proxy path.
        inner.prefer_delay_api("WARP");
        Self {
            inner,
            rotation: None,
            routing: None,
        }
    }

    pub fn with_routing(
        mut self,
        opts: crate::config::RenderOptions,
        egress: &str,
        prefix: Vec<String>,
    ) -> Self {
        self.routing = Some(WarpRouting {
            opts,
            egress: egress.to_string(),
            prefix,
        });
        self
    }

    /// Rotate to the next candidate endpoint whenever the previous attempt
    /// failed (each switch_to attempt calls start() again).
    #[allow(clippy::too_many_arguments)]
    pub fn with_rotation(
        mut self,
        acct: WarpAccount,
        proto: WarpProto,
        family: String,
        mtu: i32,
        mixed_port: u16,
        api_port: u16,
        candidates: Vec<String>,
    ) -> Self {
        if candidates.len() > 1 {
            let current = candidates[0].clone();
            self.rotation = Some(WarpRotation {
                acct,
                proto,
                family,
                mtu,
                mixed_port,
                api_port,
                candidates,
                next: 1,
                started_once: false,
                current,
            });
        }
        self
    }
    pub fn pid(&self) -> Option<u32> {
        self.inner.pid()
    }
}

impl ExitDriver for WarpExit {
    fn kind(&self) -> ExitKind {
        ExitKind::Warp
    }
    fn available(&mut self) -> Result<(), String> {
        self.inner.available()
    }
    fn start(&mut self, deadline: Instant, log: &mut dyn FnMut(&str)) -> Result<(), String> {
        let mut rotate: Option<(String, String)> = None;
        let routing = self.routing.clone();
        if let Some(rot) = self.rotation.as_mut() {
            if !rot.started_once {
                // The first-launch scan runs in the background after the engine
                // was built: re-read the cache here so the first connect uses
                // the freshly ranked (throughput) endpoint instead of the old
                // snapshot taken at Engine::new time.
                let fresh = crate::warpreg::ranked_candidates(rot.proto, &rot.family, "");
                if !fresh.is_empty() {
                    if fresh[0] != rot.current {
                        match warpconf::render_warp_config(
                            &rot.acct,
                            rot.proto,
                            &fresh[0],
                            &rot.family,
                            rot.mtu,
                            rot.mixed_port,
                            rot.api_port,
                        ) {
                            Ok(y) => {
                                log(&format!(
                                    "warp: using ranked endpoint {} (was {})",
                                    fresh[0], rot.current
                                ));
                                rot.current = fresh[0].clone();
                                let y = match &routing {
                                    Some(rt) => rt.apply(y),
                                    None => y,
                                };
                                rotate = Some((rot.current.clone(), y));
                            }
                            Err(e) => {
                                log(&format!("warp: re-render endpoint {} failed: {e}", fresh[0]))
                            }
                        }
                    }
                    rot.candidates = fresh;
                    rot.next = 1;
                }
                rot.started_once = true;
            } else if rot.next < rot.candidates.len() {
                let ep = rot.candidates[rot.next].clone();
                match warpconf::render_warp_config(
                    &rot.acct,
                    rot.proto,
                    &ep,
                    &rot.family,
                    rot.mtu,
                    rot.mixed_port,
                    rot.api_port,
                ) {
                    Ok(y) => {
                        rot.next += 1;
                        rot.current = ep.clone();
                        let y = match &routing {
                            Some(rt) => rt.apply(y),
                            None => y,
                        };
                        rotate = Some((ep, y));
                    }
                    Err(e) => log(&format!("warp: re-render endpoint {ep} failed: {e}")),
                }
            }
        }
        if let Some((ep, y)) = rotate {
            log(&format!("warp: rotating endpoint -> {ep}"));
            self.inner.set_config_yaml(y);
        }
        self.inner.start(deadline, log)
    }
    fn stop(&mut self, log: &mut dyn FnMut(&str)) {
        self.inner.stop(log);
    }
    fn health(&mut self, deadline: Instant) -> Result<u64, String> {
        let res = self.inner.health(deadline);
        if let Ok(ms) = res
            && let Some(rot) = self.rotation.as_ref()
            && !rot.current.is_empty()
        {
            crate::warpreg::record_endpoint(rot.proto, &rot.family, &rot.current, ms);
        }
        res
    }
    fn is_running(&self) -> bool {
        self.inner.is_running()
    }
    fn tick(&mut self, log: &mut dyn FnMut(&str)) {
        self.inner.tick(log);
    }
}
