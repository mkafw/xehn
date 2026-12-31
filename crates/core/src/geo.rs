//! Geo database checks (Go `internal/core/geodata.go` + `geoDataReady`).
//!
//! `geo_data_ready` is the cheap size floor; `geo_data_valid` runs the bundled
//! mihomo in test mode (`-t`) against a probe config that references the same
//! GEOSITE/GEOIP categories the bypass preset emits — a truncated database
//! passes the floor but makes mihomo refuse the config.

use std::path::Path;
use std::process::Command;

/// Minimum size of each geo asset (512 KiB, same floor as Go).
pub const GEO_SIZE_FLOOR: u64 = 512 * 1024;

/// Probe config exercising every category the bypass preset needs.
const GEO_PROBE_CONFIG: &str = "mixed-port: 0
mode: rule
log-level: silent
ipv6: false
proxies:
  - name: PROBE
    type: socks5
    server: 127.0.0.1
    port: 9
rules:
  - GEOSITE,cn,DIRECT
  - GEOSITE,geolocation-!cn,PROBE
  - GEOIP,CN,DIRECT
  - MATCH,DIRECT
";

fn big_enough(dir: &Path, name: &str) -> bool {
    std::fs::metadata(dir.join(name))
        .map(|m| m.is_file() && m.len() >= GEO_SIZE_FLOOR)
        .unwrap_or(false)
}

/// Whether the databases mihomo needs exist and pass the size floor
/// (`geosite.dat` + `geoip.metadb`, or the legacy `geosite.dat` + `geoip.dat`).
pub fn geo_data_ready(dir: &Path) -> bool {
    if big_enough(dir, "geosite.dat") && big_enough(dir, "geoip.metadb") {
        return true;
    }
    big_enough(dir, "geosite.dat") && big_enough(dir, "geoip.dat")
}

#[cfg(not(feature = "xcore"))]
fn validate_protobuf_dat(bytes: &[u8]) -> Result<(), String> {
    let mut pos = 0usize;
    let mut entries = 0usize;
    while pos < bytes.len() {
        let mut tag = 0u64;
        let mut shift = 0u32;
        loop {
            let b = *bytes.get(pos).ok_or("truncated varint tag")?;
            pos += 1;
            tag |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift >= 64 {
                return Err("varint tag overflow".into());
            }
        }
        if tag == 0 || (tag & 0x7) != 2 {
            return Err("invalid protobuf entry wire type".into());
        }
        let mut len = 0u64;
        let mut shift = 0u32;
        loop {
            let b = *bytes.get(pos).ok_or("truncated entry length")?;
            pos += 1;
            len |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift >= 64 {
                return Err("entry length overflow".into());
            }
        }
        let len_usize = usize::try_from(len).map_err(|_| "entry length out of range")?;
        if pos.checked_add(len_usize).is_none_or(|end| end > bytes.len()) {
            return Err("truncated protobuf entry".into());
        }
        pos += len_usize;
        entries += 1;
    }
    if entries == 0 {
        return Err("empty protobuf dat".into());
    }
    Ok(())
}

/// Validate the Geo databases (`geosite.dat` + `geoip.dat` / `geoip.metadb`).
pub fn geo_data_valid(dir: &Path, mihomo_bin: &Path) -> Result<(), String> {
    if !geo_data_ready(dir) {
        return Err("geo 数据缺失或文件过小".into());
    }
    let geosite_path = dir.join("geosite.dat");
    let geosite_bytes = std::fs::read(&geosite_path)
        .map_err(|e| format!("读取 geosite.dat 失败: {e}"))?;
    #[cfg(feature = "xcore")]
    xcore::xcore::geo::validate_geosite_dat(&geosite_bytes)
        .map_err(|e| format!("geosite.dat 校验失败: {e}"))?;
    #[cfg(not(feature = "xcore"))]
    validate_protobuf_dat(&geosite_bytes)
        .map_err(|e| format!("geosite.dat 校验失败: {e}"))?;

    let geoip_dat = dir.join("geoip.dat");
    if geoip_dat.is_file() {
        let geoip_bytes = std::fs::read(&geoip_dat)
            .map_err(|e| format!("读取 geoip.dat 失败: {e}"))?;
        #[cfg(feature = "xcore")]
        xcore::xcore::geo::validate_geoip_dat(&geoip_bytes)
            .map_err(|e| format!("geoip.dat 校验失败: {e}"))?;
        #[cfg(not(feature = "xcore"))]
        validate_protobuf_dat(&geoip_bytes)
            .map_err(|e| format!("geoip.dat 校验失败: {e}"))?;
        return Ok(());
    }
    if !mihomo_bin.is_file() {
        return Err("geoip.dat 缺失且 mihomo 内核不存在".into());
    }
    let probe = std::env::temp_dir().join(format!("xehn-geo-probe-{}.yaml", std::process::id()));
    std::fs::write(&probe, GEO_PROBE_CONFIG)
        .map_err(|e| format!("write geo probe: {e}"))?;
    let mut cmd = Command::new(mihomo_bin);
    cmd.args(["-t", "-d"])
        .arg(dir)
        .arg("-f")
        .arg(&probe);
    crate::paths::hide_window(&mut cmd);
    let out = cmd.output();
    let _ = std::fs::remove_file(&probe);
    let out = out.map_err(|e| format!("run mihomo -t: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let mut msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if msg.is_empty() {
        msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
    }
    if msg.chars().count() > 500 {
        let tail: String = msg.chars().rev().take(500).collect::<Vec<_>>().into_iter().rev().collect();
        msg = tail;
    }
    Err(msg)
}

// ---------------------------------------------------------------------------
// Geo data download / periodic update (Go internal/core/geodata.go &
// geoupdate.go)
// ---------------------------------------------------------------------------

/// Assets X-Core needs for the bypass preset, in download order.
pub const GEO_ASSETS: [&str; 2] = ["geosite.dat", "geoip.dat"];

/// The published ruleset changes continuously; a 60-hour refresh matches the
/// Go client (GeoAutoCheckInterval) and only downloads when the HEAD
/// validator shows a different revision.
pub const GEO_AUTO_CHECK_INTERVAL_SECS: u64 = 60 * 3600;

const GEO_DATA_REPO: &str = "MetaCubeX/meta-rules-dat";
const GEO_DATA_RELEASE_REF: &str = "release";
const GEO_DATA_PATH: &str =
    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/";

/// CDN / proxy mirrors in Go's order: pure jsDelivr CDNs never touch
/// github.com (fastest from mainland links), then GitHub proxies, then
/// github.com as the last resort.
pub const GEO_SOURCES: [&str; 5] = [
    "jsDelivr",
    "Fastly",
    "ghproxy.net",
    "gh-proxy.com",
    "github.com",
];

pub fn geo_source_url(label: &str, asset: &str) -> String {
    match label {
        "jsDelivr" => format!(
            "https://cdn.jsdelivr.net/gh/{GEO_DATA_REPO}@{GEO_DATA_RELEASE_REF}/{asset}"
        ),
        "Fastly" => format!(
            "https://fastly.jsdelivr.net/gh/{GEO_DATA_REPO}@{GEO_DATA_RELEASE_REF}/{asset}"
        ),
        "ghproxy.net" => format!("https://ghproxy.net/{GEO_DATA_PATH}{asset}"),
        "gh-proxy.com" => format!("https://gh-proxy.com/{GEO_DATA_PATH}{asset}"),
        _ => format!("{GEO_DATA_PATH}{asset}"),
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn curl_bin() -> &'static str {
    crate::paths::curl_bin_name()
}

fn curl_base(proxy: Option<u16>, timeout_secs: u32) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "-sS".into(),
        "-L".into(),
        "--http1.1".into(),
        "-m".into(),
        timeout_secs.to_string(),
        "-A".into(),
        "xehn".into(),
    ];
    match proxy {
        Some(p) => {
            a.push("--noproxy".into());
            a.push(String::new());
            a.push("-x".into());
            a.push(format!("http://127.0.0.1:{p}"));
        }
        None => {
            // Direct mode must not inherit the system proxy (which may point at
            // our own sidecar and deadlock the download).
            a.push("--noproxy".into());
            a.push("*".into());
        }
    }
    a
}

fn run_curl(mut args: Vec<String>, timeout_secs: u64) -> Option<std::process::Output> {
    let mut cmd = std::process::Command::new(curl_bin());
    cmd.args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    crate::paths::hide_window(&mut cmd);
    let _ = &mut args;
    let _ = timeout_secs;
    cmd.output().ok()
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct GeoAutoState {
    #[serde(default)]
    pub checked_at: u64,
    #[serde(default)]
    pub mirror: String,
    #[serde(default)]
    pub etag: String,
    #[serde(default)]
    pub last_modified: String,
    #[serde(default)]
    pub sizes: std::collections::HashMap<String, i64>,
}

fn geo_state_path(dir: &Path) -> std::path::PathBuf {
    dir.join("geo-auto.json")
}

pub fn load_geo_state(dir: &Path) -> GeoAutoState {
    std::fs::read(geo_state_path(dir))
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default()
}

fn save_geo_state(dir: &Path, state: &GeoAutoState) {
    if let Ok(raw) = serde_json::to_vec_pretty(state) {
        let _ = std::fs::write(geo_state_path(dir), raw);
    }
}

/// Whether the periodic ruleset check is due (missing state => due, matching
/// Go: first launch after an upgrade checks immediately).
pub fn geo_auto_check_due(dir: &Path) -> bool {
    let st = load_geo_state(dir);
    if st.checked_at == 0 {
        return true;
    }
    now_secs().saturating_sub(st.checked_at) >= GEO_AUTO_CHECK_INTERVAL_SECS
}

fn geo_sizes(dir: &Path) -> std::collections::HashMap<String, i64> {
    let mut out = std::collections::HashMap::new();
    for a in GEO_ASSETS {
        if let Ok(meta) = std::fs::metadata(dir.join(a)) {
            out.insert(a.to_string(), meta.len() as i64);
        }
    }
    out
}

fn geo_backup(dir: &Path, asset: &str) -> Option<std::path::PathBuf> {
    let dst = dir.join(asset);
    if !dst.is_file() {
        return None;
    }
    let bak = dir.join(format!("{asset}.bak"));
    std::fs::copy(&dst, &bak).ok().map(|_| bak)
}

fn restore_geo_backups(dir: &Path) {
    for a in GEO_ASSETS {
        let dst = dir.join(a);
        let bak = dir.join(format!("{a}.bak"));
        if bak.is_file() {
            let _ = std::fs::rename(&bak, &dst);
        }
    }
}

fn drop_geo_backups(dir: &Path) {
    for a in GEO_ASSETS {
        let _ = std::fs::remove_file(dir.join(format!("{a}.bak")));
    }
}

/// Download one asset through curl into `<dst>.part`, then rename it into
/// place. Rejects HTTP errors, short bodies (< size floor) and truncated
/// transfers; the set-level `mihomo -t` validation is the final backstop.
fn curl_fetch_asset(
    proxy: Option<u16>,
    url: &str,
    dst: &Path,
    timeout_secs: u32,
) -> Result<u64, String> {
    let part = std::path::PathBuf::from(format!("{}.part", dst.display()));
    let _ = std::fs::remove_file(&part);
    let mut args = curl_base(proxy, timeout_secs);
    args.extend([
        "--fail".into(),
        "-o".into(),
        part.to_string_lossy().into_owned(),
        "-w".into(),
        "%{http_code} %{size_download}".into(),
        url.to_string(),
    ]);
    let out = run_curl(args, timeout_secs as u64).ok_or_else(|| "无法启动 curl".to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    let parts: Vec<&str> = text.split_whitespace().collect();
    if !out.status.success() || parts.len() < 2 {
        let _ = std::fs::remove_file(&part);
        return Err(format!("下载失败（curl {}）", out.status.code().unwrap_or(-1)));
    }
    let code = parts[0];
    let bytes: u64 = parts[1].parse().unwrap_or(0);
    if code != "200" {
        let _ = std::fs::remove_file(&part);
        return Err(format!("HTTP {code}"));
    }
    if bytes < GEO_SIZE_FLOOR {
        let _ = std::fs::remove_file(&part);
        return Err(format!("下载内容异常（只有 {bytes} 字节）"));
    }
    std::fs::rename(&part, dst).map_err(|e| {
        let _ = std::fs::remove_file(&part);
        format!("rename: {e}")
    })?;
    Ok(bytes)
}

/// Fetch both geo databases through `proxy` (None = direct), trying every
/// CDN/GitHub mirror in order. Existing working files are backed up and
/// restored if the downloaded set fails `mihomo -t` validation. Returns
/// whether files were replaced.
pub fn download_geo_data(
    dir: &Path,
    mihomo_bin: &Path,
    proxy: Option<u16>,
    force: bool,
    log: &mut dyn FnMut(&str),
) -> Result<bool, String> {
    if !force && geo_data_valid(dir, mihomo_bin).is_ok() {
        return Ok(false);
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("创建内核目录失败: {e}"))?;
    let old_sizes = geo_sizes(dir);
    let mut backed = false;
    for a in GEO_ASSETS {
        if geo_backup(dir, a).is_some() {
            backed = true;
        }
    }
    let mut last_err = String::new();
    for label in GEO_SOURCES {
        let mut ok = true;
        for a in GEO_ASSETS {
            log(&format!("下载 {a}（{label}）…"));
            let url = geo_source_url(label, a);
            let dst = dir.join(a);
            match curl_fetch_asset(proxy, &url, &dst, 120) {
                Ok(n) => log(&format!(
                    "{} 完成（{:.1} MB，{label}）",
                    a,
                    n as f64 / 1048576.0
                )),
                Err(e) => {
                    log(&format!("{a} 下载失败（{label}）: {e}"));
                    last_err = format!("{a} 经 {label}: {e}");
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            if backed {
                restore_geo_backups(dir);
            }
            continue;
        }
        if let Err(e) = geo_data_valid(dir, mihomo_bin) {
            log(&format!("{label} 提供的数据无法被内核解析: {e}"));
            last_err = format!("{label} 校验失败: {e}");
            if backed {
                restore_geo_backups(dir);
            }
            continue;
        }
        drop_geo_backups(dir);
        let state = GeoAutoState {
            checked_at: now_secs(),
            mirror: label.to_string(),
            etag: String::new(),
            last_modified: String::new(),
            sizes: geo_sizes(dir),
        };
        save_geo_state(dir, &state);
        let _ = old_sizes;
        return Ok(true);
    }
    if backed {
        restore_geo_backups(dir);
    }
    Err(format!("规则数据下载失败：所有下载源都不可达（最后一次错误: {last_err}）"))
}

/// HEAD one URL and return (etag, last-modified, content-length).
fn geo_head(proxy: Option<u16>, url: &str) -> Option<(String, String, i64)> {
    let mut args = curl_base(proxy, 25);
    args.insert(0, "-I".into());
    args.push(url.to_string());
    let out = run_curl(args, 25)?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (mut etag, mut lm, mut size) = (String::new(), String::new(), 0i64);
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim().to_string();
        match k.as_str() {
            "etag" => etag = v,
            "last-modified" => lm = v,
            "content-length" => size = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    Some((etag, lm, size))
}

/// Periodic entry point (Go EnsureGeoDataFreshVia): checks the published
/// revision with HEAD and only downloads when it differs from the installed
/// one. `changed` tells the caller a refreshed ruleset needs a reconnect.
pub fn ensure_geo_fresh(
    dir: &Path,
    mihomo_bin: &Path,
    proxy: Option<u16>,
    forced: bool,
    log: &mut dyn FnMut(&str),
) -> Result<bool, String> {
    if forced {
        return download_geo_data(dir, mihomo_bin, proxy, true, log);
    }
    if !geo_data_ready(dir) {
        return download_geo_data(dir, mihomo_bin, proxy, false, log);
    }
    if !geo_auto_check_due(dir) {
        return Ok(false);
    }
    let state = load_geo_state(dir);
    let mut order: Vec<&str> = GEO_SOURCES.to_vec();
    if !state.mirror.is_empty()
        && let Some(pos) = order.iter().position(|l| *l == state.mirror)
    {
        let m = order.remove(pos);
        order.insert(0, m);
    }
    for label in order {
        let url = geo_source_url(label, "geosite.dat");
        let Some((etag, lm, size)) = geo_head(proxy, &url) else {
            continue;
        };
        let same_mirror = state.mirror == label;
        let size_same = size > 0 && state.sizes.get("geosite.dat").copied() == Some(size);
        let etag_same = !etag.is_empty() && state.etag == etag;
        let same = same_mirror && (etag_same || size_same);
        if same {
            let mut st = state.clone();
            st.checked_at = now_secs();
            save_geo_state(dir, &st);
            log("规则数据检查：已是最新");
            return Ok(false);
        }
        log("规则数据检查：发现新版本，开始下载…");
        let changed = download_geo_data(dir, mihomo_bin, proxy, true, log)?;
        let mut st = load_geo_state(dir);
        if let Some((e2, l2, _)) = geo_head(proxy, &url) {
            st.etag = e2;
            st.last_modified = l2;
        } else {
            st.etag = etag;
            st.last_modified = lm;
        }
        save_geo_state(dir, &st);
        return Ok(changed);
    }
    Err("规则数据检查失败：所有下载源都不可达".into())
}

/// Download and unpack the Linux/Windows `mihomo` binary (`v1.19.33`) into `dir`
/// when it is missing. Mirrors Go `internal/core/download.go`.
pub fn ensure_mihomo_present(
    dir: &Path,
    proxy: Option<u16>,
    log: &mut dyn FnMut(&str),
) -> Result<std::path::PathBuf, String> {
    let bin = dir.join(crate::paths::mihomo_bin_name());
    if bin.is_file() {
        return Ok(bin);
    }
    if cfg!(windows) {
        return Err(format!("Windows 请使用发行包内置的 {}", bin.display()));
    }
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "amd64",
    };
    let ver = "v1.19.33";
    let asset = format!("mihomo-linux-{arch}-{ver}.gz");
    let raw_url = format!("https://github.com/MetaCubeX/mihomo/releases/download/{ver}/{asset}");
    std::fs::create_dir_all(dir).map_err(|e| format!("创建内核目录失败: {e}"))?;

    let mut last_err = String::from("下载失败");
    for mirror in ["ghfast.top", "gh-proxy.com", ""] {
        let url = if mirror.is_empty() {
            raw_url.clone()
        } else {
            format!("https://{mirror}/{raw_url}")
        };
        log(&format!("下载 mihomo {ver} ({arch}) -> {url}"));
        let mut args = curl_base(proxy, 120);
        args.push(url);
        let Some(out) = run_curl(args, 120) else {
            last_err = "执行 curl 失败".into();
            continue;
        };
        if !out.status.success() || out.stdout.len() < 1024 * 1024 {
            last_err = format!("{} 下载响应异常 ({} bytes)", if mirror.is_empty() { "github" } else { mirror }, out.stdout.len());
            continue;
        }
        use std::io::Read;
        let mut gz = flate2::read::GzDecoder::new(&out.stdout[..]);
        let mut decoded = Vec::new();
        if let Err(e) = gz.read_to_end(&mut decoded) {
            last_err = format!("解压 gz 失败: {e}");
            continue;
        }
        let tmp = dir.join(format!("{}.tmp", crate::paths::mihomo_bin_name()));
        std::fs::write(&tmp, &decoded).map_err(|e| format!("写入内核失败: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755));
        }
        std::fs::rename(&tmp, &bin).map_err(|e| format!("安装内核失败: {e}"))?;
        log(&format!("mihomo 已就绪: {}", bin.display()));
        return Ok(bin);
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore]
    fn live_download_and_validate() {
        let dir = std::env::temp_dir().join(format!("xehn-geo-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = std::path::Path::new(r"D://work//xhwarp//warp-client//core//mihomo.exe");
        if !bin.is_file() {
            eprintln!("skip: mihomo not found");
            return;
        }
        let proxy: Option<u16> = std::env::var("XEHN_GEO_TEST_PROXY")
            .ok()
            .and_then(|s| s.parse().ok());
        let mut logf = |m: &str| eprintln!("geo-test: {m}");
        let changed = download_geo_data(&dir, bin, proxy, false, &mut logf).expect("download");
        assert!(changed);
        assert!(geo_data_valid(&dir, bin).is_ok());
        assert!(geo_data_ready(&dir));
        let state = load_geo_state(&dir);
        assert!(!state.mirror.is_empty());
        // Fresh state: ensure_geo_fresh must be a no-op passing the 60h gate.
        let changed2 = ensure_geo_fresh(&dir, bin, proxy, false, &mut logf).expect("fresh check");
        assert!(!changed2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn size_floor_accepts_pair_and_legacy_geoip() {
        let dir = std::env::temp_dir().join(format!("xehnext-geo-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let big = vec![0u8; GEO_SIZE_FLOOR as usize];
        assert!(!geo_data_ready(&dir));
        std::fs::write(dir.join("geosite.dat"), &big).unwrap();
        assert!(!geo_data_ready(&dir)); // geoip missing
        std::fs::write(dir.join("geoip.dat"), &big).unwrap();
        assert!(geo_data_ready(&dir)); // legacy pair
        std::fs::write(dir.join("geoip.dat"), b"small").unwrap();
        assert!(!geo_data_ready(&dir)); // too small
        std::fs::write(dir.join("geoip.metadb"), &big).unwrap();
        assert!(geo_data_ready(&dir)); // metadb pair
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn geo_data_valid_validates_dat_without_mihomo() {
        fn varint(out: &mut Vec<u8>, mut v: u64) {
            while v >= 0x80 {
                out.push((v as u8 & 0x7f) | 0x80);
                v >>= 7;
            }
            out.push(v as u8);
        }
        fn pb_bytes(out: &mut Vec<u8>, num: u32, data: &[u8]) {
            varint(out, ((num as u64) << 3) | 2);
            varint(out, data.len() as u64);
            out.extend_from_slice(data);
        }
        fn pb_varint(out: &mut Vec<u8>, num: u32, v: u64) {
            varint(out, (num as u64) << 3);
            varint(out, v);
        }

        let dir = std::env::temp_dir().join(format!("xehnext-geo-valid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let missing_bin = dir.join("no-mihomo.exe");

        // Zero-filled >= 512 KiB files pass size floor but must fail validation.
        let zeros = vec![0u8; GEO_SIZE_FLOOR as usize];
        std::fs::write(dir.join("geosite.dat"), &zeros).unwrap();
        std::fs::write(dir.join("geoip.dat"), &zeros).unwrap();
        assert!(geo_data_ready(&dir));
        assert!(geo_data_valid(&dir, &missing_bin).is_err());

        // Minimal valid protobuf payloads padded with valid repeated entries to >= 512 KiB.
        let mut c1 = Vec::new();
        pb_bytes(&mut c1, 1, &[1, 2, 3, 0]);
        pb_varint(&mut c1, 2, 24);
        let mut geoip_entry = Vec::new();
        pb_bytes(&mut geoip_entry, 1, b"CN");
        pb_bytes(&mut geoip_entry, 2, &c1);
        let mut geoip = Vec::new();
        while geoip.len() < GEO_SIZE_FLOOR as usize {
            pb_bytes(&mut geoip, 1, &geoip_entry);
        }

        let mut d_cn = Vec::new();
        pb_varint(&mut d_cn, 1, 2);
        pb_bytes(&mut d_cn, 2, b"baidu.com");
        let mut gs_cn = Vec::new();
        pb_bytes(&mut gs_cn, 1, b"cn");
        pb_bytes(&mut gs_cn, 2, &d_cn);
        let mut d_nc = Vec::new();
        pb_varint(&mut d_nc, 1, 2);
        pb_bytes(&mut d_nc, 2, b"google.com");
        let mut gs_nc = Vec::new();
        pb_bytes(&mut gs_nc, 1, b"geolocation-!cn");
        pb_bytes(&mut gs_nc, 2, &d_nc);
        let mut geosite = Vec::new();
        pb_bytes(&mut geosite, 1, &gs_nc);
        while geosite.len() < GEO_SIZE_FLOOR as usize {
            pb_bytes(&mut geosite, 1, &gs_cn);
        }

        std::fs::write(dir.join("geoip.dat"), &geoip).unwrap();
        std::fs::write(dir.join("geosite.dat"), &geosite).unwrap();
        assert!(geo_data_valid(&dir, &missing_bin).is_ok());

        // Truncate geoip.dat by 1 byte -> must fail without invoking mihomo.
        std::fs::write(dir.join("geoip.dat"), &geoip[..geoip.len() - 1]).unwrap();
        assert!(geo_data_valid(&dir, &missing_bin).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
