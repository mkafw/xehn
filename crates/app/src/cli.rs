//! Linux/cross-platform CLI subcommands for XEHN (WARP, scanner, Route64,
//! VPN Gate, core provisioning, and headless proxy mode).
//!
//! When invoked with no CLI subcommand (and not `rpc-helper` / `watchdog`),
//! returns `None` so `main()` launches the Slint GUI.

use std::path::PathBuf;
use std::time::Duration;

use xehnext_core::outbound::RetryPolicy;
use xehnext_core::route64::{Route64Profile, Route64RenderOpts};
use xehnext_core::scanner;
use xehnext_core::warpconf::{self, WarpProto};
use xehnext_core::{Engine, EngineConfig, geo, paths, usque, vpngate, warpreg};

pub fn maybe_run_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let first = args.first()?.as_str();
    match first {
        "-h" | "--help" | "help" => {
            print_help();
            Some(0)
        }
        "version" | "--version" | "-V" => {
            println!("xehn v{} ({}/{})", xehnext_core::APP_VERSION, std::env::consts::OS, std::env::consts::ARCH);
            Some(0)
        }
        "register" => Some(cmd_register()),
        "scan" => Some(cmd_scan(&args[1..])),
        "find-junk" => Some(cmd_find_junk(&args[1..])),
        "find-sni" => Some(cmd_find_sni()),
        "route64" => Some(cmd_route64(&args[1..])),
        "vpngate" => Some(cmd_vpngate(&args[1..])),
        "provision" => Some(cmd_provision()),
        "status" => Some(cmd_status()),
        "socks" | "connect" => Some(cmd_connect(&args[1..])),
        _ => None,
    }
}

fn print_help() {
    println!(
        "xehn v{} - Linux Rust WARP / Route64 / VPN Gate / Slint 客户端

用法:
  xehn                     启动 Slint 桌面界面
  xehn register            注册或查看本地 WARP + MASQUE 设备账号
  xehn scan [选项]         扫描并测速优选 WARP 端点 (--proto wg|awg|masque|masque_h2|gool --family v4|v6|both)
  xehn find-junk [选项]    搜索最佳 AmneziaWG junk 参数 (--attempts N)
  xehn find-sni            探测最佳 MASQUE SNI
  xehn route64 <子命令>    Route64 (manager.route64.org) IPv6 WireGuard 隧道管理:
      import <conf> [--prefix <cidr>] [--dns64] [--host <ddns>]
      status
      lane <index>
      ddns --host <h> --user <u> --key <k> [--ip <ip>]
      render [--chain-warp] [--lane <n>] [--out <yaml>]
  xehn vpngate [选项]      拉取并分类 VPN Gate 节点 (--region <CC> --top N)
  xehn provision           自动下载 Linux mihomo 内核与 Geo 分流库
  xehn connect [选项]      无界面命令行启动代理 (--port 7890 --proto wg|awg|masque)
  xehn socks [选项]        同 connect
  xehn status              查看本机账号、内核、Route64 与端口状态
  xehn version             打印版本",
        xehnext_core::APP_VERSION
    );
}

fn flag_val<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == key)
        .map(|w| w[1].as_str())
}

fn has_flag(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}

fn core_mihomo_bin() -> Option<PathBuf> {
    paths::core_dir()
        .map(|d| d.join(paths::mihomo_bin_name()))
        .filter(|p| p.is_file())
}

fn cmd_register() -> i32 {
    match warpreg::ensure_account(&mut |m| println!("[register] {m}")) {
        Ok((path, acct)) => {
            println!("账号文件: {}", path.display());
            println!("设备 ID:  {}", acct.id);
            println!("IPv4:     {}", acct.ipv4);
            println!("IPv6:     {}", acct.ipv6);
            println!(
                "MASQUE:   {}",
                if acct.masque.is_some() { "已注册" } else { "未注册" }
            );
            0
        }
        Err(e) => {
            eprintln!("注册失败: {e}");
            1
        }
    }
}

fn cmd_scan(args: &[String]) -> i32 {
    let proto = WarpProto::parse(flag_val(args, "--proto").unwrap_or("wg"));
    let family = flag_val(args, "--family").unwrap_or("v4");
    let (_, acct) = match warpreg::ensure_account(&mut |m| println!("[warp] {m}")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("获取 WARP 账号失败: {e}");
            return 1;
        }
    };
    if let Some(bin) = core_mihomo_bin() {
        let work = paths::work_dir();
        let found = warpreg::scan_endpoints(
            &acct,
            proto,
            family,
            1280,
            &bin,
            &work,
            &mut |m| println!("{m}"),
        );
        println!("扫描完成：共发现 {} 个可用端点", found.len());
        for (ep, ms) in found.iter().take(5) {
            println!("  {ep:<24} {ms} ms");
        }
        return if !found.is_empty() { 0 } else { 1 };
    }
    // Pure-Rust fallback when mihomo is not provisioned yet.
    println!("未检测到 mihomo 内核（可运行 `xehn provision` 自动下载），启用纯 Rust 预探测…");
    let cands = warpconf::scan_candidates(proto, family, 42);
    let mut ok = 0usize;
    for ep in cands {
        let res = if proto.is_masque() {
            scanner::probe_tcp_sni(&ep, warpconf::MASQUE_SNI, Duration::from_secs(2))
        } else {
            scanner::probe_udp_socket(&ep, &[1, 0, 0, 0], Duration::from_millis(800))
        };
        match res {
            Ok(ms) => {
                ok += 1;
                println!("  OK  {ep:<24} {ms} ms");
            }
            Err(e) => println!("  --  {ep:<24} ({e})"),
        }
    }
    println!("纯 Rust 预探测完成：{ok} 个响应");
    0
}

fn cmd_find_junk(args: &[String]) -> i32 {
    let attempts = flag_val(args, "--attempts")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(5);
    let (_, acct) = match warpreg::ensure_account(&mut |m| println!("[warp] {m}")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("获取账号失败: {e}");
            return 1;
        }
    };
    let bin = core_mihomo_bin();
    let work = paths::work_dir();
    let (best, ok, total) = scanner::find_best_junk(
        &acct,
        "v4",
        attempts,
        bin.as_deref(),
        &work,
        &mut |m| println!("{m}"),
    );
    println!(
        "\n最佳 AWG 参数 ({ok}/{total} 可用): jc={} jmin={} jmax={} s1={} s2={} h1={} h2={} h3={} h4={}",
        best.jc, best.jmin, best.jmax, best.s1, best.s2, best.h1, best.h2, best.h3, best.h4
    );
    0
}

fn cmd_find_sni() -> i32 {
    let bin = core_mihomo_bin();
    let acct = warpreg::ensure_account(&mut |_| {}).ok().map(|(_, a)| a);
    let work = paths::work_dir();
    let ranked = scanner::find_best_sni(
        bin.as_deref(),
        &work,
        acct.as_ref(),
        &mut |m| println!("{m}"),
    );
    if let Some((sni, ok, total, ms)) = ranked.first() {
        println!("\n推荐 SNI: {sni} ({ok}/{total} 可达, 最快 {ms} ms)");
    }
    0
}

fn cmd_route64(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("缺少 route64 子命令 (import | status | lane | ddns | render)");
        return 2;
    };
    let rest = &args[1..];
    match sub {
        "import" => {
            let Some(conf_path) = rest.first() else {
                eprintln!("用法: xehn route64 import <wireguard.conf> [--prefix <cidr>] [--dns64] [--host <ddns>]");
                return 2;
            };
            let raw = match std::fs::read_to_string(conf_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("读取 {conf_path} 失败: {e}");
                    return 1;
                }
            };
            let mut prof = match Route64Profile::parse_wg_conf(&raw) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("解析失败: {e}");
                    return 1;
                }
            };
            if let Some(p) = flag_val(rest, "--prefix") {
                prof.routed_prefix = p.to_string();
            }
            if has_flag(rest, "--dns64") {
                prof.dns64 = true;
            }
            if let Some(h) = flag_val(rest, "--host") {
                prof.dyndns_host = h.to_string();
            }
            match xehnext_core::route64::save_profile(&prof) {
                Ok(saved) => {
                    println!("已保存 Route64 配置 -> {}", saved.display());
                    println!("Endpoint: {}:{}", prof.endpoint_host, prof.endpoint_port);
                    println!("IPv6:     {}", prof.address_v6);
                    if !prof.routed_prefix.is_empty() {
                        println!("前缀:     {}", prof.routed_prefix);
                    }
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "status" => match xehnext_core::route64::load_profile() {
            Ok(p) => {
                println!("Route64 配置文件: {}", xehnext_core::route64::profile_path().display());
                println!("Endpoint: {}:{} (MTU {}, Keepalive {}s)", p.endpoint_host, p.endpoint_port, p.mtu, p.keepalive);
                println!("隧道 IPv6: {}", p.address_v6);
                println!("路由前缀: {}", if p.routed_prefix.is_empty() { "(未配置)" } else { &p.routed_prefix });
                println!("DNS64:    {}", p.dns64);
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        "lane" => {
            let idx = rest
                .first()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(1);
            match xehnext_core::route64::load_profile() {
                Ok(p) => match p.derive_lane_ip(idx) {
                    Some(ip) => {
                        println!("{ip}");
                        0
                    }
                    None => {
                        eprintln!("无法从前缀派生 lane IPv6");
                        1
                    }
                },
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "ddns" => {
            let Ok(prof) = xehnext_core::route64::load_profile() else {
                // Allow standalone ddns call even without saved profile.
                let host = flag_val(rest, "--host").unwrap_or("");
                let user = flag_val(rest, "--user").unwrap_or("");
                let key = flag_val(rest, "--key").unwrap_or("");
                let ip = flag_val(rest, "--ip");
                return match xehnext_core::route64::update_dyndns(host, user, key, ip) {
                    Ok(resp) => {
                        println!("DynDNS 更新结果: {resp}");
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            };
            let host = flag_val(rest, "--host").unwrap_or(&prof.dyndns_host);
            let user = flag_val(rest, "--user").unwrap_or("");
            let key = flag_val(rest, "--key").unwrap_or("");
            let ip = flag_val(rest, "--ip");
            match xehnext_core::route64::update_dyndns(host, user, key, ip) {
                Ok(resp) => {
                    println!("DynDNS 更新结果: {resp}");
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "render" => {
            let prof = match xehnext_core::route64::load_profile() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            let lane = flag_val(rest, "--lane").and_then(|s| s.parse::<u64>().ok());
            let chain_warp = if has_flag(rest, "--chain-warp") {
                match warpreg::ensure_account(&mut |m| eprintln!("[warp] {m}")) {
                    Ok((_, acct)) => Some((acct, WarpProto::Wg, String::new())),
                    Err(e) => {
                        eprintln!("加载 WARP 账号失败: {e}");
                        return 1;
                    }
                }
            } else {
                None
            };
            let opts = Route64RenderOpts {
                mixed_port: 7890,
                api_port: 9090,
                lane,
                chain_warp,
                routing: None,
            };
            match xehnext_core::route64::render_mihomo_config(&prof, &opts) {
                Ok(yaml) => {
                    if let Some(out) = flag_val(rest, "--out") {
                        if let Err(e) = std::fs::write(out, &yaml) {
                            eprintln!("写入 {out} 失败: {e}");
                            return 1;
                        }
                        println!("已导出配置 -> {out}");
                    } else {
                        println!("{yaml}");
                    }
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        _ => {
            eprintln!("未知 route64 子命令: {sub}");
            2
        }
    }
}

fn cmd_vpngate(args: &[String]) -> i32 {
    let region = flag_val(args, "--region").unwrap_or("");
    let top = flag_val(args, "--top")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(15);
    match vpngate::fetch_nodes(None) {
        Ok(mut nodes) => {
            if !region.is_empty() {
                nodes.retain(|n| n.country_short.eq_ignore_ascii_case(region));
            }
            println!("拉取到 {} 个 VPN Gate 节点（展示前 {} 个）:", nodes.len(), top.min(nodes.len()));
            for n in nodes.iter().take(top) {
                println!(
                    "  {:<22} {:<4} {:<6} {:<10} score={}",
                    n.id(),
                    n.country_short,
                    n.proto,
                    n.class_tag(false),
                    n.score
                );
            }
            0
        }
        Err(e) => {
            eprintln!("拉取 VPN Gate 失败: {e}");
            1
        }
    }
}

fn cmd_provision() -> i32 {
    let dir = paths::core_dir().unwrap_or_else(|| xehnext_core::data_dir().join("core"));
    let mut log = |m: &str| println!("[provision] {m}");
    match geo::ensure_mihomo_present(&dir, None, &mut log) {
        Ok(bin) => {
            if let Err(e) = geo::ensure_geo_fresh(&dir, &bin, None, false, &mut log) {
                eprintln!("Geo 规则拉取告警: {e}");
            }
            0
        }
        Err(e) => {
            eprintln!("下载 mihomo 失败: {e}");
            1
        }
    }
}

fn cmd_status() -> i32 {
    println!("XEHN v{} ({}/{})", xehnext_core::APP_VERSION, std::env::consts::OS, std::env::consts::ARCH);
    println!("数据目录: {}", xehnext_core::data_dir().display());
    println!(
        "WARP 账号: {}",
        warpconf::find_account()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "未注册 (运行 `xehn register`)".into())
    );
    println!(
        "mihomo 内核: {}",
        core_mihomo_bin()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "未安装 (运行 `xehn provision`)".into())
    );
    println!(
        "usque-engine: {}",
        usque::resolve_usque_engine(paths::core_dir().as_deref())
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "未检测到".into())
    );
    println!(
        "Route64 配置: {}",
        xehnext_core::route64::load_profile()
            .map(|p| format!("{} ({}:{})", p.address_v6, p.endpoint_host, p.endpoint_port))
            .unwrap_or_else(|_| "未导入".into())
    );
    0
}

fn cmd_connect(args: &[String]) -> i32 {
    let port = flag_val(args, "--port")
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(7890);
    let proto = WarpProto::parse(flag_val(args, "--proto").unwrap_or("wg"));
    let core_dir = paths::core_dir().unwrap_or_else(|| xehnext_core::data_dir().join("core"));
    if !core_dir.join(paths::mihomo_bin_name()).is_file() {
        eprintln!("缺少 mihomo 内核，请先运行 `xehn provision` 下载，或放入 {}", core_dir.display());
        return 1;
    }
    let cfg = EngineConfig {
        mixed_port: port,
        api_port: port.saturating_add(1200),
        core_dir: Some(core_dir),
        work_dir: paths::work_dir(),
        warp_mode: true,
        warp_proto: proto,
        retry: RetryPolicy::default(),
        ..EngineConfig::default()
    };
    let mut engine = Engine::new(cfg);
    match engine.connect(&mut |m| println!("[connect] {m}")) {
        Ok(rep) => {
            println!("已连接！本地 SOCKS5/HTTP 混合代理: 127.0.0.1:{port} (延迟 {} ms)", rep.latency_ms);
            println!("按 Ctrl+C 停止并清理…");
            loop {
                std::thread::sleep(Duration::from_secs(5));
            }
        }
        Err(e) => {
            eprintln!("连接失败: {e}");
            1
        }
    }
}
