//! Linux process supervision primitives for sidecars.

use std::fs::OpenOptions;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Description of a hidden child process to spawn.
pub struct SpawnSpec<'a> {
    pub program: &'a Path,
    pub args: &'a [String],
    pub cwd: Option<&'a Path>,
    pub env: &'a [(String, String)],
    /// File the child's stdout and stderr are appended to (`None` = discard).
    pub log_path: Option<&'a Path>,
}

/// A spawned child together with the process group that owns it.
pub struct Spawned {
    pub child: Child,
    pub job: Job,
    pub pid: u32,
}

/// Unix process-group owner: terminates the child's session/process group on drop.
pub struct Job {
    pgid: Mutex<Option<i32>>,
}

impl Job {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            pgid: Mutex::new(None),
        })
    }

    pub fn assign(&self, child: &Child) -> io::Result<()> {
        if let Ok(mut g) = self.pgid.lock() {
            *g = Some(child.id() as i32);
        }
        Ok(())
    }

    pub fn terminate(&self, _exit_code: u32) -> io::Result<()> {
        let pgid = self.pgid.lock().ok().and_then(|mut g| g.take());
        if let Some(pgid) = pgid
            && pgid > 1
        {
            // SAFETY: `pgid` is a child session leader pid; negative pid signals the process group.
            let rc = unsafe { libc::kill(-pgid, libc::SIGTERM) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ESRCH) {
                    return Err(err);
                }
            }
            std::thread::sleep(Duration::from_millis(80));
            // SAFETY: best-effort SIGKILL to ensure no process in the group survives.
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
        }
        Ok(())
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        let _ = self.terminate(1);
    }
}

pub fn spawn_hidden(spec: &SpawnSpec<'_>) -> io::Result<Spawned> {
    let mut cmd = Command::new(spec.program);
    cmd.args(spec.args);
    if let Some(cwd) = spec.cwd {
        cmd.current_dir(cwd);
    }
    for (key, value) in spec.env {
        cmd.env(key, value);
    }
    cmd.stdin(Stdio::null());
    if let Some(log_path) = spec.log_path {
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)?;
        let err_file = file.try_clone()?;
        cmd.stdout(Stdio::from(file));
        cmd.stderr(Stdio::from(err_file));
    } else {
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::null());
    }
    // SAFETY: `libc::setsid` is async-signal-safe and runs between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    let job = Job::new()?;
    job.assign(&child)?;
    let pid = child.id();
    Ok(Spawned { child, job, pid })
}

pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: signal 0 checks existence without delivering a signal.
    let rc = unsafe { libc::kill(pid as i32, 0) };
    if rc != 0 {
        return false;
    }
    // A zombie child still answers kill(0); treat state 'Z' as exited.
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        && let Some(pos) = stat.rfind(')')
    {
        let state = stat[pos + 1..].trim_start().chars().next();
        if matches!(state, Some('Z' | 'X')) {
            return false;
        }
    }
    true
}

pub fn kill_pid(pid: u32) -> io::Result<()> {
    if pid <= 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pid"));
    }
    // SAFETY: `pid > 1` validated above.
    let rc = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        return Err(err);
    }
    for _ in 0..5 {
        if !pid_alive(pid) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    // SAFETY: escalate to SIGKILL if process ignored SIGTERM.
    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    Ok(())
}

pub fn list_processes() -> io::Result<Vec<(u32, String)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else { continue };
        let Ok(pid) = pid_str.parse::<u32>() else { continue };
        if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
            out.push((pid, comm.trim().to_string()));
        }
    }
    Ok(out)
}

pub fn spawn_detached(program: &Path, args: &[String]) -> io::Result<u32> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    // SAFETY: `libc::setsid` is async-signal-safe and detaches the watchdog session.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    Ok(child.id())
}

pub fn wait_for_pid_exit(pid: u32) -> bool {
    while pid_alive(pid) {
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

pub fn is_elevated() -> bool {
    // SAFETY: `geteuid()` is always safe to call and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

pub fn wait_tun_ready(name: &str, timeout: Duration) -> Result<(), String> {
    if name.is_empty() {
        return Err("invalid adapter name".into());
    }
    let deadline = Instant::now() + timeout;
    let sysfs = Path::new("/sys/class/net").join(name);
    while Instant::now() < deadline {
        if sysfs.exists() {
            if let Ok(out) = Command::new("ip").args(["route", "show", "default"]).output()
                && out.status.success()
            {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if stdout.lines().any(|l| l.contains(&format!("dev {name}"))) {
                    return Ok(());
                }
            }
            if let Ok(state) = std::fs::read_to_string(sysfs.join("operstate"))
                && state.trim().eq_ignore_ascii_case("up")
            {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(format!("TUN 适配器 {name} 在超时内未就绪"))
}

/// Pid of every process whose comm matches `name` (case-insensitive),
/// excluding `exclude_pid`.
pub fn find_pids_by_name(name: &str, exclude_pid: u32) -> Vec<u32> {
    let mut pids = Vec::new();
    if let Ok(list) = list_processes() {
        for (pid, exe) in list {
            if pid != exclude_pid && exe.eq_ignore_ascii_case(name) {
                pids.push(pid);
            }
        }
    }
    pids
}

/// Terminate stray processes by name.
pub fn kill_stale_by_name(name: &str, exclude_pid: u32) -> usize {
    let mut killed = 0;
    for pid in find_pids_by_name(name, exclude_pid) {
        if kill_pid(pid).is_ok() {
            killed += 1;
        }
    }
    killed
}

/// Wait until `127.0.0.1:port` can be bound or `timeout` expires.
pub fn wait_port_free(port: u16, timeout: Duration) -> bool {
    use std::net::{SocketAddr, TcpListener};
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let started = Instant::now();
    loop {
        if TcpListener::bind(addr).is_ok() {
            return true;
        }
        if started.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether `127.0.0.1:port` currently accepts connections.
pub fn port_accepts(port: u16) -> bool {
    use std::net::{SocketAddr, TcpStream};
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

/// Wait until something accepts on `127.0.0.1:port` or timeout expires.
pub fn wait_port_open(port: u16, timeout: Duration) -> bool {
    let started = Instant::now();
    loop {
        if port_accepts(port) {
            return true;
        }
        if started.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn pid_alive_and_kill_roundtrip() {
        let program = PathBuf::from("sleep");
        let args = vec!["30".to_string()];
        let spec = SpawnSpec {
            program: &program,
            args: &args,
            cwd: None,
            env: &[],
            log_path: None,
        };
        let mut sp = spawn_hidden(&spec).expect("spawn");
        let pid = sp.pid;
        assert!(pid_alive(pid));
        kill_pid(pid).unwrap();
        let _ = sp.child.wait();
        std::thread::sleep(Duration::from_millis(100));
        assert!(!pid_alive(pid));
        let _ = sp.job;
    }
}
