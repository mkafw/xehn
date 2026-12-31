//! Process supervision primitives for sidecars.
//!
//! * [`Job`] — owns a sidecar process tree (Windows Job Object with
//!   `KILL_ON_JOB_CLOSE`, or Unix process group / session killed on drop).
//! * [`spawn_hidden`] — spawn a child without flashing a console window, with
//!   optional log redirection, attached to a fresh [`Job`].
//! * [`list_processes`] / [`kill_stale_by_name`] — snapshot-based stale sidecar
//!   sweep (the Rust counterpart of Go's `KillStaleCores`).

use std::io;
use std::path::Path;

/// Description of a hidden console child to spawn.
pub struct SpawnSpec<'a> {
    pub program: &'a Path,
    pub args: &'a [String],
    pub cwd: Option<&'a Path>,
    pub env: &'a [(String, String)],
    /// File the child's stdout and stderr are appended to (`None` = discard).
    pub log_path: Option<&'a Path>,
}

/// A spawned child together with the job that owns it.
pub struct Spawned {
    pub child: std::process::Child,
    pub job: Job,
    pub pid: u32,
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, DETACHED_PROCESS, GetCurrentProcess, INFINITE, OpenProcess,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, TerminateProcess,
        WaitForSingleObject,
    };

    const WAIT_TIMEOUT: u32 = 0x102;

    /// A Windows job object owning a sidecar process tree.
    pub struct Job {
        handle: HANDLE,
    }

    // SAFETY: a job object handle is a kernel handle that may be used from any thread.
    unsafe impl Send for Job {}
    // SAFETY: see above.
    unsafe impl Sync for Job {}

    impl Job {
        pub fn new() -> io::Result<Self> {
            // SAFETY: null attributes/name is a valid request for an anonymous job.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: all-zero is a valid bit pattern for this plain-old-data struct.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `info` is initialized and its size is passed exactly.
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                // SAFETY: `handle` was created above and is not used afterwards.
                unsafe { CloseHandle(handle) };
                return Err(err);
            }
            Ok(Self { handle })
        }

        pub fn assign(&self, child: &Child) -> io::Result<()> {
            // SAFETY: both handles are valid.
            let ok =
                unsafe { AssignProcessToJobObject(self.handle, child.as_raw_handle() as HANDLE) };
            if ok == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
            // SAFETY: `self.handle` is a valid job handle owned by `self`.
            let ok = unsafe { TerminateJobObject(self.handle, exit_code) };
            if ok == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: `self.handle` was created by CreateJobObjectW and is closed once.
            unsafe { CloseHandle(self.handle) };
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
        cmd.creation_flags(CREATE_NO_WINDOW);
        let child = cmd.spawn()?;
        let job = Job::new()?;
        job.assign(&child)?;
        let pid = child.id();
        Ok(Spawned { child, job, pid })
    }

    fn open_process(pid: u32, access: u32) -> io::Result<HANDLE> {
        // SAFETY: OpenProcess with an explicit pid and access mask.
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(handle)
        }
    }

    pub fn pid_alive(pid: u32) -> bool {
        match open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) {
            Ok(handle) => {
                // SAFETY: `handle` is a valid process handle.
                let wait = unsafe { WaitForSingleObject(handle, 0) };
                // SAFETY: closing our own handle once.
                unsafe { CloseHandle(handle) };
                wait == WAIT_TIMEOUT
            }
            Err(_) => false,
        }
    }

    pub fn kill_pid(pid: u32) -> io::Result<()> {
        let handle = open_process(pid, PROCESS_TERMINATE)?;
        // SAFETY: `handle` has PROCESS_TERMINATE access.
        let ok = unsafe { TerminateProcess(handle, 1) };
        let err = if ok == 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        // SAFETY: closing our own handle once.
        unsafe { CloseHandle(handle) };
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn list_processes() -> io::Result<Vec<(u32, String)>> {
        // SAFETY: TH32CS_SNAPPROCESS with pid 0 snapshots all processes.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: all-zero is a valid initial value for PROCESSENTRY32W.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut out = Vec::new();
        // SAFETY: `snap` and `entry` are valid.
        let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
        while ok != 0 {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
            out.push((entry.th32ProcessID, name));
            // SAFETY: advancing snapshot iterator.
            ok = unsafe { Process32NextW(snap, &mut entry) };
        }
        // SAFETY: closing snapshot handle once.
        unsafe { CloseHandle(snap) };
        Ok(out)
    }

    pub fn spawn_detached(program: &Path, args: &[String]) -> io::Result<u32> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::null());
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
        let child = cmd.spawn()?;
        Ok(child.id())
    }

    pub fn wait_for_pid_exit(pid: u32) -> bool {
        let Ok(handle) = open_process(pid, SYNCHRONIZE) else {
            return true;
        };
        // SAFETY: `handle` is valid with SYNCHRONIZE access.
        let wait = unsafe { WaitForSingleObject(handle, INFINITE) };
        // SAFETY: closing our own handle once.
        unsafe { CloseHandle(handle) };
        wait == 0
    }

    pub fn is_elevated() -> bool {
        use windows_sys::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows_sys::Win32::System::Threading::OpenProcessToken;
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo handle.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len: u32 = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        // SAFETY: `elevation` is writable for `len` bytes.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&raw mut elevation).cast(),
                len,
                &mut len,
            )
        };
        // SAFETY: closing token handle once.
        unsafe { CloseHandle(token) };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    pub fn wait_tun_ready(name: &str, timeout: std::time::Duration) -> Result<(), String> {
        if name.is_empty() || name.contains('\'') {
            return Err("invalid adapter name".into());
        }
        let script = format!(
            "$ErrorActionPreference='SilentlyContinue'; $end=(Get-Date).AddMilliseconds({}); \
             do {{ $a=Get-NetAdapter -Name '{name}' -ErrorAction SilentlyContinue; \
             if ($a -and $a.Status -eq 'Up') {{ \
               $r=Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object {{ $_.InterfaceAlias -eq '{name}' }}; \
               if ($r) {{ exit 0 }} }}; \
             Start-Sleep -Milliseconds 250 }} while ((Get-Date) -lt $end); exit 1",
            timeout.as_millis()
        );
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
        cmd.creation_flags(CREATE_NO_WINDOW);
        let out = cmd.output().map_err(|e| format!("wait tun: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("TUN 适配器 {name} 在超时内未就绪"))
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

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
}

pub use platform::{
    Job, is_elevated, kill_pid, list_processes, pid_alive, spawn_detached, spawn_hidden,
    wait_for_pid_exit, wait_tun_ready,
};

/// Pid of every process whose exe name matches `name` (case-insensitive),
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

/// Terminate stray processes by image name (Go: `KillStaleCores`). Returns how
/// many kills succeeded.
pub fn kill_stale_by_name(name: &str, exclude_pid: u32) -> usize {
    let mut killed = 0;
    for pid in find_pids_by_name(name, exclude_pid) {
        if kill_pid(pid).is_ok() {
            killed += 1;
        }
    }
    killed
}

/// Wait until no process answers on `127.0.0.1:port` (i.e. the port can be
/// bound) or `timeout` expires. Returns `true` when the port is free.
pub fn wait_port_free(port: u16, timeout: std::time::Duration) -> bool {
    use std::net::{SocketAddr, TcpListener};
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let started = std::time::Instant::now();
    loop {
        if TcpListener::bind(addr).is_ok() {
            return true;
        }
        if started.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Whether `127.0.0.1:port` currently accepts connections.
pub fn port_accepts(port: u16) -> bool {
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

/// Wait until something accepts on `127.0.0.1:port` or timeout expires.
pub fn wait_port_open(port: u16, timeout: std::time::Duration) -> bool {
    let started = std::time::Instant::now();
    loop {
        if port_accepts(port) {
            return true;
        }
        if started.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn pid_alive_and_kill_roundtrip() {
        #[cfg(windows)]
        let (program, args) = (
            PathBuf::from(
                std::env::var("COMSPEC").unwrap_or_else(|_| r"C:/Windows/System32/cmd.exe".into()),
            ),
            vec!["/c".to_string(), "ping -n 30 127.0.0.1 >nul".to_string()],
        );
        #[cfg(unix)]
        let (program, args) = (PathBuf::from("sleep"), vec!["30".to_string()]);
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
