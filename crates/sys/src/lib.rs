//! OS shell integration: single instance, window activation,
//! AppUserModelID, process memory, local time and process supervision
//! (hidden spawn, job/process-tree ownership, stale-process sweep, port waits).

pub mod autostart;
pub mod clipboard;
pub mod dnsguard;
pub mod proc;
pub mod proxy;
pub mod tun;

/// Process memory snapshot in MiB.
#[derive(Clone, Copy)]
pub struct MemoryStats {
    /// Resident working set.
    pub working_set_mb: f64,
    /// Private committed bytes (heap, stacks, private mappings).
    pub private_mb: f64,
}

#[cfg(windows)]
mod platform {
    use super::MemoryStats;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, SYSTEMTIME,
    };
    use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CreateMutexW, GetCurrentProcess,
    };
    use windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, IsIconic, SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindow,
    };

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Result of trying to become the single running instance.
    pub enum SingleInstance {
        /// We own the mutex; keep the guard alive for the whole process lifetime.
        Owner(InstanceGuard),
        /// Another instance already owns the mutex.
        AlreadyRunning,
    }

    /// Owns the single-instance mutex handle; dropping it releases the name.
    pub struct InstanceGuard {
        handle: HANDLE,
    }

    impl Drop for InstanceGuard {
        fn drop(&mut self) {
            // SAFETY: handle was returned by CreateMutexW and is still owned here.
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }

    /// Create-or-open a named mutex.
    pub fn acquire_single_instance(name: &str) -> std::io::Result<SingleInstance> {
        let name = wide(name);
        // SAFETY: `name` is a NUL-terminated UTF-16 buffer that outlives the call.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: GetLastError has no preconditions and is read immediately after the call.
        let last = unsafe { GetLastError() };
        if last == ERROR_ALREADY_EXISTS {
            // SAFETY: we hold a handle to the existing mutex; close our duplicate.
            unsafe {
                CloseHandle(handle);
            }
            Ok(SingleInstance::AlreadyRunning)
        } else {
            Ok(SingleInstance::Owner(InstanceGuard { handle }))
        }
    }

    /// Restore and foreground a top-level window by exact title.
    pub fn activate_window(title: &str) -> bool {
        let title = wide(title);
        // SAFETY: `title` is a NUL-terminated UTF-16 buffer.
        let hwnd: HWND = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
        if hwnd.is_null() {
            return false;
        }
        // SAFETY: `hwnd` is a live top-level window handle returned by FindWindowW.
        unsafe {
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            } else {
                ShowWindow(hwnd, SW_SHOW);
            }
            SetForegroundWindow(hwnd);
        }
        true
    }

    /// Set the process-wide AppUserModelID.
    pub fn set_app_user_model_id(id: &str) -> bool {
        let id = wide(id);
        // SAFETY: `id` is a NUL-terminated UTF-16 buffer that outlives the call.
        unsafe { SetCurrentProcessExplicitAppUserModelID(id.as_ptr()) == 0 }
    }

    /// Snapshot the current process's memory counters.
    pub fn memory_stats() -> Option<MemoryStats> {
        // SAFETY: all-zero is a valid bit pattern for PROCESS_MEMORY_COUNTERS.
        let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        // SAFETY: GetCurrentProcess returns a valid pseudo handle.
        let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
        if ok == 0 {
            None
        } else {
            const MIB: f64 = 1024.0 * 1024.0;
            Some(MemoryStats {
                working_set_mb: counters.WorkingSetSize as f64 / MIB,
                private_mb: counters.PagefileUsage as f64 / MIB,
            })
        }
    }

    /// Local wall-clock time formatted as `YYYY-MM-DD HH:MM:SS.mmm`.
    pub fn local_timestamp() -> String {
        // SAFETY: GetLocalTime fills the provided SYSTEMTIME and cannot fail.
        let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
        // SAFETY: `st` is a valid writable SYSTEMTIME.
        unsafe {
            GetLocalTime(&mut st);
        }
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds
        )
    }

    /// Open an `https://` URL in the user's default browser.
    pub fn open_url(url: &str) -> std::io::Result<()> {
        let u = super::validate_https_url(url)?;
        Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", u])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
        Ok(())
    }
}

#[cfg(unix)]
mod platform {
    use super::MemoryStats;
    use std::fs::{File, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Result of trying to become the single running instance.
    pub enum SingleInstance {
        /// We hold the advisory lock; keep the guard alive for the whole process lifetime.
        Owner(InstanceGuard),
        /// Another instance already holds the lock.
        AlreadyRunning,
    }

    /// Owns the single-instance lock file; dropping it closes the fd and releases the lock.
    pub struct InstanceGuard {
        _file: File,
    }

    /// Acquire a per-user advisory file lock.
    pub fn acquire_single_instance(name: &str) -> std::io::Result<SingleInstance> {
        let sanitized: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let _ = std::fs::create_dir_all(&base);
        let path = base.join(format!("{sanitized}.lock"));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        // SAFETY: `file.as_raw_fd()` is a live open file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            Ok(SingleInstance::Owner(InstanceGuard { _file: file }))
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                Ok(SingleInstance::AlreadyRunning)
            } else {
                Err(err)
            }
        }
    }

    /// No-op window activation on Unix (compositors manage focus policy).
    pub fn activate_window(_title: &str) -> bool {
        false
    }

    /// No-op AppUserModelID on Unix.
    pub fn set_app_user_model_id(_id: &str) -> bool {
        true
    }

    /// Read resident and shared/private RSS from `/proc/self/statm`.
    pub fn memory_stats() -> Option<MemoryStats> {
        let raw = std::fs::read_to_string("/proc/self/statm").ok()?;
        let mut parts = raw.split_whitespace();
        let _size_pages: f64 = parts.next()?.parse().ok()?;
        let rss_pages: f64 = parts.next()?.parse().ok()?;
        let shared_pages: f64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
        // SAFETY: sysconf(_SC_PAGESIZE) is thread-safe and has no pointer args.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_bytes = if page_size > 0 { page_size as f64 } else { 4096.0 };
        const MIB: f64 = 1024.0 * 1024.0;
        let working_set_mb = rss_pages * page_bytes / MIB;
        let private_mb = (rss_pages - shared_pages).max(0.0) * page_bytes / MIB;
        Some(MemoryStats {
            working_set_mb,
            private_mb,
        })
    }

    /// Local wall-clock time formatted as `YYYY-MM-DD HH:MM:SS.mmm`.
    pub fn local_timestamp() -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let secs = now.as_secs() as libc::time_t;
        let millis = now.subsec_millis();
        // SAFETY: all-zero `tm` is valid and overwritten by `localtime_r`.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        // SAFETY: `secs` and `tm` are valid pointers on the stack.
        let res = unsafe { libc::localtime_r(&secs, &mut tm) };
        if res.is_null() {
            return format!("1970-01-01 00:00:00.{millis:03}");
        }
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec,
            millis
        )
    }

    /// Open an `https://` URL via `xdg-open`.
    pub fn open_url(url: &str) -> std::io::Result<()> {
        let u = super::validate_https_url(url)?;
        Command::new("xdg-open")
            .arg(u)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }
}

fn validate_https_url(url: &str) -> std::io::Result<&str> {
    let u = url.trim();
    if !u.starts_with("https://") || u.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "only clean https:// URLs are allowed",
        ));
    }
    Ok(u)
}

pub use platform::{
    InstanceGuard, SingleInstance, acquire_single_instance, activate_window, local_timestamp,
    memory_stats, open_url, set_app_user_model_id,
};
