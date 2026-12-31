//! IPC contract between the shell and its sidecars.
//!
//! Transport: a Windows named pipe (or Unix domain socket on Unix) with a
//! token handshake followed by length-prefixed JSON-RPC 2.0 frames.
//!
//! * The endpoint name is derived from the shell/helper role; no TCP port is
//!   ever opened for control.
//! * The shared token is handed to the child through its environment
//!   (`XEHN_RPC_TOKEN`), never on the command line, so it does not show up in
//!   the process list. The first frame from the client is a [`Hello`] carrying
//!   the token; the server answers [`Welcome`] and closes the connection when
//!   the token or protocol version does not match.
//! * Every frame is `u32` little-endian length + UTF-8 JSON body, capped at
//!   [`MAX_FRAME`].

use std::io;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Wire protocol version exchanged in the handshake.
pub const PROTOCOL_VERSION: u32 = 1;
/// Named-pipe / socket path of the shell's control endpoint.
#[cfg(windows)]
pub const PIPE_NAME: &str = r"\\.\pipe\xehn-next-shell";
/// Unix domain socket name of the shell's control endpoint.
#[cfg(unix)]
pub const PIPE_NAME: &str = "xehn-next-shell";
/// Environment variable carrying the handshake token into a child process.
pub const TOKEN_ENV: &str = "XEHN_RPC_TOKEN";
/// Largest accepted frame body (4 MiB).
pub const MAX_FRAME: usize = 4 * 1024 * 1024;

/// Pipe / socket name for an ephemeral helper role (`tag` keeps test helpers apart).
pub fn helper_pipe_name(tag: &str) -> String {
    #[cfg(windows)]
    {
        format!(r"\\.\pipe\xehn-next-helper-{tag}")
    }
    #[cfg(unix)]
    {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join(format!("xehn-next-helper-{tag}.sock"))
            .to_string_lossy()
            .into_owned()
    }
}

/// First frame sent by a client: proves knowledge of the token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub token: String,
    pub version: u32,
    #[serde(default)]
    pub role: String,
}

/// Server's answer to [`Hello`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Welcome {
    pub ok: bool,
    pub version: u32,
    pub server_pid: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// JSON-RPC 2.0 request (a notification when `id` is `None`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl RpcRequest {
    pub fn new(id: Option<u64>, method: &str, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            method: method.into(),
            params,
        }
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    pub fn method_not_found(method: &str) -> Self {
        Self::new(-32601, format!("method not found: {method}"))
    }
    pub fn invalid_params(msg: impl Into<String>) -> Self {
        Self::new(-32602, msg)
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(-32603, msg)
    }
}

/// JSON-RPC 2.0 response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    pub fn ok(id: Option<u64>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: Some(result),
            error: None,
        }
    }
    pub fn err(id: Option<u64>, error: RpcError) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(error),
        }
    }
    pub fn into_result(self) -> Result<Value, RpcError> {
        if let Some(err) = self.error {
            Err(err)
        } else {
            Ok(self.result.unwrap_or(Value::Null))
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ,
        GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, PeekNamedPipe, WaitNamedPipeW,
    };

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// A connected pipe endpoint (client or server side).
    pub struct PipeConnection {
        handle: HANDLE,
    }

    // SAFETY: the handle is a kernel object usable from any thread; the methods
    // take `&mut self`, so no concurrent access happens without external locking.
    unsafe impl Send for PipeConnection {}

    impl PipeConnection {
        /// Read exactly one length-prefixed frame, waiting at most `timeout`.
        pub fn read_frame(&mut self, timeout: Duration) -> io::Result<Vec<u8>> {
            let deadline = Instant::now() + timeout;
            let mut len_buf = [0u8; 4];
            read_exact_deadline(self.handle, &mut len_buf, deadline)?;
            let len = u32::from_le_bytes(len_buf) as usize;
            if len > MAX_FRAME {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("frame too large: {len}"),
                ));
            }
            let mut body = vec![0u8; len];
            read_exact_deadline(self.handle, &mut body, deadline)?;
            Ok(body)
        }

        /// Write one length-prefixed frame.
        pub fn write_frame(&mut self, payload: &[u8]) -> io::Result<()> {
            if payload.len() > MAX_FRAME {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large"));
            }
            write_all(self.handle, &(payload.len() as u32).to_le_bytes())?;
            write_all(self.handle, payload)
        }

        /// Serialize `value` as JSON and write it as one frame.
        pub fn write_json<T: Serialize>(&mut self, value: &T) -> io::Result<()> {
            let bytes = serde_json::to_vec(value)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.write_frame(&bytes)
        }

        /// Read one frame and parse it as JSON.
        pub fn read_json<T: for<'de> Deserialize<'de>>(
            &mut self,
            timeout: Duration,
        ) -> io::Result<T> {
            let frame = self.read_frame(timeout)?;
            serde_json::from_slice(&frame)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        }
    }

    impl std::fmt::Debug for PipeConnection {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "PipeConnection({:?})", self.handle)
        }
    }

    impl Drop for PipeConnection {
        fn drop(&mut self) {
            // SAFETY: `self.handle` is a valid pipe handle owned only by this value.
            unsafe { CloseHandle(self.handle) };
        }
    }

    fn read_exact_deadline(handle: HANDLE, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
        let mut filled = 0usize;
        while filled < buf.len() {
            let mut avail: u32 = 0;
            // SAFETY: `handle` is a valid pipe handle; null buffer/size queries byte count.
            let ok = unsafe {
                PeekNamedPipe(
                    handle,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut avail,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: GetLastError has no preconditions and is read immediately.
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
                }
                return Err(io::Error::last_os_error());
            }
            if avail == 0 {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "pipe read timed out"));
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            let want = (buf.len() - filled).min(avail as usize);
            let mut got: u32 = 0;
            // SAFETY: `buf[filled..]` is writable for `want` bytes.
            let ok = unsafe {
                ReadFile(
                    handle,
                    buf[filled..].as_mut_ptr(),
                    want as u32,
                    &mut got,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: GetLastError has no preconditions and is read immediately.
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
                }
                return Err(io::Error::last_os_error());
            }
            if got == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
            }
            filled += got as usize;
        }
        Ok(())
    }

    fn write_all(handle: HANDLE, buf: &[u8]) -> io::Result<()> {
        let mut sent = 0usize;
        while sent < buf.len() {
            let mut wrote: u32 = 0;
            // SAFETY: `buf[sent..]` is readable for the given length.
            let ok = unsafe {
                WriteFile(
                    handle,
                    buf[sent..].as_ptr(),
                    (buf.len() - sent) as u32,
                    &mut wrote,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if wrote == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "pipe write failed"));
            }
            sent += wrote as usize;
        }
        Ok(())
    }

    /// Named-pipe server accepting one connection per [`accept`](Self::accept) call.
    pub struct PipeServer {
        name: Vec<u16>,
    }

    impl PipeServer {
        pub fn new(name: &str) -> Self {
            Self { name: wide(name) }
        }

        /// Create a pipe instance, wait for a client, and complete the token handshake.
        pub fn accept(&self, expected_token: &str) -> io::Result<PipeConnection> {
            // SAFETY: `self.name` is a NUL-terminated UTF-16 string.
            let handle = unsafe {
                CreateNamedPipeW(
                    self.name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    65536,
                    65536,
                    0,
                    std::ptr::null(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `handle` is a freshly created pipe instance in listening state.
            let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
            if connected == 0 {
                // SAFETY: GetLastError has no preconditions and is read immediately.
                let err = unsafe { GetLastError() };
                if err != ERROR_PIPE_CONNECTED {
                    // SAFETY: close the failed instance.
                    unsafe { CloseHandle(handle) };
                    return Err(io::Error::from_raw_os_error(err as i32));
                }
            }
            let mut conn = PipeConnection { handle };
            super::validate_server_handshake(&mut conn, expected_token)?;
            Ok(conn)
        }
    }

    /// Open the client end of an existing named pipe, retrying until `timeout`.
    pub fn connect_pipe(name: &str, timeout: Duration) -> io::Result<PipeConnection> {
        let wide_name = wide(name);
        let deadline = Instant::now() + timeout;
        loop {
            // SAFETY: `wide_name` is NUL-terminated.
            let h = unsafe {
                CreateFileW(
                    wide_name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                return Ok(PipeConnection { handle: h });
            }
            // SAFETY: GetLastError has no preconditions and is read immediately.
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_BUSY {
                // SAFETY: `wide_name` is valid; 200 ms is a valid wait slice.
                unsafe { WaitNamedPipeW(wide_name.as_ptr(), 200) };
            } else if Instant::now() >= deadline {
                return Err(io::Error::from_raw_os_error(err as i32));
            } else {
                std::thread::sleep(Duration::from_millis(25));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("pipe connect timed out: {name}"),
                ));
            }
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    fn socket_path(name: &str) -> PathBuf {
        let trimmed = name.trim();
        if let Some(stem) = trimmed.strip_prefix(r"\\.\pipe\") {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            return base.join(format!("{stem}.sock"));
        }
        let p = PathBuf::from(trimmed);
        if p.is_absolute() {
            p
        } else {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            base.join(format!("{trimmed}.sock"))
        }
    }

    /// A connected Unix domain socket endpoint (client or server side).
    pub struct PipeConnection {
        stream: UnixStream,
    }

    impl PipeConnection {
        /// Read exactly one length-prefixed frame, waiting at most `timeout`.
        pub fn read_frame(&mut self, timeout: Duration) -> io::Result<Vec<u8>> {
            let deadline = Instant::now() + timeout;
            let mut len_buf = [0u8; 4];
            read_exact_deadline(&mut self.stream, &mut len_buf, deadline)?;
            let len = u32::from_le_bytes(len_buf) as usize;
            if len > MAX_FRAME {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("frame too large: {len}"),
                ));
            }
            let mut body = vec![0u8; len];
            read_exact_deadline(&mut self.stream, &mut body, deadline)?;
            Ok(body)
        }

        /// Write one length-prefixed frame.
        pub fn write_frame(&mut self, payload: &[u8]) -> io::Result<()> {
            if payload.len() > MAX_FRAME {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large"));
            }
            self.stream
                .write_all(&(payload.len() as u32).to_le_bytes())?;
            self.stream.write_all(payload)?;
            self.stream.flush()
        }

        /// Serialize `value` as JSON and write it as one frame.
        pub fn write_json<T: Serialize>(&mut self, value: &T) -> io::Result<()> {
            let bytes = serde_json::to_vec(value)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.write_frame(&bytes)
        }

        /// Read one frame and parse it as JSON.
        pub fn read_json<T: for<'de> Deserialize<'de>>(
            &mut self,
            timeout: Duration,
        ) -> io::Result<T> {
            let frame = self.read_frame(timeout)?;
            serde_json::from_slice(&frame)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        }
    }

    impl std::fmt::Debug for PipeConnection {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "PipeConnection(unix)")
        }
    }

    fn read_exact_deadline(
        stream: &mut UnixStream,
        buf: &mut [u8],
        deadline: Instant,
    ) -> io::Result<()> {
        let mut filled = 0usize;
        while filled < buf.len() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "pipe read timed out"));
            }
            stream.set_read_timeout(Some(remaining))?;
            match stream.read(&mut buf[filled..]) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed")),
                Ok(n) => filled += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "pipe read timed out"));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Unix socket server accepting one connection per [`accept`](Self::accept) call.
    pub struct PipeServer {
        path: PathBuf,
    }

    impl PipeServer {
        pub fn new(name: &str) -> Self {
            Self {
                path: socket_path(name),
            }
        }

        /// Bind the socket, wait for one client, and validate the token handshake.
        pub fn accept(&self, expected_token: &str) -> io::Result<PipeConnection> {
            if let Some(parent) = self.path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::remove_file(&self.path);
            let listener = UnixListener::bind(&self.path)?;
            let (stream, _) = listener.accept()?;
            let _ = std::fs::remove_file(&self.path);
            let mut conn = PipeConnection { stream };
            super::validate_server_handshake(&mut conn, expected_token)?;
            Ok(conn)
        }
    }

    impl Drop for PipeServer {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// Connect to a listening Unix socket, retrying until `timeout`.
    pub fn connect_pipe(name: &str, timeout: Duration) -> io::Result<PipeConnection> {
        let path = socket_path(name);
        let deadline = Instant::now() + timeout;
        loop {
            match UnixStream::connect(&path) {
                Ok(stream) => return Ok(PipeConnection { stream }),
                Err(e) => {
                    if Instant::now() >= deadline {
                        return Err(e);
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }
}

pub use platform::{PipeConnection, PipeServer, connect_pipe};

fn validate_server_handshake(
    conn: &mut PipeConnection,
    expected_token: &str,
) -> io::Result<()> {
    let hello: Hello = conn.read_json(Duration::from_secs(10))?;
    let token_ok = constant_time_eq(hello.token.as_bytes(), expected_token.as_bytes());
    let version_ok = hello.version == PROTOCOL_VERSION;
    let welcome = Welcome {
        ok: token_ok && version_ok,
        version: PROTOCOL_VERSION,
        server_pid: std::process::id(),
        error: if !token_ok {
            "invalid token".into()
        } else if !version_ok {
            format!("protocol version mismatch: {}", hello.version)
        } else {
            String::new()
        },
    };
    let _ = conn.write_json(&welcome);
    if !welcome.ok {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            welcome.error,
        ));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Client side of the pipe: connects, performs the handshake and issues
/// JSON-RPC calls.
pub struct PipeClient {
    conn: PipeConnection,
    next_id: u64,
    pub server_pid: u32,
}

/// Client-side handshake: send [`Hello`], read [`Welcome`]; returns the
/// server's pid.
pub fn client_handshake(
    conn: &mut PipeConnection,
    token: &str,
    role: &str,
) -> io::Result<u32> {
    conn.write_json(&Hello {
        token: token.into(),
        version: PROTOCOL_VERSION,
        role: role.into(),
    })?;
    let welcome: Welcome = conn.read_json(Duration::from_secs(5))?;
    if !welcome.ok {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("handshake rejected: {}", welcome.error),
        ));
    }
    Ok(welcome.server_pid)
}

impl PipeClient {
    /// Connect to `name` (retrying until `timeout`) and present `token`.
    pub fn connect(name: &str, token: &str, role: &str, timeout: Duration) -> io::Result<Self> {
        let mut conn = connect_pipe(name, timeout)?;
        let server_pid = client_handshake(&mut conn, token, role)?;
        Ok(Self {
            conn,
            next_id: 1,
            server_pid,
        })
    }

    /// Wrap an already-connected, already-handshaken pipe.
    pub fn from_connection(conn: PipeConnection, server_pid: u32) -> Self {
        Self {
            conn,
            next_id: 1,
            server_pid,
        }
    }

    /// Send a JSON-RPC request and return its result (an error response is
    /// mapped to [`io::Error`] carrying the remote message).
    pub fn invoke(&mut self, method: &str, params: Value, timeout: Duration) -> io::Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let req = RpcRequest::new(Some(id), method, params);
        self.conn.write_json(&req)?;
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "rpc timed out"));
            }
            let resp: RpcResponse = self.conn.read_json(remaining)?;
            if resp.id == Some(id) {
                return resp
                    .into_result()
                    .map_err(|e| io::Error::other(format!("{} ({})", e.message, e.code)));
            }
        }
    }

    /// Send a notification (no response expected).
    pub fn notify(&mut self, method: &str, params: Value) -> io::Result<()> {
        self.conn.write_json(&RpcRequest::new(None, method, params))
    }
}

/// Serve JSON-RPC requests on `conn` until the peer closes the pipe or answers
/// `shutdown`. `handler` maps `(method, params)` to a result or [`RpcError`];
/// `shutdown` is handled here (reply, then return).
pub fn serve(
    conn: &mut PipeConnection,
    handler: &mut dyn FnMut(&str, Value) -> Result<Value, RpcError>,
) -> io::Result<()> {
    loop {
        let frame = match conn.read_frame(Duration::from_secs(24 * 3600)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let req: RpcRequest = match serde_json::from_slice(&frame) {
            Ok(r) => r,
            Err(e) => {
                let resp =
                    RpcResponse::err(None, RpcError::new(-32700, format!("parse error: {e}")));
                let _ = conn.write_json(&resp);
                continue;
            }
        };
        let mut shutdown = false;
        let resp = if req.method == "shutdown" {
            shutdown = true;
            RpcResponse::ok(req.id, serde_json::json!({ "bye": true }))
        } else {
            match handler(&req.method, req.params) {
                Ok(v) => RpcResponse::ok(req.id, v),
                Err(e) => RpcResponse::err(req.id, e),
            }
        };
        if req.id.is_some() {
            conn.write_json(&resp)?;
        }
        if shutdown {
            return Ok(());
        }
    }
}
