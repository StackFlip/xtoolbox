//! Local line-delimited JSON RPC daemon over `STATE/rpc.sock` (`xtoolbox serve`).
//!
//! Exposes `xtoolbox-core` status, `doctor`, runtime discovery, distro
//! `pkexec` / `PolicyKit` engine install planning, and Apple artifact listing over
//! a `0600` per-user UNIX domain socket for future GUI consumers with zero logic
//! duplicated from the CLI.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::apple_store::list_artifacts;
use crate::atomic::ensure_dir;
use crate::config::ToolboxConfig;
use crate::doctor::{DoctorContext, run_doctor};
use crate::manifest::{Channel, ComponentId};
use crate::paths::ToolboxPaths;
use crate::store::{ComponentStore, ComponentStoreReport};
use crate::xsim::{
    ContainerEngine, detect_host_distro, discover_ios_runtimes, install_plan_for_distro,
};
use crate::{CoreError, PRODUCT_NAME, TOOLBOX_VERSION};

/// Line-delimited JSON RPC wire protocol version.
pub const RPC_PROTOCOL_VERSION: u32 = 1;

/// Maximum accepted single-line JSON request size (64 KiB).
pub const RPC_REQUEST_BYTES_MAX: usize = 65_536;

/// Incoming JSON RPC request frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcRequest {
    /// Protocol version (optional; defaults to [`RPC_PROTOCOL_VERSION`]).
    #[serde(default)]
    pub protocol: Option<u32>,
    /// Caller request identifier echoed in [`RpcResponse`].
    #[serde(default)]
    pub id: serde_json::Value,
    /// Method name (`ping`, `status`, `doctor`, `runtimes.list`, `engine.plan`, `apple.list`, `shutdown`).
    pub method: String,
    /// Reserved method parameters object.
    #[serde(default)]
    pub params: serde_json::Value,
}

/// Structured RPC error payload returned inside [`RpcResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    /// Machine-readable error code (`invalid_request`, `method_not_found`, `internal_error`).
    pub code: String,
    /// Human-readable error message.
    pub message: String,
}

/// Outgoing JSON RPC response frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcResponse {
    /// Wire protocol version.
    pub protocol: u32,
    /// Echoed caller request identifier.
    pub id: serde_json::Value,
    /// `true` when the request succeeded.
    pub ok: bool,
    /// Result JSON payload when `ok == true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// Error payload when `ok == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

/// Runtime options controlling [`serve_unix_socket`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServeOptions {
    /// Explicit socket path override (defaults to [`ToolboxPaths::rpc_socket_path`]).
    pub socket_path: Option<PathBuf>,
    /// Optional request cap after which the server exits cleanly.
    pub max_requests: Option<u64>,
}

/// Summary report emitted when `xtoolbox serve` shuts down.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServeReport {
    /// UNIX domain socket path served.
    pub socket_path: PathBuf,
    /// Total valid/invalid RPC request lines handled.
    pub requests_served: u64,
    /// `true` if a `shutdown` RPC triggered exit.
    pub shutdown_requested: bool,
}

#[derive(Debug, Serialize)]
struct RpcStatusResult {
    version: &'static str,
    channel: Channel,
    bare_shims: bool,
    container_engine: Option<ContainerEngine>,
    data_dir: PathBuf,
    state_dir: PathBuf,
    components: Vec<ComponentStoreReport>,
}

/// Dispatches one JSON RPC request line against `paths` and returns `(response, should_shutdown)`.
#[must_use]
pub fn dispatch_rpc_request(paths: &ToolboxPaths, raw_line: &str) -> (RpcResponse, bool) {
    let req: RpcRequest = match serde_json::from_str(raw_line) {
        Ok(parsed) => parsed,
        Err(err) => {
            return (
                err_response(
                    serde_json::Value::Null,
                    "invalid_request",
                    format!("malformed JSON request: {err}"),
                ),
                false,
            );
        }
    };
    if let Some(proto) = req.protocol
        && proto != RPC_PROTOCOL_VERSION
    {
        return (
            err_response(
                req.id,
                "invalid_request",
                format!(
                    "unsupported RPC protocol version {proto} (expected {RPC_PROTOCOL_VERSION})"
                ),
            ),
            false,
        );
    }
    dispatch_method(paths, req.id, req.method.as_str())
}

fn dispatch_method(
    paths: &ToolboxPaths,
    id: serde_json::Value,
    method: &str,
) -> (RpcResponse, bool) {
    match method {
        "ping" => (
            ok_response(
                id,
                serde_json::json!({
                    "pong": true,
                    "protocol": RPC_PROTOCOL_VERSION,
                    "product": PRODUCT_NAME,
                    "version": TOOLBOX_VERSION,
                }),
            ),
            false,
        ),
        "shutdown" => (
            ok_response(id, serde_json::json!({ "shutting_down": true })),
            true,
        ),
        "status" => match build_rpc_status(paths).and_then(to_json_value) {
            Ok(val) => (ok_response(id, val), false),
            Err(err) => (err_response(id, "internal_error", err.to_string()), false),
        },
        "doctor" => {
            let report = run_doctor(&DoctorContext::from_process(paths.clone()));
            match to_json_value(report) {
                Ok(val) => (ok_response(id, val), false),
                Err(err) => (err_response(id, "internal_error", err.to_string()), false),
            }
        }
        "runtimes.list" => match discover_ios_runtimes(paths).and_then(to_json_value) {
            Ok(val) => (ok_response(id, val), false),
            Err(err) => (err_response(id, "internal_error", err.to_string()), false),
        },
        "engine.plan" => {
            let plan = install_plan_for_distro(detect_host_distro());
            match to_json_value(plan) {
                Ok(val) => (ok_response(id, val), false),
                Err(err) => (err_response(id, "internal_error", err.to_string()), false),
            }
        }
        "apple.list" => match list_artifacts(paths).and_then(to_json_value) {
            Ok(val) => (ok_response(id, val), false),
            Err(err) => (err_response(id, "internal_error", err.to_string()), false),
        },
        other => (
            err_response(
                id,
                "method_not_found",
                format!("unknown RPC method '{other}'"),
            ),
            false,
        ),
    }
}

fn build_rpc_status(paths: &ToolboxPaths) -> Result<RpcStatusResult, CoreError> {
    let config = ToolboxConfig::load(paths)?;
    let store = ComponentStore::new(paths);
    let mut components = Vec::with_capacity(4);
    for id in [
        ComponentId::Xtoolbox,
        ComponentId::Xtool,
        ComponentId::Swift,
        ComponentId::Xsim,
    ] {
        components.push(store.report(id)?);
    }
    Ok(RpcStatusResult {
        version: TOOLBOX_VERSION,
        channel: config.effective_channel(TOOLBOX_VERSION),
        bare_shims: config.bare_shims,
        container_engine: config.container_engine,
        data_dir: paths.data_dir().to_path_buf(),
        state_dir: paths.state_dir().to_path_buf(),
        components,
    })
}

fn to_json_value(val: impl Serialize) -> Result<serde_json::Value, CoreError> {
    serde_json::to_value(val).map_err(|err| CoreError::Json {
        context: "encode RPC result",
        message: err.to_string(),
    })
}

fn ok_response(id: serde_json::Value, result: serde_json::Value) -> RpcResponse {
    RpcResponse {
        protocol: RPC_PROTOCOL_VERSION,
        id,
        ok: true,
        result: Some(result),
        error: None,
    }
}

fn err_response(id: serde_json::Value, code: &str, message: String) -> RpcResponse {
    RpcResponse {
        protocol: RPC_PROTOCOL_VERSION,
        id,
        ok: false,
        result: None,
        error: Some(RpcError {
            code: code.to_owned(),
            message,
        }),
    }
}

/// Runs the local line-delimited JSON RPC daemon over a `0600` UNIX socket.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] on unsafe socket paths (symlinks or non-socket
/// existing files) or [`CoreError::Io`] on bind/accept failures.
#[cfg(unix)]
pub fn serve_unix_socket(
    paths: &ToolboxPaths,
    options: &ServeOptions,
) -> Result<ServeReport, CoreError> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
    use std::os::unix::net::UnixListener;

    let socket_path = options
        .socket_path
        .clone()
        .unwrap_or_else(|| paths.rpc_socket_path());
    prepare_socket_parent(&socket_path)?;
    match fs::symlink_metadata(&socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::ConfigInvalid {
                    message: format!("refusing symlink at RPC socket '{}'", socket_path.display()),
                });
            }
            if !meta.file_type().is_socket() {
                return Err(CoreError::ConfigInvalid {
                    message: format!(
                        "refusing to replace non-socket file at '{}'",
                        socket_path.display()
                    ),
                });
            }
            fs::remove_file(&socket_path)
                .map_err(|err| CoreError::io("remove stale rpc socket", &socket_path, &err))?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(CoreError::io("stat rpc socket", &socket_path, &err)),
    }

    let listener = UnixListener::bind(&socket_path)
        .map_err(|err| CoreError::io("bind rpc socket", &socket_path, &err))?;
    let _guard = SocketGuard {
        path: socket_path.clone(),
    };
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
        .map_err(|err| CoreError::io("chmod rpc socket", &socket_path, &err))?;

    accept_loop(paths, &listener, &socket_path, options.max_requests)
}

#[cfg(unix)]
struct SocketGuard {
    path: PathBuf,
}

#[cfg(unix)]
impl Drop for SocketGuard {
    fn drop(&mut self) {
        if fs::remove_file(&self.path).is_err() {}
    }
}

#[cfg(unix)]
fn prepare_socket_parent(socket_path: &Path) -> Result<(), CoreError> {
    use std::os::unix::fs::PermissionsExt as _;

    let Some(parent) = socket_path.parent() else {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "RPC socket path '{}' has no parent directory",
                socket_path.display()
            ),
        });
    };
    ensure_dir(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
        .map_err(|err| CoreError::io("chmod rpc socket dir", parent, &err))
}

#[cfg(unix)]
fn accept_loop(
    paths: &ToolboxPaths,
    listener: &std::os::unix::net::UnixListener,
    socket_path: &Path,
    max_requests: Option<u64>,
) -> Result<ServeReport, CoreError> {
    let mut requests_served: u64 = 0;
    let mut shutdown_requested = false;

    for stream_res in listener.incoming() {
        let mut stream =
            stream_res.map_err(|err| CoreError::io("accept rpc client", socket_path, &err))?;
        let should_stop = handle_rpc_client(paths, &mut stream, socket_path)?;
        requests_served = requests_served.saturating_add(1);
        if should_stop {
            shutdown_requested = true;
            break;
        }
        if max_requests.is_some_and(|cap| requests_served >= cap) {
            break;
        }
    }

    Ok(ServeReport {
        socket_path: socket_path.to_path_buf(),
        requests_served,
        shutdown_requested,
    })
}

#[cfg(unix)]
fn handle_rpc_client(
    paths: &ToolboxPaths,
    stream: &mut std::os::unix::net::UnixStream,
    socket_path: &Path,
) -> Result<bool, CoreError> {
    let reader_stream = stream
        .try_clone()
        .map_err(|err| CoreError::io("clone rpc stream", socket_path, &err))?;
    let cap = (RPC_REQUEST_BYTES_MAX as u64).saturating_add(1);
    let mut reader = BufReader::new(reader_stream.take(cap));
    let mut raw = Vec::new();
    reader
        .read_until(b'\n', &mut raw)
        .map_err(|err| CoreError::io("read rpc line", socket_path, &err))?;

    let (response, should_stop) = if raw.len() > RPC_REQUEST_BYTES_MAX {
        (
            err_response(
                serde_json::Value::Null,
                "invalid_request",
                format!("RPC line exceeds {RPC_REQUEST_BYTES_MAX} byte limit"),
            ),
            false,
        )
    } else {
        match String::from_utf8(raw) {
            Ok(line) => dispatch_rpc_request(paths, line.trim()),
            Err(err) => (
                err_response(
                    serde_json::Value::Null,
                    "invalid_request",
                    format!("non-UTF-8 RPC request: {err}"),
                ),
                false,
            ),
        }
    };

    let mut encoded = serde_json::to_vec(&response).map_err(|err| CoreError::Json {
        context: "encode RPC response",
        message: err.to_string(),
    })?;
    encoded.push(b'\n');
    if let Err(_err) = stream.write_all(&encoded).and_then(|()| stream.flush()) {}
    Ok(should_stop)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::os::unix::net::UnixStream;
    use std::thread;

    use tempfile::TempDir;

    use crate::paths::EnvSnapshot;

    use super::*;

    fn test_paths(dir: &TempDir) -> ToolboxPaths {
        ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap()
    }

    #[test]
    fn dispatches_ping_status_engine_plan_and_unknown_methods() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);

        let (ping_resp, ping_stop) = dispatch_rpc_request(&paths, r#"{"id":1,"method":"ping"}"#);
        assert!(!ping_stop);
        assert!(ping_resp.ok);
        assert_eq!(ping_resp.result.unwrap()["pong"], true);

        let (plan_resp, _) = dispatch_rpc_request(&paths, r#"{"id":"p","method":"engine.plan"}"#);
        assert!(plan_resp.ok);
        assert_eq!(
            plan_resp.result.unwrap()["polkit_action"],
            "dev.stackflip.xsim.install-engine"
        );

        let (bad_resp, _) = dispatch_rpc_request(&paths, r#"{"id":2,"method":"bogus"}"#);
        assert!(!bad_resp.ok);
        assert_eq!(bad_resp.error.unwrap().code, "method_not_found");
    }

    #[cfg(unix)]
    #[test]
    fn serve_unix_socket_enforces_0600_and_handles_requests_to_shutdown() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let sock = paths.rpc_socket_path();

        let paths_bg = paths.clone();
        let handle = thread::spawn(move || {
            serve_unix_socket(
                &paths_bg,
                &ServeOptions {
                    socket_path: None,
                    max_requests: Some(5),
                },
            )
            .unwrap()
        });

        while !sock.exists() {
            thread::sleep(std::time::Duration::from_millis(10));
        }
        let mode = fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let send = |line: &str| -> RpcResponse {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.write_all(line.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut resp = String::new();
            BufReader::new(s).read_line(&mut resp).unwrap();
            serde_json::from_str(&resp).unwrap()
        };

        assert!(send("{\"id\":1,\"method\":\"ping\"}\n").ok);
        assert!(send("{\"id\":2,\"method\":\"status\"}\n").ok);
        assert!(send("{\"id\":3,\"method\":\"runtimes.list\"}\n").ok);
        assert!(
            !send(&format!(
                "{{\"id\":4,\"method\":\"{}\"}}\n",
                "x".repeat(RPC_REQUEST_BYTES_MAX)
            ))
            .ok
        );
        assert!(send("{\"id\":5,\"method\":\"shutdown\"}\n").ok);

        let report = handle.join().unwrap();
        assert_eq!(report.requests_served, 5);
        assert!(report.shutdown_requested);
        assert!(!sock.exists());

        let symlink_sock = dir.path().join("link.sock");
        symlink("/tmp/nonexistent-rpc", &symlink_sock).unwrap();
        assert!(
            serve_unix_socket(
                &paths,
                &ServeOptions {
                    socket_path: Some(symlink_sock),
                    max_requests: Some(1),
                }
            )
            .is_err()
        );
    }
}
