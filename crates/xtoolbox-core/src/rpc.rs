//! Local line-delimited JSON RPC daemon over `STATE/rpc.sock` (`xtoolbox serve`).
//!
//! Exposes `xtoolbox-core` status, `doctor`, runtime discovery, distro
//! `pkexec` / `PolicyKit` engine install planning, and Apple artifact listing over
//! a `0600` per-user UNIX domain socket for future GUI consumers with zero logic
//! duplicated from the CLI.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::apple_compat::AppleVersion;
use crate::apple_store::list_artifacts;
use crate::atomic::ensure_dir;
use crate::command_schema::{CommandCategory, SchemaFormat, export_schema_json};
use crate::config::ToolboxConfig;
use crate::doctor::{DoctorContext, run_doctor};
use crate::manifest::{Channel, ComponentId};
use crate::paths::ToolboxPaths;
use crate::runner::{simctl_command_prefix, simulator_failure_detail};
use crate::store::{ComponentStore, ComponentStoreReport};
use crate::xsim::{
    ContainerEngine, POLKIT_INSTALL_ENGINE_ACTION, build_xsim_command, detect_host_distro,
    discover_ios_runtimes, install_plan_for_distro,
};
use crate::{CoreError, PRODUCT_NAME, TOOLBOX_VERSION};

/// Line-delimited JSON RPC wire protocol version.
pub const RPC_PROTOCOL_VERSION: u32 = 1;

/// Device type used by the desktop creator and by name-only RPC requests.
pub const DEFAULT_SIM_DEVICE_TYPE_ID: &str = "com.apple.CoreSimulator.SimDeviceType.iPhone-17e";

/// Maximum accepted single-line JSON request size (64 KiB).
pub const RPC_REQUEST_BYTES_MAX: usize = 65_536;

/// Maximum accepted single-line JSON RPC response size (1 MiB).
pub const RPC_RESPONSE_BYTES_MAX: usize = 1_048_576;

pub(crate) const RPC_COMMAND_TIMEOUT: Duration = Duration::from_secs(110);
// A cold prewarm can spend 120 seconds settling before xsim returns.
const RPC_PREWARM_COMMAND_TIMEOUT: Duration = Duration::from_secs(150);
// Leave the daemon time to report a prewarm timeout to the client.
const RPC_CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(160);
// A local peer needs only a short window to transfer a single bounded frame.
const RPC_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const RPC_CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Incoming JSON RPC request frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcRequest {
    /// Protocol version (optional; defaults to [`RPC_PROTOCOL_VERSION`]).
    #[serde(default)]
    pub protocol: Option<u32>,
    /// Caller request identifier echoed in [`RpcResponse`].
    #[serde(default)]
    pub id: serde_json::Value,
    /// Method name declared in [`crate::command_schema::COMMAND_TABLE`].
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
        Err(_) => {
            return (
                err_response(
                    serde_json::Value::Null,
                    "invalid_request",
                    String::from("malformed JSON request"),
                ),
                false,
            );
        }
    };
    if !crate::rpc_ext::safe_id(&req.id) {
        return (
            err_response(
                serde_json::Value::Null,
                "invalid_request",
                "invalid request id".into(),
            ),
            false,
        );
    }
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
    // Desktop storage settings may change during the lifetime of the daemon.
    match paths.with_configured_storage() {
        Ok(current) => dispatch_method(&current, req.id, req.method.as_str(), &req.params),
        Err(err) => (
            err_response(req.id, "config_invalid", err.to_string()),
            false,
        ),
    }
}

const POOL_TTL_SECS_MAX: u64 = 86_400;

#[derive(Debug, Serialize)]
struct RpcComponentEntry {
    component: ComponentId,
    active: Option<String>,
    previous: Option<String>,
    installed: Vec<String>,
    pinned: Option<String>,
    rollback_available: bool,
}

fn dispatch_method(
    paths: &ToolboxPaths,
    id: serde_json::Value,
    method: &str,
    params: &serde_json::Value,
) -> (RpcResponse, bool) {
    if crate::rpc_ext::contains_credentials(params) {
        return (
            err_response(
                id,
                "invalid_request",
                "credential parameters are forbidden".into(),
            ),
            false,
        );
    }
    if method == "shutdown" {
        return (
            ok_response(id, serde_json::json!({ "shutting_down": true })),
            true,
        );
    }
    let result = match method {
        "ping" => Ok(serde_json::json!({
            "pong": true,
            "protocol": RPC_PROTOCOL_VERSION,
            "product": PRODUCT_NAME,
            "version": TOOLBOX_VERSION,
        })),
        "schema.list" => handle_schema_list(params),
        "status"
        | "doctor"
        | "runtimes.list"
        | "setup.plan"
        | "engine.plan"
        | "policykit.plan"
        | "components.list"
        | "components.rollback_plan"
        | "apple.list" => dispatch_toolbox_method(paths, method, params),
        "engine.set" => handle_engine_set(paths, params),
        "sim.devices" | "sim.runtimes" | "sim.boot" | "sim.standby" | "sim.prewarm"
        | "sim.shutdown" | "sim.terminate" | "sim.openurl" | "sim.clone" | "sim.pair"
        | "sim.unpair" | "sim.listapps" | "sim.getenv" | "sim.keychain" => {
            dispatch_sim_method(paths, method, params)
        }
        "sim.pool.status" | "sim.pool.lease" | "sim.pool.release" => {
            dispatch_sim_pool_method(paths, method, params)
        }
        _ => crate::rpc_ext::dispatch(paths, method, params),
    };
    match result {
        Ok(val) if crate::rpc_ext::contains_credentials(&val) => (
            err_response(id, "internal_error", "sensitive result withheld".into()),
            false,
        ),
        Ok(val) => (ok_response(id, val), false),
        Err((code, msg)) => (err_response(id, code, msg), false),
    }
}

fn dispatch_toolbox_method(
    paths: &ToolboxPaths,
    method: &str,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    match method {
        "status" => build_rpc_status(paths)
            .and_then(to_json_value)
            .map_err(|err| internal_err(&err)),
        "doctor" => {
            let report = run_doctor(&DoctorContext::from_process(paths.clone()));
            to_json_value(report).map_err(|err| internal_err(&err))
        }
        "runtimes.list" => discover_ios_runtimes(paths)
            .and_then(to_json_value)
            .map_err(|err| internal_err(&err)),
        "setup.plan" => handle_setup_plan(paths, params),
        "engine.plan" => {
            let plan = install_plan_for_distro(detect_host_distro());
            to_json_value(plan).map_err(|err| internal_err(&err))
        }
        "policykit.plan" => handle_policykit_plan(params),
        "components.list" => ToolboxConfig::load(paths)
            .and_then(|config| components_summary(paths, &config))
            .map_err(|err| internal_err(&err)),
        "components.rollback_plan" => handle_rollback_plan(paths, params),
        "apple.list" => list_artifacts(paths)
            .and_then(to_json_value)
            .map_err(|err| internal_err(&err)),
        _ => Err(("method_not_found", format!("unknown RPC method '{method}'"))),
    }
}

fn dispatch_sim_method(
    paths: &ToolboxPaths,
    method: &str,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    match method {
        "sim.devices" => handle_sim_devices(paths, params),
        "sim.runtimes" => run_simctl_json(paths, &["list", "runtimes", "--json"]),
        "sim.boot" => handle_sim_boot(paths, params),
        "sim.standby" => handle_sim_standby(paths, params),
        "sim.prewarm" => handle_sim_prewarm(paths, params),
        "sim.shutdown" => handle_sim_shutdown(paths, params),
        "sim.terminate" => handle_sim_terminate(paths, params),
        "sim.openurl" => handle_sim_openurl(paths, params),
        "sim.clone" => handle_sim_clone(paths, params),
        "sim.pair" => handle_sim_pair(paths, params),
        "sim.unpair" => handle_sim_unpair(paths, params),
        "sim.listapps" => handle_sim_listapps(paths, params),
        "sim.getenv" => handle_sim_getenv(paths, params),
        "sim.keychain" => handle_sim_keychain(paths, params),
        _ => Err(("method_not_found", format!("unknown RPC method '{method}'"))),
    }
}

fn dispatch_sim_pool_method(
    paths: &ToolboxPaths,
    method: &str,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    match method {
        "sim.pool.status" => handle_sim_pool_status(paths, params),
        "sim.pool.lease" => handle_sim_pool_lease(paths, params),
        "sim.pool.release" => handle_sim_pool_release(paths, params),
        _ => Err(("method_not_found", format!("unknown RPC method '{method}'"))),
    }
}

fn handle_schema_list(
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let category = match optional_str_param(params, "category")? {
        Some(raw) => Some(CommandCategory::parse(raw).ok_or_else(|| {
            (
                "invalid_request",
                format!("unsupported schema category '{raw}'"),
            )
        })?),
        None => None,
    };
    let format = match optional_str_param(params, "format")? {
        Some(raw) => SchemaFormat::parse(raw).ok_or_else(|| {
            (
                "invalid_request",
                format!("unsupported schema format '{raw}' (expected cli, rpc, mcp, or all)"),
            )
        })?,
        None => SchemaFormat::All,
    };
    Ok(export_schema_json(format, category))
}

fn handle_setup_plan(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    // Omitted RPC parameters deserialize as null. Explicit fields must follow the schema.
    if !params.is_null() {
        let fields = params.as_object().ok_or_else(|| {
            (
                "invalid_request",
                String::from("setup.plan params must be an object"),
            )
        })?;
        for (key, value) in fields {
            let known = crate::command_schema::SETUP_PLAN_PARAMS
                .iter()
                .any(|prop| prop.name == key);
            if !known || value.is_null() {
                return Err((
                    "invalid_request",
                    String::from("unknown or null setup.plan parameter"),
                ));
            }
        }
    }
    let engine = optional_str_param(params, "engine")?
        .map(|raw| {
            ContainerEngine::parse(raw).ok_or_else(|| {
                (
                    "invalid_request",
                    String::from("engine must be podman or docker"),
                )
            })
        })
        .transpose()?;
    let options = crate::setup::SetupDryRunOptions {
        xcode_version: setup_version_param(params, "xcode_version")?,
        ios_runtime: setup_version_param(params, "ios_runtime")?,
        engine,
        allow_unverified: optional_bool_param(params, "allow_unverified")?.unwrap_or(false),
        ..Default::default()
    };
    crate::setup::plan_setup_dry_run(paths, &options)
        .and_then(to_json_value)
        .map_err(|err| internal_err(&err))
}

fn setup_version_param(
    params: &serde_json::Value,
    key: &str,
) -> Result<Option<String>, (&'static str, String)> {
    let Some(raw) = optional_str_param(params, key)? else {
        return Ok(None);
    };
    let invalid = || ("invalid_request", format!("invalid version for '{key}'"));
    let valid = if key == "ios_runtime" {
        let normalized =
            crate::xsim::normalize_ios_runtime_preference(raw).map_err(|_| invalid())?;
        if let Some((major, "x" | "X")) = normalized.split_once('.') {
            AppleVersion::parse(major).is_some_and(|version| version.major > 0)
        } else {
            AppleVersion::parse(&normalized).is_some_and(|version| version.major > 0)
        }
    } else {
        crate::validate_version_str(raw).map_err(|_| invalid())?;
        AppleVersion::parse(raw).is_some_and(|version| version.major > 0)
    };
    if !valid {
        return Err(invalid());
    }
    // Keep family selectors intact so macOS resolves the latest matching release.
    Ok(Some(raw.to_owned()))
}

fn handle_policykit_plan(
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    if let Some(action) = optional_str_param(params, "polkit_action")?
        && action != POLKIT_INSTALL_ENGINE_ACTION
    {
        return Err((
            "invalid_request",
            format!(
                "unsupported polkit_action '{action}' (expected '{POLKIT_INSTALL_ENGINE_ACTION}')"
            ),
        ));
    }
    let plan = install_plan_for_distro(detect_host_distro());
    let supported = !plan.gpui_pkexec_argv.is_empty();
    Ok(serde_json::json!({
        "polkit_action": plan.polkit_action,
        "distro_family": plan.distro_family,
        "package_manager": plan.package_manager,
        "pkexec_argv": plan.gpui_pkexec_argv,
        "cli_sudo_argv": plan.cli_sudo_argv,
        "verify_argv": plan.verify_argv,
        "supported": supported,
        "requires_elevation": supported,
    }))
}

pub(crate) fn components_summary(
    paths: &ToolboxPaths,
    config: &ToolboxConfig,
) -> Result<serde_json::Value, CoreError> {
    let store = ComponentStore::new(paths);
    let mut components = Vec::with_capacity(5);
    for id in [
        ComponentId::Xtoolbox,
        ComponentId::Xtool,
        ComponentId::Swift,
        ComponentId::Xsim,
        ComponentId::Xdev,
    ] {
        let report = store.report(id)?;
        let rollback_available = match report.previous.as_deref() {
            Some(prev) => store.is_version_installed(id, prev)?,
            None => false,
        };
        components.push(RpcComponentEntry {
            component: report.component,
            active: report.active,
            previous: report.previous,
            installed: report.installed,
            pinned: config.pinned_version(id).map(str::to_owned),
            rollback_available,
        });
    }
    to_json_value(serde_json::json!({
        "channel": config.effective_channel(TOOLBOX_VERSION),
        "components": components,
    }))
}

fn handle_rollback_plan(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let raw = require_str_param(params, "component")?;
    let component = ComponentId::parse(raw)
        .ok_or_else(|| ("invalid_request", format!("unsupported component '{raw}'")))?;
    let store = ComponentStore::new(paths);
    let active = store
        .active_version(component)
        .map_err(|err| internal_err(&err))?;
    let previous = store
        .previous_version(component)
        .map_err(|err| internal_err(&err))?;
    let target_installed = match previous.as_deref() {
        Some(prev) => store
            .is_version_installed(component, prev)
            .map_err(|err| internal_err(&err))?,
        None => false,
    };
    let can_rollback = previous.is_some() && target_installed;
    let reason = if previous.is_none() {
        Some("no previous version recorded in previous.json")
    } else if !target_installed {
        Some("recorded previous version is no longer installed on disk")
    } else {
        None
    };
    Ok(serde_json::json!({
        "component": component,
        "active": active,
        "previous": previous,
        "target_installed": target_installed,
        "can_rollback": can_rollback,
        "cli_command": format!("xtoolbox rollback {} --json", component.as_str()),
        "reason": reason,
    }))
}

fn handle_sim_devices(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let available_only = optional_bool_param(params, "available_only")?.unwrap_or(false);
    if available_only {
        run_simctl_json(paths, &["list", "devices", "available", "--json"])
    } else {
        run_simctl_json(paths, &["list", "devices", "--json"])
    }
}

fn handle_sim_boot(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let device = require_safe_arg(params, "device")?;
    let fresh = optional_bool_param(params, "fresh")?.unwrap_or(false);
    let mut argv = vec!["boot", device];
    if fresh {
        argv.push("--fresh");
    }
    let _ = run_simctl_checked(paths, &argv)?;
    Ok(serde_json::json!({ "device": device, "fresh": fresh, "booted": true }))
}

fn handle_sim_standby(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let device = require_safe_arg(params, "device")?;
    let _ = run_simctl_checked(paths, &["standby", device])?;
    Ok(serde_json::json!({ "device": device, "standby": true }))
}

fn handle_sim_prewarm(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let device = require_safe_arg(params, "device")?;
    let _ =
        run_simctl_checked_with_timeout(paths, &["prewarm", device], RPC_PREWARM_COMMAND_TIMEOUT)?;
    Ok(serde_json::json!({ "device": device, "prewarmed": true }))
}

fn handle_sim_shutdown(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let device = require_safe_arg(params, "device")?;
    let standby = optional_bool_param(params, "standby")?.unwrap_or(false);
    let mut argv = vec!["shutdown"];
    if standby {
        argv.push("--standby");
    }
    argv.push(device);
    let _ = run_simctl_checked(paths, &argv)?;
    Ok(serde_json::json!({ "device": device, "standby": standby, "shutdown": true }))
}

fn handle_sim_terminate(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let device = require_safe_arg(params, "device")?;
    let bundle_id = require_safe_arg(params, "bundle_id")?;
    let _ = run_simctl_checked(paths, &["terminate", device, bundle_id])?;
    Ok(serde_json::json!({ "device": device, "bundle_id": bundle_id, "terminated": true }))
}

fn handle_sim_openurl(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let device = require_safe_arg(params, "device")?;
    let url = require_safe_arg(params, "url")?;
    let _ = run_simctl_checked(paths, &["openurl", device, url])?;
    Ok(serde_json::json!({ "device": device, "url": url, "opened": true }))
}

fn handle_sim_clone(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let device = require_safe_arg(params, "device")?;
    let new_name = require_safe_arg(params, "new_name")?;
    let stdout = run_simctl_checked(paths, &["clone", device, new_name])?;
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&stdout) {
        return Ok(parsed);
    }
    let udid = non_empty_trimmed_utf8(&stdout);
    Ok(serde_json::json!({
        "device": device,
        "new_name": new_name,
        "udid": udid,
        "cloned": true,
    }))
}

fn handle_sim_pair(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let watch = require_safe_arg(params, "watch_device")?;
    let phone = require_safe_arg(params, "phone_device")?;
    let stdout = run_simctl_checked(paths, &["pair", watch, phone])?;
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&stdout) {
        return Ok(parsed);
    }
    let pair_udid = non_empty_trimmed_utf8(&stdout);
    Ok(serde_json::json!({
        "watch_device": watch,
        "phone_device": phone,
        "pair_udid": pair_udid,
        "paired": true,
    }))
}

fn handle_sim_unpair(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let pair_udid = require_safe_arg(params, "pair_udid")?;
    let stdout = run_simctl_checked(paths, &["unpair", pair_udid])?;
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&stdout) {
        return Ok(parsed);
    }
    Ok(serde_json::json!({
        "pair_udid": pair_udid,
        "unpaired": true,
    }))
}

fn decode_listapps_stdout(device: &str, stdout: &[u8]) -> serde_json::Value {
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(stdout) {
        return parsed;
    }
    if let Ok(plist_val) = plist::from_bytes::<plist::Value>(stdout)
        && let Ok(json_val) = serde_json::to_value(plist_val)
    {
        return serde_json::json!({
            "device": device,
            "apps": json_val,
        });
    }
    serde_json::json!({
        "device": device,
        "output": String::from_utf8_lossy(stdout).trim(),
    })
}

fn handle_sim_listapps(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let device = require_safe_arg(params, "device")?;
    let stdout = run_simctl_checked(paths, &["listapps", device])?;
    Ok(decode_listapps_stdout(device, &stdout))
}

fn handle_sim_getenv(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let device = require_safe_arg(params, "device")?;
    let variable = require_safe_arg(params, "variable")?;
    if crate::rpc_ext::credential_name(variable)
        || variable.contains('=')
        || variable.chars().any(char::is_whitespace)
    {
        return Err((
            "invalid_request",
            String::from("param 'variable' must be a valid environment variable name"),
        ));
    }
    let stdout = run_simctl_checked(paths, &["getenv", device, variable])?;
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&stdout) {
        return Ok(parsed);
    }
    let value = String::from_utf8_lossy(&stdout)
        .trim_end_matches(['\r', '\n'])
        .to_owned();
    Ok(serde_json::json!({
        "device": device,
        "variable": variable,
        "value": value,
    }))
}

fn handle_sim_keychain(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let device = require_safe_arg(params, "device")?;
    let action = require_safe_arg(params, "action")?;
    let cert_path = optional_safe_arg(params, "cert_path")?;
    let mut argv = vec!["keychain", device, action];
    match action {
        "add-root-cert" | "add-cert" => {
            let Some(path) = cert_path else {
                return Err((
                    "invalid_request",
                    format!("param 'cert_path' is required for sim.keychain '{action}'"),
                ));
            };
            argv.push(path);
        }
        "reset" => {
            if cert_path.is_some() {
                return Err((
                    "invalid_request",
                    String::from("param 'cert_path' is not accepted for sim.keychain 'reset'"),
                ));
            }
        }
        _ => {
            return Err((
                "invalid_request",
                format!(
                    "unsupported keychain action '{action}' (expected add-root-cert, add-cert, or reset)"
                ),
            ));
        }
    }
    let stdout = run_simctl_checked(paths, &argv)?;
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&stdout) {
        return Ok(parsed);
    }
    Ok(serde_json::json!({
        "device": device,
        "action": action,
        "updated": true,
    }))
}

fn handle_sim_pool_status(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let pool = optional_safe_arg(params, "pool")?;
    let mut argv = vec!["pool", "status"];
    if let Some(pool_name) = pool {
        argv.push("--pool");
        argv.push(pool_name);
    }
    argv.push("--json");
    run_xsim_json_checked(paths, &argv)
}

fn handle_sim_pool_lease(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let owner = require_safe_arg(params, "owner")?;
    let pool = optional_safe_arg(params, "pool")?;
    let device_type = optional_safe_arg(params, "device_type")?;
    let runtime = optional_safe_arg(params, "runtime")?;
    let ttl_secs = optional_u64_range_param(params, "ttl_secs", 1, POOL_TTL_SECS_MAX)?;
    let ttl_str = ttl_secs.map(|n| n.to_string());

    let mut argv = vec!["pool", "lease", "--owner", owner];
    if let Some(val) = pool {
        argv.push("--pool");
        argv.push(val);
    }
    if let Some(val) = device_type {
        argv.push("--device-type");
        argv.push(val);
    }
    if let Some(val) = runtime {
        argv.push("--runtime");
        argv.push(val);
    }
    if let Some(ref val) = ttl_str {
        argv.push("--ttl-secs");
        argv.push(val);
    }
    argv.push("--json");
    run_xsim_json_checked(paths, &argv)
}

fn handle_sim_pool_release(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let lease_id = require_safe_arg(params, "lease_id")?;
    run_xsim_json_checked(paths, &["pool", "release", lease_id, "--json"])
}

fn internal_err(err: &CoreError) -> (&'static str, String) {
    ("internal_error", err.to_string())
}

fn non_empty_trimmed_utf8(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

fn handle_engine_set(
    paths: &ToolboxPaths,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (&'static str, String)> {
    let raw = require_str_param(params, "engine")?;
    let engine = ContainerEngine::parse(raw).ok_or_else(|| {
        (
            "invalid_request",
            format!("unsupported container engine '{raw}' (expected 'podman' or 'docker')"),
        )
    })?;
    let mut cfg = ToolboxConfig::load(paths).map_err(|e| ("internal_error", e.to_string()))?;
    cfg.container_engine = Some(engine);
    cfg.save(paths)
        .map_err(|e| ("internal_error", e.to_string()))?;
    Ok(serde_json::json!({ "container_engine": engine.as_str() }))
}

pub(crate) fn require_str_param<'a>(
    params: &'a serde_json::Value,
    key: &str,
) -> Result<&'a str, (&'static str, String)> {
    let Some(val) = params.get(key) else {
        return Err((
            "invalid_request",
            format!("missing required string param '{key}'"),
        ));
    };
    let Some(text) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        return Err((
            "invalid_request",
            format!("param '{key}' must be a non-empty string"),
        ));
    };
    Ok(text)
}

fn optional_str_param<'a>(
    params: &'a serde_json::Value,
    key: &str,
) -> Result<Option<&'a str>, (&'static str, String)> {
    let Some(val) = params.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(text) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        return Err((
            "invalid_request",
            format!("param '{key}' must be a non-empty string"),
        ));
    };
    Ok(Some(text))
}

fn require_safe_arg<'a>(
    params: &'a serde_json::Value,
    key: &str,
) -> Result<&'a str, (&'static str, String)> {
    let text = require_str_param(params, key)?;
    validate_safe_arg(text, key)?;
    Ok(text)
}

fn optional_safe_arg<'a>(
    params: &'a serde_json::Value,
    key: &str,
) -> Result<Option<&'a str>, (&'static str, String)> {
    let Some(text) = optional_str_param(params, key)? else {
        return Ok(None);
    };
    validate_safe_arg(text, key)?;
    Ok(Some(text))
}

fn validate_safe_arg(text: &str, key: &str) -> Result<(), (&'static str, String)> {
    if text.starts_with('-') {
        return Err((
            "invalid_request",
            format!("param '{key}' must not start with '-'"),
        ));
    }
    if text.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err((
            "invalid_request",
            format!("param '{key}' contains forbidden control character"),
        ));
    }
    Ok(())
}

fn optional_bool_param(
    params: &serde_json::Value,
    key: &str,
) -> Result<Option<bool>, (&'static str, String)> {
    let Some(val) = params.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(flag) = val.as_bool() else {
        return Err((
            "invalid_request",
            format!("param '{key}' must be a boolean"),
        ));
    };
    Ok(Some(flag))
}

fn optional_u64_range_param(
    params: &serde_json::Value,
    key: &str,
    min: u64,
    max: u64,
) -> Result<Option<u64>, (&'static str, String)> {
    let Some(val) = params.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(num) = val.as_u64() else {
        return Err((
            "invalid_request",
            format!("param '{key}' must be an integer"),
        ));
    };
    if num < min || num > max {
        return Err((
            "invalid_request",
            format!("param '{key}' must be between {min} and {max}"),
        ));
    }
    Ok(Some(num))
}

pub(crate) fn list_device_types(
    paths: &ToolboxPaths,
) -> Result<serde_json::Value, (&'static str, String)> {
    let value = run_simctl_json(paths, &["list", "devicetypes", "--json"])?;
    if !value
        .get("devicetypes")
        .is_some_and(serde_json::Value::is_array)
    {
        return Err((
            "internal_error",
            String::from("simctl returned no device type list"),
        ));
    }
    Ok(value)
}

fn run_simctl_json(
    paths: &ToolboxPaths,
    args: &[&str],
) -> Result<serde_json::Value, (&'static str, String)> {
    let stdout = run_simctl_checked(paths, args)?;
    serde_json::from_slice(&stdout).map_err(|err| {
        (
            "internal_error",
            format!("decode simctl JSON output failed: {err}"),
        )
    })
}

pub(crate) fn run_simctl_checked(
    paths: &ToolboxPaths,
    args: &[&str],
) -> Result<Vec<u8>, (&'static str, String)> {
    run_simctl_checked_with_timeout(paths, args, RPC_COMMAND_TIMEOUT)
}

fn run_simctl_checked_with_timeout(
    paths: &ToolboxPaths,
    args: &[&str],
    timeout: Duration,
) -> Result<Vec<u8>, (&'static str, String)> {
    let mut full = Vec::with_capacity(args.len().saturating_add(1));
    full.push("simctl");
    full.extend_from_slice(args);
    run_xsim_checked_with_timeout(paths, &full, timeout)
}

fn run_xsim_json_checked(
    paths: &ToolboxPaths,
    args: &[&str],
) -> Result<serde_json::Value, (&'static str, String)> {
    let stdout = run_xsim_checked(paths, args)?;
    serde_json::from_slice(&stdout).map_err(|err| {
        (
            "internal_error",
            format!("decode xsim JSON output failed: {err}"),
        )
    })
}

fn run_xsim_checked(
    paths: &ToolboxPaths,
    args: &[&str],
) -> Result<Vec<u8>, (&'static str, String)> {
    run_xsim_checked_with_timeout(paths, args, RPC_COMMAND_TIMEOUT)
}

fn xsim_command_prefix(args: &[&str]) -> String {
    match args {
        ["simctl", ..] => format!("xsim {}", simctl_command_prefix(args)),
        ["pool", verb @ ("status" | "lease" | "release"), ..] => format!("xsim pool {verb}"),
        ["pool", ..] => String::from("xsim pool"),
        _ => String::from("xsim"),
    }
}

fn run_xsim_checked_with_timeout(
    paths: &ToolboxPaths,
    args: &[&str],
    timeout: Duration,
) -> Result<Vec<u8>, (&'static str, String)> {
    let mut cmd = build_xsim_command(paths, None).map_err(|err| {
        let msg = match err {
            CoreError::NoActiveVersion {
                component: ComponentId::Xsim,
            } => String::from("xsim is not installed. Run 'xtoolbox install xsim'."),
            other => other.to_string(),
        };
        ("internal_error", msg)
    })?;
    crate::rpc_ext::strip_upload_credentials(&mut cmd);
    cmd.args(args);
    let output = rpc_command_output(&mut cmd, timeout)
        .map_err(|err| ("internal_error", format!("execute xsim failed: {err}")))?;
    if !output.status.success() {
        let prefix = xsim_command_prefix(args);
        let detail = simulator_failure_detail(&output, args);
        let code = output.status.code().unwrap_or(1);
        return Err((
            "internal_error",
            format!("{prefix} exited with {code}: {detail}"),
        ));
    }
    Ok(output.stdout)
}

// Keep raw bytes for binary property lists. The text probe helper decodes lossy UTF-8.
#[cfg(unix)]
pub(crate) fn rpc_command_output(cmd: &mut Command, timeout: Duration) -> io::Result<Output> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let result = collect_rpc_output(&mut child, timeout);
    if result.is_err() {
        // Also reap on overflow or a pipe error. The child may already have exited.
        if let Err(_exited) = child.kill() {}
        child.wait()?;
    }
    result
}

#[cfg(not(unix))]
pub(crate) fn rpc_command_output(_cmd: &mut Command, _timeout: Duration) -> io::Result<Output> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "RPC commands require Unix",
    ))
}

#[cfg(unix)]
fn collect_rpc_output(child: &mut Child, timeout: Duration) -> io::Result<Output> {
    const POLL_MS: u64 = 5;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout"))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing stderr"))?;
    crate::atomic::set_fd_nonblocking(&stdout)?;
    crate::atomic::set_fd_nonblocking(&stderr)?;
    let mut output = Vec::new();
    let mut diagnostics = Vec::new();
    let start = Instant::now();
    // Nonblocking reads bound the wait even if a descendant retains a pipe.
    for _ in 0..=timeout.as_millis().div_ceil(u128::from(POLL_MS)) {
        if start.elapsed() >= timeout {
            break;
        }
        let done = drain_rpc_pipe(&mut stdout, &mut output, RPC_RESPONSE_BYTES_MAX)?;
        let errors_done = drain_rpc_pipe(
            &mut stderr,
            &mut diagnostics,
            crate::swift::SUBPROCESS_OUTPUT_BYTES_MAX,
        )?;
        if let Some(status) = child.try_wait()?
            && done
            && errors_done
        {
            return Ok(Output {
                status,
                stdout: output,
                stderr: diagnostics,
            });
        }
        std::thread::sleep(Duration::from_millis(POLL_MS));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "RPC command timed out",
    ))
}

#[cfg(unix)]
fn drain_rpc_pipe(pipe: &mut impl Read, bytes: &mut Vec<u8>, cap: usize) -> io::Result<bool> {
    let remaining = cap.saturating_sub(bytes.len()).saturating_add(1);
    let result = pipe.take(remaining as u64).read_to_end(bytes);
    if bytes.len() > cap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "RPC command output exceeds byte limit",
        ));
    }
    match result {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(err) => Err(err),
    }
}

/// Sends one line-delimited JSON [`RpcRequest`] to a running `xtoolbox serve` UNIX domain socket
/// and returns the bounded parsed [`RpcResponse`].
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] for oversized requests, [`CoreError::Io`] on socket or
/// transport errors, or [`CoreError::Json`] if the daemon response is invalid or exceeds
/// [`RPC_RESPONSE_BYTES_MAX`].
#[cfg(unix)]
pub fn send_rpc_request(
    socket_path: &Path,
    request: &RpcRequest,
) -> Result<RpcResponse, CoreError> {
    let mut payload = serde_json::to_vec(request).map_err(|err| CoreError::Json {
        context: "encode RPC request",
        message: err.to_string(),
    })?;
    payload.push(b'\n');
    if payload.len() > RPC_REQUEST_BYTES_MAX {
        return Err(CoreError::ConfigInvalid {
            message: format!("RPC request exceeds {RPC_REQUEST_BYTES_MAX} byte limit"),
        });
    }

    let mut stream = UnixStream::connect(socket_path)
        .map_err(|err| CoreError::io("connect rpc socket", socket_path, &err))?;
    stream
        .set_read_timeout(Some(RPC_CLIENT_READ_TIMEOUT))
        .map_err(|err| CoreError::io("set rpc read timeout", socket_path, &err))?;
    stream
        .set_write_timeout(Some(RPC_CLIENT_WRITE_TIMEOUT))
        .map_err(|err| CoreError::io("set rpc write timeout", socket_path, &err))?;
    stream
        .write_all(&payload)
        .and_then(|()| stream.flush())
        .map_err(|err| CoreError::io("write rpc request", socket_path, &err))?;

    let cap = (RPC_RESPONSE_BYTES_MAX as u64).saturating_add(1);
    let mut raw = Vec::new();
    let mut reader = BufReader::new(stream.take(cap));
    reader
        .read_until(b'\n', &mut raw)
        .map_err(|err| CoreError::io("read rpc response", socket_path, &err))?;
    if raw.len() > RPC_RESPONSE_BYTES_MAX {
        return Err(CoreError::Json {
            context: "read RPC response",
            message: format!("response exceeds {RPC_RESPONSE_BYTES_MAX} byte limit"),
        });
    }
    if raw.is_empty() {
        return Err(CoreError::Json {
            context: "read RPC response",
            message: String::from("RPC server closed connection without responding"),
        });
    }
    serde_json::from_slice(&raw).map_err(|err| CoreError::Json {
        context: "decode RPC response",
        message: err.to_string(),
    })
}

fn build_rpc_status(paths: &ToolboxPaths) -> Result<RpcStatusResult, CoreError> {
    let config = ToolboxConfig::load(paths)?;
    let store = ComponentStore::new(paths);
    let mut components = Vec::with_capacity(5);
    for id in [
        ComponentId::Xtoolbox,
        ComponentId::Xtool,
        ComponentId::Swift,
        ComponentId::Xsim,
        ComponentId::Xdev,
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
    let message = if crate::rpc_ext::credential_text(&message) {
        String::from("sensitive diagnostic withheld")
    } else {
        message
    };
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
    let socket_path = options
        .socket_path
        .clone()
        .unwrap_or_else(|| paths.rpc_socket_path());
    let (listener, _guard) = bind_rpc_socket(paths, &socket_path)?;
    accept_loop(
        paths,
        &listener,
        &socket_path,
        options.max_requests,
        RPC_FRAME_TIMEOUT,
    )
}

#[cfg(unix)]
fn bind_rpc_socket(
    paths: &ToolboxPaths,
    path: &Path,
) -> Result<(UnixListener, SocketGuard), CoreError> {
    prepare_socket_parent(paths, path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            probe_stale_socket(path)
                .map_err(|err| CoreError::io("probe rpc socket", path, &err))?;
            remove_same_socket(path, &meta)
                .map_err(|err| CoreError::io("remove stale rpc socket", path, &err))?;
        }
        Ok(_) => {
            return Err(CoreError::ConfigInvalid {
                message: format!(
                    "refusing symlink or non-socket file at '{}'",
                    path.display()
                ),
            });
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(CoreError::io("stat rpc socket", path, &err)),
    }
    let listener =
        UnixListener::bind(path).map_err(|err| CoreError::io("bind rpc socket", path, &err))?;
    let meta = fs::symlink_metadata(path)
        .map_err(|err| CoreError::io("stat bound rpc socket", path, &err))?;
    if !meta.file_type().is_socket() {
        return Err(CoreError::ConfigInvalid {
            message: String::from("bound RPC socket replaced"),
        });
    }
    let guard = SocketGuard {
        path: path.to_path_buf(),
        meta,
    };
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|err| CoreError::io("chmod rpc socket", path, &err))?;
    Ok((listener, guard))
}

#[cfg(unix)]
fn probe_stale_socket(path: &Path) -> io::Result<()> {
    // UnixStream has no connect timeout. A full listen queue must fail closed at startup.
    let path = path.to_path_buf();
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        let result = UnixStream::connect(path).map(drop);
        if let Err(_timed_out) = sender.send(result) {}
    })?;
    match receiver.recv_timeout(Duration::from_secs(1)) {
        Ok(Err(err)) if err.kind() == io::ErrorKind::ConnectionRefused => Ok(()),
        Ok(Err(err)) => Err(err),
        Ok(Ok(())) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "RPC listener already running",
        )),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "RPC connect probe timed out",
        )),
    }
}

#[cfg(unix)]
struct SocketGuard {
    path: PathBuf,
    meta: fs::Metadata,
}

#[cfg(unix)]
fn remove_same_socket(path: &Path, original: &fs::Metadata) -> io::Result<()> {
    let current = fs::symlink_metadata(path)?;
    if current.file_type().is_socket()
        && current.dev() == original.dev()
        && current.ino() == original.ino()
    {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(unix)]
impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Err(_err) = remove_same_socket(&self.path, &self.meta) {}
    }
}

#[cfg(unix)]
fn prepare_socket_parent(paths: &ToolboxPaths, socket_path: &Path) -> Result<(), CoreError> {
    let Some(parent) = socket_path.parent() else {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "RPC socket path '{}' has no parent directory",
                socket_path.display()
            ),
        });
    };
    ensure_dir(parent)?;
    let state = paths.state_dir();
    if !parent.starts_with(state) {
        return Ok(());
    }
    // Resolve nested overrides before chmod so a symlink or '..' cannot escape STATE.
    let real_parent = fs::canonicalize(parent)
        .map_err(|err| CoreError::io("resolve rpc socket dir", parent, &err))?;
    let real_state =
        fs::canonicalize(state).map_err(|err| CoreError::io("resolve state dir", state, &err))?;
    if real_parent.starts_with(real_state) {
        fs::set_permissions(&real_parent, fs::Permissions::from_mode(0o700))
            .map_err(|err| CoreError::io("chmod rpc socket dir", parent, &err))?;
    }
    Ok(())
}

#[cfg(unix)]
fn accept_loop(
    paths: &ToolboxPaths,
    listener: &UnixListener,
    socket_path: &Path,
    max_requests: Option<u64>,
    timeout: Duration,
) -> Result<ServeReport, CoreError> {
    let mut requests_served: u64 = 0;
    let mut shutdown_requested = false;

    for stream_res in listener.incoming() {
        let stream = match stream_res {
            Ok(stream) => stream,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(err) => return Err(CoreError::io("accept rpc client", socket_path, &err)),
        };
        // A probe, a stalled connection or a broken client is not a request.
        let Ok(should_stop) = handle_rpc_client(paths, &stream, timeout) else {
            continue;
        };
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
struct RpcFrame<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

#[cfg(unix)]
impl RpcFrame<'_> {
    // Reset the kernel timeout to the remaining budget, even on partial progress.
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

#[cfg(unix)]
impl Read for RpcFrame<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}

#[cfg(unix)]
impl Write for RpcFrame<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(unix)]
fn handle_rpc_client(
    paths: &ToolboxPaths,
    stream: &UnixStream,
    timeout: Duration,
) -> io::Result<bool> {
    let frame = RpcFrame {
        stream,
        deadline: Instant::now() + timeout,
    };
    let cap = (RPC_REQUEST_BYTES_MAX as u64).saturating_add(1);
    let mut reader = BufReader::new(frame.take(cap));
    let mut raw = Vec::new();
    if reader.read_until(b'\n', &mut raw)? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }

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

    let mut encoded = serde_json::to_vec(&response)?;
    encoded.push(b'\n');
    let mut writer = RpcFrame {
        stream,
        deadline: Instant::now() + timeout,
    };
    // A disconnected caller cannot undo a completed command, including shutdown.
    if let Err(_disconnected) = writer.write_all(&encoded) {}
    Ok(should_stop)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::thread;

    use tempfile::TempDir;

    use crate::paths::EnvSnapshot;

    use super::*;

    #[test]
    fn prewarm_has_time_to_settle_before_the_client_times_out() {
        assert!(RPC_PREWARM_COMMAND_TIMEOUT > RPC_COMMAND_TIMEOUT);
        assert!(RPC_PREWARM_COMMAND_TIMEOUT > Duration::from_secs(120));
        assert!(RPC_CLIENT_READ_TIMEOUT > RPC_PREWARM_COMMAND_TIMEOUT);
    }

    #[test]
    fn xsim_errors_name_only_known_commands() {
        assert_eq!(
            xsim_command_prefix(&["simctl", "launch", "U1", "--token=private"]),
            "xsim simctl launch"
        );
        assert_eq!(
            xsim_command_prefix(&["pool", "release", "lease-id"]),
            "xsim pool release"
        );
        for arg in [
            "--flag",
            "/private/path",
            "secret",
            "https://example.invalid",
        ] {
            assert_eq!(xsim_command_prefix(&["simctl", arg]), "xsim simctl");
            assert_eq!(xsim_command_prefix(&["pool", arg]), "xsim pool");
            assert_eq!(xsim_command_prefix(&[arg]), "xsim");
        }
    }

    fn test_paths(dir: &TempDir) -> ToolboxPaths {
        ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap()
    }

    #[test]
    fn running_rpc_service_observes_storage_changes_between_requests() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let list = || {
            let (response, _) =
                dispatch_rpc_request(&paths, r#"{"id":1,"method":"runtimes.list"}"#);
            assert!(response.ok);
            response.result.unwrap()
        };
        assert_eq!(list(), serde_json::json!([]));
        let chosen = ToolboxConfig::set_storage_folder(&paths, Some(dir.path())).unwrap();
        let runtime = chosen.runtimes_dir().join("test");
        fs::create_dir_all(&runtime).unwrap();
        fs::write(
            runtime.join("prepared-manifest.json"),
            br#"{"runtime_version":"26.5"}"#,
        )
        .unwrap();
        assert_eq!(list()[0]["version"], "26.5");
        ToolboxConfig::set_storage_folder(&paths, None).unwrap();
        assert_eq!(list(), serde_json::json!([]));
    }

    #[test]
    fn rpc_refuses_live_socket_and_recovers_only_stale_sockets() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let path = dir.path().join("external.sock");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        assert!(matches!(
            bind_rpc_socket(&paths, &path),
            Err(CoreError::Io { .. })
        ));
        listener.set_nonblocking(true).unwrap();
        // The connect probe reached the original listener and left its name intact.
        drop(listener.accept().unwrap());
        drop(UnixStream::connect(&path).unwrap());
        drop(listener);
        // Parallel process tests can inherit the listener briefly between fork and exec.
        for _ in 0..50 {
            if probe_stale_socket(&path).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let (_listener, guard) = bind_rpc_socket(&paths, &path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
            0o755
        );
        drop(guard);
        assert!(!path.exists());
        fs::write(&path, "keep").unwrap();
        assert!(bind_rpc_socket(&paths, &path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
    }

    #[test]
    fn rpc_cleanup_preserves_replacement_socket_and_secures_state() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let path = paths.rpc_socket_path();
        let (_listener, guard) = bind_rpc_socket(&paths, &path).unwrap();
        let mode = fs::metadata(paths.state_dir())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        fs::remove_file(&path).unwrap();
        let _replacement = UnixListener::bind(&path).unwrap();
        drop(guard);
        assert!(UnixStream::connect(&path).is_ok());
    }

    #[test]
    fn rpc_timeout_and_empty_probe_do_not_stop_or_consume_request_budget() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let path = paths.rpc_socket_path();
        let (listener, _guard) = bind_rpc_socket(&paths, &path).unwrap();
        let mut stalled = UnixStream::connect(&path).unwrap();
        stalled.write_all(b"{").unwrap();
        drop(UnixStream::connect(&path).unwrap());
        let mut healthy = UnixStream::connect(&path).unwrap();
        healthy
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        healthy.write_all(b"{\"method\":\"shutdown\"}\n").unwrap();
        let server = thread::spawn(move || {
            accept_loop(&paths, &listener, &path, Some(1), Duration::from_millis(30))
        });
        let mut reply = String::new();
        BufReader::new(healthy).read_line(&mut reply).unwrap();
        assert!(reply.contains("\"shutting_down\":true"));
        let report = server.join().unwrap().unwrap();
        assert_eq!(report.requests_served, 1);
        assert!(report.shutdown_requested);
    }

    #[test]
    fn rpc_frame_sets_kernel_timeouts_and_honors_total_deadline() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let (server, mut client) = UnixStream::pair().unwrap();
        client.write_all(b"{\"method\":\"ping\"}\n").unwrap();
        assert!(!handle_rpc_client(&paths, &server, RPC_FRAME_TIMEOUT).unwrap());
        assert!(server.read_timeout().unwrap().is_some());
        assert!(server.write_timeout().unwrap().is_some());

        let mut expired = RpcFrame {
            stream: &server,
            deadline: Instant::now(),
        };
        client.write_all(b"more").unwrap();
        let err = expired.read_exact(&mut [0; 4]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let err = expired.write_all(b"late").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn rpc_command_bounds_both_pipes_and_preserves_binary_stdout() {
        let mut sleep = Command::new("sleep");
        sleep.arg("10");
        let err = rpc_command_output(&mut sleep, Duration::from_millis(30)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        for script in [
            "exec dd if=/dev/zero bs=65536 count=17",
            "exec dd if=/dev/zero bs=65536 count=17 >&2",
        ] {
            let mut flood = Command::new("sh");
            flood.args(["-c", script]);
            let err = rpc_command_output(&mut flood, Duration::from_secs(5)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        let mut binary = Command::new("printf");
        binary.arg("\\377\\000");
        let result = rpc_command_output(&mut binary, Duration::from_secs(5)).unwrap();
        assert_eq!(result.stdout, [255, 0]);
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
            thread::sleep(Duration::from_millis(10));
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
        let bad_sym = serve_unix_socket(
            &paths,
            &ServeOptions {
                socket_path: Some(symlink_sock),
                max_requests: Some(1),
            },
        );
        assert!(bad_sym.is_err());
    }

    #[test]
    fn engine_set_and_param_validation_enforce_constraints() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);

        let (set_resp, _) = dispatch_rpc_request(
            &paths,
            r#"{"id":10,"method":"engine.set","params":{"engine":"docker"}}"#,
        );
        assert!(set_resp.ok);
        assert_eq!(set_resp.result.unwrap()["container_engine"], "docker");
        assert_eq!(
            ToolboxConfig::load(&paths).unwrap().container_engine,
            Some(ContainerEngine::Docker)
        );

        let (bad_eng, _) = dispatch_rpc_request(
            &paths,
            r#"{"id":11,"method":"engine.set","params":{"engine":"lxc"}}"#,
        );
        assert!(!bad_eng.ok);
        assert_eq!(bad_eng.error.unwrap().code, "invalid_request");

        let (missing_dev, _) =
            dispatch_rpc_request(&paths, r#"{"id":12,"method":"sim.boot","params":{}}"#);
        assert!(!missing_dev.ok);
        assert_eq!(missing_dev.error.unwrap().code, "invalid_request");

        let (bad_fresh, _) = dispatch_rpc_request(
            &paths,
            r#"{"id":13,"method":"sim.boot","params":{"device":"U1","fresh":"yes"}}"#,
        );
        assert!(!bad_fresh.ok);
        assert_eq!(bad_fresh.error.unwrap().code, "invalid_request");
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn seed_mock_xsim_script(paths: &ToolboxPaths, log_path: &Path) {
        use std::os::unix::fs::PermissionsExt as _;

        use crate::store::InstallSentinel;

        let store = ComponentStore::new(paths);
        let lock = store.acquire_lock(ComponentId::Xsim).unwrap();
        let staging = paths.component_dir(ComponentId::Xsim).join(".stage-dev");
        let exe = staging.join("bin/xsim");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             if [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"list\" ] && [ \"$3\" = \"devices\" ]; then\n\
               printf '{{\"devices\":{{\"iOS-26-5\":[{{\"udid\":\"U1\",\"name\":\"Phone\",\"state\":\"Shutdown\",\"isAvailable\":true}}]}}}}\\n'\n\
             elif [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"list\" ] && [ \"$3\" = \"runtimes\" ]; then\n\
               printf '{{\"runtimes\":[{{\"version\":\"26.5\",\"name\":\"iOS 26.5\"}}]}}\\n'\n\
             elif [ \"$1\" = simctl ] && [ \"$2\" = create ]; then\n\
               printf 'creating\\n U-CREATED \\n\\n'\n\
             elif [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"clone\" ]; then\n\
               printf 'U-CLONE-1\\n'\n\
             elif [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"pair\" ]; then\n\
               printf 'PAIR-1\\n'\n\
             elif [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"listapps\" ]; then\n\
               printf '{{\"dev.stackflip.App\":{{\"CFBundleName\":\"App\"}}}}\\n'\n\
             elif [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"getenv\" ]; then\n\
               printf 'mock-env-value\\n'\n\
             elif [ \"$1\" = \"pool\" ] && [ \"$2\" = \"status\" ]; then\n\
               printf '{{\"pool\":\"default\",\"available\":2,\"leased\":1,\"slots\":[{{\"udid\":\"U1\",\"state\":\"ready\"}}]}}\\n'\n\
             elif [ \"$1\" = \"pool\" ] && [ \"$2\" = \"lease\" ]; then\n\
               printf '{{\"lease_id\":\"L-101\",\"udid\":\"U1\",\"owner\":\"ci-1\"}}\\n'\n\
             elif [ \"$1\" = \"pool\" ] && [ \"$2\" = \"release\" ]; then\n\
               printf '{{\"lease_id\":\"L-101\",\"released\":true}}\\n'\n\
             fi\n",
            log_path.display()
        );
        fs::write(&exe, &script).unwrap();
        let mut perms = fs::metadata(&exe).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&exe, perms).unwrap();
        store
            .commit_staged_dir(
                &lock,
                ComponentId::Xsim,
                &staging,
                &InstallSentinel {
                    version: String::from("0.1.0-dev"),
                    sha256: "a".repeat(64),
                    bytes: script.len() as u64,
                    source_url: String::from("https://example.invalid/xsim"),
                    installed_at_unix: 1_700_000_000,
                    trust: crate::store::InstallTrust::ManifestVerified,
                },
            )
            .unwrap();
        store
            .activate(&lock, ComponentId::Xsim, "0.1.0-dev", 2, false)
            .unwrap();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn spawn_rpc_bg(paths: ToolboxPaths, max_requests: u64) -> thread::JoinHandle<ServeReport> {
        thread::spawn(move || {
            serve_unix_socket(
                &paths,
                &ServeOptions {
                    socket_path: None,
                    max_requests: Some(max_requests),
                },
            )
            .unwrap()
        })
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn warm_standby_methods_forward_devices_and_confirm_success() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let log = dir.path().join("sim.log");
        seed_mock_xsim_script(&paths, &log);
        for (method, flag) in [("sim.standby", "standby"), ("sim.prewarm", "prewarmed")] {
            let request = serde_json::json!({
                "id": 1, "method": method, "params": {"device": "U1"}
            });
            let (response, stop) = dispatch_rpc_request(&paths, &request.to_string());
            assert!(!stop);
            assert!(response.ok, "{:?}", response.error);
            assert_eq!(
                response.result.unwrap(),
                serde_json::json!({"device": "U1", (flag): true})
            );
        }
        assert_eq!(
            fs::read_to_string(log).unwrap(),
            "simctl standby U1\nsimctl prewarm U1\n"
        );
    }

    #[test]
    fn warm_standby_methods_reject_missing_and_flag_like_devices() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        for method in ["sim.standby", "sim.prewarm"] {
            for params in [
                serde_json::json!({}),
                serde_json::json!({"device": "--fresh"}),
            ] {
                let request = serde_json::json!({"id": 1, "method": method, "params": params});
                let (response, stop) = dispatch_rpc_request(&paths, &request.to_string());
                assert!(!stop);
                assert!(!response.ok);
                assert_eq!(response.error.unwrap().code, "invalid_request");
            }
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn send_rpc_request_drives_mock_xsim_sim_control_methods() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let log_path = dir.path().join("sim.log");
        seed_mock_xsim_script(&paths, &log_path);

        let sock = paths.rpc_socket_path();
        let handle = spawn_rpc_bg(paths, 7);
        while !sock.exists() {
            thread::sleep(Duration::from_millis(10));
        }

        let call = |id: u64, method: &str, params: serde_json::Value| -> RpcResponse {
            send_rpc_request(
                &sock,
                &RpcRequest {
                    protocol: Some(RPC_PROTOCOL_VERSION),
                    id: serde_json::json!(id),
                    method: method.to_owned(),
                    params,
                },
            )
            .unwrap()
        };

        assert_eq!(
            call(1, "sim.devices", serde_json::json!({}))
                .result
                .unwrap()["devices"]["iOS-26-5"][0]["udid"],
            "U1"
        );
        assert_eq!(
            call(2, "sim.runtimes", serde_json::json!({}))
                .result
                .unwrap()["runtimes"][0]["version"],
            "26.5"
        );
        let boot_p = serde_json::json!({"device": "U1", "fresh": true});
        assert!(call(3, "sim.boot", boot_p).ok);
        let url_p = serde_json::json!({"device": "U1", "url": "https://stackflip.dev"});
        assert!(call(4, "sim.openurl", url_p).ok);
        let term_p = serde_json::json!({"device": "U1", "bundle_id": "dev.stackflip.App"});
        assert!(call(5, "sim.terminate", term_p).ok);
        assert!(call(6, "sim.shutdown", serde_json::json!({"device": "U1"})).ok);
        assert!(call(7, "shutdown", serde_json::json!({})).ok);

        let report = handle.join().unwrap();
        assert_eq!(report.requests_served, 7);
        assert!(report.shutdown_requested);
        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(logged.contains("simctl boot U1 --fresh"));
        assert!(logged.contains("simctl openurl U1 https://stackflip.dev"));
        assert!(logged.contains("simctl terminate U1 dev.stackflip.App"));
        assert!(logged.contains("simctl shutdown U1"));
    }

    #[test]
    fn setup_plan_returns_dry_run_without_writing_to_home() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let requests = [
            r#"{"id":1,"method":"setup.plan"}"#,
            r#"{"id":2,"method":"setup.plan","params":{"engine":"docker","ios_runtime":"27.x","xcode_version":"27.0","allow_unverified":true}}"#,
        ];
        for request in requests {
            let (response, stop) = dispatch_rpc_request(&paths, request);
            assert!(!stop);
            assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
            if crate::setup::reject_if_root(None).is_err() {
                assert!(response.error.unwrap().message.contains("root"));
                continue;
            }
            assert!(response.ok, "{:?}", response.error);
            let report: crate::setup::SetupDryRunReport =
                serde_json::from_value(response.result.unwrap()).unwrap();
            assert!(report.dry_run);
            assert!(report.matrix_sequence > 0);
            if report.os == "linux" && response.id == 2 {
                assert!(report.ok);
                assert!(
                    report
                        .planned_steps
                        .iter()
                        .any(|step| step.contains("docker"))
                );
                assert!(
                    report
                        .planned_steps
                        .iter()
                        .any(|step| step.contains("27.0"))
                );
            }
        }
    }

    #[test]
    fn setup_plan_rejects_malformed_params_before_probing() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        for params in [
            "[]",
            r#"{"engine":"other"}"#,
            r#"{"engine":null}"#,
            r#"{"engine":1}"#,
            r#"{"xcode_version":"latest"}"#,
            r#"{"xcode_version":"../27"}"#,
            r#"{"ios_runtime":"26.5.x"}"#,
            r#"{"ios_runtime":"2bogus","allow_unverified":true}"#,
            r#"{"ios_runtime":"27..0"}"#,
            r#"{"allow_unverified":"false"}"#,
            r#"{"effective_uid":1000}"#,
            r#"{"dry_run":false}"#,
        ] {
            let request = format!(r#"{{"id":3,"method":"setup.plan","params":{params}}}"#);
            let (response, stop) = dispatch_rpc_request(&paths, &request);
            assert!(!stop);
            assert_eq!(response.error.unwrap().code, "invalid_request", "{params}");
            assert!(response.result.is_none());
        }
        assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    #[test]
    fn command_table_has_one_to_one_rpc_dispatch_parity() {
        use crate::command_schema::COMMAND_TABLE;

        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);

        for desc in COMMAND_TABLE {
            let req = serde_json::json!({
                "id": desc.id,
                "method": desc.rpc_method,
                "params": {},
            });
            let line = serde_json::to_string(&req).unwrap();
            let (resp, _stop) = dispatch_rpc_request(&paths, &line);
            if let Some(err) = resp.error {
                assert_ne!(
                    err.code, "method_not_found",
                    "COMMAND_TABLE entry '{}' is not dispatched in rpc.rs",
                    desc.rpc_method
                );
            }
        }
    }

    #[test]
    fn dispatches_schema_policykit_and_components_methods_with_negative_checks() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);

        let (schema_resp, _) = dispatch_rpc_request(
            &paths,
            r#"{"id":1,"method":"schema.list","params":{"category":"pool","format":"mcp"}}"#,
        );
        assert!(schema_resp.ok);
        let schema_val = schema_resp.result.unwrap();
        assert_eq!(schema_val["count"], 3);

        let (bad_cat, _) = dispatch_rpc_request(
            &paths,
            r#"{"id":2,"method":"schema.list","params":{"category":"bogus"}}"#,
        );
        assert!(!bad_cat.ok);
        assert_eq!(bad_cat.error.unwrap().code, "invalid_request");

        let (pk_resp, _) =
            dispatch_rpc_request(&paths, r#"{"id":3,"method":"policykit.plan","params":{}}"#);
        assert!(pk_resp.ok);
        assert_eq!(
            pk_resp.result.unwrap()["polkit_action"],
            POLKIT_INSTALL_ENGINE_ACTION
        );

        let (bad_pk, _) = dispatch_rpc_request(
            &paths,
            r#"{"id":4,"method":"policykit.plan","params":{"polkit_action":"org.evil.action"}}"#,
        );
        assert!(!bad_pk.ok);
        assert_eq!(bad_pk.error.unwrap().code, "invalid_request");

        let (comp_list, _) =
            dispatch_rpc_request(&paths, r#"{"id":5,"method":"components.list","params":{}}"#);
        assert!(comp_list.ok);
        assert_eq!(
            comp_list.result.unwrap()["components"]
                .as_array()
                .unwrap()
                .len(),
            5
        );

        let (rb_plan, _) = dispatch_rpc_request(
            &paths,
            r#"{"id":6,"method":"components.rollback_plan","params":{"component":"xtool"}}"#,
        );
        assert!(rb_plan.ok);
        assert_eq!(rb_plan.result.unwrap()["can_rollback"], false);

        let (bad_rb, _) = dispatch_rpc_request(
            &paths,
            r#"{"id":7,"method":"components.rollback_plan","params":{"component":"unknown"}}"#,
        );
        assert!(!bad_rb.ok);
        assert_eq!(bad_rb.error.unwrap().code, "invalid_request");
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn dispatches_stage_i_sim_verbs_and_rejects_bad_params() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let log_path = dir.path().join("sim-stage-i.log");
        seed_mock_xsim_script(&paths, &log_path);

        let call = |method: &str, params: serde_json::Value| -> RpcResponse {
            let line = serde_json::json!({ "id": 1, "method": method, "params": params });
            dispatch_rpc_request(&paths, &line.to_string()).0
        };

        let cloned = call(
            "sim.clone",
            serde_json::json!({"device": "U1", "new_name": "Phone Copy"}),
        );
        assert_eq!(cloned.result.unwrap()["udid"], "U-CLONE-1");

        let paired = call(
            "sim.pair",
            serde_json::json!({"watch_device": "W1", "phone_device": "U1"}),
        );
        assert_eq!(paired.result.unwrap()["pair_udid"], "PAIR-1");

        assert!(call("sim.unpair", serde_json::json!({"pair_udid": "PAIR-1"})).ok);
        assert!(call("sim.listapps", serde_json::json!({"device": "U1"})).ok);
        let env_res = call(
            "sim.getenv",
            serde_json::json!({"device": "U1", "variable": "HOME"}),
        );
        assert_eq!(env_res.result.unwrap()["value"], "mock-env-value");
        assert!(
            call(
                "sim.keychain",
                serde_json::json!({"device": "U1", "action": "add-root-cert", "cert_path": "/tmp/ca.pem"}),
            )
            .ok
        );
        assert!(
            call(
                "sim.keychain",
                serde_json::json!({"device": "U1", "action": "reset"}),
            )
            .ok
        );

        assert!(!call("sim.boot", serde_json::json!({"device": "--inject"})).ok);
        let invalid_name = serde_json::json!({"device": "U1", "variable": "A=B"});
        assert!(!call("sim.getenv", invalid_name).ok);
        let missing_cert = serde_json::json!({"device": "U1", "action": "add-cert"});
        assert!(!call("sim.keychain", missing_cert).ok);
        let unexpected_cert = serde_json::json!({
            "device": "U1", "action": "reset", "cert_path": "/tmp/a.pem"
        });
        assert!(!call("sim.keychain", unexpected_cert).ok);

        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(logged.contains("simctl clone U1 Phone Copy"));
        assert!(logged.contains("simctl pair W1 U1"));
        assert!(logged.contains("simctl unpair PAIR-1"));
        assert!(logged.contains("simctl listapps U1"));
        assert!(logged.contains("simctl getenv U1 HOME"));
        assert!(logged.contains("simctl keychain U1 add-root-cert /tmp/ca.pem"));
        assert!(logged.contains("simctl keychain U1 reset"));
    }

    #[test]
    fn decode_listapps_stdout_parses_macos_openstep_ascii_plist_and_fallbacks() {
        let openstep_plist = br#"{
            "com.apple.mobilesafari" = {
                ApplicationType = System;
                CFBundleDisplayName = Safari;
                CFBundleIdentifier = "com.apple.mobilesafari";
                CFBundleVersion = 18;
                CFBundleURLTypes = ( { CFBundleURLSchemes = ( http, https ); } );
                RawData = <01020304>;
            };
            "dev.stackflip.Demo" = {
                ApplicationType = User;
                CFBundleName = Demo;
                CFBundleShortVersionString = "1.2.3";
            };
        }"#;
        let decoded = decode_listapps_stdout("U1", openstep_plist);
        assert_eq!(decoded["device"], "U1");
        assert_eq!(
            decoded["apps"]["com.apple.mobilesafari"]["ApplicationType"],
            "System"
        );
        assert_eq!(
            decoded["apps"]["com.apple.mobilesafari"]["CFBundleVersion"],
            18
        );
        assert_eq!(
            decoded["apps"]["dev.stackflip.Demo"]["CFBundleShortVersionString"],
            "1.2.3"
        );

        let raw_json = br#"{"dev.stackflip.App":{"CFBundleName":"App"}}"#;
        let json_out = decode_listapps_stdout("U1", raw_json);
        assert_eq!(json_out["dev.stackflip.App"]["CFBundleName"], "App");

        let fallback = decode_listapps_stdout("U1", b" = invalid plist ; ");
        assert_eq!(fallback["device"], "U1");
        assert_eq!(fallback["output"], "= invalid plist ;");
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn dispatches_stage_g_pool_verbs_and_rejects_bad_ttl() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let log_path = dir.path().join("sim-stage-g.log");
        seed_mock_xsim_script(&paths, &log_path);

        let call = |method: &str, params: serde_json::Value| -> RpcResponse {
            let line = serde_json::json!({ "id": 1, "method": method, "params": params });
            dispatch_rpc_request(&paths, &line.to_string()).0
        };

        let pool = call("sim.pool.status", serde_json::json!({"pool": "default"}));
        assert_eq!(pool.result.unwrap()["available"], 2);
        let lease = call(
            "sim.pool.lease",
            serde_json::json!({"owner": "ci-1", "ttl_secs": 300}),
        );
        assert_eq!(lease.result.unwrap()["lease_id"], "L-101");
        let release = call("sim.pool.release", serde_json::json!({"lease_id": "L-101"}));
        assert_eq!(release.result.unwrap()["released"], true);

        assert!(!call("sim.pool.lease", serde_json::json!({"owner": "--bad"})).ok);
        assert!(
            !call(
                "sim.pool.lease",
                serde_json::json!({"owner": "ci-1", "ttl_secs": 0})
            )
            .ok
        );
        assert!(
            !call(
                "sim.pool.lease",
                serde_json::json!({"owner": "ci-1", "ttl_secs": 999_999}),
            )
            .ok
        );

        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(logged.contains("pool status --pool default --json"));
        assert!(logged.contains("pool lease --owner ci-1 --ttl-secs 300 --json"));
        assert!(logged.contains("pool release L-101 --json"));
    }

    fn call(paths: &ToolboxPaths, method: &str, params: &serde_json::Value) -> RpcResponse {
        let req = serde_json::json!({"id":1, "method":method, "params":params});
        let (response, stop) = dispatch_rpc_request(paths, &req.to_string());
        assert!(!stop);
        response
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn simulator_extensions_forward_exact_argv_and_launch_viewer() {
        use serde_json::json;
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let log = dir.path().join("xsim.log");
        seed_mock_xsim_script(&paths, &log);
        let create = json!({"name":"My Phone","device_type":"iPhone","runtime":"iOS-26"});
        let response = call(&paths, "sim.create", &create).result.unwrap();
        assert_eq!(response["udid"], "U-CREATED");
        assert_eq!(response["runtime"], "iOS-26");
        let device = json!({"device":"U1"});
        for (method, flag) in [("sim.erase", "erased"), ("sim.delete", "deleted")] {
            assert_eq!(call(&paths, method, &device).result.unwrap()[flag], true);
        }
        let shot = json!({"device":"U2","output_path":"out.png"});
        assert_eq!(
            call(&paths, "sim.screenshot", &shot).result.unwrap()["output_path"],
            "out.png"
        );
        let viewer = call(&paths, "sim.viewer", &device).result.unwrap();
        assert_eq!(viewer["launched"], true);
        assert!(viewer["pid"].as_u64().unwrap() > 0);
        for _ in 0..100 {
            if fs::read_to_string(&log).unwrap().contains("viewer U1") {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            fs::read_to_string(log).unwrap(),
            "simctl create My Phone iPhone iOS-26\nsimctl erase U1\nsimctl delete U1\nsimctl io U2 screenshot out.png\nviewer U1\n"
        );
    }

    fn seed_xdev_versions(paths: &ToolboxPaths) {
        let store = ComponentStore::new(paths);
        let id = ComponentId::Xdev;
        let lock = store.acquire_lock(id).unwrap();
        for version in ["1.0", "2.0"] {
            let staging = paths.component_dir(id).join(".stage");
            fs::create_dir_all(staging.join("bin")).unwrap();
            fs::write(staging.join("bin/xdev"), "test").unwrap();
            store
                .commit_staged_dir(
                    &lock,
                    id,
                    &staging,
                    &crate::store::InstallSentinel {
                        version: version.into(),
                        sha256: "a".repeat(64),
                        bytes: 4,
                        source_url: "https://example.invalid/asset".into(),
                        installed_at_unix: 100,
                        trust: crate::store::InstallTrust::ManifestVerified,
                    },
                )
                .unwrap();
            store.activate(&lock, id, version, 2, false).unwrap();
        }
    }

    #[test]
    fn component_pin_rollback_and_cached_check_share_store_state() {
        use crate::update_check::{UpdateCheckRecord, save_update_check_record};
        use serde_json::json;
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let id = ComponentId::Xdev;
        let store = ComponentStore::new(&paths);
        let target = json!({"component":"xdev"});
        assert!(!call(&paths, "components.rollback", &target).ok);
        seed_xdev_versions(&paths);
        let rollback = call(&paths, "components.rollback", &target).result.unwrap();
        assert_eq!(rollback["rolled_back"], true);
        assert_eq!(store.active_version(id).unwrap().as_deref(), Some("1.0"));
        let pin = json!({"component":"xdev","version":"1.0"});
        assert_eq!(
            call(&paths, "components.pin", &pin).result.unwrap()["pinned"],
            "1.0"
        );
        let config = ToolboxConfig::load(&paths).unwrap();
        assert_eq!(config.pinned_version(id), Some("1.0"));
        save_update_check_record(
            &paths,
            &UpdateCheckRecord {
                checked_at_unix: 42,
                latest_version: "1.2.3".into(),
                channel: config.effective_channel(TOOLBOX_VERSION),
                prompted_at_unix: None,
            },
        )
        .unwrap();
        let summary = call(&paths, "components.update_check", &json!({}))
            .result
            .unwrap();
        assert_eq!(summary["cached_update_check"]["checked_at_unix"], 42);
        assert!(
            summary["components"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["component"] == "xdev" && c["pinned"] == "1.0")
        );
        let clear = json!({"component":"xdev","unset":true});
        assert_eq!(
            call(&paths, "components.pin", &clear).result.unwrap()["pinned"],
            json!(null)
        );
        assert!(
            ToolboxConfig::load(&paths)
                .unwrap()
                .pinned_version(id)
                .is_none()
        );
        fs::write(paths.manifest_cache_path(), "{}").unwrap();
        assert!(!call(&paths, "components.update_check", &json!({})).ok);
    }

    #[test]
    fn apple_import_checks_metadata_and_remove_respects_references() {
        use crate::apple_store::{add_reference, blob_path_for, remove_reference};
        use serde_json::json;
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let source = dir.path().join("iOS_26.5.dmg");
        let mut dmg = [0u8; 512];
        dmg[..12].copy_from_slice(b"koly\0\0\0\x04\0\0\x02\0");
        fs::write(&source, dmg).unwrap();
        for params in [
            json!({"path":source,"kind":"xcode_xip","move_source":true}),
            json!({"path":source,"version":"17.0"}),
        ] {
            assert!(!call(&paths, "apple.import", &params).ok);
            assert!(source.exists());
            assert!(!paths.apple_index_path().exists());
        }
        let params = json!({"path":source,"version":"26.5","kind":"simulator_runtime_dmg"});
        let imported = call(&paths, "apple.import", &params).result.unwrap();
        assert!(source.exists());
        let hash = imported["record"]["sha256"].as_str().unwrap();
        let blob = blob_path_for(&paths, hash);
        add_reference(&paths, hash, "runtime:26.5").unwrap();
        let remove = json!({"sha256":hash});
        assert!(!call(&paths, "apple.remove", &remove).ok);
        assert!(blob.exists());
        remove_reference(&paths, hash, "runtime:26.5").unwrap();
        assert_eq!(
            call(&paths, "apple.remove", &remove).result.unwrap()["sha256"],
            hash
        );
        assert!(!blob.exists());
        assert!(
            call(
                &paths,
                "apple.import",
                &json!({"path":source,"move_source":true})
            )
            .ok
        );
        assert!(!source.exists());
    }

    #[test]
    fn read_only_diagnostics_never_sign_or_store_an_account() {
        use serde_json::json;
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let status = call(
            &paths,
            "apple.status",
            &json!({"account":"demo@example.invalid"}),
        )
        .result
        .unwrap();
        assert!(status["keyring_available"].is_boolean());
        assert!(!status.to_string().contains("demo@"));
        assert_eq!(
            call(&paths, "device.usb", &json!({})).result.unwrap()["transport"],
            "usb"
        );
        assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
        let report = dir.path().join("demo.ips");
        fs::write(&report, "{\"app_name\":\"Demo\"}\n{\"threads\":[]}").unwrap();
        let symbols = call(
            &paths,
            "symbolicate",
            &json!({"report_path":report,"binaries":[]}),
        )
        .result
        .unwrap();
        assert_eq!(symbols["app_name"], "Demo");
        let app = dir.path().join("Unsigned.app");
        fs::create_dir(&app).unwrap();
        fs::write(app.join("Info.plist"), "<plist><dict/></plist>").unwrap();
        assert_eq!(
            call(&paths, "sign.verify", &json!({"path":app}))
                .error
                .unwrap()
                .code,
            "internal_error"
        );
        assert_eq!(fs::read_dir(app).unwrap().count(), 1);
    }

    #[test]
    fn extensions_reject_unsafe_unknown_and_wrongly_typed_parameters_before_io() {
        use serde_json::json;
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        for (method, params) in [
            ("components.pin", json!({"component":"swift"})),
            (
                "components.pin",
                json!({"component":"swift","version":"6","unset":true}),
            ),
            (
                "components.pin",
                json!({"component":"swift","version":"../6"}),
            ),
            ("components.rollback", json!({"component":"SWIFT"})),
            ("components.install", json!({"component":"--help"})),
            (
                "components.install",
                json!({"component":"xtool","version":"--json"}),
            ),
            ("components.update", json!({"check":"true"})),
            ("components.update", json!({"component":null})),
            ("components.update_check", json!([])),
            ("sim.create", json!({"name":"-n","device_type":"Phone"})),
            ("sim.create", json!({"name":"Phone","device_type":"--help"})),
            ("sim.create", json!({"name":"Phone","device_type":null})),
            ("sim.create", json!({"name":"Phone","runtime":"-v"})),
            ("sim.list_devicetypes", json!({"unexpected":true})),
            ("sim.delete", json!({"device":" --all"})),
            ("sim.erase", json!({"device":"U1\t"})),
            (
                "sim.run",
                json!({"app_path":"app","open_url":"https://example.invalid/?token=private"}),
            ),
            ("sim.screenshot", json!({"device":"U1","output_path":"-"})),
            ("sim.viewer", json!({"device":"\0"})),
            ("apple.status", json!({"account":""})),
            ("apple.import", json!({"path":"file","kind":"other"})),
            ("apple.remove", json!({"sha256":"a".repeat(63)})),
            ("apple.remove", json!({"sha256":"g".repeat(64)})),
            ("device.usb", json!({"password":"private"})),
            (
                "symbolicate",
                json!({"report_path":"a","binaries":["a",null]}),
            ),
            (
                "symbolicate",
                json!({"report_path":"a","binaries":["--bad"]}),
            ),
            ("sign.verify", json!({"path":"a".repeat(4097)})),
            (
                "upload.preflight",
                json!({"ipa_path":"-","allow_unsigned":1}),
            ),
        ] {
            let response = call(&paths, method, &params);
            assert_eq!(
                response.error.as_ref().unwrap().code,
                "invalid_request",
                "{method}"
            );
            assert!(
                !serde_json::to_string(&response)
                    .unwrap()
                    .contains("private")
            );
        }
        assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
    }
}
