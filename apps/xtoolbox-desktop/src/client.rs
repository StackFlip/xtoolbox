//! Typed RPC client over `0600 STATE/rpc.sock` and validated `PolicyKit`
//! `pkexec` command builder for `xtoolbox-desktop`.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use xtoolbox_core::CoreError;
use xtoolbox_core::apple_store::AppleArtifactRecord;
use xtoolbox_core::dev_onboarding::DeviceWorkflowReport;
use xtoolbox_core::doctor::DoctorReport;
use xtoolbox_core::rpc::{RPC_PROTOCOL_VERSION, RpcRequest, RpcResponse, send_rpc_request};
use xtoolbox_core::runner::{SimDeviceSummary, parse_simctl_devices_json};
use xtoolbox_core::xsim::{POLKIT_INSTALL_ENGINE_ACTION, PreparedRuntimeInfo};

const PKEXEC_TOKEN_LEN_MAX: usize = 64;

const ALLOWED_PKG_MANAGERS: [&str; 4] = ["apt-get", "dnf", "pacman", "zypper"];
const ALLOWED_PKG_ARGS: [&str; 7] = [
    "-y",
    "--noconfirm",
    "--non-interactive",
    "-S",
    "install",
    "podman",
    "usbmuxd",
];
const FORBIDDEN_SHELL_TOKENS: [&str; 9] = [
    "sh", "bash", "dash", "zsh", "fish", "ksh", "env", "sudo", "su",
];

/// Status payload returned by `xtoolbox serve`'s `status` RPC method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusPayload {
    /// Active `xtoolbox` version string.
    pub version: String,
    /// Effective release channel (`stable` or `nightly`).
    pub channel: String,
    /// Whether bare `PATH` shims are enabled.
    pub bare_shims: bool,
    /// Configured container engine (`podman` or `docker`), if set.
    #[serde(default)]
    pub container_engine: Option<String>,
    /// Resolved `DATA` directory path.
    pub data_dir: PathBuf,
    /// Resolved `STATE` directory path.
    pub state_dir: PathBuf,
}

/// Component record returned inside `components.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentEntryPayload {
    /// Managed component identifier (`xtoolbox`, `xtool`, `swift`, `xsim`, `xdev`).
    pub component: String,
    /// Active version, if any.
    #[serde(default)]
    pub active: Option<String>,
    /// Previous version available for rollback, if any.
    #[serde(default)]
    pub previous: Option<String>,
    /// Valid installed versions on disk.
    #[serde(default)]
    pub installed: Vec<String>,
    /// Pinned version from `CONFIG/config.toml`, if any.
    #[serde(default)]
    pub pinned: Option<String>,
    /// Whether offline rollback is currently staged and ready.
    #[serde(default)]
    pub rollback_available: bool,
}

/// Inventory payload returned by `components.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentsPayload {
    /// Effective release channel.
    pub channel: String,
    /// Per-component inventory records.
    pub components: Vec<ComponentEntryPayload>,
}

/// Rollback readiness plan returned by `components.rollback_plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPlanPayload {
    /// Component identifier.
    pub component: String,
    /// Active version, if any.
    #[serde(default)]
    pub active: Option<String>,
    /// Previous version from `previous.json`, if any.
    #[serde(default)]
    pub previous: Option<String>,
    /// Whether the target version directory is staged on disk.
    pub target_installed: bool,
    /// Whether offline rollback can run immediately.
    pub can_rollback: bool,
    /// Exact offline rollback CLI command.
    pub cli_command: String,
    /// Optional reason why rollback is unavailable.
    #[serde(default)]
    pub reason: Option<String>,
}

/// `PolicyKit` engine onboarding plan returned by `policykit.plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyKitPlanPayload {
    /// Canonical `PolicyKit` action ID (`dev.stackflip.xsim.install-engine`).
    pub polkit_action: String,
    /// Classified Linux distribution family.
    pub distro_family: String,
    /// Target package manager (`apt-get`, `dnf`, `pacman`, `zypper`, or `manual`).
    pub package_manager: String,
    /// Validated `pkexec` argument vector.
    #[serde(default)]
    pub pkexec_argv: Vec<String>,
    /// CLI `sudo` command vector.
    #[serde(default)]
    pub cli_sudo_argv: Vec<String>,
    /// Verification command vector.
    #[serde(default)]
    pub verify_argv: Vec<String>,
    /// Whether automated `pkexec` installation is supported for this distro.
    #[serde(default)]
    pub supported: bool,
    /// Whether elevation is required.
    #[serde(default)]
    pub requires_elevation: bool,
}

/// Stage G simulator standby pool status returned by `sim.pool.status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolStatusPayload {
    /// Pool identifier, if provided.
    #[serde(default)]
    pub pool: Option<String>,
    /// Available unleased simulator slots.
    #[serde(default)]
    pub available: u64,
    /// Currently leased simulator slots.
    #[serde(default)]
    pub leased: u64,
    /// Detailed slot metadata entries.
    #[serde(default)]
    pub slots: Vec<serde_json::Value>,
}

/// Keyring capabilities from the daemon. No account identifiers or cookies cross this boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "apple.status IPC returns four independent boolean fields"
)]
pub struct AppleStatusPayload {
    pub keyring_available: bool,
    pub macos_keychain: bool,
    pub dbus_secret_service: bool,
    pub account_supplied: bool,
}

/// Completed offline component rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackResultPayload {
    pub component: String,
    pub rolled_back: bool,
    pub restored_version: String,
    #[serde(default)]
    pub displaced_version: Option<String>,
}

/// Pin persisted by the daemon, or no pin after an unset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinResultPayload {
    pub component: String,
    #[serde(default)]
    pub pinned: Option<String>,
}

/// Simulator created by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimCreatePayload {
    pub name: String,
    pub device_type: String,
    #[serde(default)]
    pub runtime: Option<String>,
    pub udid: String,
}

/// Detached viewer process started by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimViewerPayload {
    pub device: String,
    pub launched: bool,
    pub pid: u32,
}

/// Aggregated snapshot retrieved from `xtoolbox serve` over `STATE/rpc.sock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonSnapshot {
    /// Toolbox status payload.
    pub status: StatusPayload,
    /// Component inventory payload.
    pub components: ComponentsPayload,
    /// Fast non-mutating host diagnostic report.
    pub doctor: DoctorReport,
    /// `PolicyKit` 1-click engine onboarding plan.
    pub policykit_plan: PolicyKitPlanPayload,
    /// Stored Apple Artifacts in `DATA/apple`.
    pub apple_artifacts: Vec<AppleArtifactRecord>,
    /// Discovered prepared iOS runtimes under `DATA/runtimes`.
    pub prepared_runtimes: Vec<PreparedRuntimeInfo>,
    /// Optional capabilities omitted by older daemons.
    pub apple_status: Option<AppleStatusPayload>,
    /// USB workflow readiness, if supported.
    pub usb_readiness: Option<DeviceWorkflowReport>,
    /// Active/available simulator devices (`sim.devices`), if `xsim` is ready.
    pub sim_devices: Vec<SimDeviceSummary>,
    /// Simulator standby pool status (`sim.pool.status`), if available.
    pub pool_status: Option<PoolStatusPayload>,
    /// Non-fatal notice when `xsim` or pool status is not yet available.
    pub sim_notice: Option<String>,
}

/// Validated non-shell `pkexec` command ready for 1-click GUI execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedPkexecCommand {
    /// Executable program (`"pkexec"`).
    pub program: String,
    /// Validated arguments passed directly to `execve` without a shell.
    pub args: Vec<String>,
    /// Verified `PolicyKit` action ID (`dev.stackflip.xsim.install-engine`).
    pub polkit_action: String,
}

impl ValidatedPkexecCommand {
    /// Formats a space-delimited command preview string for display in the UI.
    #[must_use]
    pub fn display_command(&self) -> String {
        let mut parts = Vec::with_capacity(self.args.len().saturating_add(1));
        parts.push(self.program.as_str());
        for arg in &self.args {
            parts.push(arg.as_str());
        }
        parts.join(" ")
    }

    /// Constructs a non-shell [`Command`] targeting `pkexec`.
    #[must_use]
    pub fn to_command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args);
        cmd
    }
}

/// Validates a `PolicyKit` plan and builds an injection-safe [`ValidatedPkexecCommand`].
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if `polkit_action` does not match
/// [`POLKIT_INSTALL_ENGINE_ACTION`], if `pkexec_argv` is empty or does not start
/// with `pkexec`, or if any token violates the strict package-manager allowlist.
pub fn build_pkexec_command(
    plan: &PolicyKitPlanPayload,
) -> Result<ValidatedPkexecCommand, CoreError> {
    if plan.polkit_action != POLKIT_INSTALL_ENGINE_ACTION {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "refusing unexpected PolicyKit action '{}' (expected '{POLKIT_INSTALL_ENGINE_ACTION}')",
                plan.polkit_action
            ),
        });
    }
    let Some((first, tail)) = plan.pkexec_argv.split_first() else {
        return Err(CoreError::ConfigInvalid {
            message: String::from("empty PolicyKit pkexec argv"),
        });
    };
    if first != "pkexec" {
        return Err(CoreError::ConfigInvalid {
            message: format!("pkexec command must start with 'pkexec', got '{first}'"),
        });
    }
    let Some((pkg_mgr, pkg_args)) = tail.split_first() else {
        return Err(CoreError::ConfigInvalid {
            message: String::from("pkexec command is missing target package manager"),
        });
    };
    validate_pkexec_token(pkg_mgr)?;
    if !ALLOWED_PKG_MANAGERS.contains(&pkg_mgr.as_str()) {
        return Err(CoreError::ConfigInvalid {
            message: format!("disallowed package manager '{pkg_mgr}' in pkexec command"),
        });
    }
    validate_pkg_args(pkg_args)?;

    Ok(ValidatedPkexecCommand {
        program: first.clone(),
        args: tail.to_vec(),
        polkit_action: plan.polkit_action.clone(),
    })
}

fn validate_pkg_args(pkg_args: &[String]) -> Result<(), CoreError> {
    if pkg_args.is_empty() {
        return Err(CoreError::ConfigInvalid {
            message: String::from("pkexec package manager invocation has no arguments"),
        });
    }
    let mut saw_podman = false;
    for arg in pkg_args {
        validate_pkexec_token(arg)?;
        if !ALLOWED_PKG_ARGS.contains(&arg.as_str()) {
            return Err(CoreError::ConfigInvalid {
                message: format!("disallowed argument '{arg}' in pkexec command"),
            });
        }
        if arg == "podman" {
            saw_podman = true;
        }
    }
    if !saw_podman {
        return Err(CoreError::ConfigInvalid {
            message: String::from("pkexec onboarding plan must include 'podman'"),
        });
    }
    Ok(())
}

fn validate_pkexec_token(token: &str) -> Result<(), CoreError> {
    if token.is_empty() || token.len() > PKEXEC_TOKEN_LEN_MAX {
        return Err(CoreError::ConfigInvalid {
            message: String::from("pkexec token must be 1..=64 bytes"),
        });
    }
    if FORBIDDEN_SHELL_TOKENS.contains(&token) {
        return Err(CoreError::ConfigInvalid {
            message: format!("forbidden shell/wrapper token '{token}' in pkexec argv"),
        });
    }
    if token.contains("..") || token.contains('/') {
        return Err(CoreError::ConfigInvalid {
            message: format!("path characters are disallowed in pkexec token '{token}'"),
        });
    }
    for ch in token.chars() {
        if ch.is_whitespace() || ch.is_control() || is_shell_meta(ch) {
            return Err(CoreError::ConfigInvalid {
                message: format!("unsafe character in pkexec token '{token}'"),
            });
        }
    }
    Ok(())
}

const fn is_shell_meta(ch: char) -> bool {
    matches!(
        ch,
        ';' | '&'
            | '|'
            | '$'
            | '`'
            | '>'
            | '<'
            | '('
            | ')'
            | '{'
            | '}'
            | '\\'
            | '\''
            | '"'
            | '*'
            | '?'
            | '~'
            | '!'
    )
}

/// Prefer the CLI installed alongside this executable without following a sibling symlink.
#[must_use]
pub fn resolve_xtoolbox_binary(current_exe: Option<&Path>) -> PathBuf {
    current_exe
        .and_then(Path::parent)
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.join("xtoolbox"))
        .filter(|path| path.symlink_metadata().is_ok_and(|meta| meta.is_file()))
        .unwrap_or_else(|| PathBuf::from("xtoolbox"))
}

fn serve_command(binary: &Path, socket: &Path) -> Command {
    let mut command = Command::new(binary);
    command
        .args(["serve", "--socket"])
        .arg(socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for name in [
        "ASC_KEY_ID",
        "ASC_ISSUER_ID",
        "ASC_PRIVATE_KEY_PATH",
        "ASC_MYACINFO",
        "ASC_ITCTX",
    ] {
        command.env_remove(name);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    command
}

/// Starts the local daemon for an interactive window.
///
/// # Errors
/// Returns an I/O error if the reaper thread or CLI cannot start.
pub fn spawn_local_serve_daemon(socket_path: &Path) -> Result<u32, CoreError> {
    let binary = resolve_xtoolbox_binary(std::env::current_exe().ok().as_deref());
    let mut command = serve_command(&binary, socket_path);
    // Start the reaper first so failure to allocate a thread cannot orphan a child.
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .spawn(move || {
            let mut child = command.spawn();
            let pid = child
                .as_mut()
                .map(|process| process.id())
                .map_err(|err| CoreError::io("start xtoolbox serve", binary, err));
            drop(sender.send(pid));
            if let Ok(mut process) = child {
                drop(process.wait());
            }
        })
        .map_err(|err| CoreError::io("start daemon reaper", socket_path, &err))?;
    receiver.recv().map_err(|_| CoreError::ConfigInvalid {
        message: String::from("Could not confirm xtoolbox serve startup"),
    })?
}

/// Waits up to the supplied timeout for the private daemon socket.
#[must_use]
pub fn wait_for_socket_ready(socket_path: &Path, timeout: Duration) -> bool {
    const POLL: Duration = Duration::from_millis(50);
    let start = Instant::now();
    for _ in 0..=timeout.as_nanos().div_ceil(POLL.as_nanos()) {
        if socket_path.symlink_metadata().is_ok_and(|meta| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
                meta.file_type().is_socket() && meta.permissions().mode() & 0o7777 == 0o600
            }
            #[cfg(not(unix))]
            {
                !meta.is_symlink()
            }
        }) {
            return true;
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            break;
        }
        std::thread::sleep(POLL.min(remaining));
    }
    false
}

/// Typed client communicating exclusively with `xtoolbox serve` over `STATE/rpc.sock`.
#[derive(Debug)]
pub struct RpcDaemonClient {
    socket_path: PathBuf,
    next_id: AtomicU64,
}

impl Clone for RpcDaemonClient {
    fn clone(&self) -> Self {
        Self {
            socket_path: self.socket_path.clone(),
            next_id: AtomicU64::new(self.next_id.load(Ordering::Relaxed)),
        }
    }
}

impl RpcDaemonClient {
    /// Creates a client bound to `socket_path` (typically `STATE/rpc.sock`).
    #[must_use]
    pub const fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            next_id: AtomicU64::new(1),
        }
    }

    /// Returns the configured UNIX domain socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Calls `ping` on the daemon.
    ///
    /// # Errors
    ///
    /// Propagates socket transport or RPC error payloads.
    pub fn ping(&self) -> Result<serde_json::Value, CoreError> {
        self.call_json("ping", serde_json::json!({}))
    }

    /// Calls `status` and parses [`StatusPayload`].
    ///
    /// # Errors
    ///
    /// Propagates socket transport, RPC, or JSON decoding errors.
    pub fn status(&self) -> Result<StatusPayload, CoreError> {
        self.call_typed("status", serde_json::json!({}))
    }

    /// Calls `components.list` and parses [`ComponentsPayload`].
    ///
    /// # Errors
    ///
    /// Propagates socket transport, RPC, or JSON decoding errors.
    pub fn components_list(&self) -> Result<ComponentsPayload, CoreError> {
        self.call_typed("components.list", serde_json::json!({}))
    }

    /// Calls `components.rollback_plan` for `component`.
    ///
    /// # Errors
    ///
    /// Propagates socket transport, RPC, or JSON decoding errors.
    pub fn rollback_plan(&self, component: &str) -> Result<RollbackPlanPayload, CoreError> {
        self.call_typed(
            "components.rollback_plan",
            serde_json::json!({ "component": component }),
        )
    }

    /// Calls `components.rollback` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn components_rollback(&self, component: &str) -> Result<RollbackResultPayload, CoreError> {
        self.call_typed("components.rollback", json!({"component":component}))
    }

    /// Calls `components.pin` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn components_pin(
        &self,
        component: &str,
        version: &str,
    ) -> Result<PinResultPayload, CoreError> {
        self.call_typed(
            "components.pin",
            json!({"component":component,"version":version}),
        )
    }

    /// Calls `components.pin` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn components_unpin(&self, component: &str) -> Result<PinResultPayload, CoreError> {
        self.call_typed(
            "components.pin",
            json!({"component":component,"unset":true}),
        )
    }

    /// Calls `components.update_check` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn components_update_check(&self) -> Result<serde_json::Value, CoreError> {
        self.call_json("components.update_check", json!({}))
    }

    /// Calls `components.install` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn components_install(
        &self,
        component: &str,
        version: Option<&str>,
    ) -> Result<serde_json::Value, CoreError> {
        let params = match version {
            Some(version) => json!({"component":component,"version":version}),
            None => json!({"component":component}),
        };
        self.call_json("components.install", params)
    }

    /// Calls `components.update` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn components_update(
        &self,
        component: Option<&str>,
        check_only: bool,
    ) -> Result<serde_json::Value, CoreError> {
        let params = match component {
            Some(component) => json!({"check":check_only,"component":component}),
            None => json!({"check":check_only}),
        };
        self.call_json("components.update", params)
    }

    /// Calls `sim.create` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn sim_create(
        &self,
        name: &str,
        device_type: &str,
        runtime: Option<&str>,
    ) -> Result<SimCreatePayload, CoreError> {
        let params = match runtime {
            Some(runtime) => json!({"name":name,"device_type":device_type,"runtime":runtime}),
            None => json!({"name":name,"device_type":device_type}),
        };
        self.call_typed("sim.create", params)
    }

    /// Calls `sim.delete` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn sim_delete(&self, device: &str) -> Result<serde_json::Value, CoreError> {
        self.call_json("sim.delete", json!({"device":device}))
    }

    /// Calls `sim.erase` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn sim_erase(&self, device: &str) -> Result<serde_json::Value, CoreError> {
        self.call_json("sim.erase", json!({"device":device}))
    }

    /// Calls `sim.viewer` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn sim_viewer(&self, device: &str) -> Result<SimViewerPayload, CoreError> {
        self.call_typed("sim.viewer", json!({"device":device}))
    }

    /// Calls `apple.status` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn apple_status(&self) -> Result<AppleStatusPayload, CoreError> {
        self.call_typed("apple.status", json!({}))
    }

    /// Calls `apple.remove` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn apple_remove(&self, sha256: &str) -> Result<serde_json::Value, CoreError> {
        self.call_json("apple.remove", json!({"sha256":sha256}))
    }

    /// Calls `device.usb` on the local daemon.
    ///
    /// # Errors
    /// Propagates transport, RPC and decoding errors.
    pub fn device_usb(&self) -> Result<DeviceWorkflowReport, CoreError> {
        self.call_typed("device.usb", json!({}))
    }

    /// Calls `doctor` and parses [`DoctorReport`].
    ///
    /// # Errors
    ///
    /// Propagates socket transport, RPC, or JSON decoding errors.
    pub fn doctor(&self) -> Result<DoctorReport, CoreError> {
        self.call_typed("doctor", serde_json::json!({}))
    }

    /// Calls `policykit.plan` and parses [`PolicyKitPlanPayload`].
    ///
    /// # Errors
    ///
    /// Propagates socket transport, RPC, or JSON decoding errors.
    pub fn policykit_plan(&self) -> Result<PolicyKitPlanPayload, CoreError> {
        self.call_typed("policykit.plan", serde_json::json!({}))
    }

    /// Persists the preferred container engine (`podman` or `docker`) via `engine.set`.
    ///
    /// # Errors
    ///
    /// Propagates socket transport or RPC validation errors.
    pub fn engine_set(&self, engine: &str) -> Result<serde_json::Value, CoreError> {
        self.call_json("engine.set", serde_json::json!({ "engine": engine }))
    }

    /// Lists Apple Artifacts via `apple.list`.
    ///
    /// # Errors
    ///
    /// Propagates socket transport, RPC, or JSON decoding errors.
    pub fn apple_list(&self) -> Result<Vec<AppleArtifactRecord>, CoreError> {
        self.call_typed("apple.list", serde_json::json!({}))
    }

    /// Lists prepared iOS simulator runtimes via `runtimes.list`.
    ///
    /// # Errors
    ///
    /// Propagates socket transport, RPC, or JSON decoding errors.
    pub fn runtimes_list(&self) -> Result<Vec<PreparedRuntimeInfo>, CoreError> {
        self.call_typed("runtimes.list", serde_json::json!({}))
    }

    /// Lists simulator devices via `sim.devices`.
    ///
    /// # Errors
    ///
    /// Propagates socket transport, RPC, or JSON decoding errors.
    pub fn sim_devices(&self) -> Result<Vec<SimDeviceSummary>, CoreError> {
        let val = self.call_json("sim.devices", serde_json::json!({}))?;
        let raw = serde_json::to_vec(&val).map_err(|err| CoreError::Json {
            context: "re-encode sim.devices response",
            message: err.to_string(),
        })?;
        parse_simctl_devices_json(&raw)
    }

    /// Boots simulator `device` via `sim.boot`.
    ///
    /// # Errors
    ///
    /// Propagates socket transport or RPC errors.
    pub fn sim_boot(&self, device: &str, fresh: bool) -> Result<serde_json::Value, CoreError> {
        self.call_json(
            "sim.boot",
            serde_json::json!({ "device": device, "fresh": fresh }),
        )
    }

    /// Places a booted simulator in standby via `sim.standby`.
    ///
    /// # Errors
    ///
    /// Propagates socket transport or RPC errors.
    pub fn sim_standby(&self, device: &str) -> Result<serde_json::Value, CoreError> {
        self.call_json("sim.standby", serde_json::json!({ "device": device }))
    }

    /// Prewarms simulator `device` via `sim.prewarm`.
    ///
    /// # Errors
    ///
    /// Propagates socket transport or RPC errors.
    pub fn sim_prewarm(&self, device: &str) -> Result<serde_json::Value, CoreError> {
        self.call_json("sim.prewarm", serde_json::json!({ "device": device }))
    }

    /// Shuts down simulator `device` via `sim.shutdown`.
    ///
    /// # Errors
    ///
    /// Propagates socket transport or RPC errors.
    pub fn sim_shutdown(&self, device: &str) -> Result<serde_json::Value, CoreError> {
        self.call_json("sim.shutdown", serde_json::json!({ "device": device }))
    }

    /// Queries Stage G simulator pool status via `sim.pool.status`.
    ///
    /// # Errors
    ///
    /// Propagates socket transport, RPC, or JSON decoding errors.
    pub fn sim_pool_status(&self) -> Result<PoolStatusPayload, CoreError> {
        self.call_typed("sim.pool.status", serde_json::json!({}))
    }

    /// Requests daemon shutdown via `shutdown`.
    ///
    /// # Errors
    ///
    /// Propagates socket transport or RPC errors.
    pub fn shutdown(&self) -> Result<serde_json::Value, CoreError> {
        self.call_json("shutdown", serde_json::json!({}))
    }

    /// Fetches a full multi-tab snapshot from the daemon over `STATE/rpc.sock`.
    ///
    /// Simulator device/pool queries tolerate missing `xsim` by recording a clear
    /// notice in [`DaemonSnapshot::sim_notice`] instead of failing the snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if core daemon calls (`status`, `components.list`, `doctor`,
    /// `policykit.plan`, `apple.list`, `runtimes.list`) fail.
    pub fn fetch_snapshot(&self) -> Result<DaemonSnapshot, CoreError> {
        let status = self.status()?;
        let components = self.components_list()?;
        let doctor = self.doctor()?;
        let policykit_plan = self.policykit_plan()?;
        let apple_artifacts = self.apple_list()?;
        let prepared_runtimes = self.runtimes_list()?;

        let apple_status = self.apple_status().ok();
        let usb_readiness = self.device_usb().ok();
        let mut notices = Vec::new();
        let sim_devices = match self.sim_devices() {
            Ok(list) => list,
            Err(err) => {
                notices.push(err.to_string());
                Vec::new()
            }
        };
        let pool_status = match self.sim_pool_status() {
            Ok(pool) => Some(pool),
            Err(err) => {
                notices.push(err.to_string());
                None
            }
        };
        notices.dedup();
        let sim_notice = (!notices.is_empty()).then(|| notices.join(" | "));

        Ok(DaemonSnapshot {
            status,
            components,
            doctor,
            policykit_plan,
            apple_artifacts,
            prepared_runtimes,
            apple_status,
            usb_readiness,
            sim_devices,
            pool_status,
            sim_notice,
        })
    }

    fn call_typed<T: DeserializeOwned>(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<T, CoreError> {
        let value = self.call_json(method, params)?;
        serde_json::from_value(value).map_err(|err| CoreError::Json {
            context: "decode typed RPC response",
            message: err.to_string(),
        })
    }

    fn call_json(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, CoreError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = RpcRequest {
            protocol: Some(RPC_PROTOCOL_VERSION),
            id: serde_json::json!(id),
            method: method.to_owned(),
            params,
        };
        let resp: RpcResponse = send_rpc_request(&self.socket_path, &req)?;
        if resp.ok {
            return Ok(resp.result.unwrap_or(serde_json::Value::Null));
        }
        let message = resp.error.map_or_else(
            || String::from("RPC call failed"),
            |err| format!("{}: {}", err.code, err.message),
        );
        Err(CoreError::ConfigInvalid { message })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::thread;

    use tempfile::TempDir;
    use xtoolbox_core::paths::{EnvSnapshot, ToolboxPaths};
    use xtoolbox_core::rpc::{ServeOptions, ServeReport, serve_unix_socket};

    use super::*;

    fn test_paths(dir: &TempDir) -> ToolboxPaths {
        ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap()
    }

    fn start_daemon(
        paths: ToolboxPaths,
        max_requests: u64,
    ) -> (RpcDaemonClient, thread::JoinHandle<ServeReport>) {
        let sock = paths.rpc_socket_path();
        let handle = thread::spawn(move || {
            serve_unix_socket(
                &paths,
                &ServeOptions {
                    socket_path: None,
                    max_requests: Some(max_requests),
                },
            )
            .unwrap()
        });

        assert!(wait_for_socket_ready(&sock, Duration::from_secs(2)));
        let mode = fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        (RpcDaemonClient::new(sock), handle)
    }

    #[cfg(unix)]
    #[test]
    fn rpc_daemon_client_reads_live_0600_unix_socket_snapshot() {
        let dir = TempDir::new().unwrap();
        let (client, handle) = start_daemon(test_paths(&dir), 13);
        let snapshot = client.fetch_snapshot().unwrap();
        assert_eq!(snapshot.components.components.len(), 5);
        assert_eq!(
            snapshot.policykit_plan.polkit_action,
            POLKIT_INSTALL_ENGINE_ACTION
        );
        let notice = snapshot.sim_notice.unwrap();
        let messages: Vec<_> = notice.split(" | ").collect();
        assert!(messages.len() == 1 || messages.first() != messages.last());
        assert!(!snapshot.apple_status.unwrap().account_supplied);
        assert_eq!(snapshot.usb_readiness.unwrap().transport, "usb");

        let eng = client.engine_set("docker").unwrap();
        assert_eq!(eng["container_engine"], "docker");
        let rb = client.rollback_plan("xtool").unwrap();
        assert!(!rb.can_rollback);
        assert!(
            client.shutdown().unwrap()["shutting_down"]
                .as_bool()
                .unwrap()
        );

        let report = handle.join().unwrap();
        assert_eq!(report.requests_served, 13);
        assert!(report.shutdown_requested);
        assert!(!client.socket_path().exists());
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn install_mock_xsim(paths: &ToolboxPaths) -> PathBuf {
        use xtoolbox_core::manifest::ComponentId;
        use xtoolbox_core::store::{ComponentStore, InstallSentinel};

        assert_eq!(
            xtoolbox_core::xsim::resolve_xsim_bin_override().unwrap(),
            None
        );
        let store = ComponentStore::new(paths);
        let lock = store.acquire_lock(ComponentId::Xsim).unwrap();
        let staging = paths.component_dir(ComponentId::Xsim).join(".stage-dev");
        let bin = staging.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("xsim");
        let script = r#"#!/bin/sh
[ "$#" -eq 3 ] || exit 1
printf '%s\n' "$*" >> "$0.calls"
"#;
        fs::write(&exe, script).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        let sentinel = InstallSentinel {
            version: String::from("0.1.0-dev"),
            sha256: "a".repeat(64),
            bytes: script.len() as u64,
            source_url: String::from("https://example.invalid/xsim"),
            installed_at_unix: 1_700_000_000,
        };
        let installed = store
            .commit_staged_dir(&lock, ComponentId::Xsim, &staging, &sentinel)
            .unwrap();
        store
            .activate(&lock, ComponentId::Xsim, &sentinel.version, 2, false)
            .unwrap();
        installed.join("bin/xsim.calls")
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn standby_and_prewarm_forward_only_valid_devices_over_private_socket() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let calls = install_mock_xsim(&paths);
        let (client, handle) = start_daemon(paths, 5);

        assert_eq!(
            client.sim_standby("U1").unwrap(),
            serde_json::json!({"device": "U1", "standby": true})
        );
        assert_eq!(
            client.sim_prewarm("U2").unwrap(),
            serde_json::json!({"device": "U2", "prewarmed": true})
        );
        for result in [client.sim_standby("--fresh"), client.sim_prewarm("")] {
            let error = result.unwrap_err();
            assert!(error.to_string().contains("invalid_request"));
        }
        client.shutdown().unwrap();
        assert_eq!(handle.join().unwrap().requests_served, 5);
        assert_eq!(
            fs::read_to_string(calls).unwrap(),
            "simctl standby U1\nsimctl prewarm U2\n"
        );
        assert!(!client.socket_path().exists());
    }

    #[test]
    fn pkexec_builder_accepts_valid_plans_and_rejects_injection_and_bad_actions() {
        let valid = PolicyKitPlanPayload {
            polkit_action: String::from(POLKIT_INSTALL_ENGINE_ACTION),
            distro_family: String::from("debian-ubuntu"),
            package_manager: String::from("apt-get"),
            pkexec_argv: vec![
                String::from("pkexec"),
                String::from("apt-get"),
                String::from("install"),
                String::from("-y"),
                String::from("podman"),
                String::from("usbmuxd"),
            ],
            cli_sudo_argv: Vec::new(),
            verify_argv: Vec::new(),
            supported: true,
            requires_elevation: true,
        };
        let built = build_pkexec_command(&valid).unwrap();
        assert_eq!(
            built.display_command(),
            "pkexec apt-get install -y podman usbmuxd"
        );

        let mut bad_action = valid.clone();
        bad_action.polkit_action = String::from("org.evil.root");
        assert!(build_pkexec_command(&bad_action).is_err());

        for bad_argv in [
            vec![],
            vec![
                String::from("sudo"),
                String::from("apt-get"),
                String::from("podman"),
            ],
            vec![
                String::from("pkexec"),
                String::from("sh"),
                String::from("-c"),
                String::from("id"),
            ],
            vec![
                String::from("pkexec"),
                String::from("apt-get"),
                String::from("install"),
                String::from("podman;id"),
            ],
            vec![
                String::from("pkexec"),
                String::from("apt-get"),
                String::from("install"),
                String::from("podman usbmuxd"),
            ],
            vec![
                String::from("pkexec"),
                String::from("apt-get"),
                String::from("install"),
                String::from("-y"),
                String::from("curl"),
            ],
        ] {
            let mut bad_plan = valid.clone();
            bad_plan.pkexec_argv = bad_argv;
            assert!(build_pkexec_command(&bad_plan).is_err());
        }
    }

    #[test]
    fn startup_uses_only_regular_siblings_and_strips_upload_credentials() {
        let dir = TempDir::new().unwrap();
        let exe = dir.path().join("xtoolbox-desktop");
        let sibling = dir.path().join("xtoolbox");
        let fallback = Path::new("xtoolbox");
        assert_eq!(resolve_xtoolbox_binary(None), fallback);
        assert_eq!(resolve_xtoolbox_binary(Some(&exe)), fallback);
        fs::write(&exe, "").unwrap();
        std::os::unix::fs::symlink(&exe, &sibling).unwrap();
        assert_eq!(resolve_xtoolbox_binary(Some(&exe)), fallback);
        fs::remove_file(&sibling).unwrap();
        fs::write(&sibling, "").unwrap();
        assert_eq!(resolve_xtoolbox_binary(Some(&exe)), sibling);
        let cmd = serve_command(&sibling, Path::new("private socket"));
        assert_eq!(cmd.get_program(), sibling);
        assert!(cmd.get_args().eq(["serve", "--socket", "private socket"]));
        for key in [
            "ASC_KEY_ID",
            "ASC_ISSUER_ID",
            "ASC_PRIVATE_KEY_PATH",
            "ASC_MYACINFO",
            "ASC_ITCTX",
        ] {
            assert!(
                cmd.get_envs()
                    .any(|(name, value)| name == key && value.is_none())
            );
        }
    }

    #[test]
    fn readiness_rejects_missing_public_or_redirected_socket() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("daemon");
        assert!(!wait_for_socket_ready(&path, Duration::from_millis(1)));
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(!wait_for_socket_ready(&path, Duration::ZERO));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(wait_for_socket_ready(&path, Duration::ZERO));
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(path, &alias).unwrap();
        assert!(!wait_for_socket_ready(&alias, Duration::ZERO));
    }

    #[test]
    fn component_pins_round_trip_and_missing_rollback_is_nonfatal() {
        let dir = TempDir::new().unwrap();
        let (client, handle) = start_daemon(test_paths(&dir), 8);
        assert!(client.components_rollback("xtool").is_err());
        assert!(client.components_pin("xtool", "../bad").is_err());
        let pin = client.components_pin("xtool", "1.2.3").unwrap();
        assert_eq!(pin.pinned.as_deref(), Some("1.2.3"));
        let summary = client.components_update_check().unwrap();
        assert!(summary["updates"].is_null());
        assert_eq!(client.components_unpin("xtool").unwrap().pinned, None);
        assert!(client.apple_remove("invalid").is_err());
        assert!(client.sim_delete("--all").is_err());
        client.shutdown().unwrap();
        assert_eq!(handle.join().unwrap().requests_served, 8);
    }

    #[test]
    fn older_daemon_can_lack_both_optional_probes() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::net::UnixListener;
        use xtoolbox_core::rpc::dispatch_rpc_request;

        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let socket = dir.path().join("legacy.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let handle = thread::spawn(move || {
            for stream in listener.incoming().take(10) {
                let mut stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let line = line
                    .replace("apple.status", "unknown")
                    .replace("device.usb", "unknown");
                let (reply, _) = dispatch_rpc_request(&paths, &line);
                serde_json::to_writer(&stream, &reply).unwrap();
                writeln!(stream).unwrap();
            }
        });
        let snapshot = RpcDaemonClient::new(socket).fetch_snapshot().unwrap();
        assert_eq!(snapshot.apple_status, None);
        assert_eq!(snapshot.usb_readiness, None);
        assert_eq!(snapshot.components.components.len(), 5);
        handle.join().unwrap();
    }

    fn mutation_fixtures() -> [(&'static str, serde_json::Value, serde_json::Value); 10] {
        let device = json!({"device":"U1"});
        let create = json!({"name":"Test","device_type":"phone"});
        let created = json!({"name":"Test","device_type":"phone","udid":"U1"});
        [
            (
                "components.install",
                json!({"component":"swift"}),
                json!({}),
            ),
            (
                "components.install",
                json!({"component":"swift","version":"6.0"}),
                json!({}),
            ),
            ("components.update", json!({"check":true}), json!({})),
            (
                "components.update",
                json!({"component":"swift","check":false}),
                json!({}),
            ),
            (
                "components.rollback",
                json!({"component":"swift"}),
                json!({"component":"swift","rolled_back":true,"restored_version":"6.0"}),
            ),
            ("sim.create", create, created.clone()),
            (
                "sim.create",
                json!({"name":"Test","device_type":"phone","runtime":"ios"}),
                created,
            ),
            (
                "sim.viewer",
                device.clone(),
                json!({"device":"U1","launched":true,"pid":123}),
            ),
            ("sim.erase", device.clone(), json!({"erased":true})),
            ("sim.delete", device, json!({"deleted":true})),
        ]
    }

    #[test]
    fn mutation_requests_omit_absent_parameters_and_decode_typed_results() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::net::UnixListener;

        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("fixture.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let handle = thread::spawn(move || {
            for (method, params, result) in mutation_fixtures() {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let request: RpcRequest = serde_json::from_str(&line).unwrap();
                assert_eq!(request.method, method);
                assert_eq!(request.params, params);
                let reply = json!({"id":request.id,"protocol":RPC_PROTOCOL_VERSION,"ok":true,"result":result});
                writeln!(stream, "{reply}").unwrap();
            }
        });
        let client = RpcDaemonClient::new(socket);
        client.components_install("swift", None).unwrap();
        client.components_install("swift", Some("6.0")).unwrap();
        client.components_update(None, true).unwrap();
        client.components_update(Some("swift"), false).unwrap();
        assert_eq!(
            client
                .components_rollback("swift")
                .unwrap()
                .restored_version,
            "6.0"
        );
        for runtime in [None, Some("ios")] {
            assert_eq!(
                client.sim_create("Test", "phone", runtime).unwrap().udid,
                "U1"
            );
        }
        assert_eq!(client.sim_viewer("U1").unwrap().pid, 123);
        assert_eq!(client.sim_erase("U1").unwrap()["erased"], true);
        assert_eq!(client.sim_delete("U1").unwrap()["deleted"], true);
        handle.join().unwrap();
    }
}
