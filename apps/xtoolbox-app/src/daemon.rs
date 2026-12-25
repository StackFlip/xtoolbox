//! Typed local daemon client communicating exclusively with `xtoolbox serve`
//! over `0600 STATE/rpc.sock`, plus detached daemon auto-start and `--dry-run`.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use xtoolbox_core::apple_store::AppleArtifactRecord;
use xtoolbox_core::dev_onboarding::{DeviceWorkflowReport, IpsSymbolicationReport};
use xtoolbox_core::doctor::DoctorReport;
use xtoolbox_core::manifest::ComponentId;
use xtoolbox_core::paths::{
    ENV_XTOOLBOX_CACHE_DIR, ENV_XTOOLBOX_CONFIG_DIR, ENV_XTOOLBOX_DATA_DIR, ENV_XTOOLBOX_HOME,
    ENV_XTOOLBOX_STATE_DIR, ToolboxPaths,
};
use xtoolbox_core::rpc::{RPC_PROTOCOL_VERSION, RpcRequest, RpcResponse, send_rpc_request};
use xtoolbox_core::runner::{RunOutcome, SimDeviceSummary, parse_simctl_devices_json};
use xtoolbox_core::xsim::{ContainerEngine, PreparedRuntimeInfo};
use xtoolbox_core::{CoreError, validate_version_str};

use crate::setup_flow::build_validated_pkexec_command;

/// Default wait timeout when auto-starting `xtoolbox serve` for the GUI shell.
pub const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(4);

/// Isolated `WebView` sign-in helper binary name shipped beside `xtoolbox-app`.
pub const APPLE_AUTH_HELPER_NAME: &str = "xtoolbox-apple-auth";

/// Non-secret outcome returned by running `xtoolbox-apple-auth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppleWebViewAuthOutcome {
    /// `WebView` sign-in completed and cookies were persisted to OS keyring under `account`.
    SignedIn {
        /// Non-secret Apple Account label saved in OS keyring and `<CONFIG>/desktop.toml`.
        account: String,
    },
    /// User closed the `WebView` window before sign-in finished.
    Cancelled,
}

/// Status payload returned by `xtoolbox serve`'s `status` RPC method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatusPayload {
    /// Active `xtoolbox` CLI version string.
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
pub struct ComponentEntrySummary {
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
pub struct ComponentsSummaryPayload {
    /// Effective release channel.
    pub channel: String,
    /// Per-component inventory records.
    pub components: Vec<ComponentEntrySummary>,
}

/// Aggregated shell snapshot fetched asynchronously from `xtoolbox serve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonShellSnapshot {
    /// Toolbox status payload.
    pub status: DaemonStatusPayload,
    /// Managed component inventory.
    pub components: ComponentsSummaryPayload,
    /// Non-mutating host diagnostic report.
    pub doctor: DoctorReport,
    /// Stored Apple Artifacts in `DATA/apple`.
    pub apple_artifacts: Vec<AppleArtifactRecord>,
    /// Sanitized failure from `apple.list` when the inventory is unavailable.
    pub apple_artifacts_error: Option<String>,
    /// Discovered prepared iOS runtimes under `DATA/runtimes`.
    pub prepared_runtimes: Vec<PreparedRuntimeInfo>,
    /// Sanitized failure from `runtimes.list` when the inventory is unavailable.
    pub prepared_runtimes_error: Option<String>,
    /// Native Apple `CoreSimulator` runtimes discovered via `sim.runtimes` on macOS.
    pub native_sim_runtimes: Vec<SimRuntimeSummary>,
    /// Sanitized failure from `sim.runtimes` on macOS when the native inventory is unavailable.
    pub native_sim_runtimes_error: Option<String>,
}

/// Supported `CoreSimulator` device type descriptor from the runtime or device type list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimDeviceTypeInfo {
    /// Apple `CoreSimulator` device type identifier (for example `com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro`).
    pub identifier: String,
    /// Human-readable device model label (for example `iPhone 16 Pro`).
    pub name: String,
    /// Optional product family label (`iPhone`, `iPad`, `Apple Watch`, `Apple TV`, `Apple Vision`).
    #[serde(default)]
    pub product_family: Option<String>,
}

impl SimDeviceTypeInfo {
    /// Builds a [`SimDeviceTypeInfo`] from a `CoreSimulator` device type identifier.
    #[must_use]
    pub fn from_identifier(id: &str) -> Self {
        let clean = id.trim();
        Self {
            identifier: clean.to_owned(),
            name: format_device_type_label(clean),
            product_family: infer_device_product_family(clean),
        }
    }
}

/// Runtime entry normalized from `sim.runtimes` (`simctl list runtimes --json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimRuntimeSummary {
    /// Apple `CoreSimulator` runtime identifier (for example `com.apple.CoreSimulator.SimRuntime.iOS-26-5`).
    pub identifier: String,
    /// Human-readable runtime name (for example `iOS 26.5`).
    pub name: String,
    /// Dotted runtime version string.
    pub version: String,
    /// Optional runtime build string.
    #[serde(default)]
    pub build_version: Option<String>,
    /// Optional platform identifier (for example `iOS`, `tvOS`, `watchOS`, `xrOS`).
    #[serde(default)]
    pub platform: Option<String>,
    /// Supported `CoreSimulator` device type descriptors advertised by this runtime, if present.
    #[serde(default)]
    pub supported_device_types: Vec<SimDeviceTypeInfo>,
    /// Whether `simctl` marks this runtime as available.
    pub available: bool,
}

/// Result returned by `sim.clone`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimClonePayload {
    /// Source simulator device UDID or name.
    pub device: String,
    /// Display name assigned to the cloned simulator device.
    pub new_name: String,
    /// Newly created clone simulator UDID, if reported.
    #[serde(default)]
    pub udid: Option<String>,
    /// `true` when cloning succeeded.
    #[serde(default)]
    pub cloned: bool,
}

/// Classification of an installed simulator application (`ApplicationType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SimAppType {
    /// User-installed application bundle.
    User,
    /// Built-in Apple system application bundle.
    System,
    /// Unspecified or unrecognized application type.
    Unknown,
}

/// Installed simulator application normalized from `sim.listapps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimInstalledApp {
    /// Application `CFBundleIdentifier`.
    pub bundle_id: String,
    /// Human-readable application display name (`CFBundleDisplayName` / `CFBundleName`).
    pub display_name: String,
    /// Optional bundle version (`CFBundleShortVersionString` / `CFBundleVersion`).
    #[serde(default)]
    pub version: Option<String>,
    /// Whether the application is a user, system, or unknown app.
    pub app_type: SimAppType,
}

/// Supported keychain mutations accepted by `sim.keychain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimKeychainAction {
    /// Trust a root CA certificate in the simulator keychain (`add-root-cert`).
    AddRootCert,
    /// Add a certificate to the simulator keychain (`add-cert`).
    AddCert,
    /// Reset the simulator keychain (`reset`).
    Reset,
}

impl SimKeychainAction {
    /// Returns the canonical `simctl keychain` action name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AddRootCert => "add-root-cert",
            Self::AddCert => "add-cert",
            Self::Reset => "reset",
        }
    }
}

/// Normalized standby pool slot summary parsed from `sim.pool.status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimPoolSlotSummary {
    /// Active lease identifier when the slot is leased and valid.
    #[serde(default)]
    pub lease_id: Option<String>,
    /// Simulator device UDID assigned to the slot, if present.
    #[serde(default)]
    pub udid: Option<String>,
    /// Lease owner label, if present.
    #[serde(default)]
    pub owner: Option<String>,
    /// Normalized slot state (`leased`, `ready`, or backend-provided state).
    pub state: String,
    /// Optional lease expiration timestamp string.
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// Confirmation payload returned by `sim.pool.release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimPoolReleasePayload {
    /// Released lease identifier.
    pub lease_id: String,
    /// `true` when the backend confirmed lease release.
    pub released: bool,
}

/// Result returned by `sim.create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimCreatePayload {
    /// Human-readable simulator name.
    pub name: String,
    /// Target `CoreSimulator` device type identifier.
    pub device_type: String,
    /// Optional explicit `CoreSimulator` runtime identifier.
    #[serde(default)]
    pub runtime: Option<String>,
    /// Newly created simulator device UDID.
    pub udid: String,
}

/// Detached viewer launch confirmation returned by `sim.viewer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimViewerPayload {
    /// Target simulator device UDID.
    pub device: String,
    /// `true` when the viewer process spawned successfully.
    pub launched: bool,
    /// Detached child process identifier.
    pub pid: u32,
}

/// Simulator standby pool summary returned by `sim.pool.status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimPoolStatusPayload {
    /// Pool identifier, if provided.
    #[serde(default)]
    pub pool: Option<String>,
    /// Available unleased simulator slots.
    #[serde(default)]
    pub available: u64,
    /// Currently leased simulator slots.
    #[serde(default)]
    pub leased: u64,
    /// Raw slot descriptors returned by the backend.
    #[serde(default)]
    pub slots: Vec<serde_json::Value>,
}

/// Standby pool snapshot state decoded for the Simulators view (`0` bools).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimPoolState {
    /// `sim.pool.status` succeeded and returned current slot availability.
    Ready(SimPoolStatusPayload),
    /// `sim.pool.status` failed or is unsupported by the active `xsim` release.
    Unavailable(String),
}

/// Context classifying a simulator RPC error for bounded, user-facing diagnostics (`0` bools).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimErrorContext {
    /// Listing simulator devices (`sim.devices`).
    Devices,
    /// Saving Linux container engine preference (`engine.set`).
    ContainerEngine,
    /// Installing and launching a `.app` bundle (`sim.run`).
    RunApp,
    /// Cloning a simulator device (`sim.clone`).
    Clone,
    /// Listing installed applications (`sim.listapps`).
    ListApps,
    /// Terminating a running application (`sim.terminate`).
    Terminate {
        /// Target application `CFBundleIdentifier`.
        bundle_id: String,
    },
    /// Updating or resetting the simulator keychain (`sim.keychain`).
    Keychain,
    /// Querying standby pool status (`sim.pool.status`).
    PoolStatus,
    /// Releasing a standby pool lease (`sim.pool.release`).
    PoolRelease,
    /// Booting, shutting down, prewarming, erasing, deleting, or launching viewer.
    DeviceAction,
    /// Opening a URL inside a booted simulator (`sim.openurl`).
    OpenUrl,
    /// Listing simulator runtimes (`sim.runtimes`).
    Runtimes,
    /// Creating a new simulator device (`sim.create`).
    Create,
    /// Capturing a simulator screenshot (`sim.screenshot`).
    Screenshot,
}

/// Aggregated snapshot for the Workspace / Simulators view over `STATE/rpc.sock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimSnapshotPayload {
    /// Simulator devices from `sim.devices`.
    pub devices: Vec<SimDeviceSummary>,
    /// Available/installed simulator runtimes from `sim.runtimes`.
    pub runtimes: Vec<SimRuntimeSummary>,
    /// Discovered iPhone and iPad models for runtimes without a support list.
    pub device_types: Vec<SimDeviceTypeInfo>,
    /// Non-fatal error when `sim.runtimes` failed while `sim.devices` succeeded.
    pub runtimes_error: Option<String>,
    /// Standby pool summary or unavailability status (`None` on macOS).
    pub pool: Option<SimPoolState>,
}

/// Streaming MD5/SHA-256 digests decoded from `upload.preflight` / `sign.verify`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IpaChecksumsSummary {
    /// Lowercase hex MD5 digest (32 chars).
    pub md5_hex: String,
    /// Lowercase hex SHA-256 digest (64 chars).
    pub sha256_hex: String,
    /// Exact hashed archive byte size.
    pub file_size: u64,
}

/// Non-secret `.ipa` metadata decoded from `upload.preflight` and `.ipa` `sign.verify`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IpaInspectSummary {
    /// Archive base filename.
    pub file_name: String,
    /// Total file size in bytes.
    pub file_size: u64,
    /// Relative bundle directory inside the archive (`Payload/<App>.app`).
    pub app_bundle_dir: String,
    /// `CFBundleIdentifier` from `Info.plist`.
    pub bundle_id: String,
    /// `CFBundleShortVersionString` from `Info.plist`.
    pub short_version: String,
    /// `CFBundleVersion` build string from `Info.plist`.
    pub bundle_version: String,
    /// Target App Store Connect platform (`IOS`, `MAC_OS`, `TV_OS`, `VISION_OS`).
    pub platform: String,
    /// Whether `Payload/<App>.app/_CodeSignature` was present.
    pub has_code_signature: bool,
    /// Whether `Payload/<App>.app/embedded.mobileprovision` was present.
    pub has_mobileprovision: bool,
    /// Total ZIP entry count observed.
    pub entry_count: u64,
    /// Streaming MD5 and SHA-256 checksums.
    pub checksums: IpaChecksumsSummary,
}

/// Host credential readiness indicator returned by `upload.preflight` (presence only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialReadiness {
    /// Required host environment variables/session indicators are present.
    Ready,
    /// Required host credentials were not detected.
    NotConfigured,
}

/// Aggregated host credential presence decoded from `upload.preflight` (0 bools, no secret values).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadAuthReadiness {
    /// Readiness for Team App Store Connect API keys (`v1`).
    pub team_api_key: CredentialReadiness,
    /// Readiness for Individual App Store Connect API keys (`v1`).
    pub individual_api_key: CredentialReadiness,
    /// Readiness for Apple Account cookie sessions (`iris`).
    pub iris_session: CredentialReadiness,
    /// Names of non-empty credential env vars detected by the daemon (never values).
    pub present_env_vars: Vec<&'static str>,
}

/// Structured result returned by `upload.preflight`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadPreflightPayload {
    /// Inspected `.ipa` metadata and checksums.
    pub ipa: IpaInspectSummary,
    /// Non-secret host upload credential readiness.
    pub auth: UploadAuthReadiness,
}

/// Cryptographic `.app` signature verification report decoded from `sign.verify`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AppSignVerifyReport {
    /// Report schema version.
    pub schema_version: u32,
    /// Execution mode (`verified`).
    pub mode: String,
    /// Verified `.app` bundle directory path.
    pub app_dir: String,
    /// `CFBundleIdentifier` from `Info.plist`.
    pub bundle_identifier: String,
    /// `CFBundleExecutable` name.
    pub executable_name: String,
    /// Selected Team ID embedded in `CodeDirectory`.
    pub team_identifier: String,
    /// Lowercase hex SHA-256 of the `CodeDirectory` blob (`CDHash`).
    pub code_directory_sha256: String,
    /// Lowercase hex SHA-256 of `_CodeSignature/CodeResources`.
    pub code_resources_sha256: String,
    /// Number of sealed resource files in `CodeResources` `files2`.
    pub sealed_resource_count: u64,
    /// Byte length of the Mach-O `LC_CODE_SIGNATURE` `SuperBlob`.
    pub superblob_bytes: u64,
    /// Output `.ipa` path if reported.
    #[serde(default)]
    pub output_ipa: Option<String>,
    /// Whether cryptographic and profile verification succeeded.
    pub verified: bool,
}

/// Normalized response returned by `sign.verify`, keeping `.ipa` archive inspection
/// explicitly distinct from cryptographic `.app` distribution signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignVerifyPayload {
    /// Full cryptographic verification report for an extracted `.app` bundle.
    AppBundle(AppSignVerifyReport),
    /// Non-cryptographic archive inspection result for an `.ipa` file.
    IpaArchiveInspection(IpaInspectSummary),
}

/// Unified command/tool entry decoded from `schema.list` (`format = "all"`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SchemaCommandSummary {
    /// Canonical dot-delimited command identifier.
    pub id: String,
    /// Canonical `xtoolbox` CLI invocation string.
    pub cli_command: String,
    /// Line-delimited JSON RPC method name on `STATE/rpc.sock`.
    pub rpc_method: String,
    /// Model Context Protocol tool name.
    pub mcp_tool: String,
    /// Lowercase functional domain category (`toolbox`, `onboarding`, etc.).
    pub category: String,
    /// Concise summary of what the command does.
    pub summary: String,
    /// `true` when the command does not mutate local or simulator state.
    pub read_only: bool,
    /// `true` when the command terminates processes or alters state destructively.
    pub destructive: bool,
}

/// Strict decoded response from `schema.list` (`format = "all"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaListPayload {
    /// Unified command schema format version.
    pub schema_version: u32,
    /// Expected number of command entries.
    pub count: u64,
    /// Decoded command/tool catalog entries.
    pub commands: Vec<SchemaCommandSummary>,
}

/// Live refresh payload for the **Workspace / Tools & MCP** page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsSnapshotPayload {
    /// Refreshed host diagnostic checks (`doctor`).
    pub doctor: Result<DoctorReport, String>,
    /// Live USB `usbmuxd` and planned workflow report (`device.usb`).
    pub usb: Result<DeviceWorkflowReport, String>,
    /// Live unified command & MCP tool catalog (`schema.list`).
    pub schema: Result<SchemaListPayload, String>,
}

/// Concise summary parsed from `components.update_check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCheckSummary {
    /// Release channel checked.
    pub channel: String,
    /// Per-component identifiers (`xtool`, `swift`, `xdev`, `xtoolbox`) with available updates.
    pub updatable_components: BTreeSet<String>,
    /// `true` when the daemon had a matching cached manifest for `channel`.
    pub manifest_cached: bool,
    /// Short human-readable summary suitable for a status toast and Overview subtitle.
    pub message: String,
}

impl UpdateCheckSummary {
    /// Number of installed, unpinned components with updates available.
    #[must_use]
    pub fn updates_available(&self) -> usize {
        self.updatable_components.len()
    }
}

/// Machine-readable probe report emitted by `xtoolbox-app --dry-run --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunProbeReport {
    /// Whether `STATE/rpc.sock` answered cleanly.
    pub connected: bool,
    /// Target UNIX socket path probed.
    pub socket_path: PathBuf,
    /// Resolved `DATA` directory path.
    pub data_dir: PathBuf,
    /// Resolved `CONFIG` directory path.
    pub config_dir: PathBuf,
    /// Daemon CLI version when connected.
    pub version: Option<String>,
    /// Effective update channel reported by daemon when connected.
    pub channel: Option<String>,
    /// Bare `PATH` shim toggle reported by daemon when connected.
    pub bare_shims: Option<bool>,
    /// Number of managed components reported by `components.list`.
    pub component_count: usize,
    /// Number of Apple Artifacts stored locally.
    pub artifact_count: usize,
    /// Number of prepared iOS runtimes discovered.
    pub runtime_count: usize,
    /// Non-fatal connection/probe error when offline.
    pub error: Option<String>,
}

/// Live connection state displayed across the desktop chrome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonConnectionState {
    /// Initial or manual RPC fetch is in flight.
    Connecting,
    /// Connected to a live `0600` daemon socket.
    Connected(Box<DaemonShellSnapshot>),
    /// Daemon socket unreachable or refused connection (local settings remain usable).
    Offline(String),
}

fn is_regular_file(path: &Path) -> bool {
    path.is_file()
}

fn is_unlinked_helper(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|meta| meta.is_file())
}

/// Resolves the `xtoolbox` CLI executable, checking sibling binary, `DATA/bin/xtoolbox`,
/// and workspace ancestor `target/{debug,release}/xtoolbox` directories. Managed CLI Shims may be symlinks.
#[must_use]
pub fn resolve_xtoolbox_binary(
    current_exe: Option<&Path>,
    paths: Option<&ToolboxPaths>,
) -> PathBuf {
    if let Some(exe) = current_exe {
        if let Some(parent) = exe.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            let sibling = parent.join("xtoolbox");
            if is_regular_file(&sibling) {
                return sibling;
            }
        }
        if let Some(found) = find_workspace_xtoolbox_binary(exe) {
            return found;
        }
    }
    if let Some(bin_path) = paths.map(|p| p.bin_dir().join("xtoolbox"))
        && is_regular_file(&bin_path)
    {
        return bin_path;
    }
    PathBuf::from("xtoolbox")
}

fn find_workspace_xtoolbox_binary(exe: &Path) -> Option<PathBuf> {
    let prefer_release = exe
        .components()
        .any(|part| part.as_os_str() == std::ffi::OsStr::new("release"));
    let profiles = if prefer_release {
        ["release", "debug"]
    } else {
        ["debug", "release"]
    };
    let mut cursor = exe.parent();
    for _ in 0..6 {
        let dir = cursor?;
        for profile in profiles {
            let candidate = dir.join("target").join(profile).join("xtoolbox");
            if is_regular_file(&candidate) {
                return Some(candidate);
            }
        }
        cursor = dir.parent();
    }
    None
}

/// Resolves the isolated `xtoolbox-apple-auth` `WebView` helper executable, checking
/// sibling binary, workspace `apps/xtoolbox-apple-auth/target/{debug,release}`,
/// and `DATA/bin/xtoolbox-apple-auth` (non-symlinks only).
#[must_use]
pub fn resolve_apple_auth_helper(
    current_exe: Option<&Path>,
    paths: Option<&ToolboxPaths>,
) -> PathBuf {
    if let Some(exe) = current_exe {
        if let Some(parent) = exe.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            let sibling = parent.join(APPLE_AUTH_HELPER_NAME);
            if is_unlinked_helper(&sibling) {
                return sibling;
            }
        }
        if let Some(found) = find_workspace_apple_auth_helper(exe) {
            return found;
        }
    }
    if let Some(bin_path) = paths.map(|p| p.bin_dir().join(APPLE_AUTH_HELPER_NAME))
        && is_unlinked_helper(&bin_path)
    {
        return bin_path;
    }
    PathBuf::from(APPLE_AUTH_HELPER_NAME)
}

fn find_workspace_apple_auth_helper(exe: &Path) -> Option<PathBuf> {
    let prefer_release = exe
        .components()
        .any(|part| part.as_os_str() == std::ffi::OsStr::new("release"));
    let profiles = if prefer_release {
        ["release", "debug"]
    } else {
        ["debug", "release"]
    };
    let mut cursor = exe.parent();
    for _ in 0..6 {
        let dir = cursor?;
        for profile in profiles {
            let candidate = dir
                .join("apps")
                .join(APPLE_AUTH_HELPER_NAME)
                .join("target")
                .join(profile)
                .join(APPLE_AUTH_HELPER_NAME);
            if is_unlinked_helper(&candidate) {
                return Some(candidate);
            }
        }
        cursor = dir.parent();
    }
    None
}

#[derive(Deserialize)]
struct AppleAuthHelperJson {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    cancelled: bool,
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// Parses JSON output from `xtoolbox-apple-auth` without exposing raw secret tokens.
///
/// # Errors
///
/// Returns a redacted [`CoreError`] when the helper failed or emitted unusable output.
pub fn parse_apple_webview_auth_output(
    stdout: &[u8],
    stderr: &[u8],
    status_code: Option<i32>,
) -> Result<AppleWebViewAuthOutcome, CoreError> {
    let text = std::str::from_utf8(stdout).unwrap_or_default();
    if let Some(last_line) = text.lines().rev().map(str::trim).find(|l| !l.is_empty())
        && let Ok(parsed) = serde_json::from_str::<AppleAuthHelperJson>(last_line)
    {
        if parsed.ok
            && let Some(account) = parsed.account.filter(|a| !a.trim().is_empty())
        {
            return Ok(AppleWebViewAuthOutcome::SignedIn { account });
        }
        if parsed.cancelled {
            return Ok(AppleWebViewAuthOutcome::Cancelled);
        }
        if let Some(error) = parsed.error.filter(|msg| !msg.trim().is_empty()) {
            return Err(CoreError::ConfigInvalid { message: error });
        }
    }
    if status_code == Some(2) {
        return Ok(AppleWebViewAuthOutcome::Cancelled);
    }
    let fallback = || match status_code {
        Some(code) => format!("Apple WebView sign-in helper exited with status {code}"),
        None => String::from("Apple WebView sign-in helper terminated unexpectedly"),
    };
    let message = sanitize_cli_stderr(stderr).unwrap_or_else(fallback);
    Err(CoreError::ConfigInvalid { message })
}

/// Launches the isolated `xtoolbox-apple-auth` `WebView` helper in `paths` / `sandbox_home`
/// and waits for session capture or user cancellation via `cancel`.
///
/// # Errors
///
/// Returns [`CoreError`] if `account` fails validation, the helper binary cannot spawn,
/// or sign-in / keyring persistence fails.
pub fn run_apple_webview_sign_in(
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
    current_exe: Option<&Path>,
    account: &str,
    cancel: &AtomicBool,
) -> Result<AppleWebViewAuthOutcome, CoreError> {
    let clean_account = validate_apple_account_operand(account)?;
    let binary = resolve_apple_auth_helper(current_exe, Some(paths));
    let mut command = Command::new(&binary);
    command
        .args(["--account", clean_account, "--cancel-on-stdin-eof"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_toolbox_env(&mut command, paths, sandbox_home);
    strip_asc_secrets(&mut command);
    let Some((stdout, stderr, code)) =
        run_cancellable_output(command, "run xtoolbox-apple-auth", &binary, cancel)?
    else {
        return Ok(AppleWebViewAuthOutcome::Cancelled);
    };
    parse_apple_webview_auth_output(&stdout, &stderr, code)
}

fn strip_asc_secrets(command: &mut Command) {
    for secret_var in [
        "ASC_KEY_ID",
        "ASC_ISSUER_ID",
        "ASC_PRIVATE_KEY_PATH",
        "ASC_MYACINFO",
        "ASC_ITCTX",
    ] {
        command.env_remove(secret_var);
    }
}

fn isolate_toolbox_env(command: &mut Command, paths: &ToolboxPaths, sandbox_home: Option<&Path>) {
    command.env_remove(ENV_XTOOLBOX_HOME);
    if let Some(home) = sandbox_home {
        command.env(ENV_XTOOLBOX_HOME, home);
    }
    command
        .env(ENV_XTOOLBOX_DATA_DIR, paths.data_dir())
        .env(ENV_XTOOLBOX_CONFIG_DIR, paths.config_dir())
        .env(ENV_XTOOLBOX_CACHE_DIR, paths.cache_dir())
        .env(ENV_XTOOLBOX_STATE_DIR, paths.state_dir());
}

fn build_serve_command(binary: &Path, socket: &Path, home_override: Option<&Path>) -> Command {
    let mut command = Command::new(binary);
    command
        .args(["serve", "--socket"])
        .arg(socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(home) = home_override {
        command.env(ENV_XTOOLBOX_HOME, home);
    }
    strip_asc_secrets(&mut command);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    command
}

/// Constructs an isolated `xtoolbox apple download <version> --kind simulator --arch <arch> --json` command.
///
/// # Errors
///
/// Returns [`CoreError::InvalidVersion`] or [`CoreError::ConfigInvalid`] for invalid operands.
pub fn build_ios_runtime_download_command(
    binary: &Path,
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
    version: &str,
    arch: &str,
) -> Result<Command, CoreError> {
    validate_version_str(version)?;
    if !matches!(arch, "arm64" | "x86_64" | "universal" | "all") {
        return Err(CoreError::ConfigInvalid {
            message: format!("unsupported simulator download arch '{arch}'"),
        });
    }
    let mut command = Command::new(binary);
    command
        .args([
            "apple",
            "download",
            version,
            "--kind",
            "simulator",
            "--platform",
            "ios",
            "--arch",
            arch,
            "--json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_toolbox_env(&mut command, paths, sandbox_home);
    strip_asc_secrets(&mut command);
    Ok(command)
}

/// Outcome of a cancellable `xtoolbox apple download` child invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancellableDownloadOutcome {
    /// Transfer and SHA-256 verification completed cleanly.
    Completed(String),
    /// User paused or cancelled the transfer while preserving chunks on disk.
    Paused,
}

/// Runs `xtoolbox apple download` for a simulator runtime with cooperative pause/cancel.
///
/// # Errors
///
/// Returns [`CoreError`] when input operands are invalid or the child invocation fails.
pub fn run_ios_runtime_download_cancellable(
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
    current_exe: Option<&Path>,
    version: &str,
    arch: &str,
    cancel: &AtomicBool,
    on_extraction: impl FnMut(u64, u64),
) -> Result<CancellableDownloadOutcome, CoreError> {
    let binary = resolve_xtoolbox_binary(current_exe, Some(paths));
    let command = build_ios_runtime_download_command(&binary, paths, sandbox_home, version, arch)?;
    let completed = run_cancellable_command(
        command,
        "run xtoolbox apple download",
        &binary,
        cancel,
        on_extraction,
    )?;
    if !completed {
        return Ok(CancellableDownloadOutcome::Paused);
    }
    Ok(CancellableDownloadOutcome::Completed(format!(
        "iOS {version} ({arch}) runtime downloaded."
    )))
}

/// Runs `xtoolbox apple download` for a Pallas/MobileAsset simulator runtime in an isolated env.
///
/// # Errors
///
/// Returns [`CoreError`] when input operands are invalid or the child invocation fails.
pub fn run_ios_runtime_download(
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
    current_exe: Option<&Path>,
    version: &str,
    arch: &str,
) -> Result<String, CoreError> {
    let binary = resolve_xtoolbox_binary(current_exe, Some(paths));
    let mut command =
        build_ios_runtime_download_command(&binary, paths, sandbox_home, version, arch)?;
    let output = command
        .output()
        .map_err(|err| CoreError::io("run xtoolbox apple download", &binary, &err))?;
    if !output.status.success() {
        let code = output
            .status
            .code()
            .map_or_else(|| String::from("signal"), |c| c.to_string());
        return Err(CoreError::ConfigInvalid {
            message: format!("iOS {version} ({arch}) runtime download exited with status {code}"),
        });
    }
    Ok(format!("iOS {version} ({arch}) runtime downloaded."))
}

fn validate_apple_account_operand(account: &str) -> Result<&str, CoreError> {
    let trimmed = account.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.contains(['"', '\\'])
        || trimmed.contains(char::is_whitespace)
    {
        return Err(CoreError::ConfigInvalid {
            message: String::from("invalid Apple Account identifier"),
        });
    }
    Ok(trimmed)
}

fn validate_sha256_hex(sha256: &str) -> Result<String, CoreError> {
    let trimmed = sha256.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::ConfigInvalid {
            message: String::from("artifact SHA-256 digest must be 64 hexadecimal characters"),
        });
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Constructs an isolated `xtoolbox apple download latest --kind xip --account <account> --json` command.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if `account` fails strict identifier validation.
pub fn build_xcode_download_command(
    binary: &Path,
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
    account: &str,
) -> Result<Command, CoreError> {
    let clean_account = validate_apple_account_operand(account)?;
    let mut command = Command::new(binary);
    command
        .args([
            "apple",
            "download",
            "latest",
            "--kind",
            "xip",
            "--account",
            clean_account,
            "--json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_toolbox_env(&mut command, paths, sandbox_home);
    strip_asc_secrets(&mut command);
    Ok(command)
}

/// Downloads the latest `Xcode.xip` via `xtoolbox apple download` with cooperative pause/cancel.
///
/// # Errors
///
/// Returns [`CoreError`] when `account` is invalid or `xtoolbox apple download` exits non-zero.
pub fn run_xcode_download_cancellable(
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
    current_exe: Option<&Path>,
    account: &str,
    cancel: &AtomicBool,
) -> Result<CancellableDownloadOutcome, CoreError> {
    let binary = resolve_xtoolbox_binary(current_exe, Some(paths));
    let command = build_xcode_download_command(&binary, paths, sandbox_home, account)?;
    let completed = run_cancellable_command(
        command,
        "run xtoolbox apple download",
        &binary,
        cancel,
        |_, _| {},
    )?;
    if !completed {
        return Ok(CancellableDownloadOutcome::Paused);
    }
    Ok(CancellableDownloadOutcome::Completed(String::from(
        "Xcode archive downloaded and verified.",
    )))
}

/// Downloads the latest `Xcode.xip` via `xtoolbox apple download` using an active OS keyring session.
///
/// # Errors
///
/// Returns [`CoreError`] when `account` is invalid or `xtoolbox apple download` exits non-zero.
pub fn run_xcode_download(
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
    current_exe: Option<&Path>,
    account: &str,
) -> Result<String, CoreError> {
    let binary = resolve_xtoolbox_binary(current_exe, Some(paths));
    let mut command = build_xcode_download_command(&binary, paths, sandbox_home, account)?;
    let output = command
        .output()
        .map_err(|err| CoreError::io("run xtoolbox apple download", &binary, &err))?;
    if !output.status.success() {
        let fallback = || {
            let code = output
                .status
                .code()
                .map_or_else(|| String::from("signal"), |c| c.to_string());
            format!("Xcode SDK download exited with status {code}")
        };
        let message = sanitize_cli_stderr(&output.stderr).unwrap_or_else(fallback);
        return Err(CoreError::ConfigInvalid { message });
    }
    Ok(String::from("Xcode archive downloaded and verified."))
}

/// Constructs an isolated `xtoolbox apple install-sdk` command.
#[must_use]
pub fn build_xcode_sdk_install_command(
    binary: &Path,
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
) -> Command {
    let mut command = Command::new(binary);
    command
        .args(["apple", "install-sdk"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_toolbox_env(&mut command, paths, sandbox_home);
    strip_asc_secrets(&mut command);
    command
}

/// Configures the `xtool` Darwin SDK from a saved `Xcode.xip`, streaming sanitized lines.
///
/// # Errors
///
/// Returns [`CoreError`] when spawning `xtoolbox` fails or `apple install-sdk` exits non-zero.
pub fn run_xcode_sdk_install_streaming<F>(
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
    current_exe: Option<&Path>,
    mut on_line: F,
) -> Result<(), CoreError>
where
    F: FnMut(String),
{
    let binary = resolve_xtoolbox_binary(current_exe, Some(paths));
    on_line(String::from("$ xtoolbox apple install-sdk"));
    let command = build_xcode_sdk_install_command(&binary, paths, sandbox_home);
    run_streaming_command(command, "run xtoolbox apple install-sdk", &binary, on_line)
}

/// Constructs an isolated command that prepares outdated simulator runtimes again.
#[must_use]
pub fn build_runtime_refresh_command(
    binary: &Path,
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
) -> Command {
    let mut command = Command::new(binary);
    command.args(RUNTIME_REFRESH_ARGS);
    isolate_toolbox_env(&mut command, paths, sandbox_home);
    strip_asc_secrets(&mut command);
    command
}

/// Prepares outdated simulator runtimes again for the active `xsim`, streaming sanitized lines.
///
/// # Errors
///
/// Returns [`CoreError`] when spawning `xtoolbox` fails or the refresh exits non-zero, for example
/// because a simulator still uses the runtime.
pub fn run_runtime_refresh_streaming<F>(
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
    current_exe: Option<&Path>,
    mut on_line: F,
) -> Result<(), CoreError>
where
    F: FnMut(String),
{
    let binary = resolve_xtoolbox_binary(current_exe, Some(paths));
    on_line(format!("$ xtoolbox {}", RUNTIME_REFRESH_ARGS.join(" ")));
    let command = build_runtime_refresh_command(&binary, paths, sandbox_home);
    run_streaming_command(command, "run xsim setup", &binary, on_line)
}

const RUNTIME_REFRESH_ARGS: [&str; 4] = ["xsim", "setup", "--pull", "--refresh-runtimes"];
const MAX_CLI_STDERR_CHARS: usize = 220;
const MAX_LOG_LINE_CHARS: usize = 240;
const MAX_RAW_LINE_BYTES: usize = 4096;

fn strip_ansi_csi(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for seq_ch in chars.by_ref() {
                if ('@'..='~').contains(&seq_ch) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn redact_url_queries(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_url = false;
    let mut skip_query = false;
    for ch in line.chars() {
        let is_delim = ch.is_whitespace() || matches!(ch, '\'' | '"' | ')' | '>' | ']');
        if is_delim {
            in_url = false;
            skip_query = false;
        } else if in_url && ch == '?' {
            skip_query = true;
            continue;
        }
        if skip_query {
            continue;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
        if out.ends_with("http://") || out.ends_with("https://") {
            in_url = true;
        }
    }
    out
}

fn sanitize_text_line(raw: &str, strip_prefix: bool, max_chars: usize) -> Option<String> {
    let no_ansi = strip_ansi_csi(raw);
    let trimmed_raw = no_ansi.trim();
    if trimmed_raw.is_empty() {
        return None;
    }
    let stripped = if strip_prefix {
        trimmed_raw
            .strip_prefix("xtoolbox:")
            .map_or(trimmed_raw, str::trim)
    } else {
        trimmed_raw
    };
    let lower = stripped.to_ascii_lowercase();
    for secret_marker in [
        "password",
        "myacinfo",
        "itctx",
        "adcdownloadauth",
        "begin private key",
        "authorization",
        "bearer ",
    ] {
        if lower.contains(secret_marker) {
            return None;
        }
    }
    let cleaned = redact_url_queries(stripped);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(max_chars).collect())
}

/// Sanitizes one streamed stdout/stderr line for live terminal output inspection,
/// stripping ANSI escapes, redacting URL query tokens, and dropping credential lines.
#[must_use]
pub fn sanitize_log_line(raw: &str) -> Option<String> {
    sanitize_text_line(raw, false, MAX_LOG_LINE_CHARS)
}

/// Sanitizes a user-facing service error string, redacting local `rpc.sock` paths
/// and raw OS transport details while preserving domain errors (for example `codesign` EOF errors).
#[must_use]
pub fn sanitize_service_error_for_user(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let is_transport = lower.contains("rpc.sock")
        || lower.contains("connect rpc socket")
        || lower.contains("closed connection without responding")
        || lower.contains("connect unix")
        || ((lower.contains("rpc") || lower.contains("socket"))
            && (lower.contains("connection refused")
                || lower.contains("broken pipe")
                || lower.contains("os error 2")));
    if is_transport {
        return String::from(
            "Background service is temporarily unavailable. Reconnect and try again.",
        );
    }
    sanitize_log_line(raw)
        .filter(|clean| !clean.is_empty())
        .unwrap_or_else(|| {
            String::from("Operation failed. Reconnect the background service and try again.")
        })
}

/// Formats a service RPC [`CoreError`] for user-facing surfaces, redacting local
/// `rpc.sock` I/O and closed-connection errors while preserving domain errors.
#[must_use]
pub fn format_service_error_for_user(err: &CoreError) -> String {
    match err {
        CoreError::Io {
            operation, path, ..
        } if operation.contains("rpc")
            || path.file_name().is_some_and(|name| name == "rpc.sock") =>
        {
            String::from("Background service is temporarily unavailable. Reconnect and try again.")
        }
        CoreError::Json {
            context: "read RPC response",
            message,
        } if message
            .to_ascii_lowercase()
            .contains("closed connection without responding") =>
        {
            String::from("Background service is temporarily unavailable. Reconnect and try again.")
        }
        other => sanitize_service_error_for_user(&other.to_string()),
    }
}

/// Extracts a bounded, non-secret single-line summary from `xtoolbox` CLI stderr.
#[must_use]
pub fn sanitize_cli_stderr(stderr: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr);
    let raw_line = text.lines().map(str::trim).find(|line| !line.is_empty())?;
    sanitize_text_line(raw_line, true, MAX_CLI_STDERR_CHARS)
}

fn flush_stream_line(buf: &mut Vec<u8>, is_stderr: bool, tx: &SyncSender<(bool, String)>) {
    if buf.is_empty() {
        return;
    }
    let raw = String::from_utf8_lossy(buf);
    if let Some(clean) = sanitize_log_line(&raw) {
        drop(tx.send((is_stderr, clean)));
    }
    buf.clear();
}

fn pump_stream<R: std::io::Read>(reader: R, is_stderr: bool, tx: &SyncSender<(bool, String)>) {
    let mut buf = Vec::with_capacity(256);
    let mut discard = false;
    for byte_res in std::io::BufReader::new(reader).bytes() {
        let Ok(byte) = byte_res else {
            break;
        };
        if matches!(byte, b'\n' | b'\r') {
            flush_stream_line(&mut buf, is_stderr, tx);
            discard = false;
            continue;
        }
        if discard {
            continue;
        }
        if buf.len() >= MAX_RAW_LINE_BYTES {
            discard = true;
        } else {
            buf.push(byte);
        }
    }
    flush_stream_line(&mut buf, is_stderr, tx);
}

fn spawn_stream_pump<R: std::io::Read + Send + 'static>(
    stream: Option<R>,
    is_stderr: bool,
    tx: &SyncSender<(bool, String)>,
) -> Option<std::thread::JoinHandle<()>> {
    let reader = stream?;
    let sender = tx.clone();
    std::thread::Builder::new()
        .spawn(move || pump_stream(reader, is_stderr, &sender))
        .ok()
}

type CapturedCommandOutput = (Vec<u8>, Vec<u8>, Option<i32>);

const AUTH_OUTPUT_BYTES_MAX: usize = 64 * 1024;
const PIPE_CHUNK_BYTES: usize = 4096;
const PIPE_POLL_CHUNKS_MAX: usize = 64;
const PIPE_EINTR_RETRIES_MAX: usize = 16;

const POST_EXIT_DRAIN_POLL: Duration = Duration::from_millis(20);
const POST_EXIT_DRAIN_MAX_POLLS: usize = 25;

fn drain_nonblocking_pipe<R: std::io::Read>(
    pipe: &mut Option<R>,
    captured: &mut Vec<u8>,
    capture_cap: usize,
) -> usize {
    let Some(reader) = pipe.as_mut() else {
        return 0;
    };
    let mut scratch = [0u8; PIPE_CHUNK_BYTES];
    let mut eintr_count = 0_usize;
    let mut drained_total = 0_usize;
    for _ in 0..PIPE_POLL_CHUNKS_MAX {
        match reader.read(&mut scratch) {
            Ok(0) => {
                pipe.take();
                break;
            }
            Ok(count) => {
                eintr_count = 0;
                drained_total = drained_total.saturating_add(count);
                let remaining = capture_cap.saturating_sub(captured.len());
                if remaining > 0
                    && let Some(chunk) = scratch.get(..count.min(remaining))
                {
                    captured.extend_from_slice(chunk);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                eintr_count = eintr_count.saturating_add(1);
                if eintr_count >= PIPE_EINTR_RETRIES_MAX {
                    break;
                }
            }
            Err(_) => {
                pipe.take();
                break;
            }
        }
    }
    drained_total
}

const GRACEFUL_CANCEL_MAX_POLLS: usize = 24;
const GRACEFUL_CANCEL_POLL: Duration = Duration::from_millis(50);
const CANCELLABLE_OUTPUT_MAX_POLLS: usize = 45_000;

fn cancel_child_gracefully(
    child: &mut std::process::Child,
    stdin_guard: Option<std::process::ChildStdin>,
) {
    if let Some(stdin) = stdin_guard {
        drop(stdin);
        for _ in 0..GRACEFUL_CANCEL_MAX_POLLS {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(GRACEFUL_CANCEL_POLL);
        }
    }
    drop(child.kill());
    drop(child.wait());
}

fn drain_pipes_after_exit(
    stdout_pipe: &mut Option<std::process::ChildStdout>,
    stderr_pipe: &mut Option<std::process::ChildStderr>,
    stdout_buf: &mut Vec<u8>,
    stderr_buf: &mut Vec<u8>,
    cancel: &AtomicBool,
) -> bool {
    for _ in 0..POST_EXIT_DRAIN_MAX_POLLS {
        if cancel.load(Ordering::Acquire) {
            return false;
        }
        drain_nonblocking_pipe(stdout_pipe, stdout_buf, AUTH_OUTPUT_BYTES_MAX);
        drain_nonblocking_pipe(stderr_pipe, stderr_buf, AUTH_OUTPUT_BYTES_MAX);
        if stdout_pipe.is_none() && stderr_pipe.is_none() {
            return true;
        }
        std::thread::sleep(POST_EXIT_DRAIN_POLL);
    }
    true
}

#[cfg(unix)]
fn set_child_pipes_nonblocking(
    stdout_pipe: Option<&std::process::ChildStdout>,
    stderr_pipe: Option<&std::process::ChildStderr>,
) -> std::io::Result<()> {
    if let Some(stdout) = stdout_pipe {
        xtoolbox_core::atomic::set_fd_nonblocking(stdout)?;
    }
    if let Some(stderr) = stderr_pipe {
        xtoolbox_core::atomic::set_fd_nonblocking(stderr)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_child_pipes_nonblocking(
    _stdout_pipe: Option<&std::process::ChildStdout>,
    _stderr_pipe: Option<&std::process::ChildStderr>,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "cancellable nonblocking pipes require Unix",
    ))
}

pub(crate) fn run_cancellable_output(
    mut command: Command,
    context: &'static str,
    binary: &Path,
    cancel: &AtomicBool,
) -> Result<Option<CapturedCommandOutput>, CoreError> {
    let mut child = command
        .spawn()
        .map_err(|err| CoreError::io(context, binary, &err))?;
    let mut stdin_guard = child.stdin.take();
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    if let Err(err) = set_child_pipes_nonblocking(stdout_pipe.as_ref(), stderr_pipe.as_ref()) {
        cancel_child_gracefully(&mut child, stdin_guard.take());
        return Err(CoreError::io(context, binary, &err));
    }

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut status = None;
    for _ in 0..CANCELLABLE_OUTPUT_MAX_POLLS {
        if cancel.load(Ordering::Acquire) {
            cancel_child_gracefully(&mut child, stdin_guard.take());
            return Ok(None);
        }
        drain_nonblocking_pipe(&mut stdout_pipe, &mut stdout_buf, AUTH_OUTPUT_BYTES_MAX);
        drain_nonblocking_pipe(&mut stderr_pipe, &mut stderr_buf, AUTH_OUTPUT_BYTES_MAX);
        match child.try_wait() {
            Ok(Some(done)) => {
                status = Some(done);
                break;
            }
            Ok(None) => {}
            Err(err) => {
                cancel_child_gracefully(&mut child, stdin_guard.take());
                return Err(CoreError::io(context, binary, &err));
            }
        }
        std::thread::sleep(CANCEL_POLL_INTERVAL);
    }
    let Some(exit_status) = status else {
        cancel_child_gracefully(&mut child, stdin_guard.take());
        let err = std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "operation timed out before completing",
        );
        return Err(CoreError::io(context, binary, &err));
    };
    drop(stdin_guard);
    if !drain_pipes_after_exit(
        &mut stdout_pipe,
        &mut stderr_pipe,
        &mut stdout_buf,
        &mut stderr_buf,
        cancel,
    ) {
        return Ok(None);
    }
    Ok(Some((stdout_buf, stderr_buf, exit_status.code())))
}

const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(80);

fn extraction_event(line: &str) -> Option<(u64, u64)> {
    let event: serde_json::Value = serde_json::from_str(line).ok()?;
    if event.get("event")? != "extracting" {
        return None;
    }
    let done = event.get("extracted_bytes")?.as_u64()?;
    let total = event.get("total_bytes")?.as_u64()?;
    (total > 0 && done <= total).then_some((done, total))
}

pub(crate) fn run_cancellable_command(
    mut command: Command,
    context: &'static str,
    binary: &Path,
    cancel: &AtomicBool,
    mut on_extraction: impl FnMut(u64, u64),
) -> Result<bool, CoreError> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|err| CoreError::io(context, binary, &err))?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<(bool, String)>(256);
    let out_handle = spawn_stream_pump(child.stdout.take(), false, &tx);
    let err_handle = spawn_stream_pump(child.stderr.take(), true, &tx);
    drop(tx);

    let mut last_stderr: Option<String> = None;
    loop {
        if cancel.load(Ordering::Acquire) {
            drop(child.kill());
            drop(child.wait());
            // Detach pump handles on cancel so any grandchild holding stdio
            // open never stalls Pause/Resume in the UI.
            drop((rx, out_handle, err_handle));
            return Ok(false);
        }
        match rx.recv_timeout(CANCEL_POLL_INTERVAL) {
            Ok((is_stderr, line)) => {
                if is_stderr {
                    if let Some((done, total)) = extraction_event(&line) {
                        on_extraction(done, total);
                    } else {
                        last_stderr = Some(line);
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    join_stream_handles(out_handle, err_handle);
    let status = child
        .wait()
        .map_err(|err| CoreError::io(context, binary, &err))?;
    if cancel.load(Ordering::Acquire) {
        return Ok(false);
    }
    if !status.success() {
        let message = last_stderr.unwrap_or_else(|| {
            let code = status
                .code()
                .map_or_else(|| String::from("signal"), |c| c.to_string());
            format!("{context} exited with status {code}")
        });
        return Err(CoreError::ConfigInvalid { message });
    }
    Ok(true)
}

fn join_stream_handles(
    out_handle: Option<std::thread::JoinHandle<()>>,
    err_handle: Option<std::thread::JoinHandle<()>>,
) {
    if let Some(handle) = out_handle {
        drop(handle.join());
    }
    if let Some(handle) = err_handle {
        drop(handle.join());
    }
}

pub(crate) fn run_streaming_command<F>(
    mut command: Command,
    context: &'static str,
    binary: &Path,
    mut on_line: F,
) -> Result<(), CoreError>
where
    F: FnMut(String),
{
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|err| CoreError::io(context, binary, &err))?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<(bool, String)>(256);
    let out_handle = spawn_stream_pump(child.stdout.take(), false, &tx);
    let err_handle = spawn_stream_pump(child.stderr.take(), true, &tx);
    drop(tx);

    let mut last_stderr: Option<String> = None;
    for (is_stderr, line) in rx {
        if is_stderr {
            last_stderr = Some(line.clone());
        }
        on_line(line);
    }
    if let Some(handle) = out_handle {
        drop(handle.join());
    }
    if let Some(handle) = err_handle {
        drop(handle.join());
    }
    let status = child
        .wait()
        .map_err(|err| CoreError::io(context, binary, &err))?;
    if !status.success() {
        let message = last_stderr.unwrap_or_else(|| {
            let code = status
                .code()
                .map_or_else(|| String::from("signal"), |c| c.to_string());
            format!("{context} exited with status {code}")
        });
        return Err(CoreError::ConfigInvalid { message });
    }
    Ok(())
}

/// Constructs an isolated `xtoolbox install <component> --json` command.
#[must_use]
pub fn build_component_install_command(
    binary: &Path,
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
    component: ComponentId,
) -> Command {
    let mut command = Command::new(binary);
    command
        .args(["install", component.as_str(), "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_toolbox_env(&mut command, paths, sandbox_home);
    strip_asc_secrets(&mut command);
    command
}

/// Installs a managed component (`xtool`, `swift`) via `xtoolbox install` in an isolated
/// environment, surfacing sanitized CLI stderr details on failure.
///
/// # Errors
///
/// Returns [`CoreError`] if spawning `xtoolbox` fails or the install exits non-zero.
pub fn run_component_install(
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
    current_exe: Option<&Path>,
    component: ComponentId,
) -> Result<(), CoreError> {
    let binary = resolve_xtoolbox_binary(current_exe, Some(paths));
    let mut command = build_component_install_command(&binary, paths, sandbox_home, component);
    let output = command
        .output()
        .map_err(|err| CoreError::io("run xtoolbox install", &binary, &err))?;
    if !output.status.success() {
        let fallback = || {
            let code = output
                .status
                .code()
                .map_or_else(|| String::from("signal"), |c| c.to_string());
            format!(
                "xtoolbox install {} exited with status {code}",
                component.as_str()
            )
        };
        let message = sanitize_cli_stderr(&output.stderr).unwrap_or_else(fallback);
        return Err(CoreError::ConfigInvalid { message });
    }
    Ok(())
}

/// Installs a managed component (`xtool`, `swift`) via `xtoolbox install` in an isolated
/// environment, streaming sanitized stdout/stderr lines live to `on_line`.
///
/// # Errors
///
/// Returns [`CoreError`] if spawning `xtoolbox` fails or the install exits non-zero.
pub fn run_component_install_streaming<F>(
    paths: &ToolboxPaths,
    sandbox_home: Option<&Path>,
    current_exe: Option<&Path>,
    component: ComponentId,
    mut on_line: F,
) -> Result<(), CoreError>
where
    F: FnMut(String),
{
    let binary = resolve_xtoolbox_binary(current_exe, Some(paths));
    on_line(format!("$ xtoolbox install {}", component.as_str()));
    let mut command = Command::new(&binary);
    command.args(["install", component.as_str()]);
    isolate_toolbox_env(&mut command, paths, sandbox_home);
    strip_asc_secrets(&mut command);
    run_streaming_command(command, "run xtoolbox install", &binary, on_line)
}

/// Executes an allowlisted `pkexec` distro package-manager command built by [`build_validated_pkexec_command`].
///
/// # Errors
///
/// Returns [`CoreError`] if validation fails, `pkexec` cannot spawn, or installation exits non-zero.
pub fn run_validated_pkexec_argv(argv: &[String]) -> Result<(), CoreError> {
    let mut command = build_validated_pkexec_command(argv)?;
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| CoreError::io("run pkexec installer", Path::new("pkexec"), &err))?;
    if !status.success() {
        let code = status
            .code()
            .map_or_else(|| String::from("cancelled"), |c| c.to_string());
        return Err(CoreError::ConfigInvalid {
            message: format!("System package installer exited with status {code}"),
        });
    }
    Ok(())
}

/// Executes an allowlisted `pkexec` distro package-manager command and streams sanitized
/// stdout/stderr lines live to `on_line`.
///
/// # Errors
///
/// Returns [`CoreError`] if validation fails, `pkexec` cannot spawn, or installation exits non-zero.
pub fn run_validated_pkexec_argv_streaming<F>(
    argv: &[String],
    mut on_line: F,
) -> Result<(), CoreError>
where
    F: FnMut(String),
{
    let command = build_validated_pkexec_command(argv)?;
    on_line(format!("$ {}", argv.join(" ")));
    run_streaming_command(
        command,
        "run pkexec installer",
        Path::new("pkexec"),
        on_line,
    )
}

/// Starts `xtoolbox serve --socket <socket_path>` in a detached process group
/// with credential variables stripped and `XTOOLBOX_HOME` forwarded when isolated.
///
/// # Errors
///
/// Returns [`CoreError`] if spawning the reaper thread or `xtoolbox` fails.
pub fn spawn_local_serve_daemon(
    paths: &ToolboxPaths,
    socket_path: &Path,
    sandbox_home: Option<&Path>,
    current_exe: Option<&Path>,
) -> Result<u32, CoreError> {
    let binary = resolve_xtoolbox_binary(current_exe, Some(paths));
    let mut command = build_serve_command(&binary, socket_path, sandbox_home);
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .spawn(move || {
            let mut child = command.spawn();
            let pid = child
                .as_mut()
                .map(|process| process.id())
                .map_err(|err| CoreError::io("start xtoolbox serve", &binary, err));
            drop(sender.send(pid));
            if let Ok(mut process) = child {
                drop(process.wait());
            }
        })
        .map_err(|err| CoreError::io("start background service reaper", socket_path, &err))?;

    receiver.recv().map_err(|_| CoreError::ConfigInvalid {
        message: String::from("could not confirm xtoolbox serve startup"),
    })?
}

/// Waits up to `timeout` for a `0600` UNIX socket to appear at `socket_path`.
#[must_use]
pub fn wait_for_socket_ready(socket_path: &Path, timeout: Duration) -> bool {
    const POLL: Duration = Duration::from_millis(40);
    let start = Instant::now();
    for _ in 0..=timeout.as_nanos().div_ceil(POLL.as_nanos()) {
        if is_private_unix_socket(socket_path) {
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

fn is_private_unix_socket(socket_path: &Path) -> bool {
    socket_path.symlink_metadata().is_ok_and(|meta| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
            meta.file_type().is_socket() && meta.permissions().mode() & 0o7777 == 0o600
        }
        #[cfg(not(unix))]
        {
            !meta.is_symlink()
        }
    })
}

/// Connects to `socket_path` if alive, or starts a detached local daemon when absent
/// and fetches a full [`DaemonShellSnapshot`].
pub fn connect_or_start_daemon(
    paths: &ToolboxPaths,
    client: &DaemonClient,
    sandbox_home: Option<&Path>,
    current_exe: Option<&Path>,
) -> DaemonConnectionState {
    if is_private_unix_socket(client.socket_path())
        && let Ok(snapshot) = client.fetch_shell_snapshot()
    {
        return DaemonConnectionState::Connected(Box::new(snapshot));
    }
    match spawn_local_serve_daemon(paths, client.socket_path(), sandbox_home, current_exe) {
        Ok(_pid) => {
            if !wait_for_socket_ready(client.socket_path(), DAEMON_START_TIMEOUT) {
                return DaemonConnectionState::Offline(format!(
                    "Timed out waiting for {}",
                    client.socket_path().display()
                ));
            }
            match client.fetch_shell_snapshot() {
                Ok(snapshot) => DaemonConnectionState::Connected(Box::new(snapshot)),
                Err(err) => DaemonConnectionState::Offline(err.to_string()),
            }
        }
        Err(err) => DaemonConnectionState::Offline(err.to_string()),
    }
}

/// Typed client communicating exclusively with `xtoolbox serve` over `STATE/rpc.sock`.
#[derive(Debug)]
pub struct DaemonClient {
    socket_path: PathBuf,
    next_id: AtomicU64,
}

impl Clone for DaemonClient {
    fn clone(&self) -> Self {
        Self {
            socket_path: self.socket_path.clone(),
            next_id: AtomicU64::new(self.next_id.load(Ordering::Relaxed)),
        }
    }
}

pub(crate) const SYMBOLICATE_BINARIES_MAX: usize = 64;

impl DaemonClient {
    /// Creates a client bound to `socket_path`.
    #[must_use]
    pub const fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            next_id: AtomicU64::new(1),
        }
    }

    /// Target UNIX socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Calls `ping`.
    ///
    /// # Errors
    ///
    /// Propagates transport or RPC errors.
    pub fn ping(&self) -> Result<serde_json::Value, CoreError> {
        self.call_json("ping", json!({}))
    }

    /// Calls `shutdown` to request clean daemon exit.
    ///
    /// # Errors
    ///
    /// Propagates transport or RPC errors.
    pub fn shutdown(&self) -> Result<serde_json::Value, CoreError> {
        self.call_json("shutdown", json!({}))
    }

    /// Calls `status`.
    ///
    /// # Errors
    ///
    /// Propagates transport, RPC, or decoding errors.
    pub fn status(&self) -> Result<DaemonStatusPayload, CoreError> {
        self.call_typed("status", json!({}))
    }

    /// Calls `components.list`.
    ///
    /// # Errors
    ///
    /// Propagates transport, RPC, or decoding errors.
    pub fn components_list(&self) -> Result<ComponentsSummaryPayload, CoreError> {
        self.call_typed("components.list", json!({}))
    }

    /// Calls `doctor`.
    ///
    /// # Errors
    ///
    /// Propagates transport, RPC, or decoding errors.
    pub fn doctor(&self) -> Result<DoctorReport, CoreError> {
        self.call_typed("doctor", json!({}))
    }

    /// Calls `apple.list`.
    ///
    /// # Errors
    ///
    /// Propagates transport, RPC, or decoding errors.
    pub fn apple_list(&self) -> Result<Vec<AppleArtifactRecord>, CoreError> {
        self.call_typed("apple.list", json!({}))
    }

    /// Calls `runtimes.list`.
    ///
    /// # Errors
    ///
    /// Propagates transport, RPC, or decoding errors.
    pub fn runtimes_list(&self) -> Result<Vec<PreparedRuntimeInfo>, CoreError> {
        self.call_typed("runtimes.list", json!({}))
    }

    /// Calls `components.update_check` and condenses the response.
    ///
    /// # Errors
    ///
    /// Propagates transport or RPC errors.
    pub fn components_update_check(&self) -> Result<UpdateCheckSummary, CoreError> {
        let raw = self.call_json("components.update_check", json!({}))?;
        Ok(summarize_update_check(&raw))
    }

    /// Installs or updates a managed component (`xtool`, `swift`) via daemon `components.install`.
    ///
    /// # Errors
    ///
    /// Propagates socket or RPC installation errors.
    pub fn components_install(
        &self,
        component: ComponentId,
    ) -> Result<serde_json::Value, CoreError> {
        self.call_json(
            "components.install",
            json!({ "component": component.as_str() }),
        )
    }

    /// Pins or unpins a component version in `CONFIG/config.toml` via `components.pin`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `version` fails identifier validation or the RPC call fails.
    pub fn components_pin(
        &self,
        component: ComponentId,
        version: Option<&str>,
    ) -> Result<Option<String>, CoreError> {
        let params = if let Some(ver) = version {
            validate_version_str(ver)?;
            json!({ "component": component.as_str(), "version": ver })
        } else {
            json!({ "component": component.as_str(), "unset": true })
        };
        let _reply = self.call_json("components.pin", params)?;
        Ok(version.map(str::to_owned))
    }

    /// Atomically rolls back `component` to its previously active version via `components.rollback`.
    ///
    /// # Errors
    ///
    /// Propagates socket or RPC errors (including when no rollback target exists).
    pub fn components_rollback(&self, component: ComponentId) -> Result<String, CoreError> {
        let reply = self.call_json(
            "components.rollback",
            json!({ "component": component.as_str() }),
        )?;
        let restored = reply
            .get("restored_version")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("previous version")
            .to_owned();
        Ok(restored)
    }

    /// Persists the preferred Linux container engine (`podman` or `docker`) via `engine.set`.
    ///
    /// # Errors
    ///
    /// Propagates socket or RPC configuration errors.
    pub fn engine_set(&self, engine: ContainerEngine) -> Result<ContainerEngine, CoreError> {
        let _reply = self.call_json("engine.set", json!({ "engine": engine.as_str() }))?;
        Ok(engine)
    }

    /// Lists simulator devices via `sim.devices`.
    ///
    /// # Errors
    ///
    /// Propagates socket, RPC, or JSON decoding errors.
    pub fn sim_devices(&self) -> Result<Vec<SimDeviceSummary>, CoreError> {
        let val = self.call_json("sim.devices", json!({}))?;
        let raw = serde_json::to_vec(&val).map_err(|err| CoreError::Json {
            context: "re-encode sim.devices response",
            message: err.to_string(),
        })?;
        parse_simctl_devices_json(&raw)
    }

    /// Lists simulator runtimes via `sim.runtimes`.
    ///
    /// # Errors
    ///
    /// Propagates socket or RPC errors.
    pub fn sim_runtimes(&self) -> Result<Vec<SimRuntimeSummary>, CoreError> {
        let val = self.call_json("sim.runtimes", json!({}))?;
        Ok(parse_simctl_runtimes_json(&val))
    }

    /// Queries simulator standby pool status via `sim.pool.status`.
    ///
    /// # Errors
    ///
    /// Propagates socket, RPC, or JSON decoding errors.
    pub fn sim_pool_status(&self) -> Result<SimPoolStatusPayload, CoreError> {
        self.call_typed("sim.pool.status", json!({}))
    }

    /// Lists iPhone and iPad models from `simctl list devicetypes --json`.
    ///
    /// # Errors
    ///
    /// Propagates socket and RPC failures.
    pub fn sim_list_devicetypes(&self) -> Result<Vec<SimDeviceTypeInfo>, CoreError> {
        let value = self.call_json("sim.list_devicetypes", json!({}))?;
        let mut models = parse_device_types(value.get("devicetypes"));
        models.retain(|model| {
            model.product_family.as_deref().is_some_and(|family| {
                family.eq_ignore_ascii_case("iPhone") || family.eq_ignore_ascii_case("iPad")
            })
        });
        Ok(models)
    }

    /// Fetches devices, runtimes, models, and (on non-macOS hosts) standby pool status over `STATE/rpc.sock`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `sim.devices` fails or cannot be decoded.
    pub fn fetch_simulators_snapshot(
        &self,
        is_macos: bool,
    ) -> Result<SimSnapshotPayload, CoreError> {
        let devices = self.sim_devices()?;
        let (runtimes, runtimes_error) = match self.sim_runtimes() {
            Ok(list) => (list, None),
            Err(err) => (
                Vec::new(),
                Some(format_sim_error_for_user(&SimErrorContext::Runtimes, &err)),
            ),
        };
        // Older daemons can still populate the picker from runtime support lists.
        let device_types = self.sim_list_devicetypes().unwrap_or_default();
        let pool = if is_macos {
            None
        } else {
            Some(match self.sim_pool_status() {
                Ok(payload) => SimPoolState::Ready(payload),
                Err(err) => SimPoolState::Unavailable(format_sim_error_for_user(
                    &SimErrorContext::PoolStatus,
                    &err,
                )),
            })
        };
        Ok(SimSnapshotPayload {
            devices,
            runtimes,
            device_types,
            runtimes_error,
            pool,
        })
    }

    /// Creates a simulator device via `sim.create`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when any operand is unsafe or the daemon call fails.
    pub fn sim_create(
        &self,
        name: &str,
        device_type: &str,
        runtime: Option<&str>,
    ) -> Result<SimCreatePayload, CoreError> {
        let clean_name = validate_sim_operand(name, "name")?;
        let clean_type = validate_sim_operand(device_type, "device_type")?;
        let mut params = serde_json::Map::new();
        params.insert(String::from("name"), json!(clean_name));
        params.insert(String::from("device_type"), json!(clean_type));
        if let Some(rt) = runtime {
            let clean_rt = validate_sim_operand(rt, "runtime")?;
            params.insert(String::from("runtime"), json!(clean_rt));
        }
        self.call_typed("sim.create", serde_json::Value::Object(params))
    }

    /// Boots a simulator device via `sim.boot`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` is invalid or the RPC fails.
    pub fn sim_boot(&self, device: &str, fresh: bool) -> Result<serde_json::Value, CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        self.call_json(
            "sim.boot",
            json!({ "device": clean_device, "fresh": fresh }),
        )
    }

    /// Shuts down a simulator device via `sim.shutdown`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` is invalid or the RPC fails.
    pub fn sim_shutdown(&self, device: &str) -> Result<serde_json::Value, CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        self.call_json("sim.shutdown", json!({ "device": clean_device }))
    }

    /// Places a booted simulator into standby via `sim.standby`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` is invalid or the RPC fails.
    pub fn sim_standby(&self, device: &str) -> Result<serde_json::Value, CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        self.call_json("sim.standby", json!({ "device": clean_device }))
    }

    /// Prewarms a shutdown simulator via `sim.prewarm`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` is invalid or the RPC fails.
    pub fn sim_prewarm(&self, device: &str) -> Result<serde_json::Value, CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        self.call_json("sim.prewarm", json!({ "device": clean_device }))
    }

    /// Erases all content and settings on a simulator via `sim.erase`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` is invalid or the RPC fails.
    pub fn sim_erase(&self, device: &str) -> Result<serde_json::Value, CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        self.call_json("sim.erase", json!({ "device": clean_device }))
    }

    /// Deletes a simulator device via `sim.delete`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` is invalid or the RPC fails.
    pub fn sim_delete(&self, device: &str) -> Result<serde_json::Value, CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        self.call_json("sim.delete", json!({ "device": clean_device }))
    }

    /// Launches the detached simulator viewer for `device` via `sim.viewer`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` is invalid or launching fails.
    pub fn sim_viewer(&self, device: &str) -> Result<SimViewerPayload, CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        self.call_typed("sim.viewer", json!({ "device": clean_device }))
    }

    /// Captures a PNG screenshot from `device` into `output_path` via `sim.screenshot`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` or `output_path` is invalid or capture fails.
    pub fn sim_screenshot(&self, device: &str, output_path: &Path) -> Result<PathBuf, CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        let raw_path = output_path
            .to_str()
            .ok_or_else(|| CoreError::ConfigInvalid {
                message: String::from("screenshot path must be valid UTF-8"),
            })?;
        let clean_path = validate_sim_operand(raw_path, "output_path")?;
        let _reply = self.call_json(
            "sim.screenshot",
            json!({ "device": clean_device, "output_path": clean_path }),
        )?;
        Ok(PathBuf::from(clean_path))
    }

    /// Opens a URL inside simulator `device` via `sim.openurl`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` or `url` is invalid or the RPC fails.
    pub fn sim_openurl(&self, device: &str, url: &str) -> Result<serde_json::Value, CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        let clean_url = validate_sim_url(url)?;
        self.call_json(
            "sim.openurl",
            json!({ "device": clean_device, "url": clean_url }),
        )
    }

    /// Installs and launches a `.app` bundle on a simulator via `sim.run`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `app_path` or `device` is invalid, the RPC fails,
    /// or `sim.run` reports `ok = false`.
    pub fn sim_run(
        &self,
        app_path: &Path,
        device: Option<&str>,
        terminate_existing: bool,
    ) -> Result<RunOutcome, CoreError> {
        let clean_app = validate_artifact_path(app_path, &["app"])?;
        let mut params = serde_json::Map::new();
        params.insert(String::from("app_path"), json!(clean_app));
        if let Some(dev) = device {
            let clean_device = validate_sim_operand(dev, "device")?;
            params.insert(String::from("device"), json!(clean_device));
        }
        if terminate_existing {
            params.insert(String::from("terminate_existing"), json!(true));
        }
        let outcome: RunOutcome = self.call_typed("sim.run", serde_json::Value::Object(params))?;
        if !outcome.ok {
            return Err(CoreError::ConfigInvalid {
                message: String::from("sim.run reported ok=false"),
            });
        }
        Ok(outcome)
    }

    /// Clones an existing simulator device under `new_name` via `sim.clone`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` or `new_name` is invalid, the RPC fails,
    /// or the clone payload cannot be decoded.
    pub fn sim_clone(&self, device: &str, new_name: &str) -> Result<SimClonePayload, CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        let clean_name = validate_sim_operand(new_name, "new_name")?;
        let reply = self.call_json(
            "sim.clone",
            json!({ "device": clean_device, "new_name": clean_name }),
        )?;
        parse_sim_clone_json(&reply, clean_device, clean_name)
    }

    /// Lists installed applications on simulator `device` via `sim.listapps`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` is invalid, the RPC fails,
    /// or the installed application list cannot be decoded.
    pub fn sim_listapps(&self, device: &str) -> Result<Vec<SimInstalledApp>, CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        let reply = self.call_json("sim.listapps", json!({ "device": clean_device }))?;
        parse_sim_listapps_json(&reply)
    }

    /// Terminates a running application inside simulator `device` via `sim.terminate`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` or `bundle_id` is invalid, the RPC fails,
    /// or confirmation fails validation.
    pub fn sim_terminate(&self, device: &str, bundle_id: &str) -> Result<(), CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        let clean_bundle_id = validate_sim_bundle_id(bundle_id)?;
        let reply = self.call_json(
            "sim.terminate",
            json!({ "device": clean_device, "bundle_id": clean_bundle_id }),
        )?;
        parse_sim_terminate_json(&reply, clean_device, clean_bundle_id)
    }

    /// Adds a certificate or resets the keychain on simulator `device` via `sim.keychain`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `device` is invalid, `cert_path` fails action rules
    /// or certificate validation, the RPC fails, or confirmation fails validation.
    pub fn sim_keychain(
        &self,
        device: &str,
        action: SimKeychainAction,
        cert_path: Option<&Path>,
    ) -> Result<(), CoreError> {
        let clean_device = validate_sim_operand(device, "device")?;
        let params = match action {
            SimKeychainAction::AddRootCert | SimKeychainAction::AddCert => {
                let Some(path) = cert_path else {
                    return Err(CoreError::ConfigInvalid {
                        message: format!(
                            "certificate path is required for sim.keychain '{}'",
                            action.as_str()
                        ),
                    });
                };
                let clean_path = validate_cert_path(path)?;
                json!({
                    "device": clean_device,
                    "action": action.as_str(),
                    "cert_path": clean_path,
                })
            }
            SimKeychainAction::Reset => {
                if cert_path.is_some() {
                    return Err(CoreError::ConfigInvalid {
                        message: String::from(
                            "certificate path is not accepted for sim.keychain 'reset'",
                        ),
                    });
                }
                json!({
                    "device": clean_device,
                    "action": action.as_str(),
                })
            }
        };
        let reply = self.call_json("sim.keychain", params)?;
        parse_sim_keychain_json(&reply, clean_device, action)
    }

    /// Releases an active simulator standby pool lease via `sim.pool.release`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `lease_id` is invalid, the RPC fails,
    /// or the backend does not confirm `released = true`.
    pub fn sim_pool_release(&self, lease_id: &str) -> Result<SimPoolReleasePayload, CoreError> {
        let clean_lease_id = validate_sim_operand(lease_id, "lease_id")?;
        let reply = self.call_json("sim.pool.release", json!({ "lease_id": clean_lease_id }))?;
        parse_sim_pool_release_json(&reply, clean_lease_id)
    }

    /// Imports an Apple `.xip` or `.dmg` archive into `DATA/apple` via `apple.import`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the path is non-UTF-8 or the daemon rejects the import.
    pub fn apple_import(
        &self,
        path: &Path,
        expected_kind: Option<&str>,
    ) -> Result<serde_json::Value, CoreError> {
        let raw_path = path.to_str().ok_or_else(|| CoreError::ConfigInvalid {
            message: String::from("selected archive path must be valid UTF-8"),
        })?;
        let mut params = serde_json::Map::new();
        params.insert(String::from("path"), json!(raw_path));
        if let Some(kind) = expected_kind {
            params.insert(String::from("kind"), json!(kind));
        }
        self.call_json("apple.import", serde_json::Value::Object(params))
    }

    /// Removes an unreferenced Apple Artifact from `DATA/apple` via `apple.remove`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when `sha256` is not 64 hex chars or the daemon refuses removal.
    pub fn apple_remove(&self, sha256: &str) -> Result<serde_json::Value, CoreError> {
        let digest = validate_sha256_hex(sha256)?;
        self.call_json("apple.remove", json!({ "sha256": digest }))
    }

    /// Runs local `.ipa` preflight and host credential readiness check via `upload.preflight`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `ipa_path` is invalid, lacks `.ipa`, or the RPC fails.
    pub fn upload_preflight(
        &self,
        ipa_path: &Path,
        allow_unsigned: bool,
    ) -> Result<UploadPreflightPayload, CoreError> {
        let clean_path = validate_artifact_path(ipa_path, &["ipa"])?;
        let reply = self.call_json(
            "upload.preflight",
            json!({ "ipa_path": clean_path, "allow_unsigned": allow_unsigned }),
        )?;
        parse_upload_preflight_json(&reply)
    }

    /// Verifies a `.app` distribution signature or inspects an `.ipa` archive via `sign.verify`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `target_path` is invalid, lacks `.app`/`.ipa`, or the RPC fails.
    pub fn sign_verify(&self, target_path: &Path) -> Result<SignVerifyPayload, CoreError> {
        let clean_path = validate_artifact_path(target_path, &["app", "ipa"])?;
        let reply = self.call_json("sign.verify", json!({ "path": clean_path }))?;
        parse_sign_verify_json(&reply)
    }

    /// Evaluates USB `usbmuxd` readiness and workflow plan via `device.usb`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when the daemon call fails or returns unexpected JSON.
    pub fn device_usb(&self) -> Result<DeviceWorkflowReport, CoreError> {
        self.call_typed("device.usb", json!({}))
    }

    /// Fetches the unified CLI/RPC/MCP command catalog via `schema.list`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when the daemon call fails or returns malformed schema JSON.
    pub fn schema_list(&self) -> Result<SchemaListPayload, CoreError> {
        let reply = self.call_json("schema.list", json!({ "format": "all" }))?;
        parse_schema_list_json(&reply)
    }

    /// Symbolicates a modern JSON `.ips` crash report against local Mach-O executables and `.dSYM` bundles via `symbolicate`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if any path is invalid, an `.app` directory is passed, > 64 binaries are supplied, or the RPC fails.
    pub fn symbolicate(
        &self,
        report_path: &Path,
        binaries: &[PathBuf],
    ) -> Result<IpsSymbolicationReport, CoreError> {
        let clean_report = validate_ips_report_path(report_path)?;
        if binaries.len() > SYMBOLICATE_BINARIES_MAX {
            return Err(CoreError::ConfigInvalid {
                message: format!(
                    "too many binaries supplied ({} > max {SYMBOLICATE_BINARIES_MAX})",
                    binaries.len()
                ),
            });
        }
        let mut clean_bins = Vec::with_capacity(binaries.len());
        for bin_path in binaries {
            clean_bins.push(validate_macho_binary_path(bin_path)?);
        }
        let params = if clean_bins.is_empty() {
            json!({ "report_path": clean_report })
        } else {
            json!({ "report_path": clean_report, "binaries": clean_bins })
        };
        self.call_typed("symbolicate", params)
    }

    /// Fetches `doctor`, `device.usb`, and `schema.list` independently for Tools & MCP.
    #[must_use]
    pub fn fetch_tools_snapshot(&self) -> ToolsSnapshotPayload {
        ToolsSnapshotPayload {
            doctor: self
                .doctor()
                .map_err(|err| format_service_error_for_user(&err)),
            usb: self
                .device_usb()
                .map_err(|err| format_service_error_for_user(&err)),
            schema: self
                .schema_list()
                .map_err(|err| format_service_error_for_user(&err)),
        }
    }

    /// Fetches the combined Milestone 1 shell snapshot (`status`, `components.list`,
    /// `doctor`, `apple.list`, `runtimes.list`, and `sim.runtimes` on macOS).
    ///
    /// # Errors
    ///
    /// Propagates socket or RPC errors for core state endpoints.
    pub fn fetch_shell_snapshot(&self) -> Result<DaemonShellSnapshot, CoreError> {
        let status = self.status()?;
        let components = self.components_list()?;
        let doctor = self.doctor()?;
        let (apple_artifacts, apple_artifacts_error) = inventory_result(self.apple_list());
        let (prepared_runtimes, prepared_runtimes_error) = inventory_result(self.runtimes_list());
        #[cfg(target_os = "macos")]
        let (native_sim_runtimes, native_sim_runtimes_error) =
            inventory_result(self.sim_runtimes());
        #[cfg(not(target_os = "macos"))]
        let (native_sim_runtimes, native_sim_runtimes_error) = (Vec::new(), None);
        Ok(DaemonShellSnapshot {
            status,
            components,
            doctor,
            apple_artifacts,
            apple_artifacts_error,
            prepared_runtimes,
            prepared_runtimes_error,
            native_sim_runtimes,
            native_sim_runtimes_error,
        })
    }

    /// Executes a non-mutating `--dry-run` probe without spawning a daemon.
    #[must_use]
    pub fn probe_dry_run(&self, paths: &ToolboxPaths) -> DryRunProbeReport {
        if !self.socket_path.exists() {
            return offline_probe_report(self.socket_path.clone(), paths, None);
        }
        match self.fetch_shell_snapshot() {
            Ok(snap) => {
                #[cfg(target_os = "macos")]
                let runtime_count = snap
                    .native_sim_runtimes
                    .iter()
                    .filter(|rt| rt.available && is_ios_runtime(rt))
                    .count();
                #[cfg(not(target_os = "macos"))]
                let runtime_count = snap.prepared_runtimes.len();
                DryRunProbeReport {
                    connected: true,
                    socket_path: self.socket_path.clone(),
                    data_dir: paths.data_dir().to_path_buf(),
                    config_dir: paths.config_dir().to_path_buf(),
                    version: Some(snap.status.version),
                    channel: Some(snap.status.channel),
                    bare_shims: Some(snap.status.bare_shims),
                    component_count: snap.components.components.len(),
                    artifact_count: snap.apple_artifacts.len(),
                    runtime_count,
                    error: None,
                }
            }
            Err(err) => {
                offline_probe_report(self.socket_path.clone(), paths, Some(err.to_string()))
            }
        }
    }

    fn call_typed<T: DeserializeOwned>(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<T, CoreError> {
        let value = self.call_json(method, params)?;
        serde_json::from_value(value).map_err(|err| CoreError::Json {
            context: "decode RPC result",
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
            id: serde_json::Value::from(id),
            method: method.to_owned(),
            params,
        };
        let response: RpcResponse = send_rpc_request(&self.socket_path, &req)?;
        if !response.ok {
            let detail = response
                .error
                .map_or_else(|| String::from("RPC call failed"), |err| err.message);
            return Err(CoreError::ConfigInvalid { message: detail });
        }
        Ok(response.result.unwrap_or(serde_json::Value::Null))
    }
}

fn offline_probe_report(
    socket_path: PathBuf,
    paths: &ToolboxPaths,
    error: Option<String>,
) -> DryRunProbeReport {
    DryRunProbeReport {
        connected: false,
        socket_path,
        data_dir: paths.data_dir().to_path_buf(),
        config_dir: paths.config_dir().to_path_buf(),
        version: None,
        channel: None,
        bare_shims: None,
        component_count: 0,
        artifact_count: 0,
        runtime_count: 0,
        error,
    }
}

fn inventory_result<T>(result: Result<Vec<T>, CoreError>) -> (Vec<T>, Option<String>) {
    match result {
        Ok(items) => (items, None),
        Err(error) => {
            let message = sanitize_cli_stderr(error.to_string().as_bytes())
                .unwrap_or_else(|| String::from("Inventory unavailable."));
            (Vec::new(), Some(message))
        }
    }
}

fn summarize_update_check(raw: &serde_json::Value) -> UpdateCheckSummary {
    let channel = raw
        .get("channel")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("stable")
        .to_owned();
    let Some(entries) = raw.get("updates").and_then(serde_json::Value::as_array) else {
        let message = format!(
            "No cached update info yet for the {channel} channel. Run `xtoolbox update --check` to refresh."
        );
        return UpdateCheckSummary {
            channel,
            updatable_components: BTreeSet::new(),
            manifest_cached: false,
            message,
        };
    };
    let mut updatable_components = BTreeSet::new();
    for item in entries {
        let update_available = item
            .get("update_available")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let skipped = item
            .get("skipped_due_to_pin")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let installed = item
            .get("installed_version")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|ver| !ver.trim().is_empty());
        let component = item
            .get("component")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if update_available && !skipped && installed && !component.is_empty() {
            updatable_components.insert(component.to_owned());
        }
    }
    let updates_available = updatable_components.len();
    let message = match updates_available {
        0 => format!("Up to date on the {channel} channel."),
        1 => format!("1 tool update available on the {channel} channel."),
        n => format!("{n} tool updates available on the {channel} channel."),
    };
    UpdateCheckSummary {
        channel,
        updatable_components,
        manifest_cached: true,
        message,
    }
}

const SIM_OPERAND_BYTES_MAX: usize = 4096;

fn validate_sim_operand<'a>(raw: &'a str, field: &str) -> Result<&'a str, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > SIM_OPERAND_BYTES_MAX
        || trimmed.starts_with('-')
        || trimmed.chars().any(char::is_control)
    {
        return Err(CoreError::ConfigInvalid {
            message: format!("invalid simulator {field}"),
        });
    }
    Ok(trimmed)
}

fn validate_sim_url(raw: &str) -> Result<&str, CoreError> {
    let trimmed = validate_sim_operand(raw, "url")?;
    if trimmed.chars().any(char::is_whitespace) {
        return Err(CoreError::ConfigInvalid {
            message: String::from("URL must not contain whitespace"),
        });
    }
    let Some((scheme, rest)) = trimmed.split_once(':') else {
        return Err(CoreError::ConfigInvalid {
            message: String::from("URL must include a scheme (for example https://)"),
        });
    };
    let valid_scheme = !scheme.is_empty()
        && scheme
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
    if !valid_scheme || rest.is_empty() {
        return Err(CoreError::ConfigInvalid {
            message: String::from("URL has an invalid or empty scheme"),
        });
    }
    Ok(trimmed)
}

/// Formats a `CoreSimulator` device type identifier into a human-readable model label.
#[must_use]
pub fn format_device_type_label(id: &str) -> String {
    let trimmed = id.trim();
    let short = trimmed
        .strip_prefix("com.apple.CoreSimulator.SimDeviceType.")
        .unwrap_or(trimmed);
    let mut out = String::with_capacity(short.len());
    for (idx, part) in short.split('-').enumerate() {
        if idx > 0 {
            if part == "inch" && !out.is_empty() && !out.ends_with(' ') {
                out.push('-');
            } else {
                out.push(' ');
            }
        }
        out.push_str(part);
    }
    out
}

/// Infers the Apple product family (`iPhone`, `iPad`, `Apple Watch`, `Apple TV`, or `Apple Vision`)
/// from a `CoreSimulator` device type identifier.
#[must_use]
pub fn infer_device_product_family(id: &str) -> Option<String> {
    let trimmed = id.trim();
    let short = trimmed
        .strip_prefix("com.apple.CoreSimulator.SimDeviceType.")
        .unwrap_or(trimmed);
    let lower = short.to_ascii_lowercase();
    let family = if lower.starts_with("iphone") {
        "iPhone"
    } else if lower.starts_with("ipad") {
        "iPad"
    } else if lower.starts_with("apple-watch")
        || lower.starts_with("apple watch")
        || lower.starts_with("applewatch")
    {
        "Apple Watch"
    } else if lower.starts_with("apple-tv")
        || lower.starts_with("apple tv")
        || lower.starts_with("appletv")
    {
        "Apple TV"
    } else if lower.starts_with("apple-vision")
        || lower.starts_with("apple vision")
        || lower.starts_with("applevision")
    {
        "Apple Vision"
    } else {
        return None;
    };
    Some(String::from(family))
}

/// Returns `true` when `rt` targets iOS (by `platform`, identifier, or name).
#[must_use]
pub fn is_ios_runtime(rt: &SimRuntimeSummary) -> bool {
    if let Some(plat) = rt.platform.as_deref() {
        return plat.eq_ignore_ascii_case("ios");
    }
    rt.identifier.contains(".iOS-")
        || rt.identifier.starts_with("iOS-")
        || rt.name.starts_with("iOS")
}

/// Returns `true` when `rt` allows creating `device_type_id` (or advertises no restriction list).
#[must_use]
pub fn runtime_supports_device_type(rt: &SimRuntimeSummary, device_type_id: &str) -> bool {
    rt.supported_device_types.is_empty()
        || rt
            .supported_device_types
            .iter()
            .any(|dt| dt.identifier == device_type_id)
}

/// Normalizes `simctl list runtimes --json` output returned by `sim.runtimes`.
#[must_use]
pub fn parse_simctl_runtimes_json(value: &serde_json::Value) -> Vec<SimRuntimeSummary> {
    let Some(entries) = value.get("runtimes").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut out: Vec<SimRuntimeSummary> = entries.iter().filter_map(parse_runtime_item).collect();
    out.sort_by(|left, right| {
        runtime_version_key(&left.version)
            .cmp(&runtime_version_key(&right.version))
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.identifier.cmp(&right.identifier))
    });
    out
}

fn parse_device_types(value: Option<&serde_json::Value>) -> Vec<SimDeviceTypeInfo> {
    let Some(items) = value.and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    let mut seen = BTreeSet::new();
    for dt in items {
        let Some(identifier) = non_empty_str(dt.get("identifier")) else {
            continue;
        };
        if validate_sim_operand(identifier, "device_type").is_err()
            || !seen.insert(identifier.to_owned())
        {
            continue;
        }
        let name = non_empty_str(dt.get("name"))
            .map_or_else(|| format_device_type_label(identifier), str::to_owned);
        let product_family =
            non_empty_str(dt.get("productFamily").or_else(|| dt.get("product_family")))
                .map(str::to_owned)
                .or_else(|| infer_device_product_family(identifier));
        out.push(SimDeviceTypeInfo {
            identifier: identifier.to_owned(),
            name,
            product_family,
        });
    }
    out
}

fn parse_runtime_item(item: &serde_json::Value) -> Option<SimRuntimeSummary> {
    let identifier = non_empty_str(item.get("identifier"))?.to_owned();
    let name = non_empty_str(item.get("name")).map_or_else(|| identifier.clone(), str::to_owned);
    let version = non_empty_str(item.get("version")).unwrap_or("").to_owned();
    let build_version = non_empty_str(
        item.get("buildversion")
            .or_else(|| item.get("build_version")),
    )
    .map(str::to_owned);
    let platform = non_empty_str(item.get("platform")).map(str::to_owned);
    let supported_device_types = parse_device_types(item.get("supportedDeviceTypes"));
    let available = item
        .get("isAvailable")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or_else(|| {
            item.get("availability")
                .and_then(serde_json::Value::as_str)
                .is_none_or(|avail| avail == "(available)")
        });
    Some(SimRuntimeSummary {
        identifier,
        name,
        version,
        build_version,
        platform,
        supported_device_types,
        available,
    })
}

/// Sanitizes simulator/tooling errors into bounded plain-language messages safe for the UI.
#[must_use]
pub fn format_sim_error_for_user(context: &SimErrorContext, err: &CoreError) -> String {
    match err {
        CoreError::ConfigInvalid { message } => format_sim_config_error(context, message),
        CoreError::Io { .. } => {
            if matches!(context, SimErrorContext::PoolStatus) {
                String::from("Standby pool status is temporarily unavailable.")
            } else {
                String::from("Could not reach the local simulator service.")
            }
        }
        _ => sim_error_fallback(context),
    }
}

fn format_sim_config_error(context: &SimErrorContext, message: &str) -> String {
    let trimmed = message.trim();
    if is_safe_client_validation_message(trimmed) {
        return trimmed.to_owned();
    }
    let lower = trimmed.to_ascii_lowercase();
    if is_missing_xsim_error(&lower) {
        return String::from("xsim is not installed yet.");
    }
    if matches!(context, SimErrorContext::PoolStatus) {
        return if is_unsupported_pool_error(&lower) {
            String::from("Standby pool is not supported by the active xsim release.")
        } else {
            String::from("Standby pool status is temporarily unavailable.")
        };
    }
    if let Some(state_hint) = format_sim_state_error(context, &lower) {
        return state_hint;
    }
    sim_error_fallback(context)
}

fn is_safe_client_validation_message(message: &str) -> bool {
    matches!(
        message,
        "invalid simulator name"
            | "invalid simulator device_type"
            | "invalid simulator runtime"
            | "invalid simulator device"
            | "invalid simulator output_path"
            | "invalid simulator new_name"
            | "invalid simulator lease_id"
            | "invalid simulator url"
            | "invalid simulator bundle_id"
            | "invalid simulator identifier"
            | "unsupported file type (expected .app)"
            | "unsupported file type (expected .cer or .crt or .pem or .der)"
            | "certificate path is required for sim.keychain 'add-root-cert'"
            | "certificate path is required for sim.keychain 'add-cert'"
            | "certificate path is not accepted for sim.keychain 'reset'"
            | "artifact path must be valid UTF-8"
            | "screenshot path must be valid UTF-8"
            | "invalid artifact path"
            | "simulator bundle_id must not contain whitespace"
            | "URL must not contain whitespace"
            | "URL must include a scheme (for example https://)"
            | "URL has an invalid or empty scheme"
    )
}

fn is_missing_xsim_error(lower: &str) -> bool {
    lower.starts_with("xsim is not installed")
        || lower.starts_with("cannot locate xsim")
        || lower.starts_with("no active 'xsim'")
        || lower.starts_with("no active version for component 'xsim'")
        || lower.starts_with("missing component 'xsim'")
        || lower == "noactiveversion"
}

fn is_unsupported_pool_error(lower: &str) -> bool {
    lower.contains("unsupported")
        || lower.contains("not support")
        || lower.contains("unknown method")
        || lower.contains("unimplemented")
        || lower.contains("command not found")
        || lower.contains("unrecognized")
}

fn format_sim_state_error(context: &SimErrorContext, lower: &str) -> Option<String> {
    if let SimErrorContext::Terminate { bundle_id } = context
        && (lower.contains("not running")
            || lower.contains("no matching process")
            || lower.contains("is not open")
            || lower.contains("unable to terminate"))
    {
        return Some(format!(
            "'{bundle_id}' is not currently running on this simulator."
        ));
    }
    if matches!(context, SimErrorContext::Clone)
        && (lower.contains("shutdown") || lower.contains("only clone"))
    {
        return Some(String::from("Shut down the simulator before cloning."));
    }
    if lower.contains("must be booted")
        || lower.contains("invalid device state")
        || lower.contains("unable to boot")
    {
        return Some(String::from(
            "Boot this simulator and wait until it is ready, then try again.",
        ));
    }
    None
}

fn sim_error_fallback(context: &SimErrorContext) -> String {
    match context {
        SimErrorContext::Devices => String::from("Could not load simulator devices."),
        SimErrorContext::ContainerEngine => {
            String::from("Could not save container engine preference.")
        }
        SimErrorContext::RunApp => {
            String::from("Could not install or launch that .app bundle on the simulator.")
        }
        SimErrorContext::Clone => String::from("Could not clone the selected simulator."),
        SimErrorContext::ListApps => {
            String::from("Could not load installed apps for this simulator.")
        }
        SimErrorContext::Terminate { bundle_id } => {
            format!("Could not quit '{bundle_id}' on this simulator.")
        }
        SimErrorContext::Keychain => String::from("Could not update the simulator keychain."),
        SimErrorContext::PoolStatus => {
            String::from("Standby pool status is temporarily unavailable.")
        }
        SimErrorContext::PoolRelease => String::from("Could not release that standby pool lease."),
        SimErrorContext::DeviceAction => String::from("Could not update simulator state."),
        SimErrorContext::OpenUrl => String::from("Could not open that URL in the simulator."),
        SimErrorContext::Runtimes => String::from("Could not load installed simulator runtimes."),
        SimErrorContext::Create => String::from("Could not create the requested simulator."),
        SimErrorContext::Screenshot => String::from("Could not save simulator screenshot."),
    }
}

/// Decodes a `sim.clone` RPC result, verifying confirmation, target fields, and safe `udid`.
///
/// # Errors
///
/// Returns [`CoreError::Json`] if `cloned` is false, target fields mismatch, or `udid` is unsafe.
pub fn parse_sim_clone_json(
    value: &serde_json::Value,
    fallback_device: &str,
    fallback_new_name: &str,
) -> Result<SimClonePayload, CoreError> {
    let obj = expect_json_object(value, "decode sim.clone", "sim.clone")?;
    let udid = match obj.get("udid") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(raw)) => Some(
            validate_sim_udid(raw)
                .map_err(|_| CoreError::Json {
                    context: "decode sim.clone",
                    message: String::from("sim.clone returned an invalid cloned identifier"),
                })?
                .to_owned(),
        ),
        Some(_) => {
            return Err(CoreError::Json {
                context: "decode sim.clone",
                message: String::from("'udid' must be a simulator identifier string"),
            });
        }
    };
    let cloned = match obj.get("cloned") {
        None | Some(serde_json::Value::Null) => udid.is_some(),
        Some(flag) => flag.as_bool().ok_or_else(|| CoreError::Json {
            context: "decode sim.clone",
            message: String::from("'cloned' must be a boolean"),
        })?,
    };
    if !cloned {
        return Err(CoreError::Json {
            context: "decode sim.clone",
            message: String::from("sim.clone did not report cloned=true or a cloned udid"),
        });
    }
    let device = match_expected_field(
        obj,
        &["device"],
        fallback_device,
        "decode sim.clone",
        "device",
    )?;
    let new_name = match_expected_field(
        obj,
        &["new_name"],
        fallback_new_name,
        "decode sim.clone",
        "new_name",
    )?;
    Ok(SimClonePayload {
        device,
        new_name,
        udid,
        cloned,
    })
}

/// Validates a `sim.terminate` RPC result for confirmation and target identity.
///
/// # Errors
///
/// Returns [`CoreError::Json`] when `terminated != true` or returned target fields mismatch.
pub fn parse_sim_terminate_json(
    value: &serde_json::Value,
    expected_device: &str,
    expected_bundle_id: &str,
) -> Result<(), CoreError> {
    let obj = expect_json_object(value, "decode sim.terminate", "sim.terminate")?;
    if obj.get("terminated").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err(CoreError::Json {
            context: "decode sim.terminate",
            message: String::from("sim.terminate did not confirm terminated=true"),
        });
    }
    let _ = match_expected_field(
        obj,
        &["device"],
        expected_device,
        "decode sim.terminate",
        "device",
    )?;
    let _ = match_expected_field(
        obj,
        &["bundle_id", "bundleId"],
        expected_bundle_id,
        "decode sim.terminate",
        "bundle_id",
    )?;
    Ok(())
}

/// Validates a `sim.keychain` RPC result for confirmation, device identity, and action.
///
/// # Errors
///
/// Returns [`CoreError::Json`] when `updated != true` or returned target fields mismatch.
pub fn parse_sim_keychain_json(
    value: &serde_json::Value,
    expected_device: &str,
    expected_action: SimKeychainAction,
) -> Result<(), CoreError> {
    let obj = expect_json_object(value, "decode sim.keychain", "sim.keychain")?;
    if obj.get("updated").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err(CoreError::Json {
            context: "decode sim.keychain",
            message: String::from("sim.keychain did not confirm updated=true"),
        });
    }
    let _ = match_expected_field(
        obj,
        &["device"],
        expected_device,
        "decode sim.keychain",
        "device",
    )?;
    let _ = match_expected_field(
        obj,
        &["action"],
        expected_action.as_str(),
        "decode sim.keychain",
        "action",
    )?;
    Ok(())
}

/// Decodes a `sim.listapps` RPC result into sorted [`SimInstalledApp`] entries.
///
/// # Errors
///
/// Returns [`CoreError::Json`] if `value` is malformed or `simctl listapps` returned non-JSON text.
pub fn parse_sim_listapps_json(
    value: &serde_json::Value,
) -> Result<Vec<SimInstalledApp>, CoreError> {
    let Some(obj) = value.as_object() else {
        return Err(CoreError::Json {
            context: "decode sim.listapps",
            message: String::from("sim.listapps response must be a JSON object"),
        });
    };
    let mut apps = if let Some(apps_val) = obj.get("apps") {
        match apps_val {
            serde_json::Value::Object(map) => parse_sim_app_map(map),
            serde_json::Value::Array(items) => parse_sim_app_array(items),
            _ => {
                return Err(CoreError::Json {
                    context: "decode sim.listapps",
                    message: String::from("'apps' must be a JSON object or array"),
                });
            }
        }
    } else if let Some(output_val) = obj.get("output") {
        let is_empty_output = output_val.is_null()
            || output_val
                .as_str()
                .is_some_and(|text| text.trim().is_empty());
        if !is_empty_output {
            return Err(CoreError::Json {
                context: "decode sim.listapps",
                message: String::from("simctl listapps returned non-JSON text output"),
            });
        }
        Vec::new()
    } else {
        parse_sim_app_map(obj)
    };
    apps.sort_by(|left, right| {
        sim_app_type_rank(left.app_type)
            .cmp(&sim_app_type_rank(right.app_type))
            .then_with(|| {
                left.display_name
                    .to_ascii_lowercase()
                    .cmp(&right.display_name.to_ascii_lowercase())
            })
            .then_with(|| left.bundle_id.cmp(&right.bundle_id))
            .then_with(|| left.display_name.cmp(&right.display_name))
    });
    Ok(apps)
}

const fn sim_app_type_rank(app_type: SimAppType) -> u8 {
    match app_type {
        SimAppType::User => 0,
        SimAppType::Unknown => 1,
        SimAppType::System => 2,
    }
}

fn parse_sim_app_map(map: &serde_json::Map<String, serde_json::Value>) -> Vec<SimInstalledApp> {
    let mut out = Vec::with_capacity(map.len());
    for (key, entry_val) in map {
        let Some(app_obj) = entry_val.as_object() else {
            continue;
        };
        if let Some(app) = parse_sim_app_entry(app_obj, Some(key)) {
            out.push(app);
        }
    }
    out
}

fn parse_sim_app_array(items: &[serde_json::Value]) -> Vec<SimInstalledApp> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(app_obj) = item.as_object() else {
            continue;
        };
        if let Some(app) = parse_sim_app_entry(app_obj, None) {
            out.push(app);
        }
    }
    out
}

fn parse_sim_app_entry(
    app_obj: &serde_json::Map<String, serde_json::Value>,
    fallback_bundle_id: Option<&str>,
) -> Option<SimInstalledApp> {
    let bundle_id = non_empty_str(
        app_obj
            .get("CFBundleIdentifier")
            .or_else(|| app_obj.get("bundle_id"))
            .or_else(|| app_obj.get("bundleId")),
    )
    .or_else(|| fallback_bundle_id.map(str::trim).filter(|s| !s.is_empty()))?
    .to_owned();
    let display_name = non_empty_str(
        app_obj
            .get("CFBundleDisplayName")
            .or_else(|| app_obj.get("CFBundleName"))
            .or_else(|| app_obj.get("display_name"))
            .or_else(|| app_obj.get("displayName")),
    )
    .unwrap_or(&bundle_id)
    .to_owned();
    let version = non_empty_display_value(app_obj.get("CFBundleShortVersionString"))
        .or_else(|| non_empty_display_value(app_obj.get("CFBundleVersion")))
        .or_else(|| non_empty_display_value(app_obj.get("version")));
    let app_type = match non_empty_str(
        app_obj
            .get("ApplicationType")
            .or_else(|| app_obj.get("app_type"))
            .or_else(|| app_obj.get("appType")),
    ) {
        Some(raw) if raw.eq_ignore_ascii_case("user") => SimAppType::User,
        Some(raw) if raw.eq_ignore_ascii_case("system") => SimAppType::System,
        _ => SimAppType::Unknown,
    };
    Some(SimInstalledApp {
        bundle_id,
        display_name,
        version,
        app_type,
    })
}

/// Normalizes raw `sim.pool.status` slot descriptors into [`SimPoolSlotSummary`] entries.
#[must_use]
pub fn parse_pool_slots(slots: &[serde_json::Value]) -> Vec<SimPoolSlotSummary> {
    let mut out = Vec::with_capacity(slots.len());
    for slot in slots {
        let Some(obj) = slot.as_object() else {
            continue;
        };
        let lease_id = non_empty_str(obj.get("lease_id").or_else(|| obj.get("leaseId")))
            .and_then(|raw| validate_sim_operand(raw, "lease_id").ok())
            .map(str::to_owned);
        let udid = non_empty_str(
            obj.get("udid")
                .or_else(|| obj.get("device"))
                .or_else(|| obj.get("device_udid")),
        )
        .map(str::to_owned);
        let owner = non_empty_str(obj.get("owner")).map(str::to_owned);
        let state = non_empty_str(obj.get("state").or_else(|| obj.get("status"))).map_or_else(
            || {
                if lease_id.is_some() {
                    String::from("leased")
                } else {
                    String::from("ready")
                }
            },
            str::to_owned,
        );
        let expires_at = non_empty_str(obj.get("expires_at").or_else(|| obj.get("expiresAt")))
            .map(str::to_owned);
        out.push(SimPoolSlotSummary {
            lease_id,
            udid,
            owner,
            state,
            expires_at,
        });
    }
    out
}

/// Validates a `sim.pool.release` RPC result, enforcing `released == true` and lease match.
///
/// # Errors
///
/// Returns [`CoreError::Json`] when confirmation is missing or `lease_id` mismatches.
pub fn parse_sim_pool_release_json(
    value: &serde_json::Value,
    fallback_lease_id: &str,
) -> Result<SimPoolReleasePayload, CoreError> {
    let obj = expect_json_object(value, "decode sim.pool.release", "sim.pool.release")?;
    if obj.get("released").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err(CoreError::Json {
            context: "decode sim.pool.release",
            message: String::from("sim.pool.release did not report released=true"),
        });
    }
    let lease_id = match_expected_field(
        obj,
        &["lease_id", "leaseId"],
        fallback_lease_id,
        "decode sim.pool.release",
        "lease_id",
    )?;
    Ok(SimPoolReleasePayload {
        lease_id,
        released: true,
    })
}

fn expect_json_object<'a>(
    value: &'a serde_json::Value,
    context: &'static str,
    label: &str,
) -> Result<&'a serde_json::Map<String, serde_json::Value>, CoreError> {
    value.as_object().ok_or_else(|| CoreError::Json {
        context,
        message: format!("{label} response must be a JSON object"),
    })
}

fn match_expected_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
    expected: &str,
    context: &'static str,
    field_label: &str,
) -> Result<String, CoreError> {
    let clean_expected = expected.trim();
    if clean_expected.is_empty() {
        return Err(CoreError::Json {
            context,
            message: format!("missing '{field_label}' in {context}"),
        });
    }
    for &key in keys {
        if let Some(value) = obj.get(key)
            && !value.is_null()
        {
            let returned = value
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CoreError::Json {
                    context,
                    message: format!("'{key}' must be a non-empty string"),
                })?;
            if returned != clean_expected {
                return Err(CoreError::Json {
                    context,
                    message: format!("mismatched '{key}' in response"),
                });
            }
        }
    }
    Ok(clean_expected.to_owned())
}

fn non_empty_str(val: Option<&serde_json::Value>) -> Option<&str> {
    val.and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn non_empty_display_value(val: Option<&serde_json::Value>) -> Option<String> {
    match val? {
        serde_json::Value::String(text) => {
            let trimmed = text.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        serde_json::Value::Number(num) => Some(num.to_string()),
        _ => None,
    }
}

pub(crate) fn validate_sim_udid(raw: &str) -> Result<&str, CoreError> {
    const SIM_UDID_BYTES_MAX: usize = 128;
    let trimmed = raw.trim();
    let valid_chars = !trimmed.is_empty()
        && trimmed.len() <= SIM_UDID_BYTES_MAX
        && !trimmed.starts_with('-')
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if !valid_chars {
        return Err(CoreError::ConfigInvalid {
            message: String::from("invalid simulator identifier"),
        });
    }
    Ok(trimmed)
}

fn runtime_version_key(raw: &str) -> (u8, std::cmp::Reverse<Vec<u64>>, &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (1, std::cmp::Reverse(Vec::new()), trimmed);
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('.') {
        let Ok(num) = seg.trim().parse::<u64>() else {
            return (1, std::cmp::Reverse(Vec::new()), trimmed);
        };
        parts.push(num);
    }
    (0, std::cmp::Reverse(parts), trimmed)
}

pub(crate) fn validate_sim_bundle_id(raw: &str) -> Result<&str, CoreError> {
    let trimmed = validate_sim_operand(raw, "bundle_id")?;
    if trimmed.chars().any(char::is_whitespace) {
        return Err(CoreError::ConfigInvalid {
            message: String::from("simulator bundle_id must not contain whitespace"),
        });
    }
    Ok(trimmed)
}

pub(crate) fn validate_cert_path(path: &Path) -> Result<&str, CoreError> {
    validate_artifact_path(path, &["cer", "crt", "pem", "der"])
}

pub(crate) fn validate_safe_absolute_path(path: &Path) -> Result<&str, CoreError> {
    const ARTIFACT_PATH_BYTES_MAX: usize = 4096;
    let raw = path.to_str().ok_or_else(|| CoreError::ConfigInvalid {
        message: String::from("artifact path must be valid UTF-8"),
    })?;
    if raw.is_empty()
        || raw.len() > ARTIFACT_PATH_BYTES_MAX
        || raw.trim() != raw
        || raw.starts_with('-')
        || raw.chars().any(char::is_control)
        || !Path::new(raw).is_absolute()
    {
        return Err(CoreError::ConfigInvalid {
            message: String::from("invalid artifact path"),
        });
    }
    Ok(raw)
}

pub(crate) fn validate_artifact_path<'a>(
    path: &'a Path,
    allowed_exts: &[&str],
) -> Result<&'a str, CoreError> {
    let raw = validate_safe_absolute_path(path)?;
    let ext = Path::new(raw)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    if !allowed_exts
        .iter()
        .any(|allowed| ext.eq_ignore_ascii_case(allowed))
    {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "unsupported file type (expected {})",
                allowed_exts
                    .iter()
                    .map(|item| format!(".{item}"))
                    .collect::<Vec<_>>()
                    .join(" or ")
            ),
        });
    }
    Ok(raw)
}

/// Decodes a `upload.preflight` RPC result into [`UploadPreflightPayload`].
///
/// # Errors
///
/// Returns [`CoreError::Json`] if expected fields are absent or malformed.
pub fn parse_upload_preflight_json(
    value: &serde_json::Value,
) -> Result<UploadPreflightPayload, CoreError> {
    let Some(ipa_val) = value.get("ipa") else {
        return Err(CoreError::Json {
            context: "decode upload.preflight ipa",
            message: String::from("missing 'ipa' object"),
        });
    };
    let ipa: IpaInspectSummary =
        serde_json::from_value(ipa_val.clone()).map_err(|err| CoreError::Json {
            context: "decode upload.preflight ipa",
            message: err.to_string(),
        })?;
    let Some(auth_val) = value.get("auth") else {
        return Err(CoreError::Json {
            context: "decode upload.preflight auth",
            message: String::from("missing 'auth' object"),
        });
    };
    Ok(UploadPreflightPayload {
        ipa,
        auth: parse_upload_auth_readiness(auth_val)?,
    })
}

fn require_json_bool(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<bool, CoreError> {
    obj.get(key)
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| CoreError::Json {
            context: "decode upload.preflight auth",
            message: format!("missing or non-boolean '{key}'"),
        })
}

fn parse_upload_auth_readiness(
    auth_val: &serde_json::Value,
) -> Result<UploadAuthReadiness, CoreError> {
    let Some(obj) = auth_val.as_object() else {
        return Err(CoreError::Json {
            context: "decode upload.preflight auth",
            message: String::from("'auth' must be a JSON object"),
        });
    };
    let readiness = |key| {
        require_json_bool(obj, key).map(|ready| {
            if ready {
                CredentialReadiness::Ready
            } else {
                CredentialReadiness::NotConfigured
            }
        })
    };
    let mut present_env_vars = Vec::new();
    for (json_key, env_name) in [
        ("key_id_present", "ASC_KEY_ID"),
        ("issuer_id_present", "ASC_ISSUER_ID"),
        ("private_key_path_present", "ASC_PRIVATE_KEY_PATH"),
        ("myacinfo_present", "ASC_MYACINFO"),
        ("itctx_present", "ASC_ITCTX"),
    ] {
        if require_json_bool(obj, json_key)? {
            present_env_vars.push(env_name);
        }
    }
    Ok(UploadAuthReadiness {
        team_api_key: readiness("v1_team_ready")?,
        individual_api_key: readiness("v1_individual_ready")?,
        iris_session: readiness("iris_ready")?,
        present_env_vars,
    })
}

/// Decodes a `sign.verify` RPC result into [`SignVerifyPayload`].
///
/// # Errors
///
/// Returns [`CoreError::Json`] if expected fields are absent or malformed.
pub fn parse_sign_verify_json(value: &serde_json::Value) -> Result<SignVerifyPayload, CoreError> {
    match value.get("mode").and_then(serde_json::Value::as_str) {
        Some("archive_inspection") => {
            if value.get("verified").and_then(serde_json::Value::as_bool) != Some(false) {
                return Err(CoreError::Json {
                    context: "decode sign.verify ipa",
                    message: String::from("archive_inspection requires verified=false"),
                });
            }
            let Some(ipa_val) = value.get("ipa") else {
                return Err(CoreError::Json {
                    context: "decode sign.verify ipa",
                    message: String::from("missing 'ipa' summary"),
                });
            };
            let ipa: IpaInspectSummary =
                serde_json::from_value(ipa_val.clone()).map_err(|err| CoreError::Json {
                    context: "decode sign.verify ipa",
                    message: err.to_string(),
                })?;
            Ok(SignVerifyPayload::IpaArchiveInspection(ipa))
        }
        Some("verified") => {
            let report: AppSignVerifyReport =
                serde_json::from_value(value.clone()).map_err(|err| CoreError::Json {
                    context: "decode sign.verify report",
                    message: err.to_string(),
                })?;
            if !report.verified {
                return Err(CoreError::Json {
                    context: "decode sign.verify report",
                    message: String::from("verified mode reported verified=false"),
                });
            }
            Ok(SignVerifyPayload::AppBundle(report))
        }
        _ => Err(CoreError::Json {
            context: "decode sign.verify",
            message: String::from("unsupported or missing verification mode"),
        }),
    }
}

pub(crate) fn validate_ips_report_path(path: &Path) -> Result<&str, CoreError> {
    validate_safe_absolute_path(path)
}

pub(crate) fn validate_macho_binary_path(path: &Path) -> Result<&str, CoreError> {
    let clean = validate_safe_absolute_path(path)?;
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
    {
        return Err(CoreError::ConfigInvalid {
            message: String::from(
                "choose the Mach-O executable file inside the .app bundle (not the .app directory)",
            ),
        });
    }
    Ok(clean)
}

/// Decodes a `schema.list` (`format = "all"`) RPC result into [`SchemaListPayload`].
///
/// # Errors
///
/// Returns [`CoreError::Json`] if expected fields are missing, malformed, `format` is not `"all"`,
/// or `count` disagrees with `commands.len()`.
pub fn parse_schema_list_json(value: &serde_json::Value) -> Result<SchemaListPayload, CoreError> {
    #[derive(Deserialize)]
    struct RawSchemaList {
        schema_version: u32,
        format: String,
        count: u64,
        commands: Vec<SchemaCommandSummary>,
    }
    let raw: RawSchemaList =
        serde_json::from_value(value.clone()).map_err(|err| CoreError::Json {
            context: "decode schema.list",
            message: err.to_string(),
        })?;
    if raw.format != "all" {
        return Err(CoreError::Json {
            context: "decode schema.list",
            message: format!(
                "unexpected schema.list format '{}' (expected 'all')",
                raw.format
            ),
        });
    }
    if u64::try_from(raw.commands.len()) != Ok(raw.count) {
        return Err(CoreError::Json {
            context: "decode schema.list",
            message: format!(
                "schema.list count {} does not match commands length {}",
                raw.count,
                raw.commands.len()
            ),
        });
    }
    Ok(SchemaListPayload {
        schema_version: raw.schema_version,
        count: raw.count,
        commands: raw.commands,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;
    use std::thread;

    use tempfile::TempDir;
    use xtoolbox_core::paths::EnvSnapshot;
    use xtoolbox_core::rpc::{ServeOptions, serve_unix_socket};

    use super::*;

    #[cfg(unix)]
    #[test]
    fn managed_cli_symlink_must_resolve_to_a_regular_file() {
        use std::os::unix::fs::symlink;
        let home = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(home.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        fs::create_dir_all(paths.bin_dir()).unwrap();
        let shim = paths.bin_dir().join("xtoolbox");
        let target = home.path().join("installed");
        symlink(&target, &shim).unwrap();
        assert!(!is_regular_file(&shim));
        fs::create_dir(&target).unwrap();
        assert!(!is_regular_file(&shim));
        fs::remove_dir(&target).unwrap();
        fs::write(&target, b"cli").unwrap();
        assert_eq!(resolve_xtoolbox_binary(None, Some(&paths)), shim);
    }

    #[test]
    fn resolve_xtoolbox_binary_prefers_sibling() {
        let dir = TempDir::new().unwrap();
        let gui_exe = dir.path().join("xtoolbox-app");
        let sibling_cli = dir.path().join("xtoolbox");
        fs::write(&gui_exe, b"gui").unwrap();
        fs::write(&sibling_cli, b"cli").unwrap();
        assert_eq!(resolve_xtoolbox_binary(Some(&gui_exe), None), sibling_cli);

        assert_eq!(
            resolve_xtoolbox_binary(Some(Path::new("/nonexistent/xtoolbox-app")), None),
            PathBuf::from("xtoolbox")
        );
    }

    #[test]
    fn resolve_xtoolbox_binary_finds_workspace_target_and_bin_fallback() {
        let root = TempDir::new().unwrap();
        let app_bin = root
            .path()
            .join("apps/xtoolbox-app/target/debug/xtoolbox-app");
        let ws_cli = root.path().join("target/debug/xtoolbox");
        fs::create_dir_all(app_bin.parent().unwrap()).unwrap();
        fs::create_dir_all(ws_cli.parent().unwrap()).unwrap();
        fs::write(&app_bin, b"app").unwrap();
        fs::write(&ws_cli, b"cli").unwrap();
        assert_eq!(resolve_xtoolbox_binary(Some(&app_bin), None), ws_cli);

        let home = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(home.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let bin_cli = paths.bin_dir().join("xtoolbox");
        fs::create_dir_all(paths.bin_dir()).unwrap();
        fs::write(&bin_cli, b"bin-cli").unwrap();
        assert_eq!(
            resolve_xtoolbox_binary(Some(Path::new("/nonexistent/xtoolbox-app")), Some(&paths)),
            bin_cli
        );
    }

    #[test]
    fn client_fetches_snapshot_and_probes_live_0600_socket() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let sock = paths.rpc_socket_path();

        let client = DaemonClient::new(sock.clone());
        let offline = client.probe_dry_run(&paths);
        assert!(!offline.connected);
        assert_eq!(offline.component_count, 0);

        let serve_paths = paths.clone();
        let handle = thread::spawn(move || {
            serve_unix_socket(
                &serve_paths,
                &ServeOptions {
                    socket_path: None,
                    max_requests: Some(12),
                },
            )
            .unwrap()
        });

        assert!(wait_for_socket_ready(&sock, Duration::from_secs(3)));
        let live = client.probe_dry_run(&paths);
        assert!(live.connected);
        assert_eq!(live.component_count, 5);
        assert!(live.version.is_some());

        let ping = client.ping().unwrap();
        assert_eq!(ping["pong"], true);

        assert_eq!(
            client.engine_set(ContainerEngine::Docker).unwrap(),
            ContainerEngine::Docker
        );
        assert!(
            client
                .apple_import(Path::new("/nonexistent/Xcode.xip"), Some("xcode_xip"))
                .is_err()
        );

        let shutdown = client.shutdown().unwrap();
        assert!(shutdown.is_object() || shutdown.is_null() || shutdown.is_boolean());
        let report = handle.join().unwrap();
        assert!(report.shutdown_requested);
    }

    #[test]
    fn runtime_download_command_builder_validates_operands_and_isolates_env() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let cmd = build_ios_runtime_download_command(
            Path::new("/usr/bin/xtoolbox"),
            &paths,
            Some(dir.path()),
            "26.5",
            "x86_64",
        )
        .unwrap();
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "apple",
                "download",
                "26.5",
                "--kind",
                "simulator",
                "--platform",
                "ios",
                "--arch",
                "x86_64",
                "--json"
            ]
        );
        assert!(
            build_ios_runtime_download_command(
                Path::new("/usr/bin/xtoolbox"),
                &paths,
                None,
                "../evil",
                "arm64"
            )
            .is_err()
        );
        assert!(
            build_ios_runtime_download_command(
                Path::new("/usr/bin/xtoolbox"),
                &paths,
                None,
                "27.0",
                "mips"
            )
            .is_err()
        );
    }

    #[test]
    fn xcode_download_command_builder_validates_account_and_flags() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let cmd = build_xcode_download_command(
            Path::new("/usr/bin/xtoolbox"),
            &paths,
            Some(dir.path()),
            "dev@example.com",
        )
        .unwrap();
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "apple",
                "download",
                "latest",
                "--kind",
                "xip",
                "--account",
                "dev@example.com",
                "--json",
            ]
        );
        assert!(
            build_xcode_download_command(Path::new("/usr/bin/xtoolbox"), &paths, None, "").is_err()
        );
        assert!(
            build_xcode_download_command(
                Path::new("/usr/bin/xtoolbox"),
                &paths,
                None,
                "bad account"
            )
            .is_err()
        );
    }

    #[test]
    fn component_install_command_isolates_env_and_sanitizes_stderr() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let cmd = build_component_install_command(
            Path::new("/usr/bin/xtoolbox"),
            &paths,
            Some(dir.path()),
            ComponentId::Xtool,
        );
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["install", "xtool", "--json"]);

        let msg = sanitize_cli_stderr(
            b"\n  xtoolbox: download failed for 'https://xtoolbox.dev/manifests/stable/manifest.json?sig=secret': offline\n",
        )
        .unwrap();
        assert_eq!(
            msg,
            "download failed for 'https://xtoolbox.dev/manifests/stable/manifest.json': offline"
        );
        assert_eq!(sanitize_cli_stderr(b"   \n "), None);
        assert_eq!(sanitize_cli_stderr(b"xtoolbox: myacinfo=secret"), None);
        assert_eq!(sanitize_cli_stderr(b"Bearer topsecret"), None);
        let long_msg = format!("xtoolbox: {}", "a".repeat(300));
        assert_eq!(
            sanitize_cli_stderr(long_msg.as_bytes()).unwrap().len(),
            MAX_CLI_STDERR_CHARS
        );
    }

    #[test]
    fn sanitize_log_line_strips_ansi_queries_and_secrets() {
        assert_eq!(
            sanitize_log_line("\u{1b}[31mxtoolbox:\u{1b}[0m download https://xtoolbox.dev/m?k=1")
                .as_deref(),
            Some("xtoolbox: download https://xtoolbox.dev/m")
        );
        assert_eq!(sanitize_log_line("\u{1b}[32m   \u{1b}[0m"), None);
        assert_eq!(sanitize_log_line("Authorization: Bearer abc"), None);
        assert_eq!(sanitize_log_line("ADCDownloadAuth=secret"), None);
        let long_line = "x".repeat(300);
        assert_eq!(
            sanitize_log_line(&long_line).unwrap().len(),
            MAX_LOG_LINE_CHARS
        );
    }

    #[cfg(unix)]
    #[test]
    fn streaming_command_relays_sanitized_stdout_and_stderr_lines() {
        let mut lines = Vec::new();
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "printf 'first\\n'; printf 'second line\\n' >&2"]);
        run_streaming_command(cmd, "test sh", Path::new("sh"), |line| lines.push(line)).unwrap();
        assert!(lines.iter().any(|l| l == "first"));
        assert!(lines.iter().any(|l| l == "second line"));

        let mut fail_lines = Vec::new();
        let mut fail_cmd = Command::new("sh");
        fail_cmd.args(["-c", "printf 'xtoolbox: offline failure\\n' >&2; exit 2"]);
        let err = run_streaming_command(fail_cmd, "test fail", Path::new("sh"), |line| {
            fail_lines.push(line);
        })
        .unwrap_err();
        assert_eq!(fail_lines, vec![String::from("xtoolbox: offline failure")]);
        assert!(err.to_string().contains("xtoolbox: offline failure"));
    }

    #[test]
    fn apple_auth_helper_resolution_and_output_parsing_behave_deterministically() {
        let dir = TempDir::new().unwrap();
        let sibling_dir = dir.path().join("bin");
        fs::create_dir_all(&sibling_dir).unwrap();
        let fake_app = sibling_dir.join("xtoolbox-app");
        let helper = sibling_dir.join(APPLE_AUTH_HELPER_NAME);
        fs::write(&fake_app, b"").unwrap();
        fs::write(&helper, b"").unwrap();
        assert_eq!(resolve_apple_auth_helper(Some(&fake_app), None), helper);

        let ok = parse_apple_webview_auth_output(
            br#"{"ok":true,"cancelled":false,"account":"dev@example.com","cookies":{"myacinfo":true,"itctx":false,"adc_download_auth":true},"error":null}"#,
            b"",
            Some(0),
        )
        .unwrap();
        assert_eq!(
            ok,
            AppleWebViewAuthOutcome::SignedIn {
                account: String::from("dev@example.com")
            }
        );

        let cancelled = parse_apple_webview_auth_output(
            br#"{"ok":false,"cancelled":true,"account":null,"cookies":null,"error":null}"#,
            b"",
            Some(2),
        )
        .unwrap();
        assert_eq!(cancelled, AppleWebViewAuthOutcome::Cancelled);

        let failed = parse_apple_webview_auth_output(
            br#"{"ok":false,"cancelled":false,"account":null,"cookies":null,"error":"OS keyring unavailable"}"#,
            b"",
            Some(1),
        )
        .unwrap_err();
        assert!(failed.to_string().contains("OS keyring unavailable"));
    }

    #[cfg(unix)]
    #[test]
    fn cancellable_child_reports_only_valid_extraction_events_on_stderr() {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            r#"
            echo '{"event":"extracting","extracted_bytes":2,"total_bytes":8}'
            echo '{"event":"progress","extracted_bytes":1,"total_bytes":8}' >&2
            echo '{"event":"extracting","extracted_bytes":0,"total_bytes":0}' >&2
            echo '{"event":"extracting","extracted_bytes":9,"total_bytes":8}' >&2
            echo '{"event":"extracting","extracted_bytes":4,"total_bytes":8}' >&2
        "#,
        ]);
        let mut events = Vec::new();
        assert!(
            run_cancellable_command(
                command,
                "progress test",
                Path::new("sh"),
                &AtomicBool::new(false),
                |done, total| events.push((done, total))
            )
            .unwrap()
        );
        assert_eq!(events, [(4, 8)]);
    }

    #[cfg(unix)]
    #[test]
    fn cancellable_command_terminates_promptly_when_paused() {
        let mut command = Command::new("sh");
        command.args(["-c", "exec sleep 5"]);
        let cancel = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&cancel);
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            trigger.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let outcome =
            run_cancellable_command(command, "sleep test", Path::new("sh"), &cancel, |_, _| {})
                .unwrap();
        handle.join().unwrap();
        assert!(!outcome);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn apple_remove_rejects_invalid_sha256_before_connecting() {
        let client = DaemonClient::new(PathBuf::from("/nonexistent/rpc.sock"));
        for bad in ["", "abc123", &"z".repeat(64), &"a".repeat(65)] {
            assert!(matches!(
                client.apple_remove(bad),
                Err(CoreError::ConfigInvalid { .. })
            ));
        }
        assert_eq!(
            validate_sha256_hex(&"A".repeat(64)).unwrap(),
            "a".repeat(64)
        );
    }

    #[test]
    fn components_pin_rejects_invalid_versions_before_connecting() {
        let client = DaemonClient::new(PathBuf::from("/nonexistent/rpc.sock"));
        for bad in ["", "../1.0", "1.0 beta"] {
            assert!(matches!(
                client.components_pin(ComponentId::Xtool, Some(bad)),
                Err(CoreError::InvalidVersion { .. })
            ));
        }
    }

    #[test]
    fn inventory_errors_are_distinct_from_empty_lists_and_sanitized() {
        assert_eq!(inventory_result(Ok(vec![1])), (vec![1], None));
        assert_eq!(inventory_result::<u8>(Ok(Vec::new())), (Vec::new(), None));
        let error = CoreError::ConfigInvalid {
            message: String::from("myacinfo=secret"),
        };
        let (items, message) = inventory_result::<u8>(Err(error));
        assert_eq!(items, Vec::<u8>::new());
        assert!(!message.unwrap().contains("secret"));
        let error = CoreError::ConfigInvalid {
            message: String::from("index unavailable"),
        };
        assert!(
            inventory_result::<u8>(Err(error))
                .1
                .unwrap()
                .contains("index unavailable")
        );
    }

    #[test]
    fn summarize_update_check_parses_updates_array_and_handles_missing_manifest() {
        let missing = summarize_update_check(&json!({ "channel": "stable", "updates": null }));
        assert!(!missing.manifest_cached);
        assert_eq!(missing.updates_available(), 0);
        assert!(missing.updatable_components.is_empty());
        assert!(missing.message.contains("channel"));
        assert!(missing.message.contains("xtoolbox update --check"));
        assert!(!missing.message.contains("track"));
        assert!(!missing.message.contains("Up to date"));

        let empty = summarize_update_check(&json!({ "channel": "stable", "updates": [] }));
        assert!(empty.manifest_cached);
        assert_eq!(empty.updates_available(), 0);
        assert_eq!(empty.message, "Up to date on the stable channel.");

        let available = summarize_update_check(&json!({
            "channel": "nightly",
            "updates": [
                { "component": "xtool", "installed_version": "1.9.0", "update_available": true, "skipped_due_to_pin": false },
                { "component": "swift", "installed_version": null, "update_available": true, "skipped_due_to_pin": false },
                { "component": "xdev", "installed_version": "0.2.0", "update_available": true, "skipped_due_to_pin": true },
                { "component": "xsim", "installed_version": "0.1.0", "update_available": true, "skipped_due_to_pin": false }
            ]
        }));
        assert!(available.manifest_cached);
        assert_eq!(available.updates_available(), 2);
        assert_eq!(
            available.updatable_components,
            BTreeSet::from([String::from("xtool"), String::from("xsim")])
        );
        assert!(available.message.contains("nightly channel"));
        assert!(!available.message.contains("track"));
    }

    #[test]
    fn xcode_sdk_install_command_isolates_env_and_args() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let cmd = build_xcode_sdk_install_command(
            Path::new("/usr/bin/xtoolbox"),
            &paths,
            Some(dir.path()),
        );
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["apple", "install-sdk"]);
    }

    #[test]
    fn runtime_refresh_command_isolates_env_and_args() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let cmd =
            build_runtime_refresh_command(Path::new("/usr/bin/xtoolbox"), &paths, Some(dir.path()));
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            ["xsim", "setup", "--pull", "--refresh-runtimes"]
        );
        assert!(
            cmd.get_envs()
                .any(|(key, value)| key == "XTOOLBOX_HOME" && value == Some(dir.path().as_os_str()))
        );
    }

    #[test]
    fn parse_simctl_runtimes_json_extracts_and_sorts_runtimes() {
        let payload = json!({
            "runtimes": [
                {
                    "identifier": "com.apple.CoreSimulator.SimRuntime.tvOS-26-0",
                    "name": "tvOS 26.0",
                    "version": "26.0",
                    "platform": "tvOS",
                    "isAvailable": true
                },
                {
                    "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-18-4",
                    "name": "iOS 18.4",
                    "version": "18.4",
                    "buildversion": "22E238",
                    "platform": "iOS",
                    "supportedDeviceTypes": [
                        { "identifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro" }
                    ],
                    "isAvailable": true
                },
                { "identifier": "   ", "name": "Ignored" },
                {
                    "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
                    "name": "iOS 26.5",
                    "version": "26.5",
                    "build_version": "23F77",
                    "platform": "iOS",
                    "availability": "(unavailable)"
                },
                { "identifier": "custom-1x", "name": "Dev", "version": "1x", "isAvailable": true },
                { "identifier": "custom-10", "name": "Ten", "version": "10", "isAvailable": true },
                { "identifier": "custom-2", "name": "Two", "version": "2", "isAvailable": true }
            ]
        });
        let runtimes = parse_simctl_runtimes_json(&payload);
        assert_eq!(runtimes.len(), 6);
        assert_eq!(runtimes[0].version, "26.5");
        assert!(!runtimes[0].available);
        assert!(is_ios_runtime(&runtimes[0]));
        assert_eq!(runtimes[1].version, "26.0");
        assert!(!is_ios_runtime(&runtimes[1]));
        assert!(is_ios_runtime(&runtimes[2]));
        assert!(runtime_supports_device_type(
            &runtimes[2],
            "com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro"
        ));
        assert!(!runtime_supports_device_type(
            &runtimes[2],
            "com.apple.CoreSimulator.SimDeviceType.iPhone-17e"
        ));
        let non_ios: Vec<_> = runtimes
            .iter()
            .skip(3)
            .map(|r| r.version.as_str())
            .collect();
        assert_eq!(non_ios, vec!["10", "2", "1x"]);
    }

    #[test]
    fn runtime_version_key_sorts_patch_versions_descending() {
        let mut versions = vec!["18.4", "18.4.1", "26.5"];
        versions.sort_by_key(|v| runtime_version_key(v));
        assert_eq!(versions, vec!["26.5", "18.4.1", "18.4"]);
    }

    #[test]
    fn sim_client_rejects_unsafe_operands_before_connecting() {
        let client = DaemonClient::new(PathBuf::from("/nonexistent/rpc.sock"));
        let cases = [
            (
                client.sim_boot("-booted", false).unwrap_err(),
                "invalid simulator device",
            ),
            (
                client.sim_boot("   ", false).unwrap_err(),
                "invalid simulator device",
            ),
            (
                client.sim_create("bad\nname", "dt", None).unwrap_err(),
                "invalid simulator name",
            ),
            (
                client.sim_create("Phone", "-type", None).unwrap_err(),
                "invalid simulator device_type",
            ),
            (
                client.sim_openurl("UDID1", "example.com").unwrap_err(),
                "must include a scheme",
            ),
            (
                client.sim_openurl("UDID1", "https://bad url").unwrap_err(),
                "whitespace",
            ),
            (
                client.sim_openurl("UDID1", "1http://bad").unwrap_err(),
                "invalid or empty scheme",
            ),
            (
                client
                    .sim_screenshot("UDID1", Path::new("-bad.png"))
                    .unwrap_err(),
                "invalid simulator output_path",
            ),
        ];
        for (err, expected) in cases {
            assert!(
                matches!(err, CoreError::ConfigInvalid { ref message } if message.contains(expected)),
                "unexpected error {err:?} (expected substring {expected:?})"
            );
        }
    }

    #[test]
    fn parse_upload_preflight_and_sign_verify_handle_app_and_ipa_payloads() {
        let preflight_val = json!({
            "ipa": {
                "file_name": "Sample.ipa",
                "file_size": 2048,
                "app_bundle_dir": "Payload/Sample.app",
                "bundle_id": "dev.stackflip.Sample",
                "short_version": "1.2.0",
                "bundle_version": "42",
                "platform": "IOS",
                "has_code_signature": true,
                "has_mobileprovision": true,
                "entry_count": 12,
                "checksums": { "md5_hex": "0".repeat(32), "sha256_hex": "a".repeat(64), "file_size": 2048 }
            },
            "auth": {
                "v1_team_ready": true, "v1_individual_ready": true, "iris_ready": false,
                "key_id_present": true, "issuer_id_present": true, "private_key_path_present": true,
                "myacinfo_present": false, "itctx_present": false
            }
        });
        let preflight = parse_upload_preflight_json(&preflight_val).unwrap();
        assert_eq!(preflight.ipa.bundle_id, "dev.stackflip.Sample");
        assert_eq!(preflight.auth.team_api_key, CredentialReadiness::Ready);
        assert_eq!(
            preflight.auth.iris_session,
            CredentialReadiness::NotConfigured
        );

        let ipa_verify = parse_sign_verify_json(&json!({
            "mode": "archive_inspection",
            "verified": false,
            "ipa": preflight_val["ipa"]
        }))
        .unwrap();
        assert!(matches!(
            ipa_verify,
            SignVerifyPayload::IpaArchiveInspection(_)
        ));

        let app_verify = parse_sign_verify_json(&json!({
            "schema_version": 1, "mode": "verified", "app_dir": "/tmp/Sample.app",
            "bundle_identifier": "dev.stackflip.Sample", "executable_name": "Sample",
            "team_identifier": "TEAM123456", "code_directory_sha256": "b".repeat(64),
            "code_resources_sha256": "c".repeat(64), "sealed_resource_count": 4,
            "superblob_bytes": 1024, "output_ipa": null, "verified": true
        }))
        .unwrap();
        assert!(matches!(app_verify, SignVerifyPayload::AppBundle(rep) if rep.verified));
    }

    #[test]
    fn upload_and_sign_client_reject_non_artifact_or_unsafe_paths() {
        let client = DaemonClient::new(PathBuf::from("/nonexistent/rpc.sock"));
        let cases = [
            (
                client
                    .upload_preflight(Path::new("/tmp/AuthKey.p8"), false)
                    .unwrap_err(),
                "unsupported file type",
            ),
            (
                client
                    .upload_preflight(Path::new("-flag.ipa"), false)
                    .unwrap_err(),
                "invalid artifact path",
            ),
            (
                client
                    .upload_preflight(Path::new("relative.ipa"), false)
                    .unwrap_err(),
                "invalid artifact path",
            ),
            (
                client
                    .upload_preflight(Path::new("/tmp/App.ipa "), false)
                    .unwrap_err(),
                "invalid artifact path",
            ),
            (
                client.sign_verify(Path::new("/tmp/notes.txt")).unwrap_err(),
                "unsupported file type",
            ),
            (
                client.sign_verify(Path::new("/tmp/App\n.app")).unwrap_err(),
                "invalid artifact path",
            ),
            (
                client.sign_verify(Path::new("")).unwrap_err(),
                "invalid artifact path",
            ),
        ];
        for (err, expected) in cases {
            assert!(
                matches!(err, CoreError::ConfigInvalid { ref message } if message.contains(expected)),
                "unexpected error {err:?}"
            );
        }
        assert!(validate_artifact_path(Path::new("/tmp/My App.ipa"), &["ipa"]).is_ok());
        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt as _;

            let non_utf8 = PathBuf::from(OsString::from_vec(vec![
                b'/', b't', b'm', b'p', b'/', 0xff, b'.', b'i', b'p', b'a',
            ]));
            let err = client.upload_preflight(&non_utf8, false).unwrap_err();
            assert!(matches!(
                err,
                CoreError::ConfigInvalid { ref message } if message.contains("valid UTF-8")
            ));
        }
    }

    #[test]
    fn parse_upload_preflight_and_sign_verify_reject_malformed_payloads() {
        let valid_ipa = json!({
            "file_name": "Sample.ipa", "file_size": 2048, "app_bundle_dir": "Payload/Sample.app",
            "bundle_id": "dev.stackflip.Sample", "short_version": "1.2.0", "bundle_version": "42",
            "platform": "IOS", "has_code_signature": true, "has_mobileprovision": true,
            "entry_count": 12,
            "checksums": { "md5_hex": "0".repeat(32), "sha256_hex": "a".repeat(64), "file_size": 2048 }
        });
        assert!(parse_upload_preflight_json(&json!({ "ipa": valid_ipa, "auth": null })).is_err());
        assert!(
            parse_upload_preflight_json(
                &json!({ "ipa": valid_ipa, "auth": { "v1_team_ready": true } })
            )
            .is_err()
        );
        assert!(
            parse_upload_preflight_json(&json!({
                "ipa": valid_ipa,
                "auth": {
                    "v1_team_ready": "yes", "v1_individual_ready": false, "iris_ready": false,
                    "key_id_present": false, "issuer_id_present": false,
                    "private_key_path_present": false, "myacinfo_present": false, "itctx_present": false
                }
            }))
            .is_err()
        );
        assert!(
            parse_sign_verify_json(&json!({
                "schema_version": 1, "mode": "dry-run", "app_dir": "/tmp/Sample.app",
                "bundle_identifier": "dev.stackflip.Sample", "executable_name": "Sample",
                "team_identifier": "TEAM123456", "code_directory_sha256": "b".repeat(64),
                "code_resources_sha256": "c".repeat(64), "sealed_resource_count": 4,
                "superblob_bytes": 1024, "output_ipa": null, "verified": true
            }))
            .is_err()
        );
        assert!(
            parse_sign_verify_json(&json!({
                "mode": "archive_inspection", "verified": true, "ipa": valid_ipa
            }))
            .is_err()
        );
        assert!(
            parse_sign_verify_json(&json!({
                "schema_version": 1, "mode": "verified", "app_dir": "/tmp/Sample.app",
                "bundle_identifier": "dev.stackflip.Sample", "executable_name": "Sample",
                "team_identifier": "TEAM123456", "code_directory_sha256": "b".repeat(64),
                "code_resources_sha256": "c".repeat(64), "sealed_resource_count": 4,
                "superblob_bytes": 1024, "output_ipa": null, "verified": false
            }))
            .is_err()
        );
    }

    #[test]
    fn parse_schema_list_json_decodes_valid_and_rejects_malformed_payloads() {
        let valid = json!({
            "schema_version": 1,
            "format": "all",
            "count": 1,
            "commands": [{
                "id": "symbolicate",
                "cli_command": "xtoolbox symbolicate <report.ips>",
                "rpc_method": "symbolicate",
                "mcp_tool": "symbolicate",
                "category": "toolbox",
                "summary": "Symbolicate crash log",
                "read_only": true,
                "destructive": false
            }]
        });
        let decoded = parse_schema_list_json(&valid).unwrap();
        assert_eq!(decoded.schema_version, 1);
        assert_eq!(decoded.count, 1);
        assert_eq!(decoded.commands.len(), 1);
        assert!(decoded.commands[0].read_only);

        assert!(
            parse_schema_list_json(&json!({
                "schema_version": 1, "format": "rpc", "count": 1, "commands": valid["commands"]
            }))
            .is_err()
        );
        assert!(
            parse_schema_list_json(
                &json!({ "schema_version": 1, "format": "all", "count": 2, "commands": valid["commands"] })
            )
            .is_err()
        );
        assert!(
            parse_schema_list_json(
                &json!({ "format": "all", "count": 1, "commands": valid["commands"] })
            )
            .is_err()
        );
        assert!(
            parse_schema_list_json(&json!({ "schema_version": 1, "format": "all", "count": 0 }))
                .is_err()
        );
    }

    #[test]
    fn symbolicate_client_accepts_dsym_and_rejects_unsafe_paths_and_excess_binaries() {
        let client = DaemonClient::new(PathBuf::from("/nonexistent/rpc.sock"));
        let report_err = client
            .symbolicate(Path::new("relative.ips"), &[])
            .unwrap_err();
        assert!(matches!(
            report_err,
            CoreError::ConfigInvalid { ref message } if message.contains("invalid artifact path")
        ));

        assert!(validate_macho_binary_path(Path::new("/tmp/App.app.dSYM")).is_ok());

        let app_err = client
            .symbolicate(
                Path::new("/tmp/Crash.ips"),
                &[PathBuf::from("/tmp/Sample.app")],
            )
            .unwrap_err();
        assert!(matches!(
            app_err,
            CoreError::ConfigInvalid { ref message } if message.contains(".app")
        ));

        let too_many: Vec<PathBuf> = (0..65)
            .map(|idx| PathBuf::from(format!("/tmp/bin_{idx}")))
            .collect();
        let cap_err = client
            .symbolicate(Path::new("/tmp/Crash.ips"), &too_many)
            .unwrap_err();
        assert!(matches!(
            cap_err,
            CoreError::ConfigInvalid { ref message } if message.contains("too many binaries")
        ));

        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt as _;

            let non_utf8 = PathBuf::from(OsString::from_vec(vec![
                b'/', b't', b'm', b'p', b'/', 0xff, b'.', b'i', b'p', b's',
            ]));
            let utf8_err = client.symbolicate(&non_utf8, &[]).unwrap_err();
            assert!(matches!(
                utf8_err,
                CoreError::ConfigInvalid { ref message } if message.contains("valid UTF-8")
            ));
        }
    }

    #[test]
    fn sim_device_type_info_formats_labels_infers_families_and_deduplicates_runtimes() {
        let iphone = SimDeviceTypeInfo::from_identifier(
            "com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro",
        );
        assert_eq!(iphone.name, "iPhone 16 Pro");
        assert_eq!(iphone.product_family.as_deref(), Some("iPhone"));

        let ipad = SimDeviceTypeInfo::from_identifier(
            "com.apple.CoreSimulator.SimDeviceType.iPad-Air-11-inch-M3",
        );
        assert_eq!(ipad.name, "iPad Air 11-inch M3");
        assert_eq!(ipad.product_family.as_deref(), Some("iPad"));
        assert_eq!(
            infer_device_product_family(
                "com.apple.CoreSimulator.SimDeviceType.Apple-Watch-Series-10-46mm"
            )
            .as_deref(),
            Some("Apple Watch")
        );
        assert_eq!(
            infer_device_product_family(
                "com.apple.CoreSimulator.SimDeviceType.Apple-TV-4K-3rd-gen"
            )
            .as_deref(),
            Some("Apple TV")
        );
        assert_eq!(
            infer_device_product_family("com.apple.CoreSimulator.SimDeviceType.Apple-Vision-Pro")
                .as_deref(),
            Some("Apple Vision")
        );
        assert_eq!(infer_device_product_family("custom-sim-device"), None);

        let payload = json!({
            "runtimes": [{
                "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
                "name": "iOS 26.5",
                "version": "26.5",
                "platform": "iOS",
                "isAvailable": true,
                "supportedDeviceTypes": [
                    { "identifier": "   " },
                    { "identifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro" },
                    {
                        "identifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro",
                        "name": "Duplicate Ignored",
                        "productFamily": "Ignored"
                    },
                    {
                        "identifier": "com.apple.CoreSimulator.SimDeviceType.iPad-Air-11-inch-M3",
                        "name": "iPad Air (11-inch) (M3)",
                        "product_family": "iPad"
                    }
                ]
            }]
        });
        let runtimes = parse_simctl_runtimes_json(&payload);
        assert_eq!(runtimes.len(), 1);
        assert_eq!(runtimes[0].supported_device_types.len(), 2);
        assert_eq!(runtimes[0].supported_device_types[0], iphone);
        let tablet = &runtimes[0].supported_device_types[1];
        assert_eq!(tablet.name, "iPad Air (11-inch) (M3)");
        assert_eq!(tablet.product_family.as_deref(), Some("iPad"));
    }

    #[test]
    fn parse_sim_clone_json_handles_daemon_raw_and_invalid_payloads() {
        let daemon_ok = parse_sim_clone_json(
            &json!({
                "device": "U1",
                "new_name": "Phone Copy",
                "udid": "U-CLONE",
                "cloned": true
            }),
            "U1",
            "Phone Copy",
        )
        .unwrap();
        assert_eq!(daemon_ok.device, "U1");
        assert_eq!(daemon_ok.new_name, "Phone Copy");
        assert_eq!(daemon_ok.udid.as_deref(), Some("U-CLONE"));
        assert!(daemon_ok.cloned);

        let without_udid = parse_sim_clone_json(
            &json!({ "device": "U1", "new_name": "Phone Copy", "udid": null, "cloned": true }),
            "U1",
            "Phone Copy",
        )
        .unwrap();
        assert_eq!(without_udid.udid, None);
        assert!(without_udid.cloned);

        let raw_simctl =
            parse_sim_clone_json(&json!({ "udid": "U-RAW" }), "U1", "Phone Copy").unwrap();
        assert_eq!(raw_simctl.device, "U1");
        assert_eq!(raw_simctl.new_name, "Phone Copy");
        assert_eq!(raw_simctl.udid.as_deref(), Some("U-RAW"));
        assert!(raw_simctl.cloned);

        for bad in [
            json!(null),
            json!([]),
            json!({}),
            json!({ "udid": "   " }),
            json!({ "udid": "line1\nU-RAW", "cloned": true }),
            json!({ "udid": "Device cloned: U-RAW", "cloned": true }),
            json!({ "udid": "-U-RAW", "cloned": true }),
            json!({ "udid": 123, "cloned": true }),
            json!({ "device": "OTHER", "new_name": "Copy", "udid": "U-RAW", "cloned": true }),
            json!({ "device": "U1", "new_name": "Wrong", "udid": "U-RAW", "cloned": true }),
            json!({ "cloned": false }),
            json!({ "cloned": false, "udid": "U-RAW" }),
            json!({ "cloned": "yes", "udid": "U-RAW" }),
        ] {
            assert!(parse_sim_clone_json(&bad, "U1", "Copy").is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_sim_listapps_json_decodes_all_shapes_and_sorts_deterministically() {
        let wrapped_map = json!({
            "device": "U1",
            "apps": {
                "com.apple.Safari": {
                    "ApplicationType": "System",
                    "CFBundleDisplayName": "Safari",
                    "CFBundleShortVersionString": "18.0"
                },
                "dev.stackflip.beta": {
                    "ApplicationType": "user",
                    "CFBundleName": "beta",
                    "CFBundleVersion": "2"
                },
                "dev.stackflip.alpha": {
                    "CFBundleDisplayName": "Alpha"
                },
                "dev.stackflip.AlphaFirst": {
                    "ApplicationType": "USER",
                    "CFBundleDisplayName": "alpha"
                },
                "non_object": "ignored"
            }
        });
        let apps = parse_sim_listapps_json(&wrapped_map).unwrap();
        assert_eq!(
            apps.iter()
                .map(|a| (a.app_type, a.bundle_id.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (SimAppType::User, "dev.stackflip.AlphaFirst"),
                (SimAppType::User, "dev.stackflip.beta"),
                (SimAppType::Unknown, "dev.stackflip.alpha"),
                (SimAppType::System, "com.apple.Safari"),
            ]
        );
        assert_eq!(apps[1].version.as_deref(), Some("2"));
        assert_eq!(apps[2].version, None);
        assert_eq!(apps[3].version.as_deref(), Some("18.0"));

        let array_shape = json!({
            "apps": [
                { "bundle_id": "z.sys", "CFBundleName": "Z", "ApplicationType": "system" },
                { "bundleId": "a.usr", "ApplicationType": "User" },
                { "CFBundleIdentifier": "m.unk" }
            ]
        });
        let arr_apps = parse_sim_listapps_json(&array_shape).unwrap();
        assert_eq!(arr_apps.len(), 3);
        assert_eq!(arr_apps[0].bundle_id, "a.usr");
        assert_eq!(arr_apps[0].display_name, "a.usr");
        assert_eq!(arr_apps[1].app_type, SimAppType::Unknown);
        assert_eq!(arr_apps[2].app_type, SimAppType::System);

        let top_level_map = json!({
            "device": "U1",
            "dev.stackflip.App": {
                "ApplicationType": "User",
                "CFBundleDisplayName": "StackFlip App"
            }
        });
        let top_apps = parse_sim_listapps_json(&top_level_map).unwrap();
        assert_eq!(top_apps.len(), 1);
        assert_eq!(top_apps[0].bundle_id, "dev.stackflip.App");
    }

    #[test]
    fn parse_sim_listapps_json_handles_empty_output_and_rejects_raw_text_without_leaking() {
        assert_eq!(
            parse_sim_listapps_json(&json!({ "device": "U1", "apps": [] })).unwrap(),
            Vec::new()
        );
        assert_eq!(
            parse_sim_listapps_json(&json!({ "device": "U1", "apps": {} })).unwrap(),
            Vec::new()
        );
        assert_eq!(
            parse_sim_listapps_json(&json!({ "device": "U1", "output": "  \n\t " })).unwrap(),
            Vec::new()
        );

        let text_err = parse_sim_listapps_json(&json!({
            "device": "U1",
            "output": "SECRET_RAW_PLIST_TEXT"
        }))
        .unwrap_err();
        assert!(matches!(
            text_err,
            CoreError::Json {
                context: "decode sim.listapps",
                ref message
            } if message == "simctl listapps returned non-JSON text output"
                && !message.contains("SECRET_RAW_PLIST_TEXT")
        ));

        for bad in [json!([]), json!("text"), json!({ "apps": "bad" })] {
            assert!(parse_sim_listapps_json(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_pool_slots_and_release_json_validate_fields_and_fallbacks() {
        let slots = parse_pool_slots(&[
            json!({
                "leaseId": " L-101 ",
                "device": "U1",
                "owner": "ci-job",
                "expiresAt": "2026-12-16T08:00:00Z"
            }),
            json!({
                "lease_id": "--inject",
                "device_udid": "U2",
                "status": "ready"
            }),
            json!({
                "udid": "U3"
            }),
            json!("non-object"),
        ]);
        assert_eq!(slots.len(), 3);
        assert_eq!(slots[0].lease_id.as_deref(), Some("L-101"));
        assert_eq!(slots[0].udid.as_deref(), Some("U1"));
        assert_eq!(slots[0].owner.as_deref(), Some("ci-job"));
        assert_eq!(slots[0].state, "leased");
        assert_eq!(slots[0].expires_at.as_deref(), Some("2026-12-16T08:00:00Z"));
        assert_eq!(slots[1].lease_id, None);
        assert_eq!(slots[1].udid.as_deref(), Some("U2"));
        assert_eq!(slots[1].state, "ready");
        assert_eq!(slots[2].state, "ready");

        let rel_explicit =
            parse_sim_pool_release_json(&json!({ "lease_id": "L-9", "released": true }), "L-9")
                .unwrap();
        assert_eq!(rel_explicit.lease_id, "L-9");
        assert!(rel_explicit.released);

        let rel_fallback =
            parse_sim_pool_release_json(&json!({ "released": true }), "L-FALLBACK").unwrap();
        assert_eq!(rel_fallback.lease_id, "L-FALLBACK");

        for bad in [
            json!(null),
            json!({ "lease_id": "L-9", "released": false }),
            json!({ "lease_id": "L-9" }),
            json!({ "lease_id": "L-9", "released": true }),
            json!({ "lease_id": "L-1", "leaseId": "L-OTHER", "released": true }),
        ] {
            assert!(parse_sim_pool_release_json(&bad, "L-1").is_err(), "{bad}");
        }
        assert!(parse_sim_pool_release_json(&json!({ "released": true }), "  ").is_err());
    }

    #[test]
    fn parse_sim_terminate_and_keychain_enforce_confirmation_and_target_fields() {
        parse_sim_terminate_json(
            &json!({ "device": "U1", "bundle_id": "dev.Demo", "terminated": true }),
            "U1",
            "dev.Demo",
        )
        .unwrap();
        for bad in [
            json!({}),
            json!({ "terminated": false, "device": "U1", "bundle_id": "dev.Demo" }),
            json!({ "terminated": true, "device": "OTHER", "bundle_id": "dev.Demo" }),
            json!({ "terminated": true, "device": "U1", "bundle_id": "other.App" }),
            json!({ "terminated": true, "device": "U1", "bundle_id": "dev.Demo", "bundleId": "other.App" }),
        ] {
            assert!(parse_sim_terminate_json(&bad, "U1", "dev.Demo").is_err());
        }

        parse_sim_keychain_json(
            &json!({ "device": "U1", "action": "add-root-cert", "updated": true }),
            "U1",
            SimKeychainAction::AddRootCert,
        )
        .unwrap();
        for bad in [
            json!({ "updated": false }),
            json!({ "updated": true, "device": "OTHER", "action": "reset" }),
            json!({ "updated": true, "device": "U1", "action": "add-cert" }),
        ] {
            assert!(parse_sim_keychain_json(&bad, "U1", SimKeychainAction::Reset).is_err());
        }
    }

    #[test]
    fn parse_sim_listapps_json_decodes_numeric_bundle_version() {
        let apps = parse_sim_listapps_json(&json!({
            "apps": {
                "dev.stackflip.NumVer": {
                    "ApplicationType": "User",
                    "CFBundleDisplayName": "NumVer",
                    "CFBundleVersion": 18
                },
                "dev.stackflip.EmptyShort": {
                    "ApplicationType": "User",
                    "CFBundleDisplayName": "EmptyShort",
                    "CFBundleShortVersionString": "",
                    "CFBundleVersion": 24
                }
            }
        }))
        .unwrap();
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].version.as_deref(), Some("24"));
        assert_eq!(apps[1].version.as_deref(), Some("18"));
    }

    #[test]
    fn format_sim_error_for_user_sanitizes_internal_paths_and_tokens() {
        let leaked = CoreError::ConfigInvalid {
            message: String::from(
                "/var/lib/private/internal/prefix Cookie: myacinfo=SECRET https://auth.apple.com?t=abc",
            ),
        };
        let msg = format_sim_error_for_user(&SimErrorContext::RunApp, &leaked);
        assert!(!msg.contains("/var/lib/private"));
        assert!(!msg.contains("myacinfo"));
        assert!(!msg.contains("SECRET"));
        assert!(!msg.to_ascii_lowercase().contains("daemon"));

        let missing = CoreError::ConfigInvalid {
            message: String::from("No active 'xsim' component installed"),
        };
        assert_eq!(
            format_sim_error_for_user(&SimErrorContext::PoolStatus, &missing),
            "xsim is not installed yet."
        );
        let unsupported = CoreError::ConfigInvalid {
            message: String::from("xsim error: unsupported subcommand pool"),
        };
        assert!(
            format_sim_error_for_user(&SimErrorContext::PoolStatus, &unsupported)
                .contains("not supported")
        );
        let not_running = CoreError::ConfigInvalid {
            message: String::from("No matching process was found"),
        };
        let term_msg = format_sim_error_for_user(
            &SimErrorContext::Terminate {
                bundle_id: String::from("dev.Demo"),
            },
            &not_running,
        );
        assert!(term_msg.contains("dev.Demo") && term_msg.contains("not currently running"));
        let validation = CoreError::ConfigInvalid {
            message: String::from("URL must include a scheme (for example https://)"),
        };
        assert_eq!(
            format_sim_error_for_user(&SimErrorContext::OpenUrl, &validation),
            "URL must include a scheme (for example https://)"
        );
        let rt_msg = format_sim_error_for_user(&SimErrorContext::Runtimes, &leaked);
        assert!(!rt_msg.contains("/var/lib/private") && rt_msg.contains("runtimes"));
        let locate_missing = CoreError::ConfigInvalid {
            message: String::from("Cannot locate xsim executable in component root"),
        };
        assert_eq!(
            format_sim_error_for_user(&SimErrorContext::DeviceAction, &locate_missing),
            "xsim is not installed yet."
        );
    }

    #[test]
    fn format_sim_error_for_user_blocks_prefix_spoofing_and_false_missing_xsim() {
        let spoofed = CoreError::ConfigInvalid {
            message: String::from("invalid simulator device /var/lib/private token=SECRET"),
        };
        let spoof_msg = format_sim_error_for_user(&SimErrorContext::DeviceAction, &spoofed);
        assert!(!spoof_msg.contains("/var/lib/private"));
        assert!(!spoof_msg.contains("SECRET"));
        assert_eq!(spoof_msg, "Could not update simulator state.");

        let runtime_missing = CoreError::ConfigInvalid {
            message: String::from(
                "xsim simctl list exited with 1: runtime iOS 17.5 is not installed",
            ),
        };
        assert_eq!(
            format_sim_error_for_user(&SimErrorContext::Devices, &runtime_missing),
            "Could not load simulator devices."
        );

        for embedded_sentinel in [
            "xsim simctl list exited with 1: NoActiveVersion for runtime iOS 17.5",
            "xsim simctl list exited with 1: cannot locate xsim helper",
        ] {
            let embedded = CoreError::ConfigInvalid {
                message: String::from(embedded_sentinel),
            };
            assert_eq!(
                format_sim_error_for_user(&SimErrorContext::Devices, &embedded),
                "Could not load simulator devices."
            );
        }

        let engine_missing = CoreError::ConfigInvalid {
            message: String::from("xsim is not installed. Run 'xtoolbox install xsim'."),
        };
        assert_eq!(
            format_sim_error_for_user(&SimErrorContext::Devices, &engine_missing),
            "xsim is not installed yet."
        );

        let engine_err = CoreError::ConfigInvalid {
            message: String::from("/var/lib/private/engine.toml permission denied"),
        };
        assert_eq!(
            format_sim_error_for_user(&SimErrorContext::ContainerEngine, &engine_err),
            "Could not save container engine preference."
        );
    }

    #[test]
    fn sim_run_and_terminate_validate_operands_before_connecting() {
        let client = DaemonClient::new(PathBuf::from("/nonexistent/rpc.sock"));
        assert!(matches!(
            client.sim_run(Path::new("/tmp/Sample.ipa"), None, false),
            Err(CoreError::ConfigInvalid { ref message }) if message.contains("unsupported file type")
        ));
        assert!(matches!(
            client.sim_run(Path::new("Sample.app"), None, false),
            Err(CoreError::ConfigInvalid { ref message }) if message.contains("invalid artifact path")
        ));
        assert!(matches!(
            client.sim_run(Path::new("/tmp/Sample.app"), Some("-booted"), false),
            Err(CoreError::ConfigInvalid { ref message }) if message.contains("invalid simulator device")
        ));
        assert!(matches!(
            client.sim_terminate("-U1", "dev.stackflip.App"),
            Err(CoreError::ConfigInvalid { ref message }) if message.contains("invalid simulator device")
        ));
        for bad_bundle in [
            "",
            "   ",
            "-flag",
            "dev.stackflip App",
            "dev.stackflip\tApp",
        ] {
            assert!(
                matches!(
                    client.sim_terminate("U1", bad_bundle),
                    Err(CoreError::ConfigInvalid { .. })
                ),
                "bundle_id {bad_bundle:?} should be rejected"
            );
        }
        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt as _;

            let non_utf8 = PathBuf::from(OsString::from_vec(vec![
                b'/', b't', b'm', b'p', b'/', 0xff, b'.', b'a', b'p', b'p',
            ]));
            assert!(matches!(
                client.sim_run(&non_utf8, None, false),
                Err(CoreError::ConfigInvalid { ref message }) if message.contains("valid UTF-8")
            ));
        }
    }

    #[test]
    fn sim_keychain_clone_listapps_and_pool_release_validate_operands_before_connecting() {
        let client = DaemonClient::new(PathBuf::from("/nonexistent/rpc.sock"));
        assert!(matches!(
            client.sim_keychain("U1", SimKeychainAction::AddRootCert, None),
            Err(CoreError::ConfigInvalid { .. })
        ));
        assert!(matches!(
            client.sim_keychain("U1", SimKeychainAction::AddCert, None),
            Err(CoreError::ConfigInvalid { .. })
        ));
        assert!(matches!(
            client.sim_keychain(
                "U1",
                SimKeychainAction::AddRootCert,
                Some(Path::new("/tmp/key.p8")),
            ),
            Err(CoreError::ConfigInvalid { ref message }) if message.contains("unsupported file type")
        ));
        assert!(matches!(
            client.sim_keychain(
                "U1",
                SimKeychainAction::Reset,
                Some(Path::new("/tmp/root.pem")),
            ),
            Err(CoreError::ConfigInvalid { .. })
        ));
        assert!(matches!(
            client.sim_keychain("-U1", SimKeychainAction::Reset, None),
            Err(CoreError::ConfigInvalid { .. })
        ));
        for ext in ["cer", "crt", "pem", "der", "PEM"] {
            assert!(validate_cert_path(Path::new(&format!("/tmp/ca.{ext}"))).is_ok());
        }
        assert!(client.sim_clone("-U1", "Copy").is_err());
        assert!(client.sim_clone("U1", "   ").is_err());
        assert!(client.sim_listapps("-U1").is_err());
        assert!(client.sim_pool_release("-L1").is_err());
        assert!(client.sim_pool_release("  ").is_err());

        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt as _;

            let non_utf8 = PathBuf::from(OsString::from_vec(vec![
                b'/', b't', b'm', b'p', b'/', 0xff, b'.', b'p', b'e', b'm',
            ]));
            assert!(matches!(
                client.sim_keychain("U1", SimKeychainAction::AddCert, Some(&non_utf8)),
                Err(CoreError::ConfigInvalid { ref message }) if message.contains("valid UTF-8")
            ));
        }
    }

    #[cfg(unix)]
    fn spawn_mock_sim_rpc_server(
        socket_path: &Path,
        responses: Vec<serde_json::Value>,
    ) -> thread::JoinHandle<Vec<(String, serde_json::Value)>> {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::net::UnixListener;

        let listener = UnixListener::bind(socket_path).unwrap();
        thread::spawn(move || {
            let mut recorded = Vec::with_capacity(responses.len());
            for result_val in responses {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: RpcRequest = serde_json::from_str(&line).unwrap();
                recorded.push((req.method, req.params));
                let reply = RpcResponse {
                    protocol: RPC_PROTOCOL_VERSION,
                    id: req.id,
                    ok: true,
                    result: Some(result_val),
                    error: None,
                };
                let encoded = format!("{}\n", serde_json::to_string(&reply).unwrap());
                reader.into_inner().write_all(encoded.as_bytes()).unwrap();
            }
            recorded
        })
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_discovers_distinct_ios_models_for_creation_over_rpc() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("rpc.sock");
        let tablet = "com.apple.CoreSimulator.SimDeviceType.iPad-mini-A17-Pro";
        let phone = "com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro";
        let runtime = "com.apple.CoreSimulator.SimRuntime.iOS-26-5";
        let server = spawn_mock_sim_rpc_server(
            &sock,
            vec![
                json!({"devices":{}}),
                json!({"runtimes":[{"identifier":runtime, "name":"iOS 26.5"}]}),
                json!({"devicetypes":[
                    {"identifier":phone},
                    {"identifier":tablet,"name":"iPad mini","productFamily":"iPad"},
                    {"identifier":tablet},
                    {"identifier":"--invalid","productFamily":"iPhone"},
                    {"identifier":"com.apple.CoreSimulator.SimDeviceType.Apple-TV-4K"},
                    {"name":"No identifier"}
                ]}),
                json!({"name":"Tablet","device_type":tablet,"runtime":runtime,"udid":"U1"}),
            ],
        );
        let client = DaemonClient::new(sock);
        let snapshot = client.fetch_simulators_snapshot(true).unwrap();
        assert_eq!(snapshot.device_types.len(), 2);
        assert_eq!(snapshot.device_types[0].name, "iPhone 16 Pro");
        let model = &snapshot.device_types[1];
        assert_eq!(model.name, "iPad mini");
        let created = client
            .sim_create("Tablet", &model.identifier, Some(runtime))
            .unwrap();
        assert_eq!(created.udid, "U1");
        let calls = server.join().unwrap();
        assert_eq!(calls[2], (String::from("sim.list_devicetypes"), json!({})));
        assert_eq!(
            calls[3],
            (
                String::from("sim.create"),
                json!({"name":"Tablet","device_type":tablet,"runtime":runtime})
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn daemon_client_sim_methods_round_trip_over_unix_socket() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("rpc.sock");
        let run_ok = json!({
            "ok": true, "dry_run": false, "app_path": "/tmp/Demo.app",
            "bundle_id": "dev.stackflip.Demo",
            "device": { "udid": "U1", "name": "iPhone", "state": "Booted", "runtime_id": "iOS-26-5", "available": true },
            "steps": [], "pid": 4242
        });
        let mut run_fail = run_ok.clone();
        run_fail["ok"] = json!(false);
        let server = spawn_mock_sim_rpc_server(
            &sock,
            vec![
                run_ok,
                run_fail,
                json!({ "udid": "U-CLONE" }),
                json!({ "device": "U1", "apps": { "dev.stackflip.Demo": { "ApplicationType": "User", "CFBundleDisplayName": "Demo" } } }),
                json!({ "device": "U1", "bundle_id": "dev.stackflip.Demo", "terminated": true }),
                json!({ "device": "U1", "action": "reset", "updated": true }),
                json!({ "device": "U1", "action": "add-root-cert", "updated": true }),
                json!({ "released": true }),
            ],
        );

        let client = DaemonClient::new(sock);
        let outcome = client
            .sim_run(Path::new("/tmp/Demo.app"), Some("U1"), true)
            .unwrap();
        assert_eq!(outcome.pid, Some(4242));
        assert!(
            client
                .sim_run(Path::new("/tmp/Demo.app"), None, false)
                .is_err()
        );
        assert_eq!(
            client.sim_clone("U1", "Copy").unwrap().udid.as_deref(),
            Some("U-CLONE")
        );
        assert_eq!(
            client.sim_listapps("U1").unwrap()[0].app_type,
            SimAppType::User
        );
        client.sim_terminate("U1", "dev.stackflip.Demo").unwrap();
        client
            .sim_keychain("U1", SimKeychainAction::Reset, None)
            .unwrap();
        client
            .sim_keychain(
                "U1",
                SimKeychainAction::AddRootCert,
                Some(Path::new("/tmp/ca.pem")),
            )
            .unwrap();
        assert_eq!(client.sim_pool_release("L-77").unwrap().lease_id, "L-77");

        let recorded = server.join().unwrap();
        assert_eq!(recorded[0].0, "sim.run");
        assert!(recorded[5].1.get("cert_path").is_none());
        assert_eq!(recorded[6].1["cert_path"], "/tmp/ca.pem");
    }

    #[cfg(unix)]
    #[test]
    fn run_cancellable_output_kills_sleeping_child_promptly_on_cancel() {
        use std::thread;

        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "exec sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let cancel = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&cancel);
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            trigger.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let outcome = run_cancellable_output(command, "sleep test", Path::new("/bin/sh"), &cancel);
        drop(handle.join());
        assert_eq!(outcome.unwrap(), None);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn run_cancellable_output_closes_stdin_for_graceful_cleanup_before_kill() {
        use std::thread;

        let dir = TempDir::new().unwrap();
        let marker = dir.path().join("cleaned");
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "cat >/dev/null; touch \"$1\"",
                "_",
                marker.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let cancel = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&cancel);
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            trigger.store(true, Ordering::Release);
        });
        let outcome = run_cancellable_output(
            command,
            "graceful cancel test",
            Path::new("/bin/sh"),
            &cancel,
        );
        drop(handle.join());
        assert_eq!(outcome.unwrap(), None);
        assert!(marker.is_file());
    }

    #[test]
    fn sanitize_service_error_for_user_redacts_socket_paths() {
        let sock_err = sanitize_service_error_for_user(
            "failed to connect unix socket /run/user/1000/xtoolbox/state/rpc.sock: Connection refused",
        );
        assert!(!sock_err.contains("rpc.sock"));
        assert!(!sock_err.contains("/run/user"));
        assert!(sock_err.contains("temporarily unavailable"));

        let closed_err =
            sanitize_service_error_for_user("RPC server closed connection without responding");
        assert!(closed_err.contains("temporarily unavailable"));

        let asn1_err =
            sanitize_service_error_for_user("invalid config: unexpected EOF in ASN.1 DER");
        assert_eq!(asn1_err, "invalid config: unexpected EOF in ASN.1 DER");
        assert!(!asn1_err.contains("temporarily unavailable"));

        let rpc_io_err = format_service_error_for_user(&CoreError::io(
            "connect rpc socket",
            Path::new("/run/user/1000/xtoolbox/state/rpc.sock"),
            &std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused"),
        ));
        assert!(!rpc_io_err.contains("rpc.sock"));
        assert!(rpc_io_err.contains("temporarily unavailable"));

        let domain_err = sanitize_service_error_for_user("Missing Mach-O executable");
        assert_eq!(domain_err, "Missing Mach-O executable");
    }

    #[cfg(unix)]
    struct DescendantPidGuard(PathBuf);

    #[cfg(unix)]
    impl Drop for DescendantPidGuard {
        fn drop(&mut self) {
            if let Ok(raw) = fs::read_to_string(&self.0)
                && let Ok(pid) = raw.trim().parse::<u32>()
            {
                drop(Command::new("kill").args(["-9", &pid.to_string()]).status());
            }
        }
    }

    #[cfg(unix)]
    fn wait_for_pid_file(path: &Path) -> String {
        for _ in 0..200 {
            if let Ok(raw) = fs::read_to_string(path) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_owned();
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        String::new()
    }

    #[cfg(unix)]
    #[test]
    fn run_cancellable_output_cancels_promptly_when_descendant_retains_pipes() {
        let dir = TempDir::new().unwrap();
        let pid_path = dir.path().join("descendant.pid");
        let _guard = DescendantPidGuard(pid_path.clone());
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "sleep 30 & echo $! > \"$1\"; wait",
                "_",
                pid_path.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let cancel = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&cancel);
        let wait_path = pid_path.clone();
        let handle = thread::spawn(move || {
            let pid = wait_for_pid_file(&wait_path);
            trigger.store(true, Ordering::Release);
            pid
        });
        let started = Instant::now();
        let outcome = run_cancellable_output(
            command,
            "descendant cancel test",
            Path::new("/bin/sh"),
            &cancel,
        );
        let descendant_pid = handle.join().unwrap();
        assert_eq!(outcome.unwrap(), None);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_ne!(descendant_pid, "");
        assert!(
            Command::new("kill")
                .args(["-0", &descendant_pid])
                .status()
                .is_ok_and(|status| status.success())
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_cancellable_output_returns_promptly_after_exit_when_descendant_retains_pipes() {
        let dir = TempDir::new().unwrap();
        let pid_path = dir.path().join("descendant_exit.pid");
        let _guard = DescendantPidGuard(pid_path.clone());
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "printf ok; sleep 30 & echo $! > \"$1\"",
                "_",
                pid_path.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let cancel = AtomicBool::new(false);
        let started = Instant::now();
        let outcome = run_cancellable_output(
            command,
            "descendant exit test",
            Path::new("/bin/sh"),
            &cancel,
        )
        .unwrap()
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(outcome, (b"ok".to_vec(), Vec::new(), Some(0)));
        let descendant_pid = wait_for_pid_file(&pid_path);
        assert_ne!(descendant_pid, "");
        assert!(
            Command::new("kill")
                .args(["-0", &descendant_pid])
                .status()
                .is_ok_and(|status| status.success())
        );
    }

    #[test]
    fn drain_nonblocking_pipe_caps_capture_handles_would_block_and_bounds_eintr() {
        struct EndlessReader(usize);
        impl std::io::Read for EndlessReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(b'x');
                self.0 += buf.len();
                Ok(buf.len())
            }
        }
        struct MockErrorReader {
            kind: std::io::ErrorKind,
            calls: usize,
        }
        impl std::io::Read for MockErrorReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                self.calls += 1;
                Err(std::io::Error::from(self.kind))
            }
        }

        let mut pipe = Some(EndlessReader(0));
        let mut captured = Vec::new();
        let drained = drain_nonblocking_pipe(&mut pipe, &mut captured, AUTH_OUTPUT_BYTES_MAX);
        assert_eq!(captured.len(), AUTH_OUTPUT_BYTES_MAX);
        assert_eq!(drained, PIPE_POLL_CHUNKS_MAX * PIPE_CHUNK_BYTES);
        assert_eq!(pipe.as_ref().unwrap().0, drained);

        let mut would_block = Some(MockErrorReader {
            kind: std::io::ErrorKind::WouldBlock,
            calls: 0,
        });
        assert_eq!(
            drain_nonblocking_pipe(&mut would_block, &mut Vec::new(), AUTH_OUTPUT_BYTES_MAX),
            0
        );
        assert_eq!(would_block.as_ref().unwrap().calls, 1);

        let mut eintr = Some(MockErrorReader {
            kind: std::io::ErrorKind::Interrupted,
            calls: 0,
        });
        assert_eq!(
            drain_nonblocking_pipe(&mut eintr, &mut Vec::new(), AUTH_OUTPUT_BYTES_MAX),
            0
        );
        assert_eq!(eintr.as_ref().unwrap().calls, PIPE_EINTR_RETRIES_MAX);

        let mut eof = Some(std::io::Cursor::new(b"hi".to_vec()));
        let mut eof_buf = Vec::new();
        assert_eq!(
            drain_nonblocking_pipe(&mut eof, &mut eof_buf, AUTH_OUTPUT_BYTES_MAX),
            2
        );
        assert!(eof.is_none());
        assert_eq!(eof_buf, b"hi");
    }
}
