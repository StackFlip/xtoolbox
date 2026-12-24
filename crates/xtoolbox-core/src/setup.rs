//! Idempotent, resumable `xtoolbox setup` wizard and `STATE/setup.json` runner (ADR-002).
//!
//! Emits structured [`SetupEvent`] notifications for both CLI output and future
//! GUI consumers, supports `--redo <step>` and `--from-installer`, and persists
//! step state atomically after every step.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::apple_auth::{KeyringBackend, KeyringProbeEnv, OsKeyring};
use crate::apple_compat::{
    CompatErrorCode, CompatMatrix, CompatResolutionError, MacProvisionPlan, MacSetupRequest,
    ProvisionArtifactAction, bundled_compat_matrix, effective_matrix, resolve_macos_plan,
};
use crate::apple_store::{AppleArtifactKind, list_artifacts};
use crate::atomic::{ensure_dir, read_bounded, write_atomic};
use crate::completions::install_all_completions;
use crate::config::ToolboxConfig;
use crate::doctor::{DoctorContext, run_doctor, usbmuxd_available};
use crate::downloader::{DownloadClient, DownloadConfig};
use crate::env_setup::{EnvSetupOptions, ShellKind, setup_env};
use crate::installer::{InstallOptions, check_xtool_sdk_status, install_from_manifest};
use crate::macos_host::MacHostSnapshot;
use crate::manifest::{
    Channel, ComponentId, PRODUCTION_MINISIGN_PUBKEY, SignedManifest, load_cached_manifest,
};
use crate::paths::ToolboxPaths;
use crate::store::ComponentStore;
use crate::swift::{IsolatedSwiftlyProvider, run_command_bounded_streaming};
use crate::xsim::{
    ContainerEngine, EngineSelection, apply_xsim_command_env, detect_host_distro,
    install_plan_for_distro, normalize_ios_runtime_preference, probe_host_engines,
    recommended_ios_runtime_for_arch, resolve_engine, usbmuxd_install_argv_for_distro,
};
use crate::{CoreError, unix_timestamp_secs};

/// Schema version for `STATE/setup.json`.
pub const SETUP_STATE_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted `STATE/setup.json` size in bytes (64 KiB).
pub const SETUP_STATE_BYTES_MAX: u64 = 65_536;

/// Ordered onboarding steps executed by `xtoolbox setup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupStep {
    /// Non-`xsim` host diagnostics.
    Doctor,
    /// Managed `xtool` and Swift component verification.
    Components,
    /// Linux OCI container engine check and config persistence (`podman` default / `docker` option).
    ContainerEngine,
    /// Atomic `CONFIG/env` and `CONFIG/env.fish` shell snippet generation.
    Shell,
    /// Apple Artifact Store (`Xcode.xip`) availability check.
    Apple,
    /// Optional Apple Account IDMSA / keyring readiness check.
    AppleLogin,
    /// Final verification of required onboarding state.
    Verify,
}

/// Canonical ordered list of setup steps.
pub const ALL_SETUP_STEPS: [SetupStep; 7] = [
    SetupStep::Doctor,
    SetupStep::Components,
    SetupStep::ContainerEngine,
    SetupStep::Shell,
    SetupStep::Apple,
    SetupStep::AppleLogin,
    SetupStep::Verify,
];

impl SetupStep {
    /// Canonical lowercase identifier used on disk and in `--redo <step>`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Doctor => "doctor",
            Self::Components => "components",
            Self::ContainerEngine => "container_engine",
            Self::Shell => "shell",
            Self::Apple => "apple",
            Self::AppleLogin => "apple_login",
            Self::Verify => "verify",
        }
    }

    /// Parses a setup step name (accepting both `apple_login` and `apple-login`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "doctor" => Some(Self::Doctor),
            "components" => Some(Self::Components),
            "container_engine" | "container-engine" | "engine" => Some(Self::ContainerEngine),
            "shell" => Some(Self::Shell),
            "apple" => Some(Self::Apple),
            "apple_login" | "apple-login" => Some(Self::AppleLogin),
            "verify" => Some(Self::Verify),
            _ => None,
        }
    }
}

/// Completion state of a single [`SetupStep`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    /// Not yet evaluated.
    Pending,
    /// Completed and skipped on subsequent runs unless `--redo` is passed.
    Completed,
    /// Requires user input or follow-up command (non-fatal).
    ActionRequired,
    /// Failed due to a blocking host or verification error.
    Failed,
}

/// Recorded execution state for one [`SetupStep`] inside `STATE/setup.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepRecord {
    /// Current status of the step.
    pub status: StepStatus,
    /// UNIX timestamp in seconds when this step last ran.
    pub updated_at_unix: u64,
    /// Human-readable status summary or remediation instruction.
    pub detail: String,
}

/// Persistent setup progress stored at `STATE/setup.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupState {
    /// Schema version (must equal [`SETUP_STATE_SCHEMA_VERSION`]).
    pub schema: u32,
    /// Records whether setup was initiated from `install.sh --from-installer`.
    #[serde(default)]
    pub from_installer: bool,
    /// Per-step status map.
    #[serde(default)]
    pub steps: BTreeMap<SetupStep, StepRecord>,
}

impl Default for SetupState {
    fn default() -> Self {
        Self {
            schema: SETUP_STATE_SCHEMA_VERSION,
            from_installer: false,
            steps: BTreeMap::new(),
        }
    }
}

/// Structured lifecycle events emitted during [`run_setup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SetupEvent {
    /// Transient progress for long operations, excluded from durable setup state.
    Progress {
        /// Operation currently in progress.
        detail: String,
    },
    /// Step execution began.
    StepStarted {
        /// Step identifier.
        step: SetupStep,
    },
    /// Step was already completed and skipped on resume.
    StepSkipped {
        /// Step identifier.
        step: SetupStep,
        /// Reason for skipping.
        reason: String,
    },
    /// Step finished successfully.
    StepCompleted {
        /// Step identifier.
        step: SetupStep,
        /// Summary detail.
        detail: String,
    },
    /// Step failed with a blocking error.
    StepFailed {
        /// Step identifier.
        step: SetupStep,
        /// Error detail.
        message: String,
    },
    /// Step requires user action before full readiness is reached.
    ActionRequired {
        /// Step identifier.
        step: SetupStep,
        /// Actionable user instruction.
        instruction: String,
    },
}

/// Controls whether [`run_setup`] installs missing tools and pre-pulls `xsim`'s OCI image.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SetupInstallMode {
    /// Only verify existing components without downloading or pulling OCI images.
    #[default]
    VerifyOnly,
    /// Install missing `xtool`, `swift`, `xdev`, `xsim` and run `xsim setup --pull`.
    InstallAndPull,
    /// Install missing `xtool`, `swift`, `xdev`, `xsim` without running `xsim setup --pull`.
    InstallOnly,
}

/// Options controlling [`run_setup`].
#[derive(Debug, Clone, Default)]
pub struct SetupOptions {
    /// Force re-execution of a single step even if previously completed.
    pub redo: Option<SetupStep>,
    /// Marks this run as handed off from `install.sh` (`--from-installer`).
    pub from_installer: bool,
    /// Whether `setup` should install missing components (`--install`) and pull `xsim` OCI image.
    pub install_mode: SetupInstallMode,
    /// Optional manifest channel override when installing components during `setup --install`.
    pub channel: Option<Channel>,
    /// Optional signed manifest URL override (useful in offline/loopback tests).
    pub manifest_url: Option<String>,
    /// Optional minisign public key override when verifying `manifest_url`.
    pub manifest_pubkey: Option<String>,
    /// Allow plain loopback `http://127.0.0.1` URLs during `setup --install` tests.
    pub allow_loopback_http: bool,
    /// Optional explicit container engine preference (`podman` or `docker`) to persist in `CONFIG/config.toml`.
    pub engine: Option<ContainerEngine>,
    /// Optional explicit default iOS Simulator runtime preference (`"26.5"` or `"27.x"`) to persist in `CONFIG/config.toml`.
    pub ios_runtime: Option<String>,
    /// Optional user home directory for shell rc and completion installation (keeps tests isolated).
    pub user_home: Option<PathBuf>,
    /// Optional injectable [`DoctorContext`] for offline deterministic tests.
    pub doctor_context: Option<DoctorContext>,
    /// Optional injectable [`KeyringProbeEnv`] for offline keyring availability checks.
    pub keyring_probe_env: Option<KeyringProbeEnv>,
    /// Optional effective UID override (`Some(0)` exercises the fail-closed root guard).
    pub effective_uid: Option<u32>,
}

/// Options controlling read-only [`plan_setup_dry_run`].
#[derive(Debug, Clone, Default)]
pub struct SetupDryRunOptions {
    /// Optional explicit Xcode version constraint (`--xcode`).
    pub xcode_version: Option<String>,
    /// Optional explicit Simulator runtime constraint (`--ios-runtime`, exact or `"27.x"`).
    pub ios_runtime: Option<String>,
    /// Optional explicit container engine preference (`--engine`).
    pub engine: Option<ContainerEngine>,
    /// Permit unverified versions while enforcing hard `macos_min` / architecture bounds.
    pub allow_unverified: bool,
    /// Optional injectable [`DoctorContext`] for offline deterministic tests.
    pub doctor_context: Option<DoctorContext>,
    /// Optional effective UID override (`Some(0)` exercises the fail-closed root guard).
    pub effective_uid: Option<u32>,
}

/// Non-mutating setup plan returned by `xtoolbox setup --dry-run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupDryRunReport {
    /// `true` when offline planning succeeded with zero errors.
    pub ok: bool,
    /// Always `true` for `--dry-run` reports.
    pub dry_run: bool,
    /// Host operating system (`"linux"` or `"macos"`).
    pub os: String,
    /// Host CPU architecture (`"x86_64"` or `"aarch64"`).
    pub arch: String,
    /// Active `compatibility.json` sequence number consulted during planning.
    pub matrix_sequence: u64,
    /// Ordered human-readable actions setup would execute without `--dry-run`.
    pub planned_steps: Vec<String>,
    /// Read-only `macOS` host snapshot when `os == "macos"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_host: Option<MacHostSnapshot>,
    /// Resolved `macOS` provisioning plan when `os == "macos"` and planning succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_plan: Option<MacProvisionPlan>,
    /// Fail-closed compatibility error when `os == "macos"` planning could not proceed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_error: Option<CompatResolutionError>,
}

/// Summary returned by [`run_setup`] for `--json` and text rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupReport {
    /// `true` when zero steps ended in [`StepStatus::Failed`].
    pub ok: bool,
    /// `true` when every required step and final verification completed.
    pub ready: bool,
    /// Whether this setup state includes an `--from-installer` handoff.
    pub from_installer: bool,
    /// Persisted `STATE/setup.json` snapshot.
    pub state: SetupState,
    /// Ordered events emitted during this run.
    pub events: Vec<SetupEvent>,
}

/// Loads and validates `STATE/setup.json` (returning default state when missing).
///
/// # Errors
///
/// Returns [`CoreError::FileTooLarge`], [`CoreError::Io`], [`CoreError::Json`],
/// or [`CoreError::SetupStepFailed`] if the stored schema version is unsupported.
pub fn load_setup_state(paths: &ToolboxPaths) -> Result<SetupState, CoreError> {
    let path = paths.setup_state_path();
    if !path.is_file() {
        return Ok(SetupState::default());
    }
    let bytes = read_bounded(&path, SETUP_STATE_BYTES_MAX)?;
    let state: SetupState = serde_json::from_slice(&bytes).map_err(|err| CoreError::Json {
        context: "parse STATE/setup.json",
        message: err.to_string(),
    })?;
    if state.schema != SETUP_STATE_SCHEMA_VERSION {
        return Err(CoreError::SetupStepFailed {
            step: "load_state",
            message: format!(
                "unsupported setup state schema {}; expected {SETUP_STATE_SCHEMA_VERSION}",
                state.schema
            ),
        });
    }
    Ok(state)
}

/// Atomically persists `STATE/setup.json`.
///
/// # Errors
///
/// Returns [`CoreError::Json`] or [`CoreError::Io`] on encoding or write failure.
///
/// # Panics
///
/// Panics only if `state.schema != SETUP_STATE_SCHEMA_VERSION`.
pub fn save_setup_state(paths: &ToolboxPaths, state: &SetupState) -> Result<(), CoreError> {
    assert_eq!(state.schema, SETUP_STATE_SCHEMA_VERSION);
    let bytes = serde_json::to_vec_pretty(state).map_err(|err| CoreError::Json {
        context: "encode STATE/setup.json",
        message: err.to_string(),
    })?;
    write_atomic(&paths.setup_state_path(), &bytes)
}

#[cfg(unix)]
fn process_is_root() -> bool {
    rustix::process::geteuid().as_raw() == 0
}

#[cfg(not(unix))]
const fn process_is_root() -> bool {
    false
}

/// Refuses privileged execution when running as `root` (`euid == 0`) before touching disk or state.
///
/// # Errors
///
/// Returns [`CoreError::SetupStepFailed`] when `effective_uid == Some(0)` or the current
/// Unix process effective user ID is `0`.
pub fn reject_if_root(effective_uid: Option<u32>) -> Result<(), CoreError> {
    let is_root = effective_uid.map_or_else(process_is_root, |uid| uid == 0);
    if is_root {
        return Err(CoreError::SetupStepFailed {
            step: "root_guard",
            message: String::from(
                "refusing to run 'xtoolbox setup' as root (euid 0); run as your normal user account",
            ),
        });
    }
    Ok(())
}

/// Refuses live (non-`--dry-run`) `xtoolbox setup` execution on macOS before touching disk.
///
/// Live macOS Xcode and simulator runtime provisioning is gated behind the ADR-0006 spike
/// (`xtoolbox setup --dry-run`, `xtoolbox doctor`, and `xtoolbox env setup` remain available).
///
/// # Errors
///
/// Returns [`CoreError::SetupStepFailed`] with `step: "macos_guard"` when `target_os` is
/// `Some("macos")` or when `target_os` is `None` and the binary targets macOS.
pub fn reject_if_macos_live_setup(target_os: Option<&str>) -> Result<(), CoreError> {
    let is_macos = target_os.map_or(cfg!(target_os = "macos"), |os| os == "macos");
    if is_macos {
        return Err(CoreError::SetupStepFailed {
            step: "macos_guard",
            message: String::from(
                "live 'xtoolbox setup' is not yet enabled on macOS (pending ADR-0006 live \
                 provisioning); run 'xtoolbox setup --dry-run' to inspect host compatibility, \
                 'xtoolbox doctor' to verify Xcode/simctl, or 'xtoolbox env setup' to configure \
                 shell PATH",
            ),
        });
    }
    Ok(())
}

/// Plans `xtoolbox setup --dry-run` strictly offline without writing files or invoking installers.
///
/// # Errors
///
/// Returns [`CoreError`] when running as root (`euid == 0`), an invalid `--ios-runtime`
/// or `--xcode` value is supplied, or embedded `compatibility.json` fails validation.
pub fn plan_setup_dry_run(
    paths: &ToolboxPaths,
    options: &SetupDryRunOptions,
) -> Result<SetupDryRunReport, CoreError> {
    reject_if_root(options.effective_uid)?;
    if let Some(xcode_ver) = options.xcode_version.as_deref() {
        crate::validate_version_str(xcode_ver)?;
    }
    let bundled = bundled_compat_matrix()?;
    let matrix = effective_matrix(bundled, None);
    let ctx = options
        .doctor_context
        .clone()
        .unwrap_or_else(|| DoctorContext::from_process(paths.clone()));
    if ctx.os == "macos" {
        return Ok(plan_macos_dry_run(&ctx, &matrix, options));
    }
    plan_linux_dry_run(paths, &ctx, &matrix, options)
}

fn plan_macos_dry_run(
    ctx: &DoctorContext,
    matrix: &CompatMatrix,
    options: &SetupDryRunOptions,
) -> SetupDryRunReport {
    let Some(snapshot) = ctx.macos_host.clone() else {
        return macos_dry_run_error(
            ctx,
            matrix.sequence,
            None,
            CompatErrorCode::InvalidInput,
            "macOS host probe snapshot is unavailable",
            vec![String::from(
                "Retry on a macOS host with SystemVersion.plist readable.",
            )],
        );
    };
    let facts = match snapshot.to_host_facts() {
        Ok(f) => f,
        Err(err) => {
            return macos_dry_run_error(
                ctx,
                matrix.sequence,
                Some(snapshot),
                CompatErrorCode::InvalidInput,
                &err.to_string(),
                vec![String::from(
                    "Ensure /System/Library/CoreServices/SystemVersion.plist is readable.",
                )],
            );
        }
    };
    let req = MacSetupRequest {
        xcode_version: options.xcode_version.clone(),
        ios_runtime: options.ios_runtime.clone(),
        allow_unverified: options.allow_unverified,
    };
    match resolve_macos_plan(
        matrix,
        &facts,
        &snapshot.installed_xcodes,
        &snapshot.installed_runtimes,
        &req,
    ) {
        Ok(plan) => SetupDryRunReport {
            ok: true,
            dry_run: true,
            os: ctx.os.clone(),
            arch: ctx.arch.clone(),
            matrix_sequence: matrix.sequence,
            planned_steps: build_macos_planned_steps(&plan, &snapshot),
            macos_host: Some(snapshot),
            macos_plan: Some(plan),
            macos_error: None,
        },
        Err(compat_err) => SetupDryRunReport {
            ok: false,
            dry_run: true,
            os: ctx.os.clone(),
            arch: ctx.arch.clone(),
            matrix_sequence: matrix.sequence,
            planned_steps: Vec::new(),
            macos_host: Some(snapshot),
            macos_plan: None,
            macos_error: Some(compat_err),
        },
    }
}

fn macos_dry_run_error(
    ctx: &DoctorContext,
    matrix_sequence: u64,
    macos_host: Option<MacHostSnapshot>,
    code: CompatErrorCode,
    message: &str,
    remediation: Vec<String>,
) -> SetupDryRunReport {
    SetupDryRunReport {
        ok: false,
        dry_run: true,
        os: ctx.os.clone(),
        arch: ctx.arch.clone(),
        matrix_sequence,
        planned_steps: Vec::new(),
        macos_host,
        macos_plan: None,
        macos_error: Some(CompatResolutionError {
            code,
            matrix_sequence,
            message: message.to_owned(),
            remediation,
        }),
    }
}

fn build_macos_planned_steps(plan: &MacProvisionPlan, snapshot: &MacHostSnapshot) -> Vec<String> {
    let mut steps = Vec::new();
    if snapshot.running_under_rosetta {
        steps.push(String::from(
            "Warn: running under Rosetta 2; reinstall native macos-aarch64 binary",
        ));
    }
    match (plan.xcode_action, &plan.reused_xcode_path) {
        (ProvisionArtifactAction::ReuseInstalled, Some(path)) => steps.push(format!(
            "Reuse installed Xcode {} ({}) at {}",
            plan.selected_xcode_version,
            plan.selected_xcode_build,
            path.display()
        )),
        _ => steps.push(format!(
            "Authenticate with Apple IDMSA, download Xcode {} ({}, {}), verify signature, expand into /Applications, and configure first launch",
            plan.selected_xcode_version, plan.selected_xcode_build, plan.selected_xcode_variant
        )),
    }
    match plan.runtime_action {
        ProvisionArtifactAction::ReuseInstalled => steps.push(format!(
            "Reuse Ready iOS {} Simulator runtime ({})",
            plan.selected_runtime_version, plan.selected_runtime_build
        )),
        ProvisionArtifactAction::DownloadAndInstall => steps.push(format!(
            "Install iOS {} Simulator runtime ({}, {})",
            plan.selected_runtime_version,
            plan.selected_runtime_build,
            plan.selected_runtime_variant
        )),
    }
    steps.push(String::from(
        "Write CONFIG/env snippets and verify Xcode/CoreSimulator readiness",
    ));
    steps
}

fn plan_linux_dry_run(
    paths: &ToolboxPaths,
    ctx: &DoctorContext,
    matrix: &CompatMatrix,
    options: &SetupDryRunOptions,
) -> Result<SetupDryRunReport, CoreError> {
    let config = ToolboxConfig::load(paths)?;
    let requested_runtime = match options.ios_runtime.as_deref() {
        Some(raw) => normalize_ios_runtime_preference(raw)?,
        None => config
            .preferred_ios_runtime
            .unwrap_or_else(|| recommended_ios_runtime_for_arch(&ctx.arch).version),
    };
    let engine_desc = options.engine.or(config.container_engine).map_or_else(
        || String::from("auto-detect (podman preferred)"),
        |eng| eng.as_str().to_owned(),
    );
    let has_xip = has_ready_xcode_xip(paths);
    let apple_action = if has_xip {
        format!("Reuse stored Xcode.xip with preferred iOS {requested_runtime} runtime")
    } else {
        format!(
            "Prompt/import Xcode.xip via 'xtoolbox apple import' or 'xtoolbox apple login' (iOS {requested_runtime})"
        )
    };
    Ok(SetupDryRunReport {
        ok: true,
        dry_run: true,
        os: ctx.os.clone(),
        arch: ctx.arch.clone(),
        matrix_sequence: matrix.sequence,
        planned_steps: vec![
            format!("Run offline host doctor checks for {}-{}", ctx.os, ctx.arch),
            String::from("Verify managed xtool and isolated swift components"),
            format!("Configure OCI container engine: {engine_desc}"),
            format!(
                "Write shell environment snippets ({} and {})",
                paths.env_sh_path().display(),
                paths.env_fish_path().display()
            ),
            apple_action,
        ],
        macos_host: None,
        macos_plan: None,
        macos_error: None,
    })
}

/// Executes the idempotent, resumable setup sequence and persists `STATE/setup.json`.
///
/// # Errors
///
/// Returns [`CoreError`] when running as root (`euid == 0`), loading/saving
/// `STATE/setup.json`, or writing atomic shell snippets fails fatally.
pub fn run_setup<F>(
    paths: &ToolboxPaths,
    options: &SetupOptions,
    mut on_event: F,
) -> Result<SetupReport, CoreError>
where
    F: FnMut(&SetupEvent),
{
    reject_if_root(options.effective_uid)?;
    reject_if_macos_live_setup(options.doctor_context.as_ref().map(|ctx| ctx.os.as_str()))?;
    let mut state = load_setup_state(paths)?;
    if options.from_installer {
        state.from_installer = true;
    }
    if let Some(target) = options.redo {
        state.steps.remove(&target);
    }

    let mut any_executed = options.redo.is_some();
    let mut events = Vec::new();
    for step in ALL_SETUP_STEPS {
        if should_skip_completed_step(paths, options, &state, step, any_executed) {
            let event = SetupEvent::StepSkipped {
                step,
                reason: String::from("already completed"),
            };
            on_event(&event);
            events.push(event);
            continue;
        }
        any_executed = true;

        let start_event = SetupEvent::StepStarted { step };
        on_event(&start_event);
        events.push(start_event);

        let (status, detail) = execute_step(paths, options, &state, step, &mut on_event)?;
        state.steps.insert(
            step,
            StepRecord {
                status,
                updated_at_unix: unix_timestamp_secs(),
                detail: detail.clone(),
            },
        );
        save_setup_state(paths, &state)?;

        let outcome_event = event_for_status(step, status, detail);
        on_event(&outcome_event);
        events.push(outcome_event);
    }

    let ok = state
        .steps
        .values()
        .all(|record| record.status != StepStatus::Failed);
    let ready = ok
        && state
            .steps
            .get(&SetupStep::Verify)
            .is_some_and(|record| record.status == StepStatus::Completed);
    Ok(SetupReport {
        ok,
        ready,
        from_installer: state.from_installer,
        state,
        events,
    })
}

fn should_skip_completed_step(
    paths: &ToolboxPaths,
    options: &SetupOptions,
    state: &SetupState,
    step: SetupStep,
    any_executed: bool,
) -> bool {
    if options.redo == Some(step) {
        return false;
    }
    if step == SetupStep::ContainerEngine && options.engine.is_some() {
        return false;
    }
    if step == SetupStep::Apple && options.ios_runtime.is_some() {
        return false;
    }
    let Some(existing) = state.steps.get(&step) else {
        return false;
    };
    if existing.status != StepStatus::Completed {
        return false;
    }
    if step == SetupStep::Components {
        // A cached signature or the configured channel can change between runs.
        // Never install or pull while deciding whether to skip a completed step.
        return options.install_mode == SetupInstallMode::VerifyOnly
            && run_components_step(paths, options, &mut |_| {}).0 == StepStatus::Completed;
    }
    if step == SetupStep::Verify {
        return !any_executed && run_verify_step(paths, state).0 == StepStatus::Completed;
    }
    true
}

fn event_for_status(step: SetupStep, status: StepStatus, detail: String) -> SetupEvent {
    match status {
        StepStatus::Completed => SetupEvent::StepCompleted { step, detail },
        StepStatus::ActionRequired => SetupEvent::ActionRequired {
            step,
            instruction: detail,
        },
        StepStatus::Failed => SetupEvent::StepFailed {
            step,
            message: detail,
        },
        StepStatus::Pending => SetupEvent::StepSkipped {
            step,
            reason: detail,
        },
    }
}

fn execute_step(
    paths: &ToolboxPaths,
    options: &SetupOptions,
    state: &SetupState,
    step: SetupStep,
    on_event: &mut dyn FnMut(&SetupEvent),
) -> Result<(StepStatus, String), CoreError> {
    match step {
        SetupStep::Doctor => Ok(run_doctor_step(paths, options)),
        SetupStep::Components => Ok(run_components_step(paths, options, on_event)),
        SetupStep::ContainerEngine => run_container_engine_step(paths, options),
        SetupStep::Shell => run_shell_step(paths, options),
        SetupStep::Apple => run_apple_step(paths, options),
        SetupStep::AppleLogin => Ok(run_apple_login_step(paths, options)),
        SetupStep::Verify => Ok(run_verify_step(paths, state)),
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "fallback process PATH lookup when SetupOptions omits an explicit DoctorContext"
)]
fn run_container_engine_step(
    paths: &ToolboxPaths,
    options: &SetupOptions,
) -> Result<(StepStatus, String), CoreError> {
    let mut config = ToolboxConfig::load(paths)?;
    if let Some(engine) = options.engine {
        config.container_engine = Some(engine);
        config.save(paths)?;
    }
    let is_macos = options
        .doctor_context
        .as_ref()
        .map_or(cfg!(target_os = "macos"), |ctx| ctx.os == "macos");
    if is_macos {
        return Ok((StepStatus::Completed, String::from("not required on macOS")));
    }

    let path_env = options
        .doctor_context
        .as_ref()
        .map_or_else(|| std::env::var_os("PATH"), |ctx| ctx.path_env.clone());
    let probe = probe_host_engines(path_env.as_deref());
    let distro = detect_host_distro();
    let plan = install_plan_for_distro(distro);
    match resolve_engine(options.engine, None, config.container_engine, probe) {
        EngineSelection::UseEngine(eng) => {
            let doctor_ctx = options
                .doctor_context
                .clone()
                .unwrap_or_else(|| DoctorContext::from_process(paths.clone()));
            let detail = if usbmuxd_available(&doctor_ctx) {
                format!("configured OCI container engine: {}", eng.as_str())
            } else {
                let usbmuxd_argv = usbmuxd_install_argv_for_distro(distro);
                if usbmuxd_argv.is_empty() {
                    format!(
                        "configured OCI container engine: {} (usbmuxd missing; install usbmuxd for USB iOS devices)",
                        eng.as_str()
                    )
                } else {
                    format!(
                        "configured OCI container engine: {} (usbmuxd missing; install via '{}' for USB iOS devices)",
                        eng.as_str(),
                        usbmuxd_argv.join(" ")
                    )
                }
            };
            Ok((StepStatus::Completed, detail))
        }
        EngineSelection::PromptUseDockerOrInstallPodman => Ok((
            StepStatus::ActionRequired,
            String::from(
                "podman unavailable while docker daemon is reachable; pass 'xtoolbox setup --engine docker' or install podman",
            ),
        )),
        EngineSelection::PromptInstallPodman => {
            let cmd_hint = if plan.cli_sudo_argv.is_empty() {
                String::from("install podman or docker via your package manager")
            } else {
                format!(
                    "install podman via '{}' (or GUI pkexec '{}')",
                    plan.cli_sudo_argv.join(" "),
                    plan.gpui_pkexec_argv.join(" ")
                )
            };
            Ok((
                StepStatus::ActionRequired,
                format!(
                    "{cmd_hint}. On WSL2, enable Docker Desktop integration for this distribution, then run 'xtoolbox setup --engine docker'."
                ),
            ))
        }
    }
}

fn run_doctor_step(paths: &ToolboxPaths, options: &SetupOptions) -> (StepStatus, String) {
    let ctx = options
        .doctor_context
        .clone()
        .unwrap_or_else(|| DoctorContext::from_process(paths.clone()));
    let report = run_doctor(&ctx);
    if report.ok {
        let warnings = report
            .checks
            .iter()
            .filter(|check| check.status == crate::doctor::CheckStatus::Warn);
        let mut detail = format!(
            "{} checks, {} warnings",
            report.checks.len(),
            warnings.clone().count()
        );
        if let Some(fuse) = warnings
            .into_iter()
            .find(|check| check.id == "fuse_appimage")
        {
            detail.push_str(". ");
            detail.push_str(&fuse.summary);
        }
        return (StepStatus::Completed, detail);
    }
    let failed_ids: Vec<&str> = report
        .checks
        .iter()
        .filter(|check| check.status == crate::doctor::CheckStatus::Fail)
        .map(|check| check.id.as_str())
        .collect();
    (
        StepStatus::Failed,
        format!("doctor checks failed: {}", failed_ids.join(", ")),
    )
}

fn run_components_step(
    paths: &ToolboxPaths,
    options: &SetupOptions,
    on_event: &mut dyn FnMut(&SetupEvent),
) -> (StepStatus, String) {
    let pubkey = options
        .manifest_pubkey
        .as_deref()
        .or_else(|| {
            options
                .doctor_context
                .as_ref()
                .map(|ctx| ctx.manifest_pubkey.as_str())
        })
        .unwrap_or(PRODUCTION_MINISIGN_PUBKEY);
    let allow_loopback = options.allow_loopback_http
        || options
            .doctor_context
            .as_ref()
            .is_some_and(|ctx| ctx.allow_loopback_http);

    if let Some(early) = verify_cached_channel_match(paths, pubkey, allow_loopback) {
        return early;
    }

    if options.install_mode != SetupInstallMode::VerifyOnly
        && let Err(msg) = install_missing_components_during_setup(
            paths,
            options,
            pubkey,
            allow_loopback,
            on_event,
        )
    {
        return (StepStatus::Failed, msg);
    }

    summarize_components_after_setup(paths, options, on_event)
}

fn verify_cached_channel_match(
    paths: &ToolboxPaths,
    pubkey: &str,
    allow_loopback: bool,
) -> Option<(StepStatus, String)> {
    match load_cached_manifest(paths, pubkey, allow_loopback) {
        Ok(None) => None,
        Ok(Some(manifest)) => match manifest.cached_channel_warning(paths) {
            Ok(None) => None,
            Ok(Some(detail)) => Some((StepStatus::ActionRequired, detail)),
            Err(err) => Some((StepStatus::Failed, err.to_string())),
        },
        Err(err) => Some((
            StepStatus::Failed,
            format!("cached manifest verification failed: {err}"),
        )),
    }
}

fn summarize_components_after_setup(
    paths: &ToolboxPaths,
    options: &SetupOptions,
    on_event: &mut dyn FnMut(&SetupEvent),
) -> (StepStatus, String) {
    let store = ComponentStore::new(paths);
    let (xtool_ver, swift_ver, xdev_ver, xsim_ver) = match (
        check_active_tool(store, ComponentId::Xtool),
        check_active_tool(store, ComponentId::Swift),
        check_active_tool(store, ComponentId::Xdev),
        check_active_tool(store, ComponentId::Xsim),
    ) {
        (Ok(xt), Ok(sw), Ok(xd), Ok(xs)) => (xt, sw, xd, xs),
        (Err(msg), _, _, _) | (_, Err(msg), _, _) | (_, _, Err(msg), _) | (_, _, _, Err(msg)) => {
            return (StepStatus::Failed, msg);
        }
    };

    if xtool_ver.is_none() || swift_ver.is_none() {
        let mut missing = Vec::new();
        if xtool_ver.is_none() {
            missing.push("xtool");
        }
        if swift_ver.is_none() {
            missing.push("swift");
        }
        return (
            StepStatus::ActionRequired,
            format!(
                "install missing component(s) ({}) via 'xtoolbox setup --install' or 'xtoolbox install <component>'",
                missing.join(", ")
            ),
        );
    }

    let mut ready_parts = vec![
        format!("xtool {}", xtool_ver.as_deref().unwrap_or("")),
        format!("swift {}", swift_ver.as_deref().unwrap_or("")),
    ];
    if let Some(ver) = &xdev_ver {
        ready_parts.push(format!("xdev {ver}"));
    }
    if let Some(ver) = &xsim_ver {
        ready_parts.push(format!("xsim {ver}"));
    }

    if options.install_mode == SetupInstallMode::InstallAndPull
        && let Ok(Some(xsim_bin)) =
            store.active_executable_path(ComponentId::Xsim, &IsolatedSwiftlyProvider)
    {
        on_event(&SetupEvent::Progress {
            detail: String::from("Running xsim setup --pull"),
        });
        if let Err(pull_msg) = run_xsim_setup_pull(paths, &xsim_bin, options.engine) {
            return (StepStatus::ActionRequired, pull_msg);
        }
    }
    if options.install_mode == SetupInstallMode::InstallAndPull
        && (xdev_ver.is_none() || xsim_ver.is_none())
    {
        return (
            StepStatus::ActionRequired,
            format!(
                "active tools ready ({}); install remaining tools with 'xtoolbox setup --install'",
                ready_parts.join(", ")
            ),
        );
    }
    (
        StepStatus::Completed,
        format!("active tools ready ({})", ready_parts.join(", ")),
    )
}

fn install_missing_components_during_setup(
    paths: &ToolboxPaths,
    options: &SetupOptions,
    pubkey: &str,
    allow_loopback: bool,
    on_event: &mut dyn FnMut(&SetupEvent),
) -> Result<(), String> {
    let config = ToolboxConfig::load(paths).map_err(|err| err.to_string())?;
    let store = ComponentStore::new(paths);
    let targets = [
        ComponentId::Xtool,
        ComponentId::Swift,
        ComponentId::Xdev,
        ComponentId::Xsim,
    ];
    let mut missing = Vec::new();
    for id in targets {
        match check_active_tool(store, id) {
            Ok(Some(_)) => {}
            Ok(None) => missing.push(id),
            Err(msg) => return Err(msg),
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    on_event(&SetupEvent::Progress {
        detail: String::from("Fetching and verifying the signed Manifest"),
    });
    let manifest = resolve_setup_manifest(paths, &config, options, pubkey, allow_loopback)?;
    let client = DownloadClient::new(DownloadConfig {
        allow_loopback_http: allow_loopback,
        ..DownloadConfig::default()
    })
    .with_manifest_channel(manifest.channel);
    let install_opts = InstallOptions {
        allow_preview: true,
        verify_smoke: true,
        ..InstallOptions::default()
    };
    let count = missing.len();
    for (index, component) in missing.into_iter().enumerate() {
        on_event(&SetupEvent::Progress {
            detail: format!(
                "Installing {} ({} of {count})",
                component.as_str(),
                index.saturating_add(1)
            ),
        });
        install_from_manifest(
            paths,
            &config,
            &client,
            &manifest,
            component,
            None,
            &install_opts,
        )
        .map_err(|err| format!("failed installing {}: {err}", component.as_str()))?;
    }
    Ok(())
}

fn resolve_setup_manifest(
    paths: &ToolboxPaths,
    config: &ToolboxConfig,
    options: &SetupOptions,
    pubkey: &str,
    allow_loopback: bool,
) -> Result<SignedManifest, String> {
    let channel = options
        .channel
        .unwrap_or_else(|| config.effective_channel(crate::TOOLBOX_VERSION));
    let url = options
        .manifest_url
        .clone()
        .unwrap_or_else(|| config.manifest_url_for(channel));
    let client = DownloadClient::new(DownloadConfig {
        allow_loopback_http: allow_loopback,
        ..DownloadConfig::default()
    })
    .with_manifest_channel(channel);
    client
        .fetch_and_verify_manifest(paths, &url, pubkey)
        .map_err(|err| format!("failed fetching signed manifest: {err}"))
}

fn run_xsim_setup_pull(
    paths: &ToolboxPaths,
    xsim_bin: &Path,
    requested: Option<ContainerEngine>,
) -> Result<(), String> {
    const XSIM_PULL_TIMEOUT_SECS: u64 = 1_800;
    let mut command = Command::new(xsim_bin);
    command.args(["setup", "--pull"]);
    let engine = ToolboxConfig::load(paths)
        .ok()
        .and_then(|cfg| cfg.container_engine);
    apply_xsim_command_env(&mut command, paths, engine);
    // The pull runs before the container step persists an explicit CLI choice.
    if let Some(selected) = requested {
        command.env(crate::xsim::ENV_XSIM_ENGINE, selected.as_str());
    }
    let mut stderr = std::io::stderr();
    let out = run_command_bounded_streaming(
        &mut command,
        XSIM_PULL_TIMEOUT_SECS,
        "xsim",
        Some(&mut stderr),
    )
    .map_err(|err| format!("failed launching 'xsim setup --pull': {err}"))?;
    if out.timed_out {
        return Err(String::from(
            "'xsim setup --pull' timed out; retry with 'xtoolbox xsim setup --pull'",
        ));
    }
    if !out.success {
        let tail = crate::swift::tail_snippet_bytes(&out.stderr, 240);
        let detail = if tail.is_empty() {
            String::from("run 'xtoolbox xsim setup --pull' after starting your container engine")
        } else {
            format!("{tail} (retry with 'xtoolbox xsim setup --pull')")
        };
        return Err(format!("xsim setup --pull failed: {detail}"));
    }
    Ok(())
}

fn check_active_tool(
    store: ComponentStore<'_>,
    component: ComponentId,
) -> Result<Option<String>, String> {
    let version = store
        .active_version(component)
        .map_err(|err| format!("corrupt active {} pointer: {err}", component.as_str()))?;
    let Some(ver) = version else {
        return Ok(None);
    };
    let bin = store
        .active_executable_path(component, &IsolatedSwiftlyProvider)
        .map_err(|err| format!("failed resolving {} executable: {err}", component.as_str()))?
        .ok_or_else(|| {
            format!(
                "active {} {ver} has no executable binary",
                component.as_str()
            )
        })?;
    if !is_executable_file(&bin) {
        return Err(format!(
            "active {} binary '{}' is not executable",
            component.as_str(),
            bin.display()
        ));
    }
    Ok(Some(ver))
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111) != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

const COMPLETIONS_FENCE_START: &str = "# >>> xtoolbox completions >>>";
const COMPLETIONS_FENCE_END: &str = "# <<< xtoolbox completions <<<";

fn run_shell_step(
    paths: &ToolboxPaths,
    options: &SetupOptions,
) -> Result<(StepStatus, String), CoreError> {
    let outcome = setup_env(
        paths,
        &EnvSetupOptions {
            refresh: true,
            ..EnvSetupOptions::default()
        },
    )?;
    let user_home = options.user_home.as_deref().or_else(|| {
        options
            .doctor_context
            .as_ref()
            .and_then(|ctx| ctx.user_home.as_deref())
    });
    let mut wired = Vec::new();
    if let Some(home) = user_home {
        drop(install_all_completions(paths, Some(home), false)?);
        wired = wire_shell_profiles_and_completions(paths, home)?;
    }
    let detail = if wired.is_empty() {
        format!(
            "wrote {} and {}",
            outcome.snippets.posix_env.display(),
            outcome.snippets.fish_env.display()
        )
    } else {
        format!(
            "wrote {} and {}; wired PATH + completions in {}. Open a new terminal to use them",
            outcome.snippets.posix_env.display(),
            outcome.snippets.fish_env.display(),
            wired.join(", ")
        )
    };
    Ok((StepStatus::Completed, detail))
}

#[derive(Clone, Copy)]
enum RcShellTarget {
    Bash,
    Zsh,
    Fish,
}

impl RcShellTarget {
    const fn env_shell(self) -> ShellKind {
        match self {
            Self::Bash | Self::Zsh => ShellKind::Posix,
            Self::Fish => ShellKind::Fish,
        }
    }
}

fn wire_shell_profiles_and_completions(
    paths: &ToolboxPaths,
    home: &Path,
) -> Result<Vec<String>, CoreError> {
    let comp_dir = paths.config_dir().join("completions");
    let targets = [
        (home.join(".bashrc"), RcShellTarget::Bash),
        (home.join(".zshrc"), RcShellTarget::Zsh),
        (home.join(".config/fish/config.fish"), RcShellTarget::Fish),
    ];
    let mut updated = Vec::new();
    for (rc_path, shell) in targets {
        if let Ok(meta) = std::fs::symlink_metadata(&rc_path)
            && meta.file_type().is_symlink()
        {
            continue;
        }
        if let Some(parent) = rc_path.parent() {
            ensure_dir(parent)?;
        }
        drop(setup_env(
            paths,
            &EnvSetupOptions {
                refresh: false,
                profile_path: Some(rc_path.clone()),
                shell: Some(shell.env_shell()),
            },
        )?);
        let block = render_completions_rc_block(&comp_dir, home, shell)?;
        upsert_completions_rc_file(&rc_path, &block)?;
        updated.push(rc_path.display().to_string());
    }
    Ok(updated)
}

fn shell_single_quote_posix(path: &Path) -> Result<String, CoreError> {
    let text = path.to_str().ok_or_else(|| CoreError::ConfigInvalid {
        message: String::from("completions directory path must be valid UTF-8"),
    })?;
    if text.chars().any(char::is_control) {
        return Err(CoreError::ConfigInvalid {
            message: String::from("completions directory path contains control characters"),
        });
    }
    Ok(format!("'{}'", text.replace('\'', "'\\''")))
}

fn shell_single_quote_fish(path: &Path) -> Result<String, CoreError> {
    let text = path.to_str().ok_or_else(|| CoreError::ConfigInvalid {
        message: String::from("completions directory path must be valid UTF-8"),
    })?;
    if text.chars().any(char::is_control) {
        return Err(CoreError::ConfigInvalid {
            message: String::from("completions directory path contains control characters"),
        });
    }
    let escaped = text.replace('\\', "\\\\").replace('\'', "\\'");
    Ok(format!("'{escaped}'"))
}

fn render_completions_rc_block(
    comp_dir: &Path,
    home: &Path,
    shell: RcShellTarget,
) -> Result<String, CoreError> {
    let body = match shell {
        RcShellTarget::Bash => {
            let quoted_file = shell_single_quote_posix(&comp_dir.join("xtoolbox"))?;
            format!("case \"$-\" in\n    *i*) [ -r {quoted_file} ] && . {quoted_file} ;;\nesac")
        }
        RcShellTarget::Zsh => {
            let quoted_dir = shell_single_quote_posix(comp_dir)?;
            let quoted_site =
                shell_single_quote_posix(&home.join(".local/share/zsh/site-functions"))?;
            format!(
                "for _xtoolbox_comp_dir in {quoted_dir} {quoted_site}; do\n    if [ -d \"$_xtoolbox_comp_dir\" ]; then\n        case \":${{FPATH:-}}:\" in\n            *:\"$_xtoolbox_comp_dir\":*) ;;\n            *) fpath=(\"$_xtoolbox_comp_dir\" $fpath) ;;\n        esac\n    fi\ndone\nunset _xtoolbox_comp_dir\nif [[ -o interactive ]]; then\n    autoload -Uz compinit && compinit -i\n    autoload -Uz _xtoolbox && compdef _xtoolbox xtoolbox 2>/dev/null || true\nfi"
            )
        }
        RcShellTarget::Fish => {
            let quoted_dir = shell_single_quote_fish(comp_dir)?;
            let quoted_file = shell_single_quote_fish(&comp_dir.join("xtoolbox.fish"))?;
            format!(
                "if not contains {quoted_dir} $fish_complete_path\n    set -gp fish_complete_path {quoted_dir}\nend\nif status is-interactive\n    test -r {quoted_file}; and source {quoted_file}\nend"
            )
        }
    };
    Ok(format!(
        "{COMPLETIONS_FENCE_START}\n{body}\n{COMPLETIONS_FENCE_END}\n"
    ))
}

fn upsert_completions_rc_file(path: &Path, block: &str) -> Result<(), CoreError> {
    let existing = if path.exists() {
        let bytes = read_bounded(path, 256 * 1024)?;
        String::from_utf8(bytes).map_err(|err| CoreError::ConfigInvalid {
            message: format!(
                "shell profile '{}' is not valid UTF-8: {err}",
                path.display()
            ),
        })?
    } else {
        String::new()
    };
    let next = upsert_fenced_completions_str(&existing, block)?;
    if next != existing || !path.exists() {
        write_atomic(path, next.as_bytes())?;
    }
    Ok(())
}

fn upsert_fenced_completions_str(existing: &str, block: &str) -> Result<String, CoreError> {
    let lines: Vec<&str> = existing.lines().collect();
    let starts: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| (l.trim_end() == COMPLETIONS_FENCE_START).then_some(i))
        .collect();
    let ends: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| (l.trim_end() == COMPLETIONS_FENCE_END).then_some(i))
        .collect();
    if starts.is_empty() && ends.is_empty() {
        let mut out = existing.to_owned();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(block);
        return Ok(out);
    }
    let (Some(&start_idx), Some(&end_idx)) = (starts.first(), ends.first()) else {
        return Err(CoreError::ConfigInvalid {
            message: String::from("malformed xtoolbox completions fence in shell rc"),
        });
    };
    if starts.len() != 1 || ends.len() != 1 || end_idx < start_idx {
        return Err(CoreError::ConfigInvalid {
            message: String::from("invalid xtoolbox completions fence markers in shell rc"),
        });
    }
    let before = lines.get(..start_idx).unwrap_or(&[]).join("\n");
    let after = lines.get(end_idx + 1..).unwrap_or(&[]).join("\n");
    let mut out = String::new();
    if !before.is_empty() {
        out.push_str(&before);
        out.push('\n');
    }
    out.push_str(block);
    if !after.is_empty() {
        out.push_str(&after);
        out.push('\n');
    }
    Ok(out)
}

fn run_apple_step(
    paths: &ToolboxPaths,
    options: &SetupOptions,
) -> Result<(StepStatus, String), CoreError> {
    let host_arch = options
        .doctor_context
        .as_ref()
        .map_or(std::env::consts::ARCH, |ctx| ctx.arch.as_str());
    let mut config = ToolboxConfig::load(paths)?;
    if let Some(raw_runtime) = &options.ios_runtime {
        let normalized = normalize_ios_runtime_preference(raw_runtime)?;
        config.preferred_ios_runtime_arch = None;
        config.preferred_ios_runtime = Some(normalized);
        config.save(paths)?;
    }
    let runtime_note = if let Some(ver) = &config.preferred_ios_runtime {
        format!("preferred iOS runtime: {ver}")
    } else {
        let rec = recommended_ios_runtime_for_arch(host_arch);
        format!(
            "recommended iOS runtime on {host_arch}: {} (pass --ios-runtime to choose)",
            rec.label
        )
    };
    let records = match list_artifacts(paths) {
        Ok(list) => list,
        Err(err) => {
            return Ok((
                StepStatus::Failed,
                format!("failed reading Apple Artifact Store: {err}"),
            ));
        }
    };
    let blobs_dir = paths.apple_blobs_dir();
    if let Some(xip) = records.iter().find(|rec| {
        rec.kind == AppleArtifactKind::XcodeXip && blobs_dir.join(&rec.sha256).is_file()
    }) {
        let prefix = xip.sha256.get(..12).unwrap_or(&xip.sha256);
        return Ok((
            StepStatus::Completed,
            format!("Xcode.xip present in store ({prefix}; {runtime_note})"),
        ));
    }
    Ok((
        StepStatus::ActionRequired,
        format!(
            "import Xcode.xip via 'xtoolbox apple import <path>' or run Apple onboarding ({runtime_note})"
        ),
    ))
}

#[expect(
    clippy::disallowed_methods,
    reason = "fallback process PATH lookup when SetupOptions omits an explicit DoctorContext"
)]
fn run_apple_login_step(paths: &ToolboxPaths, options: &SetupOptions) -> (StepStatus, String) {
    let env = options
        .keyring_probe_env
        .clone()
        .unwrap_or_else(KeyringProbeEnv::from_process);
    let path = options
        .doctor_context
        .as_ref()
        .map_or_else(|| std::env::var_os("PATH"), |ctx| ctx.path_env.clone());
    let availability = OsKeyring::new(env, path).availability();
    let has_xip = has_ready_xcode_xip(paths);

    if has_xip {
        return (
            StepStatus::Completed,
            String::from("offline Xcode.xip already available; Apple Account login optional"),
        );
    }
    if !availability.available {
        return (
            StepStatus::ActionRequired,
            format!(
                "{}. On headless Linux or WSL2, enable a D-Bus Secret Service or use 'xtoolbox apple import <path>' for offline onboarding",
                availability.reason
            ),
        );
    }
    (
        StepStatus::ActionRequired,
        String::from(
            "run 'xtoolbox apple login' to sign in and download Xcode.xip, or run 'xtoolbox apple import <path>'",
        ),
    )
}

fn has_ready_xcode_xip(paths: &ToolboxPaths) -> bool {
    let Ok(records) = list_artifacts(paths) else {
        return false;
    };
    let blobs_dir = paths.apple_blobs_dir();
    records
        .iter()
        .any(|rec| rec.kind == AppleArtifactKind::XcodeXip && blobs_dir.join(&rec.sha256).is_file())
}

fn run_verify_step(paths: &ToolboxPaths, state: &SetupState) -> (StepStatus, String) {
    let required = [
        SetupStep::Doctor,
        SetupStep::Components,
        SetupStep::Shell,
        SetupStep::Apple,
    ];
    let mut pending = Vec::new();
    for step in required {
        let ok = state
            .steps
            .get(&step)
            .is_some_and(|rec| rec.status == StepStatus::Completed);
        if !ok {
            pending.push(step.as_str());
        }
    }
    if !pending.is_empty() {
        return (
            StepStatus::ActionRequired,
            format!("pending setup steps: {}", pending.join(", ")),
        );
    }

    if !has_shell_snippet(&paths.env_sh_path()) || !has_shell_snippet(&paths.env_fish_path()) {
        return (
            StepStatus::ActionRequired,
            String::from("shell environment snippets missing; run 'xtoolbox setup --redo shell'"),
        );
    }
    let store = ComponentStore::new(paths);
    for component in [ComponentId::Xtool, ComponentId::Swift] {
        match check_active_tool(store, component) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return (
                    StepStatus::ActionRequired,
                    format!(
                        "{} missing; run 'xtoolbox setup --redo components'",
                        component.as_str()
                    ),
                );
            }
            Err(msg) => return (StepStatus::Failed, msg),
        }
    }
    if !has_ready_xcode_xip(paths) {
        return (
            StepStatus::ActionRequired,
            String::from(
                "Xcode.xip missing from Apple Artifact Store; run 'xtoolbox setup --redo apple'",
            ),
        );
    }
    if cfg!(target_os = "linux") && check_xtool_sdk_status(paths).is_some() {
        return (
            StepStatus::ActionRequired,
            String::from("Darwin SDK not installed in xtool; run 'xtoolbox apple install-sdk'"),
        );
    }
    (
        StepStatus::Completed,
        String::from("all setup steps verified"),
    )
}

/// Checks whether a shell environment file exists at `path`.
#[must_use]
pub fn has_shell_snippet(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use tempfile::TempDir;

    use super::*;
    use crate::apple_store::{ImportOptions, import_artifact};
    use crate::paths::EnvSnapshot;
    use crate::store::InstallSentinel;
    use crate::swift::SwiftProvider as _;

    fn make_isolated_setup_options(dir: &TempDir) -> (ToolboxPaths, SetupOptions) {
        let home = dir.path().join("fake-home");
        fs::create_dir_all(&home).unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().join("toolbox-home")),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let doctor_ctx = DoctorContext {
            paths: paths.clone(),
            user_home: Some(home),
            path_env: Some(OsString::new()),
            fuse_device_path: dir.path().join("no-fuse"),
            usbmuxd_socket_paths: Vec::new(),
            disk_space_floor_bytes: 1_024,
            manifest_pubkey: PRODUCTION_MINISIGN_PUBKEY.to_owned(),
            allow_loopback_http: false,
            os: String::from("linux"),
            arch: String::from("x86_64"),
            macos_host: None,
        };
        let keyring_env = KeyringProbeEnv {
            os: String::from("linux"),
            dbus_session_bus_address: None,
            xdg_runtime_dir: None,
        };
        let options = SetupOptions {
            redo: None,
            from_installer: true,
            engine: None,
            ios_runtime: None,
            doctor_context: Some(doctor_ctx),
            keyring_probe_env: Some(keyring_env),
            effective_uid: Some(1_000),
            ..SetupOptions::default()
        };
        (paths, options)
    }

    fn stage_active_component(paths: &ToolboxPaths, component: ComponentId, version: &str) {
        let store = ComponentStore::new(paths);
        let lock = store.acquire_lock(component).unwrap();
        let staging = paths
            .component_staging_dir(component, version, 1, 1)
            .unwrap();
        ensure_dir(&staging).unwrap();
        let bin_path = match component {
            ComponentId::Swift => staging.join("bin/swiftly"),
            ComponentId::Xdev => staging.join("bin/xdev"),
            ComponentId::Xsim => staging.join("bin/xsim"),
            ComponentId::Xtool | ComponentId::Xtoolbox => staging.join("xtool.AppImage"),
        };
        write_atomic(&bin_path, b"#!/bin/sh\nexit 0\n").unwrap();
        set_exec(&bin_path);
        if component == ComponentId::Swift {
            let swift_bin = IsolatedSwiftlyProvider.swift_binary_path(paths);
            write_atomic(&swift_bin, b"#!/bin/sh\nexit 0\n").unwrap();
            set_exec(&swift_bin);
        }
        let sentinel = InstallSentinel {
            version: version.to_owned(),
            sha256: "a".repeat(64),
            bytes: 16,
            source_url: String::from("https://example.invalid/tool"),
            installed_at_unix: 100,
            trust: crate::store::InstallTrust::ManifestVerified,
        };
        store
            .commit_staged_dir(&lock, component, &staging, &sentinel)
            .unwrap();
        store.activate(&lock, component, version, 2, false).unwrap();
    }

    fn set_exec(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = path;
    }

    fn build_xip_bytes() -> Vec<u8> {
        let toc = b"<xar><toc><version>16.2</version></toc></xar>";
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(toc).unwrap();
        let comp = enc.finish().unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(b"xar!");
        out.extend_from_slice(&28u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(comp.len() as u64).to_be_bytes());
        out.extend_from_slice(&(toc.len() as u64).to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&comp);
        out.extend_from_slice(b"payload");
        out
    }

    #[test]
    fn components_require_a_matching_channel_on_resume() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let (paths, mut options) = make_isolated_setup_options(&dir);
        let ctx = options.doctor_context.as_mut().ok_or("missing context")?;
        ctx.manifest_pubkey = crate::manifest::tests::write_signed_cache(&paths)?;
        stage_active_component(&paths, ComponentId::Xtool, "1.22.2");
        stage_active_component(&paths, ComponentId::Swift, "6.4.0");
        let mut config = ToolboxConfig {
            channel: Some(Channel::Stable),
            ..ToolboxConfig::default()
        };
        config.save(&paths)?;
        let initial = run_setup(&paths, &options, |_| {})?;
        let step = SetupStep::Components;
        assert_eq!(
            initial.state.steps.get(&step).map(|record| record.status),
            Some(StepStatus::Completed)
        );
        config.channel = Some(Channel::Nightly);
        config.save(&paths)?;
        let resumed = run_setup(&paths, &options, |_| {})?;
        let record = resumed.state.steps.get(&step).ok_or("missing step")?;
        assert_eq!(record.status, StepStatus::ActionRequired);
        assert!(record.detail.contains("stable"));
        assert!(record.detail.contains("nightly"));
        assert!(record.detail.contains("xtoolbox update --check"));
        assert!(!resumed.ready);
        Ok(())
    }

    #[test]
    fn components_fail_on_tampered_or_incomplete_cache() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let (paths, mut options) = make_isolated_setup_options(&dir);
        let ctx = options.doctor_context.as_mut().ok_or("missing context")?;
        ctx.manifest_pubkey = crate::manifest::tests::write_signed_cache(&paths)?;
        fs::write(paths.manifest_cache_path(), b"tampered")?;
        assert_eq!(
            run_components_step(&paths, &options, &mut |_| {}).0,
            StepStatus::Failed
        );
        fs::remove_file(paths.manifest_sig_cache_path())?;
        assert_eq!(
            run_components_step(&paths, &options, &mut |_| {}).0,
            StepStatus::Failed
        );
        Ok(())
    }

    #[test]
    fn setup_is_resumable_idempotent_and_supports_redo() {
        let dir = TempDir::new().unwrap();
        let (paths, options) = make_isolated_setup_options(&dir);

        let first = run_setup(&paths, &options, |_| {}).unwrap();
        assert!(first.ok);
        assert!(!first.ready);
        assert!(first.from_installer);
        assert!(has_shell_snippet(&paths.env_sh_path()));
        assert!(has_shell_snippet(&paths.env_fish_path()));
        assert_eq!(
            first.state.steps[&SetupStep::Doctor].status,
            StepStatus::Completed
        );
        assert_eq!(
            first.state.steps[&SetupStep::Components].status,
            StepStatus::ActionRequired
        );

        let second = run_setup(&paths, &options, |_| {}).unwrap();
        assert!(second.events.iter().any(|ev| {
            matches!(
                ev,
                SetupEvent::StepSkipped {
                    step: SetupStep::Doctor,
                    ..
                }
            )
        }));
        assert!(second.events.iter().any(|ev| {
            matches!(
                ev,
                SetupEvent::StepSkipped {
                    step: SetupStep::Shell,
                    ..
                }
            )
        }));

        let redo_opts = SetupOptions {
            redo: Some(SetupStep::Shell),
            from_installer: false,
            ..options
        };
        let third = run_setup(&paths, &redo_opts, |_| {}).unwrap();
        assert!(third.from_installer);
        assert!(third.events.iter().any(|ev| {
            matches!(
                ev,
                SetupEvent::StepCompleted {
                    step: SetupStep::Shell,
                    ..
                }
            )
        }));
    }

    fn make_setup_with_xcode(dir: &TempDir) -> (ToolboxPaths, SetupOptions) {
        let (paths, options) = make_isolated_setup_options(dir);
        stage_active_component(&paths, ComponentId::Xtool, "1.22.2");
        stage_active_component(&paths, ComponentId::Swift, "6.4.0");

        let xip = dir.path().join("Xcode_16.2.xip");
        fs::write(&xip, build_xip_bytes()).unwrap();
        import_artifact(
            &paths,
            &xip,
            &ImportOptions {
                disk_space_floor_bytes: 1_024,
                ..ImportOptions::default()
            },
        )
        .unwrap();

        (paths, options)
    }

    fn write_xtool_sdk_status(paths: &ToolboxPaths, status: &str) {
        let xtool = ComponentStore::new(paths)
            .active_executable_path(ComponentId::Xtool, &IsolatedSwiftlyProvider)
            .unwrap()
            .unwrap();
        write_atomic(
            &xtool,
            format!("#!/bin/sh\nif test \"$1:$2\" = sdk:status; then echo '{status}'; fi\n")
                .as_bytes(),
        )
        .unwrap();
        set_exec(&xtool);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn setup_is_not_ready_when_xcode_exists_without_an_installed_sdk() {
        let dir = TempDir::new().unwrap();
        let (paths, options) = make_setup_with_xcode(&dir);
        write_xtool_sdk_status(&paths, "Darwin SDK is not installed");

        let report = run_setup(&paths, &options, |_| {}).unwrap();
        assert!(report.ok);
        assert!(!report.ready);
        assert_eq!(
            report.state.steps[&SetupStep::Apple].status,
            StepStatus::Completed
        );
        let verify = &report.state.steps[&SetupStep::Verify];
        assert_eq!(verify.status, StepStatus::ActionRequired);
        assert_eq!(
            verify.detail,
            "Darwin SDK not installed in xtool; run 'xtoolbox apple install-sdk'"
        );
    }

    #[test]
    fn setup_completes_all_steps_once_components_and_xcode_xip_exist() {
        let dir = TempDir::new().unwrap();
        let (paths, mut options) = make_setup_with_xcode(&dir);
        write_xtool_sdk_status(&paths, "Darwin SDK is installed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let mock_bin = dir.path().join("mock-bin");
            ensure_dir(&mock_bin).unwrap();
            let podman = mock_bin.join("podman");
            fs::write(&podman, "#!/bin/sh\necho 'podman 5.0'\n").unwrap();
            fs::set_permissions(&podman, fs::Permissions::from_mode(0o755)).unwrap();
            if let Some(ctx) = &mut options.doctor_context {
                ctx.path_env = Some(mock_bin.into_os_string());
            }
        }

        let report = run_setup(&paths, &options, |_| {}).unwrap();
        assert!(report.ok);
        assert!(report.ready);
        for step in ALL_SETUP_STEPS {
            assert_eq!(report.state.steps[&step].status, StepStatus::Completed);
        }

        let redo = run_setup(
            &paths,
            &SetupOptions {
                redo: Some(SetupStep::Shell),
                ..options
            },
            |_| {},
        )
        .unwrap();
        assert!(redo.ready);
        assert!(redo.events.iter().any(|ev| {
            matches!(
                ev,
                SetupEvent::StepCompleted {
                    step: SetupStep::Verify,
                    ..
                }
            )
        }));
    }

    #[test]
    fn setup_surfaces_headless_and_fuse_hints_without_claiming_every_check_passed() {
        let dir = TempDir::new().unwrap();
        let (paths, options) = make_isolated_setup_options(&dir);
        let report = run_setup(&paths, &options, |_| {}).unwrap();
        let doctor = &report.state.steps[&SetupStep::Doctor].detail;
        assert!(doctor.contains("APPIMAGE_EXTRACT_AND_RUN=1"));
        assert!(!doctor.contains("all host checks passed"));
        let login = &report.state.steps[&SetupStep::AppleLogin].detail;
        assert!(login.contains("WSL2"));
        assert!(login.contains("apple import"));
        assert!(
            report.state.steps[&SetupStep::ContainerEngine]
                .detail
                .contains("Docker Desktop")
        );
        assert!(
            report.state.steps[&SetupStep::Shell]
                .detail
                .contains("new terminal")
        );
    }

    #[test]
    fn setup_persists_container_engine_and_prompts_when_missing() {
        let dir = TempDir::new().unwrap();
        let (paths, options) = make_isolated_setup_options(&dir);

        let missing = run_setup(&paths, &options, |_| {}).unwrap();
        assert!(missing.ok);
        assert_eq!(
            missing.state.steps[&SetupStep::ContainerEngine].status,
            StepStatus::ActionRequired
        );

        let persist = run_setup(
            &paths,
            &SetupOptions {
                engine: Some(ContainerEngine::Docker),
                ..options
            },
            |_| {},
        )
        .unwrap();
        assert!(persist.ok);
        assert_eq!(
            persist.state.steps[&SetupStep::ContainerEngine].status,
            StepStatus::Completed
        );
        assert_eq!(
            ToolboxConfig::load(&paths).unwrap().container_engine,
            Some(ContainerEngine::Docker)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn setup_notes_missing_usbmuxd_even_when_podman_is_installed() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().unwrap();
        let (paths, mut options) = make_isolated_setup_options(&dir);
        let mock_bin = dir.path().join("mock-bin");
        ensure_dir(&mock_bin).unwrap();
        let podman = mock_bin.join("podman");
        fs::write(&podman, "#!/bin/sh\necho 'podman 5.0'\n").unwrap();
        fs::set_permissions(&podman, fs::Permissions::from_mode(0o755)).unwrap();
        if let Some(ctx) = &mut options.doctor_context {
            ctx.path_env = Some(mock_bin.into_os_string());
            ctx.usbmuxd_socket_paths = vec![dir.path().join("no-usbmuxd.sock")];
        }

        let report = run_setup(&paths, &options, |_| {}).unwrap();
        let engine_step = &report.state.steps[&SetupStep::ContainerEngine];
        assert_eq!(engine_step.status, StepStatus::Completed);
        if detect_host_distro() != crate::xsim::DistroFamily::Unknown {
            assert!(engine_step.detail.contains("usbmuxd missing"));
            assert!(!engine_step.detail.contains("libimobiledevice-utils"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn setup_fails_on_corrupt_active_json_and_non_executable_tool() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().unwrap();
        let (paths, options) = make_isolated_setup_options(&dir);
        stage_active_component(&paths, ComponentId::Xtool, "1.22.2");
        stage_active_component(&paths, ComponentId::Swift, "6.4.0");
        let xtool_bin = ComponentStore::new(&paths)
            .active_executable_path(ComponentId::Xtool, &IsolatedSwiftlyProvider)
            .unwrap()
            .unwrap();
        fs::set_permissions(&xtool_bin, fs::Permissions::from_mode(0o644)).unwrap();

        let non_exec = run_setup(&paths, &options, |_| {}).unwrap();
        assert!(!non_exec.ok);
        assert!(!non_exec.ready);
        assert_eq!(
            non_exec.state.steps[&SetupStep::Components].status,
            StepStatus::Failed
        );

        write_atomic(
            &paths.component_active_path(ComponentId::Xtool),
            b"{corrupt",
        )
        .unwrap();
        let corrupt = run_setup(&paths, &options, |_| {}).unwrap();
        assert!(!corrupt.ok);
        assert_eq!(
            corrupt.state.steps[&SetupStep::Components].status,
            StepStatus::Failed
        );
    }

    #[test]
    fn setup_recommends_ios_26_5_on_x86_64_and_27_on_arm64() {
        let dir_x86 = TempDir::new().unwrap();
        let (paths_x86, mut opts_x86) = make_isolated_setup_options(&dir_x86);
        if let Some(ctx) = &mut opts_x86.doctor_context {
            ctx.arch = String::from("x86_64");
        }
        let report_x86 = run_setup(&paths_x86, &opts_x86, |_| {}).unwrap();
        assert!(
            report_x86.state.steps[&SetupStep::Apple]
                .detail
                .contains("recommended iOS runtime on x86_64: iOS 26.5")
        );

        let dir_arm = TempDir::new().unwrap();
        let (paths_arm, mut opts_arm) = make_isolated_setup_options(&dir_arm);
        if let Some(ctx) = &mut opts_arm.doctor_context {
            ctx.arch = String::from("aarch64");
        }
        let report_arm = run_setup(&paths_arm, &opts_arm, |_| {}).unwrap();
        assert!(
            report_arm.state.steps[&SetupStep::Apple]
                .detail
                .contains("recommended iOS runtime on aarch64: iOS 27.x")
        );
    }

    #[test]
    fn setup_persists_ios_runtime_preference_and_rejects_invalid() {
        let dir = TempDir::new().unwrap();
        let (paths, options) = make_isolated_setup_options(&dir);

        let initial = run_setup(&paths, &options, |_| {}).unwrap();
        assert!(initial.ok);

        let persisted = run_setup(
            &paths,
            &SetupOptions {
                ios_runtime: Some(String::from("27.x")),
                ..options.clone()
            },
            |_| {},
        )
        .unwrap();
        assert!(persisted.ok);
        assert!(
            persisted.state.steps[&SetupStep::Apple]
                .detail
                .contains("preferred iOS runtime: 27.0")
        );
        assert_eq!(
            ToolboxConfig::load(&paths)
                .unwrap()
                .preferred_ios_runtime
                .as_deref(),
            Some("27.0")
        );

        let err = run_setup(
            &paths,
            &SetupOptions {
                ios_runtime: Some(String::from("../bad")),
                ..options
            },
            |_| {},
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::InvalidVersion { .. }));
    }

    #[test]
    fn setup_and_dry_run_refuse_root_euid_without_touching_disk() {
        let dir = TempDir::new().unwrap();
        let (paths, mut options) = make_isolated_setup_options(&dir);
        options.effective_uid = Some(0);

        let err = run_setup(&paths, &options, |_| {}).unwrap_err();
        assert!(matches!(
            err,
            CoreError::SetupStepFailed {
                step: "root_guard",
                ..
            }
        ));
        assert!(!paths.setup_state_path().exists());
        assert!(!paths.env_sh_path().exists());

        let dry_err = plan_setup_dry_run(
            &paths,
            &SetupDryRunOptions {
                effective_uid: Some(0),
                ..SetupDryRunOptions::default()
            },
        )
        .unwrap_err();
        assert!(matches!(
            dry_err,
            CoreError::SetupStepFailed {
                step: "root_guard",
                ..
            }
        ));
    }

    #[cfg(test)]
    fn make_macos_ctx_fixture(
        dir: &TempDir,
        macos_version: &str,
        with_installed_xcode: bool,
    ) -> (ToolboxPaths, DoctorContext) {
        use crate::apple_compat::{InstalledRuntimeSummary, InstalledXcodeSummary};

        let (paths, options) = make_isolated_setup_options(dir);
        let mut ctx = options.doctor_context.unwrap();
        ctx.os = String::from("macos");
        ctx.arch = String::from("aarch64");
        let (xcodes, runtimes, clt_only) = if with_installed_xcode {
            (
                vec![InstalledXcodeSummary {
                    path: PathBuf::from("/Applications/Xcode-26.6.app"),
                    version: String::from("26.6"),
                    build: String::from("17F113"),
                    min_macos: String::from("26.2"),
                    bundled_ios_sdk: String::from("26.5"),
                    active: true,
                }],
                vec![InstalledRuntimeSummary {
                    platform: String::from("iOS"),
                    version: String::from("26.5"),
                    build: String::from("23F77"),
                    ready: true,
                }],
                false,
            )
        } else {
            (Vec::new(), Vec::new(), true)
        };
        ctx.macos_host = Some(MacHostSnapshot {
            macos_version: Some(macos_version.to_owned()),
            macos_build: Some(String::from("25E210")),
            product_name: Some(String::from("macOS")),
            physical_arch: String::from("arm64"),
            process_arch: String::from("aarch64"),
            running_under_rosetta: false,
            active_developer_dir: None,
            command_line_tools_only: clt_only,
            installed_xcodes: xcodes,
            installed_runtimes: runtimes,
            available_disk_bytes: Some(80 * 1024 * 1024 * 1024),
            probe_notes: Vec::new(),
        });
        (paths, ctx)
    }

    #[test]
    fn plan_setup_dry_run_macos_fresh_reused_and_incompatible_stays_read_only() {
        let dir = TempDir::new().unwrap();
        let (paths, fresh_ctx) = make_macos_ctx_fixture(&dir, "26.4", false);
        let fresh = plan_setup_dry_run(
            &paths,
            &SetupDryRunOptions {
                ios_runtime: Some(String::from("26.5")),
                doctor_context: Some(fresh_ctx),
                effective_uid: Some(1_000),
                ..SetupDryRunOptions::default()
            },
        )
        .unwrap();
        assert!(fresh.ok);
        assert!(fresh.dry_run);
        assert_eq!(
            fresh.macos_plan.as_ref().unwrap().selected_xcode_version,
            "26.6"
        );
        assert!(!paths.data_dir().exists());

        let (_, reused_ctx) = make_macos_ctx_fixture(&dir, "26.4", true);
        let reused = plan_setup_dry_run(
            &paths,
            &SetupDryRunOptions {
                doctor_context: Some(reused_ctx),
                effective_uid: Some(1_000),
                ..SetupDryRunOptions::default()
            },
        )
        .unwrap();
        assert!(reused.ok);
        assert!(!reused.macos_plan.as_ref().unwrap().need_apple_auth);

        let (_, old_ctx) = make_macos_ctx_fixture(&dir, "14.5", false);
        let old = plan_setup_dry_run(
            &paths,
            &SetupDryRunOptions {
                doctor_context: Some(old_ctx),
                effective_uid: Some(1_000),
                ..SetupDryRunOptions::default()
            },
        )
        .unwrap();
        assert!(!old.ok);
        assert_eq!(
            old.macos_error.unwrap().code,
            CompatErrorCode::HostMacosTooOld
        );
    }

    #[test]
    fn plan_setup_dry_run_linux_stays_read_only() {
        let dir = TempDir::new().unwrap();
        let (paths, options) = make_isolated_setup_options(&dir);
        let report = plan_setup_dry_run(
            &paths,
            &SetupDryRunOptions {
                ios_runtime: Some(String::from("26.5")),
                engine: Some(ContainerEngine::Podman),
                doctor_context: options.doctor_context,
                effective_uid: Some(1_000),
                ..SetupDryRunOptions::default()
            },
        )
        .unwrap();
        assert!(report.ok);
        assert!(report.dry_run);
        assert_eq!(report.os, "linux");
        assert!(report.planned_steps.iter().any(|s| s.contains("podman")));
        assert!(!paths.config_dir().exists());
        assert!(!paths.state_dir().exists());
    }

    #[test]
    fn setup_blocks_live_run_on_macos_without_touching_disk() {
        assert!(matches!(
            reject_if_macos_live_setup(Some("macos")),
            Err(CoreError::SetupStepFailed {
                step: "macos_guard",
                ..
            })
        ));
        assert!(reject_if_macos_live_setup(Some("linux")).is_ok());

        let dir = TempDir::new().unwrap();
        let (paths, macos_ctx) = make_macos_ctx_fixture(&dir, "26.4", false);
        let mut events = Vec::new();
        let err = run_setup(
            &paths,
            &SetupOptions {
                from_installer: true,
                doctor_context: Some(macos_ctx.clone()),
                effective_uid: Some(1_000),
                ..SetupOptions::default()
            },
            |event| events.push(event.clone()),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            CoreError::SetupStepFailed {
                step: "macos_guard",
                ..
            }
        ));
        assert_eq!(events, [] as [SetupEvent; 0]);
        assert!(!paths.setup_state_path().exists());
        assert!(!paths.env_sh_path().exists());
        assert!(!paths.config_file_path().exists());

        let dry = plan_setup_dry_run(
            &paths,
            &SetupDryRunOptions {
                doctor_context: Some(macos_ctx),
                effective_uid: Some(1_000),
                ..SetupDryRunOptions::default()
            },
        )
        .unwrap();
        assert!(dry.ok);
        assert!(dry.dry_run);
        assert!(!paths.data_dir().exists());
    }

    #[cfg(unix)]
    #[test]
    fn setup_shell_step_wires_bashrc_zshrc_and_fish_with_path_and_completions() {
        let dir = TempDir::new().unwrap();
        let (paths, mut options) = make_isolated_setup_options(&dir);
        let fake_home = dir.path().join("userhome");
        fs::create_dir_all(&fake_home).unwrap();
        options.user_home = Some(fake_home.clone());

        let (status, _) = run_shell_step(&paths, &options).unwrap();
        assert_eq!(status, StepStatus::Completed);

        let bashrc = fs::read_to_string(fake_home.join(".bashrc")).unwrap();
        assert!(bashrc.contains("# >>> xtoolbox env >>>"));
        assert!(bashrc.contains("# >>> xtoolbox completions >>>"));
        assert!(bashrc.contains("completions/xtoolbox"));

        let zshrc = fs::read_to_string(fake_home.join(".zshrc")).unwrap();
        assert!(zshrc.contains("# >>> xtoolbox env >>>"));
        assert!(zshrc.contains("fpath=(") && zshrc.contains("autoload -Uz compinit"));

        let fish_rc = fs::read_to_string(fake_home.join(".config/fish/config.fish")).unwrap();
        assert!(fish_rc.contains("# >>> xtoolbox env >>>"));
        assert!(fish_rc.contains("fish_complete_path") && fish_rc.contains("xtoolbox.fish"));

        // Running again must remain idempotent without duplicating fences.
        let _ = run_shell_step(&paths, &options).unwrap();
        let zshrc_twice = fs::read_to_string(fake_home.join(".zshrc")).unwrap();
        assert_eq!(zshrc_twice.matches(COMPLETIONS_FENCE_START).count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn setup_install_and_pull_invokes_xsim_setup_pull_via_cli() {
        let dir = TempDir::new().unwrap();
        let (paths, mut options) = make_isolated_setup_options(&dir);
        stage_active_component(&paths, ComponentId::Xtool, "1.22.2");
        stage_active_component(&paths, ComponentId::Swift, "6.4.0");
        stage_active_component(&paths, ComponentId::Xdev, "0.1.0");
        stage_active_component(&paths, ComponentId::Xsim, "0.1.0");
        let xsim_bin = ComponentStore::new(&paths)
            .active_executable_path(ComponentId::Xsim, &IsolatedSwiftlyProvider)
            .unwrap()
            .unwrap();
        let pull_log = dir.path().join("xsim-pull.log");
        write_atomic(
            &xsim_bin,
            format!(
                "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$*\" \"$XSIM_RUNTIMES_DIR\" \"$XSIM_ENGINE\" > '{}'\necho 'pulling pinned runtime image'\n",
                pull_log.display()
            )
            .as_bytes(),
        )
        .unwrap();
        set_exec(&xsim_bin);
        options.install_mode = SetupInstallMode::InstallAndPull;
        options.engine = Some(ContainerEngine::Docker);
        let mut progress = Vec::new();
        let (status, detail) =
            run_components_step(&paths, &options, &mut |event| progress.push(event.clone()));
        assert!(progress.iter().any(|event| matches!(event, SetupEvent::Progress { detail } if detail.contains("xsim setup --pull"))));
        assert_eq!(status, StepStatus::Completed, "{detail}");
        let log = fs::read_to_string(&pull_log).unwrap();
        assert!(log.contains("setup --pull"));
        assert!(log.contains("|docker"));
        assert!(log.contains(&paths.runtimes_dir().display().to_string()));
    }
}
