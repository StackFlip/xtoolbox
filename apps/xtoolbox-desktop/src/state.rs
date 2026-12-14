//! Pure headless desktop view-model covering the 4 Toolbox tabs (`Tools`,
//! `Onboarding`, `AppleStore`, and `Simulators`), snapshot ingestion, action
//! planning, and bounded toast notifications.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use xtoolbox_core::CoreError;
use xtoolbox_core::apple_store::AppleArtifactRecord;
use xtoolbox_core::dev_onboarding::DeviceWorkflowReport;
use xtoolbox_core::doctor::DoctorCheck;
use xtoolbox_core::runner::SimDeviceSummary;
use xtoolbox_core::xsim::PreparedRuntimeInfo;

use crate::client::{
    AppleStatusPayload, ComponentEntryPayload, DaemonSnapshot, PolicyKitPlanPayload,
    PoolStatusPayload, ValidatedPkexecCommand, build_pkexec_command,
};

/// Maximum toast messages kept in [`DesktopState::toasts`].
pub const TOASTS_MAX: usize = 16;

/// Active navigation tab in the JetBrains-Toolbox-style desktop client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopTab {
    /// Component versions, updates, pins, and offline rollback status.
    #[default]
    Tools,
    /// `PolicyKit` 1-click container engine setup and `doctor` diagnostics.
    Onboarding,
    /// Content-addressed Apple Artifact Store inventory, disk usage, and refs.
    AppleStore,
    /// Prepared iOS runtimes, simulator devices, and Stage G pool controls.
    Simulators,
}

impl DesktopTab {
    /// Ordered tab list displayed in the navigation bar.
    pub const ALL: [Self; 4] = [
        Self::Tools,
        Self::Onboarding,
        Self::AppleStore,
        Self::Simulators,
    ];

    /// Human-readable tab label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Tools => "Tools",
            Self::Onboarding => "Onboarding",
            Self::AppleStore => "Apple Store",
            Self::Simulators => "Simulators",
        }
    }
}

/// Severity level for a UI notification banner/toast.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToastLevel {
    /// Informational message.
    Info,
    /// Action succeeded.
    Success,
    /// Action failed or daemon unreachable.
    Error,
}

/// Bounded notification message surfaced at the bottom of the window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToastMessage {
    /// Severity badge.
    pub level: ToastLevel,
    /// Concise single-line message.
    pub message: String,
}

/// Summary row for one artifact in the `AppleStore` tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleArtifactRow {
    /// Full lowercase hex SHA-256 digest.
    pub sha256: String,
    /// Short 12-character hex prefix for display.
    pub short_hash: String,
    /// Artifact kind (`xcode_xip` or `simulator_runtime_dmg`).
    pub kind: String,
    /// Extracted version hint, if any.
    pub version: Option<String>,
    /// Original filename recorded at import/download time.
    pub original_filename: String,
    /// Exact artifact byte count.
    pub bytes: u64,
    /// Active reference tags preventing deletion.
    pub references: Vec<String>,
    /// `true` when at least one reference protects the blob from removal.
    pub protected: bool,
}

impl AppleArtifactRow {
    fn from_record(record: &AppleArtifactRecord) -> Self {
        let short_hash: String = record.sha256.chars().take(12).collect();
        Self {
            sha256: record.sha256.clone(),
            short_hash,
            kind: record.kind.as_str().to_owned(),
            version: record.version.clone(),
            original_filename: record.original_filename.clone(),
            bytes: record.bytes,
            references: record.references.clone(),
            protected: !record.references.is_empty(),
        }
    }
}

/// Machine-readable report emitted by `xtoolbox-desktop --dry-run --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopProbeReport {
    /// Target UNIX socket path (`STATE/rpc.sock`).
    pub socket_path: PathBuf,
    /// Whether the live RPC daemon responded cleanly during dry-run probe.
    pub connected: bool,
    /// Active tab identifier.
    pub active_tab: DesktopTab,
    /// Toolbox version reported by daemon, if connected.
    pub toolbox_version: Option<String>,
    /// Effective release channel reported by daemon, if connected.
    pub channel: Option<String>,
    /// Active container engine preference, if configured.
    pub container_engine: Option<String>,
    /// Number of managed components loaded.
    pub component_count: usize,
    /// Number of Apple Artifacts loaded.
    pub apple_artifact_count: usize,
    /// Total bytes across stored Apple Artifacts.
    pub apple_total_bytes: u64,
    /// Number of simulator devices loaded.
    pub sim_device_count: usize,
    /// Validated 1-click `PolicyKit` command preview, if supported and valid.
    pub pkexec_preview: Option<String>,
    /// Recent toast messages captured during probe.
    pub toasts: Vec<ToastMessage>,
}

/// A destructive action awaiting a decision. Keep the exact target alongside the label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmAction {
    DeleteSimulator { udid: String, name: String },
    EraseSimulator { udid: String, name: String },
    RemoveAppleArtifact { sha256: String, label: String },
    RollbackComponent { component: String, target: String },
}

impl ConfirmAction {
    /// Identifies the affected resource before the user commits the change.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::DeleteSimulator { udid, name } => {
                format!("Delete {name} ({udid}) and all its data?")
            }
            Self::EraseSimulator { udid, name } => {
                format!("Erase all content and settings on {name} ({udid})?")
            }
            Self::RemoveAppleArtifact { label, .. } => {
                format!("Remove {label} from the Apple Artifact Store?")
            }
            Self::RollbackComponent { component, target } => {
                format!("Roll back {component} to {target}?")
            }
        }
    }
}

/// Display binary units rounded to the nearest tenth, including at the u64 limit.
#[must_use]
pub fn format_bytes_human(bytes: u64) -> String {
    let (unit, suffix) = match bytes {
        0..1024 => return format!("{bytes} B"),
        1024..1_048_576 => (1_u128 << 10, "KiB"),
        1_048_576..1_073_741_824 => (1_u128 << 20, "MiB"),
        _ => (1_u128 << 30, "GiB"),
    };
    let tenths = (u128::from(bytes) * 10 + unit / 2) / unit;
    format!("{}.{} {suffix}", tenths / 10, tenths % 10)
}

/// Headless view-model holding state for all 4 `xtoolbox-desktop` tabs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopState {
    /// Currently selected UI tab.
    pub active_tab: DesktopTab,
    /// Target `STATE/rpc.sock` UNIX socket path.
    pub socket_path: PathBuf,
    /// `true` after a successful RPC snapshot fetch.
    pub connected: bool,
    /// Active `xtoolbox` version from `status`.
    pub toolbox_version: Option<String>,
    /// Effective release channel from `status`.
    pub channel: Option<String>,
    /// Configured container engine from `status`.
    pub container_engine: Option<String>,
    /// Managed component inventory for the `Tools` tab.
    pub components: Vec<ComponentEntryPayload>,
    /// Overall `doctor` pass status.
    pub doctor_ok: Option<bool>,
    /// Individual `doctor` check entries for the `Onboarding` tab.
    pub doctor_checks: Vec<DoctorCheck>,
    /// Raw `PolicyKit` engine onboarding plan.
    pub policykit_plan: Option<PolicyKitPlanPayload>,
    /// Verified non-shell `pkexec` command when validated cleanly.
    pub validated_pkexec: Option<ValidatedPkexecCommand>,
    /// Validation or platform error explaining why 1-click `pkexec` is unavailable.
    pub pkexec_error: Option<String>,
    /// Keyring capability flags without account details.
    pub apple_status: Option<AppleStatusPayload>,
    /// USB setup checks and next steps.
    pub usb_readiness: Option<DeviceWorkflowReport>,
    /// Last component update check.
    pub update_summary: Option<String>,
    /// Uncommitted decision for this tab.
    pub pending_confirm: Option<ConfirmAction>,
    /// Label for the in-flight daemon request.
    pub active_operation: Option<String>,
    /// Apple Artifact Store summary rows for the `AppleStore` tab.
    pub apple_artifacts: Vec<AppleArtifactRow>,
    /// Checked sum of bytes across all Apple Artifacts.
    pub apple_total_bytes: u64,
    /// Count of Apple Artifacts protected by one or more references.
    pub apple_protected_count: usize,
    /// Prepared iOS runtimes under `DATA/runtimes`.
    pub prepared_runtimes: Vec<PreparedRuntimeInfo>,
    /// Simulator devices from `sim.devices`.
    pub sim_devices: Vec<SimDeviceSummary>,
    /// Stage G pool status from `sim.pool.status`.
    pub pool_status: Option<PoolStatusPayload>,
    /// Optional non-fatal notice when `xsim` or pool data is unavailable.
    pub sim_notice: Option<String>,
    /// Bounded queue of UI notification toasts.
    pub toasts: Vec<ToastMessage>,
}

impl DesktopState {
    /// Creates an initial disconnected [`DesktopState`] targeting `socket_path`.
    #[must_use]
    pub const fn new(socket_path: PathBuf) -> Self {
        Self {
            active_tab: DesktopTab::Tools,
            socket_path,
            connected: false,
            toolbox_version: None,
            channel: None,
            container_engine: None,
            components: Vec::new(),
            doctor_ok: None,
            doctor_checks: Vec::new(),
            policykit_plan: None,
            validated_pkexec: None,
            pkexec_error: None,
            apple_status: None,
            usb_readiness: None,
            update_summary: None,
            pending_confirm: None,
            active_operation: None,
            apple_artifacts: Vec::new(),
            apple_total_bytes: 0,
            apple_protected_count: 0,
            prepared_runtimes: Vec::new(),
            sim_devices: Vec::new(),
            pool_status: None,
            sim_notice: None,
            toasts: Vec::new(),
        }
    }

    /// Switches the active tab.
    pub fn select_tab(&mut self, tab: DesktopTab) {
        self.cancel_confirm();
        self.active_tab = tab;
    }

    /// Stage a decision without submitting an RPC.
    pub fn request_confirm(&mut self, action: ConfirmAction) {
        self.pending_confirm = Some(action);
    }

    /// Discard the staged action.
    pub fn cancel_confirm(&mut self) {
        self.pending_confirm = None;
    }

    /// Consume a decision once, even on repeated clicks.
    pub fn take_confirm(&mut self) -> Option<ConfirmAction> {
        self.pending_confirm.take()
    }

    /// Set or clear the status pill.
    pub fn set_active_operation(&mut self, operation: Option<String>) {
        self.active_operation = operation;
    }

    /// Let the daemon pick a runtime if none is prepared locally.
    #[must_use]
    pub fn default_create_runtime(&self) -> Option<String> {
        self.prepared_runtimes
            .first()
            .map(|runtime| runtime.id.clone())
    }

    /// Ingests a full [`DaemonSnapshot`] fetched over `STATE/rpc.sock`.
    pub fn ingest_snapshot(&mut self, snapshot: &DaemonSnapshot) {
        self.cancel_confirm();
        self.connected = true;
        self.apple_status.clone_from(&snapshot.apple_status);
        self.usb_readiness.clone_from(&snapshot.usb_readiness);
        self.toolbox_version = Some(snapshot.status.version.clone());
        self.channel = Some(snapshot.status.channel.clone());
        self.container_engine
            .clone_from(&snapshot.status.container_engine);
        self.components.clone_from(&snapshot.components.components);
        self.doctor_ok = Some(snapshot.doctor.ok);
        self.doctor_checks.clone_from(&snapshot.doctor.checks);
        self.ingest_policykit(&snapshot.policykit_plan);
        self.ingest_apple_artifacts(&snapshot.apple_artifacts);
        self.prepared_runtimes
            .clone_from(&snapshot.prepared_runtimes);
        self.sim_devices.clone_from(&snapshot.sim_devices);
        self.pool_status.clone_from(&snapshot.pool_status);
        self.sim_notice.clone_from(&snapshot.sim_notice);
    }

    fn ingest_policykit(&mut self, plan: &PolicyKitPlanPayload) {
        self.policykit_plan = Some(plan.clone());
        if !plan.supported {
            self.validated_pkexec = None;
            self.pkexec_error = Some(format!(
                "automated pkexec onboarding is unavailable for '{}'",
                plan.distro_family
            ));
            return;
        }
        match build_pkexec_command(plan) {
            Ok(cmd) => {
                self.validated_pkexec = Some(cmd);
                self.pkexec_error = None;
            }
            Err(err) => {
                self.validated_pkexec = None;
                self.pkexec_error = Some(err.to_string());
            }
        }
    }

    fn ingest_apple_artifacts(&mut self, records: &[AppleArtifactRecord]) {
        let mut total_bytes = 0_u64;
        let mut protected = 0_usize;
        let mut rows = Vec::with_capacity(records.len());
        for record in records {
            total_bytes = total_bytes.saturating_add(record.bytes);
            if !record.references.is_empty() {
                protected = protected.saturating_add(1);
            }
            rows.push(AppleArtifactRow::from_record(record));
        }
        self.apple_artifacts = rows;
        self.apple_total_bytes = total_bytes;
        self.apple_protected_count = protected;
    }

    /// Appends a bounded toast notification, dropping the oldest if at [`TOASTS_MAX`].
    pub fn push_toast(&mut self, level: ToastLevel, message: impl Into<String>) {
        if self.toasts.len() >= TOASTS_MAX {
            self.toasts.remove(0);
        }
        self.toasts.push(ToastMessage {
            level,
            message: message.into(),
        });
    }

    /// Records a structured RPC failure toast and marks daemon disconnected if I/O failed.
    pub fn record_rpc_error(&mut self, action: &str, err: &CoreError) {
        if matches!(err, CoreError::Io { .. }) {
            self.connected = false;
        }
        self.push_toast(ToastLevel::Error, format!("{action}: {err}"));
    }

    /// Dismisses a toast by index when in bounds.
    pub fn dismiss_toast(&mut self, index: usize) {
        if index < self.toasts.len() {
            self.toasts.remove(index);
        }
    }

    /// Validates and plans a component rollback command from current state.
    ///
    /// # Errors
    ///
    /// Returns an actionable reason when the component is unknown or has no staged
    /// previous version ready for offline rollback.
    pub fn plan_rollback_for(&self, component: &str) -> Result<String, String> {
        let Some(entry) = self
            .components
            .iter()
            .find(|item| item.component == component)
        else {
            return Err(format!("unknown component '{component}'"));
        };
        if !entry.rollback_available {
            return Err(format!(
                "no staged previous version available for '{component}'"
            ));
        }
        let target = entry.previous.as_deref().unwrap_or("previous");
        Ok(format!(
            "xtoolbox rollback {component} --json (restores {target})"
        ))
    }

    /// Returns the validated 1-click `pkexec` command or an explanation why it is blocked.
    ///
    /// # Errors
    ///
    /// Returns an error string when no validated `pkexec` command is available.
    pub fn plan_pkexec_install(&self) -> Result<&ValidatedPkexecCommand, String> {
        self.validated_pkexec.as_ref().ok_or_else(|| {
            self.pkexec_error
                .clone()
                .unwrap_or_else(|| String::from("PolicyKit plan has not been loaded yet"))
        })
    }

    /// Builds a machine-readable probe summary for `--dry-run --json`.
    #[must_use]
    pub fn probe_report(&self) -> DesktopProbeReport {
        DesktopProbeReport {
            socket_path: self.socket_path.clone(),
            connected: self.connected,
            active_tab: self.active_tab,
            toolbox_version: self.toolbox_version.clone(),
            channel: self.channel.clone(),
            container_engine: self.container_engine.clone(),
            component_count: self.components.len(),
            apple_artifact_count: self.apple_artifacts.len(),
            apple_total_bytes: self.apple_total_bytes,
            sim_device_count: self.sim_devices.len(),
            pkexec_preview: self
                .validated_pkexec
                .as_ref()
                .map(ValidatedPkexecCommand::display_command),
            toasts: self.toasts.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use xtoolbox_core::apple_store::AppleArtifactKind;
    use xtoolbox_core::doctor::{CheckStatus, DoctorReport};
    use xtoolbox_core::xsim::POLKIT_INSTALL_ENGINE_ACTION;

    use crate::client::{ComponentsPayload, StatusPayload};

    use super::*;

    fn sample_components() -> ComponentsPayload {
        ComponentsPayload {
            channel: String::from("nightly"),
            components: vec![
                ComponentEntryPayload {
                    component: String::from("xtool"),
                    active: Some(String::from("1.24.0")),
                    previous: Some(String::from("1.23.0")),
                    installed: vec![String::from("1.23.0"), String::from("1.24.0")],
                    pinned: None,
                    rollback_available: true,
                },
                ComponentEntryPayload {
                    component: String::from("xsim"),
                    active: None,
                    previous: None,
                    installed: Vec::new(),
                    pinned: None,
                    rollback_available: false,
                },
            ],
        }
    }

    fn sample_snapshot(polkit_action: &str) -> DaemonSnapshot {
        DaemonSnapshot {
            status: StatusPayload {
                version: String::from("0.1.0-dev"),
                channel: String::from("nightly"),
                bare_shims: false,
                container_engine: Some(String::from("podman")),
                data_dir: PathBuf::from("/tmp/tb/data"),
                state_dir: PathBuf::from("/tmp/tb/state"),
            },
            components: sample_components(),
            doctor: DoctorReport {
                ok: true,
                os: String::from("linux"),
                arch: String::from("x86_64"),
                checks: vec![DoctorCheck {
                    id: String::from("os_arch"),
                    status: CheckStatus::Ok,
                    summary: String::from("ok"),
                    detail: String::from("linux-x86_64"),
                }],
            },
            policykit_plan: PolicyKitPlanPayload {
                polkit_action: polkit_action.to_owned(),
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
            },
            apple_artifacts: vec![AppleArtifactRecord {
                sha256: "a".repeat(64),
                kind: AppleArtifactKind::SimulatorRuntimeDmg,
                version: Some(String::from("26.5")),
                original_filename: String::from("iOS_26.5.dmg"),
                bytes: 4096,
                imported_at_unix: 1_700_000_000,
                references: vec![String::from("xsim-runtime-26.5")],
            }],
            prepared_runtimes: Vec::new(),
            apple_status: None,
            usb_readiness: None,
            sim_devices: vec![SimDeviceSummary {
                udid: String::from("U1"),
                name: String::from("iPhone 17e"),
                state: String::from("Shutdown"),
                runtime_id: String::from("iOS-26-5"),
                available: true,
            }],
            pool_status: Some(PoolStatusPayload {
                pool: Some(String::from("default")),
                available: 2,
                leased: 1,
                slots: Vec::new(),
            }),
            sim_notice: None,
        }
    }

    #[test]
    fn desktop_state_transitions_ingest_and_plans_handle_valid_and_negative_cases() {
        let mut state = DesktopState::new(PathBuf::from("/tmp/tb/state/rpc.sock"));
        assert_eq!(state.active_tab, DesktopTab::Tools);
        assert!(!state.connected);

        for tab in DesktopTab::ALL {
            state.select_tab(tab);
            assert_eq!(state.active_tab, tab);
        }

        state.ingest_snapshot(&sample_snapshot(POLKIT_INSTALL_ENGINE_ACTION));
        assert!(state.connected);
        assert_eq!(state.apple_total_bytes, 4096);
        assert_eq!(state.apple_protected_count, 1);
        assert!(state.plan_pkexec_install().is_ok());
        assert!(state.plan_rollback_for("xtool").unwrap().contains("1.23.0"));
        assert!(state.plan_rollback_for("xsim").is_err());
        assert!(state.plan_rollback_for("bogus").is_err());

        let report = state.probe_report();
        assert_eq!(report.component_count, 2);
        assert_eq!(report.apple_artifact_count, 1);
        assert_eq!(report.sim_device_count, 1);
        assert!(report.pkexec_preview.is_some());

        let bad_snap = sample_snapshot("org.evil.action");
        state.ingest_snapshot(&bad_snap);
        assert!(state.plan_pkexec_install().is_err());
    }

    #[test]
    fn desktop_state_bounds_toasts_and_handles_rpc_errors() {
        let mut state = DesktopState::new(PathBuf::from("/tmp/rpc.sock"));
        state.connected = true;
        for idx in 0..20_u32 {
            state.push_toast(ToastLevel::Info, format!("msg-{idx}"));
        }
        assert_eq!(state.toasts.len(), TOASTS_MAX);
        assert_eq!(state.toasts[0].message, "msg-4");

        state.record_rpc_error(
            "refresh",
            &CoreError::Io {
                operation: "connect",
                path: PathBuf::from("/tmp/rpc.sock"),
                message: String::from("connection refused"),
            },
        );
        assert!(!state.connected);
        assert_eq!(state.toasts.last().unwrap().level, ToastLevel::Error);

        let before = state.toasts.len();
        state.dismiss_toast(0);
        assert_eq!(state.toasts.len(), before - 1);
        state.dismiss_toast(999);
        assert_eq!(state.toasts.len(), before - 1);
    }

    #[test]
    fn confirm_actions_are_explicit_cancelable_and_consumed_once() {
        let mut state = DesktopState::new(PathBuf::new());
        assert_eq!(state.take_confirm(), None);
        for action in [
            ConfirmAction::DeleteSimulator {
                udid: "U1".into(),
                name: "Test".into(),
            },
            ConfirmAction::EraseSimulator {
                udid: "U1".into(),
                name: "Test".into(),
            },
            ConfirmAction::RemoveAppleArtifact {
                sha256: "a".repeat(64),
                label: "Test".into(),
            },
            ConfirmAction::RollbackComponent {
                component: "Test".into(),
                target: "1.2.3".into(),
            },
        ] {
            assert!(action.summary().contains("Test"));
            state.request_confirm(action.clone());
            state.cancel_confirm();
            assert!(state.take_confirm().is_none());
            state.request_confirm(action.clone());
            assert_eq!(state.take_confirm(), Some(action));
            assert!(state.take_confirm().is_none());
        }
        state.set_active_operation(Some("Checking updates".into()));
        assert_eq!(state.active_operation.as_deref(), Some("Checking updates"));
        state.set_active_operation(None);
        assert!(state.active_operation.is_none());
    }

    #[test]
    fn refresh_replaces_readiness_and_selects_first_runtime() {
        let mut state = DesktopState::new(PathBuf::new());
        assert_eq!(state.default_create_runtime(), None);
        let mut snapshot = sample_snapshot(POLKIT_INSTALL_ENGINE_ACTION);
        snapshot.apple_status = Some(AppleStatusPayload {
            keyring_available: true,
            macos_keychain: false,
            dbus_secret_service: true,
            account_supplied: false,
        });
        snapshot.usb_readiness = Some(
            serde_json::from_value(serde_json::json!({
                "transport":"usb", "ready":false, "usbmuxd_ready":false,
                "ios26_wireless_limitation":"", "steps":[], "notes":["Install usbmuxd"]
            }))
            .unwrap(),
        );
        for id in ["ios-26.5", "ios-27"] {
            snapshot.prepared_runtimes.push(PreparedRuntimeInfo {
                id: id.into(),
                version: "26.5".into(),
                build_version: "build".into(),
                path: PathBuf::new(),
                prefix_dir: PathBuf::new(),
            });
        }
        state.ingest_snapshot(&snapshot);
        assert_eq!(state.default_create_runtime().as_deref(), Some("ios-26.5"));
        assert_eq!(state.apple_status, snapshot.apple_status);
        assert_eq!(state.usb_readiness, snapshot.usb_readiness);
        state.ingest_snapshot(&sample_snapshot(POLKIT_INSTALL_ENGINE_ACTION));
        assert_eq!(state.apple_status, None);
        assert_eq!(state.usb_readiness, None);
        assert_eq!(state.default_create_runtime(), None);
    }

    #[test]
    fn human_sizes_cover_binary_boundaries_and_large_values() {
        for (bytes, label) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1024, "1.0 KiB"),
            (1536, "1.5 KiB"),
            (1 << 20, "1.0 MiB"),
            (1 << 30, "1.0 GiB"),
            (u64::MAX, "17179869184.0 GiB"),
        ] {
            assert_eq!(format_bytes_human(bytes), label);
        }
    }
}
