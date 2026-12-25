//! Cupertino **Workspace / Simulators** page: live simulator device lifecycle,
//! creation, screenshots, deep links, Linux container engine selection, and
//! prepared iOS runtime visibility strictly over `STATE/rpc.sock`.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use gpui_kit::component::Icon;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::{
    AnyElement, ClipboardItem, Div, Entity, FontWeight, Hsla, SharedString, Window, div,
    prelude::*, px,
};
use xtoolbox_core::apple_store::AppleArtifactKind;
use xtoolbox_core::manifest::ComponentId;
use xtoolbox_core::runner::SimDeviceSummary;
use xtoolbox_core::xsim::ContainerEngine;

use crate::daemon::{
    DaemonClient, DaemonConnectionState, DaemonShellSnapshot, SimDeviceTypeInfo, SimErrorContext,
    SimKeychainAction, SimPoolState, SimRuntimeSummary, format_sim_error_for_user, is_ios_runtime,
    validate_artifact_path, validate_cert_path,
};
use crate::setup_flow::should_show_resume_setup_banner;
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::ui::components_view::{
    needs_runtime_refresh, runtime_refresh_button, runtime_refresh_detail,
};
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, command_drawer_well,
    cupertino_button, cupertino_inline_error, cupertino_pill, cupertino_segment_button,
    cupertino_segmented_bar, cupertino_settings_group, cupertino_settings_row,
    cupertino_tinted_button, metadata_row, mono_code_chip, section_heading,
};
use crate::ui::nav::NavSection;
use crate::ui::shell_view::{
    AppShellWindow, ComponentLogOrigin, should_apply_generation, should_show_component_log,
};
use crate::ui::simulators_catalog::{
    CreatorDeviceFamily, CreatorModelPickerProps, CreatorModelsExpansion,
    DEFAULT_SIM_DEVICE_TYPE_ID, SimFilterBarProps, SimStateFilter, available_creator_families,
    creator_device_models_caption, creator_models_for_family, filter_sim_devices,
    pool_contains_lease, render_dynamic_device_model_picker, render_filtered_empty_card,
    render_pool_section_rows, render_pool_unavailable_row, render_sim_filter_bar,
    resolve_creator_device_models, resolve_new_simulator_name_for_model,
    resolve_selected_creator_model,
};
use crate::ui::simulators_ops::{
    AppsPostRunAction, CloneDrawerProps, DeviceAppsLoadState, DeviceDrawer, InstalledAppsFilter,
    SimPickerTarget, SimToolsTab, ToolsDrawerProps, apply_apps_load_result, default_clone_name,
    format_clone_toast, format_keychain_toast, format_run_app_toast, handle_apps_state_after_run,
    is_device_eligible_for_clone, is_device_eligible_for_run_app, is_device_eligible_for_tools,
    reconcile_device_drawer_after_refresh, reconcile_hidden_interactions, render_clone_drawer,
    render_tools_drawer, sim_path_prompt_options, validate_clone_name,
};

static SCREENSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Current async fetch state for `sim.devices` and `sim.runtimes`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum SimulatorsLoadState {
    #[default]
    Idle,
    Loading,
    Ready,
    Unavailable(String),
}

/// Destructive simulator action awaiting explicit user confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingSimAction {
    Erase,
    Delete,
    ResetKeychain,
}

impl PendingSimAction {
    pub(super) const fn button_label(self) -> &'static str {
        match self {
            Self::Erase => "Erase",
            Self::Delete => "Delete",
            Self::ResetKeychain => "Reset Keychain",
        }
    }

    const fn confirm_label(self) -> &'static str {
        match self {
            Self::Erase => "Erase Device",
            Self::Delete => "Delete Device",
            Self::ResetKeychain => "Reset Keychain",
        }
    }

    const fn busy_label(self) -> &'static str {
        match self {
            Self::Erase => "Erasing simulator…",
            Self::Delete => "Deleting simulator…",
            Self::ResetKeychain => "Resetting keychain…",
        }
    }
}

/// Pending confirmation payload for inline Erase, Delete, or pool lease release approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PendingSimConfirm {
    /// Erase or delete confirmation targeting a simulator device.
    Device {
        /// Target simulator device UDID.
        udid: String,
        /// Destructive action awaiting confirmation.
        action: PendingSimAction,
    },
    /// Confirmation to release an active standby pool lease.
    PoolLease {
        /// Standby pool lease identifier to release.
        lease_id: String,
    },
}

/// In-flight simulator mutation or creation lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveSimAction {
    pub(crate) label: &'static str,
}

/// Simulator action routed through the shared async RPC runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SimDeviceOp {
    Boot { fresh: bool },
    Shutdown,
    Standby,
    Prewarm,
    Erase,
    Delete,
    Viewer,
    ResetKeychain,
}

/// Normalized lifecycle phase governing row actions and confirmation eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SimDevicePhase {
    Unavailable,
    Booted,
    Standby,
    Shutdown,
    Transitional,
}

/// Classification for simulator backend unavailability messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SimUnavailableKind {
    LinuxEngineMissing,
    BackendError,
}

/// UI state owned by the **Workspace / Simulators** view (`<= 2` bools).
#[derive(Debug)]
pub(crate) struct SimulatorsUiState {
    pub(super) load_state: SimulatorsLoadState,
    pub(super) load_generation: u64,
    pub(super) refreshing: bool,
    pub(super) devices: Vec<SimDeviceSummary>,
    pub(super) runtimes: Vec<SimRuntimeSummary>,
    pub(super) device_types: Vec<SimDeviceTypeInfo>,
    pub(super) runtimes_error: Option<String>,
    pub(super) pool: Option<SimPoolState>,
    pub(super) busy_action: Option<ActiveSimAction>,
    pub(super) pending_confirm: Option<PendingSimConfirm>,
    pub(super) device_drawer: Option<DeviceDrawer>,
    pub(super) apps_load_generation: u64,
    pub(super) apps_state: DeviceAppsLoadState,
    pub(super) apps_filter: Option<InstalledAppsFilter>,
    pub(super) last_screenshot_path: Option<PathBuf>,
    pub(super) create_open: bool,
    pub(super) selected_device_type_id: String,
    pub(super) creator_family: CreatorDeviceFamily,
    pub(super) creator_models_expansion: CreatorModelsExpansion,
    pub(super) selected_runtime_id: Option<String>,
    pub(super) state_filter: SimStateFilter,
    pub(super) search_input: Entity<InputState>,
    pub(super) new_device_name_input: Entity<InputState>,
    pub(super) open_url_input: Entity<InputState>,
    pub(super) clone_name_input: Entity<InputState>,
}

impl SimulatorsUiState {
    fn creator_models(&self) -> Vec<SimDeviceTypeInfo> {
        resolve_creator_device_models(
            &self.runtimes,
            &self.device_types,
            self.selected_runtime_id.as_deref(),
        )
    }

    /// Initializes simulator inputs and idle list state inside `AppShellWindow`.
    pub(super) fn new(window: &mut Window, cx: &mut Context<'_, AppShellWindow>) -> Self {
        let search_input = cx
            .new(|cx| InputState::new(window, cx).placeholder("Search name, UDID, or iOS version"));
        let new_device_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Device name (e.g. iPhone 17e)"));
        let open_url_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("https://example.com or myapp://route")
        });
        let clone_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Cloned simulator name"));
        Self {
            load_state: SimulatorsLoadState::Idle,
            load_generation: 0,
            refreshing: false,
            devices: Vec::new(),
            runtimes: Vec::new(),
            device_types: Vec::new(),
            runtimes_error: None,
            pool: None,
            busy_action: None,
            pending_confirm: None,
            device_drawer: None,
            apps_load_generation: 0,
            apps_state: DeviceAppsLoadState::Idle,
            apps_filter: None,
            last_screenshot_path: None,
            create_open: false,
            selected_device_type_id: String::from(DEFAULT_SIM_DEVICE_TYPE_ID),
            creator_family: CreatorDeviceFamily::All,
            creator_models_expansion: CreatorModelsExpansion::Compact,
            selected_runtime_id: None,
            state_filter: SimStateFilter::All,
            search_input,
            new_device_name_input,
            open_url_input,
            clone_name_input,
        }
    }

    /// Bumps generation and resets inventory when the daemon reconnects or goes offline.
    pub(super) fn invalidate_for_daemon_reconnect(&mut self) {
        self.load_generation = self.load_generation.wrapping_add(1);
        self.refreshing = false;
        self.load_state = SimulatorsLoadState::Idle;
        self.devices.clear();
        self.runtimes.clear();
        self.device_types.clear();
        self.runtimes_error = None;
        self.pool = None;
        self.pending_confirm = None;
        self.device_drawer = None;
        self.apps_load_generation = self.apps_load_generation.wrapping_add(1);
        self.apps_state = DeviceAppsLoadState::Idle;
        self.apps_filter = None;
        self.create_open = false;
        self.selected_device_type_id = String::from(DEFAULT_SIM_DEVICE_TYPE_ID);
        self.creator_family = CreatorDeviceFamily::All;
        self.creator_models_expansion = CreatorModelsExpansion::Compact;
        self.selected_runtime_id = None;
        self.state_filter = SimStateFilter::All;
    }

    /// Returns `true` while any simulator mutation or inventory refresh is in flight.
    pub(super) const fn is_locked(&self) -> bool {
        self.busy_action.is_some() || self.refreshing
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SimHostPlatform {
    Linux,
    MacOs,
}

#[derive(Clone, Copy)]
struct DeviceRowView<'a> {
    device: &'a SimDeviceSummary,
    platform: SimHostPlatform,
    actions_locked: bool,
    device_drawer: Option<&'a DeviceDrawer>,
    confirm_action: Option<PendingSimAction>,
    show_divider: bool,
}

struct DeviceOpBtn {
    id: String,
    label: &'static str,
    udid: String,
    busy_label: &'static str,
    op: SimDeviceOp,
}

struct SimHeaderSummary {
    pill_label: String,
    pill_color: Hsla,
    title: &'static str,
    subtitle: String,
}

impl AppShellWindow {
    /// Refreshes simulator devices, runtimes, and Linux pool status over `STATE/rpc.sock`.
    pub(super) fn trigger_simulators_refresh(&mut self, force: bool, cx: &mut Context<'_, Self>) {
        if !force && self.sim_ui.is_locked() {
            return;
        }
        let Some(snap) = self.daemon_snapshot() else {
            return;
        };
        let is_macos = snap.doctor.os == "macos";
        let request_gen = self.sim_ui.load_generation.wrapping_add(1);
        self.sim_ui.load_generation = request_gen;
        self.sim_ui.refreshing = true;
        if !matches!(self.sim_ui.load_state, SimulatorsLoadState::Ready) {
            self.sim_ui.load_state = SimulatorsLoadState::Loading;
        }
        let client = self.daemon_client.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    client
                        .fetch_simulators_snapshot(is_macos)
                        .map_err(|err| format_sim_error_for_user(&SimErrorContext::Devices, &err))
                })
                .await;
            drop(this.update(cx, |shell, cx| {
                if !should_apply_generation(shell.sim_ui.load_generation, request_gen) {
                    return;
                }
                let query = shell.sim_ui.search_input.read(cx).value().to_string();
                shell.apply_simulators_refresh(result, &query);
                cx.notify();
            }));
        })
        .detach();
        cx.notify();
    }

    fn apply_simulators_refresh(
        &mut self,
        result: Result<crate::daemon::SimSnapshotPayload, String>,
        search_query: &str,
    ) {
        self.sim_ui.refreshing = false;
        match result {
            Ok(snapshot) => {
                self.sim_ui.devices = snapshot.devices;
                self.sim_ui.runtimes = snapshot.runtimes;
                self.sim_ui.device_types = snapshot.device_types;
                self.sim_ui.runtimes_error = snapshot.runtimes_error;
                self.sim_ui.pool = snapshot.pool;
                self.sim_ui.load_state = SimulatorsLoadState::Ready;
                if reconcile_sim_targets_after_refresh(
                    &self.sim_ui.devices,
                    self.sim_ui.pool.as_ref(),
                    &mut self.sim_ui.pending_confirm,
                    &mut self.sim_ui.device_drawer,
                ) {
                    self.sim_ui.apps_load_generation =
                        self.sim_ui.apps_load_generation.wrapping_add(1);
                    self.sim_ui.apps_state = DeviceAppsLoadState::Idle;
                    self.sim_ui.apps_filter = None;
                }
                if self.is_macos_host() && self.sim_ui.state_filter == SimStateFilter::Standby {
                    self.sim_ui.state_filter = SimStateFilter::All;
                }
                let _ = self.reconcile_sim_interactions_with_filter(search_query);
                reconcile_creator_after_refresh(
                    &self.sim_ui.runtimes,
                    &self.sim_ui.device_types,
                    self.sim_ui.create_open,
                    &mut self.sim_ui.selected_runtime_id,
                    &mut self.sim_ui.creator_family,
                    &mut self.sim_ui.selected_device_type_id,
                );
            }
            Err(err) => {
                self.sim_ui.devices.clear();
                self.sim_ui.runtimes.clear();
                self.sim_ui.device_types.clear();
                self.sim_ui.runtimes_error = None;
                self.sim_ui.pool = None;
                self.sim_ui.pending_confirm = None;
                self.sim_ui.device_drawer = None;
                self.sim_ui.apps_load_generation = self.sim_ui.apps_load_generation.wrapping_add(1);
                self.sim_ui.apps_state = DeviceAppsLoadState::Idle;
                self.sim_ui.apps_filter = None;
                self.sim_ui.create_open = false;
                self.sim_ui.selected_device_type_id = String::from(DEFAULT_SIM_DEVICE_TYPE_ID);
                self.sim_ui.creator_family = CreatorDeviceFamily::All;
                self.sim_ui.creator_models_expansion = CreatorModelsExpansion::Compact;
                self.sim_ui.selected_runtime_id = None;
                self.sim_ui.load_state = SimulatorsLoadState::Unavailable(err);
            }
        }
    }

    fn trigger_sim_device_action(
        &mut self,
        udid: String,
        label: &'static str,
        op: SimDeviceOp,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.sim_ui.is_locked() {
            return;
        }
        self.sim_ui.pending_confirm = None;
        self.sim_ui.busy_action = Some(ActiveSimAction { label });
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { execute_sim_device_op(&client, &udid, op) })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_sim_device_action(op, result, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_sim_device_action(
        &mut self,
        op: SimDeviceOp,
        result: Result<String, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.busy_action = None;
        match result {
            Ok(msg) => {
                Self::push_status_toast(window, cx, true, "Simulator", msg);
                if !matches!(op, SimDeviceOp::Viewer) {
                    self.trigger_simulators_refresh(true, cx);
                }
            }
            Err(err) => Self::push_status_toast(window, cx, false, "Simulator", err),
        }
        cx.notify();
    }

    /// Confirms whichever inline simulator or standby pool confirmation is armed.
    pub(super) fn confirm_pending_sim_action(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let Some(confirm) = self.sim_ui.pending_confirm.clone() else {
            return;
        };
        match confirm {
            PendingSimConfirm::Device { udid, action } => {
                self.confirm_pending_device_action(udid, action, window, cx);
            }
            PendingSimConfirm::PoolLease { lease_id } => {
                self.confirm_pending_pool_release(lease_id, window, cx);
            }
        }
    }

    fn confirm_pending_device_action(
        &mut self,
        udid: String,
        action: PendingSimAction,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let eligible = self
            .sim_ui
            .devices
            .iter()
            .find(|dev| dev.udid == udid)
            .is_some_and(|dev| is_device_eligible_for_confirm(dev, action));
        if !eligible {
            self.sim_ui.pending_confirm = None;
            Self::push_status_toast(
                window,
                cx,
                false,
                "Simulator",
                String::from("Simulator state changed; action cancelled."),
            );
            cx.notify();
            return;
        }
        let op = match action {
            PendingSimAction::Erase => SimDeviceOp::Erase,
            PendingSimAction::Delete => SimDeviceOp::Delete,
            PendingSimAction::ResetKeychain => SimDeviceOp::ResetKeychain,
        };
        self.trigger_sim_device_action(udid, action.busy_label(), op, window, cx);
    }

    fn confirm_pending_pool_release(
        &mut self,
        lease_id: String,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if !pool_contains_lease(self.sim_ui.pool.as_ref(), &lease_id) {
            self.sim_ui.pending_confirm = None;
            Self::push_status_toast(
                window,
                cx,
                false,
                "Standby Pool",
                String::from("Standby pool lease state changed; release cancelled."),
            );
            cx.notify();
            return;
        }
        self.trigger_sim_pool_release(lease_id, window, cx);
    }

    fn trigger_sim_pool_release(
        &mut self,
        lease_id: String,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.sim_ui.is_locked() {
            return;
        }
        self.sim_ui.pending_confirm = None;
        self.sim_ui.busy_action = Some(ActiveSimAction {
            label: "Releasing standby lease…",
        });
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    client
                        .sim_pool_release(&lease_id)
                        .map(|payload| format!("Released standby lease {}.", payload.lease_id))
                        .map_err(|err| {
                            format_sim_error_for_user(&SimErrorContext::PoolRelease, &err)
                        })
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_sim_pool_release(result, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_sim_pool_release(
        &mut self,
        result: Result<String, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.busy_action = None;
        match result {
            Ok(msg) => {
                Self::push_status_toast(window, cx, true, "Standby Pool", msg);
                self.trigger_simulators_refresh(true, cx);
            }
            Err(err) => Self::push_status_toast(window, cx, false, "Standby Pool", err),
        }
        cx.notify();
    }

    /// Submits the inline Create Simulator form via `sim.create`.
    pub(super) fn submit_create_simulator(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if !self.sim_ui.create_open || self.sim_ui.is_locked() {
            return;
        }
        let models = self.sim_ui.creator_models();
        let Some(selected_model) =
            resolve_selected_creator_model(&models, &self.sim_ui.selected_device_type_id).cloned()
        else {
            Self::push_status_toast(
                window,
                cx,
                false,
                "New Simulator",
                String::from("Selected device model is not supported by this iOS runtime."),
            );
            return;
        };
        let raw_name = self
            .sim_ui
            .new_device_name_input
            .read(cx)
            .value()
            .to_string();
        let name = match resolve_new_simulator_name_for_model(&raw_name, &selected_model.name) {
            Ok(valid) => valid,
            Err(err) => {
                Self::push_status_toast(window, cx, false, "New Simulator", err);
                return;
            }
        };
        let device_type = selected_model.identifier;
        let runtime = self.sim_ui.selected_runtime_id.clone();
        self.sim_ui.busy_action = Some(ActiveSimAction {
            label: "Creating simulator…",
        });
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    client
                        .sim_create(&name, &device_type, runtime.as_deref())
                        .map(|created| format!("Created {} ({}).", created.name, created.udid))
                        .map_err(|err| format_sim_error_for_user(&SimErrorContext::Create, &err))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_create_simulator(res, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_create_simulator(
        &mut self,
        result: Result<String, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.busy_action = None;
        match result {
            Ok(msg) => {
                self.sim_ui.create_open = false;
                self.sim_ui
                    .new_device_name_input
                    .update(cx, |input, cx| input.set_value("", window, cx));
                Self::push_status_toast(window, cx, true, "Simulator", msg);
                self.trigger_simulators_refresh(true, cx);
            }
            Err(err) => Self::push_status_toast(window, cx, false, "New Simulator", err),
        }
        cx.notify();
    }

    fn trigger_sim_screenshot(
        &mut self,
        udid: String,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.sim_ui.is_locked() {
            return;
        }
        let seq = SCREENSHOT_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let output_path = build_screenshot_output_path(
            self.launch.paths.cache_dir(),
            &udid,
            unix_now_secs(),
            seq,
        );
        self.sim_ui.busy_action = Some(ActiveSimAction {
            label: "Capturing screenshot…",
        });
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    if let Some(parent) = output_path.parent()
                        && std::fs::create_dir_all(parent).is_err()
                    {
                        return Err(String::from("Could not prepare the screenshots folder."));
                    }
                    client.sim_screenshot(&udid, &output_path).map_err(|err| {
                        format_sim_error_for_user(&SimErrorContext::Screenshot, &err)
                    })
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.sim_ui.busy_action = None;
                match res {
                    Ok(saved) => {
                        let summary = format!("Saved screenshot to {}", saved.display());
                        shell.sim_ui.last_screenshot_path = Some(saved);
                        Self::push_status_toast(window, cx, true, "Screenshot", summary);
                    }
                    Err(err) => Self::push_status_toast(window, cx, false, "Screenshot", err),
                }
                cx.notify();
            }));
        })
        .detach();
        cx.notify();
    }

    fn is_macos_host(&self) -> bool {
        self.daemon_snapshot()
            .is_some_and(|snap| snap.doctor.os == "macos")
    }

    /// Submits the inline Open URL input for the selected booted simulator.
    pub(super) fn submit_open_url(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.sim_ui.is_locked() {
            return;
        }
        let Some(DeviceDrawer::Tools {
            udid,
            tab: SimToolsTab::OpenUrl,
        }) = self.sim_ui.device_drawer.clone()
        else {
            return;
        };
        let eligible = self
            .sim_ui
            .devices
            .iter()
            .find(|dev| dev.udid == udid)
            .is_some_and(is_device_eligible_for_tools);
        if !eligible {
            self.close_device_drawer(window, cx);
            Self::push_status_toast(
                window,
                cx,
                false,
                "Open URL",
                String::from("Simulator state changed; Open URL cancelled."),
            );
            cx.notify();
            return;
        }
        let url = self.sim_ui.open_url_input.read(cx).value().to_string();
        self.sim_ui.busy_action = Some(ActiveSimAction {
            label: "Opening URL…",
        });
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    client
                        .sim_openurl(&udid, &url)
                        .map(|_| String::from("Opened URL inside simulator."))
                        .map_err(|err| format_sim_error_for_user(&SimErrorContext::OpenUrl, &err))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_open_url(res, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_open_url(
        &mut self,
        res: Result<String, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.busy_action = None;
        match res {
            Ok(msg) => {
                self.sim_ui
                    .open_url_input
                    .update(cx, |input, cx| input.set_value("", window, cx));
                Self::push_status_toast(window, cx, true, "Simulator", msg);
            }
            Err(err) => Self::push_status_toast(window, cx, false, "Open URL", err),
        }
        cx.notify();
    }

    /// Prompts for a `.app` bundle directory and installs/launches it via `sim.run`.
    pub(super) fn trigger_run_app_picker(
        &mut self,
        udid: String,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.sim_ui.is_locked() {
            return;
        }
        let is_macos = self.is_macos_host();
        let eligible = self
            .sim_ui
            .devices
            .iter()
            .find(|dev| dev.udid == udid)
            .is_some_and(|dev| is_device_eligible_for_run_app(dev, is_macos));
        if !eligible {
            return;
        }
        let receiver = cx.prompt_for_paths(sim_path_prompt_options(
            SimPickerTarget::AppBundle,
            is_macos,
        ));
        cx.spawn_in(window, async move |this, cx| {
            let result = receiver.await;
            drop(this.update_in(cx, |shell, window, cx| match result {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.into_iter().next() {
                        shell.launch_picked_sim_app(udid, &path, window, cx);
                    }
                }
                Ok(Err(err)) => Self::push_status_toast(
                    window,
                    cx,
                    false,
                    "File Picker",
                    format!("Could not open file picker: {err}"),
                ),
                Ok(Ok(None)) | Err(_) => {}
            }));
        })
        .detach();
    }

    fn launch_picked_sim_app(
        &mut self,
        udid: String,
        path: &Path,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.sim_ui.is_locked() {
            Self::push_status_toast(
                window,
                cx,
                false,
                "Simulator Busy",
                String::from("Wait for the current simulator operation to finish first."),
            );
            return;
        }
        let is_macos = self.is_macos_host();
        let eligible = self
            .sim_ui
            .devices
            .iter()
            .find(|dev| dev.udid == udid)
            .is_some_and(|dev| is_device_eligible_for_run_app(dev, is_macos));
        if !eligible {
            Self::push_status_toast(
                window,
                cx,
                false,
                "Run App",
                String::from("Simulator state changed; app launch cancelled."),
            );
            return;
        }
        if let Err(err) = validate_artifact_path(path, &["app"]) {
            Self::push_status_toast(
                window,
                cx,
                false,
                "Run App",
                format_sim_error_for_user(&SimErrorContext::RunApp, &err),
            );
            return;
        }
        let app_path = path.to_path_buf();
        let target_udid = udid.clone();
        self.sim_ui.pending_confirm = None;
        self.sim_ui.busy_action = Some(ActiveSimAction {
            label: "Launching app…",
        });
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    client
                        .sim_run(&app_path, Some(&udid), true)
                        .map(|outcome| format_run_app_toast(&outcome))
                        .map_err(|err| format_sim_error_for_user(&SimErrorContext::RunApp, &err))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_run_sim_app(target_udid, res, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_run_sim_app(
        &mut self,
        udid: String,
        result: Result<String, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.busy_action = None;
        match result {
            Ok(msg) => {
                Self::push_status_toast(window, cx, true, "Run App", msg);
                self.trigger_simulators_refresh(true, cx);
                if matches!(
                    handle_apps_state_after_run(
                        self.sim_ui.device_drawer.as_ref(),
                        &udid,
                        &mut self.sim_ui.apps_state,
                        &mut self.sim_ui.apps_load_generation,
                    ),
                    AppsPostRunAction::ReloadNow
                ) {
                    self.trigger_load_sim_apps(udid, cx);
                }
            }
            Err(err) => Self::push_status_toast(window, cx, false, "Run App", err),
        }
        cx.notify();
    }

    /// Toggles the inline Clone drawer on a shutdown simulator row.
    pub(super) fn toggle_clone_drawer(
        &mut self,
        udid: String,
        device_name: &str,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.sim_ui.is_locked() {
            return;
        }
        let same = matches!(
            &self.sim_ui.device_drawer,
            Some(DeviceDrawer::Clone { udid: active }) if active == &udid
        );
        self.close_device_drawer(window, cx);
        self.sim_ui.create_open = false;
        self.sim_ui.pending_confirm = None;
        if same {
            self.focus_handle.focus(window, cx);
        } else {
            let default_name = default_clone_name(device_name);
            self.sim_ui.device_drawer = Some(DeviceDrawer::Clone { udid });
            self.sim_ui.clone_name_input.update(cx, |input, cx| {
                input.set_value(default_name, window, cx);
                input.focus(window, cx);
            });
        }
        cx.notify();
    }

    /// Validates and submits the inline Clone drawer via `sim.clone`.
    pub(super) fn submit_clone_simulator(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.sim_ui.is_locked() {
            return;
        }
        let Some(DeviceDrawer::Clone { udid }) = self.sim_ui.device_drawer.clone() else {
            return;
        };
        let eligible = self
            .sim_ui
            .devices
            .iter()
            .find(|dev| dev.udid == udid)
            .is_some_and(is_device_eligible_for_clone);
        if !eligible {
            self.close_device_drawer(window, cx);
            Self::push_status_toast(
                window,
                cx,
                false,
                "Clone Simulator",
                String::from("Simulator state changed; clone cancelled."),
            );
            cx.notify();
            return;
        }
        let raw_name = self.sim_ui.clone_name_input.read(cx).value().to_string();
        let new_name = match validate_clone_name(&raw_name) {
            Ok(valid) => valid,
            Err(err) => {
                Self::push_status_toast(window, cx, false, "Clone Simulator", err);
                return;
            }
        };
        self.start_sim_clone(udid, new_name, window, cx);
    }

    fn start_sim_clone(
        &mut self,
        udid: String,
        new_name: String,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.busy_action = Some(ActiveSimAction {
            label: "Cloning simulator…",
        });
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    client
                        .sim_clone(&udid, &new_name)
                        .map(|payload| format_clone_toast(&payload))
                        .map_err(|err| format_sim_error_for_user(&SimErrorContext::Clone, &err))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_clone_simulator(res, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_clone_simulator(
        &mut self,
        result: Result<String, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.busy_action = None;
        match result {
            Ok(msg) => {
                self.close_device_drawer(window, cx);
                Self::push_status_toast(window, cx, true, "Simulator", msg);
                self.trigger_simulators_refresh(true, cx);
            }
            Err(err) => Self::push_status_toast(window, cx, false, "Clone Simulator", err),
        }
        cx.notify();
    }

    /// Toggles the inline Tools drawer on a booted simulator row.
    pub(super) fn toggle_tools_drawer(
        &mut self,
        udid: String,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.sim_ui.is_locked() {
            return;
        }
        let same = matches!(
            &self.sim_ui.device_drawer,
            Some(DeviceDrawer::Tools { udid: active, .. }) if active == &udid
        );
        self.close_device_drawer(window, cx);
        self.sim_ui.create_open = false;
        self.sim_ui.pending_confirm = None;
        if same {
            self.focus_handle.focus(window, cx);
            cx.notify();
        } else {
            self.sim_ui.device_drawer = Some(DeviceDrawer::Tools {
                udid: udid.clone(),
                tab: SimToolsTab::Apps,
            });
            self.trigger_load_sim_apps(udid, cx);
        }
    }

    /// Switches the active tab inside an open Tools drawer.
    pub(super) fn select_tools_tab(
        &mut self,
        tab: SimToolsTab,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let Some(DeviceDrawer::Tools { udid, tab: current }) = self.sim_ui.device_drawer.as_mut()
        else {
            return;
        };
        *current = tab;
        let udid = udid.clone();
        match tab {
            SimToolsTab::OpenUrl => {
                self.sim_ui
                    .open_url_input
                    .update(cx, |input, cx| input.focus(window, cx));
            }
            SimToolsTab::Apps => {
                if matches!(
                    self.sim_ui.apps_state,
                    DeviceAppsLoadState::Idle | DeviceAppsLoadState::Error(_)
                ) {
                    self.trigger_load_sim_apps(udid, cx);
                    return;
                }
            }
            SimToolsTab::Keychain => {}
        }
        cx.notify();
    }

    /// Loads installed applications for `udid` via `sim.listapps`.
    pub(super) fn trigger_load_sim_apps(&mut self, udid: String, cx: &mut Context<'_, Self>) {
        let req_gen = self.sim_ui.apps_load_generation.wrapping_add(1);
        self.sim_ui.apps_load_generation = req_gen;
        self.sim_ui.apps_state = DeviceAppsLoadState::Loading;
        let target_udid = udid.clone();
        let client = self.daemon_client.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    client
                        .sim_listapps(&udid)
                        .map_err(|err| format_sim_error_for_user(&SimErrorContext::ListApps, &err))
                })
                .await;
            drop(this.update(cx, |shell, cx| {
                if !should_apply_generation(shell.sim_ui.apps_load_generation, req_gen) {
                    return;
                }
                let still_open = matches!(
                    &shell.sim_ui.device_drawer,
                    Some(DeviceDrawer::Tools { udid: active, .. }) if active == &target_udid
                );
                if !still_open {
                    return;
                }
                apply_apps_load_result(&mut shell.sim_ui.apps_state, result);
                cx.notify();
            }));
        })
        .detach();
        cx.notify();
    }

    /// Terminates `bundle_id` inside booted simulator `udid` via `sim.terminate`.
    pub(super) fn trigger_sim_terminate(
        &mut self,
        udid: String,
        bundle_id: String,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.sim_ui.is_locked() {
            return;
        }
        let eligible = self
            .sim_ui
            .devices
            .iter()
            .find(|dev| dev.udid == udid)
            .is_some_and(is_device_eligible_for_tools);
        if !eligible {
            Self::push_status_toast(
                window,
                cx,
                false,
                "Terminate App",
                String::from("Simulator state changed; terminate cancelled."),
            );
            return;
        }
        self.sim_ui.busy_action = Some(ActiveSimAction {
            label: "Terminating app…",
        });
        let target_udid = udid.clone();
        let client = self.daemon_client.clone();
        let err_ctx = SimErrorContext::Terminate {
            bundle_id: bundle_id.clone(),
        };
        cx.spawn_in(window, async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    client
                        .sim_terminate(&udid, &bundle_id)
                        .map(|()| format!("Terminated {bundle_id}."))
                        .map_err(|err| format_sim_error_for_user(&err_ctx, &err))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_sim_terminate(target_udid, res, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_sim_terminate(
        &mut self,
        udid: String,
        res: Result<String, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.busy_action = None;
        match res {
            Ok(msg) => {
                Self::push_status_toast(window, cx, true, "Simulator", msg);
                if matches!(
                    &self.sim_ui.device_drawer,
                    Some(DeviceDrawer::Tools {
                        udid: active,
                        tab: SimToolsTab::Apps
                    }) if active == &udid
                ) {
                    self.trigger_load_sim_apps(udid, cx);
                }
            }
            Err(err) => Self::push_status_toast(window, cx, false, "Terminate App", err),
        }
        cx.notify();
    }

    /// Prompts for a certificate file and installs it into `udid` via `sim.keychain`.
    pub(super) fn trigger_keychain_cert_picker(
        &mut self,
        udid: String,
        action: SimKeychainAction,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if matches!(action, SimKeychainAction::Reset) || self.sim_ui.is_locked() {
            return;
        }
        let eligible = self
            .sim_ui
            .devices
            .iter()
            .find(|dev| dev.udid == udid)
            .is_some_and(is_device_eligible_for_tools);
        if !eligible {
            return;
        }
        let receiver = cx.prompt_for_paths(sim_path_prompt_options(
            SimPickerTarget::Certificate,
            self.is_macos_host(),
        ));
        cx.spawn_in(window, async move |this, cx| {
            let result = receiver.await;
            drop(this.update_in(cx, |shell, window, cx| match result {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.into_iter().next() {
                        shell.apply_picked_keychain_cert(udid, action, &path, window, cx);
                    }
                }
                Ok(Err(err)) => Self::push_status_toast(
                    window,
                    cx,
                    false,
                    "File Picker",
                    format!("Could not open file picker: {err}"),
                ),
                Ok(Ok(None)) | Err(_) => {}
            }));
        })
        .detach();
    }

    fn apply_picked_keychain_cert(
        &mut self,
        udid: String,
        action: SimKeychainAction,
        path: &Path,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.sim_ui.is_locked() {
            Self::push_status_toast(
                window,
                cx,
                false,
                "Simulator Busy",
                String::from("Wait for the current simulator operation to finish first."),
            );
            return;
        }
        let eligible = self
            .sim_ui
            .devices
            .iter()
            .find(|dev| dev.udid == udid)
            .is_some_and(is_device_eligible_for_tools);
        if !eligible {
            Self::push_status_toast(
                window,
                cx,
                false,
                "Keychain",
                String::from("Simulator state changed; certificate import cancelled."),
            );
            return;
        }
        if let Err(err) = validate_cert_path(path) {
            Self::push_status_toast(
                window,
                cx,
                false,
                "Keychain",
                format_sim_error_for_user(&SimErrorContext::Keychain, &err),
            );
            return;
        }
        let cert_path = path.to_path_buf();
        self.sim_ui.pending_confirm = None;
        self.sim_ui.busy_action = Some(ActiveSimAction {
            label: "Updating keychain…",
        });
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    client
                        .sim_keychain(&udid, action, Some(&cert_path))
                        .map(|()| format_keychain_toast(action))
                        .map_err(|err| format_sim_error_for_user(&SimErrorContext::Keychain, &err))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_sim_keychain(res, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_sim_keychain(
        &mut self,
        res: Result<String, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.busy_action = None;
        match res {
            Ok(msg) => Self::push_status_toast(window, cx, true, "Keychain", msg),
            Err(err) => Self::push_status_toast(window, cx, false, "Keychain", err),
        }
        cx.notify();
    }

    fn set_container_engine_from_simulators(
        &mut self,
        engine: ContainerEngine,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.sim_ui.is_locked() {
            return;
        }
        self.sim_ui.busy_action = Some(ActiveSimAction {
            label: "Updating container engine…",
        });
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    client.engine_set(engine).map_err(|err| {
                        format_sim_error_for_user(&SimErrorContext::ContainerEngine, &err)
                    })
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_container_engine_update(res, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_container_engine_update(
        &mut self,
        res: Result<ContainerEngine, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.busy_action = None;
        match res {
            Ok(saved) => {
                if let DaemonConnectionState::Connected(ref mut snap) = self.daemon_state {
                    snap.status.container_engine = Some(saved.as_str().to_owned());
                }
                self.setup_ui.selected_engine = saved;
                Self::push_status_toast(
                    window,
                    cx,
                    true,
                    "Container Engine",
                    format!("Selected {} for Linux simulator runs.", engine_label(saved)),
                );
            }
            Err(err) => {
                Self::push_status_toast(window, cx, false, "Container Engine", err);
            }
        }
        cx.notify();
    }

    fn open_sim_creator(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.sim_ui.create_open = true;
        self.sim_ui.pending_confirm = None;
        self.sim_ui.creator_models_expansion = CreatorModelsExpansion::Compact;
        self.close_device_drawer(window, cx);
        if let Some(selected_rt) = self.sim_ui.selected_runtime_id.as_deref()
            && !creator_ios_runtimes(&self.sim_ui.runtimes)
                .iter()
                .any(|rt| rt.identifier == selected_rt)
        {
            self.sim_ui.selected_runtime_id = None;
        }
        self.sync_creator_preset_to_runtime();
        self.sim_ui
            .new_device_name_input
            .update(cx, |input, cx| input.focus(window, cx));
        cx.notify();
    }

    fn sync_creator_preset_to_runtime(&mut self) {
        sync_creator_selection(
            &self.sim_ui.runtimes,
            &self.sim_ui.device_types,
            self.sim_ui.selected_runtime_id.as_deref(),
            &mut self.sim_ui.creator_family,
            &mut self.sim_ui.selected_device_type_id,
        );
    }

    /// Selects a device family filter inside the **New Simulator** model picker.
    pub(super) fn select_creator_device_family(
        &mut self,
        family: CreatorDeviceFamily,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.creator_family = family;
        self.sim_ui.creator_models_expansion = CreatorModelsExpansion::Compact;
        self.sync_creator_preset_to_runtime();
        cx.notify();
    }

    /// Toggles compact (12-chip) vs. scrollable full model list inside **New Simulator**.
    pub(super) fn toggle_creator_models_expansion(&mut self, cx: &mut Context<'_, Self>) {
        self.sim_ui.creator_models_expansion = match self.sim_ui.creator_models_expansion {
            CreatorModelsExpansion::Compact => CreatorModelsExpansion::Expanded,
            CreatorModelsExpansion::Expanded => CreatorModelsExpansion::Compact,
        };
        cx.notify();
    }

    fn reconcile_sim_interactions_with_filter(&mut self, search_query: &str) -> bool {
        let is_macos = self.is_macos_host();
        let visible = filter_sim_devices(
            &self.sim_ui.devices,
            self.sim_ui.state_filter,
            search_query,
            is_macos,
        );
        let visible_udids: Vec<&str> = visible.into_iter().map(|dev| dev.udid.as_str()).collect();
        let drawer_cleared = reconcile_hidden_interactions(
            &visible_udids,
            &mut self.sim_ui.pending_confirm,
            &mut self.sim_ui.device_drawer,
        );
        if drawer_cleared {
            self.sim_ui.apps_load_generation = self.sim_ui.apps_load_generation.wrapping_add(1);
            self.sim_ui.apps_state = DeviceAppsLoadState::Idle;
            self.sim_ui.apps_filter = None;
        }
        drawer_cleared
    }

    /// Updates the device lifecycle filter pill and dismisses confirmations/drawers hidden by it.
    pub(super) fn set_sim_state_filter(
        &mut self,
        filter: SimStateFilter,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.state_filter = filter;
        let query = self.sim_ui.search_input.read(cx).value().to_string();
        if self.reconcile_sim_interactions_with_filter(&query) {
            self.focus_handle.focus(window, cx);
        }
        cx.notify();
    }

    /// Reconciles hidden device confirmations/drawers as the search query edits without stealing focus.
    pub(super) fn on_sim_search_changed(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let query = self.sim_ui.search_input.read(cx).value().to_string();
        let _ = self.reconcile_sim_interactions_with_filter(&query);
        cx.notify();
    }

    /// Clears active simulator search text and state filtering, restoring window focus.
    pub(super) fn clear_sim_filters(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.sim_ui.state_filter = SimStateFilter::All;
        self.sim_ui
            .search_input
            .update(cx, |input, cx| input.set_value("", window, cx));
        self.focus_handle.focus(window, cx);
        cx.notify();
    }

    /// Closes any active inline device drawer and resets transient drawer inputs and app state.
    pub(super) fn close_device_drawer(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.sim_ui.device_drawer = None;
        self.sim_ui.apps_load_generation = self.sim_ui.apps_load_generation.wrapping_add(1);
        self.sim_ui.apps_state = DeviceAppsLoadState::Idle;
        self.sim_ui.apps_filter = None;
        self.sim_ui
            .open_url_input
            .update(cx, |input, cx| input.set_value("", window, cx));
        self.sim_ui
            .clone_name_input
            .update(cx, |input, cx| input.set_value("", window, cx));
    }

    pub(super) fn arm_sim_confirm(
        &mut self,
        confirm: PendingSimConfirm,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sim_ui.create_open = false;
        self.close_device_drawer(window, cx);
        self.sim_ui.pending_confirm = Some(confirm);
        cx.notify();
    }

    /// Handles `Escape` inside the Simulators workspace tab.
    pub(super) fn dismiss_simulators_interaction(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> bool {
        if self.sim_ui.pending_confirm.is_some() {
            self.sim_ui.pending_confirm = None;
            cx.notify();
            return true;
        }
        if self.sim_ui.device_drawer.is_some() {
            self.close_device_drawer(window, cx);
            self.focus_handle.focus(window, cx);
            cx.notify();
            return true;
        }
        if self.sim_ui.create_open {
            self.sim_ui.create_open = false;
            self.focus_handle.focus(window, cx);
            cx.notify();
            return true;
        }
        let has_query = !self.sim_ui.search_input.read(cx).value().is_empty();
        if has_query || self.sim_ui.state_filter != SimStateFilter::All {
            self.clear_sim_filters(window, cx);
            return true;
        }
        false
    }

    /// Renders the **Workspace / Simulators** page.
    pub(super) fn render_simulators_page(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let show_resume = should_show_resume_setup_banner(
            self.daemon_snapshot(),
            &self.setup_ui.host_probe,
            self.setup_ui.banner_dismissed,
        );
        let mut page = div().flex().flex_col().gap_5().when(show_resume, |this| {
            this.child(self.render_resume_setup_banner(tokens, cx))
        });

        match &self.daemon_state {
            DaemonConnectionState::Connecting => {
                page.child(render_sim_service_card(None, tokens, cx))
            }
            DaemonConnectionState::Offline(err) => {
                page.child(render_sim_service_card(Some(err.as_str()), tokens, cx))
            }
            DaemonConnectionState::Connected(snap) => {
                page = page.child(self.render_simulators_header_card(snap, tokens, cx));
                if should_show_component_log(
                    self.component_log_origin,
                    ComponentLogOrigin::Simulators,
                    !self.component_install_log.is_empty(),
                ) {
                    page = page.child(self.render_component_log_card(tokens, cx));
                }
                if self.sim_ui.create_open
                    && matches!(self.sim_ui.load_state, SimulatorsLoadState::Ready)
                {
                    page = page.child(self.render_create_simulator_card(tokens, cx));
                }
                if let Some(path) = self.sim_ui.last_screenshot_path.as_deref() {
                    page = page.child(self.render_last_screenshot_callout(path, tokens, cx));
                }
                page = page.child(self.render_simulators_body(snap, tokens, cx));
                if let Some(env_section) = self.render_simulators_env_section(snap, tokens, cx) {
                    page = page.child(env_section);
                }
                page
            }
        }
    }

    fn render_simulators_header_card(
        &self,
        snap: &DaemonShellSnapshot,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let is_macos = snap.doctor.os == "macos";
        let summary = header_summary_copy(
            &self.sim_ui.load_state,
            &self.sim_ui.devices,
            is_macos,
            tokens,
        );
        let actions = self.render_simulators_header_actions(tokens, cx);
        let text_col = div()
            .flex()
            .flex_col()
            .gap(px(3.))
            .min_w_0()
            .flex_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(tokens.label)
                            .child(summary.title),
                    )
                    .child(cupertino_pill(
                        summary.pill_label,
                        summary.pill_color,
                        tokens,
                    )),
            )
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(tokens.label_secondary)
                    .child(summary.subtitle),
            );

        cupertino_settings_group(tokens).child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .px_4()
                .py(px(14.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(text_col)
                        .child(actions),
                )
                .when_some(self.sim_ui.busy_action.as_ref(), |this, active| {
                    this.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(tokens.accent_text)
                            .child(active.label),
                    )
                }),
        )
    }

    fn render_simulators_header_actions(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let ready = matches!(self.sim_ui.load_state, SimulatorsLoadState::Ready);
        let locked = self.sim_ui.is_locked();
        let has_secondary_cta = self.sim_ui.create_open
            || self.sim_ui.device_drawer.is_some()
            || self.sim_ui.pending_confirm.is_some();
        let new_variant = if ready && !has_secondary_cta && !self.sim_ui.devices.is_empty() {
            CupertinoButtonVariant::Filled
        } else {
            CupertinoButtonVariant::Bordered
        };

        div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .when(ready, |this| {
                this.child(render_new_sim_toggle_btn(
                    self.sim_ui.create_open,
                    new_variant,
                    locked,
                    tokens,
                    cx,
                ))
            })
            .child(
                cupertino_button(
                    "sim-header-refresh",
                    CupertinoButtonLabel::Text(if self.sim_ui.refreshing {
                        "Refreshing…"
                    } else {
                        "Refresh"
                    }),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    locked,
                    tokens,
                )
                .when(!locked, |btn| {
                    btn.on_click(cx.listener(|this, _, _, cx| {
                        this.trigger_simulators_refresh(false, cx);
                    }))
                }),
            )
    }

    fn render_create_simulator_card(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let locked = self.sim_ui.is_locked();
        let selected_rt = self.sim_ui.selected_runtime_id.as_deref();
        let available_ios = creator_ios_runtimes(&self.sim_ui.runtimes);
        let selected_runtime_missing =
            selected_rt.is_some_and(|id| !available_ios.iter().any(|rt| rt.identifier == id));
        let models = self.sim_ui.creator_models();
        let can_create =
            resolve_selected_creator_model(&models, &self.sim_ui.selected_device_type_id).is_some();
        let device_bar = render_dynamic_device_model_picker(
            &CreatorModelPickerProps {
                models: &models,
                family: self.sim_ui.creator_family,
                expansion: self.sim_ui.creator_models_expansion,
                selected_id: &self.sim_ui.selected_device_type_id,
                locked,
            },
            tokens,
            cx,
        );
        let mut card = cupertino_settings_group(tokens)
            .child(cupertino_settings_row(
                "Name",
                "Leave blank to use the selected device model",
                div()
                    .w(px(240.))
                    .child(Input::new(&self.sim_ui.new_device_name_input).disabled(locked))
                    .into_any_element(),
                true,
                tokens,
            ))
            .child(cupertino_settings_row(
                "Device model",
                creator_device_models_caption(
                    &self.sim_ui.runtimes,
                    &self.sim_ui.device_types,
                    selected_rt,
                ),
                device_bar.into_any_element(),
                true,
                tokens,
            ));

        if let Some(runtime_row) = self.render_create_runtime_row(locked, tokens, cx) {
            card = card.child(runtime_row);
        } else if self.sim_ui.runtimes_error.is_some() {
            card = card.child(creator_notice_row(
                "Could not load installed iOS runtimes — creation will use the default runtime.",
                tokens,
            ));
        }
        if selected_runtime_missing {
            card = card.child(creator_notice_row(
                "The selected iOS runtime is no longer available — choose another runtime or Default.",
                tokens,
            ));
        } else if !can_create {
            card = card.child(creator_notice_row(
                "No supported device model is available for the selected runtime.",
                tokens,
            ));
        }

        card = card.child(render_create_footer(locked, !can_create, tokens, cx));
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("New Simulator", tokens))
            .child(card)
    }

    fn render_create_runtime_row(
        &self,
        locked: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Option<Div> {
        let available = creator_ios_runtimes(&self.sim_ui.runtimes);
        if available.is_empty() && self.sim_ui.selected_runtime_id.is_none() {
            return None;
        }
        let mut bar = cupertino_segmented_bar(tokens)
            .flex_wrap()
            .max_w(px(340.))
            .child(
                cupertino_segment_button(
                    "sim-create-rt-auto",
                    "Default",
                    self.sim_ui.selected_runtime_id.is_none(),
                    tokens,
                )
                .when(!locked, |btn| {
                    btn.on_click(cx.listener(|this, _, window, cx| {
                        this.sim_ui.selected_runtime_id = None;
                        this.sim_ui.creator_models_expansion = CreatorModelsExpansion::Compact;
                        this.sync_creator_preset_to_runtime();
                        this.focus_handle.focus(window, cx);
                        cx.notify();
                    }))
                }),
            );
        for (idx, rt) in available.into_iter().enumerate() {
            let active = self.sim_ui.selected_runtime_id.as_deref() == Some(rt.identifier.as_str());
            let rt_clone = (*rt).clone();
            bar = bar.child(
                cupertino_segment_button(
                    SharedString::from(format!("sim-create-rt-{idx}")),
                    &rt.name,
                    active,
                    tokens,
                )
                .when(!locked, |btn| {
                    btn.on_click(cx.listener(move |this, _, _, cx| {
                        this.select_creator_runtime(&rt_clone, cx);
                    }))
                }),
            );
        }
        Some(cupertino_settings_row(
            "OS runtime",
            "Target iOS runtime version",
            bar.into_any_element(),
            true,
            tokens,
        ))
    }

    fn select_creator_runtime(&mut self, rt: &SimRuntimeSummary, cx: &mut Context<'_, Self>) {
        self.sim_ui.selected_runtime_id = Some(rt.identifier.clone());
        self.sim_ui.creator_models_expansion = CreatorModelsExpansion::Compact;
        self.sync_creator_preset_to_runtime();
        cx.notify();
    }

    fn render_last_screenshot_callout(
        &self,
        path: &Path,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let display_path = path.display().to_string();
        let copy_path = display_path.clone();
        let info = div()
            .flex()
            .items_center()
            .gap_2()
            .min_w_0()
            .flex_1()
            .child(
                self.icons
                    .icon(AppIcon::ReadyOk, true)
                    .size(px(14.))
                    .text_color(tokens.ok),
            )
            .child(
                div()
                    .flex_none()
                    .text_size(px(12.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(tokens.label)
                    .child("Saved screenshot:"),
            )
            .child(mono_code_chip(
                display_path,
                self.typography.mono_family.clone(),
                tokens,
            ));

        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(10.))
            .rounded(px(10.))
            .bg(tokens.inset)
            .border_1()
            .border_color(tokens.separator)
            .child(info)
            .child(render_screenshot_callout_actions(copy_path, tokens, cx))
    }

    fn render_simulators_body(
        &self,
        snap: &DaemonShellSnapshot,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let is_macos = snap.doctor.os == "macos";
        match &self.sim_ui.load_state {
            SimulatorsLoadState::Idle | SimulatorsLoadState::Loading => {
                cupertino_settings_group(tokens).child(
                    div()
                        .px_4()
                        .py(px(18.))
                        .text_size(px(12.5))
                        .text_color(tokens.label_secondary)
                        .child("Checking available simulators…"),
                )
            }
            SimulatorsLoadState::Unavailable(err) => {
                self.render_simulators_unavailable_card(is_macos, err, tokens, cx)
            }
            SimulatorsLoadState::Ready if self.sim_ui.devices.is_empty() => {
                if self.sim_ui.create_open {
                    div()
                } else {
                    self.render_simulators_empty_card(tokens, cx)
                }
            }
            SimulatorsLoadState::Ready => self.render_grouped_device_lists(is_macos, tokens, cx),
        }
    }

    fn render_simulators_unavailable_card(
        &self,
        is_macos: bool,
        raw_error: &str,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let locked = self.sim_ui.is_locked();
        match classify_sim_unavailable(is_macos, raw_error) {
            SimUnavailableKind::LinuxEngineMissing => {
                self.render_linux_engine_missing_card(tokens, cx)
            }
            SimUnavailableKind::BackendError => div()
                .flex()
                .flex_col()
                .gap_3()
                .child(cupertino_inline_error(
                    raw_error.to_owned(),
                    self.icons.icon(AppIcon::Error, true),
                    tokens,
                ))
                .child(
                    div().flex().child(
                        cupertino_button(
                            "sim-error-retry",
                            CupertinoButtonLabel::Text("Try Again"),
                            CupertinoButtonVariant::Bordered,
                            CupertinoButtonSize::Medium,
                            locked,
                            tokens,
                        )
                        .when(!locked, |btn| {
                            btn.on_click(cx.listener(|this, _, _, cx| {
                                this.trigger_simulators_refresh(false, cx);
                            }))
                        }),
                    ),
                ),
        }
    }

    fn render_install_xsim_button(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> gpui_kit::Stateful<Div> {
        let install_locked = self.sim_ui.is_locked() || self.is_component_action_locked();
        let installing = self
            .busy_component
            .as_ref()
            .is_some_and(|op| op.component == ComponentId::Xsim.as_str());
        cupertino_button(
            "sim-install-xsim",
            CupertinoButtonLabel::Text(if installing {
                "Installing…"
            } else {
                "Install xsim"
            }),
            CupertinoButtonVariant::Filled,
            CupertinoButtonSize::Large,
            install_locked,
            tokens,
        )
        .when(!install_locked, |btn| {
            btn.on_click(cx.listener(|this, _, window, cx| {
                this.trigger_component_install(
                    ComponentId::Xsim,
                    ComponentLogOrigin::Simulators,
                    window,
                    cx,
                );
            }))
        })
    }

    fn render_linux_engine_missing_card(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let install_btn = self.render_install_xsim_button(tokens, cx);
        let copy_btn = cupertino_button(
            "sim-install-cmd-copy",
            CupertinoButtonLabel::Text("Copy"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .on_click(cx.listener(|_this, _, window, cx| {
            cx.write_to_clipboard(ClipboardItem::new_string(String::from(
                "xtoolbox install xsim",
            )));
            Self::push_status_toast(
                window,
                cx,
                true,
                "Simulator",
                String::from("Copied install command to clipboard."),
            );
        }))
        .into_any_element();

        cupertino_settings_group(tokens).child(
            div()
                .flex()
                .flex_col()
                .gap_3()
                .px_4()
                .py(px(14.))
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(tokens.label)
                        .child("xsim is not installed yet"),
                )
                .child(
                    div()
                        .text_size(px(12.))
                        .line_height(px(17.))
                        .text_color(tokens.label_secondary)
                        .child(
                            "Simulator devices appear here once xsim and an iOS simulator \
                             runtime are installed. Install xsim here, choose your container \
                             engine below, and fetch a runtime in Xcode & Runtimes. You can \
                             also install it from Terminal:",
                        ),
                )
                .child(div().flex().child(install_btn))
                .child(command_drawer_well(
                    "xtoolbox install xsim",
                    self.typography.mono_family.clone(),
                    copy_btn,
                    tokens,
                )),
        )
    }

    fn render_simulators_empty_card(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let locked = self.sim_ui.is_locked();
        cupertino_settings_group(tokens).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .px_4()
                .py(px(16.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .min_w_0()
                        .flex_1()
                        .child(
                            div()
                                .text_size(px(13.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(tokens.label)
                                .child("No simulators created yet"),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(tokens.label_secondary)
                                .child("Create a simulator device to boot and test iOS apps."),
                        ),
                )
                .child(
                    cupertino_button(
                        "sim-empty-new",
                        CupertinoButtonLabel::Text("New Simulator"),
                        CupertinoButtonVariant::Filled,
                        CupertinoButtonSize::Medium,
                        locked,
                        tokens,
                    )
                    .when(!locked, |btn| {
                        btn.on_click(cx.listener(|this, _, window, cx| {
                            this.open_sim_creator(window, cx);
                        }))
                    }),
                ),
        )
    }

    fn render_grouped_device_lists(
        &self,
        is_macos: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let raw_query = self.sim_ui.search_input.read(cx).value();
        let filtered = filter_sim_devices(
            &self.sim_ui.devices,
            self.sim_ui.state_filter,
            raw_query.as_ref(),
            is_macos,
        );
        let filter_bar = render_sim_filter_bar(
            &SimFilterBarProps {
                search_input: &self.sim_ui.search_input,
                state_filter: self.sim_ui.state_filter,
                is_macos,
                matched_count: filtered.len(),
                total_count: self.sim_ui.devices.len(),
            },
            self.icons.icon(AppIcon::Search, false),
            tokens,
            cx,
        );
        let mut stack = div().flex().flex_col().gap_4().child(filter_bar);
        if filtered.is_empty() {
            return stack.child(render_filtered_empty_card(tokens, cx));
        }

        let groups = group_device_refs_by_runtime(&filtered);
        let platform = if is_macos {
            SimHostPlatform::MacOs
        } else {
            SimHostPlatform::Linux
        };
        for (runtime_id, list) in groups {
            stack = stack.child(self.render_runtime_device_group(
                &runtime_id,
                list,
                platform,
                tokens,
                cx,
            ));
        }
        stack
    }

    fn render_runtime_device_group(
        &self,
        runtime_id: &str,
        list: Vec<&SimDeviceSummary>,
        platform: SimHostPlatform,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let actions_locked = self.sim_ui.is_locked();
        let heading = format_runtime_heading(runtime_id);
        let total = list.len();
        let mut card = cupertino_settings_group(tokens);
        for (idx, device) in list.into_iter().enumerate() {
            let confirm_action = match self.sim_ui.pending_confirm.as_ref() {
                Some(PendingSimConfirm::Device { udid, action }) if udid == &device.udid => {
                    Some(*action)
                }
                _ => None,
            };
            card = card.child(self.render_device_row(
                &DeviceRowView {
                    device,
                    platform,
                    actions_locked,
                    device_drawer: self.sim_ui.device_drawer.as_ref(),
                    confirm_action,
                    show_divider: idx + 1 < total,
                },
                tokens,
                cx,
            ));
        }
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading(&heading, tokens))
            .child(card)
    }

    fn render_device_row(
        &self,
        row: &DeviceRowView<'_>,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let device = row.device;
        let phase = classify_device_phase(device, row.platform == SimHostPlatform::MacOs);
        let leading = self.render_device_leading(device, phase, tokens);

        div()
            .flex()
            .flex_col()
            .when(row.show_divider, |this| {
                this.border_b_1().border_color(tokens.separator)
            })
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .px_4()
                    .py(px(10.))
                    .child(leading)
                    .child(render_device_actions(row, phase, tokens, cx)),
            )
            .when_some(row.confirm_action, |this, action| {
                this.child(render_inline_confirm_bar(
                    device,
                    action,
                    row.actions_locked,
                    self.icons.icon(AppIcon::Warning, true),
                    tokens,
                    cx,
                ))
            })
            .when_some(
                self.render_matching_device_drawer(
                    device,
                    row.device_drawer,
                    row.actions_locked,
                    tokens,
                    cx,
                ),
                ParentElement::child,
            )
    }

    fn render_matching_device_drawer(
        &self,
        device: &SimDeviceSummary,
        drawer: Option<&DeviceDrawer>,
        locked: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Option<Div> {
        match drawer? {
            DeviceDrawer::Clone { udid } if udid == &device.udid => Some(render_clone_drawer(
                &CloneDrawerProps {
                    clone_name_input: &self.sim_ui.clone_name_input,
                    locked,
                },
                tokens,
                cx,
            )),
            DeviceDrawer::Tools { udid, tab } if udid == &device.udid => Some(render_tools_drawer(
                &ToolsDrawerProps {
                    udid: &device.udid,
                    tab: *tab,
                    apps_state: &self.sim_ui.apps_state,
                    apps_filter: self.sim_ui.apps_filter,
                    open_url_input: &self.sim_ui.open_url_input,
                    mono_family: &self.typography.mono_family,
                    locked,
                },
                self.icons.icon(AppIcon::Error, true),
                tokens,
                cx,
            )),
            _ => None,
        }
    }

    fn render_device_leading(
        &self,
        device: &SimDeviceSummary,
        phase: SimDevicePhase,
        tokens: &CupertinoTokens,
    ) -> Div {
        let state_color = device_state_color(phase, tokens);
        let state_label = if device.available {
            device.state.as_str()
        } else {
            "Unavailable"
        };
        let label_col = div()
            .flex()
            .flex_col()
            .gap(px(3.))
            .min_w_0()
            .flex_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(tokens.label)
                            .child(device.name.clone()),
                    )
                    .child(cupertino_pill(state_label, state_color, tokens)),
            )
            .child(div().flex().child(mono_code_chip(
                short_udid_prefix(&device.udid),
                self.typography.mono_family.clone(),
                tokens,
            )));
        let device_icon_color = if state_color == tokens.accent {
            tokens.accent_text
        } else {
            state_color
        };
        div()
            .flex()
            .items_center()
            .gap_3()
            .min_w(px(180.))
            .flex_1()
            .child(
                self.icons
                    .icon(AppIcon::Simulators, phase == SimDevicePhase::Booted)
                    .size(px(16.))
                    .text_color(device_icon_color),
            )
            .child(label_col)
    }

    /// The iOS runtimes row: it offers the update of outdated runtimes first.
    fn render_runtimes_row(
        &self,
        snap: &DaemonShellSnapshot,
        show_divider: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let outdated = self.setup_ui.host_probe.outdated_runtimes;
        let refreshing = self.is_refreshing_runtimes();
        if !refreshing && !needs_runtime_refresh(Some(snap), outdated) {
            return render_prepared_runtimes_row(snap, show_divider, tokens, cx);
        }
        let button = runtime_refresh_button(
            "sim-env-runtimes-refresh",
            ComponentLogOrigin::Simulators,
            refreshing,
            self.is_component_action_locked(),
            tokens,
            cx,
        );
        cupertino_settings_row(
            "iOS runtimes",
            &runtime_refresh_detail(outdated, refreshing),
            button.into_any_element(),
            show_divider,
            tokens,
        )
    }

    fn render_simulators_env_section(
        &self,
        snap: &DaemonShellSnapshot,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Option<Div> {
        if snap.doctor.os == "macos" {
            return render_macos_runtimes_section(
                &self.sim_ui.runtimes,
                self.sim_ui.runtimes_error.as_deref(),
                tokens,
            );
        }
        let has_pool = self.sim_ui.pool.is_some();
        let locked = self.sim_ui.is_locked();
        let mut group = cupertino_settings_group(tokens)
            .child(render_linux_engine_row(snap, locked, tokens, cx))
            .child(self.render_runtimes_row(snap, has_pool, tokens, cx));
        match self.sim_ui.pool.as_ref() {
            Some(SimPoolState::Ready(pool)) => {
                let pending_release_lease = match self.sim_ui.pending_confirm.as_ref() {
                    Some(PendingSimConfirm::PoolLease { lease_id }) => Some(lease_id.as_str()),
                    _ => None,
                };
                let pool_rows = render_pool_section_rows(
                    pool,
                    pending_release_lease,
                    locked,
                    &self.typography.mono_family,
                    &self.icons.icon(AppIcon::Warning, true),
                    tokens,
                    cx,
                );
                group = group.children(pool_rows);
            }
            Some(SimPoolState::Unavailable(reason)) => {
                group = group.child(render_pool_unavailable_row(reason, tokens));
            }
            None => {}
        }
        Some(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(section_heading("Simulator Environment", tokens))
                .child(group),
        )
    }
}

fn render_inline_confirm_bar(
    device: &SimDeviceSummary,
    action: PendingSimAction,
    locked: bool,
    warn_icon: Icon,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut bg = tokens.err;
    bg.a = 0.08;
    let prompt = match action {
        PendingSimAction::Erase => {
            format!("Erase all apps and settings on {}?", device.name)
        }
        PendingSimAction::Delete => format!("Permanently delete simulator {}?", device.name),
        PendingSimAction::ResetKeychain => format!(
            "Reset simulator keychain and custom certificates on {}?",
            device.name
        ),
    };
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .px_4()
        .py(px(9.))
        .bg(bg)
        .border_t_1()
        .border_color(tokens.separator)
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .min_w_0()
                .flex_1()
                .child(warn_icon.size(px(14.)).text_color(tokens.err))
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .text_size(px(12.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(tokens.label)
                        .child(prompt),
                ),
        )
        .child(render_inline_confirm_buttons(action, locked, tokens, cx))
}

fn render_inline_confirm_buttons(
    action: PendingSimAction,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap_2()
        .child(
            cupertino_button(
                "sim-confirm-cancel",
                CupertinoButtonLabel::Text("Cancel"),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                locked,
                tokens,
            )
            .when(!locked, |btn| {
                btn.on_click(cx.listener(|this, _, window, cx| {
                    this.sim_ui.pending_confirm = None;
                    this.focus_handle.focus(window, cx);
                    cx.notify();
                }))
            }),
        )
        .child(
            cupertino_tinted_button(
                "sim-confirm-proceed",
                action.confirm_label(),
                tokens.err,
                locked,
                tokens,
            )
            .when(!locked, |btn| {
                btn.on_click(cx.listener(|this, _, window, cx| {
                    this.confirm_pending_sim_action(window, cx);
                }))
            }),
        )
}

fn render_sim_service_card(
    offline_err: Option<&str>,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let (title, detail) = match offline_err {
        Some(_) => (
            "Background Service Unavailable",
            String::from(
                "Could not reach the local simulator service. Click Reconnect to try again.",
            ),
        ),
        None => (
            "Connecting to Background Service…",
            String::from("Waiting for the local service before querying simulators."),
        ),
    };
    cupertino_settings_group(tokens).child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(14.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .min_w_0()
                    .flex_1()
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(tokens.label)
                            .child(title),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(tokens.label_secondary)
                            .child(detail),
                    ),
            )
            .when(offline_err.is_some(), |this| {
                this.child(
                    cupertino_button(
                        "sim-service-retry",
                        CupertinoButtonLabel::Text("Reconnect"),
                        CupertinoButtonVariant::Bordered,
                        CupertinoButtonSize::Medium,
                        false,
                        tokens,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.trigger_daemon_connect(true, cx);
                    })),
                )
            }),
    )
}

fn render_new_sim_toggle_btn(
    create_open: bool,
    variant: CupertinoButtonVariant,
    disabled: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> impl IntoElement {
    cupertino_button(
        "sim-header-new",
        CupertinoButtonLabel::Text(if create_open {
            "Cancel"
        } else {
            "New Simulator"
        }),
        variant,
        CupertinoButtonSize::Medium,
        disabled,
        tokens,
    )
    .when(!disabled, |btn| {
        btn.on_click(cx.listener(|this, _, window, cx| {
            if this.sim_ui.create_open {
                this.sim_ui.create_open = false;
                this.focus_handle.focus(window, cx);
                cx.notify();
            } else {
                this.open_sim_creator(window, cx);
            }
        }))
    })
}

fn creator_notice_row(message: &'static str, tokens: &CupertinoTokens) -> Div {
    div()
        .px_4()
        .py(px(8.))
        .border_b_1()
        .border_color(tokens.separator)
        .text_size(px(11.5))
        .text_color(tokens.warn)
        .child(message)
}

fn render_create_footer(
    locked: bool,
    submit_incompatible: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let submit_disabled = locked || submit_incompatible;
    div()
        .flex()
        .items_center()
        .justify_end()
        .gap_2()
        .px_4()
        .py(px(10.))
        .child(
            cupertino_button(
                "sim-create-cancel",
                CupertinoButtonLabel::Text("Cancel"),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Large,
                locked,
                tokens,
            )
            .when(!locked, |btn| {
                btn.on_click(cx.listener(|this, _, window, cx| {
                    this.sim_ui.create_open = false;
                    this.focus_handle.focus(window, cx);
                    cx.notify();
                }))
            }),
        )
        .child(
            cupertino_button(
                "sim-create-submit",
                CupertinoButtonLabel::Text(if locked { "Working…" } else { "Create" }),
                CupertinoButtonVariant::Filled,
                CupertinoButtonSize::Large,
                submit_disabled,
                tokens,
            )
            .when(!submit_disabled, |btn| {
                btn.on_click(cx.listener(|this, _, window, cx| {
                    this.submit_create_simulator(window, cx);
                }))
            }),
        )
}

fn render_screenshot_callout_actions(
    copy_path: String,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap_2()
        .child(
            cupertino_button(
                "sim-screenshot-copy",
                CupertinoButtonLabel::Text("Copy Path"),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                false,
                tokens,
            )
            .on_click(cx.listener(move |_this, _, window, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(copy_path.clone()));
                AppShellWindow::push_status_toast(
                    window,
                    cx,
                    true,
                    "Screenshot",
                    String::from("Copied screenshot path to clipboard."),
                );
            })),
        )
        .child(
            cupertino_button(
                "sim-screenshot-dismiss",
                CupertinoButtonLabel::Text("Dismiss"),
                CupertinoButtonVariant::Borderless,
                CupertinoButtonSize::Medium,
                false,
                tokens,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.sim_ui.last_screenshot_path = None;
                cx.notify();
            })),
        )
}

fn render_device_actions(
    row: &DeviceRowView<'_>,
    phase: SimDevicePhase,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let device = row.device;
    let locked = row.actions_locked;
    match phase {
        SimDevicePhase::Unavailable => {
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap_2()
                .child(render_confirm_device_button(
                    device,
                    PendingSimAction::Delete,
                    locked,
                    tokens,
                    cx,
                ))
        }
        SimDevicePhase::Booted => render_booted_device_actions(row, tokens, cx),
        SimDevicePhase::Standby => render_standby_device_actions(device, locked, tokens, cx),
        SimDevicePhase::Shutdown => render_shutdown_device_actions(row, tokens, cx),
        SimDevicePhase::Transitional => div()
            .flex()
            .flex_none()
            .items_center()
            .child(cupertino_pill("Updating…", tokens.label_secondary, tokens)),
    }
}

fn render_booted_device_actions(
    row: &DeviceRowView<'_>,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let device = row.device;
    let locked = row.actions_locked;
    let udid = device.udid.clone();
    let tools_open = matches!(
        row.device_drawer,
        Some(DeviceDrawer::Tools { udid: active, .. }) if active == &device.udid
    );

    div()
        .flex()
        .flex_wrap()
        .justify_end()
        .items_center()
        .gap_2()
        .when(row.platform == SimHostPlatform::Linux, |this| {
            this.child(render_op_device_button(
                DeviceOpBtn {
                    id: format!("sim-viewer-{}", device.udid),
                    label: "Viewer",
                    udid: udid.clone(),
                    busy_label: "Launching viewer…",
                    op: SimDeviceOp::Viewer,
                },
                locked,
                tokens,
                cx,
            ))
            .child(render_op_device_button(
                DeviceOpBtn {
                    id: format!("sim-standby-{}", device.udid),
                    label: "Standby",
                    udid: udid.clone(),
                    busy_label: "Entering standby…",
                    op: SimDeviceOp::Standby,
                },
                locked,
                tokens,
                cx,
            ))
        })
        .child(render_run_app_button(&udid, locked, tokens, cx))
        .child(render_screenshot_button(&udid, locked, tokens, cx))
        .child(render_tools_toggle_button(
            &udid, tools_open, locked, tokens, cx,
        ))
        .child(render_op_device_button(
            DeviceOpBtn {
                id: format!("sim-shutdown-{}", device.udid),
                label: "Shut Down",
                udid,
                busy_label: "Shutting down simulator…",
                op: SimDeviceOp::Shutdown,
            },
            locked,
            tokens,
            cx,
        ))
}

fn render_run_app_button(
    udid: &str,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> impl IntoElement {
    let u_run = udid.to_owned();
    cupertino_button(
        SharedString::from(format!("sim-run-app-{udid}")),
        CupertinoButtonLabel::Text("Run App…"),
        CupertinoButtonVariant::Bordered,
        CupertinoButtonSize::Medium,
        locked,
        tokens,
    )
    .when(!locked, |btn| {
        btn.on_click(cx.listener(move |this, _, window, cx| {
            this.trigger_run_app_picker(u_run.clone(), window, cx);
        }))
    })
}

fn render_screenshot_button(
    udid: &str,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> impl IntoElement {
    let u_shot = udid.to_owned();
    cupertino_button(
        SharedString::from(format!("sim-shot-{udid}")),
        CupertinoButtonLabel::Text("Screenshot"),
        CupertinoButtonVariant::Bordered,
        CupertinoButtonSize::Medium,
        locked,
        tokens,
    )
    .when(!locked, |btn| {
        btn.on_click(cx.listener(move |this, _, window, cx| {
            this.trigger_sim_screenshot(u_shot.clone(), window, cx);
        }))
    })
}

fn render_tools_toggle_button(
    udid: &str,
    tools_open: bool,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> impl IntoElement {
    let u_tools = udid.to_owned();
    cupertino_button(
        SharedString::from(format!("sim-tools-{udid}")),
        CupertinoButtonLabel::Text(if tools_open { "Hide Tools" } else { "Tools" }),
        CupertinoButtonVariant::Bordered,
        CupertinoButtonSize::Medium,
        locked,
        tokens,
    )
    .when(!locked, |btn| {
        btn.on_click(cx.listener(move |this, _, window, cx| {
            this.toggle_tools_drawer(u_tools.clone(), window, cx);
        }))
    })
}

fn render_clone_toggle_button(
    device: &SimDeviceSummary,
    clone_open: bool,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> impl IntoElement {
    let u_clone = device.udid.clone();
    let name_clone = device.name.clone();
    cupertino_button(
        SharedString::from(format!("sim-clone-{}", device.udid)),
        CupertinoButtonLabel::Text(if clone_open { "Cancel Clone" } else { "Clone" }),
        CupertinoButtonVariant::Bordered,
        CupertinoButtonSize::Medium,
        locked,
        tokens,
    )
    .when(!locked, |btn| {
        btn.on_click(cx.listener(move |this, _, window, cx| {
            this.toggle_clone_drawer(u_clone.clone(), &name_clone, window, cx);
        }))
    })
}

fn render_standby_device_actions(
    device: &SimDeviceSummary,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let u_resume = device.udid.clone();
    div()
        .flex()
        .flex_wrap()
        .justify_end()
        .items_center()
        .gap_2()
        .child(
            cupertino_tinted_button(
                SharedString::from(format!("sim-resume-{}", device.udid)),
                "Resume",
                tokens.accent,
                locked,
                tokens,
            )
            .when(!locked, |btn| {
                btn.on_click(cx.listener(move |this, _, window, cx| {
                    this.trigger_sim_device_action(
                        u_resume.clone(),
                        "Resuming simulator…",
                        SimDeviceOp::Boot { fresh: false },
                        window,
                        cx,
                    );
                }))
            }),
        )
        .child(render_run_app_button(&device.udid, locked, tokens, cx))
        .child(render_op_device_button(
            DeviceOpBtn {
                id: format!("sim-shutdown-{}", device.udid),
                label: "Shut Down",
                udid: device.udid.clone(),
                busy_label: "Shutting down simulator…",
                op: SimDeviceOp::Shutdown,
            },
            locked,
            tokens,
            cx,
        ))
}

fn render_shutdown_device_actions(
    row: &DeviceRowView<'_>,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let device = row.device;
    let locked = row.actions_locked;
    let u_boot = device.udid.clone();
    let clone_open = matches!(
        row.device_drawer,
        Some(DeviceDrawer::Clone { udid: active }) if active == &device.udid
    );
    div()
        .flex()
        .flex_wrap()
        .justify_end()
        .items_center()
        .gap_2()
        .child(
            cupertino_tinted_button(
                SharedString::from(format!("sim-boot-{}", device.udid)),
                "Boot",
                tokens.accent,
                locked,
                tokens,
            )
            .when(!locked, |btn| {
                btn.on_click(cx.listener(move |this, _, window, cx| {
                    this.trigger_sim_device_action(
                        u_boot.clone(),
                        "Booting simulator…",
                        SimDeviceOp::Boot { fresh: false },
                        window,
                        cx,
                    );
                }))
            }),
        )
        .when(row.platform == SimHostPlatform::Linux, |this| {
            this.child(render_op_device_button(
                DeviceOpBtn {
                    id: format!("sim-prewarm-{}", device.udid),
                    label: "Prewarm",
                    udid: device.udid.clone(),
                    busy_label: "Prewarming simulator…",
                    op: SimDeviceOp::Prewarm,
                },
                locked,
                tokens,
                cx,
            ))
        })
        .child(render_run_app_button(&device.udid, locked, tokens, cx))
        .child(render_clone_toggle_button(
            device, clone_open, locked, tokens, cx,
        ))
        .child(render_confirm_device_button(
            device,
            PendingSimAction::Erase,
            locked,
            tokens,
            cx,
        ))
        .child(render_confirm_device_button(
            device,
            PendingSimAction::Delete,
            locked,
            tokens,
            cx,
        ))
}

fn render_op_device_button(
    btn_cfg: DeviceOpBtn,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> AnyElement {
    let udid = btn_cfg.udid;
    let busy_label = btn_cfg.busy_label;
    let op = btn_cfg.op;
    cupertino_button(
        SharedString::from(btn_cfg.id),
        CupertinoButtonLabel::Text(btn_cfg.label),
        CupertinoButtonVariant::Bordered,
        CupertinoButtonSize::Medium,
        locked,
        tokens,
    )
    .when(!locked, |btn| {
        btn.on_click(cx.listener(move |this, _, window, cx| {
            this.trigger_sim_device_action(udid.clone(), busy_label, op, window, cx);
        }))
    })
    .into_any_element()
}

fn render_confirm_device_button(
    device: &SimDeviceSummary,
    action: PendingSimAction,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> AnyElement {
    let udid = device.udid.clone();
    let variant = match action {
        PendingSimAction::Erase => CupertinoButtonVariant::Bordered,
        PendingSimAction::Delete | PendingSimAction::ResetKeychain => {
            CupertinoButtonVariant::Borderless
        }
    };
    let el = cupertino_button(
        SharedString::from(format!("sim-{action:?}-{}", device.udid)),
        CupertinoButtonLabel::Text(action.button_label()),
        variant,
        CupertinoButtonSize::Medium,
        locked,
        tokens,
    )
    .when(
        !locked
            && matches!(
                action,
                PendingSimAction::Delete | PendingSimAction::ResetKeychain
            ),
        |btn| btn.text_color(tokens.err),
    )
    .when(!locked, |btn| {
        btn.on_click(cx.listener(move |this, _, window, cx| {
            this.arm_sim_confirm(
                PendingSimConfirm::Device {
                    udid: udid.clone(),
                    action,
                },
                window,
                cx,
            );
        }))
    });
    el.into_any_element()
}

fn render_linux_engine_row(
    snap: &DaemonShellSnapshot,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let current = snap
        .status
        .container_engine
        .as_deref()
        .and_then(ContainerEngine::parse);
    let mut bar = cupertino_segmented_bar(tokens);
    for engine in [ContainerEngine::Podman, ContainerEngine::Docker] {
        let active = current == Some(engine);
        bar = bar.child(
            cupertino_segment_button(
                SharedString::from(format!("sim-env-engine-{}", engine.as_str())),
                engine_label(engine),
                active,
                tokens,
            )
            .when(!locked && !active, |btn| {
                btn.on_click(cx.listener(move |this, _, window, cx| {
                    this.set_container_engine_from_simulators(engine, window, cx);
                }))
            }),
        );
    }
    cupertino_settings_row(
        "Container engine",
        "Container engine used for Linux simulators",
        bar.into_any_element(),
        true,
        tokens,
    )
}

fn render_prepared_runtimes_row(
    snap: &DaemonShellSnapshot,
    show_divider: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let dmg_count = snap
        .apple_artifacts
        .iter()
        .filter(|art| art.kind == AppleArtifactKind::SimulatorRuntimeDmg)
        .count();
    let desc = if snap.prepared_runtimes_error.is_some() {
        String::from("Could not inspect prepared simulator runtimes — retry connection.")
    } else if snap.prepared_runtimes.is_empty() {
        if snap.apple_artifacts_error.is_some() {
            String::from("Could not inspect saved runtime archives — retry connection.")
        } else {
            match dmg_count {
                0 => String::from("None prepared yet — fetch an iOS runtime in Xcode & Runtimes"),
                1 => String::from("1 iOS runtime archive downloaded, not prepared yet"),
                n => format!("{n} iOS runtime archives downloaded, none prepared yet"),
            }
        }
    } else {
        let labels: Vec<String> = snap
            .prepared_runtimes
            .iter()
            .map(|rt| format!("iOS {}", rt.version))
            .collect();
        format!("Prepared: {}", labels.join(", "))
    };
    let has_inventory_err = snap.prepared_runtimes_error.is_some()
        || (snap.prepared_runtimes.is_empty() && snap.apple_artifacts_error.is_some());
    let action = if has_inventory_err {
        cupertino_button(
            "sim-env-runtimes-retry",
            CupertinoButtonLabel::Text("Retry"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.trigger_daemon_connect(true, cx);
        }))
        .into_any_element()
    } else {
        cupertino_button(
            "sim-env-manage-runtimes",
            CupertinoButtonLabel::Text("Xcode & Runtimes…"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.select_section(NavSection::AppleStore, cx);
        }))
        .into_any_element()
    };

    cupertino_settings_row("iOS runtimes", &desc, action, show_divider, tokens)
}

const fn engine_label(engine: ContainerEngine) -> &'static str {
    match engine {
        ContainerEngine::Podman => "Podman",
        ContainerEngine::Docker => "Docker",
    }
}

fn render_macos_runtimes_section(
    runtimes: &[SimRuntimeSummary],
    runtimes_error: Option<&str>,
    tokens: &CupertinoTokens,
) -> Option<Div> {
    if runtimes.is_empty() {
        let err = runtimes_error?;
        return Some(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(section_heading("Installed Runtimes", tokens))
                .child(
                    cupertino_settings_group(tokens).child(div().px_4().py_1().child(
                        metadata_row("Status", format!("Unavailable ({err})"), false, tokens),
                    )),
                ),
        );
    }
    let total = runtimes.len();
    let mut group = cupertino_settings_group(tokens);
    for (idx, rt) in runtimes.iter().enumerate() {
        let value = match (rt.build_version.as_deref(), rt.available) {
            (Some(build), true) => format!("{build} · Available"),
            (Some(build), false) => format!("{build} · Unavailable"),
            (None, true) => String::from("Available"),
            (None, false) => String::from("Unavailable"),
        };
        group = group.child(div().px_4().py(px(2.)).child(metadata_row(
            &rt.name,
            value,
            idx + 1 < total,
            tokens,
        )));
    }
    Some(
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Installed Runtimes", tokens))
            .child(group),
    )
}

fn execute_sim_device_op(
    client: &DaemonClient,
    udid: &str,
    op: SimDeviceOp,
) -> Result<String, String> {
    match op {
        SimDeviceOp::Boot { fresh } => client
            .sim_boot(udid, fresh)
            .map(|_| String::from("Simulator booted."))
            .map_err(|err| format_sim_error_for_user(&SimErrorContext::DeviceAction, &err)),
        SimDeviceOp::Shutdown => client
            .sim_shutdown(udid)
            .map(|_| String::from("Simulator shut down."))
            .map_err(|err| format_sim_error_for_user(&SimErrorContext::DeviceAction, &err)),
        SimDeviceOp::Standby => client
            .sim_standby(udid)
            .map(|_| String::from("Simulator placed in standby."))
            .map_err(|err| format_sim_error_for_user(&SimErrorContext::DeviceAction, &err)),
        SimDeviceOp::Prewarm => client
            .sim_prewarm(udid)
            .map(|_| String::from("Simulator prewarmed."))
            .map_err(|err| format_sim_error_for_user(&SimErrorContext::DeviceAction, &err)),
        SimDeviceOp::Erase => client
            .sim_erase(udid)
            .map(|_| String::from("Simulator erased."))
            .map_err(|err| format_sim_error_for_user(&SimErrorContext::DeviceAction, &err)),
        SimDeviceOp::Delete => client
            .sim_delete(udid)
            .map(|_| String::from("Simulator deleted."))
            .map_err(|err| format_sim_error_for_user(&SimErrorContext::DeviceAction, &err)),
        SimDeviceOp::Viewer => client
            .sim_viewer(udid)
            .map(|launched| format!("Opened simulator viewer (PID {}).", launched.pid))
            .map_err(|err| format_sim_error_for_user(&SimErrorContext::DeviceAction, &err)),
        SimDeviceOp::ResetKeychain => client
            .sim_keychain(udid, SimKeychainAction::Reset, None)
            .map(|()| format_keychain_toast(SimKeychainAction::Reset))
            .map_err(|err| format_sim_error_for_user(&SimErrorContext::Keychain, &err)),
    }
}

fn header_summary_copy(
    load_state: &SimulatorsLoadState,
    devices: &[SimDeviceSummary],
    is_macos: bool,
    tokens: &CupertinoTokens,
) -> SimHeaderSummary {
    match load_state {
        SimulatorsLoadState::Idle | SimulatorsLoadState::Loading => SimHeaderSummary {
            pill_label: String::from("Checking"),
            pill_color: tokens.accent,
            title: "iOS Simulators",
            subtitle: String::from("Inspecting available simulator devices and runtimes…"),
        },
        SimulatorsLoadState::Unavailable(err) => {
            let missing_engine = matches!(
                classify_sim_unavailable(is_macos, err),
                SimUnavailableKind::LinuxEngineMissing
            );
            SimHeaderSummary {
                pill_label: String::from(if missing_engine {
                    "Not Installed"
                } else {
                    "Unavailable"
                }),
                pill_color: tokens.warn,
                title: "iOS Simulators",
                subtitle: String::from(if missing_engine {
                    "Install xsim to create and boot iOS simulators on Linux."
                } else if is_macos {
                    "Unable to query Xcode Simulator devices."
                } else {
                    "Unable to query Linux simulator devices."
                }),
            }
        }
        SimulatorsLoadState::Ready => ready_header_summary(devices, is_macos, tokens),
    }
}

fn ready_header_summary(
    devices: &[SimDeviceSummary],
    is_macos: bool,
    tokens: &CupertinoTokens,
) -> SimHeaderSummary {
    let total = devices.len();
    let booted = devices
        .iter()
        .filter(|dev| classify_device_phase(dev, is_macos) == SimDevicePhase::Booted)
        .count();
    let standby = devices
        .iter()
        .filter(|dev| classify_device_phase(dev, is_macos) == SimDevicePhase::Standby)
        .count();
    SimHeaderSummary {
        pill_label: format!("{total} device{}", if total == 1 { "" } else { "s" }),
        pill_color: if booted > 0 {
            tokens.ok
        } else {
            tokens.label_secondary
        },
        title: "iOS Simulators",
        subtitle: if total == 0 {
            String::from("No simulator devices yet — create one to get started.")
        } else if standby > 0 {
            format!("{booted} booted · {standby} standby")
        } else {
            format!("{booted} booted")
        },
    }
}

/// Returns available iOS runtimes suitable for creating iPhone / iPad simulators.
#[must_use]
pub(crate) fn creator_ios_runtimes(runtimes: &[SimRuntimeSummary]) -> Vec<&SimRuntimeSummary> {
    runtimes
        .iter()
        .filter(|rt| rt.available && is_ios_runtime(rt))
        .collect()
}

/// Reconciles active creator runtime and model selection after `sim.runtimes` refreshes.
///
/// While `create_open == true`, a vanished explicit `selected_runtime_id` is preserved so
/// creation remains safely disabled with a recovery notice instead of silently switching OS.
pub(crate) fn reconcile_creator_after_refresh(
    runtimes: &[SimRuntimeSummary],
    discovered: &[SimDeviceTypeInfo],
    create_open: bool,
    selected_runtime_id: &mut Option<String>,
    creator_family: &mut CreatorDeviceFamily,
    selected_device_type_id: &mut String,
) {
    if !create_open
        && let Some(selected_rt) = selected_runtime_id.as_deref()
        && !creator_ios_runtimes(runtimes)
            .iter()
            .any(|rt| rt.identifier == selected_rt)
    {
        *selected_runtime_id = None;
    }
    sync_creator_selection(
        runtimes,
        discovered,
        selected_runtime_id.as_deref(),
        creator_family,
        selected_device_type_id,
    );
}

/// Synchronizes creator family and selected device model against available runtime models.
pub(crate) fn sync_creator_selection(
    runtimes: &[SimRuntimeSummary],
    discovered: &[SimDeviceTypeInfo],
    selected_runtime_id: Option<&str>,
    creator_family: &mut CreatorDeviceFamily,
    selected_device_type_id: &mut String,
) {
    let models = resolve_creator_device_models(runtimes, discovered, selected_runtime_id);
    let families = available_creator_families(&models);
    if !families.contains(creator_family) {
        *creator_family = CreatorDeviceFamily::All;
    }
    let visible = creator_models_for_family(&models, *creator_family);
    let still_valid = visible
        .iter()
        .any(|model| model.identifier == *selected_device_type_id);
    if !still_valid && let Some(first) = visible.first().copied().or_else(|| models.first()) {
        selected_device_type_id.clone_from(&first.identifier);
    }
}

/// Maps `device` onto the UI lifecycle phase used for action gating and confirmations.
#[must_use]
pub(crate) fn classify_device_phase(device: &SimDeviceSummary, is_macos: bool) -> SimDevicePhase {
    if !device.available {
        return SimDevicePhase::Unavailable;
    }
    if device.state.eq_ignore_ascii_case("Booted") {
        SimDevicePhase::Booted
    } else if !is_macos && device.state.eq_ignore_ascii_case("Standby") {
        SimDevicePhase::Standby
    } else if device.state.eq_ignore_ascii_case("Shutdown") {
        SimDevicePhase::Shutdown
    } else {
        SimDevicePhase::Transitional
    }
}

/// Returns `true` when `device` may legally receive the confirmed `action`.
#[must_use]
pub(crate) fn is_device_eligible_for_confirm(
    device: &SimDeviceSummary,
    action: PendingSimAction,
) -> bool {
    match action {
        PendingSimAction::Erase => {
            device.available && device.state.eq_ignore_ascii_case("Shutdown")
        }
        PendingSimAction::Delete => {
            !device.available || device.state.eq_ignore_ascii_case("Shutdown")
        }
        PendingSimAction::ResetKeychain => {
            device.available && device.state.eq_ignore_ascii_case("Booted")
        }
    }
}

/// Classifies whether an unavailable simulator response on Linux is an uninstalled engine.
#[must_use]
pub(crate) fn classify_sim_unavailable(is_macos: bool, raw_error: &str) -> SimUnavailableKind {
    if is_macos {
        return SimUnavailableKind::BackendError;
    }
    let lower = raw_error.to_ascii_lowercase();
    if lower.contains("xsim is not installed")
        || lower.contains("cannot locate xsim")
        || lower.contains("noactiveversion")
    {
        SimUnavailableKind::LinuxEngineMissing
    } else {
        SimUnavailableKind::BackendError
    }
}

/// Formats a `CoreSimulator` runtime key such as `com.apple.CoreSimulator.SimRuntime.iOS-26-5`.
#[must_use]
pub(crate) fn format_runtime_heading(runtime_id: &str) -> String {
    let trimmed = runtime_id.trim();
    let short = trimmed
        .strip_prefix("com.apple.CoreSimulator.SimRuntime.")
        .unwrap_or(trimmed);
    if let Some((platform, version)) = short.split_once('-')
        && !platform.is_empty()
        && !version.is_empty()
    {
        return format!("{platform} {}", version.replace('-', "."));
    }
    trimmed.to_owned()
}

/// Groups borrowed device references by owning runtime identifier using canonical display order.
#[must_use]
pub(crate) fn group_device_refs_by_runtime<'a>(
    devices: &[&'a SimDeviceSummary],
) -> Vec<(String, Vec<&'a SimDeviceSummary>)> {
    let mut by_runtime: BTreeMap<String, Vec<&'a SimDeviceSummary>> = BTreeMap::new();
    for &device in devices {
        by_runtime
            .entry(device.runtime_id.clone())
            .or_default()
            .push(device);
    }
    let mut groups: Vec<(String, Vec<&'a SimDeviceSummary>)> = by_runtime.into_iter().collect();
    groups.sort_by(|left, right| compare_runtime_ids_desc(&left.0, &right.0));
    for (_, list) in &mut groups {
        list.sort_by(|left, right| {
            device_priority(left)
                .cmp(&device_priority(right))
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.udid.cmp(&right.udid))
        });
    }
    groups
}

fn device_priority(device: &SimDeviceSummary) -> u8 {
    if !device.available {
        return 3;
    }
    if device.state.eq_ignore_ascii_case("Booted") {
        0
    } else if device.state.eq_ignore_ascii_case("Standby") {
        1
    } else {
        2
    }
}

fn compare_runtime_ids_desc(left: &str, right: &str) -> Ordering {
    let (l_plat, l_ver) = runtime_sort_parts(left);
    let (r_plat, r_ver) = runtime_sort_parts(right);
    l_plat
        .cmp(&r_plat)
        .then_with(|| r_ver.cmp(&l_ver))
        .then_with(|| left.cmp(right))
}

fn runtime_sort_parts(runtime_id: &str) -> (String, Vec<u64>) {
    let short = runtime_id
        .trim()
        .strip_prefix("com.apple.CoreSimulator.SimRuntime.")
        .unwrap_or_else(|| runtime_id.trim());
    let Some((platform, ver)) = short.split_once('-') else {
        return (short.to_owned(), Vec::new());
    };
    let nums = ver
        .split(['-', '.'])
        .filter_map(|part| part.parse::<u64>().ok())
        .collect();
    (platform.to_owned(), nums)
}

/// Clears pending destructive confirmations, pool lease confirmations, or inline drawers
/// invalidated by a simulator refresh. Returns `true` when `device_drawer` was cleared.
pub(crate) fn reconcile_sim_targets_after_refresh(
    devices: &[SimDeviceSummary],
    pool: Option<&SimPoolState>,
    pending_confirm: &mut Option<PendingSimConfirm>,
    device_drawer: &mut Option<DeviceDrawer>,
) -> bool {
    let confirm_valid = match pending_confirm.as_ref() {
        None => true,
        Some(PendingSimConfirm::Device { udid, action }) => devices
            .iter()
            .any(|dev| dev.udid == *udid && is_device_eligible_for_confirm(dev, *action)),
        Some(PendingSimConfirm::PoolLease { lease_id }) => pool_contains_lease(pool, lease_id),
    };
    if !confirm_valid {
        *pending_confirm = None;
    }
    reconcile_device_drawer_after_refresh(devices, device_drawer)
}

/// Builds a collision-resistant screenshot destination path under `<cache_dir>/screenshots`.
#[must_use]
pub(crate) fn build_screenshot_output_path(
    cache_dir: &Path,
    udid: &str,
    unix_secs: u64,
    seq: u64,
) -> PathBuf {
    let short: String = udid
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .collect();
    let tag = if short.is_empty() {
        "device"
    } else {
        short.as_str()
    };
    cache_dir
        .join("screenshots")
        .join(format!("sim-{tag}-{unix_secs}-{seq}.png"))
}

/// Returns up to 8 UTF-8 characters of `udid` followed by an ellipsis when truncated.
#[must_use]
pub(crate) fn short_udid_prefix(udid: &str) -> String {
    let trimmed = udid.trim();
    if trimmed.chars().count() <= 8 {
        trimmed.to_owned()
    } else {
        let prefix: String = trimmed.chars().take(8).collect();
        format!("{prefix}…")
    }
}

const fn device_state_color(phase: SimDevicePhase, tokens: &CupertinoTokens) -> Hsla {
    match phase {
        SimDevicePhase::Booted => tokens.ok,
        SimDevicePhase::Standby => tokens.accent,
        SimDevicePhase::Unavailable => tokens.warn,
        SimDevicePhase::Shutdown | SimDevicePhase::Transitional => tokens.label_secondary,
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sim_dev(
        udid: &str,
        name: &str,
        state: &str,
        runtime_id: &str,
        available: bool,
    ) -> SimDeviceSummary {
        SimDeviceSummary {
            udid: udid.to_owned(),
            name: name.to_owned(),
            state: state.to_owned(),
            runtime_id: runtime_id.to_owned(),
            available,
        }
    }

    #[test]
    fn format_runtime_heading_normalizes_coresimulator_identifiers() {
        assert_eq!(
            format_runtime_heading("com.apple.CoreSimulator.SimRuntime.iOS-26-5"),
            "iOS 26.5"
        );
        assert_eq!(format_runtime_heading("iOS-18-4"), "iOS 18.4");
        assert_eq!(format_runtime_heading("custom"), "custom");
    }

    #[test]
    fn group_devices_by_runtime_sorts_booted_then_standby_then_shutdown() {
        let devices = [
            sim_dev(
                "U-SHUT",
                "Alpha",
                "Shutdown",
                "com.apple.CoreSimulator.SimRuntime.iOS-18-4",
                true,
            ),
            sim_dev(
                "U-STBY",
                "Beta",
                "Standby",
                "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
                true,
            ),
            sim_dev(
                "U-BOOT",
                "Gamma",
                "Booted",
                "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
                true,
            ),
        ];
        let refs: Vec<&SimDeviceSummary> = devices.iter().collect();
        let groups = group_device_refs_by_runtime(&refs);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].0, "com.apple.CoreSimulator.SimRuntime.iOS-26-5");
        assert_eq!(groups[0].1[0].udid, "U-BOOT");
        assert_eq!(groups[0].1[1].udid, "U-STBY");
        assert_eq!(groups[1].1[0].udid, "U-SHUT");
    }

    #[test]
    fn classify_device_phase_gates_standby_to_linux_and_keeps_transitional_readonly() {
        let standby = sim_dev("U1", "Phone", "Standby", "iOS-26-5", true);
        assert_eq!(
            classify_device_phase(&standby, false),
            SimDevicePhase::Standby
        );
        assert_eq!(
            classify_device_phase(&standby, true),
            SimDevicePhase::Transitional
        );

        for raw in ["Booting", "Shutting Down", "Creating"] {
            let trans = sim_dev("U2", "Phone", raw, "iOS-26-5", true);
            assert_eq!(
                classify_device_phase(&trans, false),
                SimDevicePhase::Transitional
            );
        }
        let unavail = sim_dev("U3", "Phone", "Shutdown", "iOS-26-5", false);
        assert_eq!(
            classify_device_phase(&unavail, true),
            SimDevicePhase::Unavailable
        );
    }

    #[test]
    fn classify_sim_unavailable_distinguishes_linux_missing_engine_from_macos() {
        assert_eq!(
            classify_sim_unavailable(false, "xsim is not installed. Run 'xtoolbox install xsim'."),
            SimUnavailableKind::LinuxEngineMissing
        );
        assert_eq!(
            classify_sim_unavailable(true, "xsim is not installed"),
            SimUnavailableKind::BackendError
        );
        assert_eq!(
            classify_sim_unavailable(false, "socket connection refused"),
            SimUnavailableKind::BackendError
        );
        assert_eq!(
            classify_sim_unavailable(false, "Could not load simulator devices."),
            SimUnavailableKind::BackendError
        );
        assert_eq!(
            classify_sim_unavailable(false, "xsim is not installed yet."),
            SimUnavailableKind::LinuxEngineMissing
        );
    }

    #[test]
    fn reconcile_sim_targets_clears_incompatible_device_confirm_and_drawer() {
        let booted = vec![sim_dev("U1", "Phone", "Booted", "iOS-26-5", true)];
        let mut erase_on_booted = Some(PendingSimConfirm::Device {
            udid: String::from("U1"),
            action: PendingSimAction::Erase,
        });
        let mut drawer = Some(DeviceDrawer::Tools {
            udid: String::from("U1"),
            tab: SimToolsTab::OpenUrl,
        });
        assert!(!reconcile_sim_targets_after_refresh(
            &booted,
            None,
            &mut erase_on_booted,
            &mut drawer,
        ));
        assert!(erase_on_booted.is_none());
        assert!(matches!(drawer, Some(DeviceDrawer::Tools { .. })));

        let shutdown = vec![sim_dev("U1", "Phone", "Shutdown", "iOS-26-5", true)];
        let mut erase_on_shutdown = Some(PendingSimConfirm::Device {
            udid: String::from("U1"),
            action: PendingSimAction::Erase,
        });
        assert!(reconcile_sim_targets_after_refresh(
            &shutdown,
            None,
            &mut erase_on_shutdown,
            &mut drawer,
        ));
        assert!(erase_on_shutdown.is_some());
        assert!(drawer.is_none());

        let unavail = vec![sim_dev("U1", "Phone", "Shutdown", "iOS-26-5", false)];
        let mut delete_on_unavail = Some(PendingSimConfirm::Device {
            udid: String::from("U1"),
            action: PendingSimAction::Delete,
        });
        assert!(!reconcile_sim_targets_after_refresh(
            &unavail,
            None,
            &mut delete_on_unavail,
            &mut drawer,
        ));
        assert!(delete_on_unavail.is_some());
    }

    #[test]
    fn reset_keychain_confirm_and_clone_drawer_enforce_lifecycle_eligibility() {
        let booted = sim_dev("U1", "Phone", "Booted", "iOS-26-5", true);
        let shutdown = sim_dev("U1", "Phone", "Shutdown", "iOS-26-5", true);
        let unavail_booted = sim_dev("U1", "Phone", "Booted", "iOS-26-5", false);

        assert!(is_device_eligible_for_confirm(
            &booted,
            PendingSimAction::ResetKeychain
        ));
        assert!(!is_device_eligible_for_confirm(
            &shutdown,
            PendingSimAction::ResetKeychain
        ));
        assert!(!is_device_eligible_for_confirm(
            &unavail_booted,
            PendingSimAction::ResetKeychain
        ));

        let mut confirm = Some(PendingSimConfirm::Device {
            udid: String::from("U1"),
            action: PendingSimAction::ResetKeychain,
        });
        let mut clone_drawer = Some(DeviceDrawer::Clone {
            udid: String::from("U1"),
        });
        assert!(reconcile_sim_targets_after_refresh(
            std::slice::from_ref(&booted),
            None,
            &mut confirm,
            &mut clone_drawer,
        ));
        assert!(confirm.is_some());
        assert!(clone_drawer.is_none());

        let mut shutdown_clone = Some(DeviceDrawer::Clone {
            udid: String::from("U1"),
        });
        assert!(!reconcile_sim_targets_after_refresh(
            std::slice::from_ref(&shutdown),
            None,
            &mut confirm,
            &mut shutdown_clone,
        ));
        assert!(confirm.is_none());
        assert!(shutdown_clone.is_some());
    }

    #[test]
    fn reconcile_sim_targets_clears_missing_or_invalid_pool_lease_confirm() {
        let pool = SimPoolState::Ready(crate::daemon::SimPoolStatusPayload {
            pool: Some(String::from("default")),
            available: 1,
            leased: 1,
            slots: vec![
                serde_json::json!({ "lease_id": "L-1", "state": "leased" }),
                serde_json::json!({ "lease_id": "-bad", "state": "leased" }),
            ],
        });
        let mut drawer = None;
        let mut matching = Some(PendingSimConfirm::PoolLease {
            lease_id: String::from("L-1"),
        });
        assert!(!reconcile_sim_targets_after_refresh(
            &[],
            Some(&pool),
            &mut matching,
            &mut drawer
        ));
        assert!(matching.is_some());

        let mut missing = Some(PendingSimConfirm::PoolLease {
            lease_id: String::from("L-GONE"),
        });
        assert!(!reconcile_sim_targets_after_refresh(
            &[],
            Some(&pool),
            &mut missing,
            &mut drawer
        ));
        assert!(missing.is_none());

        let mut dropped_pool = Some(PendingSimConfirm::PoolLease {
            lease_id: String::from("L-1"),
        });
        assert!(!reconcile_sim_targets_after_refresh(
            &[],
            None,
            &mut dropped_pool,
            &mut drawer
        ));
        assert!(dropped_pool.is_none());

        let mut invalid_flag = Some(PendingSimConfirm::PoolLease {
            lease_id: String::from("-bad"),
        });
        assert!(!reconcile_sim_targets_after_refresh(
            &[],
            Some(&pool),
            &mut invalid_flag,
            &mut drawer
        ));
        assert!(invalid_flag.is_none());
    }

    #[test]
    fn creator_ios_runtimes_excludes_non_ios_and_unavailable_entries() {
        let list = vec![
            SimRuntimeSummary {
                identifier: String::from("com.apple.CoreSimulator.SimRuntime.tvOS-26-0"),
                name: String::from("tvOS 26.0"),
                version: String::from("26.0"),
                build_version: None,
                platform: Some(String::from("tvOS")),
                supported_device_types: vec![],
                available: true,
            },
            SimRuntimeSummary {
                identifier: String::from("com.apple.CoreSimulator.SimRuntime.iOS-26-5"),
                name: String::from("iOS 26.5"),
                version: String::from("26.5"),
                build_version: None,
                platform: Some(String::from("iOS")),
                supported_device_types: vec![],
                available: true,
            },
            SimRuntimeSummary {
                identifier: String::from("com.apple.CoreSimulator.SimRuntime.iOS-18-4"),
                name: String::from("iOS 18.4"),
                version: String::from("18.4"),
                build_version: None,
                platform: Some(String::from("iOS")),
                supported_device_types: vec![],
                available: false,
            },
        ];
        let filtered = creator_ios_runtimes(&list);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].version, "26.5");
    }

    #[test]
    fn sync_creator_selection_tracks_supported_models_and_blocks_unknown_runtime() {
        let runtimes = vec![SimRuntimeSummary {
            identifier: String::from("com.apple.CoreSimulator.SimRuntime.iOS-17-5"),
            name: String::from("iOS 17.5"),
            version: String::from("17.5"),
            build_version: None,
            platform: Some(String::from("iOS")),
            supported_device_types: vec![SimDeviceTypeInfo::from_identifier(
                "com.apple.CoreSimulator.SimDeviceType.iPhone-15",
            )],
            available: true,
        }];
        let mut family = CreatorDeviceFamily::IPad;
        let mut selected = String::from(DEFAULT_SIM_DEVICE_TYPE_ID);
        sync_creator_selection(
            &runtimes,
            &[],
            Some("com.apple.CoreSimulator.SimRuntime.iOS-17-5"),
            &mut family,
            &mut selected,
        );
        assert_eq!(family, CreatorDeviceFamily::All);
        assert_eq!(selected, "com.apple.CoreSimulator.SimDeviceType.iPhone-15");

        let unknown_models = resolve_creator_device_models(&runtimes, &[], Some("unknown-rt"));
        assert_eq!(unknown_models, Vec::new());
        assert!(resolve_selected_creator_model(&unknown_models, &selected).is_none());
    }

    #[test]
    fn reconcile_creator_after_refresh_preserves_vanished_runtime_while_open() {
        let runtimes = vec![SimRuntimeSummary {
            identifier: String::from("com.apple.CoreSimulator.SimRuntime.iOS-26-5"),
            name: String::from("iOS 26.5"),
            version: String::from("26.5"),
            build_version: None,
            platform: Some(String::from("iOS")),
            supported_device_types: vec![SimDeviceTypeInfo::from_identifier(
                DEFAULT_SIM_DEVICE_TYPE_ID,
            )],
            available: true,
        }];
        let mut selected_rt = Some(String::from("com.apple.CoreSimulator.SimRuntime.iOS-17-5"));
        let mut family = CreatorDeviceFamily::All;
        let mut selected_model = String::from(DEFAULT_SIM_DEVICE_TYPE_ID);

        reconcile_creator_after_refresh(
            &runtimes,
            &[],
            true,
            &mut selected_rt,
            &mut family,
            &mut selected_model,
        );
        assert_eq!(
            selected_rt.as_deref(),
            Some("com.apple.CoreSimulator.SimRuntime.iOS-17-5")
        );
        assert_eq!(
            resolve_creator_device_models(&runtimes, &[], selected_rt.as_deref()),
            Vec::new()
        );

        reconcile_creator_after_refresh(
            &runtimes,
            &[],
            false,
            &mut selected_rt,
            &mut family,
            &mut selected_model,
        );
        assert_eq!(selected_rt, None);
        assert_ne!(
            resolve_creator_device_models(&runtimes, &[], selected_rt.as_deref()),
            Vec::new()
        );
    }

    #[test]
    fn resolve_new_simulator_name_and_screenshot_path_enforce_safety_bounds() {
        assert_eq!(
            resolve_new_simulator_name_for_model("   ", "iPhone 16 Pro").unwrap(),
            "iPhone 16 Pro"
        );
        assert!(resolve_new_simulator_name_for_model("-flag", "iPhone 17e").is_err());
        assert!(resolve_new_simulator_name_for_model("bad\nname", "iPhone 17e").is_err());
        let p1 = build_screenshot_output_path(Path::new("/tmp/cache"), "12AB-34CD-EF", 42, 1);
        let p2 = build_screenshot_output_path(Path::new("/tmp/cache"), "12AB-34CD-EF", 42, 2);
        assert_eq!(
            p1,
            PathBuf::from("/tmp/cache/screenshots/sim-12AB34CD-42-1.png")
        );
        assert_ne!(p1, p2);
        assert_eq!(short_udid_prefix("ééééééééextra"), "éééééééé…");
    }
}
