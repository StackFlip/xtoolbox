//! Milestone 2 full-window 5-step Setup Assistant (`Welcome -> iOS Build Tools ->
//! Terminal & Containers -> Xcode & Runtimes -> Setup Summary`), async action runners,
//! live `.part` download polling, and re-entry / dismissal handlers.
//!
//! Layout rule for every row in this file: text columns are `min_w_0 + flex_1`
//! so copy wraps inside its card, and trailing controls are `flex_none` so they
//! are never crushed or pushed out at the `820x540` minimum window size.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gpui_kit::assets::IconName;
use gpui_kit::component::Icon;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::switch::Switch;
use gpui_kit::{
    AnyElement, ClipboardItem, Div, FontWeight, Hsla, KeyDownEvent, PathPromptOptions,
    SharedString, Stateful, Window, div, prelude::*, px, relative,
};
use xtoolbox_core::apple_catalog::ArchFilter;
use xtoolbox_core::completions::CompletionShell;
use xtoolbox_core::doctor::CheckStatus;
use xtoolbox_core::setup::load_setup_state;
use xtoolbox_core::xsim::{
    ContainerEngine, RECOMMENDED_IOS_RUNTIME_X86_64, install_plan_for_distro,
};

use crate::daemon::{
    CancellableDownloadOutcome, DaemonShellSnapshot, connect_or_start_daemon,
    format_service_error_for_user, run_component_install_streaming,
    run_ios_runtime_download_cancellable, run_validated_pkexec_argv,
    run_validated_pkexec_argv_streaming, run_xcode_download_cancellable,
    run_xcode_sdk_install_streaming, sanitize_service_error_for_user,
};
use crate::prefs::{
    generate_shell_snippets, set_preferred_container_engine, set_preferred_ios_runtime,
    set_setup_dismissed, sync_cli_shims,
};
use crate::setup_flow::{
    ActiveAppleDownloadKind, AppleSignInIntent, AppleSignInStatus, AppleStorageTier,
    CMD_COMPLETIONS, CMD_CORE, CMD_ENGINE, CMD_SHELL, CMD_SIMULATOR, CMD_XCODE, CoreInstallItem,
    IOS_RUNTIME_DOWNLOAD_REQUIRED_BYTES, PendingAppleDelete, ResumableAppleDownload,
    ResumableAppleDownloads, RootMode, RuntimePicker, SetupHostProbe, SetupPane,
    SimulatorRuntimeReadiness, TaskStatus, XCODE_DOWNLOAD_REQUIRED_BYTES, XcodeReadiness,
    all_completions_installed, apple_storage_headroom_fraction, can_continue_core_components,
    classify_apple_storage, completion_cli_command, component_active_version,
    discard_resumable_apple_download, effective_doctor, engine_cli_command, fetch_runtime_options,
    format_gigabytes, format_resumable_progress, format_signed_in_label, has_doctor_failure,
    has_enough_disk_space, install_all_setup_completions, ios_download_arch_arg,
    ios_runtime_cli_command_for_arch, is_build_tools_ready, is_usbmuxd_ready, keyring_cli_command,
    missing_core_install_items, pkexec_keyring_argv, pkexec_usbmuxd_argv,
    poll_component_download_progress, resumable_download_fraction, resume_pane_for_state,
    runtime_readiness_for_arch, scan_resumable_apple_downloads, shell_source_command,
    usbmuxd_cli_command, xcode_readiness_state,
};
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::theme::phosphor_assets::BrandIconSize;
use crate::ui::components_view::{ActiveComponentOp, ComponentOpKind};
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, app_brand_icon,
    command_drawer_well, cupertino_button, cupertino_info_callout, cupertino_pill,
    cupertino_segment_button, cupertino_segmented_bar, cupertino_settings_group,
    cupertino_tinted_button, cupertino_warning_callout, inline_progress_bar, step_dots,
    tabular_font,
};
use crate::ui::nav::NavSection;
use crate::ui::shell_view::{
    AppShellWindow, ComponentLogOrigin, StartupSetupSync, StartupSyncSignal,
    should_show_component_log,
};
use crate::ui::upload_sign_view::shell_quote_arg;

const POLL_INTERVAL: Duration = Duration::from_millis(180);
const APPLE_DOWNLOAD_POLL_INTERVAL: Duration = Duration::from_millis(300);
pub(super) const LOG_POLL_INTERVAL: Duration = Duration::from_millis(80);
/// Bounded channel buffer for streaming CLI output lines before backpressure drops overflow.
pub(super) const STREAMING_LOG_CHANNEL_CAPACITY: usize = 256;

/// Visual transfer phase shared between the `Xcode` and `iOS Simulator Runtime` rows.
#[derive(Clone, Copy)]
enum DownloadRowPhase<'a> {
    Fresh,
    Active(Option<&'a ResumableAppleDownload>),
    Paused(&'a ResumableAppleDownload),
}

impl<'a> DownloadRowPhase<'a> {
    fn from_slot(
        active_kind: Option<ActiveAppleDownloadKind>,
        slot_kind: ActiveAppleDownloadKind,
        partial: Option<&'a ResumableAppleDownload>,
    ) -> Self {
        if active_kind == Some(slot_kind) {
            Self::Active(partial)
        } else if let Some(saved) = partial {
            Self::Paused(saved)
        } else {
            Self::Fresh
        }
    }

    const fn is_active(self) -> bool {
        matches!(self, Self::Active(_))
    }

    const fn is_paused(self) -> bool {
        matches!(self, Self::Paused(_))
    }
}

/// Shared UI state for the `Xcode SDK Archive` row.
struct XcodeRowView<'a> {
    readiness: XcodeReadiness,
    has_space: bool,
    xtool_installed: bool,
    drawer_open: bool,
    phase: DownloadRowPhase<'a>,
}

/// Shared UI state for the `iOS Simulator Runtime` row.
struct IosRuntimeRowView<'a> {
    short_label: &'a str,
    readiness: SimulatorRuntimeReadiness,
    has_space: bool,
    arch: &'static str,
    phase: DownloadRowPhase<'a>,
}
/// Maximum width of the centered stepper column (responsive below this).
const STAGE_MAX_WIDTH: f32 = 600.0;
/// Maximum number of non-passing host checks listed under Host Readiness.
const MAX_LISTED_HOST_ISSUES: usize = 4;

/// One entry of the unified Core Components checklist.
struct CoreChecklistItem {
    item: CoreInstallItem,
    name: &'static str,
    detail: String,
    ready: bool,
}

/// Host Readiness summary plus the individual non-passing checks.
struct HostDoctorStatus {
    icon: AppIcon,
    color: Hsla,
    summary: String,
    issues: Vec<(CheckStatus, String)>,
}

impl AppShellWindow {
    pub(super) fn daemon_snapshot(&self) -> Option<&DaemonShellSnapshot> {
        match &self.daemon_state {
            crate::daemon::DaemonConnectionState::Connected(snap) => Some(snap),
            _ => None,
        }
    }

    pub(super) fn trigger_host_probe(&mut self, cx: &mut Context<'_, Self>) {
        self.setup_ui.pending_confirm_delete = None;
        let paths = self.launch.paths.clone();
        let is_sandboxed = self.launch.is_ephemeral_sandbox;
        let selection = (
            self.setup_ui.selected_ios_runtime.clone(),
            self.setup_ui.runtime_arch(),
        );
        let storage = paths.storage_root().map(std::path::Path::to_owned);
        cx.spawn(async move |this, cx| {
            let (probe, partials) = cx
                .background_executor()
                .spawn(async move {
                    let probe = SetupHostProbe::probe_blocking(&paths, is_sandboxed);
                    let partials = scan_resumable_apple_downloads(&paths);
                    (probe, partials)
                })
                .await;
            drop(this.update(cx, |shell, cx| {
                if shell.launch.paths.storage_root() != storage.as_deref() {
                    return;
                }
                let mut probe = probe;
                if shell.setup_ui.selected_ios_runtime != selection.0
                    || shell.setup_ui.runtime_arch() != selection.1
                {
                    probe
                        .configured_runtime
                        .clone_from(&shell.setup_ui.host_probe.configured_runtime);
                    probe.configured_arch = shell.setup_ui.host_probe.configured_arch;
                }
                shell.setup_ui.apply_host_probe(probe);
                shell.setup_ui.resumable_downloads = partials;
                shell.try_reconcile_startup(StartupSyncSignal::HostProbeArrived);
                cx.notify();
            }));
        })
        .detach();
    }

    pub(super) fn open_setup_stepper(&mut self, reentry: bool, cx: &mut Context<'_, Self>) {
        self.startup_setup_sync = StartupSetupSync::Settled;
        clear_finished_task_status(&mut self.setup_ui.task_status);
        let pane = if reentry {
            SetupPane::Greeting
        } else {
            let setup_state = load_setup_state(&self.launch.paths).unwrap_or_default();
            resume_pane_for_state(
                &setup_state,
                self.daemon_snapshot(),
                &self.setup_ui.host_probe,
            )
        };
        self.root_mode = RootMode::Setup { pane, reentry };
        self.trigger_daemon_connect(false, cx);
        self.trigger_host_probe(cx);
        cx.notify();
    }

    pub(super) fn skip_or_finish_setup(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.startup_setup_sync = StartupSetupSync::Settled;
        let reentry = matches!(self.root_mode, RootMode::Setup { reentry: true, .. });
        if !reentry {
            match set_setup_dismissed(&self.launch.paths, true) {
                Ok(updated) => self.prefs = updated,
                Err(err) => {
                    Self::push_status_toast(window, cx, false, "Preferences", err.to_string());
                }
            }
            self.active_section = NavSection::Components;
        }
        self.setup_ui.pending_confirm_delete = None;
        self.root_mode = RootMode::Workspace;
        cx.notify();
    }

    pub(super) fn close_setup_reentry(&mut self, cx: &mut Context<'_, Self>) {
        self.startup_setup_sync = StartupSetupSync::Settled;
        if matches!(self.root_mode, RootMode::Setup { reentry: true, .. }) {
            self.root_mode = RootMode::Workspace;
            cx.notify();
        }
    }

    pub(super) fn handle_root_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if !event.keystroke.key.eq_ignore_ascii_case("escape") {
            return;
        }
        if self.is_setup_overlay_open() {
            self.close_setup_overlay(window, cx);
            return;
        }
        if self.setup_ui.pending_confirm_delete.take().is_some() {
            cx.notify();
            return;
        }
        if self.root_mode == RootMode::Workspace
            && self.active_section == NavSection::Simulators
            && self.dismiss_simulators_interaction(window, cx)
        {
            return;
        }
        self.close_setup_reentry(cx);
    }

    pub(super) fn go_back_setup_pane(&mut self, cx: &mut Context<'_, Self>) {
        if let RootMode::Setup { pane, .. } = self.root_mode
            && let Some(prev) = pane.prev()
        {
            self.jump_to_setup_pane(prev, cx);
        }
    }

    pub(super) fn jump_to_setup_pane(&mut self, target: SetupPane, cx: &mut Context<'_, Self>) {
        if self.is_component_action_locked() {
            return;
        }
        self.startup_setup_sync = StartupSetupSync::Settled;
        if let RootMode::Setup { reentry, .. } = self.root_mode {
            clear_finished_task_status(&mut self.setup_ui.task_status);
            self.root_mode = RootMode::Setup {
                pane: target,
                reentry,
            };
            cx.notify();
        }
    }

    pub(super) fn advance_setup_pane(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.startup_setup_sync = StartupSetupSync::Settled;
        let RootMode::Setup { pane, reentry } = self.root_mode else {
            return;
        };
        if pane == SetupPane::Environment {
            self.persist_environment_choices(window, cx);
        }
        if let Some(next) = pane.next() {
            clear_finished_task_status(&mut self.setup_ui.task_status);
            self.root_mode = RootMode::Setup {
                pane: next,
                reentry,
            };
            cx.notify();
        } else {
            if !reentry {
                self.sync_gui_shims_best_effort(window, cx);
            }
            self.skip_or_finish_setup(window, cx);
        }
    }

    fn persist_environment_choices(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if !self.setup_ui.host_probe.is_macos {
            let engine = self.setup_ui.selected_engine;
            if let Err(err) = set_preferred_container_engine(&self.launch.paths, engine) {
                Self::push_status_toast(window, cx, false, "Container Engine", err.to_string());
            } else {
                self.setup_ui.host_probe.configured_engine = Some(engine);
                self.sync_daemon_engine_async(engine, cx);
            }
        }
        if self.setup_ui.snippets_enabled {
            match generate_shell_snippets(&self.launch.paths, false) {
                Ok(_) => self.setup_ui.host_probe.snippets_present = true,
                Err(err) => {
                    Self::push_status_toast(window, cx, false, "Terminal PATH", err.to_string());
                }
            }
        }
        self.sync_gui_shims_best_effort(window, cx);
    }

    fn sync_gui_shims_best_effort(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        match sync_cli_shims(&self.launch.paths) {
            Ok(updated) => self.shims = updated,
            Err(err) => {
                Self::push_status_toast(window, cx, false, "CLI Shims", err.to_string());
            }
        }
    }

    fn sync_daemon_engine_async(&self, engine: ContainerEngine, cx: &mut Context<'_, Self>) {
        let client = self.daemon_client.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { client.engine_set(engine) })
                .await;
            if result.is_ok() {
                drop(this.update(cx, |shell, cx| {
                    shell.trigger_daemon_connect(false, cx);
                }));
            }
        })
        .detach();
    }

    pub(super) fn select_container_engine(
        &mut self,
        engine: ContainerEngine,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.setup_ui.selected_engine = engine;
        match set_preferred_container_engine(&self.launch.paths, engine) {
            Ok(_) => {
                self.setup_ui.host_probe.configured_engine = Some(engine);
                self.sync_daemon_engine_async(engine, cx);
            }
            Err(err) => {
                Self::push_status_toast(window, cx, false, "Container Engine", err.to_string());
            }
        }
        cx.notify();
    }

    pub(super) fn toggle_shell_snippets(
        &mut self,
        enabled: bool,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.setup_ui.snippets_enabled = enabled;
        if enabled {
            match generate_shell_snippets(&self.launch.paths, false) {
                Ok(_) => {
                    self.setup_ui.host_probe.snippets_present = true;
                    Self::push_status_toast(
                        window,
                        cx,
                        true,
                        "Terminal PATH",
                        String::from(
                            "Wrote shell environment scripts. Source the matching script from your shell profile to finish.",
                        ),
                    );
                }
                Err(err) => {
                    Self::push_status_toast(window, cx, false, "Terminal PATH", err.to_string());
                }
            }
            self.sync_gui_shims_best_effort(window, cx);
        }
        cx.notify();
    }

    fn toggle_runtime_picker(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.is_apple_action_locked() || self.setup_ui.runtime_picker == RuntimePicker::Loading {
            return;
        }
        self.setup_ui.runtime_picker = if self.setup_ui.runtime_picker == RuntimePicker::Open {
            RuntimePicker::Closed
        } else {
            RuntimePicker::Open
        };
        cx.notify();
        if self.setup_ui.runtime_picker == RuntimePicker::Closed
            || !self.setup_ui.runtime_options.is_empty()
        {
            return;
        }
        self.setup_ui.runtime_picker = RuntimePicker::Loading;
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async { fetch_runtime_options() })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.setup_ui.runtime_picker = RuntimePicker::Open;
                if let Ok(options) = result
                    && !options.is_empty()
                {
                    shell.setup_ui.runtime_options = options;
                } else {
                    shell.setup_ui.runtime_picker = RuntimePicker::Closed;
                    Self::push_status_toast(
                        window,
                        cx,
                        false,
                        "iOS Runtime",
                        String::from(
                            "Apple’s catalog is unavailable. Check your connection and try again.",
                        ),
                    );
                }
                cx.notify();
            }));
        })
        .detach();
    }

    pub(super) fn select_ios_runtime(
        &mut self,
        version: &str,
        arch: ArchFilter,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.setup_ui.active_apple_download == Some(ActiveAppleDownloadKind::IosRuntime) {
            return;
        }
        self.setup_ui.pending_confirm_delete = None;
        match set_preferred_ios_runtime(&self.launch.paths, version, arch) {
            Ok(normalized) => {
                self.setup_ui.runtime_picker = RuntimePicker::Closed;
                self.setup_ui.host_probe.configured_arch = Some(arch);
                self.setup_ui.selected_ios_runtime.clone_from(&normalized);
                self.setup_ui.host_probe.configured_runtime = Some(normalized);
                self.setup_ui.resumable_downloads =
                    scan_resumable_apple_downloads(&self.launch.paths);
            }
            Err(err) => {
                Self::push_status_toast(window, cx, false, "iOS Runtime", err.to_string());
            }
        }
        cx.notify();
    }

    pub(super) fn start_core_install_batch(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.is_component_action_locked() {
            return;
        }
        let items = missing_core_install_items(self.daemon_snapshot(), &self.setup_ui.host_probe);
        if items.is_empty() {
            Self::push_status_toast(
                window,
                cx,
                true,
                "iOS Build Tools",
                String::from("iOS Build Tools are already installed."),
            );
            return;
        }
        self.setup_ui.install_queue.start_batch(items);
        self.run_active_core_install_item(window, cx);
        self.start_part_progress_poller(cx);
        cx.notify();
    }

    fn run_active_core_install_item(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let Some(item) = self.setup_ui.install_queue.current else {
            return;
        };
        if self.setup_ui.active_apple_download.is_none()
            && let Some(label) = active_core_install_banner_label(&self.setup_ui.install_queue)
        {
            self.setup_ui.task_status = TaskStatus::Running { label };
        }

        let (log_tx, log_rx) =
            std::sync::mpsc::sync_channel::<String>(STREAMING_LOG_CHANNEL_CAPACITY);
        Self::start_install_log_drainer(log_rx, cx);

        let paths = self.launch.paths.clone();
        let sandbox_home = self.launch.sandbox_root.clone();
        let current_exe = self.launch.current_exe.clone();
        let distro = self.setup_ui.host_probe.distro;

        cx.spawn_in(window, async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move {
                    execute_core_item_install(
                        item,
                        &paths,
                        sandbox_home.as_deref(),
                        current_exe.as_deref(),
                        distro,
                        move |line| drop(log_tx.try_send(line)),
                    )
                })
                .await;

            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_core_item_install(item, outcome, window, cx);
            }));
        })
        .detach();
    }

    fn start_install_log_drainer(
        rx: std::sync::mpsc::Receiver<String>,
        cx: &mut Context<'_, Self>,
    ) {
        cx.spawn(async move |this, cx| {
            loop {
                let (batch, closed) = drain_log_channel(&rx);
                if !batch.is_empty()
                    && this
                        .update(cx, |shell, cx| apply_log_batch(shell, batch, cx))
                        .is_err()
                {
                    break;
                }
                if closed {
                    break;
                }
                cx.background_executor().timer(LOG_POLL_INTERVAL).await;
            }
        })
        .detach();
    }

    fn finish_core_item_install(
        &mut self,
        item: CoreInstallItem,
        outcome: Result<(), String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        match outcome {
            Ok(()) => {
                match item {
                    CoreInstallItem::Xtool => self.invalidate_update_state(Some("xtool")),
                    CoreInstallItem::Swift => self.invalidate_update_state(Some("swift")),
                    CoreInstallItem::Xdev => self.invalidate_update_state(Some("xdev")),
                    CoreInstallItem::Xsim => self.invalidate_update_state(Some("xsim")),
                    CoreInstallItem::Usbmuxd | CoreInstallItem::Keyring => {}
                }
                self.trigger_daemon_connect(false, cx);
                self.trigger_host_probe(cx);
            }
            Err(err) => {
                self.setup_ui
                    .install_queue
                    .append_log_line(format!("error ({}): {err}", item.label()));
                self.setup_ui
                    .install_queue
                    .record_failure(format!("{}: {err}", item.label()));
            }
        }
        if self.setup_ui.install_queue.advance().is_some() {
            self.run_active_core_install_item(window, cx);
        } else {
            let failures = std::mem::take(&mut self.setup_ui.install_queue.failures);
            self.setup_ui.install_queue.finish_batch();
            if failures.is_empty() {
                let msg = String::from("iOS Build Tools installed.");
                if self.setup_ui.active_apple_download.is_none() {
                    self.setup_ui.task_status = TaskStatus::Succeeded {
                        message: msg.clone(),
                    };
                }
                Self::push_status_toast(window, cx, true, "iOS Build Tools", msg);
            } else {
                let failed_items: Vec<&str> = failures
                    .iter()
                    .map(|entry| entry.split(':').next().unwrap_or(entry.as_str()).trim())
                    .collect();
                let summary = format!("Installation failed for {}.", failed_items.join(", "));
                self.setup_ui.install_queue.log_expanded = true;
                if self.setup_ui.active_apple_download.is_none() {
                    self.setup_ui.task_status = TaskStatus::Failed {
                        message: format!("{summary} Inspect Install Output below for details."),
                    };
                }
                Self::push_status_toast(window, cx, false, "Setup Failed", summary);
            }
        }
        cx.notify();
    }

    fn start_part_progress_poller(&self, cx: &mut Context<'_, Self>) {
        let paths = self.launch.paths.clone();
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(POLL_INTERVAL).await;
                let state = this
                    .read_with(cx, |shell, _| {
                        (
                            shell.setup_ui.install_queue.is_active(),
                            shell
                                .setup_ui
                                .install_queue
                                .current
                                .and_then(CoreInstallItem::component_id),
                        )
                    })
                    .unwrap_or((false, None));
                let (active, component_opt) = state;
                if !active {
                    break;
                }
                let Some(component) = component_opt else {
                    continue;
                };
                let paths_for_poll = paths.clone();
                let progress = cx
                    .background_executor()
                    .spawn(
                        async move { poll_component_download_progress(&paths_for_poll, component) },
                    )
                    .await;
                let updated = this.update(cx, |shell, cx| {
                    apply_polled_progress(shell, component, progress, cx);
                });
                if updated.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    pub(super) fn trigger_podman_install(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.is_apple_action_locked() {
            return;
        }
        let argv = install_plan_for_distro(self.setup_ui.host_probe.distro).gpui_pkexec_argv;
        if argv.is_empty() {
            Self::push_status_toast(
                window,
                cx,
                false,
                "Container Engine",
                String::from("Install Podman using your distro package manager."),
            );
            return;
        }
        self.setup_ui.task_status = TaskStatus::Running {
            label: String::from("Installing Podman and USB device support…"),
        };
        let paths = self.launch.paths.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    run_validated_pkexec_argv(&argv).map_err(|err| err.to_string())?;
                    drop(set_preferred_container_engine(
                        &paths,
                        ContainerEngine::Podman,
                    ));
                    Ok::<(), String>(())
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                match result {
                    Ok(()) => {
                        shell.setup_ui.selected_engine = ContainerEngine::Podman;
                        shell.setup_ui.task_status = TaskStatus::Succeeded {
                            message: String::from("Installed Podman and USB device support."),
                        };
                        Self::push_status_toast(
                            window,
                            cx,
                            true,
                            "Container Engine",
                            String::from("Installed Podman and USB device support."),
                        );
                        shell.trigger_host_probe(cx);
                        shell.trigger_daemon_connect(false, cx);
                    }
                    Err(err) => {
                        shell.setup_ui.task_status = TaskStatus::Failed { message: err };
                    }
                }
                cx.notify();
            }));
        })
        .detach();
        cx.notify();
    }

    pub(super) fn trigger_xcode_import_picker(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.is_apple_action_locked() {
            return;
        }
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("Select Xcode.xip archive")),
        });
        let client = self.daemon_client.clone();
        let toolbox_paths = self.launch.paths.clone();
        let sandbox_home = self.launch.sandbox_root.clone();
        let current_exe = self.launch.current_exe.clone();
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = receiver.await else {
                return;
            };
            let Some(chosen) = paths.into_iter().next() else {
                return;
            };
            let Ok(true) = this.update(cx, |shell, cx| {
                if shell.is_apple_action_locked() {
                    return false;
                }
                shell.setup_ui.task_status = TaskStatus::Running {
                    label: String::from("Verifying & importing Xcode.xip…"),
                };
                cx.notify();
                true
            }) else {
                return;
            };
            let result = cx
                .background_executor()
                .spawn(async move {
                    if let crate::daemon::DaemonConnectionState::Offline(err) =
                        connect_or_start_daemon(
                            &toolbox_paths,
                            &client,
                            sandbox_home.as_deref(),
                            current_exe.as_deref(),
                        )
                    {
                        return Err(sanitize_service_error_for_user(&err));
                    }
                    client
                        .apple_import(&chosen, Some("xcode_xip"))
                        .map(|_| String::from("Xcode.xip imported and verified."))
                        .map_err(|err| format_service_error_for_user(&err))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.apply_apple_task_outcome("Xcode Import", result, window, cx);
            }));
        })
        .detach();
    }

    fn can_start_apple_download(
        &mut self,
        kind: ActiveAppleDownloadKind,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> bool {
        if self.is_apple_action_locked() || self.setup_ui.auth_busy {
            return false;
        }
        self.setup_ui.refresh_download_space(&self.launch.paths);
        if !self.setup_ui.download_has_space(kind) {
            cx.notify();
            Self::push_status_toast(
                window,
                cx,
                false,
                "Download",
                String::from("Free up more disk space, then refresh and try again."),
            );
            return false;
        }
        self.setup_ui.pending_confirm_delete = None;
        true
    }

    pub(super) fn trigger_ios_runtime_download(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if !self.can_start_apple_download(ActiveAppleDownloadKind::IosRuntime, window, cx) {
            return;
        }
        let version = self.setup_ui.selected_ios_runtime.clone();
        let arch = self.setup_ui.runtime_arch();
        let cancel = Arc::new(AtomicBool::new(false));
        let extraction = Arc::clone(&self.setup_ui.extraction);
        let on_extraction = move |done, total| {
            if let Ok(mut latest) = extraction.lock() {
                *latest = Some((done, total));
            }
        };
        self.setup_ui.active_apple_download = Some(ActiveAppleDownloadKind::IosRuntime);
        self.setup_ui.active_download_cancel = Some(Arc::clone(&cancel));
        self.setup_ui.task_status = TaskStatus::Running {
            label: format!("Downloading iOS {version} ({arch}) runtime from Apple CDN…"),
        };
        self.spawn_apple_download_poller(window, cx);
        let paths = self.launch.paths.clone();
        let sandbox_home = self.launch.sandbox_root.clone();
        let current_exe = self.launch.current_exe.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    run_ios_runtime_download_cancellable(
                        &paths,
                        sandbox_home.as_deref(),
                        current_exe.as_deref(),
                        &version,
                        arch,
                        &cancel,
                        on_extraction,
                    )
                    .map_err(|err| err.to_string())
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_apple_download("iOS Simulator Runtime", result, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_apple_download(
        &mut self,
        toast_title: &'static str,
        outcome: Result<CancellableDownloadOutcome, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.setup_ui.active_apple_download = None;
        self.setup_ui.active_download_cancel = None;
        self.setup_ui.extraction = Arc::default();
        self.setup_ui.resumable_downloads = scan_resumable_apple_downloads(&self.launch.paths);
        self.trigger_host_probe(cx);
        let active_core_label = active_core_install_banner_label(&self.setup_ui.install_queue);
        match outcome {
            Ok(CancellableDownloadOutcome::Completed(msg)) => {
                if let Some(label) = active_core_label {
                    self.setup_ui.task_status = TaskStatus::Running { label };
                } else {
                    self.setup_ui.task_status = TaskStatus::Succeeded {
                        message: msg.clone(),
                    };
                }
                Self::push_status_toast(window, cx, true, toast_title, msg);
                self.trigger_daemon_connect(false, cx);
            }
            Ok(CancellableDownloadOutcome::Paused) => {
                self.setup_ui.task_status = match active_core_label {
                    Some(label) => TaskStatus::Running { label },
                    None => TaskStatus::Idle,
                };
                Self::push_status_toast(
                    window,
                    cx,
                    true,
                    "Download Paused",
                    String::from("Progress saved on disk. Click Resume anytime to continue."),
                );
            }
            Err(err) => {
                if let Some(label) = active_core_label {
                    self.setup_ui.task_status = TaskStatus::Running { label };
                    Self::push_status_toast(window, cx, false, toast_title, err);
                } else {
                    self.setup_ui.task_status = TaskStatus::Failed { message: err };
                }
            }
        }
        cx.notify();
    }

    /// Configures the `xtool` Darwin SDK from the locally saved `Xcode.xip` archive.
    pub(super) fn trigger_xcode_sdk_install(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.is_apple_action_locked() {
            return;
        }
        if component_active_version(self.daemon_snapshot(), "xtool").is_none() {
            Self::push_status_toast(
                window,
                cx,
                false,
                "Xcode SDK Setup",
                String::from("Install xtool first to configure the Xcode SDK."),
            );
            return;
        }
        self.busy_component = Some(ActiveComponentOp {
            component: String::from("xcode"),
            kind: ComponentOpKind::ConfigureSdk,
        });
        self.setup_ui.task_status = TaskStatus::Running {
            label: String::from("Configuring Xcode SDK from saved archive…"),
        };
        self.component_install_log.clear();
        self.component_log_generation = self.component_log_generation.wrapping_add(1);
        self.component_log_origin = Some(ComponentLogOrigin::XcodeSdk);
        let log_gen = self.component_log_generation;
        let (log_tx, log_rx) = std::sync::mpsc::sync_channel(STREAMING_LOG_CHANNEL_CAPACITY);
        Self::start_component_log_drainer(log_rx, log_gen, cx);

        let paths = self.launch.paths.clone();
        let sandbox_home = self.launch.sandbox_root.clone();
        let current_exe = self.launch.current_exe.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    run_xcode_sdk_install_streaming(
                        &paths,
                        sandbox_home.as_deref(),
                        current_exe.as_deref(),
                        move |line| drop(log_tx.try_send(line)),
                    )
                    .map_err(|err| err.to_string())
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.busy_component = None;
                match result {
                    Ok(()) => {
                        let msg = String::from("Xcode SDK configured and ready.");
                        shell.setup_ui.task_status = TaskStatus::Succeeded {
                            message: msg.clone(),
                        };
                        Self::push_status_toast(window, cx, true, "Xcode SDK", msg);
                    }
                    Err(err) => {
                        shell.setup_ui.task_status = TaskStatus::Failed {
                            message: err.clone(),
                        };
                        Self::push_status_toast(window, cx, false, "Xcode SDK Setup Failed", err);
                    }
                }
                shell.trigger_daemon_connect(false, cx);
                shell.trigger_host_probe(cx);
                cx.notify();
            }));
        })
        .detach();
        cx.notify();
    }

    fn apply_apple_task_outcome(
        &mut self,
        toast_title: &'static str,
        outcome: Result<String, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        match outcome {
            Ok(msg) => {
                if !self.setup_ui.install_queue.is_active() {
                    self.setup_ui.task_status = TaskStatus::Succeeded {
                        message: msg.clone(),
                    };
                }
                Self::push_status_toast(window, cx, true, toast_title, msg);
                self.trigger_daemon_connect(false, cx);
            }
            Err(err) => {
                if self.setup_ui.install_queue.is_active() {
                    Self::push_status_toast(window, cx, false, toast_title, err);
                } else {
                    self.setup_ui.task_status = TaskStatus::Failed { message: err };
                }
            }
        }
        cx.notify();
    }

    fn copy_command_with_toast(
        command: String,
        title: &'static str,
        body: String,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        cx.write_to_clipboard(ClipboardItem::new_string(command));
        Self::push_status_toast(window, cx, true, title, body);
    }

    /// Downloads the latest `Xcode.xip` straight from Apple's CDN using the
    /// signed-in Apple Account session held in the OS keyring.
    pub(super) fn trigger_xcode_download(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if !self.can_start_apple_download(ActiveAppleDownloadKind::Xcode, window, cx) {
            return;
        }
        let Some(account) = self
            .setup_ui
            .host_probe
            .apple_status
            .account()
            .map(str::to_owned)
        else {
            return;
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.setup_ui.active_apple_download = Some(ActiveAppleDownloadKind::Xcode);
        self.setup_ui.active_download_cancel = Some(Arc::clone(&cancel));
        self.setup_ui.task_status = TaskStatus::Running {
            label: format!("Downloading Xcode from Apple as {account}…"),
        };
        self.spawn_apple_download_poller(window, cx);
        let paths = self.launch.paths.clone();
        let sandbox_home = self.launch.sandbox_root.clone();
        let current_exe = self.launch.current_exe.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    run_xcode_download_cancellable(
                        &paths,
                        sandbox_home.as_deref(),
                        current_exe.as_deref(),
                        &account,
                        &cancel,
                    )
                    .map_err(|err| err.to_string())
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_apple_download("Xcode Download", result, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    pub(super) fn pause_active_apple_download(&mut self, cx: &mut Context<'_, Self>) {
        let Some(cancel) = self.setup_ui.active_download_cancel.as_ref() else {
            return;
        };
        cancel.store(true, Ordering::Release);
        self.setup_ui.task_status = TaskStatus::Running {
            label: String::from("Pausing download and keeping completed chunks on disk…"),
        };
        cx.notify();
    }

    pub(super) fn discard_partial_apple_download(
        &mut self,
        kind: ActiveAppleDownloadKind,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.setup_ui.active_apple_download.is_some() {
            return;
        }
        let partial = match kind {
            ActiveAppleDownloadKind::Xcode => self.setup_ui.resumable_downloads.xcode_partial(),
            ActiveAppleDownloadKind::IosRuntime => self.setup_ui.selected_simulator_partial(),
        };
        let Some(partial) = partial else {
            return;
        };
        match discard_resumable_apple_download(&self.launch.paths, &partial.dir_name) {
            Ok(()) => {
                self.setup_ui.resumable_downloads =
                    scan_resumable_apple_downloads(&self.launch.paths);
                self.trigger_host_probe(cx);
                Self::push_status_toast(
                    window,
                    cx,
                    true,
                    "Partial Download Removed",
                    String::from("Removed staged partial download files."),
                );
            }
            Err(err) => {
                Self::push_status_toast(window, cx, false, "Discard Download", err.to_string());
            }
        }
        cx.notify();
    }

    fn apply_resumable_download_poll(
        &mut self,
        partials: ResumableAppleDownloads,
        cx: &mut Context<'_, Self>,
    ) -> bool {
        let keep_polling = self.setup_ui.active_apple_download.is_some();
        if keep_polling {
            self.setup_ui.resumable_downloads = partials;
            if let Some((done, total)) = self.runtime_extraction() {
                self.setup_ui.task_status = TaskStatus::Running {
                    label: extraction_readout(done, total).1,
                };
            }
            cx.notify();
        }
        keep_polling
    }

    fn spawn_apple_download_poller(&self, window: &Window, cx: &mut Context<'_, Self>) {
        let paths = self.launch.paths.clone();
        cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(APPLE_DOWNLOAD_POLL_INTERVAL)
                    .await;
                let scan_paths = paths.clone();
                let partials = cx
                    .background_executor()
                    .spawn(async move { scan_resumable_apple_downloads(&scan_paths) })
                    .await;
                let keep_polling = this
                    .update(cx, |shell, cx| {
                        shell.apply_resumable_download_poll(partials, cx)
                    })
                    .unwrap_or(false);
                if !keep_polling {
                    break;
                }
            }
        })
        .detach();
    }

    /// Installs tab completions for all supported shells (`Bash`, `Zsh`, `Fish`,
    /// `Nushell`) on the background executor, then refreshes the host probe.
    pub(super) fn install_shell_completion(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let paths = self.launch.paths.clone();
        let is_sandboxed = self.launch.is_ephemeral_sandbox;
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    install_all_setup_completions(&paths, is_sandboxed)
                        .map(|_| {
                            String::from("Installed completions for Bash, Zsh, Fish, and Nushell.")
                        })
                        .map_err(|err| err.to_string())
                })
                .await;
            drop(this.update_in(cx, |win, window, cx| {
                match result {
                    Ok(message) => {
                        Self::push_status_toast(
                            window,
                            cx,
                            true,
                            "Shell Auto-Completions",
                            message,
                        );
                    }
                    Err(err) => {
                        Self::push_status_toast(window, cx, false, "Shell Auto-Completions", err);
                    }
                }
                win.trigger_host_probe(cx);
                cx.notify();
            }));
        })
        .detach();
    }

    pub(super) fn render_setup_root(
        &self,
        window: &Window,
        pane: SetupPane,
        reentry: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let sandbox_tag = self.launch.ephemeral_sandbox_root().map(|_| {
            div()
                .text_size(px(11.))
                .font(tabular_font(
                    self.typography.mono_family.clone(),
                    FontWeight::NORMAL,
                ))
                .text_color(tokens.label_tertiary)
                .child("Sandbox")
        });

        let root = div()
            .flex_1()
            .size_full()
            .flex()
            .flex_col()
            .bg(tokens.window)
            .text_color(tokens.label)
            .when_some(sandbox_tag, |this, tag| {
                this.child(div().w_full().px_6().pt_3().flex().justify_end().child(tag))
            });

        if pane == SetupPane::Greeting {
            return root.child(self.render_greeting_pane(
                window.scale_factor(),
                reentry,
                tokens,
                cx,
            ));
        }

        root.child(self.render_stepper_stage(pane, tokens, cx))
            .child(self.render_stepper_footer(pane, reentry, tokens, cx))
    }

    fn render_greeting_pane(
        &self,
        scale_factor: f32,
        reentry: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .flex_1()
            .w_full()
            .px_6()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .child(app_brand_icon(
                BrandIconSize::Welcome80,
                true,
                scale_factor,
                self.brand_icon.as_ref(),
            ))
            .child(
                div()
                    .mt(px(20.))
                    .text_size(px(26.))
                    .line_height(px(32.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(tokens.label)
                    .child(SetupPane::Greeting.title(self.setup_ui.host_probe.is_macos)),
            )
            .child(
                div()
                    .mt(px(8.))
                    .max_w(px(420.))
                    .text_center()
                    .text_size(px(13.))
                    .line_height(px(19.))
                    .text_color(tokens.label_secondary)
                    .child(SetupPane::Greeting.subtitle(self.setup_ui.host_probe.is_macos)),
            )
            .child(Self::render_greeting_actions(reentry, tokens, cx))
    }

    fn render_greeting_actions(
        reentry: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let skip_label = if reentry { "Close" } else { "Skip setup" };
        div()
            .mt(px(24.))
            .flex()
            .flex_col()
            .items_center()
            .gap_2()
            .child(
                cupertino_button(
                    "setup-greeting-start",
                    CupertinoButtonLabel::Text("Get Started"),
                    CupertinoButtonVariant::Filled,
                    CupertinoButtonSize::Large,
                    false,
                    tokens,
                )
                .min_w(px(136.))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.advance_setup_pane(window, cx);
                })),
            )
            .child(
                cupertino_button(
                    "setup-greeting-skip",
                    CupertinoButtonLabel::Text(skip_label),
                    CupertinoButtonVariant::Borderless,
                    CupertinoButtonSize::Medium,
                    false,
                    tokens,
                )
                .text_color(tokens.label_secondary)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.skip_or_finish_setup(window, cx);
                })),
            )
    }

    fn render_stepper_stage(
        &self,
        pane: SetupPane,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement {
        let body = match pane {
            SetupPane::Greeting => div(),
            SetupPane::CoreComponents => self.render_core_components_pane(tokens, cx),
            SetupPane::Environment => self.render_environment_pane(tokens, cx),
            SetupPane::Apple => self.render_apple_pane(tokens, cx),
            SetupPane::Ready => self.render_ready_pane(tokens, cx),
        };

        div()
            .id("setup-stage-scroll")
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_y_scrollbar()
            .child(
                div()
                    .w_full()
                    .max_w(px(STAGE_MAX_WIDTH))
                    .mx_auto()
                    .px_6()
                    .pt(px(32.))
                    .pb(px(24.))
                    .flex()
                    .flex_col()
                    .gap_5()
                    .child(self.render_stage_header(pane, tokens))
                    .when_some(self.render_task_banner(tokens), ParentElement::child)
                    .child(body),
            )
    }

    fn render_stage_header(&self, pane: SetupPane, tokens: &CupertinoTokens) -> Div {
        let subtitle = stage_subtitle(pane, self.setup_ui.host_probe.is_macos);
        div()
            .flex()
            .flex_col()
            .items_center()
            .child(self.render_icon_badge(pane.icon(), 48.0, 12.0, 22.0, tokens))
            .child(
                div()
                    .mt(px(14.))
                    .w_full()
                    .min_w_0()
                    .text_center()
                    .text_size(px(26.))
                    .line_height(px(31.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(tokens.label)
                    .child(pane.title(self.setup_ui.host_probe.is_macos)),
            )
            .child(
                div()
                    .mt(px(6.))
                    .w_full()
                    .max_w(px(440.))
                    .min_w_0()
                    .text_center()
                    .text_size(px(13.))
                    .line_height(px(18.))
                    .text_color(tokens.label_secondary)
                    .child(subtitle),
            )
    }

    fn render_icon_badge(
        &self,
        icon: AppIcon,
        box_px: f32,
        radius_px: f32,
        icon_px: f32,
        tokens: &CupertinoTokens,
    ) -> Div {
        let mut fill = tokens.accent;
        fill.a = 0.14;
        let mut border = tokens.accent;
        border.a = 0.28;
        div()
            .flex_none()
            .w(px(box_px))
            .h(px(box_px))
            .rounded(px(radius_px))
            .bg(fill)
            .border_1()
            .border_color(border)
            .flex()
            .items_center()
            .justify_center()
            .child(
                self.icons
                    .icon(icon, true)
                    .size(px(icon_px))
                    .text_color(tokens.accent_text),
            )
    }

    pub(super) fn render_task_banner(&self, tokens: &CupertinoTokens) -> Option<Div> {
        let (icon, color, message) = match &self.setup_ui.task_status {
            TaskStatus::Idle => return None,
            TaskStatus::Running { label } => (AppIcon::Refresh, tokens.accent, label.clone()),
            TaskStatus::Succeeded { message } => (AppIcon::ReadyOk, tokens.ok, message.clone()),
            TaskStatus::Failed { message } => (AppIcon::Error, tokens.err, message.clone()),
        };
        let mut bg = color;
        bg.a = 0.10;
        let mut border = color;
        border.a = 0.28;
        let icon_color = if color == tokens.accent {
            tokens.accent_text
        } else {
            color
        };
        Some(
            div()
                .flex()
                .items_start()
                .gap(px(10.))
                .px_3()
                .py(px(9.))
                .rounded(px(8.))
                .bg(bg)
                .border_1()
                .border_color(border)
                .child(
                    div().flex_none().pt(px(1.)).child(
                        self.icons
                            .icon(icon, true)
                            .size(px(14.))
                            .text_color(icon_color),
                    ),
                )
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .text_size(px(12.))
                        .line_height(px(16.))
                        .text_color(tokens.label)
                        .child(message),
                ),
        )
    }

    fn render_stepper_footer(
        &self,
        pane: SetupPane,
        reentry: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let left_action = if reentry {
            Some("Close")
        } else if pane != SetupPane::Ready {
            Some("Skip for now")
        } else {
            None
        };
        let left_col = div().min_w_0().flex_1().flex().justify_start().when_some(
            left_action,
            |this, label| {
                this.child(
                    cupertino_button(
                        "setup-footer-skip",
                        CupertinoButtonLabel::Text(label),
                        CupertinoButtonVariant::Borderless,
                        CupertinoButtonSize::Large,
                        false,
                        tokens,
                    )
                    .text_color(tokens.label_secondary)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.skip_or_finish_setup(window, cx);
                    })),
                )
            },
        );

        // Equal-width side columns keep the step dots optically centered.
        div()
            .h(px(56.))
            .flex_none()
            .w_full()
            .px_5()
            .border_t_1()
            .border_color(tokens.separator)
            .flex()
            .items_center()
            .gap_3()
            .child(left_col)
            .child(step_dots(
                SetupPane::STEPPER_DOTS.len(),
                pane.dot_index(),
                tokens,
            ))
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .flex()
                    .justify_end()
                    .child(self.render_footer_nav_buttons(pane, reentry, tokens, cx)),
            )
    }

    fn render_footer_nav_buttons(
        &self,
        pane: SetupPane,
        reentry: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let snap = self.daemon_snapshot();
        let locked = self.is_component_action_locked();
        let primary_label = match pane {
            SetupPane::Ready if reentry => "Return to About",
            SetupPane::Ready => "Open Overview",
            SetupPane::CoreComponents
                if !is_build_tools_ready(snap, &self.setup_ui.host_probe)
                    || !missing_core_install_items(snap, &self.setup_ui.host_probe).is_empty() =>
            {
                "Continue Without Installing"
            }
            _ => "Continue",
        };
        let primary_disabled = match pane {
            SetupPane::CoreComponents => {
                !can_continue_core_components(snap, &self.setup_ui.host_probe) || locked
            }
            SetupPane::Environment | SetupPane::Apple => locked,
            _ => false,
        };

        div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .when(pane.prev().is_some(), |this| {
                this.child(
                    cupertino_button(
                        "setup-footer-back",
                        CupertinoButtonLabel::Text("Back"),
                        CupertinoButtonVariant::Bordered,
                        CupertinoButtonSize::Large,
                        locked,
                        tokens,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !locked {
                            this.go_back_setup_pane(cx);
                        }
                    })),
                )
            })
            .child(
                cupertino_button(
                    "setup-footer-next",
                    CupertinoButtonLabel::Text(primary_label),
                    CupertinoButtonVariant::Filled,
                    CupertinoButtonSize::Large,
                    primary_disabled,
                    tokens,
                )
                .min_w(px(88.))
                .on_click(cx.listener(move |this, _, window, cx| {
                    if !primary_disabled {
                        this.advance_setup_pane(window, cx);
                    }
                })),
            )
    }

    fn render_core_components_pane(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let snap = self.daemon_snapshot();
        cupertino_settings_group(tokens)
            .child(self.render_host_doctor_row(snap, tokens, cx))
            .child(self.render_core_components_row(snap, tokens, cx))
    }

    fn render_host_doctor_row(
        &self,
        snap: Option<&DaemonShellSnapshot>,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let status = host_doctor_status(snap, &self.setup_ui.host_probe, tokens);
        let recheck_btn = cupertino_button(
            "setup-recheck-doctor",
            CupertinoButtonLabel::Text("Re-check"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.trigger_daemon_connect(false, cx);
            this.trigger_host_probe(cx);
        }));

        div()
            .flex()
            .items_start()
            .gap_3()
            .px_4()
            .py(px(12.))
            .border_b_1()
            .border_color(tokens.separator)
            .child(self.render_doctor_label_col(&status, tokens))
            .child(recheck_btn)
    }

    fn render_doctor_label_col(&self, status: &HostDoctorStatus, tokens: &CupertinoTokens) -> Div {
        let mut text = div()
            .flex()
            .flex_col()
            .gap(px(3.))
            .min_w_0()
            .flex_1()
            .child(
                div()
                    .text_size(px(13.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(tokens.label)
                    .child("Host Readiness"),
            )
            .child(
                div()
                    .min_w_0()
                    .text_size(px(11.))
                    .line_height(px(15.))
                    .text_color(tokens.label_secondary)
                    .child(status.summary.clone()),
            );
        for (severity, summary) in &status.issues {
            text = text.child(render_host_issue_line(*severity, summary, tokens));
        }
        div()
            .flex()
            .items_start()
            .gap(px(10.))
            .min_w_0()
            .flex_1()
            .child(
                div().flex_none().pt(px(2.)).child(
                    self.icons
                        .icon(status.icon, true)
                        .size(px(15.))
                        .text_color(status.color),
                ),
            )
            .child(text)
    }

    /// Unified Core Components row: header with one install action, the live
    /// `xtool` / `Swift` / `usbmuxd` checklist, and one shared command drawer.
    fn render_core_components_row(
        &self,
        snap: Option<&DaemonShellSnapshot>,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let items = core_checklist_items(snap, &self.setup_ui.host_probe);
        let drawer_open = self.setup_ui.is_command_open(CMD_CORE);
        let show_log = self.setup_ui.install_queue.is_active()
            || !self.setup_ui.install_queue.log_lines.is_empty();
        let mut checklist = div().flex().flex_col().gap(px(9.));
        for item in &items {
            checklist = checklist.child(self.render_core_checklist_item(item, tokens));
        }

        div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .px_4()
            .py(px(12.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(row_heading(
                        "iOS Build Tools",
                        cupertino_pill("Required", tokens.accent, tokens),
                        tokens,
                    ))
                    .child(self.render_core_trailing(snap, &items, tokens, cx)),
            )
            .child(checklist)
            .when(show_log, |this| {
                this.child(self.render_install_output_panel(tokens, cx))
            })
            .child(Self::render_command_toggle_link(
                CMD_CORE,
                drawer_open,
                tokens,
                cx,
            ))
            .when(drawer_open, |this| {
                this.child(self.render_core_command_drawer(snap, tokens, cx))
            })
    }

    pub(super) fn render_install_output_panel(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let expanded = self.setup_ui.install_queue.log_expanded;
        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .id("setup-install-output-header")
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .min_w_0()
                    .flex_1()
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.setup_ui.install_queue.log_expanded =
                            !this.setup_ui.install_queue.log_expanded;
                        cx.notify();
                    }))
                    .child(
                        self.icons
                            .icon(AppIcon::ShellShims, false)
                            .size(px(13.))
                            .text_color(tokens.label_secondary),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(tokens.label_secondary)
                            .child("Install Output"),
                    ),
            )
            .child(self.render_install_output_controls(expanded, tokens, cx));

        div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .pt_1()
            .child(header)
            .when(expanded, |this| {
                this.child(self.render_install_log_console(tokens))
            })
    }

    fn render_install_output_controls(
        &self,
        expanded: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let queue = &self.setup_ui.install_queue;
        let chevron = if expanded {
            IconName::ChevronDown
        } else {
            IconName::ChevronRight
        };
        let has_lines = !queue.log_lines.is_empty();

        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(2.))
            .when(has_lines, |this| {
                this.child(self.render_copy_install_log(tokens, cx))
            })
            .when(!queue.is_active() && has_lines, |this| {
                this.child(
                    cupertino_button(
                        "setup-clear-install-log",
                        CupertinoButtonLabel::Text("Clear"),
                        CupertinoButtonVariant::Borderless,
                        CupertinoButtonSize::Medium,
                        false,
                        tokens,
                    )
                    .text_color(tokens.label_secondary)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.setup_ui.install_queue.log_lines.clear();
                        this.setup_ui.install_queue.log_expanded = false;
                        clear_finished_task_status(&mut this.setup_ui.task_status);
                        cx.notify();
                    })),
                )
            })
            .child(
                cupertino_button(
                    "setup-toggle-install-log",
                    CupertinoButtonLabel::icon(Icon::new(chevron)),
                    CupertinoButtonVariant::Borderless,
                    CupertinoButtonSize::Medium,
                    false,
                    tokens,
                )
                .text_color(tokens.label_secondary)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.setup_ui.install_queue.log_expanded =
                        !this.setup_ui.install_queue.log_expanded;
                    cx.notify();
                })),
            )
    }

    fn render_copy_install_log(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Stateful<Div> {
        cupertino_button(
            "setup-copy-install-log",
            CupertinoButtonLabel::icon(self.icons.icon(AppIcon::Copy, false)),
            CupertinoButtonVariant::Borderless,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .text_color(tokens.label_secondary)
        .on_click(cx.listener(|this, _, window, cx| {
            Self::copy_command_with_toast(
                this.setup_ui.install_queue.log_lines.join("\n"),
                "Copied Log",
                String::from("Copied install terminal output."),
                window,
                cx,
            );
        }))
    }

    fn render_install_log_console(&self, tokens: &CupertinoTokens) -> Div {
        let mono = self.typography.mono_family.clone();
        let lines = &self.setup_ui.install_queue.log_lines;
        let mut content = div()
            .w_full()
            .max_h(px(108.))
            .px_3()
            .py_2()
            .flex()
            .flex_col()
            .gap(px(2.));
        if lines.is_empty() {
            content = content.child(
                div()
                    .min_w_0()
                    .text_size(px(11.))
                    .line_height(px(15.))
                    .font(tabular_font(mono, FontWeight::NORMAL))
                    .text_color(tokens.label_tertiary)
                    .child("Waiting for output…"),
            );
        } else {
            for line in lines {
                let lower = line.to_ascii_lowercase();
                let color = if line.starts_with("$ ") {
                    tokens.label
                } else if lower.contains("failed") || lower.contains("error") {
                    tokens.err
                } else {
                    tokens.label_secondary
                };
                content = content.child(
                    div()
                        .min_w_0()
                        .text_size(px(11.))
                        .line_height(px(15.))
                        .font(tabular_font(mono.clone(), FontWeight::NORMAL))
                        .text_color(color)
                        .child(line.clone()),
                );
            }
        }
        let scrollable = content
            .overflow_y_scrollbar()
            .id("setup-install-log-scroll");
        div()
            .w_full()
            .flex()
            .flex_col()
            .rounded(px(7.))
            .bg(tokens.inset)
            .border_1()
            .border_color(tokens.separator)
            .overflow_hidden()
            .child(scrollable)
    }

    fn render_core_trailing(
        &self,
        snap: Option<&DaemonShellSnapshot>,
        items: &[CoreChecklistItem],
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> AnyElement {
        let installing = self.setup_ui.install_queue.is_active();
        let locked = self.is_component_action_locked();
        let missing = missing_core_install_items(snap, &self.setup_ui.host_probe);
        if installing || !missing.is_empty() {
            let label = if installing {
                "Installing…"
            } else {
                "Install Build Tools"
            };
            return cupertino_button(
                "setup-install-core",
                CupertinoButtonLabel::Text(label),
                CupertinoButtonVariant::Filled,
                CupertinoButtonSize::Medium,
                locked,
                tokens,
            )
            .min_w(px(72.))
            .on_click(cx.listener(move |this, _, window, cx| {
                if !locked {
                    this.start_core_install_batch(window, cx);
                }
            }))
            .into_any_element();
        }
        if items.iter().all(|item| item.ready) {
            cupertino_pill("Installed", tokens.ok, tokens).into_any_element()
        } else {
            // Nothing left that xtoolbox can install itself (see the commands drawer).
            cupertino_pill("Manual step", tokens.warn, tokens).into_any_element()
        }
    }

    fn render_core_item_glyph(
        &self,
        ready: bool,
        installing: bool,
        tokens: &CupertinoTokens,
    ) -> AnyElement {
        let (icon, color) = match (ready, installing) {
            (true, _) => (AppIcon::ReadyOk, tokens.ok),
            (false, true) => (AppIcon::Refresh, tokens.accent_text),
            (false, false) => {
                // Hollow ring: pending, nothing running yet.
                return div()
                    .size(px(12.))
                    .rounded_full()
                    .border_1()
                    .border_color(tokens.label_tertiary)
                    .into_any_element();
            }
        };
        self.icons
            .icon(icon, true)
            .size(px(14.))
            .text_color(color)
            .into_any_element()
    }

    fn render_core_checklist_item(
        &self,
        item: &CoreChecklistItem,
        tokens: &CupertinoTokens,
    ) -> Div {
        let installing = self.setup_ui.install_queue.current == Some(item.item);
        let glyph = self.render_core_item_glyph(item.ready, installing, tokens);
        let caption = div()
            .flex()
            .flex_wrap()
            .items_baseline()
            .gap_x_1p5()
            .child(
                div()
                    .flex_none()
                    .text_size(px(12.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(tokens.label)
                    .child(item.name),
            )
            .child(
                div()
                    .min_w_0()
                    .text_size(px(11.))
                    .text_color(tokens.label_secondary)
                    .child(item.detail.clone()),
            );

        div()
            .flex()
            .items_start()
            .gap(px(9.))
            .child(
                div()
                    .flex_none()
                    .w(px(15.))
                    .h(px(17.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(glyph),
            )
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap(px(5.))
                    .child(caption)
                    .when(installing, |this| {
                        this.child(inline_progress_bar(
                            self.setup_ui.install_queue.progress_fraction,
                            self.setup_ui.install_queue.progress_label.clone(),
                            self.typography.mono_family.clone(),
                            tokens,
                        ))
                    }),
            )
    }

    fn render_core_command_drawer(
        &self,
        snap: Option<&DaemonShellSnapshot>,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let commands = core_cli_commands(snap, &self.setup_ui.host_probe);
        self.render_command_stack(CMD_CORE, commands, tokens, cx)
    }

    fn render_environment_pane(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let probe = &self.setup_ui.host_probe;
        let show_docker_callout =
            !probe.is_macos && self.setup_ui.selected_engine == ContainerEngine::Docker;
        let engine_row = if probe.is_macos {
            self.render_macos_passthrough_row(tokens)
        } else {
            self.render_container_engine_row(tokens, cx)
        };

        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                cupertino_settings_group(tokens)
                    .child(engine_row)
                    .child(self.render_terminal_path_row(tokens, cx))
                    .child(self.render_shell_completions_row(tokens, cx)),
            )
            .when(show_docker_callout, |this| {
                this.child(Self::render_docker_warning_callout(tokens, cx))
            })
    }

    fn render_macos_passthrough_row(&self, tokens: &CupertinoTokens) -> Div {
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(12.))
            .border_b_1()
            .border_color(tokens.separator)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .min_w_0()
                    .flex_1()
                    .child(
                        div().flex_none().child(
                            self.icons
                                .icon(AppIcon::ReadyOk, true)
                                .size(px(15.))
                                .text_color(tokens.ok),
                        ),
                    )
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
                                    .child("macOS Native Passthrough"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(tokens.label_secondary)
                                    .child("Uses Apple's native xcrun simctl runtime directly (no container engine needed)."),
                            ),
                    ),
            )
            .child(cupertino_pill("Native", tokens.ok, tokens))
    }

    fn render_container_engine_row(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let probe = &self.setup_ui.host_probe;
        let selected = self.setup_ui.selected_engine;
        let drawer_open = self.setup_ui.is_command_open(CMD_ENGINE);
        let controls = self.render_engine_controls(tokens, cx);
        let label_col = Self::render_engine_label_col(probe, drawer_open, tokens, cx);

        div()
            .flex()
            .flex_col()
            .gap_2()
            .px_4()
            .py(px(12.))
            .border_b_1()
            .border_color(tokens.separator)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(label_col)
                    .child(controls),
            )
            .when(drawer_open, |this| {
                let cmd =
                    engine_cli_command(selected, probe.distro, probe.engines.podman_available);
                this.child(self.render_drawer_box(CMD_ENGINE, cmd, tokens, cx))
            })
    }

    fn render_engine_controls(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let probe = &self.setup_ui.host_probe;
        let selected = self.setup_ui.selected_engine;
        let can_install_podman = !probe.engines.podman_available
            && !install_plan_for_distro(probe.distro)
                .gpui_pkexec_argv
                .is_empty();
        let busy = self.is_apple_action_locked();

        let seg = cupertino_segmented_bar(tokens)
            .child(
                cupertino_segment_button(
                    "setup-engine-podman",
                    "Podman",
                    selected == ContainerEngine::Podman,
                    tokens,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.select_container_engine(ContainerEngine::Podman, window, cx);
                })),
            )
            .child(
                cupertino_segment_button(
                    "setup-engine-docker",
                    "Docker",
                    selected == ContainerEngine::Docker,
                    tokens,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.select_container_engine(ContainerEngine::Docker, window, cx);
                })),
            );

        div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .child(seg)
            .when(can_install_podman, |this| {
                this.child(
                    cupertino_tinted_button(
                        "setup-install-podman",
                        "Install Podman",
                        tokens.accent,
                        busy,
                        tokens,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        if !this.is_apple_action_locked() {
                            this.trigger_podman_install(window, cx);
                        }
                    })),
                )
            })
    }

    fn render_engine_label_col(
        probe: &SetupHostProbe,
        drawer_open: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let status_detail = match (
            probe.engines.podman_available,
            probe.engines.docker_daemon_reachable,
        ) {
            (true, _) => "Podman detected on PATH (rootless containers ready)",
            (false, true) => {
                "Docker is available. Installing Podman also installs USB device support (usbmuxd)."
            }
            (false, false) => "Installs Podman and USB device support (usbmuxd).",
        };
        let heading = div()
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .text_size(px(13.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(tokens.label)
                    .child("Container Engine"),
            )
            .child(cupertino_pill("Podman Recommended", tokens.accent, tokens));

        div()
            .flex()
            .flex_col()
            .gap(px(3.))
            .min_w_0()
            .flex_1()
            .child(heading)
            .child(
                div()
                    .text_size(px(11.))
                    .text_color(tokens.label_secondary)
                    .child(status_detail),
            )
            .child(Self::render_command_toggle_link(
                CMD_ENGINE,
                drawer_open,
                tokens,
                cx,
            ))
    }

    fn render_docker_warning_callout(tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let action =
            cupertino_tinted_button("setup-use-podman", "Use Podman", tokens.warn, false, tokens)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.select_container_engine(ContainerEngine::Podman, window, cx);
                }))
                .into_any_element();
        cupertino_warning_callout(
            "Podman is recommended for rootless Linux containers without a root daemon. \
             Docker works if already installed.",
            action,
            tokens,
        )
    }

    fn render_terminal_path_row(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let drawer_open = self.setup_ui.is_command_open(CMD_SHELL);
        let switch = Switch::new("setup-shell-snippets-switch")
            .checked(self.setup_ui.snippets_enabled)
            .accessibility_label("Add xtoolbox to terminal PATH")
            .on_change(cx.listener(|this, checked: &bool, window, cx| {
                this.toggle_shell_snippets(*checked, window, cx);
            }));
        let mut heading_pill = None;
        if self.setup_ui.host_probe.snippets_present {
            heading_pill = Some(cupertino_pill("Generated", tokens.ok, tokens));
        }
        let label_col = div()
            .flex()
            .flex_col()
            .gap(px(3.))
            .min_w_0()
            .flex_1()
            .child(row_heading_opt(
                "Add to Terminal PATH",
                heading_pill,
                tokens,
            ))
            .child(row_detail(
                "Writes shell environment scripts and adds the xtoolbox, xdev, and xsim shims to PATH. \
                 Select Show command to see what to add to your shell profile. Your profile stays unchanged.",
                tokens,
            ))
            .child(Self::render_command_toggle_link(
                CMD_SHELL,
                drawer_open,
                tokens,
                cx,
            ));

        div()
            .flex()
            .flex_col()
            .gap_2()
            .px_4()
            .py(px(12.))
            .border_b_1()
            .border_color(tokens.separator)
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap_3()
                    .child(label_col)
                    .child(div().flex_none().pt(px(1.)).child(switch)),
            )
            .when(drawer_open, |this| {
                let cmd = shell_source_command(
                    &self.launch.paths,
                    self.setup_ui.host_probe.detected_shell,
                );
                this.child(self.render_drawer_box(CMD_SHELL, cmd, tokens, cx))
            })
    }

    fn render_shell_completions_row(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let probe = &self.setup_ui.host_probe;
        let installed = all_completions_installed(probe);
        let cli_shell = probe.detected_shell.unwrap_or(CompletionShell::Bash);
        let drawer_open = self.setup_ui.is_command_open(CMD_COMPLETIONS);
        let detail = probe.detected_shell.map_or_else(
            || String::from("Installs tab completions for Bash, Zsh, Fish, and Nushell."),
            |detected| {
                format!(
                    "Detected {} · installs tab completions for Bash, Zsh, Fish, and Nushell.",
                    detected.label()
                )
            },
        );
        let heading_pill = installed.then(|| cupertino_pill("Installed", tokens.ok, tokens));
        let action_btn = Self::render_completions_action_button(installed, tokens, cx);

        let label_col = div()
            .flex()
            .flex_col()
            .gap(px(3.))
            .min_w_0()
            .flex_1()
            .child(row_heading_opt(
                "Shell Auto-Completions",
                heading_pill,
                tokens,
            ))
            .child(row_detail(detail, tokens))
            .child(Self::render_command_toggle_link(
                CMD_COMPLETIONS,
                drawer_open,
                tokens,
                cx,
            ));

        div()
            .flex()
            .flex_col()
            .gap_2()
            .px_4()
            .py(px(12.))
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap_3()
                    .child(label_col)
                    .child(div().flex_none().pt(px(1.)).child(action_btn)),
            )
            .when(drawer_open, |this| {
                let cmd = completion_cli_command(cli_shell, self.launch.is_ephemeral_sandbox);
                this.child(self.render_drawer_box(CMD_COMPLETIONS, cmd, tokens, cx))
            })
    }

    fn render_completions_action_button(
        installed: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Stateful<Div> {
        let btn = if installed {
            cupertino_button(
                "setup-install-completions",
                CupertinoButtonLabel::Text("Reinstall"),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                false,
                tokens,
            )
        } else {
            cupertino_tinted_button(
                "setup-install-completions",
                "Install",
                tokens.accent,
                false,
                tokens,
            )
        };
        btn.on_click(cx.listener(|this, _, window, cx| {
            this.install_shell_completion(window, cx);
        }))
    }

    fn render_apple_pane(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let probe = &self.setup_ui.host_probe;
        let show_intel_warning =
            !probe.is_arm64_host() && self.setup_ui.selected_ios_runtime.starts_with("27.");

        div()
            .flex()
            .flex_col()
            .gap_3()
            .when_some(self.render_apple_storage_card(tokens, cx), ParentElement::child)
            .child(
                cupertino_settings_group(tokens)
                    .child(self.render_xcode_required_row(true, tokens, cx))
                    .child(self.render_ios_runtime_optional_row(tokens, cx)),
            )
            .when(
                should_show_component_log(
                    self.component_log_origin,
                    ComponentLogOrigin::XcodeSdk,
                    !self.component_install_log.is_empty(),
                ),
                |this| this.child(self.render_component_log_card(tokens, cx)),
            )
            .child(
                div()
                    .pt_1()
                    .w_full()
                    .min_w_0()
                    .text_center()
                    .text_size(px(11.))
                    .line_height(px(16.))
                    .text_color(tokens.label_secondary)
                    .child(
                        "Manage saved Xcode archives and iOS Simulator runtimes anytime in Xcode & Runtimes.",
                    ),
            )
            .when(show_intel_warning, |this| {
                this.child(self.render_intel_27_warning_callout(tokens, cx))
            })
    }

    fn choose_storage_folder(&self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.is_apple_action_locked() || self.launch.is_ephemeral_sandbox {
            return;
        }
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(SharedString::from("Choose Storage Folder")),
        });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = receiver.await
                && let Some(folder) = paths.first()
            {
                drop(this.update_in(cx, |shell, window, cx| {
                    shell.change_storage_folder(Some(folder), window, cx);
                }));
            }
        })
        .detach();
    }

    fn change_storage_folder(
        &mut self,
        folder: Option<&std::path::Path>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.is_apple_action_locked()
            || self.setup_ui.auth_busy
            || self.launch.is_ephemeral_sandbox
        {
            return;
        }
        match xtoolbox_core::config::ToolboxConfig::set_storage_folder(&self.launch.paths, folder) {
            Ok(paths) => {
                self.launch.paths = paths;
                self.setup_ui.resumable_downloads = ResumableAppleDownloads::default();
                self.setup_ui.host_probe.disk_space = None;
                self.trigger_host_probe(cx);
                self.trigger_daemon_connect(true, cx);
                Self::push_status_toast(
                    window,
                    cx,
                    true,
                    "Storage",
                    String::from(
                        "Storage changed. Existing files remain in their original folder.",
                    ),
                );
            }
            Err(err) => Self::push_status_toast(window, cx, false, "Storage", err.to_string()),
        }
    }

    fn storage_folder_controls(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let busy = self.is_apple_action_locked() || self.setup_ui.auth_busy;
        let paths = &self.launch.paths;
        let current = paths.storage_root().unwrap_or_else(|| paths.data_dir());
        let choose = cupertino_button(
            "choose-storage",
            CupertinoButtonLabel::Text("Choose Storage Folder…"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            busy,
            tokens,
        )
        .when(!busy, |button| {
            button.on_click(cx.listener(|this, _, window, cx| {
                this.choose_storage_folder(window, cx);
            }))
        });
        div()
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(11.))
                    .text_color(tokens.label_secondary)
                    .child(format!(
                        "{} · Changing folders leaves existing files in place.",
                        current.display()
                    )),
            )
            .when(paths.storage_root().is_some(), |row| {
                row.child(
                    cupertino_button(
                        "default-storage",
                        CupertinoButtonLabel::Text("Use Default"),
                        CupertinoButtonVariant::Bordered,
                        CupertinoButtonSize::Medium,
                        busy,
                        tokens,
                    )
                    .when(!busy, |button| {
                        button.on_click(cx.listener(|this, _, window, cx| {
                            this.change_storage_folder(None, window, cx);
                        }))
                    }),
                )
            })
            .child(choose)
    }

    pub(super) fn render_apple_storage_card(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Option<Div> {
        let controls =
            (!self.launch.is_ephemeral_sandbox).then(|| self.storage_folder_controls(tokens, cx));
        let Some(stats) = self.setup_ui.host_probe.disk_space else {
            return controls.map(|row| {
                cupertino_settings_group(tokens).child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .px_4()
                        .py(px(12.))
                        .child(row),
                )
            });
        };
        let tier = classify_apple_storage(Some(stats));
        let (pill_label, bar_color, guidance) =
            apple_storage_meta(tier, self.launch.is_ephemeral_sandbox, tokens);
        let fill_ratio = apple_storage_headroom_fraction(stats).clamp(0.03, 1.0);

        Some(
            cupertino_settings_group(tokens).child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .px_4()
                    .py(px(12.))
                    .when_some(controls, ParentElement::child)
                    .child(self.render_apple_storage_header(
                        pill_label,
                        bar_color,
                        stats.available_bytes,
                        tokens,
                        cx,
                    ))
                    .child(
                        div()
                            .w_full()
                            .h(px(6.))
                            .rounded_full()
                            .bg(tokens.control)
                            .overflow_hidden()
                            .child(
                                div()
                                    .h_full()
                                    .w(relative(fill_ratio))
                                    .rounded_full()
                                    .bg(bar_color),
                            ),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .text_size(px(11.))
                            .line_height(px(15.))
                            .text_color(tokens.label_secondary)
                            .child(guidance),
                    ),
            ),
        )
    }

    fn render_apple_storage_header(
        &self,
        pill_label: &'static str,
        bar_color: Hsla,
        available_bytes: u64,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let refresh_hover = tokens.accent_text;
        let title_group = div()
            .flex()
            .items_center()
            .gap_2()
            .min_w_0()
            .child(
                self.icons
                    .icon(AppIcon::AppleStore, true)
                    .size(px(15.))
                    .text_color(bar_color),
            )
            .child(
                div()
                    .text_size(px(13.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(tokens.label)
                    .child("Available Space"),
            )
            .child(cupertino_pill(pill_label, bar_color, tokens));

        let status_group = div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .child(
                div()
                    .text_size(px(11.5))
                    .font(tabular_font(
                        self.typography.mono_family.clone(),
                        FontWeight::MEDIUM,
                    ))
                    .text_color(tokens.label_secondary)
                    .child(format!("{} free", format_gigabytes(available_bytes))),
            )
            .child(
                div()
                    .id("setup-storage-refresh")
                    .flex_none()
                    .cursor_pointer()
                    .text_size(px(11.5))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(tokens.accent_text)
                    .hover(move |style| style.text_color(refresh_hover))
                    .child("Refresh")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.trigger_host_probe(cx);
                    })),
            );

        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .child(title_group)
            .child(status_group)
    }

    pub(super) fn render_xcode_required_row(
        &self,
        show_account: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let readiness = if self.is_configuring_xcode_sdk() {
            XcodeReadiness::Downloaded
        } else {
            xcode_readiness_state(self.daemon_snapshot(), self.setup_ui.host_probe.is_macos)
        };
        let partial = self.setup_ui.resumable_downloads.xcode_partial();
        let phase = DownloadRowPhase::from_slot(
            self.setup_ui.active_apple_download,
            ActiveAppleDownloadKind::Xcode,
            partial,
        );
        let view = XcodeRowView {
            readiness,
            has_space: self
                .setup_ui
                .download_has_space(ActiveAppleDownloadKind::Xcode),
            xtool_installed: component_active_version(self.daemon_snapshot(), "xtool").is_some(),
            drawer_open: self.setup_ui.is_command_open(CMD_XCODE),
            phase,
        };
        let trailing = self.render_xcode_actions(&view, tokens, cx);
        let label_col = self.render_xcode_label_col(&view, show_account, tokens, cx);

        div()
            .flex()
            .flex_col()
            .gap_2()
            .px_4()
            .py(px(12.))
            .border_b_1()
            .border_color(tokens.separator)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(label_col)
                    .child(trailing),
            )
            .when_some(
                self.render_partial_confirmation(ActiveAppleDownloadKind::Xcode, tokens, cx),
                ParentElement::child,
            )
            .when(view.drawer_open, |this| {
                let mut commands = xcode_cli_commands(&self.setup_ui.host_probe.apple_status);
                if view.readiness == XcodeReadiness::Downloaded {
                    commands.push(String::from("xtoolbox apple install-sdk"));
                }
                this.child(
                    div()
                        .pl(px(25.))
                        .child(self.render_command_stack(CMD_XCODE, commands, tokens, cx)),
                )
            })
    }

    fn download_row_icon(&self, icon: AppIcon, active: bool, color: Hsla) -> Div {
        div().flex_none().pt(px(2.)).child(
            self.icons
                .icon(icon, active)
                .size(px(15.))
                .text_color(color),
        )
    }

    fn render_xcode_label_col(
        &self,
        view: &XcodeRowView<'_>,
        show_account: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let configured = view.readiness == XcodeReadiness::Configured;
        let needs_download = view.readiness == XcodeReadiness::NotInstalled;
        let probe = &self.setup_ui.host_probe;
        let inventory_failed = !configured
            && self
                .daemon_snapshot()
                .is_some_and(|snap| snap.apple_artifacts_error.is_some());
        let (glyph_icon, glyph_color, subtitle) = if inventory_failed {
            (
                AppIcon::Warning,
                tokens.warn,
                "Could not inspect saved Xcode archives — retry connection.",
            )
        } else {
            xcode_readiness_presentation(view.readiness, view.xtool_installed, tokens)
        };
        let account_line = probe
            .apple_status
            .account()
            .filter(|_| show_account)
            .map(|account| Self::render_apple_account_line(account, tokens, cx));
        let space_note = probe
            .disk_space
            .filter(|_| needs_download && !view.has_space && !view.phase.is_active())
            .map(|stats| {
                render_low_space_note(
                    XCODE_DOWNLOAD_REQUIRED_BYTES,
                    stats.available_bytes,
                    tokens.err,
                )
            });
        let progress_block = needs_download
            .then(|| self.render_apple_download_progress("xcode", view.phase, tokens, cx))
            .flatten();

        let xcode_heading = if probe.is_macos {
            "Xcode"
        } else {
            "Xcode SDK Archive"
        };
        div()
            .flex()
            .items_start()
            .gap(px(10.))
            .min_w_0()
            .flex_1()
            .child(self.download_row_icon(glyph_icon, configured, glyph_color))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .min_w_0()
                    .flex_1()
                    .child(row_heading(
                        xcode_heading,
                        cupertino_pill("Required", tokens.accent, tokens),
                        tokens,
                    ))
                    .child(row_detail(subtitle, tokens))
                    .when_some(account_line, ParentElement::child)
                    .when_some(progress_block, ParentElement::child)
                    .when_some(space_note, ParentElement::child)
                    .child(Self::render_command_toggle_link(
                        CMD_XCODE,
                        view.drawer_open,
                        tokens,
                        cx,
                    )),
            )
    }

    /// Subtle `Signed in as <account>` line with an inline `Sign out` action.
    fn render_apple_account_line(
        account: &str,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let hover_color = tokens.accent_text;
        div()
            .flex()
            .flex_wrap()
            .items_baseline()
            .gap_x_1p5()
            .min_w_0()
            .text_size(px(11.))
            .child(
                div()
                    .min_w_0()
                    .text_color(tokens.label_secondary)
                    .child(format_signed_in_label(account)),
            )
            .child(
                div()
                    .id("setup-apple-signout")
                    .flex_none()
                    .cursor_pointer()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(tokens.accent_text)
                    .hover(move |style| style.text_color(hover_color))
                    .child("Sign out")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.trigger_apple_sign_out(window, cx);
                    })),
            )
    }

    fn render_xcode_actions(
        &self,
        view: &XcodeRowView<'_>,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let busy = self.is_apple_action_locked();
        let configuring_sdk = self.is_configuring_xcode_sdk();
        let signed_in = self.setup_ui.host_probe.apple_status.is_signed_in();
        let import_btn = cupertino_button(
            "setup-xcode-import",
            CupertinoButtonLabel::Text("Import…"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            busy,
            tokens,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            if !this.is_apple_action_locked() {
                this.open_xcode_import_overlay(cx);
            }
        }));

        let row = div().flex().flex_none().items_center().gap(px(6.));
        match view.readiness {
            XcodeReadiness::Configured => row
                .child(cupertino_pill("Ready", tokens.ok, tokens))
                .child(import_btn),
            XcodeReadiness::Downloaded => {
                row.child(import_btn)
                    .child(Self::render_xcode_configure_sdk_button(
                        busy || !view.xtool_installed,
                        configuring_sdk,
                        tokens,
                        cx,
                    ))
            }
            XcodeReadiness::NotInstalled if view.phase.is_active() => row.child(import_btn).child(
                cupertino_button(
                    "setup-xcode-pause",
                    CupertinoButtonLabel::Text("Pause"),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    false,
                    tokens,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.pause_active_apple_download(cx);
                })),
            ),
            XcodeReadiness::NotInstalled => {
                let label = if view.phase.is_paused() {
                    "Resume"
                } else {
                    "Download"
                };
                row.child(import_btn)
                    .child(Self::render_xcode_download_button(
                        label,
                        signed_in,
                        busy || !view.has_space,
                        view.has_space,
                        tokens,
                        cx,
                    ))
            }
        }
    }

    fn render_xcode_configure_sdk_button(
        disabled: bool,
        configuring: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Stateful<Div> {
        let label = if configuring {
            "Configuring…"
        } else {
            "Configure SDK"
        };
        cupertino_button(
            "setup-xcode-configure-sdk",
            CupertinoButtonLabel::Text(label),
            CupertinoButtonVariant::Filled,
            CupertinoButtonSize::Medium,
            disabled,
            tokens,
        )
        .on_click(cx.listener(move |this, _, window, cx| {
            if !disabled {
                this.trigger_xcode_sdk_install(window, cx);
            }
        }))
    }

    fn render_xcode_download_button(
        label: &'static str,
        signed_in: bool,
        disabled: bool,
        has_space: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Stateful<Div> {
        cupertino_button(
            "setup-xcode-download",
            CupertinoButtonLabel::Text(label),
            CupertinoButtonVariant::Filled,
            CupertinoButtonSize::Medium,
            disabled,
            tokens,
        )
        .on_click(cx.listener(move |this, _, window, cx| {
            if has_space && !this.is_apple_action_locked() {
                if signed_in {
                    this.trigger_xcode_download(window, cx);
                } else {
                    this.open_apple_sign_in(AppleSignInIntent::SignInAndDownloadXcode, window, cx);
                }
            }
        }))
    }

    pub(super) fn render_ios_runtime_optional_row(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let selected = &self.setup_ui.selected_ios_runtime;
        let busy = self.is_apple_action_locked();
        let is_macos = self.setup_ui.host_probe.is_macos;
        let drawer_open = self.setup_ui.is_command_open(CMD_SIMULATOR);
        let partial = self.setup_ui.selected_simulator_partial();
        let phase = DownloadRowPhase::from_slot(
            self.setup_ui.active_apple_download,
            ActiveAppleDownloadKind::IosRuntime,
            partial,
        );
        let view = IosRuntimeRowView {
            short_label: selected,
            readiness: runtime_readiness_for_arch(
                self.daemon_snapshot(),
                selected,
                is_macos,
                self.setup_ui.runtime_arch(),
            ),
            has_space: self
                .setup_ui
                .download_has_space(ActiveAppleDownloadKind::IosRuntime),
            arch: self.setup_ui.runtime_arch(),
            phase,
        };

        let label_col = self.render_ios_runtime_label_col(&view, drawer_open, tokens, cx);
        let controls = self.render_ios_runtime_controls(&view, busy, tokens, cx);

        div()
            .flex()
            .flex_col()
            .gap_2()
            .px_4()
            .py(px(12.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(label_col)
                    .child(controls),
            )
            .when(
                self.setup_ui.runtime_picker == RuntimePicker::Open && !busy,
                |row| row.child(self.render_runtime_picker(tokens, cx)),
            )
            .when_some(
                self.render_partial_confirmation(ActiveAppleDownloadKind::IosRuntime, tokens, cx),
                ParentElement::child,
            )
            .when(drawer_open, |this| {
                let cmd = ios_runtime_cli_command_for_arch(
                    selected,
                    self.setup_ui.host_probe.configured_arch,
                    &self.setup_ui.host_probe.host_arch,
                );
                this.child(div().pl(px(25.)).child(self.render_drawer_box(
                    CMD_SIMULATOR,
                    cmd,
                    tokens,
                    cx,
                )))
            })
    }

    fn ios_runtime_label_status(
        view: &IosRuntimeRowView<'_>,
        probe: &SetupHostProbe,
        selected: &str,
        snap: Option<&DaemonShellSnapshot>,
        tokens: &CupertinoTokens,
    ) -> (AppIcon, Hsla, bool, String) {
        let inventory_failed = snap.is_some_and(|data| {
            if probe.is_macos {
                (view.readiness != SimulatorRuntimeReadiness::Installed
                    && data.native_sim_runtimes_error.is_some())
                    || (view.readiness == SimulatorRuntimeReadiness::NotInstalled
                        && data.apple_artifacts_error.is_some())
            } else {
                view.readiness == SimulatorRuntimeReadiness::NotInstalled
                    && (data.prepared_runtimes_error.is_some()
                        || data.apple_artifacts_error.is_some())
            }
        });
        if inventory_failed {
            let msg = if probe.is_macos {
                "Could not inspect macOS Simulator runtimes — retry connection."
            } else {
                "Could not inspect saved simulator runtimes — retry connection."
            };
            return (AppIcon::Warning, tokens.warn, false, String::from(msg));
        }
        let subcopy = if probe.is_macos && view.readiness == SimulatorRuntimeReadiness::SavedArchive
        {
            format!(
                "iOS {} · Archive saved locally — install via Xcode to enable simulators.",
                view.short_label,
            )
        } else {
            format!(
                "iOS {} · {}",
                view.short_label,
                ios_runtime_subcopy(probe.is_macos, &probe.host_arch, Some(view.arch), selected)
            )
        };
        let (glyph_icon, glyph_color, icon_active) = match view.readiness {
            SimulatorRuntimeReadiness::Installed if probe.is_macos => {
                (AppIcon::ReadyOk, tokens.ok, true)
            }
            SimulatorRuntimeReadiness::Installed | SimulatorRuntimeReadiness::SavedArchive => {
                (AppIcon::Download, tokens.accent_text, false)
            }
            SimulatorRuntimeReadiness::NotInstalled => {
                (AppIcon::Download, tokens.label_tertiary, false)
            }
        };
        (glyph_icon, glyph_color, icon_active, subcopy)
    }

    fn render_ios_runtime_label_col(
        &self,
        view: &IosRuntimeRowView<'_>,
        drawer_open: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let probe = &self.setup_ui.host_probe;
        let (glyph_icon, glyph_color, icon_active, subcopy) = Self::ios_runtime_label_status(
            view,
            probe,
            &self.setup_ui.selected_ios_runtime,
            self.daemon_snapshot(),
            tokens,
        );
        let has_saved_or_installed = view.readiness != SimulatorRuntimeReadiness::NotInstalled;
        let space_note = ios_runtime_space_note(
            probe,
            has_saved_or_installed,
            view.has_space || view.phase.is_active(),
            tokens,
        );
        let progress_block = (!has_saved_or_installed)
            .then(|| self.render_apple_download_progress("ios-runtime", view.phase, tokens, cx))
            .flatten();
        div()
            .flex()
            .items_start()
            .gap(px(10.))
            .min_w_0()
            .flex_1()
            .child(self.download_row_icon(glyph_icon, icon_active, glyph_color))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .min_w_0()
                    .flex_1()
                    .child(row_heading(
                        "iOS Simulator Runtime",
                        cupertino_pill("Optional", tokens.label_secondary, tokens),
                        tokens,
                    ))
                    .child(row_detail(subcopy, tokens))
                    .when_some(progress_block, ParentElement::child)
                    .when_some(space_note, ParentElement::child)
                    .child(Self::render_command_toggle_link(
                        CMD_SIMULATOR,
                        drawer_open,
                        tokens,
                        cx,
                    )),
            )
    }

    fn render_runtime_picker(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement {
        let mut list = div().flex().flex_col().gap_1();
        for (index, option) in self.setup_ui.runtime_options.iter().enumerate() {
            let mut row = div()
                .flex()
                .flex_none()
                .items_center()
                .justify_between()
                .py_1()
                .child(row_detail(format!("iOS {}", option.version), tokens));
            let mut buttons = cupertino_segmented_bar(tokens);
            for &arch in &option.arches {
                let version = option.version.clone();
                let active = version == self.setup_ui.selected_ios_runtime
                    && arch.as_str() == self.setup_ui.runtime_arch();
                let name = if arch == ArchFilter::All {
                    "Any"
                } else {
                    arch.as_str()
                };
                let label = if option.recommended(&self.setup_ui.host_probe.host_arch, arch) {
                    format!("{name} · Recommended")
                } else {
                    name.to_owned()
                };
                buttons = buttons.child(
                    cupertino_segment_button((arch.as_str(), index), &label, active, tokens)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.select_ios_runtime(&version, arch, window, cx);
                        })),
                );
            }
            row = row.child(buttons);
            list = list.child(row);
        }
        div()
            .id("runtime-catalog")
            .h(px(192.))
            .overflow_y_scrollbar()
            .child(list)
    }

    fn render_ios_runtime_controls(
        &self,
        view: &IosRuntimeRowView<'_>,
        busy: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let loading = self.setup_ui.runtime_picker == RuntimePicker::Loading;
        let label = if loading {
            "Loading…"
        } else if self.setup_ui.runtime_picker == RuntimePicker::Open {
            "Close Catalog"
        } else {
            "Choose Runtime…"
        };
        let switcher = cupertino_button(
            "runtime-picker",
            CupertinoButtonLabel::Text(label),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            busy || loading,
            tokens,
        )
        .when(!busy && !loading, |button| {
            button.on_click(cx.listener(|this, _, window, cx| {
                this.toggle_runtime_picker(window, cx);
            }))
        });
        let action_el = Self::render_ios_runtime_action_el(view, busy, tokens, cx);
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .child(switcher.when(view.phase.is_active(), |bar| bar.opacity(0.45)))
            .child(action_el)
    }

    fn render_ios_runtime_action_el(
        view: &IosRuntimeRowView<'_>,
        busy: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> AnyElement {
        let can_download = view.has_space;
        if view.readiness != SimulatorRuntimeReadiness::NotInstalled {
            let (label, color) = if view.readiness == SimulatorRuntimeReadiness::Installed {
                ("Ready", tokens.ok)
            } else {
                ("Saved", tokens.accent)
            };
            cupertino_pill(label, color, tokens).into_any_element()
        } else if view.phase.is_active() {
            cupertino_button(
                "setup-pause-ios",
                CupertinoButtonLabel::Text("Pause"),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                false,
                tokens,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.pause_active_apple_download(cx);
            }))
            .into_any_element()
        } else {
            let label = if view.phase.is_paused() {
                "Resume"
            } else {
                "Download"
            };
            cupertino_tinted_button(
                "setup-download-ios",
                label,
                tokens.accent,
                busy || !view.has_space,
                tokens,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                if can_download && !this.is_apple_action_locked() {
                    this.trigger_ios_runtime_download(window, cx);
                }
            }))
            .into_any_element()
        }
    }

    fn render_partial_confirmation(
        &self,
        slot: ActiveAppleDownloadKind,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Option<Div> {
        let pending = self.setup_ui.pending_confirm_delete.as_ref()?;
        if matches!(pending, PendingAppleDelete::PartialDownload { kind, .. } if *kind == slot) {
            Some(Self::render_apple_delete_confirmation(
                pending.clone(),
                tokens,
                cx,
            ))
        } else {
            None
        }
    }

    fn runtime_extraction(&self) -> Option<(u64, u64)> {
        if self.setup_ui.active_apple_download != Some(ActiveAppleDownloadKind::IosRuntime) {
            return None;
        }
        *self.setup_ui.extraction.lock().ok()?
    }

    fn render_apple_download_progress(
        &self,
        id_prefix: &'static str,
        phase: DownloadRowPhase<'_>,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Option<Div> {
        let mono = self.typography.mono_family.clone();
        if phase.is_active()
            && let Some((done, total)) = self.runtime_extraction()
        {
            let (fraction, label) = extraction_readout(done, total);
            return Some(inline_progress_bar(Some(fraction), label, mono, tokens));
        }
        match phase {
            DownloadRowPhase::Fresh => None,
            DownloadRowPhase::Active(None) => Some(inline_progress_bar(
                None,
                "Connecting to Apple CDN (8 parallel streams)…",
                mono,
                tokens,
            )),
            DownloadRowPhase::Active(Some(partial)) => Some(inline_progress_bar(
                Some(resumable_download_fraction(partial)),
                format_resumable_progress(partial, true),
                mono,
                tokens,
            )),
            DownloadRowPhase::Paused(partial) => {
                let pending = partial_delete_target(partial, &self.setup_ui.selected_ios_runtime);
                let hover_err = tokens.err;
                let bar = inline_progress_bar(
                    Some(resumable_download_fraction(partial)),
                    format_resumable_progress(partial, false),
                    mono,
                    tokens,
                );
                if self.setup_ui.pending_confirm_delete.as_ref() == Some(&pending)
                    || self.setup_ui.active_apple_download.is_some()
                {
                    return Some(bar);
                }
                Some(
                    div().flex().flex_col().gap(px(2.)).child(bar).child(
                        div()
                            .id(SharedString::from(format!("setup-discard-{id_prefix}")))
                            .self_start()
                            .cursor_pointer()
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(tokens.label_tertiary)
                            .hover(move |style| style.text_color(hover_err))
                            .child("Discard partial download")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.setup_ui.pending_confirm_delete = Some(pending.clone());
                                cx.notify();
                            })),
                    ),
                )
            }
        }
    }

    fn render_intel_27_warning_callout(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let locked =
            self.setup_ui.active_apple_download == Some(ActiveAppleDownloadKind::IosRuntime);
        let action = cupertino_button(
            "setup-use-ios-26",
            CupertinoButtonLabel::Text("Use 26.5"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            locked,
            tokens,
        )
        .on_click(cx.listener(|this, _, window, cx| {
            this.select_ios_runtime(
                RECOMMENDED_IOS_RUNTIME_X86_64,
                ArchFilter::X86_64,
                window,
                cx,
            );
        }))
        .into_any_element();
        let message = if self.setup_ui.host_probe.is_macos {
            "iOS 27.x uses an ARM64 archive. Choose iOS 26.5 for an Intel Mac."
        } else {
            "iOS 27.x is ARM64-only. On x86_64 hosts, iOS 26.5 is the x86_64 simulator runtime archive."
        };
        cupertino_info_callout(
            message,
            self.icons.icon(AppIcon::About, false),
            action,
            tokens,
        )
    }

    fn render_ready_pane(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let snap = self.daemon_snapshot();
        let probe = &self.setup_ui.host_probe;
        let xtool_ok = component_active_version(snap, "xtool").is_some();
        let swift_ok = component_active_version(snap, "swift").is_some();
        let doctor_failed = has_doctor_failure(snap, probe);
        let core_ok = is_build_tools_ready(snap, probe);
        let env_ok =
            probe.snippets_present && (probe.is_macos || probe.configured_engine.is_some());
        let xcode_state = xcode_readiness_state(snap, probe.is_macos);
        let xcode_ok = xcode_state == XcodeReadiness::Configured;
        let sim_readiness = runtime_readiness_for_arch(
            snap,
            &self.setup_ui.selected_ios_runtime,
            probe.is_macos,
            self.setup_ui.runtime_arch(),
        );

        let core_detail = ready_core_detail(
            core_ok,
            doctor_failed,
            !probe.is_macos && xtool_ok && swift_ok,
        );
        let env_detail = ready_env_detail(probe.is_macos, env_ok);
        let apple_detail = ready_apple_detail(xcode_state, sim_readiness, probe.is_macos);

        cupertino_settings_group(tokens)
            .child(render_summary_row(
                SummaryRowSpec {
                    id: "setup-summary-review-core",
                    title: "iOS Build Tools",
                    detail: core_detail,
                    target: SetupPane::CoreComponents,
                    ready: core_ok,
                    show_divider: true,
                },
                tokens,
                cx,
            ))
            .child(render_summary_row(
                SummaryRowSpec {
                    id: "setup-summary-review-env",
                    title: SetupPane::Environment.title(probe.is_macos),
                    detail: env_detail,
                    target: SetupPane::Environment,
                    ready: env_ok,
                    show_divider: true,
                },
                tokens,
                cx,
            ))
            .child(render_summary_row(
                SummaryRowSpec {
                    id: "setup-summary-review-apple",
                    title: "Xcode & Runtimes",
                    detail: apple_detail,
                    target: SetupPane::Apple,
                    ready: xcode_ok,
                    show_divider: false,
                },
                tokens,
                cx,
            ))
    }

    fn render_command_toggle_link(
        cmd_key: &'static str,
        open: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        // Drawers that list several commands use the plural label.
        let plural = cmd_key == CMD_CORE || cmd_key == CMD_XCODE;
        let label = match (open, plural) {
            (true, true) => "Hide commands",
            (true, false) => "Hide command",
            (false, true) => "Show commands",
            (false, false) => "Show command",
        };
        let hover_color = tokens.label;
        div().flex().pt(px(2.)).child(
            div()
                .id(SharedString::from(format!("setup-toggle-{cmd_key}")))
                .flex_none()
                .cursor_pointer()
                .text_size(px(11.))
                .text_color(tokens.label_secondary)
                .hover(move |style| style.text_color(hover_color))
                .child(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.setup_ui.toggle_command_drawer(cmd_key);
                    cx.notify();
                })),
        )
    }

    fn render_drawer_box(
        &self,
        cmd_key: &'static str,
        command: String,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let copy_id = SharedString::from(format!("setup-copy-{cmd_key}"));
        self.render_drawer_box_with_id(copy_id, command, tokens, cx)
    }

    /// Stacks one copyable command well per entry of `commands`.
    fn render_command_stack(
        &self,
        cmd_key: &'static str,
        commands: Vec<String>,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let mut stack = div().flex().flex_col().gap(px(6.)).min_w_0();
        for (idx, command) in commands.into_iter().enumerate() {
            let copy_id = SharedString::from(format!("setup-copy-{cmd_key}-{idx}"));
            stack = stack.child(self.render_drawer_box_with_id(copy_id, command, tokens, cx));
        }
        stack
    }

    fn render_drawer_box_with_id(
        &self,
        copy_id: SharedString,
        command: String,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let cmd_for_copy = command.clone();
        let copy_btn = cupertino_button(
            copy_id,
            CupertinoButtonLabel::icon(self.icons.icon(AppIcon::Copy, false)),
            CupertinoButtonVariant::Borderless,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .on_click(cx.listener(move |_, _, window, cx| {
            Self::copy_command_with_toast(
                cmd_for_copy.clone(),
                "Copied Command",
                format!("Copied: {cmd_for_copy}"),
                window,
                cx,
            );
        }))
        .into_any_element();

        command_drawer_well(
            command,
            self.typography.mono_family.clone(),
            copy_btn,
            tokens,
        )
    }
}

fn apply_log_batch(
    shell: &mut AppShellWindow,
    batch: Vec<String>,
    cx: &mut Context<'_, AppShellWindow>,
) {
    for line in batch {
        shell.setup_ui.install_queue.append_log_line(line);
    }
    cx.notify();
}

pub(super) fn drain_log_channel(rx: &std::sync::mpsc::Receiver<String>) -> (Vec<String>, bool) {
    let mut batch = Vec::new();
    loop {
        match rx.try_recv() {
            Ok(line) => batch.push(line),
            Err(std::sync::mpsc::TryRecvError::Empty) => return (batch, false),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => return (batch, true),
        }
    }
}

fn execute_core_item_install(
    item: CoreInstallItem,
    paths: &xtoolbox_core::paths::ToolboxPaths,
    sandbox_home: Option<&std::path::Path>,
    current_exe: Option<&std::path::Path>,
    distro: xtoolbox_core::xsim::DistroFamily,
    on_line: impl FnMut(String),
) -> Result<(), String> {
    if let Some(component) = item.component_id() {
        run_component_install_streaming(paths, sandbox_home, current_exe, component, on_line)
            .map_err(|err| err.to_string())
    } else {
        let argv = match item {
            CoreInstallItem::Usbmuxd => pkexec_usbmuxd_argv(distro),
            CoreInstallItem::Keyring => pkexec_keyring_argv(distro),
            CoreInstallItem::Xtool
            | CoreInstallItem::Swift
            | CoreInstallItem::Xdev
            | CoreInstallItem::Xsim => Vec::new(),
        };
        run_validated_pkexec_argv_streaming(&argv, on_line).map_err(|err| err.to_string())
    }
}

#[derive(Clone, Copy)]
struct SummaryRowSpec {
    id: &'static str,
    title: &'static str,
    detail: &'static str,
    target: SetupPane,
    ready: bool,
    show_divider: bool,
}

fn render_summary_row(
    spec: SummaryRowSpec,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let (badge, color) = if spec.ready {
        ("Ready", tokens.ok)
    } else {
        ("Pending", tokens.warn)
    };
    let trailing = div()
        .flex_none()
        .flex()
        .items_center()
        .gap_2()
        .when(!spec.ready, |this| {
            let target = spec.target;
            this.child(
                cupertino_button(
                    spec.id,
                    CupertinoButtonLabel::Text("Review"),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    false,
                    tokens,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.jump_to_setup_pane(target, cx);
                })),
            )
        })
        .child(cupertino_pill(badge, color, tokens));

    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .px_4()
        .py(px(12.))
        .when(spec.show_divider, |this| {
            this.border_b_1().border_color(tokens.separator)
        })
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
                        .child(spec.title),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(tokens.label_secondary)
                        .child(spec.detail),
                ),
        )
        .child(trailing)
}

fn extraction_readout(done: u64, total: u64) -> (f32, String) {
    let percent = u128::from(done) * 100 / u128::from(total.max(1));
    let pct = u8::try_from(percent.min(100)).unwrap_or(100);
    let label = format!(
        "Extracting runtime DMG · {pct}% · {} / {}",
        format_gigabytes(done),
        format_gigabytes(total)
    );
    (f32::from(pct) / 100.0, label)
}

fn apply_polled_progress(
    shell: &mut AppShellWindow,
    component: xtoolbox_core::manifest::ComponentId,
    progress: crate::setup_flow::DownloadProgress,
    cx: &mut Context<'_, AppShellWindow>,
) {
    if shell
        .setup_ui
        .install_queue
        .current
        .and_then(CoreInstallItem::component_id)
        == Some(component)
    {
        shell.setup_ui.install_queue.progress_fraction = progress.fraction;
        shell.setup_ui.install_queue.progress_label = progress.label;
        cx.notify();
    }
}

/// Step subtitle shown under the pane title. Steps 3 and 4 use copy that
/// matches the terminal PATH, auto-completion, and Apple sign-in rows.
const fn stage_subtitle(pane: SetupPane, is_macos: bool) -> &'static str {
    match pane {
        SetupPane::Environment if is_macos => {
            "Review macOS native passthrough, add xtoolbox to your terminal PATH, and install shell auto-completions."
        }
        SetupPane::Environment => {
            "Choose your container engine, add xtoolbox to your terminal PATH, and install shell auto-completions."
        }
        SetupPane::Apple => {
            "Sign in to download Xcode or import a local archive, and optionally fetch an iOS Simulator runtime."
        }
        other => other.subtitle(is_macos),
    }
}

/// Row title plus a trailing status pill; the title wraps and the pill keeps its size.
fn row_heading(title: &'static str, pill: Div, tokens: &CupertinoTokens) -> Div {
    row_heading_opt(title, Some(pill), tokens)
}

fn row_heading_opt(title: &'static str, pill: Option<Div>, tokens: &CupertinoTokens) -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_2()
        .min_w_0()
        .flex_1()
        .child(
            div()
                .min_w_0()
                .text_size(px(13.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(tokens.label)
                .child(title),
        )
        .when_some(pill, ParentElement::child)
}

/// Secondary `11px` row description that wraps inside its column.
fn row_detail(text: impl Into<SharedString>, tokens: &CupertinoTokens) -> Div {
    div()
        .min_w_0()
        .text_size(px(11.))
        .line_height(px(15.))
        .text_color(tokens.label_secondary)
        .child(text.into())
}

fn render_host_issue_line(severity: CheckStatus, summary: &str, tokens: &CupertinoTokens) -> Div {
    let color = match severity {
        CheckStatus::Fail => tokens.err,
        CheckStatus::Warn => tokens.warn,
        CheckStatus::Ok => tokens.ok,
    };
    div()
        .flex()
        .items_start()
        .gap(px(6.))
        .min_w_0()
        .child(
            div()
                .flex_none()
                .mt(px(5.))
                .size(px(5.))
                .rounded_full()
                .bg(color),
        )
        .child(
            div()
                .min_w_0()
                .flex_1()
                .text_size(px(11.))
                .line_height(px(15.))
                .text_color(tokens.label_secondary)
                .child(summary.to_owned()),
        )
}

/// Summarizes real host diagnostics, preferring the live daemon report and
/// falling back to the local probe so the row never waits on the daemon.
fn host_doctor_status(
    snap: Option<&DaemonShellSnapshot>,
    probe: &SetupHostProbe,
    tokens: &CupertinoTokens,
) -> HostDoctorStatus {
    let Some(report) = effective_doctor(snap, probe) else {
        return HostDoctorStatus {
            icon: AppIcon::Doctor,
            color: tokens.label_secondary,
            summary: String::from("Checking this host…"),
            issues: Vec::new(),
        };
    };
    let count = |status: CheckStatus| {
        report
            .checks
            .iter()
            .filter(|check| check.status == status)
            .count()
    };
    let (fails, warns) = (count(CheckStatus::Fail), count(CheckStatus::Warn));
    let host = format!("{} {}", report.os, report.arch);
    let issues = report
        .checks
        .iter()
        .filter(|check| check.status != CheckStatus::Ok)
        .take(MAX_LISTED_HOST_ISSUES)
        .map(|check| (check.status, check.summary.clone()))
        .collect();
    let (icon, color, verdict) = if !report.ok || fails > 0 {
        (
            AppIcon::Error,
            tokens.err,
            format!("{} blocking · {warns} optional", fails.max(1)),
        )
    } else if warns > 0 {
        (
            AppIcon::Warning,
            tokens.warn,
            format!("required checks passed · {warns} optional"),
        )
    } else {
        (
            AppIcon::ReadyOk,
            tokens.ok,
            format!("all {} host checks passed", report.checks.len()),
        )
    };
    HostDoctorStatus {
        icon,
        color,
        summary: format!("{host} · {verdict}"),
        issues,
    }
}

/// Returns the running banner label for the active item in `install_queue`.
fn active_core_install_banner_label(
    queue: &crate::setup_flow::CoreInstallQueueState,
) -> Option<String> {
    let item = queue.current?;
    let step_num = queue.completed_count.saturating_add(1);
    let total = queue.total_items.max(1);
    Some(format!(
        "Installing {} ({step_num} of {total})…",
        item.label()
    ))
}

/// Clears finished/failed status banners while preserving in-flight [`TaskStatus::Running`].
pub(super) fn clear_finished_task_status(status: &mut TaskStatus) {
    if !matches!(status, TaskStatus::Running { .. }) {
        *status = TaskStatus::Idle;
    }
}

fn partial_delete_target(partial: &ResumableAppleDownload, selected: &str) -> PendingAppleDelete {
    use crate::setup_flow::ResumableDownloadKind;
    let (kind, label) = match partial.kind {
        ResumableDownloadKind::XcodeXip => {
            (ActiveAppleDownloadKind::Xcode, String::from("Xcode.xip"))
        }
        ResumableDownloadKind::IosSimulatorDmg => {
            let version = partial
                .filename
                .strip_prefix("iOS_")
                .and_then(|name| name.strip_suffix(".dmg"))
                .and_then(|name| name.split('_').next())
                .filter(|name| name.starts_with(|c: char| c.is_ascii_digit()))
                .unwrap_or(selected);
            (
                ActiveAppleDownloadKind::IosRuntime,
                format!("iOS {version} Simulator runtime ({})", partial.filename),
            )
        }
    };
    PendingAppleDelete::PartialDownload { kind, label }
}

/// Platform-honest iOS runtime row subtitle using both host architecture and chosen target arch.
fn ios_runtime_subcopy(
    is_macos: bool,
    host_arch: &str,
    target_arch: Option<&str>,
    selected_runtime: &str,
) -> &'static str {
    let arch = target_arch.unwrap_or_else(|| ios_download_arch_arg(selected_runtime, host_arch));
    if arch == "all" {
        return "Any architecture · Apple catalog";
    }
    if arch == "universal" {
        return "Universal archive · Apple catalog";
    }
    if !is_macos {
        return if arch == "arm64" {
            "ARM64 archive · direct Apple CDN"
        } else {
            "x86_64 archive · direct Apple CDN"
        };
    }
    let host_is_arm64 = matches!(host_arch, "aarch64" | "arm64");
    let is_27 = selected_runtime.starts_with("27.");
    match (host_is_arm64, arch, is_27) {
        (false, "x86_64", _) => "native x86_64 · direct Apple CDN",
        (true, "arm64", true) => "native ARM64 · direct Apple CDN",
        (true, "arm64", false) => "legacy runtime · direct Apple CDN",
        (_, "arm64", _) => "ARM64 archive · direct Apple CDN",
        _ => "x86_64 archive · direct Apple CDN",
    }
}

const fn ready_core_detail(
    core_ok: bool,
    doctor_failed: bool,
    tools_only_linux: bool,
) -> &'static str {
    if core_ok {
        "xtool and Swift toolchain verified on this machine"
    } else if doctor_failed {
        "Host diagnostics reported a blocking issue — review iOS Build Tools"
    } else if tools_only_linux {
        "xtool and Swift installed — finish Linux USB or keyring setup"
    } else {
        "xtool or Swift missing — install now or later from Overview"
    }
}

const fn ready_env_detail(is_macos: bool, env_ok: bool) -> &'static str {
    match (is_macos, env_ok) {
        (true, true) => "macOS native passthrough & terminal PATH files configured",
        (true, false) => "Terminal PATH environment can be written now or later",
        (false, true) => "Container engine preference saved & terminal PATH files written",
        (false, false) => "Container engine or terminal PATH can be finished later",
    }
}

const fn ready_apple_detail(
    xcode_state: XcodeReadiness,
    sim_readiness: SimulatorRuntimeReadiness,
    is_macos: bool,
) -> &'static str {
    match (xcode_state, sim_readiness) {
        (XcodeReadiness::Configured, SimulatorRuntimeReadiness::Installed) if is_macos => {
            "Xcode SDK and iOS Simulator runtime ready"
        }
        (XcodeReadiness::Configured, SimulatorRuntimeReadiness::SavedArchive) if is_macos => {
            "Xcode SDK ready · iOS Simulator runtime archive saved"
        }
        (
            XcodeReadiness::Configured,
            SimulatorRuntimeReadiness::Installed | SimulatorRuntimeReadiness::SavedArchive,
        ) => "Xcode SDK ready · iOS Simulator runtime saved",
        (XcodeReadiness::Configured, SimulatorRuntimeReadiness::NotInstalled) => {
            "Xcode SDK ready · Simulator runtime optional in Xcode & Runtimes"
        }
        (XcodeReadiness::Downloaded, _) => {
            "Xcode archive downloaded — configure the SDK from Overview or Xcode & Runtimes"
        }
        (XcodeReadiness::NotInstalled, SimulatorRuntimeReadiness::Installed) if is_macos => {
            "iOS Simulator runtime ready · Import Xcode in Xcode & Runtimes"
        }
        (
            XcodeReadiness::NotInstalled,
            SimulatorRuntimeReadiness::Installed | SimulatorRuntimeReadiness::SavedArchive,
        ) => "Simulator runtime saved · Import Xcode in Xcode & Runtimes",
        (XcodeReadiness::NotInstalled, SimulatorRuntimeReadiness::NotInstalled) => {
            "Download or import Xcode anytime in Xcode & Runtimes to build apps"
        }
    }
}

/// Maps [`XcodeReadiness`] to its setup-pane icon, tint, and subtitle copy.
fn xcode_readiness_presentation(
    readiness: XcodeReadiness,
    xtool_installed: bool,
    tokens: &CupertinoTokens,
) -> (AppIcon, Hsla, &'static str) {
    match readiness {
        XcodeReadiness::Configured => (
            AppIcon::ReadyOk,
            tokens.ok,
            "Xcode SDK configured and ready",
        ),
        XcodeReadiness::Downloaded if !xtool_installed => (
            AppIcon::AppleStore,
            tokens.accent_text,
            "Install xtool first to configure the Xcode SDK from your saved archive",
        ),
        XcodeReadiness::Downloaded => (
            AppIcon::AppleStore,
            tokens.accent_text,
            "Xcode archive saved locally — configure the SDK to build iOS apps",
        ),
        XcodeReadiness::NotInstalled => (
            AppIcon::AppleStore,
            tokens.label_tertiary,
            "Download directly from Apple (requires Apple Account) or import a local .xip archive",
        ),
    }
}

fn versioned_core_item(
    snap: Option<&DaemonShellSnapshot>,
    item: CoreInstallItem,
    name: &'static str,
    label: &str,
    pending: &str,
) -> CoreChecklistItem {
    let component_key = item.component_id().map_or_else(
        || item.label(),
        xtoolbox_core::manifest::ComponentId::as_str,
    );
    let (detail, ready) = component_active_version(snap, component_key).map_or_else(
        || (format!("{label} · {pending}"), false),
        |version| (format!("{label} · v{version}"), true),
    );
    CoreChecklistItem {
        item,
        name,
        detail,
        ready,
    }
}

fn linux_usbmuxd_checklist_item(
    snap: Option<&DaemonShellSnapshot>,
    probe: &SetupHostProbe,
) -> CoreChecklistItem {
    let ready = is_usbmuxd_ready(snap, probe);
    let state = if ready {
        "Active"
    } else if pkexec_usbmuxd_argv(probe.distro).is_empty() {
        "install with your package manager"
    } else {
        "needed to pair iPhone and iPad over USB"
    };
    CoreChecklistItem {
        item: CoreInstallItem::Usbmuxd,
        name: "usbmuxd",
        detail: format!("USB device daemon · {state}"),
        ready,
    }
}

fn linux_keyring_checklist_item(probe: &SetupHostProbe) -> CoreChecklistItem {
    let keyring_state = if probe.keyring_ready {
        "Active"
    } else if pkexec_keyring_argv(probe.distro).is_empty() {
        "install libsecret with your package manager"
    } else {
        "stores Apple Account sessions securely"
    };
    CoreChecklistItem {
        item: CoreInstallItem::Keyring,
        name: "OS Keyring",
        detail: format!("secret-tool · {keyring_state}"),
        ready: probe.keyring_ready,
    }
}

/// Builds the ordered Core Components checklist (`usbmuxd`, `OS Keyring`, `xsim` on Linux only).
fn core_checklist_items(
    snap: Option<&DaemonShellSnapshot>,
    probe: &SetupHostProbe,
) -> Vec<CoreChecklistItem> {
    let mut items = vec![
        versioned_core_item(
            snap,
            CoreInstallItem::Xtool,
            "xtool",
            "xtool CLI",
            "builds and signs iOS apps",
        ),
        versioned_core_item(
            snap,
            CoreInstallItem::Swift,
            "Swift",
            "Swift Toolchain",
            "managed compiler for iOS builds",
        ),
        versioned_core_item(
            snap,
            CoreInstallItem::Xdev,
            "xdev",
            "xdev CLI",
            "unified project build and deploy CLI",
        ),
    ];
    if !probe.is_macos {
        items.push(versioned_core_item(
            snap,
            CoreInstallItem::Xsim,
            "xsim",
            "xsim Runtime",
            "containerized iOS Simulator manager",
        ));
        items.push(linux_usbmuxd_checklist_item(snap, probe));
        items.push(linux_keyring_checklist_item(probe));
    }
    items
}

/// CLI equivalents of the Core Components install action.
fn core_cli_commands(snap: Option<&DaemonShellSnapshot>, probe: &SetupHostProbe) -> Vec<String> {
    let mut commands = Vec::new();
    if !probe.is_macos && !is_usbmuxd_ready(snap, probe) {
        commands.push(usbmuxd_cli_command(probe.distro));
    }
    if !probe.is_macos && !probe.keyring_ready {
        commands.push(keyring_cli_command(probe.distro));
    }
    commands.push(String::from("xtoolbox install xtool"));
    commands.push(String::from("xtoolbox install swift"));
    commands.push(String::from("xtoolbox install xdev"));
    if !probe.is_macos {
        commands.push(String::from("xtoolbox install xsim"));
    }
    commands
}

/// CLI equivalents of the Xcode row actions for the current sign-in state.
fn xcode_cli_commands(status: &AppleSignInStatus) -> Vec<String> {
    let first = status.account().map_or_else(
        || String::from("xtoolbox apple login"),
        |account| {
            format!(
                "xtoolbox apple download latest --kind xip --account {}",
                shell_quote_arg(account)
            )
        },
    );
    vec![
        first,
        String::from("xtoolbox apple import ~/Downloads/Xcode.xip"),
    ]
}

const fn apple_storage_meta(
    tier: AppleStorageTier,
    is_sandboxed: bool,
    tokens: &CupertinoTokens,
) -> (&'static str, Hsla, &'static str) {
    match tier {
        AppleStorageTier::Ready => (
            "Ready",
            tokens.ok,
            "Meets preliminary minimum for Xcode and a simulator runtime (actual archives vary by version).",
        ),
        AppleStorageTier::XcodeOnly => (
            "Limited Space",
            tokens.warn,
            "Meets preliminary minimum for Xcode (additional space needed for Simulator; actual archives vary by version).",
        ),
        AppleStorageTier::Low if is_sandboxed => (
            "Low Space",
            tokens.err,
            "Temporary sandbox storage is low — run without --sandbox to use full disk space.",
        ),
        AppleStorageTier::Low => (
            "Low Space",
            tokens.err,
            "Xcode needs 5.0 GB free and iOS Simulator needs about 40.0 GB free. Free space, then click Refresh.",
        ),
    }
}

fn render_low_space_note(required_bytes: u64, available_bytes: u64, color: Hsla) -> Div {
    div()
        .min_w_0()
        .text_size(px(11.))
        .line_height(px(15.))
        .text_color(color)
        .child(format!(
            "Needs {} free to download ({} available)",
            format_gigabytes(required_bytes),
            format_gigabytes(available_bytes)
        ))
}

fn ios_runtime_space_note(
    probe: &SetupHostProbe,
    ready: bool,
    has_space: bool,
    tokens: &CupertinoTokens,
) -> Option<Div> {
    if ready || has_space {
        return None;
    }
    let stats = probe.disk_space?;
    let color = if has_enough_disk_space(Some(stats), XCODE_DOWNLOAD_REQUIRED_BYTES) {
        tokens.warn
    } else {
        tokens.err
    };
    Some(render_low_space_note(
        IOS_RUNTIME_DOWNLOAD_REQUIRED_BYTES,
        stats.available_bytes,
        color,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extraction_progress_uses_the_dmg_size() {
        assert_eq!(
            extraction_readout(1 << 30, 4 << 30),
            (
                0.25,
                String::from("Extracting runtime DMG · 25% · 1.0 GB / 4.0 GB")
            )
        );
    }

    #[test]
    fn xcode_commands_follow_sign_in_state() {
        let signed_out = xcode_cli_commands(&AppleSignInStatus::SignedOut);
        assert_eq!(
            signed_out.first().map(String::as_str),
            Some("xtoolbox apple login")
        );
        let signed_in = xcode_cli_commands(&AppleSignInStatus::SignedIn {
            account: String::from("dev@example.com"),
            scope: crate::setup_flow::AppleKeyringScope::DownloadOnly,
        });
        assert_eq!(
            signed_in.first().map(String::as_str),
            Some("xtoolbox apple download latest --kind xip --account dev@example.com")
        );
        for commands in [signed_out, signed_in] {
            assert_eq!(commands.len(), 2);
            assert!(commands.iter().any(|cmd| cmd.contains("apple import")));
        }
    }

    #[test]
    fn partial_confirmation_names_the_saved_archive_even_after_switching_versions() {
        use crate::setup_flow::ResumableDownloadKind;
        let mut partial = ResumableAppleDownload {
            dir_name: String::from("download"),
            fingerprint: String::from("download"),
            version: Some(String::from("26.5")),
            arch: Some(String::from("arm64")),
            filename: String::from("iOS_26.5_arm64.dmg"),
            kind: ResumableDownloadKind::IosSimulatorDmg,
            completed_bytes: 1,
            total_bytes: 2,
            completed_chunks: 1,
            total_chunks: 2,
            part_allocated_bytes: 1,
        };
        assert_eq!(
            partial_delete_target(&partial, "27.0"),
            PendingAppleDelete::PartialDownload {
                kind: ActiveAppleDownloadKind::IosRuntime,
                label: String::from("iOS 26.5 Simulator runtime (iOS_26.5_arm64.dmg)"),
            }
        );
        partial.kind = ResumableDownloadKind::XcodeXip;
        partial.filename = String::from("Xcode.xip");
        assert_eq!(
            partial_delete_target(&partial, "27.0"),
            PendingAppleDelete::PartialDownload {
                kind: ActiveAppleDownloadKind::Xcode,
                label: String::from("Xcode.xip"),
            }
        );
    }

    #[test]
    fn xcode_command_quotes_shell_metacharacters_as_one_account() {
        let commands = xcode_cli_commands(&AppleSignInStatus::SignedIn {
            account: String::from("o'neil$(id);@example.com"),
            scope: crate::setup_flow::AppleKeyringScope::DownloadOnly,
        });
        assert_eq!(
            commands.first().map(String::as_str),
            Some(
                r"xtoolbox apple download latest --kind xip --account 'o'\''neil$(id);@example.com'"
            )
        );
    }

    #[test]
    fn stage_subtitle_overrides_only_environment_and_apple() {
        for is_macos in [false, true] {
            assert!(stage_subtitle(SetupPane::Environment, is_macos).contains("terminal PATH"));
            assert!(stage_subtitle(SetupPane::Environment, is_macos).contains("auto-completions"));
            assert!(stage_subtitle(SetupPane::Apple, is_macos).contains("Sign in"));
            for pane in [
                SetupPane::Greeting,
                SetupPane::CoreComponents,
                SetupPane::Ready,
            ] {
                assert_eq!(stage_subtitle(pane, is_macos), pane.subtitle(is_macos));
            }
        }
    }

    #[test]
    fn clear_finished_task_status_preserves_running_and_resets_terminal_states() {
        let mut running = TaskStatus::Running {
            label: String::from("Configuring Xcode SDK…"),
        };
        clear_finished_task_status(&mut running);
        assert!(matches!(running, TaskStatus::Running { .. }));

        let mut failed = TaskStatus::Failed {
            message: String::from("failed"),
        };
        clear_finished_task_status(&mut failed);
        assert_eq!(failed, TaskStatus::Idle);

        let mut succeeded = TaskStatus::Succeeded {
            message: String::from("done"),
        };
        clear_finished_task_status(&mut succeeded);
        assert_eq!(succeeded, TaskStatus::Idle);
    }

    #[test]
    fn ios_runtime_subcopy_and_xcode_presentation_respect_platform_and_xtool() {
        assert_eq!(
            ios_runtime_subcopy(false, "aarch64", None, "26.5"),
            "ARM64 archive · direct Apple CDN"
        );
        assert_eq!(
            ios_runtime_subcopy(false, "x86_64", None, "26.5"),
            "x86_64 archive · direct Apple CDN"
        );
        assert!(!ios_runtime_subcopy(false, "x86_64", None, "27.0").contains("emulation"));
        assert!(!ios_runtime_subcopy(false, "x86_64", None, "26.5").contains("native"));
        assert_eq!(
            ios_runtime_subcopy(true, "x86_64", None, "27.0"),
            "ARM64 archive · direct Apple CDN"
        );
        assert_eq!(
            ios_runtime_subcopy(true, "x86_64", Some("arm64"), "26.5"),
            "ARM64 archive · direct Apple CDN"
        );
        assert_eq!(
            ios_runtime_subcopy(true, "aarch64", Some("x86_64"), "26.5"),
            "x86_64 archive · direct Apple CDN"
        );
        assert_eq!(
            ios_runtime_subcopy(true, "aarch64", Some("arm64"), "26.5"),
            "legacy runtime · direct Apple CDN"
        );
        assert_eq!(
            ios_runtime_subcopy(false, "x86_64", Some("all"), "16.4"),
            "Any architecture · Apple catalog"
        );

        let tokens = CupertinoTokens::dark(crate::theme::cupertino::AccentColor::Blue);
        let (_, _, missing_xtool) =
            xcode_readiness_presentation(XcodeReadiness::Downloaded, false, &tokens);
        assert!(missing_xtool.contains("Install xtool first"));
        let (_, _, ready_to_configure) =
            xcode_readiness_presentation(XcodeReadiness::Downloaded, true, &tokens);
        assert!(ready_to_configure.contains("configure the SDK"));

        let mut queue = crate::setup_flow::CoreInstallQueueState::default();
        assert_eq!(active_core_install_banner_label(&queue), None);
        queue.start_batch(vec![CoreInstallItem::Xtool, CoreInstallItem::Swift]);
        assert_eq!(
            active_core_install_banner_label(&queue).as_deref(),
            Some("Installing xtool (1 of 2)…")
        );
    }

    #[test]
    fn ready_summary_copy_covers_all_platform_and_doctor_states() {
        assert!(ready_env_detail(true, true).contains("macOS native"));
        assert!(ready_env_detail(true, false).contains("later"));
        assert!(ready_env_detail(false, true).contains("Container engine preference"));
        assert!(ready_env_detail(false, false).contains("finished later"));

        assert!(ready_core_detail(true, false, false).contains("verified"));
        assert!(ready_core_detail(false, true, false).contains("iOS Build Tools"));
        assert!(ready_core_detail(false, false, true).contains("USB or keyring"));
        assert!(ready_core_detail(false, false, false).contains("Overview"));
    }

    #[test]
    fn core_checklist_and_cli_commands_include_xdev_and_linux_xsim() {
        let dir = tempfile::TempDir::new().unwrap();
        let paths =
            xtoolbox_core::paths::ToolboxPaths::resolve(&xtoolbox_core::paths::EnvSnapshot {
                xtoolbox_home: Some(dir.path().to_path_buf()),
                ..Default::default()
            })
            .unwrap();
        let mut probe = SetupHostProbe::fast_local(&paths);
        probe.is_macos = false;
        let linux_items = core_checklist_items(None, &probe);
        assert!(
            linux_items
                .iter()
                .any(|it| it.item == CoreInstallItem::Xdev)
        );
        assert!(
            linux_items
                .iter()
                .any(|it| it.item == CoreInstallItem::Xsim)
        );
        let linux_cmds = core_cli_commands(None, &probe);
        assert!(linux_cmds.iter().any(|c| c == "xtoolbox install xdev"));
        assert!(linux_cmds.iter().any(|c| c == "xtoolbox install xsim"));

        probe.is_macos = true;
        let mac_items = core_checklist_items(None, &probe);
        assert!(mac_items.iter().any(|it| it.item == CoreInstallItem::Xdev));
        assert!(!mac_items.iter().any(|it| it.item == CoreInstallItem::Xsim));
    }
}
