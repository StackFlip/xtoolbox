//! Cupertino split-view desktop shell hosting the `AppIcon` sidebar, live OS &
//! override theme synchronization, async daemon auto-start, and the Setup,
//! Workspace, and Settings views plus modal overlays.

use std::collections::BTreeSet;

use gpui_kit::component::color_picker::{ColorPickerEvent, ColorPickerState};
use gpui_kit::component::input::InputEvent;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::{
    App, Bounds, Div, Entity, FocusHandle, FontWeight, KeyDownEvent, Render, SharedString,
    TitlebarOptions, Window, WindowAppearance, WindowBounds, WindowOptions, div, prelude::*, px,
    size,
};

use crate::daemon::{
    DaemonClient, DaemonConnectionState, connect_or_start_daemon, format_service_error_for_user,
};
use crate::launch::ResolvedLaunch;
use crate::prefs::{
    DesktopPrefs, ShimInventory, inspect_shims, save_visual_prefs, set_bare_shims_preserving_named,
    set_named_shim, set_update_channel,
};
use crate::setup_flow::{
    RootMode, SetupUiState, reconcile_startup_root_mode, resolve_initial_root_mode,
    scan_resumable_apple_downloads,
};
use crate::theme::cupertino::{
    AccentPalette, AccentPreference, AppearancePreference, CupertinoTokens, SystemAccent,
    detect_system_accent, hsla_to_rgb_hex, sync_component_theme,
};
use crate::theme::fonts::{
    TypographyOptions, TypographyResolution, default_font_search_dirs, load_typography,
};
use crate::theme::icons::{IconRegistry, default_icon_svg_search_dirs};
use crate::theme::phosphor_assets::{AppAssets, BrandIconSize, PreloadedBrandIcon};
use crate::ui::components_view::ActiveComponentOp;
use crate::ui::cupertino_controls::{app_brand_icon, cupertino_pill};
use crate::ui::cupertino_toast::{
    CupertinoToast, TOAST_EXIT_DURATION, TOAST_UNHOVER_RESUME_TTL, ToastKind, mark_toast_closing,
    push_toast_bounded, render_toast_stack, set_toast_hovered, should_auto_dismiss_toast,
    ttl_for_kind,
};
use crate::ui::nav::{NavGroup, NavSection};
use crate::ui::simulators_view::{SimulatorsLoadState, SimulatorsUiState};
use crate::ui::tools_mcp_view::ToolsMcpUiState;
use crate::ui::upload_sign_view::UploadSignUiState;
use xtoolbox_core::manifest::Channel;
use xtoolbox_core::setup::load_setup_state;

/// Default window width in logical pixels.
pub const DEFAULT_WINDOW_WIDTH: f32 = 1040.0;
/// Default window height in logical pixels.
pub const DEFAULT_WINDOW_HEIGHT: f32 = 700.0;
/// Minimum window width in logical pixels.
pub const MIN_WINDOW_WIDTH: f32 = 820.0;
/// Minimum window height in logical pixels.
pub const MIN_WINDOW_HEIGHT: f32 = 540.0;

/// Tracks which workflow owns the shared component install output panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ComponentLogOrigin {
    Overview,
    Simulators,
    XcodeSdk,
}

/// Returns `true` when non-empty component log lines match the expected `origin`.
pub(super) const fn should_show_component_log(
    origin: Option<ComponentLogOrigin>,
    expected: ComponentLogOrigin,
    has_lines: bool,
) -> bool {
    has_lines && matches!(origin, Some(active) if active as u8 == expected as u8)
}

/// Signal driving startup Setup Assistant reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StartupSyncSignal {
    HostProbeArrived,
    SnapshotArrived,
}

/// Tracks whether startup Setup Assistant auto-reconciliation is still pending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StartupSetupSync {
    /// Waiting for both the initial daemon snapshot and initial host probe.
    Waiting {
        /// `true` once the first background host probe has completed.
        host_probe_ready: bool,
        /// `true` once the first live daemon snapshot has connected.
        snapshot_ready: bool,
    },
    /// Reconciled against initial live inputs or superseded by explicit user navigation.
    Settled,
}

/// Interactive desktop shell owning daemon polling, navigation, and shared UI state.
#[derive(Debug)]
pub struct AppShellWindow {
    pub(super) launch: ResolvedLaunch,
    pub(super) typography: TypographyResolution,
    pub(super) icons: IconRegistry,
    pub(super) brand_icon: Option<PreloadedBrandIcon>,
    pub(super) prefs: DesktopPrefs,
    pub(super) system_accent: SystemAccent,
    pub(super) shims: ShimInventory,
    pub(super) daemon_client: DaemonClient,
    pub(super) daemon_state: DaemonConnectionState,
    pub(super) startup_setup_sync: StartupSetupSync,
    pub(super) daemon_connect_generation: u64,
    pub(super) root_mode: RootMode,
    pub(super) setup_ui: SetupUiState,
    pub(super) sim_ui: SimulatorsUiState,
    pub(super) upload_ui: UploadSignUiState,
    pub(super) tools_ui: ToolsMcpUiState,
    pub(super) active_section: NavSection,
    pub(super) checking_updates: bool,
    pub(super) last_update_summary: Option<String>,
    pub(super) last_update_verified: bool,
    pub(super) update_check_generation: u64,
    pub(super) updatable_components: BTreeSet<String>,
    pub(super) components_advanced_open: bool,
    pub(super) busy_artifact_sha: Option<String>,
    pub(super) busy_component: Option<ActiveComponentOp>,
    pub(super) component_install_log: Vec<String>,
    pub(super) component_log_origin: Option<ComponentLogOrigin>,
    pub(super) component_log_generation: u64,
    pub(super) toasts: Vec<CupertinoToast>,
    pub(super) next_toast_id: u64,
    pub(super) focus_handle: FocusHandle,
    pub(super) accent_picker_state: Entity<ColorPickerState>,
}

impl AppShellWindow {
    /// Initializes theme state, loads `<CONFIG>/desktop.toml` & shims, starts
    /// background daemon auto-connect, and builds the desktop shell entity.
    #[must_use]
    pub fn new(
        launch: ResolvedLaunch,
        typography: TypographyResolution,
        icons: IconRegistry,
        prefs: DesktopPrefs,
        shims: ShimInventory,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> Self {
        let setup_ui = SetupUiState::from_paths(&launch.paths);
        let setup_state = load_setup_state(&launch.paths).unwrap_or_default();
        let root_mode = resolve_initial_root_mode(
            launch.entry_mode,
            &prefs,
            &setup_state,
            None,
            &setup_ui.host_probe,
        );
        let daemon_client = DaemonClient::new(launch.socket_path.clone());
        let initial_accent = prefs
            .accent
            .resolve_palette(&SystemAccent::default())
            .accent;
        let accent_picker_state =
            cx.new(|cx| ColorPickerState::new(window, cx).default_value(initial_accent));
        let sim_ui = SimulatorsUiState::new(window, cx);
        let tools_ui = ToolsMcpUiState::for_platform(setup_ui.host_probe.is_macos);
        let brand_icon = PreloadedBrandIcon::preload(cx);
        let shell = Self {
            launch,
            typography,
            icons,
            brand_icon,
            prefs,
            system_accent: SystemAccent::default(),
            shims,
            daemon_client,
            daemon_state: DaemonConnectionState::Connecting,
            startup_setup_sync: StartupSetupSync::Waiting {
                host_probe_ready: false,
                snapshot_ready: false,
            },
            daemon_connect_generation: 0,
            root_mode,
            setup_ui,
            sim_ui,
            upload_ui: UploadSignUiState::default(),
            tools_ui,
            active_section: NavSection::Components,
            checking_updates: false,
            last_update_summary: None,
            last_update_verified: false,
            update_check_generation: 0,
            updatable_components: BTreeSet::new(),
            components_advanced_open: false,
            busy_artifact_sha: None,
            busy_component: None,
            component_install_log: Vec::new(),
            component_log_origin: None,
            component_log_generation: 0,
            toasts: Vec::new(),
            next_toast_id: 0,
            focus_handle: cx.focus_handle(),
            accent_picker_state,
        };
        shell.sync_theme(window, cx);
        shell.wire_overlay_subscriptions(window, cx);
        cx.observe_window_appearance(window, |this, window, cx| {
            this.sync_theme(window, cx);
            Self::trigger_system_accent_refresh(window, cx);
            cx.notify();
        })
        .detach();
        let mut shell = shell;
        shell.trigger_daemon_connect(true, cx);
        shell.trigger_host_probe(cx);
        Self::trigger_system_accent_refresh(window, cx);
        shell
    }

    /// Subscribes to the custom accent picker and input return/change handlers.
    fn wire_overlay_subscriptions(&self, window: &Window, cx: &mut Context<'_, Self>) {
        cx.subscribe_in(
            &self.accent_picker_state,
            window,
            |this, _, event: &ColorPickerEvent, window, cx| {
                if let ColorPickerEvent::Change(Some(color)) = event {
                    let custom = AccentPreference::Custom(hsla_to_rgb_hex(*color));
                    this.apply_accent(custom, window, cx);
                }
            },
        )
        .detach();
        cx.subscribe_in(
            &self.sim_ui.new_device_name_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.submit_create_simulator(window, cx);
                }
            },
        )
        .detach();
        cx.subscribe_in(
            &self.sim_ui.open_url_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.submit_open_url(window, cx);
                }
            },
        )
        .detach();
        cx.subscribe_in(
            &self.sim_ui.clone_name_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.submit_clone_simulator(window, cx);
                }
            },
        )
        .detach();
        cx.subscribe_in(
            &self.sim_ui.search_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.on_sim_search_changed(window, cx);
                }
            },
        )
        .detach();
    }

    /// Points the custom color picker at the currently effective accent color
    /// without emitting a change event.
    pub(super) fn sync_accent_picker(&self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let accent = self.effective_accent_palette().accent;
        self.accent_picker_state
            .update(cx, |picker, cx| picker.set_value(accent, window, cx));
    }

    pub(super) fn effective_appearance(&self, window: &Window) -> WindowAppearance {
        self.prefs.appearance.resolve(window.appearance())
    }

    pub(super) fn effective_accent_palette(&self) -> AccentPalette {
        self.prefs.accent.resolve_palette(&self.system_accent)
    }

    pub(super) fn effective_tokens(&self, window: &Window) -> CupertinoTokens {
        CupertinoTokens::for_appearance_palette(
            self.effective_appearance(window),
            self.effective_accent_palette(),
        )
    }

    pub(super) fn trigger_system_accent_refresh(window: &Window, cx: &mut Context<'_, Self>) {
        cx.spawn_in(window, async move |this, cx| {
            let detected = cx
                .background_executor()
                .spawn(async move { detect_system_accent() })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.system_accent = detected;
                shell.sync_theme(window, cx);
                if shell.prefs.accent == AccentPreference::System {
                    shell.sync_accent_picker(window, cx);
                }
                cx.notify();
            }));
        })
        .detach();
    }

    pub(super) fn sync_theme(&self, window: &Window, cx: &mut App) {
        let effective = self.effective_appearance(window);
        sync_component_theme(
            effective,
            self.effective_accent_palette(),
            &self.typography.ui_family,
            &self.typography.mono_family,
            cx,
        );
    }

    pub(super) fn push_status_toast(
        window: &mut Window,
        cx: &mut Context<'_, Self>,
        ok: bool,
        title: &'static str,
        message: String,
    ) {
        let kind = if ok {
            ToastKind::Success
        } else {
            ToastKind::Error
        };
        cx.defer_in(window, move |shell, _window, cx| {
            shell.enqueue_toast(kind, title, message, cx);
        });
    }

    fn enqueue_toast(
        &mut self,
        kind: ToastKind,
        title: &'static str,
        message: String,
        cx: &mut Context<'_, Self>,
    ) {
        let id = push_toast_bounded(
            &mut self.toasts,
            &mut self.next_toast_id,
            kind,
            title,
            message,
        );
        Self::schedule_toast_auto_dismiss(id, 0, ttl_for_kind(kind), cx);
        cx.notify();
    }

    fn schedule_toast_auto_dismiss(
        id: u64,
        generation: u64,
        delay: std::time::Duration,
        cx: &mut Context<'_, Self>,
    ) {
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(delay).await;
            drop(this.update(cx, |shell, cx| {
                if should_auto_dismiss_toast(&shell.toasts, id, generation) {
                    shell.begin_dismiss_toast(id, cx);
                }
            }));
        })
        .detach();
    }

    pub(super) fn set_toast_hovered(&mut self, id: u64, hovered: bool, cx: &mut Context<'_, Self>) {
        let Some(generation) = set_toast_hovered(&mut self.toasts, id, hovered) else {
            return;
        };
        if !hovered {
            Self::schedule_toast_auto_dismiss(id, generation, TOAST_UNHOVER_RESUME_TTL, cx);
        }
        cx.notify();
    }

    pub(super) fn begin_dismiss_toast(&mut self, id: u64, cx: &mut Context<'_, Self>) {
        if !mark_toast_closing(&mut self.toasts, id) {
            return;
        }
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(TOAST_EXIT_DURATION).await;
            drop(this.update(cx, |shell, cx| {
                shell.toasts.retain(|toast| toast.id != id);
                cx.notify();
            }));
        })
        .detach();
    }

    fn render_toast_layer(&self, tokens: &CupertinoTokens, cx: &Context<'_, Self>) -> Option<Div> {
        let weak_dismiss = cx.entity().downgrade();
        let weak_hover = cx.entity().downgrade();
        render_toast_stack(
            &self.toasts,
            tokens,
            &self.icons,
            move |id, _window, cx| {
                drop(weak_dismiss.update(cx, |shell, cx| shell.begin_dismiss_toast(id, cx)));
            },
            move |id, hovered, _window, cx| {
                drop(weak_hover.update(cx, |shell, cx| shell.set_toast_hovered(id, hovered, cx)));
            },
        )
    }

    pub(super) fn refresh_shims(&mut self) {
        if let Ok(updated) = inspect_shims(&self.launch.paths) {
            self.shims = updated;
        }
    }

    pub(super) fn select_section(&mut self, section: NavSection, cx: &mut Context<'_, Self>) {
        self.active_section = section;
        match section {
            NavSection::Simulators => self.trigger_simulators_refresh(false, cx),
            NavSection::AppleStore => {
                self.setup_ui.resumable_downloads =
                    scan_resumable_apple_downloads(&self.launch.paths);
                self.trigger_host_probe(cx);
            }
            NavSection::ToolsMcp => {
                self.refresh_shims();
                self.trigger_tools_refresh(false, cx);
            }
            NavSection::About => self.refresh_shims(),
            _ => {}
        }
        cx.notify();
    }

    pub(super) fn set_appearance(
        &mut self,
        pref: AppearancePreference,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.prefs.appearance == pref {
            return;
        }
        self.prefs.appearance = pref;
        self.persist_visual_prefs(window, cx);
        self.sync_theme(window, cx);
        cx.notify();
    }

    /// Selects `accent` and mirrors it into the custom color picker.
    pub(super) fn set_accent(
        &mut self,
        accent: AccentPreference,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.apply_accent(accent, window, cx);
        self.sync_accent_picker(window, cx);
    }

    /// Persists and applies `accent` without touching the color picker (used
    /// while the picker itself is driving the change).
    fn apply_accent(
        &mut self,
        accent: AccentPreference,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.prefs.accent == accent {
            return;
        }
        self.prefs.accent = accent;
        self.persist_visual_prefs(window, cx);
        self.sync_theme(window, cx);
        cx.notify();
    }

    /// Writes the in-memory appearance and accent over the latest `<CONFIG>/desktop.toml`,
    /// adopting the merged result so fields changed on disk since startup (such as
    /// `apple_account`) are kept instead of being overwritten from this window's copy.
    fn persist_visual_prefs(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        match save_visual_prefs(&self.launch.paths, self.prefs.appearance, self.prefs.accent) {
            Ok(merged) => self.prefs = merged,
            Err(err) => Self::push_status_toast(window, cx, false, "Preferences", err.to_string()),
        }
    }

    pub(super) fn invalidate_update_summary_only(&mut self) {
        self.update_check_generation = self.update_check_generation.wrapping_add(1);
        self.last_update_verified = false;
        self.last_update_summary = None;
    }

    pub(super) fn invalidate_update_state(&mut self, component: Option<&str>) {
        self.invalidate_update_summary_only();
        match component {
            Some(id) => {
                self.updatable_components.remove(id);
            }
            None => self.updatable_components.clear(),
        }
    }

    pub(super) fn switch_channel(
        &mut self,
        channel: Channel,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        match set_update_channel(&self.launch.paths, channel) {
            Ok(updated) => {
                self.shims.channel = updated;
                self.invalidate_update_state(None);
                Self::push_status_toast(
                    window,
                    cx,
                    true,
                    "Update Channel",
                    format!("Switched update channel to {}.", updated.as_str()),
                );
                self.trigger_daemon_connect(false, cx);
            }
            Err(err) => {
                Self::push_status_toast(window, cx, false, "Update Channel", err.to_string());
            }
        }
        cx.notify();
    }

    pub(super) fn toggle_named_shim(
        &mut self,
        shim_name: &'static str,
        enabled: bool,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        match set_named_shim(&self.launch.paths, shim_name, enabled) {
            Ok(active) => {
                if shim_name == "xdev" {
                    self.shims.xdev_enabled = active;
                } else {
                    self.shims.xsim_enabled = active;
                }
                let state = if active { "enabled" } else { "disabled" };
                Self::push_status_toast(
                    window,
                    cx,
                    true,
                    "Command Line",
                    format!("{shim_name} command {state}."),
                );
            }
            Err(err) => {
                Self::push_status_toast(window, cx, false, "Command Line", err.to_string());
            }
        }
        cx.notify();
    }

    pub(super) fn toggle_bare_shims(
        &mut self,
        enabled: bool,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        match set_bare_shims_preserving_named(&self.launch.paths, enabled) {
            Ok(updated) => {
                self.shims = updated;
                let state = if enabled { "enabled" } else { "disabled" };
                Self::push_status_toast(
                    window,
                    cx,
                    true,
                    "Command Line",
                    format!("Direct toolchain commands (xtool, swift, simctl) {state}."),
                );
                self.trigger_daemon_connect(false, cx);
            }
            Err(err) => {
                Self::push_status_toast(window, cx, false, "Command Line", err.to_string());
            }
        }
        cx.notify();
    }

    pub(super) fn try_reconcile_startup(&mut self, signal: StartupSyncSignal) {
        let has_live_snapshot = self.daemon_snapshot().is_some();
        let (next_sync, should_reconcile) =
            advance_startup_sync(self.startup_setup_sync, signal, has_live_snapshot);
        self.startup_setup_sync = next_sync;
        if should_reconcile && let Some(snap) = self.daemon_snapshot() {
            let setup_state = load_setup_state(&self.launch.paths).unwrap_or_default();
            self.root_mode = reconcile_startup_root_mode(
                self.root_mode,
                self.launch.entry_mode,
                &self.prefs,
                &setup_state,
                snap,
                &self.setup_ui.host_probe,
            );
        }
    }

    pub(super) fn trigger_daemon_connect(
        &mut self,
        allow_autostart: bool,
        cx: &mut Context<'_, Self>,
    ) {
        self.daemon_state = DaemonConnectionState::Connecting;
        self.sim_ui.invalidate_for_daemon_reconnect();
        self.upload_ui.invalidate_for_daemon_reconnect();
        self.tools_ui.invalidate_for_daemon_reconnect();
        let request_gen = self.daemon_connect_generation.wrapping_add(1);
        self.daemon_connect_generation = request_gen;
        let client = self.daemon_client.clone();
        let toolbox_paths = self.launch.paths.clone();
        let sandbox_home = self.launch.sandbox_root.clone();
        let current_exe = self.launch.current_exe.clone();
        cx.spawn(async move |this, cx| {
            let next_state = cx
                .background_executor()
                .spawn(async move {
                    if allow_autostart {
                        connect_or_start_daemon(
                            &toolbox_paths,
                            &client,
                            sandbox_home.as_deref(),
                            current_exe.as_deref(),
                        )
                    } else {
                        match client.fetch_shell_snapshot() {
                            Ok(snap) => DaemonConnectionState::Connected(Box::new(snap)),
                            Err(err) => DaemonConnectionState::Offline(err.to_string()),
                        }
                    }
                })
                .await;
            drop(this.update(cx, |shell, cx| {
                shell.finish_daemon_connect(request_gen, next_state, cx);
            }));
        })
        .detach();
    }

    fn finish_daemon_connect(
        &mut self,
        request_gen: u64,
        next_state: DaemonConnectionState,
        cx: &mut Context<'_, Self>,
    ) {
        if !should_apply_generation(self.daemon_connect_generation, request_gen) {
            return;
        }
        let connected = matches!(next_state, DaemonConnectionState::Connected(_));
        self.daemon_state = next_state;
        if connected {
            self.try_reconcile_startup(StartupSyncSignal::SnapshotArrived);
            self.trigger_simulators_refresh(true, cx);
            if self.active_section == NavSection::ToolsMcp {
                self.trigger_tools_refresh(true, cx);
            }
        } else {
            self.sim_ui.invalidate_for_daemon_reconnect();
            self.upload_ui.invalidate_for_daemon_reconnect();
            self.tools_ui.invalidate_for_daemon_reconnect();
        }
        cx.notify();
    }

    pub(super) fn trigger_update_check(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.checking_updates {
            return;
        }
        self.checking_updates = true;
        let request_gen = self.update_check_generation.wrapping_add(1);
        self.update_check_generation = request_gen;
        cx.notify();
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { client.components_update_check() })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.checking_updates = false;
                if !should_apply_generation(shell.update_check_generation, request_gen) {
                    cx.notify();
                    return;
                }
                match result {
                    Ok(summary) => {
                        shell.last_update_verified =
                            summary.manifest_cached && summary.updatable_components.is_empty();
                        shell.updatable_components = summary.updatable_components;
                        shell.last_update_summary = Some(summary.message.clone());
                        Self::push_status_toast(
                            window,
                            cx,
                            summary.manifest_cached,
                            "Update Check",
                            summary.message,
                        );
                        shell.trigger_daemon_connect(false, cx);
                    }
                    Err(err) => {
                        let detail = format!(
                            "Update check skipped: {}",
                            format_service_error_for_user(&err)
                        );
                        shell.updatable_components.clear();
                        shell.last_update_verified = false;
                        shell.last_update_summary = Some(detail.clone());
                        Self::push_status_toast(window, cx, false, "Update Check", detail);
                    }
                }
                cx.notify();
            }));
        })
        .detach();
    }

    fn render_sidebar_brand(&self, scale_factor: f32, tokens: &CupertinoTokens) -> Div {
        div()
            .flex()
            .items_center()
            .gap(px(8.))
            .px_2()
            .pt(px(2.))
            .pb(px(2.))
            .child(app_brand_icon(
                BrandIconSize::Sidebar22,
                false,
                scale_factor,
                self.brand_icon.as_ref(),
            ))
            .child(
                div()
                    .text_size(px(13.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(tokens.label)
                    .child("xtoolbox"),
            )
    }

    fn render_sidebar(
        &self,
        window: &Window,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .w(px(216.))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .gap_4()
            .p_3()
            .bg(tokens.sidebar)
            .border_r_1()
            .border_color(tokens.separator)
            .child(self.render_sidebar_brand(window.scale_factor(), tokens))
            .child(self.render_nav_group(NavGroup::Workspace, tokens, cx))
            .child(self.render_nav_group(NavGroup::System, tokens, cx))
    }

    fn render_nav_group(
        &self,
        group: NavGroup,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let mut container = div().flex().flex_col().gap(px(2.)).child(
            div()
                .px_2()
                .py_1()
                .text_size(px(11.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(tokens.label_secondary)
                .child(group.label()),
        );

        for section in NavSection::ALL.into_iter().filter(|s| s.group() == group) {
            container = container.child(self.render_nav_item(section, tokens, cx));
        }
        container
    }

    fn render_nav_item(
        &self,
        section: NavSection,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement {
        let active = self.active_section == section;
        let badge = self.section_badge(section);
        let hover_bg = tokens.fill_tertiary;
        let icon_color = if active {
            tokens.accent_foreground
        } else {
            tokens.label_secondary
        };

        div()
            .id(SharedString::from(format!("nav-{}", section.label())))
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .h(px(30.))
            .px_2()
            .rounded(px(6.))
            .cursor_pointer()
            .when(active, |this| {
                this.bg(tokens.accent).text_color(tokens.accent_foreground)
            })
            .when(!active, |this| {
                this.text_color(tokens.label)
                    .hover(move |style| style.bg(hover_bg))
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                this.select_section(section, cx);
            }))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        self.icons
                            .icon(section.icon(), active)
                            .size(px(15.))
                            .text_color(icon_color),
                    )
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .child(section.label()),
                    ),
            )
            .when_some(badge, |this, count| {
                this.child(
                    div()
                        .text_size(px(11.))
                        .text_color(if active {
                            tokens.accent_foreground
                        } else {
                            tokens.label_secondary
                        })
                        .child(count),
                )
            })
    }

    fn section_badge(&self, section: NavSection) -> Option<String> {
        let live_sim_devices = matches!(self.sim_ui.load_state, SimulatorsLoadState::Ready)
            .then_some(self.sim_ui.devices.len());
        compute_section_badge(
            section,
            self.daemon_snapshot(),
            self.updatable_components.len(),
            live_sim_devices,
        )
    }

    fn render_top_bar(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let sandbox_badge = self
            .launch
            .ephemeral_sandbox_root()
            .map(|_root| cupertino_pill("Sandbox", tokens.warn, tokens));
        let service_badge = match &self.daemon_state {
            DaemonConnectionState::Connecting => {
                Some(cupertino_pill("Connecting…", tokens.accent, tokens).into_any_element())
            }
            DaemonConnectionState::Connected(_) => None,
            DaemonConnectionState::Offline(_) => Some(
                cupertino_pill("Offline · Retry", tokens.warn, tokens)
                    .id("top-bar-service-retry")
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.trigger_daemon_connect(true, cx);
                    }))
                    .into_any_element(),
            ),
        };

        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .px_5()
            .h(px(46.))
            .flex_none()
            .border_b_1()
            .border_color(tokens.separator)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .min_w_0()
                    .flex_1()
                    .text_size(px(13.))
                    .child(
                        div()
                            .text_color(tokens.label_secondary)
                            .child(self.active_section.breadcrumb()),
                    )
                    .child(div().text_color(tokens.label_tertiary).child("/"))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(tokens.label)
                            .child(self.active_section.label()),
                    ),
            )
            .when(sandbox_badge.is_some() || service_badge.is_some(), |this| {
                this.child(
                    div()
                        .flex()
                        .flex_none()
                        .items_center()
                        .gap_2()
                        .when_some(sandbox_badge, ParentElement::child)
                        .when_some(service_badge, ParentElement::child),
                )
            })
    }

    fn render_content_pane(
        &self,
        window: &Window,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement {
        let body = match self.active_section {
            NavSection::Components => self.render_components_page(tokens, cx),
            NavSection::Simulators => self.render_simulators_page(tokens, cx),
            NavSection::AppleStore => self.render_apple_store_page(tokens, cx),
            NavSection::UploadSign => self.render_upload_sign_page(tokens, cx),
            NavSection::Appearance => self.render_appearance_page(window, tokens, cx),
            NavSection::About => self.render_about_page(window, tokens, cx),
            NavSection::ToolsMcp => self.render_tools_mcp_page(tokens, cx),
        };

        div()
            .id("shell-scroll-area")
            .flex_1()
            .h_full()
            .overflow_y_scrollbar()
            .child(
                div()
                    .w_full()
                    .max_w(px(820.))
                    .mx_auto()
                    .flex()
                    .flex_col()
                    .gap_5()
                    .p_6()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(20.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(tokens.label)
                                    .child(self.active_section.label()),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(tokens.label_secondary)
                                    .child(self.active_section.subtitle()),
                            ),
                    )
                    .child(body),
            )
    }
}

impl Render for AppShellWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let tokens = self.effective_tokens(window);
        let root = div()
            .id("xtoolbox-shell-root")
            .track_focus(&self.focus_handle)
            .relative()
            .size_full()
            .flex()
            .bg(tokens.window)
            .text_color(tokens.label)
            .font_family(self.typography.ui_family.clone())
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                this.handle_root_key_down(event, window, cx);
            }));

        let content = match self.root_mode {
            RootMode::Setup { pane, reentry } => {
                root.child(self.render_setup_root(window, pane, reentry, &tokens, cx))
            }
            RootMode::Workspace => root.child(self.render_sidebar(window, &tokens, cx)).child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(self.render_top_bar(&tokens, cx))
                    .child(self.render_content_pane(window, &tokens, cx)),
            ),
        };
        content
            .when_some(self.render_setup_overlay(&tokens, cx), ParentElement::child)
            .when_some(self.render_toast_layer(&tokens, cx), ParentElement::child)
    }
}

/// Constructs GPUI [`WindowOptions`] matching Milestone 1 default and minimum sizes.
#[must_use]
pub fn build_window_options(app_id: String, cx: &App) -> WindowOptions {
    let bounds = Bounds::centered(
        None,
        size(px(DEFAULT_WINDOW_WIDTH), px(DEFAULT_WINDOW_HEIGHT)),
        cx,
    );
    WindowOptions {
        app_id: Some(app_id),
        titlebar: Some(TitlebarOptions {
            title: Some(SharedString::from(crate::launch::DISPLAY_NAME)),
            ..Default::default()
        }),
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        window_min_size: Some(size(px(MIN_WINDOW_WIDTH), px(MIN_WINDOW_HEIGHT))),
        ..Default::default()
    }
}

/// Launches the interactive Milestone 1 desktop application.
pub fn run_app(launch: ResolvedLaunch) {
    gpui_kit::application()
        .with_assets(AppAssets)
        .run(move |cx: &mut App| {
            gpui_kit::init(cx);
            let search_dirs = default_font_search_dirs(
                launch.font_dir.as_deref(),
                launch.paths.data_dir(),
                launch.current_exe.as_deref(),
            );
            let typography = load_typography(
                cx,
                TypographyOptions {
                    prefer_sf: launch.prefer_sf,
                    ui_font_override: launch.ui_font_override.as_deref(),
                    mono_font_override: launch.mono_font_override.as_deref(),
                },
                &search_dirs,
            );
            let icon_dirs = default_icon_svg_search_dirs(
                launch.icon_svg_dir.as_deref(),
                launch.prefer_sf,
                launch.paths.data_dir(),
            );
            let icons = IconRegistry::preload_from_dirs(&icon_dirs, launch.icon_svg_dir.is_some());
            let prefs = DesktopPrefs::load(&launch.paths).unwrap_or_default();
            let shims = inspect_shims(&launch.paths).unwrap_or_else(|_| ShimInventory {
                bin_dir: launch.paths.bin_dir(),
                xdev_enabled: false,
                xsim_enabled: false,
                bare_shims_enabled: false,
                channel: Channel::Stable,
            });
            let options = build_window_options(launch.app_id.clone(), cx);
            gpui_kit::open_window(options, cx, move |window, cx| {
                cx.new(|cx| {
                    AppShellWindow::new(launch, typography, icons, prefs, shims, window, cx)
                })
            })
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}

pub(super) const fn advance_startup_sync(
    current: StartupSetupSync,
    signal: StartupSyncSignal,
    has_live_snapshot: bool,
) -> (StartupSetupSync, bool) {
    match current {
        StartupSetupSync::Settled => (StartupSetupSync::Settled, false),
        StartupSetupSync::Waiting {
            host_probe_ready,
            snapshot_ready,
        } => {
            let next_probe =
                host_probe_ready || matches!(signal, StartupSyncSignal::HostProbeArrived);
            let next_snap = (snapshot_ready
                || matches!(signal, StartupSyncSignal::SnapshotArrived))
                && has_live_snapshot;
            if next_probe && next_snap {
                (StartupSetupSync::Settled, true)
            } else {
                (
                    StartupSetupSync::Waiting {
                        host_probe_ready: next_probe,
                        snapshot_ready: next_snap,
                    },
                    false,
                )
            }
        }
    }
}

pub(super) const fn should_apply_generation(current_gen: u64, request_gen: u64) -> bool {
    current_gen == request_gen
}

fn compute_section_badge(
    section: NavSection,
    snap: Option<&crate::daemon::DaemonShellSnapshot>,
    updates_available: usize,
    live_sim_devices: Option<usize>,
) -> Option<String> {
    match section {
        NavSection::Components => (updates_available > 0).then(|| updates_available.to_string()),
        NavSection::Simulators => snap
            .and(live_sim_devices)
            .filter(|count| *count > 0)
            .map(|count| count.to_string()),
        NavSection::AppleStore => snap
            .filter(|data| !data.apple_artifacts.is_empty())
            .map(|data| data.apple_artifacts.len().to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::daemon::{
        ComponentEntrySummary, ComponentsSummaryPayload, DaemonShellSnapshot, DaemonStatusPayload,
    };
    use xtoolbox_core::apple_store::{AppleArtifactKind, AppleArtifactRecord};
    use xtoolbox_core::doctor::DoctorReport;
    use xtoolbox_core::xsim::PreparedRuntimeInfo;

    fn assert_render<T: Render>() {}

    #[test]
    fn app_shell_window_implements_render_and_has_valid_bounds() {
        const {
            assert!(DEFAULT_WINDOW_WIDTH >= MIN_WINDOW_WIDTH);
            assert!(DEFAULT_WINDOW_HEIGHT >= MIN_WINDOW_HEIGHT);
        }
        assert_render::<AppShellWindow>();
    }

    fn test_shell_snapshot() -> DaemonShellSnapshot {
        DaemonShellSnapshot {
            status: DaemonStatusPayload {
                version: String::from("0.1.0-dev"),
                channel: String::from("stable"),
                bare_shims: false,
                container_engine: None,
                data_dir: PathBuf::from("/tmp/data"),
                state_dir: PathBuf::from("/tmp/state"),
            },
            components: ComponentsSummaryPayload {
                channel: String::from("stable"),
                components: vec![ComponentEntrySummary {
                    component: String::from("xtool"),
                    active: None,
                    previous: None,
                    installed: vec![],
                    pinned: None,
                    rollback_available: false,
                }],
            },
            doctor: DoctorReport {
                ok: true,
                os: String::from("linux"),
                arch: String::from("x86_64"),
                checks: vec![],
            },
            apple_artifacts: vec![],
            apple_artifacts_error: None,
            prepared_runtimes: vec![],
            prepared_runtimes_error: None,
            native_sim_runtimes: vec![],
            native_sim_runtimes_error: None,
        }
    }

    #[test]
    fn section_badge_hides_zero_and_slot_counts_and_surfaces_updates_only() {
        let mut snap = test_shell_snapshot();

        assert_eq!(
            compute_section_badge(NavSection::Components, Some(&snap), 0, Some(0)),
            None
        );
        assert_eq!(
            compute_section_badge(NavSection::Components, Some(&snap), 2, Some(0)),
            Some(String::from("2"))
        );
        assert_eq!(
            compute_section_badge(NavSection::Simulators, Some(&snap), 0, Some(0)),
            None
        );
        assert_eq!(
            compute_section_badge(NavSection::Simulators, Some(&snap), 0, None),
            None
        );
        assert_eq!(
            compute_section_badge(NavSection::Simulators, None, 0, Some(4)),
            None
        );
        assert_eq!(
            compute_section_badge(NavSection::AppleStore, Some(&snap), 0, Some(0)),
            None
        );

        snap.apple_artifacts.push(AppleArtifactRecord {
            sha256: "a".repeat(64),
            kind: AppleArtifactKind::XcodeXip,
            version: Some(String::from("16.3")),
            original_filename: String::from("Xcode.xip"),
            bytes: 100,
            imported_at_unix: 1,
            references: vec![],
        });
        snap.prepared_runtimes.push(PreparedRuntimeInfo {
            id: String::from("ios-26.5"),
            version: String::from("26.5"),
            build_version: String::from("22F77"),
            extracted: true,
            path: PathBuf::from("/tmp/rt"),
            prefix_dir: PathBuf::from("/tmp/prefix"),
        });
        assert_eq!(
            compute_section_badge(NavSection::AppleStore, Some(&snap), 0, Some(0)),
            Some(String::from("1"))
        );
        assert_eq!(
            compute_section_badge(NavSection::Simulators, Some(&snap), 0, Some(0)),
            None
        );
        assert_eq!(
            compute_section_badge(NavSection::Simulators, Some(&snap), 0, Some(4)),
            Some(String::from("4"))
        );
    }

    #[test]
    fn should_apply_generation_rejects_stale_update_and_daemon_snapshots() {
        assert!(should_apply_generation(3, 3));
        assert!(!should_apply_generation(4, 3));
    }

    #[test]
    fn advance_startup_sync_waits_for_both_snapshot_and_host_probe() {
        let initial = StartupSetupSync::Waiting {
            host_probe_ready: false,
            snapshot_ready: false,
        };
        let (after_snap, fire) =
            advance_startup_sync(initial, StartupSyncSignal::SnapshotArrived, true);
        assert!(!fire);
        assert!(matches!(
            after_snap,
            StartupSetupSync::Waiting {
                host_probe_ready: false,
                snapshot_ready: true
            }
        ));
        let (done_1, fire_1) =
            advance_startup_sync(after_snap, StartupSyncSignal::HostProbeArrived, true);
        assert!(fire_1);
        assert_eq!(done_1, StartupSetupSync::Settled);

        let (after_probe, fire_p) =
            advance_startup_sync(initial, StartupSyncSignal::HostProbeArrived, false);
        assert!(!fire_p);
        let (done_2, fire_2) =
            advance_startup_sync(after_probe, StartupSyncSignal::SnapshotArrived, true);
        assert!(fire_2);
        assert_eq!(done_2, StartupSetupSync::Settled);

        assert_eq!(
            advance_startup_sync(
                StartupSetupSync::Settled,
                StartupSyncSignal::HostProbeArrived,
                true,
            ),
            (StartupSetupSync::Settled, false)
        );
    }

    #[test]
    fn advance_startup_sync_stays_waiting_when_host_probe_arrives_during_reconnect() {
        let initial = StartupSetupSync::Waiting {
            host_probe_ready: false,
            snapshot_ready: false,
        };
        let (after_snap, fire_snap) =
            advance_startup_sync(initial, StartupSyncSignal::SnapshotArrived, true);
        assert!(!fire_snap);
        assert!(matches!(
            after_snap,
            StartupSetupSync::Waiting {
                host_probe_ready: false,
                snapshot_ready: true
            }
        ));

        let (during_reconnect, fire_probe) =
            advance_startup_sync(after_snap, StartupSyncSignal::HostProbeArrived, false);
        assert!(!fire_probe);
        assert_eq!(
            during_reconnect,
            StartupSetupSync::Waiting {
                host_probe_ready: true,
                snapshot_ready: false,
            }
        );

        let (settled, fire_retry) =
            advance_startup_sync(during_reconnect, StartupSyncSignal::SnapshotArrived, true);
        assert!(fire_retry);
        assert_eq!(settled, StartupSetupSync::Settled);
    }

    #[test]
    fn component_log_origin_gates_visibility_cleanly() {
        assert!(!should_show_component_log(
            Some(ComponentLogOrigin::Overview),
            ComponentLogOrigin::Overview,
            false
        ));
        assert!(should_show_component_log(
            Some(ComponentLogOrigin::Overview),
            ComponentLogOrigin::Overview,
            true
        ));
        assert!(!should_show_component_log(
            Some(ComponentLogOrigin::Overview),
            ComponentLogOrigin::XcodeSdk,
            true
        ));
        assert!(should_show_component_log(
            Some(ComponentLogOrigin::XcodeSdk),
            ComponentLogOrigin::XcodeSdk,
            true
        ));
        assert!(should_show_component_log(
            Some(ComponentLogOrigin::Simulators),
            ComponentLogOrigin::Simulators,
            true
        ));
        assert!(!should_show_component_log(
            Some(ComponentLogOrigin::Simulators),
            ComponentLogOrigin::Overview,
            true
        ));
    }
}
