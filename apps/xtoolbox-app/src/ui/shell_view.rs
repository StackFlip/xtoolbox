//! Milestone 1 Cupertino split-view desktop shell hosting the 30-icon `AppIcon`
//! sidebar, live OS & override theme synchronization, async daemon auto-start,
//! and the **Setup**, **Appearance**, and **About** views.

use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::{
    App, Bounds, Div, FocusHandle, FontWeight, Render, SharedString, TitlebarOptions, Window,
    WindowAppearance, WindowBounds, WindowOptions, div, prelude::*, px, size,
};

use crate::daemon::{DaemonClient, DaemonConnectionState, connect_or_start_daemon};
use crate::launch::ResolvedLaunch;
use crate::prefs::{
    DesktopPrefs, ShimInventory, inspect_shims, set_bare_shims_preserving_named, set_named_shim,
    set_update_channel,
};
use crate::theme::cupertino::{
    AccentColor, AppearancePreference, CupertinoTokens, appearance_label, sync_component_theme,
};
use crate::theme::fonts::{
    TypographyOptions, TypographyResolution, default_font_search_dirs, load_typography,
};
use crate::theme::icons::{IconRegistry, default_icon_svg_search_dirs};
use crate::theme::phosphor_assets::AppAssets;
use crate::ui::cupertino_controls::cupertino_pill;
use crate::ui::nav::{NavGroup, NavSection};
use xtoolbox_core::manifest::Channel;

/// Default window width in logical pixels.
pub const DEFAULT_WINDOW_WIDTH: f32 = 1040.0;
/// Default window height in logical pixels.
pub const DEFAULT_WINDOW_HEIGHT: f32 = 700.0;
/// Minimum window width in logical pixels.
pub const MIN_WINDOW_WIDTH: f32 = 820.0;
/// Minimum window height in logical pixels.
pub const MIN_WINDOW_HEIGHT: f32 = 540.0;

/// Interactive Milestone 1 desktop shell.
#[derive(Debug)]
pub struct AppShellWindow {
    pub(super) launch: ResolvedLaunch,
    pub(super) typography: TypographyResolution,
    pub(super) icons: IconRegistry,
    pub(super) prefs: DesktopPrefs,
    pub(super) shims: ShimInventory,
    pub(super) daemon_client: DaemonClient,
    pub(super) daemon_state: DaemonConnectionState,
    pub(super) active_section: NavSection,
    pub(super) checking_updates: bool,
    pub(super) last_update_summary: Option<String>,
    pub(super) focus_handle: FocusHandle,
}

impl AppShellWindow {
    /// Initializes theme state, loads `<CONFIG>/desktop.toml` & shims, starts
    /// background daemon auto-connect, and builds the Milestone 1 shell entity.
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
        let daemon_client = DaemonClient::new(launch.socket_path.clone());
        let shell = Self {
            launch,
            typography,
            icons,
            prefs,
            shims,
            daemon_client,
            daemon_state: DaemonConnectionState::Connecting,
            active_section: NavSection::Setup,
            checking_updates: false,
            last_update_summary: None,
            focus_handle: cx.focus_handle(),
        };
        shell.sync_theme(window, cx);
        cx.observe_window_appearance(window, |this, window, cx| {
            this.sync_theme(window, cx);
            cx.notify();
        })
        .detach();
        let mut shell = shell;
        shell.trigger_daemon_connect(true, cx);
        shell
    }

    pub(super) fn effective_appearance(&self, window: &Window) -> WindowAppearance {
        self.prefs.appearance.resolve(window.appearance())
    }

    pub(super) fn sync_theme(&self, window: &Window, cx: &mut App) {
        let effective = self.effective_appearance(window);
        sync_component_theme(
            effective,
            self.prefs.accent,
            &self.typography.ui_family,
            &self.typography.mono_family,
            cx,
        );
    }

    pub(super) fn select_section(&mut self, section: NavSection, cx: &mut Context<'_, Self>) {
        self.active_section = section;
        cx.notify();
    }

    pub(super) fn set_appearance(
        &mut self,
        pref: AppearancePreference,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.prefs.appearance = pref;
        if let Err(err) = self.prefs.save(&self.launch.paths) {
            Self::push_status_toast(window, cx, false, "Preferences", err.to_string());
        }
        self.sync_theme(window, cx);
        cx.notify();
    }

    pub(super) fn set_accent(
        &mut self,
        accent: AccentColor,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.prefs.accent = accent;
        if let Err(err) = self.prefs.save(&self.launch.paths) {
            Self::push_status_toast(window, cx, false, "Preferences", err.to_string());
        }
        self.sync_theme(window, cx);
        cx.notify();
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
                Self::push_status_toast(
                    window,
                    cx,
                    true,
                    "Update Track",
                    format!("Switched update track to {}.", updated.as_str()),
                );
                self.trigger_daemon_connect(false, cx);
            }
            Err(err) => {
                Self::push_status_toast(window, cx, false, "Update Track", err.to_string());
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
                    "CLI Shims",
                    format!("{shim_name} shim {state}."),
                );
            }
            Err(err) => {
                Self::push_status_toast(window, cx, false, "CLI Shims", err.to_string());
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
                    "CLI Shims",
                    format!("Bare shims (xtool, swift, simctl) {state}."),
                );
                self.trigger_daemon_connect(false, cx);
            }
            Err(err) => {
                Self::push_status_toast(window, cx, false, "CLI Shims", err.to_string());
            }
        }
        cx.notify();
    }

    pub(super) fn trigger_daemon_connect(
        &mut self,
        allow_autostart: bool,
        cx: &mut Context<'_, Self>,
    ) {
        self.daemon_state = DaemonConnectionState::Connecting;
        let client = self.daemon_client.clone();
        let sandbox_home = self.launch.sandbox_root.clone();
        let current_exe = self.launch.current_exe.clone();
        cx.spawn(async move |this, cx| {
            let next_state = cx
                .background_executor()
                .spawn(async move {
                    if allow_autostart {
                        connect_or_start_daemon(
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
                shell.daemon_state = next_state;
                cx.notify();
            }));
        })
        .detach();
    }

    pub(super) fn trigger_update_check(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.checking_updates = true;
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { client.components_update_check() })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.checking_updates = false;
                match result {
                    Ok(summary) => {
                        shell.last_update_summary = Some(summary.message.clone());
                        Self::push_status_toast(window, cx, true, "Update Check", summary.message);
                    }
                    Err(err) => {
                        let detail = format!("Update check skipped: {err}");
                        shell.last_update_summary = Some(detail.clone());
                        Self::push_status_toast(window, cx, false, "Update Check", detail);
                    }
                }
                cx.notify();
            }));
        })
        .detach();
    }

    fn render_sidebar(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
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
        let DaemonConnectionState::Connected(snap) = &self.daemon_state else {
            return None;
        };
        match section {
            NavSection::Components => Some(snap.components.components.len().to_string()),
            NavSection::Simulators => Some(snap.prepared_runtimes.len().to_string()),
            NavSection::AppleStore => Some(snap.apple_artifacts.len().to_string()),
            _ => None,
        }
    }

    fn render_top_bar(&self, effective: WindowAppearance, tokens: &CupertinoTokens) -> Div {
        let mode_label = format!("{} Mode", appearance_label(effective));
        let (daemon_label, daemon_color) = match &self.daemon_state {
            DaemonConnectionState::Connecting => ("Connecting...", tokens.accent),
            DaemonConnectionState::Connected(_) => ("Daemon Connected", tokens.ok),
            DaemonConnectionState::Offline(_) => ("Daemon Offline", tokens.warn),
        };
        let sandbox_badge = self.launch.sandbox_root.as_ref().map(|root| {
            cupertino_pill(format!("Sandbox · {}", root.display()), tokens.warn, tokens)
        });

        div()
            .flex()
            .items_center()
            .justify_between()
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
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .when_some(sandbox_badge, ParentElement::child)
                    .child(cupertino_pill(daemon_label, daemon_color, tokens))
                    .child(cupertino_pill(mode_label, tokens.label_secondary, tokens)),
            )
    }

    fn render_content_pane(
        &self,
        window: &Window,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement {
        let body = match self.active_section {
            NavSection::Setup => self.render_setup_welcome_page(tokens, cx),
            NavSection::Appearance => self.render_appearance_page(window, tokens, cx),
            NavSection::About => self.render_about_page(tokens, cx),
            other => self.render_workspace_overview_page(other, tokens, cx),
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
        let effective = self.effective_appearance(window);
        let tokens = CupertinoTokens::for_appearance(effective, self.prefs.accent);

        div()
            .id("xtoolbox-shell-root")
            .track_focus(&self.focus_handle)
            .size_full()
            .flex()
            .bg(tokens.window)
            .text_color(tokens.label)
            .font_family(self.typography.ui_family.clone())
            .child(self.render_sidebar(&tokens, cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(self.render_top_bar(effective, &tokens))
                    .child(self.render_content_pane(window, &tokens, cx)),
            )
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
            title: Some(SharedString::from("xtoolbox")),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_render<T: Render>() {}

    #[test]
    fn app_shell_window_implements_render_and_has_valid_bounds() {
        const {
            assert!(DEFAULT_WINDOW_WIDTH >= MIN_WINDOW_WIDTH);
            assert!(DEFAULT_WINDOW_HEIGHT >= MIN_WINDOW_HEIGHT);
        }
        assert_render::<AppShellWindow>();
    }
}
