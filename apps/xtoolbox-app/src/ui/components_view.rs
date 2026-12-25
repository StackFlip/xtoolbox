//! Cupertino **Workspace / Overview** page: clear readiness summary for iOS
//! development (`iOS Build Tools`, `Xcode`, `iOS Simulator`), software updates,
//! and a collapsed `Advanced` disclosure housing individual component
//! versions, `Pin`/`Unpin`, and atomic `Roll Back`.

use std::collections::BTreeSet;

use gpui_kit::assets::IconName;
use gpui_kit::component::Icon;
use gpui_kit::{Div, FontWeight, Hsla, SharedString, Stateful, Window, div, prelude::*, px};
use xtoolbox_core::TOOLBOX_VERSION;
use xtoolbox_core::apple_store::AppleArtifactKind;
use xtoolbox_core::manifest::ComponentId;

use crate::daemon::{
    ComponentEntrySummary, DaemonConnectionState, DaemonShellSnapshot,
    format_service_error_for_user, run_component_install_streaming, run_runtime_refresh_streaming,
};
use crate::setup_flow::{
    ActiveAppleDownloadKind, SetupHostProbe, TaskStatus, XcodeReadiness, component_active_version,
    core_setup_needs_privileged_packages, has_doctor_failure, is_build_tools_ready,
    is_component_installed, xcode_readiness_state,
};
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, cupertino_button,
    cupertino_pill, cupertino_settings_group, inline_progress_bar, mono_code_chip, section_heading,
    tabular_font,
};
use crate::ui::nav::NavSection;
use crate::ui::setup_view::{
    LOG_POLL_INTERVAL, STREAMING_LOG_CHANNEL_CAPACITY, clear_finished_task_status,
    drain_log_channel,
};
use crate::ui::shell_view::{AppShellWindow, ComponentLogOrigin, should_show_component_log};

/// Upper bound on streaming lines kept in the per-component output log card.
pub const COMPONENT_LOG_LINES_MAX: usize = 80;

/// High-level readiness state shown in the **Workspace / Overview** hero card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverviewHeroState {
    /// Connecting to the local background service.
    Connecting,
    /// Local background service unreachable; never claim tools are missing.
    Offline,
    /// Core build tools, an optional component, or the Xcode SDK are configuring.
    Installing(HeroInstallKind),
    /// `xtool`, `Swift`, or Linux system packages (`usbmuxd` / keyring) need setup.
    SetupNeeded {
        /// `true` when setup includes privileged Linux package installation.
        needs_privileged: bool,
    },
    /// Build tools are installed, but no `Xcode.xip` or macOS Xcode is present.
    XcodeNeeded,
    /// Build tools are installed and `Xcode.xip` is downloaded, pending SDK setup.
    XcodeArchiveSaved,
    /// Environment is ready and component updates are available.
    UpdatesAvailable {
        /// Number of available updates reported by the last check.
        count: usize,
        /// Active update channel name (`stable` or `nightly`).
        channel: String,
    },
    /// Core build tools and Xcode are configured.
    Ready {
        /// `true` when the latest update check confirmed a cached manifest with 0 updates.
        updates_verified: bool,
    },
    /// Saved Apple Artifact inspection failed, so Xcode archive presence is unknown.
    InventoryUnavailable,
}

/// Distinguishes what long-running installation owns the overview hero card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeroInstallKind {
    /// Installing `xtool`, `Swift`, or required Linux host packages.
    BuildTools,
    /// Installing or updating an individual tool such as `xdev` or `xtoolbox`.
    Component,
    /// Extracting and configuring the `xtool` Darwin SDK from a saved `Xcode.xip`.
    XcodeSdk,
}

/// Action kind shown for an installed/missing component inside `Advanced`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdvancedActionKind {
    Install,
    Update,
}

impl AdvancedActionKind {
    const fn label(self, is_busy_target: bool) -> &'static str {
        match (self, is_busy_target) {
            (Self::Install, false) => "Install",
            (Self::Install, true) => "Installing…",
            (Self::Update, false) => "Update",
            (Self::Update, true) => "Updating…",
        }
    }
}

/// Subcommand kind for an in-flight single-component operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ComponentOpKind {
    /// Installing or updating a component via CLI streaming.
    Install,
    /// Pinning or unpinning a component version via daemon RPC.
    Pin,
    /// Rolling back to the previous component version via daemon RPC.
    Rollback,
    /// Configuring the `xtool` Darwin SDK from a locally stored `Xcode.xip`.
    ConfigureSdk,
    /// Preparing the simulator runtimes again for the installed simulator version.
    RefreshRuntimes,
}

/// Active single-component operation tracked on the UI shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ActiveComponentOp {
    /// Target component name (for example, `"xtool"` or `"swift"`).
    pub component: String,
    /// Operation currently running on the target component.
    pub kind: ComponentOpKind,
}

/// UI presentation metadata for an advanced component row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentDisplayMeta {
    /// Human-friendly display name.
    pub title: &'static str,
    /// Plain-English single-line summary.
    pub description: &'static str,
    /// Semantic icon pairing for the component.
    pub icon: AppIcon,
}

impl AppShellWindow {
    /// Renders the redesigned **Workspace / Overview** page.
    pub(super) fn render_components_page(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let hero_install = active_hero_install(
            self.setup_ui.install_queue.is_active(),
            self.busy_component.as_ref(),
        );
        let hero_state = resolve_overview_hero_state(
            &self.daemon_state,
            &self.setup_ui.host_probe,
            hero_install,
            self.updatable_components.len(),
            self.last_update_verified,
        );
        let show_core_log = self.setup_ui.install_queue.is_active()
            || !self.setup_ui.install_queue.log_lines.is_empty();

        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(self.render_overview_hero_card(&hero_state, tokens, cx))
            .when_some(self.render_task_banner(tokens), |this, banner| {
                this.child(banner)
            })
            .child(self.render_environment_section(tokens, cx))
            .child(self.render_updates_section(tokens, cx))
            .when(show_core_log, |this| {
                this.child(
                    cupertino_settings_group(tokens).child(
                        div()
                            .px_4()
                            .py(px(12.))
                            .child(self.render_install_output_panel(tokens, cx)),
                    ),
                )
            })
            .when(
                should_show_component_log(
                    self.component_log_origin,
                    ComponentLogOrigin::Overview,
                    !self.component_install_log.is_empty(),
                ),
                |this| this.child(self.render_component_log_card(tokens, cx)),
            )
            .child(self.render_advanced_section(tokens, cx))
    }

    fn render_overview_hero_card(
        &self,
        hero_state: &OverviewHeroState,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let (icon, color, title, subtitle) = hero_copy(hero_state, tokens);
        let icon_color = if color == tokens.accent {
            tokens.accent_text
        } else {
            color
        };
        let mut content = div().flex().flex_col().gap_3().px_4().py(px(14.)).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .items_start()
                        .gap(px(10.))
                        .min_w_0()
                        .flex_1()
                        .child(
                            div().flex_none().pt(px(2.)).child(
                                self.icons
                                    .icon(icon, true)
                                    .size(px(18.))
                                    .text_color(icon_color),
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
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(tokens.label)
                                        .child(title),
                                )
                                .child(row_caption(subtitle, tokens.label_secondary)),
                        ),
                )
                .child(Self::render_hero_actions(
                    hero_state,
                    self.is_component_action_locked(),
                    self.is_apple_action_locked(),
                    tokens,
                    cx,
                )),
        );

        if self.setup_ui.install_queue.is_active() {
            let queue = &self.setup_ui.install_queue;
            let bar = inline_progress_bar(
                queue.progress_fraction,
                queue.progress_label.clone(),
                self.typography.mono_family.clone(),
                tokens,
            );
            content = content.child(div().pl(px(28.)).child(bar));
        }

        cupertino_settings_group(tokens).child(content)
    }

    fn render_hero_actions(
        hero_state: &OverviewHeroState,
        action_locked: bool,
        apple_locked: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let row = div().flex().flex_none().items_center().gap_2();
        match hero_state {
            OverviewHeroState::Connecting => {
                row.child(row_caption("Checking…", tokens.label_secondary))
            }
            OverviewHeroState::Offline | OverviewHeroState::InventoryUnavailable => {
                row.child(hero_retry_button(tokens, cx))
            }
            OverviewHeroState::Installing(kind) => row.child(cupertino_pill(
                installing_pill_label(*kind),
                tokens.accent,
                tokens,
            )),
            OverviewHeroState::SetupNeeded {
                needs_privileged: true,
            } => row.child(hero_nav_button(
                "overview-hero-continue-setup",
                "Resume Setup",
                false,
                tokens,
                |this, _, _, cx| this.open_setup_stepper(false, cx),
                cx,
            )),
            OverviewHeroState::SetupNeeded {
                needs_privileged: false,
            } => row
                .child(hero_guided_setup_link(tokens, cx))
                .child(hero_nav_button(
                    "overview-hero-install-tools",
                    "Install Build Tools",
                    action_locked,
                    tokens,
                    |this, _, window, cx| this.start_core_install_batch(window, cx),
                    cx,
                )),
            OverviewHeroState::XcodeNeeded => row.child(hero_nav_button(
                "overview-hero-setup-xcode",
                "Set Up Xcode",
                false,
                tokens,
                |this, _, _, cx| this.select_section(NavSection::AppleStore, cx),
                cx,
            )),
            OverviewHeroState::XcodeArchiveSaved => row.child(hero_nav_button(
                "overview-hero-finish-xcode",
                "Configure Xcode SDK",
                apple_locked,
                tokens,
                |this, _, window, cx| this.trigger_xcode_sdk_install(window, cx),
                cx,
            )),
            OverviewHeroState::UpdatesAvailable { .. } => row.child(hero_nav_button(
                "overview-hero-review-updates",
                "Review Updates",
                false,
                tokens,
                |this, _, _, cx| {
                    this.components_advanced_open = true;
                    cx.notify();
                },
                cx,
            )),
            OverviewHeroState::Ready { .. } => {
                row.child(cupertino_pill("Ready", tokens.ok, tokens))
            }
        }
    }

    fn render_environment_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let snap = self.daemon_snapshot();
        let probe = &self.setup_ui.host_probe;
        let build_tools_installing = self.setup_ui.install_queue.is_active()
            || self.busy_component.as_ref().is_some_and(|op| {
                op.kind == ComponentOpKind::Install
                    && matches!(op.component.as_str(), "xtool" | "swift")
            });

        let group = cupertino_settings_group(tokens)
            .child(self.render_build_tools_row(snap, probe, build_tools_installing, tokens))
            .child(self.render_xcode_env_row(snap, probe.is_macos, tokens, cx))
            .child(self.render_simulator_env_row(snap, probe.is_macos, tokens, cx));

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Development Environment", tokens))
            .child(group)
    }

    fn render_build_tools_row(
        &self,
        snap: Option<&DaemonShellSnapshot>,
        probe: &SetupHostProbe,
        build_tools_installing: bool,
        tokens: &CupertinoTokens,
    ) -> Div {
        let (pill_label, pill_color, detail) =
            build_tools_row_status(snap, probe, build_tools_installing, tokens);

        render_capability_row(
            CapabilityRowSpec {
                icon: self
                    .icons
                    .icon(AppIcon::Components, pill_label == "Ready")
                    .size(px(15.))
                    .text_color(if pill_label == "Ready" {
                        tokens.ok
                    } else {
                        tokens.label_secondary
                    })
                    .into_any_element(),
                title: "iOS Build Tools",
                detail: detail.into(),
                pill_label,
                pill_color,
                action: None,
                show_divider: true,
            },
            tokens,
        )
    }

    fn xcode_env_row_status(
        snap: Option<&DaemonShellSnapshot>,
        is_macos: bool,
        configuring_sdk: bool,
        tokens: &CupertinoTokens,
    ) -> (&'static str, Hsla, &'static str, bool) {
        if snap.is_none() {
            return (
                "Unavailable",
                tokens.label_secondary,
                "Reconnect background service to inspect Xcode status",
                false,
            );
        }
        if configuring_sdk {
            return (
                "Configuring…",
                tokens.accent,
                "Configuring Xcode SDK from your saved archive…",
                false,
            );
        }
        let readiness = xcode_readiness_state(snap, is_macos);
        if readiness != XcodeReadiness::Configured
            && snap.is_some_and(|s| s.apple_artifacts_error.is_some())
        {
            return (
                "Unavailable",
                tokens.warn,
                "Could not inspect saved Xcode archives — retry connection",
                false,
            );
        }
        match readiness {
            XcodeReadiness::Configured => (
                "Configured",
                tokens.ok,
                "Xcode SDK is configured for iOS app builds",
                true,
            ),
            XcodeReadiness::Downloaded => (
                "Downloaded",
                tokens.accent,
                "Xcode archive is saved locally; finish SDK setup to build",
                false,
            ),
            XcodeReadiness::NotInstalled => (
                "Required",
                tokens.label_secondary,
                "Download Xcode from Apple or import a local .xip archive",
                false,
            ),
        }
    }

    fn render_xcode_env_row(
        &self,
        snap: Option<&DaemonShellSnapshot>,
        is_macos: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let (pill_label, pill_color, detail, ready_icon) =
            Self::xcode_env_row_status(snap, is_macos, self.is_configuring_xcode_sdk(), tokens);

        let manage_btn = cupertino_button(
            "overview-env-xcode-manage",
            CupertinoButtonLabel::Text("Manage Xcode"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.select_section(NavSection::AppleStore, cx);
        }));

        render_capability_row(
            CapabilityRowSpec {
                icon: self
                    .icons
                    .icon(AppIcon::AppleStore, ready_icon)
                    .size(px(15.))
                    .text_color(if ready_icon {
                        tokens.ok
                    } else {
                        tokens.label_secondary
                    })
                    .into_any_element(),
                title: "Xcode",
                detail: detail.into(),
                pill_label,
                pill_color,
                action: Some(manage_btn),
                show_divider: true,
            },
            tokens,
        )
    }

    fn render_simulator_env_row(
        &self,
        snap: Option<&DaemonShellSnapshot>,
        is_macos: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let outdated = self.setup_ui.host_probe.outdated_runtimes;
        let refreshing = self.is_refreshing_runtimes();
        let (pill_label, pill_color, detail, ready_icon) =
            runtime_refresh_row_status(snap, outdated, refreshing, tokens)
                .unwrap_or_else(|| simulator_env_row_status(snap, is_macos, tokens));
        let needs_refresh = refreshing || needs_runtime_refresh(snap, outdated);

        let (sim_action_label, sim_target) = if ready_icon {
            ("Open Simulators", NavSection::Simulators)
        } else {
            ("Manage Runtimes", NavSection::AppleStore)
        };
        let action = if needs_refresh {
            runtime_refresh_button(
                "overview-env-sim-refresh",
                ComponentLogOrigin::Overview,
                refreshing,
                self.is_component_action_locked(),
                tokens,
                cx,
            )
        } else {
            cupertino_button(
                "overview-env-sim-manage",
                CupertinoButtonLabel::Text(sim_action_label),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                false,
                tokens,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.select_section(sim_target, cx);
            }))
        };

        render_capability_row(
            CapabilityRowSpec {
                icon: self
                    .icons
                    .icon(AppIcon::Simulators, ready_icon)
                    .size(px(15.))
                    .text_color(if ready_icon {
                        tokens.ok
                    } else {
                        tokens.label_secondary
                    })
                    .into_any_element(),
                title: "iOS Simulator",
                detail: detail.into(),
                pill_label,
                pill_color,
                action: Some(action),
                show_divider: false,
            },
            tokens,
        )
    }

    fn render_updates_section(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let channel = self.daemon_snapshot().map_or_else(
            || self.shims.channel.as_str(),
            |snap| snap.components.channel.as_str(),
        );
        let subtitle = self
            .last_update_summary
            .as_deref()
            .unwrap_or("Check for updates to your development tools.");
        let check_busy = self.checking_updates || self.is_component_action_locked();
        let check_label = if self.checking_updates {
            "Checking…"
        } else {
            "Check for Updates"
        };

        let row = div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(12.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .min_w_0()
                    .flex_1()
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(tokens.label)
                                    .child("Software Updates"),
                            )
                            .child(cupertino_pill(channel.to_owned(), tokens.accent, tokens)),
                    )
                    .child(row_caption(subtitle.to_owned(), tokens.label_secondary)),
            )
            .child(
                cupertino_button(
                    "components-check-updates",
                    CupertinoButtonLabel::Text(check_label),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    check_busy,
                    tokens,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    if !check_busy {
                        this.trigger_update_check(window, cx);
                    }
                })),
            );

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Updates", tokens))
            .child(cupertino_settings_group(tokens).child(row))
    }

    pub(super) fn render_component_log_card(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let clear_disabled = self.is_component_action_locked();
        let mut lines_col = div()
            .flex()
            .flex_col()
            .gap(px(2.))
            .p_3()
            .rounded(px(8.))
            .bg(tokens.inset)
            .border_1()
            .border_color(tokens.separator)
            .font(tabular_font(
                self.typography.mono_family.clone(),
                FontWeight::NORMAL,
            ))
            .text_size(px(11.))
            .line_height(px(15.))
            .text_color(tokens.label_secondary);
        for line in &self.component_install_log {
            lines_col = lines_col.child(line.clone());
        }

        cupertino_settings_group(tokens).child(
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
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(tokens.label)
                                .child("Install Output"),
                        )
                        .child(
                            cupertino_button(
                                "components-clear-log",
                                CupertinoButtonLabel::Text("Clear"),
                                CupertinoButtonVariant::Borderless,
                                CupertinoButtonSize::Medium,
                                clear_disabled,
                                tokens,
                            )
                            .text_color(tokens.label_secondary)
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    if !clear_disabled {
                                        this.component_install_log.clear();
                                        this.component_log_origin = None;
                                        this.component_log_generation =
                                            this.component_log_generation.wrapping_add(1);
                                        clear_finished_task_status(&mut this.setup_ui.task_status);
                                        cx.notify();
                                    }
                                },
                            )),
                        ),
                )
                .child(lines_col),
        )
    }

    fn render_advanced_section(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let expanded = self.components_advanced_open;
        let chevron = if expanded {
            IconName::ChevronDown
        } else {
            IconName::ChevronRight
        };
        let header = div()
            .id("components-advanced-toggle")
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(12.))
            .cursor_pointer()
            .hover(|style| style.bg(tokens.fill_tertiary))
            .when(expanded, |this| {
                this.border_b_1().border_color(tokens.separator)
            })
            .on_click(cx.listener(|this, _, _, cx| {
                this.components_advanced_open = !this.components_advanced_open;
                cx.notify();
            }))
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
                            .child("Advanced"),
                    )
                    .child(row_caption(
                        "Manage individual component versions, pins, and rollback",
                        tokens.label_secondary,
                    )),
            )
            .child(
                Icon::new(chevron)
                    .size(px(14.))
                    .text_color(tokens.label_secondary),
            );

        let mut group = cupertino_settings_group(tokens).child(header);
        if expanded {
            group = self.append_advanced_rows(group, tokens, cx);
        }
        group
    }

    fn append_advanced_rows(
        &self,
        mut group: Div,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        match &self.daemon_state {
            DaemonConnectionState::Connecting => {
                group = group.child(render_components_status_row(
                    "Connecting to background service…",
                    None,
                    tokens,
                    cx,
                ));
            }
            DaemonConnectionState::Offline(_) => {
                group = group.child(render_components_status_row(
                    "Background service unavailable.",
                    Some("Retry"),
                    tokens,
                    cx,
                ));
            }
            DaemonConnectionState::Connected(snap) => {
                let visible = advanced_visible_components(&snap.components.components);
                if visible.is_empty() {
                    group = group.child(render_components_status_row(
                        "No individual components available.",
                        None,
                        tokens,
                        cx,
                    ));
                } else {
                    let total = visible.len();
                    for (idx, entry) in visible.iter().enumerate() {
                        group = group.child(self.render_advanced_component_row(
                            entry,
                            idx,
                            idx + 1 < total,
                            tokens,
                            cx,
                        ));
                    }
                }
            }
        }
        group
    }

    fn render_advanced_component_row(
        &self,
        entry: &ComponentEntrySummary,
        idx: usize,
        show_divider: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(12.))
            .when(show_divider, |this| {
                this.border_b_1().border_color(tokens.separator)
            })
            .child(self.render_component_label_col(entry, tokens))
            .child(self.render_component_actions(entry, idx, tokens, cx))
    }

    fn render_component_label_col(
        &self,
        entry: &ComponentEntrySummary,
        tokens: &CupertinoTokens,
    ) -> Div {
        let meta = component_display_meta(&entry.component);
        let (status_label, status_color, is_active) = component_status_pill(entry, tokens);
        let heading = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .min_w_0()
            .child(
                div()
                    .text_size(px(13.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(tokens.label)
                    .child(meta.title),
            )
            .child(cupertino_pill(status_label, status_color, tokens))
            .when_some(entry.pinned.as_ref(), |this, pin_ver| {
                this.child(cupertino_pill(
                    format!("Pinned {pin_ver}"),
                    tokens.accent,
                    tokens,
                ))
            });

        div()
            .flex()
            .items_start()
            .gap(px(10.))
            .min_w_0()
            .flex_1()
            .child(
                div().flex_none().pt(px(2.)).child(
                    self.icons
                        .icon(meta.icon, is_active)
                        .size(px(15.))
                        .text_color(if is_active {
                            tokens.accent_text
                        } else {
                            tokens.label_tertiary
                        }),
                ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .min_w_0()
                    .flex_1()
                    .child(heading)
                    .child(row_caption(meta.description, tokens.label_secondary))
                    .when_some(component_versions_detail(entry), |this, versions| {
                        this.child(row_caption(versions, tokens.label_tertiary))
                    }),
            )
    }

    fn render_component_actions(
        &self,
        entry: &ComponentEntrySummary,
        idx: usize,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let parsed = ComponentId::parse(&entry.component);
        let locked = self.is_component_action_locked() || parsed.is_none();
        let is_target = self.busy_component.as_ref().is_some_and(|op| {
            op.component == entry.component && op.kind == ComponentOpKind::Install
        });
        let primary_action = advanced_component_action(entry, &self.updatable_components);

        let mut row = div().flex().flex_none().items_center().gap(px(6.));
        if let Some((pin_label, pin_target)) = component_pin_action(entry) {
            row = row.child(
                cupertino_button(
                    format!("component-pin-{idx}"),
                    CupertinoButtonLabel::Text(pin_label),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    locked,
                    tokens,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    if !locked && let Some(component_id) = parsed {
                        this.trigger_component_pin(component_id, pin_target.clone(), window, cx);
                    }
                })),
            );
        }
        if entry.rollback_available {
            row = row.child(
                cupertino_button(
                    format!("component-rollback-{idx}"),
                    CupertinoButtonLabel::Text("Roll Back"),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    locked,
                    tokens,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    if !locked && let Some(component_id) = parsed {
                        this.trigger_component_rollback(component_id, window, cx);
                    }
                })),
            );
        }
        if let Some(action) = primary_action {
            row = row.child(
                cupertino_button(
                    format!("component-primary-{idx}"),
                    CupertinoButtonLabel::Text(action.label(is_target)),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    locked,
                    tokens,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    if !locked && let Some(component_id) = parsed {
                        this.trigger_component_install(
                            component_id,
                            ComponentLogOrigin::Overview,
                            window,
                            cx,
                        );
                    }
                })),
            );
        } else if entry.component == "xtoolbox" && entry.active.is_none() {
            row = row.child(mono_code_chip(
                format!("v{TOOLBOX_VERSION}"),
                self.typography.mono_family.clone(),
                tokens,
            ));
        }
        row
    }

    pub(super) const fn is_component_action_locked(&self) -> bool {
        component_action_locked(
            self.busy_component.as_ref(),
            self.setup_ui.install_queue.is_active(),
            &self.setup_ui.task_status,
            self.setup_ui.active_apple_download,
        )
    }

    pub(super) const fn is_apple_action_locked(&self) -> bool {
        self.is_component_action_locked() || self.setup_ui.active_apple_download.is_some()
    }

    pub(super) fn is_configuring_xcode_sdk(&self) -> bool {
        self.busy_component
            .as_ref()
            .is_some_and(|op| op.kind == ComponentOpKind::ConfigureSdk)
    }

    pub(super) fn is_refreshing_runtimes(&self) -> bool {
        self.busy_component
            .as_ref()
            .is_some_and(|op| op.kind == ComponentOpKind::RefreshRuntimes)
    }

    /// Prepares the outdated simulator runtimes again, showing the output on the page of `origin`.
    pub(super) fn trigger_runtime_refresh(
        &mut self,
        origin: ComponentLogOrigin,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.is_component_action_locked() {
            return;
        }
        self.busy_component = Some(ActiveComponentOp {
            component: String::from("xsim"),
            kind: ComponentOpKind::RefreshRuntimes,
        });
        self.component_install_log.clear();
        self.component_log_generation = self.component_log_generation.wrapping_add(1);
        self.component_log_origin = Some(origin);
        let (log_tx, log_rx) = std::sync::mpsc::sync_channel(STREAMING_LOG_CHANNEL_CAPACITY);
        Self::start_component_log_drainer(log_rx, self.component_log_generation, cx);

        let paths = self.launch.paths.clone();
        let sandbox_home = self.launch.sandbox_root.clone();
        let current_exe = self.launch.current_exe.clone();
        cx.spawn_in(window, async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move {
                    run_runtime_refresh_streaming(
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
                let updated = outcome.is_ok();
                let message = outcome
                    .err()
                    .unwrap_or_else(|| String::from("The simulator runtime is up to date."));
                Self::push_status_toast(window, cx, updated, "iOS Simulator", message);
                if updated {
                    shell.setup_ui.host_probe.outdated_runtimes = 0;
                }
                shell.trigger_daemon_connect(false, cx);
                shell.trigger_host_probe(cx);
                cx.notify();
            }));
        })
        .detach();
        cx.notify();
    }

    pub(super) fn trigger_component_install(
        &mut self,
        component: ComponentId,
        origin: ComponentLogOrigin,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.is_component_action_locked() {
            return;
        }
        self.busy_component = Some(ActiveComponentOp {
            component: component.as_str().to_owned(),
            kind: ComponentOpKind::Install,
        });
        self.component_install_log.clear();
        self.component_log_generation = self.component_log_generation.wrapping_add(1);
        self.component_log_origin = Some(origin);
        let log_gen = self.component_log_generation;

        let (log_tx, log_rx) =
            std::sync::mpsc::sync_channel::<String>(STREAMING_LOG_CHANNEL_CAPACITY);
        Self::start_component_log_drainer(log_rx, log_gen, cx);

        let paths = self.launch.paths.clone();
        let sandbox_home = self.launch.sandbox_root.clone();
        let current_exe = self.launch.current_exe.clone();
        cx.spawn_in(window, async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move {
                    run_component_install_streaming(
                        &paths,
                        sandbox_home.as_deref(),
                        current_exe.as_deref(),
                        component,
                        move |line| drop(log_tx.try_send(line)),
                    )
                    .map_err(|err| err.to_string())
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_component_install(component, outcome, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn try_apply_component_log_batch(
        shell: &mut Self,
        batch: Vec<String>,
        log_gen: u64,
        cx: &mut Context<'_, Self>,
    ) -> bool {
        if shell.component_log_generation != log_gen {
            return false;
        }
        append_bounded_component_logs(&mut shell.component_install_log, batch);
        cx.notify();
        true
    }

    pub(super) fn start_component_log_drainer(
        rx: std::sync::mpsc::Receiver<String>,
        log_gen: u64,
        cx: &mut Context<'_, Self>,
    ) {
        cx.spawn(async move |this, cx| {
            loop {
                let (batch, closed) = drain_log_channel(&rx);
                let keep_going = batch.is_empty()
                    || matches!(
                        this.update(cx, |shell, cx| {
                            Self::try_apply_component_log_batch(shell, batch, log_gen, cx)
                        }),
                        Ok(true)
                    );
                if !keep_going || closed {
                    break;
                }
                cx.background_executor().timer(LOG_POLL_INTERVAL).await;
            }
        })
        .detach();
    }

    fn finish_component_install(
        &mut self,
        component: ComponentId,
        outcome: Result<(), String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.busy_component = None;
        let meta = component_display_meta(component.as_str());
        match outcome {
            Ok(()) => {
                self.invalidate_update_state(Some(component.as_str()));
                Self::push_status_toast(
                    window,
                    cx,
                    true,
                    meta.title,
                    format!("{} is installed and ready.", meta.title),
                );
                self.trigger_daemon_connect(false, cx);
                self.trigger_host_probe(cx);
            }
            Err(err) => {
                Self::push_status_toast(window, cx, false, meta.title, err);
            }
        }
        cx.notify();
    }

    pub(super) fn trigger_component_pin(
        &mut self,
        component: ComponentId,
        version: Option<String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.is_component_action_locked() {
            return;
        }
        self.busy_component = Some(ActiveComponentOp {
            component: component.as_str().to_owned(),
            kind: ComponentOpKind::Pin,
        });
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    client
                        .components_pin(component, version.as_deref())
                        .map_err(|err| format_service_error_for_user(&err))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.busy_component = None;
                let meta = component_display_meta(component.as_str());
                match result {
                    Ok(Some(ver)) => {
                        shell.invalidate_update_state(Some(component.as_str()));
                        Self::push_status_toast(
                            window,
                            cx,
                            true,
                            "Version Pinned",
                            format!("Pinned {} to v{ver}.", meta.title),
                        );
                        shell.trigger_daemon_connect(false, cx);
                    }
                    Ok(None) => {
                        shell.invalidate_update_summary_only();
                        Self::push_status_toast(
                            window,
                            cx,
                            true,
                            "Version Unpinned",
                            format!("Removed version pin for {}.", meta.title),
                        );
                        shell.trigger_daemon_connect(false, cx);
                    }
                    Err(err) => {
                        Self::push_status_toast(window, cx, false, "Pin Update Failed", err);
                    }
                }
                cx.notify();
            }));
        })
        .detach();
        cx.notify();
    }

    pub(super) fn trigger_component_rollback(
        &mut self,
        component: ComponentId,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.is_component_action_locked() {
            return;
        }
        self.busy_component = Some(ActiveComponentOp {
            component: component.as_str().to_owned(),
            kind: ComponentOpKind::Rollback,
        });
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    client
                        .components_rollback(component)
                        .map_err(|err| format_service_error_for_user(&err))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.busy_component = None;
                let meta = component_display_meta(component.as_str());
                match result {
                    Ok(restored) => {
                        shell.invalidate_update_state(Some(component.as_str()));
                        Self::push_status_toast(
                            window,
                            cx,
                            true,
                            "Rollback Complete",
                            format!("Restored {} to {restored}.", meta.title),
                        );
                        shell.trigger_daemon_connect(false, cx);
                        shell.trigger_host_probe(cx);
                    }
                    Err(err) => {
                        Self::push_status_toast(window, cx, false, "Rollback Failed", err);
                    }
                }
                cx.notify();
            }));
        })
        .detach();
        cx.notify();
    }
}

pub(super) const fn component_action_locked(
    busy_component: Option<&ActiveComponentOp>,
    queue_active: bool,
    task_status: &TaskStatus,
    apple_download: Option<ActiveAppleDownloadKind>,
) -> bool {
    busy_component.is_some()
        || queue_active
        || (matches!(task_status, TaskStatus::Running { .. }) && apple_download.is_none())
}

pub(super) fn active_hero_install(
    queue_active: bool,
    busy_component: Option<&ActiveComponentOp>,
) -> Option<HeroInstallKind> {
    if queue_active {
        return Some(HeroInstallKind::BuildTools);
    }
    let op = busy_component?;
    match op.kind {
        ComponentOpKind::ConfigureSdk => Some(HeroInstallKind::XcodeSdk),
        ComponentOpKind::Install if matches!(op.component.as_str(), "xtool" | "swift") => {
            Some(HeroInstallKind::BuildTools)
        }
        ComponentOpKind::Install => Some(HeroInstallKind::Component),
        ComponentOpKind::Pin | ComponentOpKind::Rollback | ComponentOpKind::RefreshRuntimes => None,
    }
}

/// Computes the single hero state for **Workspace / Overview**.
#[must_use]
pub fn resolve_overview_hero_state(
    daemon_state: &DaemonConnectionState,
    probe: &SetupHostProbe,
    active_install: Option<HeroInstallKind>,
    updates_available: usize,
    updates_verified: bool,
) -> OverviewHeroState {
    if let Some(kind) = active_install {
        return OverviewHeroState::Installing(kind);
    }
    let snap = match daemon_state {
        DaemonConnectionState::Connecting => return OverviewHeroState::Connecting,
        DaemonConnectionState::Offline(_) => return OverviewHeroState::Offline,
        DaemonConnectionState::Connected(snap) => snap.as_ref(),
    };
    if !is_build_tools_ready(Some(snap), probe) {
        return OverviewHeroState::SetupNeeded {
            needs_privileged: core_setup_needs_privileged_packages(Some(snap), probe)
                || has_doctor_failure(Some(snap), probe),
        };
    }
    let xcode_state = xcode_readiness_state(Some(snap), probe.is_macos);
    if xcode_state != XcodeReadiness::Configured && snap.apple_artifacts_error.is_some() {
        return OverviewHeroState::InventoryUnavailable;
    }
    match xcode_state {
        XcodeReadiness::NotInstalled => OverviewHeroState::XcodeNeeded,
        XcodeReadiness::Downloaded => OverviewHeroState::XcodeArchiveSaved,
        XcodeReadiness::Configured if updates_available > 0 => {
            OverviewHeroState::UpdatesAvailable {
                count: updates_available,
                channel: snap.components.channel.clone(),
            }
        }
        XcodeReadiness::Configured => OverviewHeroState::Ready { updates_verified },
    }
}

const fn installing_pill_label(kind: HeroInstallKind) -> &'static str {
    match kind {
        HeroInstallKind::BuildTools | HeroInstallKind::Component => "Installing…",
        HeroInstallKind::XcodeSdk => "Configuring…",
    }
}

fn hero_ready_copy(
    updates_verified: bool,
    tokens: &CupertinoTokens,
) -> (AppIcon, Hsla, &'static str, String) {
    let detail = if updates_verified {
        "Your iOS Build Tools are up to date, and Xcode is configured."
    } else {
        "Your iOS Build Tools and Xcode are configured and ready."
    };
    (
        AppIcon::ReadyOk,
        tokens.ok,
        "iOS development is ready",
        String::from(detail),
    )
}

fn hero_copy(
    state: &OverviewHeroState,
    tokens: &CupertinoTokens,
) -> (AppIcon, Hsla, &'static str, String) {
    match state {
        OverviewHeroState::Connecting => (
            AppIcon::Refresh,
            tokens.accent,
            "Checking environment",
            String::from("Connecting to the background service…"),
        ),
        OverviewHeroState::Offline => (
            AppIcon::Warning,
            tokens.warn,
            "Background service offline",
            String::from("Retry connecting before making toolchain changes."),
        ),
        OverviewHeroState::InventoryUnavailable => (
            AppIcon::Warning,
            tokens.warn,
            "Could not check Xcode archives",
            String::from("Retry connecting to inspect saved Xcode and Simulator files."),
        ),
        OverviewHeroState::Installing(HeroInstallKind::BuildTools) => (
            AppIcon::Download,
            tokens.accent,
            "Installing iOS Build Tools",
            String::from("Downloading and verifying xtool, Swift, and host dependencies…"),
        ),
        OverviewHeroState::Installing(HeroInstallKind::Component) => (
            AppIcon::Download,
            tokens.accent,
            "Installing tool",
            String::from("Installing the selected tool in the background…"),
        ),
        OverviewHeroState::Installing(HeroInstallKind::XcodeSdk) => (
            AppIcon::AppleStore,
            tokens.accent,
            "Configuring Xcode SDK",
            String::from("Extracting and configuring the Xcode SDK from your saved archive…"),
        ),
        OverviewHeroState::SetupNeeded { .. } => (
            AppIcon::Setup,
            tokens.accent,
            "Set up iOS development",
            String::from("Install iOS Build Tools to build and package iOS apps."),
        ),
        OverviewHeroState::XcodeNeeded => (
            AppIcon::AppleStore,
            tokens.accent,
            "Add Xcode to finish setup",
            String::from(
                "iOS Build Tools are installed. Download or import Xcode to build iOS apps.",
            ),
        ),
        OverviewHeroState::XcodeArchiveSaved => (
            AppIcon::AppleStore,
            tokens.accent,
            "Finish configuring Xcode",
            String::from("Configure the Xcode SDK from your saved archive to start building."),
        ),
        OverviewHeroState::UpdatesAvailable { count, channel } => (
            AppIcon::Refresh,
            tokens.accent,
            "Updates available",
            format_updates_ready(*count, channel),
        ),
        OverviewHeroState::Ready { updates_verified } => hero_ready_copy(*updates_verified, tokens),
    }
}

fn hero_retry_button(
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Stateful<Div> {
    cupertino_button(
        "overview-hero-retry",
        CupertinoButtonLabel::Text("Retry"),
        CupertinoButtonVariant::Bordered,
        CupertinoButtonSize::Medium,
        false,
        tokens,
    )
    .on_click(cx.listener(|this, _, _, cx| {
        this.trigger_daemon_connect(true, cx);
    }))
}

fn hero_guided_setup_link(
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Stateful<Div> {
    cupertino_button(
        "overview-hero-guided-setup",
        CupertinoButtonLabel::Text("Resume Setup"),
        CupertinoButtonVariant::Borderless,
        CupertinoButtonSize::Medium,
        false,
        tokens,
    )
    .text_color(tokens.label_secondary)
    .on_click(cx.listener(|this, _, _, cx| {
        this.open_setup_stepper(false, cx);
    }))
}

fn hero_nav_button(
    id: &'static str,
    label: &'static str,
    disabled: bool,
    tokens: &CupertinoTokens,
    handler: impl Fn(
        &mut AppShellWindow,
        &gpui_kit::ClickEvent,
        &mut Window,
        &mut Context<'_, AppShellWindow>,
    ) + 'static,
    cx: &mut Context<'_, AppShellWindow>,
) -> Stateful<Div> {
    cupertino_button(
        id,
        CupertinoButtonLabel::Text(label),
        CupertinoButtonVariant::Filled,
        CupertinoButtonSize::Large,
        disabled,
        tokens,
    )
    .on_click(cx.listener(move |this, event, window, cx| {
        if !disabled {
            handler(this, event, window, cx);
        }
    }))
}

struct CapabilityRowSpec {
    icon: gpui_kit::AnyElement,
    title: &'static str,
    detail: SharedString,
    pill_label: &'static str,
    pill_color: Hsla,
    action: Option<Stateful<Div>>,
    show_divider: bool,
}

fn render_capability_row(spec: CapabilityRowSpec, tokens: &CupertinoTokens) -> Div {
    let mut trailing = div()
        .flex()
        .flex_none()
        .items_center()
        .gap_2()
        .child(cupertino_pill(spec.pill_label, spec.pill_color, tokens));
    if let Some(btn) = spec.action {
        trailing = trailing.child(btn);
    }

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
                .items_start()
                .gap(px(10.))
                .min_w_0()
                .flex_1()
                .child(div().flex_none().pt(px(2.)).child(spec.icon))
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
                        .child(row_caption(spec.detail, tokens.label_secondary)),
                ),
        )
        .child(trailing)
}

fn render_components_status_row(
    message: &str,
    reconnect_label: Option<&'static str>,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut row = div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .px_4()
        .py(px(14.))
        .child(row_caption(message.to_owned(), tokens.label_secondary).flex_1());
    if let Some(label) = reconnect_label {
        row = row.child(
            cupertino_button(
                "components-reconnect",
                CupertinoButtonLabel::Text(label),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                false,
                tokens,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.trigger_daemon_connect(true, cx);
            })),
        );
    }
    row
}

fn row_caption(text: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .min_w_0()
        .text_size(px(11.5))
        .line_height(px(15.5))
        .text_color(color)
        .child(text.into())
}

fn advanced_visible_components(
    components: &[ComponentEntrySummary],
) -> Vec<&ComponentEntrySummary> {
    let mut ordered = Vec::new();
    for priority_id in ["xtool", "swift", "xdev", "xsim", "xtoolbox"] {
        if let Some(entry) = components.iter().find(|c| c.component == priority_id) {
            ordered.push(entry);
        }
    }
    for entry in components {
        let already = ordered.iter().any(|item| item.component == entry.component);
        if !already {
            ordered.push(entry);
        }
    }
    ordered
}

fn component_status_pill(
    entry: &ComponentEntrySummary,
    tokens: &CupertinoTokens,
) -> (String, Hsla, bool) {
    if let Some(ver) = &entry.active {
        return (format!("v{ver}"), tokens.ok, true);
    }
    if entry.component == "xtoolbox" {
        return (String::from("Built-in"), tokens.ok, true);
    }
    (String::from("Not installed"), tokens.label_secondary, false)
}

fn build_tools_row_status(
    snap: Option<&DaemonShellSnapshot>,
    probe: &SetupHostProbe,
    build_tools_installing: bool,
    tokens: &CupertinoTokens,
) -> (&'static str, Hsla, String) {
    if build_tools_installing {
        return (
            "Installing…",
            tokens.accent,
            String::from("Installing iOS Build Tools and host dependencies…"),
        );
    }
    let Some(snap) = snap else {
        return (
            "Unavailable",
            tokens.label_secondary,
            String::from("Reconnect background service to inspect xtool and Swift"),
        );
    };
    let xtool_ver = component_active_version(Some(snap), "xtool");
    let swift_ver = component_active_version(Some(snap), "swift");
    if is_build_tools_ready(Some(snap), probe) {
        let x_ver = xtool_ver.unwrap_or("ready");
        let s_ver = swift_ver.unwrap_or("ready");
        (
            "Ready",
            tokens.ok,
            format!("Compiles, signs, and packages iOS apps · xtool v{x_ver} · Swift v{s_ver}"),
        )
    } else if has_doctor_failure(Some(snap), probe) {
        (
            "Action needed",
            tokens.err,
            String::from("Host diagnostics reported a blocking issue — review in Setup"),
        )
    } else if xtool_ver.is_some() && swift_ver.is_some() {
        (
            "Setup needed",
            tokens.label_secondary,
            String::from("xtool and Swift installed · Linux USB or keyring setup needed"),
        )
    } else {
        (
            "Setup needed",
            tokens.label_secondary,
            String::from("Compiles, signs, and packages iOS apps (xtool and Swift)"),
        )
    }
}

fn macos_simulator_env_row_status(
    data: &DaemonShellSnapshot,
    tokens: &CupertinoTokens,
) -> (&'static str, Hsla, String, bool) {
    let native_count = data
        .native_sim_runtimes
        .iter()
        .filter(|rt| rt.available && crate::daemon::is_ios_runtime(rt))
        .count();
    if native_count > 0 {
        return (
            "Ready",
            tokens.ok,
            format!(
                "{native_count} iOS Simulator {} ready",
                plural_word(native_count, "runtime", "runtimes")
            ),
            true,
        );
    }
    if data.native_sim_runtimes_error.is_some() {
        return (
            "Unavailable",
            tokens.warn,
            String::from("Could not inspect macOS Simulator runtimes — retry connection"),
            false,
        );
    }
    if data
        .apple_artifacts
        .iter()
        .any(|item| item.kind == AppleArtifactKind::SimulatorRuntimeDmg)
    {
        return (
            "Downloaded",
            tokens.accent,
            String::from("iOS Simulator runtime archive saved locally"),
            false,
        );
    }
    if data.apple_artifacts_error.is_some() {
        return (
            "Unavailable",
            tokens.warn,
            String::from("Could not inspect saved simulator archives — retry connection"),
            false,
        );
    }
    (
        "Optional",
        tokens.label_secondary,
        String::from("Download an iOS Simulator runtime for Simulator"),
        false,
    )
}

fn prepared_simulator_row_status(
    data: &DaemonShellSnapshot,
    tokens: &CupertinoTokens,
) -> (&'static str, Hsla, String, bool) {
    let count = data.prepared_runtimes.len();
    if is_component_installed(Some(data), "xsim") {
        return (
            "Ready",
            tokens.ok,
            format!(
                "{count} prepared {} ready",
                plural_word(count, "runtime", "runtimes")
            ),
            true,
        );
    }
    (
        "Saved",
        tokens.accent,
        format!(
            "{count} saved {}",
            plural_word(count, "runtime", "runtimes")
        ),
        false,
    )
}

/// Whether to offer the runtime update: only next to an installed simulator with a prepared runtime.
pub(super) fn needs_runtime_refresh(snap: Option<&DaemonShellSnapshot>, outdated: usize) -> bool {
    outdated > 0
        && is_component_installed(snap, "xsim")
        && snap.is_some_and(|data| !data.prepared_runtimes.is_empty())
}

fn runtime_refresh_row_status(
    snap: Option<&DaemonShellSnapshot>,
    outdated: usize,
    refreshing: bool,
    tokens: &CupertinoTokens,
) -> Option<(&'static str, Hsla, String, bool)> {
    let (pill, color) = if refreshing {
        ("Updating…", tokens.accent)
    } else if needs_runtime_refresh(snap, outdated) {
        ("Update Needed", tokens.warn)
    } else {
        return None;
    };
    Some((
        pill,
        color,
        runtime_refresh_detail(outdated, refreshing),
        false,
    ))
}

pub(super) fn runtime_refresh_detail(outdated: usize, refreshing: bool) -> String {
    if refreshing {
        return String::from("Updating the simulator runtime. This can take several minutes.");
    }
    format!(
        "{outdated} {} made for another simulator version. Shut down your simulators, then update. This needs no download from Apple.",
        plural_word(outdated, "runtime was", "runtimes were")
    )
}

/// The button that updates outdated runtimes, for the Overview and Simulators pages.
pub(super) fn runtime_refresh_button(
    id: &'static str,
    origin: ComponentLogOrigin,
    refreshing: bool,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &Context<'_, AppShellWindow>,
) -> Stateful<Div> {
    let label = if refreshing {
        "Updating…"
    } else {
        "Update Runtime"
    };
    cupertino_button(
        id,
        CupertinoButtonLabel::Text(label),
        CupertinoButtonVariant::Bordered,
        CupertinoButtonSize::Medium,
        locked,
        tokens,
    )
    .on_click(cx.listener(move |this, _, window, cx| {
        if !locked {
            this.trigger_runtime_refresh(origin, window, cx);
        }
    }))
}

fn simulator_env_row_status(
    snap: Option<&DaemonShellSnapshot>,
    is_macos: bool,
    tokens: &CupertinoTokens,
) -> (&'static str, Hsla, String, bool) {
    match snap {
        None => (
            "Unavailable",
            tokens.label_secondary,
            String::from("Reconnect background service to inspect Simulator runtimes"),
            false,
        ),
        Some(data) if is_macos => macos_simulator_env_row_status(data, tokens),
        Some(data) if data.prepared_runtimes_error.is_some() => (
            "Unavailable",
            tokens.warn,
            String::from("Could not inspect prepared simulator runtimes — retry connection"),
            false,
        ),
        Some(data) if !data.prepared_runtimes.is_empty() => {
            prepared_simulator_row_status(data, tokens)
        }
        Some(data)
            if data
                .apple_artifacts
                .iter()
                .any(|item| item.kind == AppleArtifactKind::SimulatorRuntimeDmg) =>
        {
            (
                "Downloaded",
                tokens.accent,
                String::from("iOS Simulator runtime archive saved locally"),
                false,
            )
        }
        Some(data) if data.apple_artifacts_error.is_some() => (
            "Unavailable",
            tokens.warn,
            String::from("Could not inspect saved simulator archives — retry connection"),
            false,
        ),
        Some(_) => (
            "Optional",
            tokens.label_secondary,
            String::from("Save an iOS Simulator runtime archive for later"),
            false,
        ),
    }
}

fn advanced_component_action(
    entry: &ComponentEntrySummary,
    updatable: &BTreeSet<String>,
) -> Option<AdvancedActionKind> {
    let has_update =
        entry.active.is_some() && entry.pinned.is_none() && updatable.contains(&entry.component);
    if entry.component == "xtoolbox" {
        return has_update.then_some(AdvancedActionKind::Update);
    }
    if entry.active.is_none() {
        Some(AdvancedActionKind::Install)
    } else if has_update {
        Some(AdvancedActionKind::Update)
    } else {
        None
    }
}

fn component_display_meta(id: &str) -> ComponentDisplayMeta {
    match id {
        "xtoolbox" => ComponentDisplayMeta {
            title: "xtoolbox CLI",
            description: "Background service and command-line manager",
            icon: AppIcon::About,
        },
        "xtool" => ComponentDisplayMeta {
            title: "xtool",
            description: "Builds and packages Xcode projects",
            icon: AppIcon::Components,
        },
        "swift" => ComponentDisplayMeta {
            title: "Swift",
            description: "Swift compiler used for iOS builds",
            icon: AppIcon::ToolsMcp,
        },
        "xdev" => ComponentDisplayMeta {
            title: "xdev",
            description: "Optional helper CLI for device logs and dev workflows",
            icon: AppIcon::ShellShims,
        },
        "xsim" => ComponentDisplayMeta {
            title: "xsim",
            description: "Runs iOS Simulator devices on Linux",
            icon: AppIcon::Simulators,
        },
        _ => ComponentDisplayMeta {
            title: "Component",
            description: "Optional development tool",
            icon: AppIcon::Components,
        },
    }
}

fn component_pin_action(entry: &ComponentEntrySummary) -> Option<(&'static str, Option<String>)> {
    if entry.pinned.is_some() {
        Some(("Unpin", None))
    } else {
        entry.active.as_ref().map(|ver| ("Pin", Some(ver.clone())))
    }
}

fn component_versions_detail(entry: &ComponentEntrySummary) -> Option<String> {
    if entry.installed.is_empty() && entry.previous.is_none() {
        return None;
    }
    let installed = if entry.installed.is_empty() {
        String::new()
    } else {
        format!("Installed: {}", entry.installed.join(", "))
    };
    match (installed.is_empty(), &entry.previous) {
        (false, Some(prev)) => Some(format!("{installed} · Rollback target: {prev}")),
        (false, None) => Some(installed),
        (true, Some(prev)) => Some(format!("Rollback target: {prev}")),
        (true, None) => None,
    }
}

/// Formats the hero subtitle for `count` available updates on `channel`.
fn format_updates_ready(count: usize, channel: &str) -> String {
    let noun = plural_word(count, "update", "updates");
    format!("{count} {noun} ready on the {channel} channel.")
}

/// Picks the singular or plural noun for `count` (`1 update`, `2 updates`).
const fn plural_word(count: usize, singular: &'static str, plural: &'static str) -> &'static str {
    if count == 1 { singular } else { plural }
}

fn append_bounded_component_logs(log: &mut Vec<String>, batch: Vec<String>) {
    log.extend(batch);
    if let Some(overflow) = log.len().checked_sub(COMPONENT_LOG_LINES_MAX)
        && overflow > 0
    {
        log.drain(..overflow);
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::daemon::{ComponentsSummaryPayload, DaemonStatusPayload};
    use xtoolbox_core::apple_store::AppleArtifactRecord;
    use xtoolbox_core::doctor::DoctorReport;
    use xtoolbox_core::xsim::{DistroFamily, PreparedRuntimeInfo};

    fn entry(
        component: &str,
        active: Option<&str>,
        previous: Option<&str>,
        installed: Vec<&str>,
        pinned: Option<&str>,
        rollback_available: bool,
    ) -> ComponentEntrySummary {
        ComponentEntrySummary {
            component: component.to_owned(),
            active: active.map(str::to_owned),
            previous: previous.map(str::to_owned),
            installed: installed.into_iter().map(str::to_owned).collect(),
            pinned: pinned.map(str::to_owned),
            rollback_available,
        }
    }

    fn base_probe(is_macos: bool) -> SetupHostProbe {
        SetupHostProbe {
            is_macos,
            host_arch: String::from("x86_64"),
            distro: DistroFamily::Unknown,
            engines: xtoolbox_core::xsim::EngineProbe::default(),
            local_doctor: None,
            snippets_present: true,
            configured_engine: None,
            configured_arch: None,
            configured_runtime: None,
            apple_status: crate::setup_flow::AppleSignInStatus::SignedOut,
            detected_shell: None,
            installed_completions: BTreeSet::new(),
            keyring_ready: true,
            disk_space: None,
            outdated_runtimes: 0,
        }
    }

    fn xip_artifact(references: Vec<&str>) -> AppleArtifactRecord {
        AppleArtifactRecord {
            sha256: "a".repeat(64),
            kind: AppleArtifactKind::XcodeXip,
            version: Some(String::from("16.3")),
            original_filename: String::from("Xcode.xip"),
            bytes: 100,
            imported_at_unix: 1,
            references: references.into_iter().map(str::to_owned).collect(),
        }
    }

    fn base_snapshot(
        components: Vec<ComponentEntrySummary>,
        artifacts: Vec<AppleArtifactRecord>,
    ) -> DaemonShellSnapshot {
        DaemonShellSnapshot {
            status: DaemonStatusPayload {
                version: String::from("0.1.0"),
                channel: String::from("stable"),
                bare_shims: false,
                container_engine: None,
                data_dir: PathBuf::from("/tmp/data"),
                state_dir: PathBuf::from("/tmp/state"),
            },
            components: ComponentsSummaryPayload {
                channel: String::from("stable"),
                components,
            },
            doctor: DoctorReport {
                ok: true,
                os: String::from("linux"),
                arch: String::from("x86_64"),
                checks: vec![],
            },
            apple_artifacts: artifacts,
            apple_artifacts_error: None,
            prepared_runtimes: Vec::<PreparedRuntimeInfo>::new(),
            prepared_runtimes_error: None,
            native_sim_runtimes: Vec::new(),
            native_sim_runtimes_error: None,
        }
    }

    #[test]
    fn overview_hero_state_covers_offline_connecting_setup_xcode_updates_and_ready() {
        let probe = base_probe(true);
        assert_eq!(
            resolve_overview_hero_state(&DaemonConnectionState::Connecting, &probe, None, 0, false),
            OverviewHeroState::Connecting
        );
        assert_eq!(
            resolve_overview_hero_state(
                &DaemonConnectionState::Offline(String::from("down")),
                &probe,
                None,
                0,
                false,
            ),
            OverviewHeroState::Offline
        );
        assert_eq!(
            resolve_overview_hero_state(
                &DaemonConnectionState::Connecting,
                &probe,
                Some(HeroInstallKind::BuildTools),
                0,
                false,
            ),
            OverviewHeroState::Installing(HeroInstallKind::BuildTools)
        );

        let missing = DaemonConnectionState::Connected(Box::new(base_snapshot(
            vec![entry("xtool", None, None, vec![], None, false)],
            vec![],
        )));
        assert_eq!(
            resolve_overview_hero_state(&missing, &probe, None, 0, false),
            OverviewHeroState::SetupNeeded {
                needs_privileged: false
            }
        );

        let tools_only = DaemonConnectionState::Connected(Box::new(base_snapshot(
            vec![
                entry("xtool", Some("1.9"), None, vec!["1.9"], None, false),
                entry("swift", Some("6.1"), None, vec!["6.1"], None, false),
            ],
            vec![],
        )));
        assert_eq!(
            resolve_overview_hero_state(&tools_only, &probe, None, 0, false),
            OverviewHeroState::XcodeNeeded
        );

        let xcode_saved = DaemonConnectionState::Connected(Box::new(base_snapshot(
            vec![
                entry("xtool", Some("1.9"), None, vec!["1.9"], None, false),
                entry("swift", Some("6.1"), None, vec!["6.1"], None, false),
            ],
            vec![xip_artifact(vec![])],
        )));
        assert_eq!(
            resolve_overview_hero_state(&xcode_saved, &probe, None, 0, false),
            OverviewHeroState::XcodeArchiveSaved
        );
    }

    #[test]
    fn active_hero_install_and_configuring_sdk_outrank_provisional_ref() {
        assert_eq!(
            active_hero_install(
                false,
                Some(&ActiveComponentOp {
                    component: String::from("xdev"),
                    kind: ComponentOpKind::Install,
                }),
            ),
            Some(HeroInstallKind::Component)
        );
        assert_eq!(
            active_hero_install(
                false,
                Some(&ActiveComponentOp {
                    component: String::from("xtool"),
                    kind: ComponentOpKind::Pin,
                }),
            ),
            None
        );
        assert_eq!(
            active_hero_install(
                false,
                Some(&ActiveComponentOp {
                    component: String::from("xcode"),
                    kind: ComponentOpKind::ConfigureSdk,
                }),
            ),
            Some(HeroInstallKind::XcodeSdk)
        );

        let probe = base_probe(true);
        let configured = DaemonConnectionState::Connected(Box::new(base_snapshot(
            vec![
                entry("xtool", Some("1.9"), None, vec!["1.9"], None, false),
                entry("swift", Some("6.1"), None, vec!["6.1"], None, false),
            ],
            vec![xip_artifact(vec!["xtool-sdk-16.3"])],
        )));
        assert_eq!(
            resolve_overview_hero_state(
                &configured,
                &probe,
                Some(HeroInstallKind::XcodeSdk),
                0,
                false,
            ),
            OverviewHeroState::Installing(HeroInstallKind::XcodeSdk),
            "in-flight SDK configure must outrank provisional xtool-sdk ref"
        );
        assert_eq!(
            resolve_overview_hero_state(&configured, &probe, None, 2, false),
            OverviewHeroState::UpdatesAvailable {
                count: 2,
                channel: String::from("stable")
            }
        );
        assert_eq!(
            resolve_overview_hero_state(&configured, &probe, None, 0, false),
            OverviewHeroState::Ready {
                updates_verified: false,
            }
        );
        assert_eq!(
            resolve_overview_hero_state(&configured, &probe, None, 0, true),
            OverviewHeroState::Ready {
                updates_verified: true,
            }
        );
    }

    #[test]
    fn advanced_component_policy_shows_xsim_avoids_self_install_and_gates_update() {
        let all = vec![
            entry("xtoolbox", None, None, vec![], None, false),
            entry("xsim", None, None, vec![], None, false),
            entry("xtool", Some("1.9"), None, vec!["1.9"], None, false),
            entry("swift", None, None, vec![], None, false),
            entry("xdev", None, None, vec![], None, false),
        ];
        let visible = advanced_visible_components(&all);
        let ids: Vec<&str> = visible.iter().map(|e| e.component.as_str()).collect();
        assert_eq!(ids, vec!["xtool", "swift", "xdev", "xsim", "xtoolbox"]);
        assert_eq!(
            advanced_component_action(&all[1], &BTreeSet::new()),
            Some(AdvancedActionKind::Install),
            "stable xsim must be installable from Advanced"
        );

        let empty = BTreeSet::new();
        let updatable = BTreeSet::from([String::from("xtool")]);

        assert_eq!(advanced_component_action(&all[0], &updatable), None);
        let xtoolbox_installed = entry("xtoolbox", Some("0.1.0"), None, vec!["0.1.0"], None, false);
        assert_eq!(
            advanced_component_action(&xtoolbox_installed, &updatable),
            None
        );
        assert_eq!(
            advanced_component_action(&all[2], &empty),
            None,
            "up-to-date component should not show Update"
        );
        assert_eq!(
            advanced_component_action(&all[2], &updatable),
            Some(AdvancedActionKind::Update)
        );
        let pinned_xtool = entry("xtool", Some("1.9"), None, vec!["1.9"], Some("1.9"), false);
        assert_eq!(
            advanced_component_action(&pinned_xtool, &updatable),
            None,
            "pinned component must not offer Update"
        );
        let swift_installed = entry("swift", Some("6.1"), None, vec!["6.1"], None, false);
        assert_eq!(
            advanced_component_action(&swift_installed, &updatable),
            None
        );
        assert_eq!(
            advanced_component_action(&all[3], &updatable),
            Some(AdvancedActionKind::Install)
        );
    }

    #[test]
    fn component_copy_contains_no_internal_plumbing_jargon() {
        for id in ["xtoolbox", "xtool", "swift", "xdev", "xsim", "future"] {
            let meta = component_display_meta(id);
            assert_ne!(meta.description, "");
            for banned in [
                "0600",
                "DATA/",
                "rpc.sock",
                "manifest",
                "track",
                "blob",
                "xtool-sdk",
                "Apple Store",
            ] {
                assert!(
                    !meta.description.contains(banned),
                    "{id} leaked '{banned}' in '{}'",
                    meta.description
                );
            }
        }

        let tokens = CupertinoTokens::dark(crate::theme::cupertino::AccentColor::Blue);
        let unverified = hero_copy(
            &OverviewHeroState::Ready {
                updates_verified: false,
            },
            &tokens,
        );
        assert!(!unverified.3.contains("up to date"));
        let verified = hero_copy(
            &OverviewHeroState::Ready {
                updates_verified: true,
            },
            &tokens,
        );
        assert_eq!(
            verified.3,
            "Your iOS Build Tools are up to date, and Xcode is configured."
        );
        assert!(!verified.3.contains("Xcode are"));
        let one_update = hero_copy(
            &OverviewHeroState::UpdatesAvailable {
                count: 1,
                channel: String::from("stable"),
            },
            &tokens,
        );
        assert_eq!(one_update.3, "1 update ready on the stable channel.");
        let two_updates = hero_copy(
            &OverviewHeroState::UpdatesAvailable {
                count: 2,
                channel: String::from("nightly"),
            },
            &tokens,
        );
        assert_eq!(two_updates.3, "2 updates ready on the nightly channel.");

        let comp_busy = hero_copy(
            &OverviewHeroState::Installing(HeroInstallKind::Component),
            &tokens,
        );
        assert_eq!(comp_busy.2, "Installing tool");
        let sdk_busy = hero_copy(
            &OverviewHeroState::Installing(HeroInstallKind::XcodeSdk),
            &tokens,
        );
        assert_eq!(sdk_busy.2, "Configuring Xcode SDK");
    }

    fn prepared_runtime(id: &str) -> PreparedRuntimeInfo {
        PreparedRuntimeInfo {
            id: id.to_owned(),
            version: String::from("26.5"),
            build_version: String::from("23F1"),
            extracted: true,
            path: PathBuf::from("/tmp/rt"),
            prefix_dir: PathBuf::from("/tmp/prefix"),
        }
    }

    #[test]
    fn simulator_row_is_ready_with_xsim_and_plural_safe_everywhere() {
        let tokens = CupertinoTokens::dark(crate::theme::cupertino::AccentColor::Blue);
        let mut prepared = base_snapshot(vec![], vec![]);
        prepared
            .prepared_runtimes
            .push(prepared_runtime("ios-26.5"));

        let (linux_pill, _, linux_detail, linux_ready) =
            simulator_env_row_status(Some(&prepared), false, &tokens);
        assert_eq!(linux_pill, "Saved", "no xsim installed yet");
        assert!(!linux_ready);
        assert_eq!(linux_detail, "1 saved runtime");
        assert!(!linux_detail.contains("ready"));

        let mut with_xsim = base_snapshot(
            vec![entry(
                "xsim",
                Some("0.2.0"),
                None,
                vec!["0.2.0"],
                None,
                false,
            )],
            vec![],
        );
        with_xsim
            .prepared_runtimes
            .push(prepared_runtime("ios-26.5"));
        let (pill, color, detail, ready) =
            simulator_env_row_status(Some(&with_xsim), false, &tokens);
        assert_eq!(pill, "Ready");
        assert_eq!(color, tokens.ok);
        assert!(ready, "ready row renders Open Simulators");
        assert_eq!(detail, "1 prepared runtime ready");

        with_xsim
            .prepared_runtimes
            .push(prepared_runtime("ios-18.4"));
        let (_, _, two_detail, _) = simulator_env_row_status(Some(&with_xsim), false, &tokens);
        assert_eq!(two_detail, "2 prepared runtimes ready");
        prepared
            .prepared_runtimes
            .push(prepared_runtime("ios-18.4"));
        let (_, _, saved_two, _) = simulator_env_row_status(Some(&prepared), false, &tokens);
        assert_eq!(saved_two, "2 saved runtimes");

        let empty_xsim = base_snapshot(
            vec![entry(
                "xsim",
                Some("0.2.0"),
                None,
                vec!["0.2.0"],
                None,
                false,
            )],
            vec![],
        );
        let (empty_pill, _, _, empty_ready) =
            simulator_env_row_status(Some(&empty_xsim), false, &tokens);
        assert_eq!(empty_pill, "Optional", "xsim without runtimes is not ready");
        assert!(!empty_ready);
        assert_eq!(plural_word(0, "update", "updates"), "updates");
    }

    #[test]
    fn runtime_update_is_offered_only_for_an_installed_simulator_with_outdated_runtimes() {
        let tokens = CupertinoTokens::dark(crate::theme::cupertino::AccentColor::Blue);
        let xsim = entry("xsim", Some("0.2.0"), None, vec!["0.2.0"], None, false);
        let mut snap = base_snapshot(vec![xsim], vec![]);
        assert!(!needs_runtime_refresh(Some(&snap), 1), "nothing prepared");
        snap.prepared_runtimes.push(prepared_runtime("ios-26.5"));
        assert!(needs_runtime_refresh(Some(&snap), 1));
        assert!(!needs_runtime_refresh(Some(&snap), 0));
        assert!(!needs_runtime_refresh(None, 1));
        let mut without_xsim = base_snapshot(vec![], vec![]);
        without_xsim
            .prepared_runtimes
            .push(prepared_runtime("ios-26.5"));
        assert!(!needs_runtime_refresh(Some(&without_xsim), 1));

        assert!(runtime_refresh_row_status(Some(&snap), 0, false, &tokens).is_none());
        let (pill, color, detail, ready) =
            runtime_refresh_row_status(Some(&snap), 1, false, &tokens).unwrap();
        assert_eq!(pill, "Update Needed");
        assert_eq!(color, tokens.warn);
        assert!(!ready);
        assert!(detail.starts_with("1 runtime was made"), "{detail}");
        assert!(runtime_refresh_detail(2, false).starts_with("2 runtimes were made"));
        let (busy, ..) = runtime_refresh_row_status(Some(&snap), 1, true, &tokens).unwrap();
        assert_eq!(busy, "Updating…");

        // The update locks other installs, but the page does not claim that a tool is being installed.
        let op = ActiveComponentOp {
            component: String::from("xsim"),
            kind: ComponentOpKind::RefreshRuntimes,
        };
        assert_eq!(active_hero_install(false, Some(&op)), None);
        assert!(component_action_locked(
            Some(&op),
            false,
            &TaskStatus::Idle,
            None
        ));
    }

    #[test]
    fn macos_simulator_row_uses_native_coresimulator_inventory() {
        let tokens = CupertinoTokens::dark(crate::theme::cupertino::AccentColor::Blue);
        let mut snap = base_snapshot(vec![], vec![]);
        snap.prepared_runtimes.push(prepared_runtime("ios-26.5"));
        assert_eq!(
            simulator_env_row_status(Some(&snap), true, &tokens).0,
            "Optional"
        );

        snap.native_sim_runtimes_error = Some(String::from("sim.runtimes failed"));
        let (err_pill, _, err_detail, err_ready) =
            simulator_env_row_status(Some(&snap), true, &tokens);
        assert_eq!(err_pill, "Unavailable");
        assert!(err_detail.contains("macOS Simulator runtimes"));
        assert!(!err_ready);

        snap.native_sim_runtimes_error = None;
        snap.apple_artifacts.push(AppleArtifactRecord {
            sha256: "a".repeat(64),
            kind: AppleArtifactKind::SimulatorRuntimeDmg,
            original_filename: String::from("iOS_26.5_Simulator_Runtime.dmg"),
            version: Some(String::from("26.5")),
            bytes: 1024,
            imported_at_unix: 0,
            references: vec![],
        });
        assert_eq!(
            simulator_env_row_status(Some(&snap), true, &tokens).0,
            "Downloaded"
        );

        snap.native_sim_runtimes
            .push(crate::daemon::SimRuntimeSummary {
                identifier: String::from("com.apple.CoreSimulator.SimRuntime.tvOS-26-0"),
                name: String::from("tvOS 26.0"),
                version: String::from("26.0"),
                build_version: None,
                platform: Some(String::from("tvOS")),
                supported_device_types: vec![],
                available: true,
            });
        snap.native_sim_runtimes
            .push(crate::daemon::SimRuntimeSummary {
                identifier: String::from("com.apple.CoreSimulator.SimRuntime.iOS-26-5"),
                name: String::from("iOS 26.5"),
                version: String::from("26.5"),
                build_version: None,
                platform: Some(String::from("iOS")),
                supported_device_types: vec![],
                available: false,
            });
        assert_eq!(
            simulator_env_row_status(Some(&snap), true, &tokens).0,
            "Downloaded"
        );

        snap.native_sim_runtimes
            .push(crate::daemon::SimRuntimeSummary {
                identifier: String::from("com.apple.CoreSimulator.SimRuntime.iOS-27-0"),
                name: String::from("iOS 27.0"),
                version: String::from("27.0"),
                build_version: None,
                platform: Some(String::from("iOS")),
                supported_device_types: vec![],
                available: true,
            });
        let (mac_pill, _, mac_detail, mac_ready) =
            simulator_env_row_status(Some(&snap), true, &tokens);
        assert_eq!(mac_pill, "Ready");
        assert!(mac_ready);
        assert_eq!(mac_detail, "1 iOS Simulator runtime ready");
    }

    #[test]
    fn component_action_lock_allows_apple_downloads_and_failed_sdk_recovers() {
        let download_running = TaskStatus::Running {
            label: String::from("Downloading Xcode…"),
        };
        assert!(!component_action_locked(
            None,
            false,
            &download_running,
            Some(ActiveAppleDownloadKind::Xcode),
        ));
        assert!(component_action_locked(
            None,
            false,
            &download_running,
            None
        ));
        let configure_op = ActiveComponentOp {
            component: String::from("xcode"),
            kind: ComponentOpKind::ConfigureSdk,
        };
        assert!(component_action_locked(
            Some(&configure_op),
            false,
            &TaskStatus::Idle,
            Some(ActiveAppleDownloadKind::Xcode),
        ));

        let probe = base_probe(false);
        let downloaded = DaemonConnectionState::Connected(Box::new(base_snapshot(
            vec![
                entry("xtool", Some("1.9"), None, vec!["1.9"], None, false),
                entry("swift", Some("6.1"), None, vec!["6.1"], None, false),
            ],
            vec![xip_artifact(vec![])],
        )));
        assert_eq!(
            resolve_overview_hero_state(&downloaded, &probe, None, 0, false),
            OverviewHeroState::XcodeArchiveSaved
        );
        assert!(!crate::ui::shell_view::should_apply_generation(5, 4));
    }

    #[test]
    fn blocking_doctor_failure_requires_setup_resume_even_when_tools_exist() {
        let probe = base_probe(false);
        let mut snap = base_snapshot(
            vec![
                entry("xtool", Some("1.9"), None, vec!["1.9"], None, false),
                entry("swift", Some("6.1"), None, vec!["6.1"], None, false),
            ],
            vec![xip_artifact(vec!["xtool-sdk-16.3"])],
        );
        snap.doctor.ok = false;
        let conn = DaemonConnectionState::Connected(Box::new(snap.clone()));
        assert_eq!(
            resolve_overview_hero_state(&conn, &probe, None, 0, false),
            OverviewHeroState::SetupNeeded {
                needs_privileged: true
            }
        );

        let tokens = CupertinoTokens::dark(crate::theme::cupertino::AccentColor::Blue);
        let (pill, _, detail) = build_tools_row_status(Some(&snap), &probe, false, &tokens);
        assert_eq!(pill, "Action needed");
        assert!(detail.contains("blocking issue"));
    }

    #[test]
    fn component_pin_versions_detail_and_bounded_log_behave_deterministically() {
        let bare = entry("swift", None, None, vec![], None, false);
        assert_eq!(component_versions_detail(&bare), None);

        let unpinned = entry(
            "xtool",
            Some("1.9.1"),
            Some("1.8.0"),
            vec!["1.9.1"],
            None,
            true,
        );
        assert_eq!(
            component_pin_action(&unpinned),
            Some(("Pin", Some(String::from("1.9.1"))))
        );
        assert_eq!(
            component_versions_detail(&unpinned).as_deref(),
            Some("Installed: 1.9.1 · Rollback target: 1.8.0")
        );

        let pinned = entry("xtool", Some("1.9.1"), None, vec![], Some("1.9.1"), false);
        assert_eq!(component_pin_action(&pinned), Some(("Unpin", None)));

        let mut log = Vec::new();
        let batch: Vec<String> = (0..100).map(|i| format!("line-{i}")).collect();
        append_bounded_component_logs(&mut log, batch);
        assert_eq!(log.len(), COMPONENT_LOG_LINES_MAX);
        assert_eq!(log.first().map(String::as_str), Some("line-20"));
        assert_eq!(log.last().map(String::as_str), Some("line-99"));
    }

    #[test]
    fn inventory_errors_surface_unavailable_states_on_linux_overview() {
        let probe = base_probe(false);
        let tokens = CupertinoTokens::dark(crate::theme::cupertino::AccentColor::Blue);

        let mut rt_err_snap = base_snapshot(
            vec![
                entry("xtool", Some("1.9"), None, vec!["1.9"], None, false),
                entry("swift", Some("6.1"), None, vec!["6.1"], None, false),
            ],
            vec![],
        );
        rt_err_snap.prepared_runtimes_error = Some(String::from("runtimes.list failed"));
        let (pill, _, detail, ready) = simulator_env_row_status(Some(&rt_err_snap), false, &tokens);
        assert_eq!(pill, "Unavailable");
        assert!(detail.contains("prepared simulator runtimes"));
        assert!(!ready);

        rt_err_snap.apple_artifacts_error = Some(String::from("apple.list failed"));
        assert_eq!(
            AppShellWindow::xcode_env_row_status(Some(&rt_err_snap), false, false, &tokens).0,
            "Unavailable"
        );
        assert_eq!(
            AppShellWindow::xcode_env_row_status(Some(&rt_err_snap), false, true, &tokens).0,
            "Configuring…"
        );
        let hero = resolve_overview_hero_state(
            &DaemonConnectionState::Connected(Box::new(rt_err_snap)),
            &probe,
            None,
            0,
            false,
        );
        assert_eq!(hero, OverviewHeroState::InventoryUnavailable);
    }
}
