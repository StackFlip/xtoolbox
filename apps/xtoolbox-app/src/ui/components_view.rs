//! Cupertino **Workspace / Components** page: live managed toolchain inventory
//! (`xtoolbox`, `xtool`, `swift`, `xsim`, `xdev`), manifest update check, streaming
//! installs and upgrades, `CONFIG/config.toml` version pins, and offline rollback.

use gpui_kit::{Div, FontWeight, Window, div, prelude::*, px};
use xtoolbox_core::TOOLBOX_VERSION;
use xtoolbox_core::manifest::ComponentId;

use crate::daemon::{
    ComponentEntrySummary, DaemonConnectionState, run_component_install_streaming,
};
use crate::setup_flow::{TaskStatus, should_show_resume_setup_banner};
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, cupertino_button,
    cupertino_pill, cupertino_settings_group, mono_code_chip, section_heading, tabular_font,
};
use crate::ui::setup_view::{LOG_POLL_INTERVAL, drain_log_channel};
use crate::ui::shell_view::AppShellWindow;

/// Upper bound on streaming lines kept in the Components install output log card.
pub const COMPONENT_LOG_LINES_MAX: usize = 80;

/// UI presentation metadata for a managed component row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentDisplayMeta {
    /// Human-friendly display name.
    pub title: &'static str,
    /// Short single-line summary.
    pub description: &'static str,
    /// Semantic icon pairing for the component.
    pub icon: AppIcon,
}

impl AppShellWindow {
    /// Renders the interactive **Workspace / Components** page.
    pub(super) fn render_components_page(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let show_resume =
            should_show_resume_setup_banner(self.daemon_snapshot(), self.setup_ui.banner_dismissed);
        div()
            .flex()
            .flex_col()
            .gap_5()
            .when(show_resume, |this| {
                this.child(self.render_resume_setup_banner(tokens, cx))
            })
            .child(self.render_components_toolbar_card(tokens, cx))
            .when(!self.component_install_log.is_empty(), |this| {
                this.child(self.render_component_log_card(tokens, cx))
            })
            .child(self.render_managed_toolchains_section(tokens, cx))
    }

    fn render_components_toolbar_card(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let (track, cli_version) = match &self.daemon_state {
            DaemonConnectionState::Connected(snap) => (
                snap.components.channel.as_str(),
                snap.status.version.as_str(),
            ),
            DaemonConnectionState::Connecting | DaemonConnectionState::Offline(_) => {
                (self.shims.channel.as_str(), TOOLBOX_VERSION)
            }
        };
        let subtitle = self.last_update_summary.as_deref().unwrap_or(
            "Check the signed release manifest for component updates and security pins.",
        );

        cupertino_settings_group(tokens).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .px_4()
                .py(px(12.))
                .child(self.render_toolbar_summary(track, cli_version, subtitle, tokens))
                .child(self.render_toolbar_actions(tokens, cx)),
        )
    }

    fn render_toolbar_summary(
        &self,
        track: &str,
        cli_version: &str,
        subtitle: &str,
        tokens: &CupertinoTokens,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap(px(4.))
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
                            .child("Release Track"),
                    )
                    .child(cupertino_pill(track.to_owned(), tokens.accent, tokens))
                    .child(mono_code_chip(
                        format!("v{cli_version}"),
                        self.typography.mono_family.clone(),
                        tokens,
                    )),
            )
            .child(
                div()
                    .min_w_0()
                    .text_size(px(11.5))
                    .line_height(px(16.))
                    .text_color(tokens.label_secondary)
                    .child(subtitle.to_owned()),
            )
    }

    fn render_toolbar_actions(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let check_busy = self.checking_updates || self.busy_component.is_some();
        let check_label = if self.checking_updates {
            "Checking…"
        } else {
            "Check Updates"
        };
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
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
            )
            .child(
                cupertino_button(
                    "components-refresh",
                    CupertinoButtonLabel::Text("Refresh"),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    self.busy_component.is_some(),
                    tokens,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if this.busy_component.is_none() {
                        this.trigger_daemon_connect(true, cx);
                    }
                })),
            )
    }

    fn render_component_log_card(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let clear_disabled = self.busy_component.is_some();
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
                                        cx.notify();
                                    }
                                },
                            )),
                        ),
                )
                .child(lines_col),
        )
    }

    fn render_managed_toolchains_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let mut group = cupertino_settings_group(tokens);
        match &self.daemon_state {
            DaemonConnectionState::Connecting => {
                group = group.child(render_components_status_row(
                    "Connecting to xtoolbox daemon over STATE/rpc.sock…",
                    None,
                    tokens,
                    cx,
                ));
            }
            DaemonConnectionState::Offline(err) => {
                group = group.child(render_components_status_row(
                    &format!("Daemon offline ({err})"),
                    Some("Reconnect"),
                    tokens,
                    cx,
                ));
            }
            DaemonConnectionState::Connected(snap) if snap.components.components.is_empty() => {
                group = group.child(render_components_status_row(
                    "No managed components reported by daemon.",
                    None,
                    tokens,
                    cx,
                ));
            }
            DaemonConnectionState::Connected(snap) => {
                let total = snap.components.components.len();
                for (idx, entry) in snap.components.components.iter().enumerate() {
                    group = group.child(self.render_component_row(
                        entry,
                        idx,
                        idx + 1 < total,
                        tokens,
                        cx,
                    ));
                }
            }
        }

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Managed Toolchains", tokens))
            .child(group)
    }

    fn render_component_row(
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
        let (status_label, status_color) = match &entry.active {
            Some(ver) => (format!("v{ver}"), tokens.ok),
            None => (String::from("Not installed"), tokens.label_secondary),
        };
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
                        .icon(meta.icon, entry.active.is_some())
                        .size(px(15.))
                        .text_color(if entry.active.is_some() {
                            tokens.accent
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
                    .child(row_caption(
                        component_versions_detail(entry),
                        tokens.label_tertiary,
                    )),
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
        let is_target = self.busy_component.as_deref() == Some(entry.component.as_str());
        let primary_label = component_primary_action_label(entry.active.as_deref(), is_target);
        let primary_variant = if entry.active.is_none() {
            CupertinoButtonVariant::Filled
        } else {
            CupertinoButtonVariant::Bordered
        };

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
                    CupertinoButtonLabel::Text("Rollback"),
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
        row.child(
            cupertino_button(
                format!("component-primary-{idx}"),
                CupertinoButtonLabel::Text(primary_label),
                primary_variant,
                CupertinoButtonSize::Medium,
                locked,
                tokens,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                if !locked && let Some(component_id) = parsed {
                    this.trigger_component_install(component_id, window, cx);
                }
            })),
        )
    }

    const fn is_component_action_locked(&self) -> bool {
        self.busy_component.is_some()
            || self.setup_ui.install_queue.is_active()
            || matches!(self.setup_ui.task_status, TaskStatus::Running { .. })
    }

    pub(super) fn trigger_component_install(
        &mut self,
        component: ComponentId,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.is_component_action_locked() {
            return;
        }
        self.busy_component = Some(component.as_str().to_owned());
        self.component_install_log.clear();

        let (log_tx, log_rx) = std::sync::mpsc::sync_channel::<String>(256);
        Self::start_component_log_drainer(log_rx, cx);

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

    fn start_component_log_drainer(
        rx: std::sync::mpsc::Receiver<String>,
        cx: &mut Context<'_, Self>,
    ) {
        cx.spawn(async move |this, cx| {
            loop {
                let (batch, closed) = drain_log_channel(&rx);
                if !batch.is_empty()
                    && this
                        .update(cx, |shell, cx| {
                            append_bounded_component_logs(&mut shell.component_install_log, batch);
                            cx.notify();
                        })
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
        self.busy_component = Some(component.as_str().to_owned());
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    client
                        .components_pin(component, version.as_deref())
                        .map_err(|err| err.to_string())
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.busy_component = None;
                let meta = component_display_meta(component.as_str());
                match result {
                    Ok(Some(ver)) => {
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
        self.busy_component = Some(component.as_str().to_owned());
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    client
                        .components_rollback(component)
                        .map_err(|err| err.to_string())
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.busy_component = None;
                let meta = component_display_meta(component.as_str());
                match result {
                    Ok(restored) => {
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
        .child(
            div()
                .min_w_0()
                .flex_1()
                .text_size(px(12.))
                .line_height(px(17.))
                .text_color(tokens.label_secondary)
                .child(message.to_owned()),
        );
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

fn row_caption(text: impl Into<gpui_kit::SharedString>, color: gpui_kit::Hsla) -> Div {
    div()
        .min_w_0()
        .text_size(px(11.5))
        .line_height(px(15.5))
        .text_color(color)
        .child(text.into())
}

fn component_display_meta(id: &str) -> ComponentDisplayMeta {
    match id {
        "xtoolbox" => ComponentDisplayMeta {
            title: "xtoolbox",
            description: "Core CLI, 0600 RPC daemon, and content-addressed store",
            icon: AppIcon::About,
        },
        "xtool" => ComponentDisplayMeta {
            title: "xtool",
            description: "Cross-platform Xcode project builder and IPA packager",
            icon: AppIcon::Components,
        },
        "swift" => ComponentDisplayMeta {
            title: "Swift",
            description: "Managed Swift toolchain isolated inside DATA/toolchains",
            icon: AppIcon::ToolsMcp,
        },
        "xsim" => ComponentDisplayMeta {
            title: "xsim",
            description: "Managed simulator component slot from signed release manifest",
            icon: AppIcon::Simulators,
        },
        "xdev" => ComponentDisplayMeta {
            title: "xdev",
            description: "Companion CLI for mobile builds, logs, and dev workflows",
            icon: AppIcon::ShellShims,
        },
        _ => ComponentDisplayMeta {
            title: "Component",
            description: "Managed package defined by the release manifest",
            icon: AppIcon::Components,
        },
    }
}

const fn component_primary_action_label(
    active: Option<&str>,
    is_busy_target: bool,
) -> &'static str {
    match (active.is_some(), is_busy_target) {
        (true, true) => "Updating…",
        (false, true) => "Installing…",
        (true, false) => "Update",
        (false, false) => "Install",
    }
}

fn component_pin_action(entry: &ComponentEntrySummary) -> Option<(&'static str, Option<String>)> {
    if entry.pinned.is_some() {
        Some(("Unpin", None))
    } else {
        entry.active.as_ref().map(|ver| ("Pin", Some(ver.clone())))
    }
}

fn component_versions_detail(entry: &ComponentEntrySummary) -> String {
    let installed = if entry.installed.is_empty() {
        String::from("No installed versions stored locally")
    } else {
        format!("Installed: {}", entry.installed.join(", "))
    };
    match &entry.previous {
        Some(prev) => format!("{installed} · Rollback target: {prev}"),
        None => installed,
    }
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
    use super::*;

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

    #[test]
    fn component_display_meta_covers_all_five_slots_and_unknown_fallback() {
        for id in ["xtoolbox", "xtool", "swift", "xsim", "xdev"] {
            let meta = component_display_meta(id);
            assert_ne!(meta.description, "");
            assert_eq!(meta.title.to_ascii_lowercase(), id);
        }
        assert_eq!(component_display_meta("future").title, "Component");
    }

    #[test]
    fn component_primary_action_and_pin_targets_reflect_state() {
        assert_eq!(component_primary_action_label(None, false), "Install");
        assert_eq!(component_primary_action_label(None, true), "Installing…");
        assert_eq!(component_primary_action_label(Some("1.0"), false), "Update");
        assert_eq!(
            component_primary_action_label(Some("1.0"), true),
            "Updating…"
        );

        let absent = entry("xtool", None, None, vec![], None, false);
        assert_eq!(component_pin_action(&absent), None);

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

        let pinned = entry(
            "xtool",
            Some("1.9.1"),
            None,
            vec!["1.9.1"],
            Some("1.9.1"),
            false,
        );
        assert_eq!(component_pin_action(&pinned), Some(("Unpin", None)));
    }

    #[test]
    fn component_versions_detail_and_bounded_log_behave_deterministically() {
        let bare = entry("swift", None, None, vec![], None, false);
        assert_eq!(
            component_versions_detail(&bare),
            "No installed versions stored locally"
        );

        let rolled = entry(
            "xtool",
            Some("1.9.1"),
            Some("1.8.0"),
            vec!["1.8.0", "1.9.1"],
            None,
            true,
        );
        assert_eq!(
            component_versions_detail(&rolled),
            "Installed: 1.8.0, 1.9.1 · Rollback target: 1.8.0"
        );

        let mut log = Vec::new();
        let batch: Vec<String> = (0..100).map(|i| format!("line-{i}")).collect();
        append_bounded_component_logs(&mut log, batch);
        assert_eq!(log.len(), COMPONENT_LOG_LINES_MAX);
        assert_eq!(log.first().map(String::as_str), Some("line-20"));
        assert_eq!(log.last().map(String::as_str), Some("line-99"));
    }
}
