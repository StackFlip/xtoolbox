//! Welcome & Setup landing page plus read-only Milestone 1 workspace overview
//! pages backed by live `xtoolbox serve` RPC snapshots when connected.

use gpui_kit::{Div, FontWeight, div, prelude::*, px};

use crate::daemon::DaemonConnectionState;
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, cupertino_button,
    cupertino_card, cupertino_pill, metadata_row, mono_metadata_row, section_heading,
};
use crate::ui::nav::NavSection;
use crate::ui::shell_view::AppShellWindow;

impl AppShellWindow {
    /// Renders the Welcome & Setup landing screen.
    pub(super) fn render_setup_welcome_page(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(self.render_welcome_hero(tokens, cx))
            .child(self.render_welcome_paths_card(tokens))
    }

    fn render_welcome_hero(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let (status_label, status_color, detail) = match &self.daemon_state {
            DaemonConnectionState::Connecting => (
                "Connecting",
                tokens.accent,
                String::from("Probing 0600 STATE/rpc.sock..."),
            ),
            DaemonConnectionState::Connected(snap) => (
                "Connected",
                tokens.ok,
                format!(
                    "xtoolbox {} · {} doctor check(s), {} component(s), {} runtime(s)",
                    snap.status.version,
                    snap.doctor.checks.len(),
                    snap.components.components.len(),
                    snap.prepared_runtimes.len()
                ),
            ),
            DaemonConnectionState::Offline(err) => (
                "Offline",
                tokens.warn,
                format!("Daemon offline ({err}). Local Settings & Shims remain active."),
            ),
        };

        div()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .rounded(px(10.))
            .bg(tokens.panel)
            .border_1()
            .border_color(tokens.separator)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                self.icons
                                    .icon(AppIcon::Setup, true)
                                    .size(px(18.))
                                    .text_color(tokens.accent),
                            )
                            .child(
                                div()
                                    .text_size(px(15.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(tokens.label)
                                    .child("Welcome to xtoolbox"),
                            ),
                    )
                    .child(cupertino_pill(status_label, status_color, tokens)),
            )
            .child(
                div()
                    .text_size(px(13.))
                    .text_color(tokens.label_secondary)
                    .child(detail),
            )
            .child(self.render_welcome_actions(tokens, cx))
    }

    fn render_welcome_actions(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let connecting = matches!(self.daemon_state, DaemonConnectionState::Connecting);
        div()
            .flex()
            .items_center()
            .gap_2()
            .flex_wrap()
            .child(
                cupertino_button(
                    "welcome-refresh-daemon",
                    CupertinoButtonLabel::Text(if connecting {
                        "Connecting..."
                    } else {
                        "Reconnect Daemon"
                    }),
                    CupertinoButtonVariant::Filled,
                    CupertinoButtonSize::Large,
                    connecting,
                    tokens,
                )
                .when(!connecting, |btn| {
                    btn.on_click(cx.listener(|this, _, _, cx| {
                        this.trigger_daemon_connect(true, cx);
                    }))
                }),
            )
            .child(
                cupertino_button(
                    "welcome-goto-about",
                    CupertinoButtonLabel::Text("CLI & Shims"),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    false,
                    tokens,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.select_section(NavSection::About, cx);
                })),
            )
            .child(
                cupertino_button(
                    "welcome-goto-appearance",
                    CupertinoButtonLabel::Text("Appearance"),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    false,
                    tokens,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.select_section(NavSection::Appearance, cx);
                })),
            )
    }

    fn render_welcome_paths_card(&self, tokens: &CupertinoTokens) -> Div {
        let isolation = if let Some(root) = &self.launch.sandbox_root {
            format!("Isolated Sandbox ({})", root.display())
        } else {
            String::from("Standard XDG / XTOOLBOX_HOME")
        };
        let mono = &self.typography.mono_family;

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Environment Summary", tokens))
            .child(
                cupertino_card("Resolved Roots & Milestones", tokens)
                    .child(metadata_row("Mode", isolation, true, tokens))
                    .child(metadata_row(
                        "Update Track",
                        self.shims.channel.as_str(),
                        true,
                        tokens,
                    ))
                    .child(mono_metadata_row(
                        "CONFIG Root",
                        self.launch.paths.config_dir().display().to_string(),
                        mono.clone(),
                        true,
                        tokens,
                    ))
                    .child(metadata_row(
                        "Interactive Setup Wizard",
                        "Scheduled for Milestone 2 (doctor, shell PATH, offline compat)",
                        false,
                        tokens,
                    )),
            )
    }

    /// Renders Milestone 1 live summary cards for upcoming workspace sections.
    pub(super) fn render_workspace_overview_page(
        &self,
        section: NavSection,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let (milestone, summary) = section_milestone_summary(section);
        let live_card = match &self.daemon_state {
            DaemonConnectionState::Connected(snap) => {
                Self::render_connected_section_card(section, snap, tokens)
            }
            DaemonConnectionState::Connecting => cupertino_card("Daemon Telemetry", tokens).child(
                metadata_row("Status", "Connecting over STATE/rpc.sock...", false, tokens),
            ),
            DaemonConnectionState::Offline(err) => cupertino_card("Daemon Offline", tokens)
                .child(metadata_row("RPC Socket", err.clone(), false, tokens)),
        };

        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(
                cupertino_card(section.label(), tokens)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .text_color(tokens.label_secondary)
                                    .child(summary),
                            )
                            .child(cupertino_pill(milestone, tokens.accent, tokens)),
                    )
                    .child(
                        cupertino_button(
                            "overview-refresh",
                            CupertinoButtonLabel::Text("Refresh Status"),
                            CupertinoButtonVariant::Bordered,
                            CupertinoButtonSize::Medium,
                            false,
                            tokens,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.trigger_daemon_connect(true, cx);
                        })),
                    ),
            )
            .child(live_card)
    }

    fn render_connected_section_card(
        section: NavSection,
        snap: &crate::daemon::DaemonShellSnapshot,
        tokens: &CupertinoTokens,
    ) -> Div {
        let mut card = cupertino_card("Live Daemon Data", tokens);
        match section {
            NavSection::Components => {
                let total = snap.components.components.len();
                for (idx, item) in snap.components.components.iter().enumerate() {
                    let val = item.active.as_deref().unwrap_or("Not installed");
                    card = card.child(metadata_row(
                        &item.component,
                        val.to_owned(),
                        idx + 1 < total,
                        tokens,
                    ));
                }
            }
            NavSection::Simulators => {
                card = card
                    .child(metadata_row(
                        "Prepared iOS Runtimes",
                        snap.prepared_runtimes.len().to_string(),
                        true,
                        tokens,
                    ))
                    .child(metadata_row(
                        "Container Engine",
                        snap.status
                            .container_engine
                            .as_deref()
                            .unwrap_or("Unconfigured"),
                        false,
                        tokens,
                    ));
            }
            NavSection::AppleStore => {
                card = card.child(metadata_row(
                    "Stored Apple Artifacts",
                    snap.apple_artifacts.len().to_string(),
                    false,
                    tokens,
                ));
            }
            NavSection::UploadSign
            | NavSection::ToolsMcp
            | NavSection::Setup
            | NavSection::Appearance
            | NavSection::About => {
                card = card
                    .child(metadata_row(
                        "Daemon CLI Version",
                        snap.status.version.clone(),
                        true,
                        tokens,
                    ))
                    .child(metadata_row(
                        "Doctor Checks",
                        snap.doctor.checks.len().to_string(),
                        false,
                        tokens,
                    ));
            }
        }
        card
    }
}

const fn section_milestone_summary(section: NavSection) -> (&'static str, &'static str) {
    match section {
        NavSection::Components => (
            "Milestone 5",
            "Version installs, pinning, and offline rollback views arrive in Milestone 5.",
        ),
        NavSection::Simulators => (
            "Milestone 6",
            "Simulator lifecycle, viewer launch, and standby pool arrive in Milestone 6.",
        ),
        NavSection::AppleStore => (
            "Milestone 4 / 7",
            "Apple IDMSA downloads, Xcode.xip import, and runtime staging unlock in M4 & M7.",
        ),
        NavSection::UploadSign => (
            "Milestone 8",
            "Native App Store Connect upload & codesign verification arrive in Milestone 8.",
        ),
        NavSection::ToolsMcp => (
            "Milestone 8",
            "MCP client setup, Browser Hub toggle, and .ips symbolication arrive in Milestone 8.",
        ),
        NavSection::Setup | NavSection::Appearance | NavSection::About => {
            ("Milestone 1", "Active shell section.")
        }
    }
}
