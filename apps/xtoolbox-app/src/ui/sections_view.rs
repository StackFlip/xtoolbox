//! Read-only workspace overview pages backed by live `xtoolbox serve` RPC
//! snapshots when connected, plus the dismissible `Resume Setup` banner.

use gpui_kit::{Div, FontWeight, div, prelude::*, px};

use crate::daemon::DaemonConnectionState;
use crate::setup_flow::should_show_resume_setup_banner;
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, cupertino_button,
    cupertino_card, cupertino_pill, cupertino_tinted_button, metadata_row,
};
use crate::ui::nav::NavSection;
use crate::ui::shell_view::AppShellWindow;

impl AppShellWindow {
    pub(super) fn render_resume_setup_banner(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let mut bg = tokens.accent;
        bg.a = 0.08;
        let mut border = tokens.accent;
        border.a = 0.24;
        let badge_icon = self
            .icons
            .icon(AppIcon::Setup, true)
            .size(px(18.))
            .text_color(tokens.accent);
        let text_col = div()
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
                    .child("Core toolchains need setup"),
            )
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(tokens.label_secondary)
                    .child(
                        "xtool or Swift is not installed yet. Open Setup to finish installation.",
                    ),
            );

        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(12.))
            .rounded(px(10.))
            .bg(bg)
            .border_1()
            .border_color(border)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .min_w_0()
                    .flex_1()
                    .child(div().flex_none().child(badge_icon))
                    .child(text_col),
            )
            .child(render_resume_banner_actions(tokens, cx))
    }

    /// Renders Milestone 1 live summary cards for upcoming workspace sections.
    pub(super) fn render_workspace_overview_page(
        &self,
        section: NavSection,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let show_resume = matches!(section, NavSection::Simulators | NavSection::UploadSign)
            && should_show_resume_setup_banner(
                self.daemon_snapshot(),
                self.setup_ui.banner_dismissed,
            );
        let (milestone, summary) = section_milestone_summary(section);
        let live_card = match &self.daemon_state {
            DaemonConnectionState::Connected(snap) => {
                Self::render_connected_section_card(section, snap, tokens)
            }
            DaemonConnectionState::Connecting => cupertino_card("Service Status", tokens).child(
                metadata_row("Status", "Connecting to background service…", false, tokens),
            ),
            DaemonConnectionState::Offline(err) => cupertino_card(
                "Background Service Unavailable",
                tokens,
            )
            .child(metadata_row("Status", err.clone(), false, tokens)),
        };

        div()
            .flex()
            .flex_col()
            .gap_5()
            .when(show_resume, |this| {
                this.child(self.render_resume_setup_banner(tokens, cx))
            })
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
                                    .min_w_0()
                                    .flex_1()
                                    .text_size(px(13.))
                                    .text_color(tokens.label_secondary)
                                    .child(summary),
                            )
                            .child(cupertino_pill(milestone, tokens.accent, tokens)),
                    )
                    .child(
                        // Row wrapper keeps the button at its natural width.
                        div().flex().child(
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
                    ),
            )
            .child(live_card)
    }

    fn render_connected_section_card(
        section: NavSection,
        snap: &crate::daemon::DaemonShellSnapshot,
        tokens: &CupertinoTokens,
    ) -> Div {
        let mut card = cupertino_card("Summary", tokens);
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
            "Overview",
            "Environment readiness, core build tools, and updates.",
        ),
        NavSection::Simulators => (
            "Coming Soon",
            "Create, boot, inspect, and manage iOS Simulator devices from here.",
        ),
        NavSection::AppleStore => (
            "Xcode & Runtimes",
            "Apple Account downloads, local Xcode import, and iOS runtime archives.",
        ),
        NavSection::UploadSign => (
            "Coming Soon",
            "App Store Connect uploads and local distribution signing arrive here.",
        ),
        NavSection::ToolsMcp => (
            "Coming Soon",
            "AI client configuration, browser dashboard, and crash log symbolication.",
        ),
        NavSection::Appearance | NavSection::About => ("Active", "Settings section."),
    }
}

fn render_resume_banner_actions(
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
                "components-banner-dismiss",
                CupertinoButtonLabel::Text("Dismiss"),
                CupertinoButtonVariant::Borderless,
                CupertinoButtonSize::Medium,
                false,
                tokens,
            )
            .text_color(tokens.label_secondary)
            .on_click(cx.listener(|this, _, _, cx| {
                this.setup_ui.banner_dismissed = true;
                cx.notify();
            })),
        )
        .child(
            cupertino_tinted_button(
                "components-banner-resume",
                "Resume Setup",
                tokens.accent,
                false,
                tokens,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.open_setup_stepper(false, cx);
            })),
        )
}
