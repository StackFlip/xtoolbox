//! Dismissible `Resume Setup` banner shown on workspace and tool pages
//! while core toolchains (`xtool` / Swift) remain unconfigured or host
//! diagnostics report a blocking failure.

use gpui_kit::{Div, FontWeight, div, prelude::*, px};

use crate::setup_flow::has_doctor_failure;
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, cupertino_button,
    cupertino_tinted_button,
};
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
            .text_color(tokens.accent_text);
        let (title, detail) = resume_banner_copy(has_doctor_failure(
            self.daemon_snapshot(),
            &self.setup_ui.host_probe,
        ));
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
                    .child(title),
            )
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(tokens.label_secondary)
                    .child(detail),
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

/// Returns the banner title and detail; a blocking diagnostics failure never blames only `xtool` / Swift.
#[must_use]
pub(crate) const fn resume_banner_copy(doctor_failure: bool) -> (&'static str, &'static str) {
    if doctor_failure {
        (
            "iOS development environment needs attention",
            "Host diagnostics found an issue or missing build tools. Open Setup to review.",
        )
    } else {
        (
            "iOS Build Tools need setup",
            "Install xtool, Swift, and host dependencies in Setup to build iOS apps.",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_banner_copy_reflects_blocking_diagnostics_without_blaming_toolchains() {
        let (fail_title, fail_detail) = resume_banner_copy(true);
        assert_eq!(fail_title, "iOS development environment needs attention");
        assert_eq!(
            fail_detail,
            "Host diagnostics found an issue or missing build tools. Open Setup to review."
        );
        assert!(!fail_detail.contains("xtool"));
        assert!(!fail_detail.contains("Swift"));

        let (title, detail) = resume_banner_copy(false);
        assert_eq!(title, "iOS Build Tools need setup");
        assert!(detail.contains("xtool"));
    }
}
