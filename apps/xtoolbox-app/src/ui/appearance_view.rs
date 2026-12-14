//! Cupertino **Settings / Appearance** page: System/Light/Dark appearance
//! switcher, the 8 macOS system accent swatches, notification preview, and live
//! typography/environment inspection.

use gpui_kit::assets::IconName;
use gpui_kit::component::{Icon, WindowExt as _, notification::Notification};
use gpui_kit::{Div, SharedString, Window, div, prelude::*};

use crate::theme::cupertino::{
    AccentColor, AppearancePreference, CupertinoTokens, appearance_label,
};
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, accent_swatch_button,
    cupertino_button, cupertino_card, cupertino_segment_button, cupertino_segmented_bar,
    cupertino_settings_group, cupertino_settings_row, metadata_row, mono_metadata_row,
    section_heading,
};
use crate::ui::shell_view::AppShellWindow;

impl AppShellWindow {
    /// Renders the Settings / Appearance page.
    pub(super) fn render_appearance_page(
        &self,
        window: &Window,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(self.render_theme_section(window, tokens, cx))
            .child(self.render_typography_card(tokens))
    }

    fn render_theme_section(
        &self,
        window: &Window,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Theme", tokens))
            .child(
                cupertino_settings_group(tokens)
                    .child(self.render_appearance_row(window, tokens, cx))
                    .child(self.render_accent_row(tokens, cx))
                    .child(Self::render_toast_preview_row(tokens, cx)),
            )
    }

    fn render_appearance_row(
        &self,
        window: &Window,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let effective = self.effective_appearance(window);
        let desc = format!(
            "Using macOS {} palette ({})",
            appearance_label(effective),
            if matches!(self.prefs.appearance, AppearancePreference::System) {
                "following OS"
            } else {
                "manual override"
            }
        );

        let mut seg = cupertino_segmented_bar(tokens);
        for pref in AppearancePreference::ALL {
            let active = self.prefs.appearance == pref;
            seg = seg.child(
                cupertino_segment_button(
                    SharedString::from(format!("appearance-{}", pref.label())),
                    pref.label(),
                    active,
                    tokens,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.set_appearance(pref, window, cx);
                })),
            );
        }

        cupertino_settings_row("Appearance", &desc, seg.into_any_element(), true, tokens)
    }

    fn render_accent_row(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let mut swatches = div().flex().items_center().gap_2();
        for accent in AccentColor::ALL {
            let active = self.prefs.accent == accent;
            let check = Icon::new(IconName::Check);
            swatches = swatches.child(
                accent_swatch_button(
                    SharedString::from(format!("accent-{}", accent.label())),
                    accent,
                    active,
                    check,
                    tokens,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.set_accent(accent, window, cx);
                })),
            );
        }

        let desc = format!("Active macOS accent: {}", self.prefs.accent.label());
        cupertino_settings_row(
            "Accent color",
            &desc,
            swatches.into_any_element(),
            true,
            tokens,
        )
    }

    fn render_toast_preview_row(tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let preview_btn = cupertino_button(
            "appearance-test-toast",
            CupertinoButtonLabel::Text("Preview Toast"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .on_click(cx.listener(|this, _, window, cx| {
            let accent = this.prefs.accent.label();
            let note =
                Notification::success(format!("Cupertino theme updated with the {accent} accent."))
                    .title("Appearance")
                    .autohide(true);
            window.push_notification(note, cx);
        }))
        .into_any_element();

        cupertino_settings_row(
            "In-app notifications",
            "Verify Root notification overlay with current light/dark & accent tokens",
            preview_btn,
            false,
            tokens,
        )
    }

    fn render_typography_card(&self, tokens: &CupertinoTokens) -> Div {
        let target = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        let mono = &self.typography.mono_family;

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Typography & Environment", tokens))
            .child(
                cupertino_card("Runtime Surface Summary", tokens)
                    .child(metadata_row(
                        "UI Font",
                        self.typography.ui_family.clone(),
                        true,
                        tokens,
                    ))
                    .child(metadata_row(
                        "UI Font Source",
                        self.typography.ui_source.label(),
                        true,
                        tokens,
                    ))
                    .child(metadata_row(
                        "Monospace Font",
                        format!(
                            "{} ({})",
                            self.typography.mono_family, self.typography.mono_source
                        ),
                        true,
                        tokens,
                    ))
                    .child(metadata_row(
                        "Icon Registry",
                        self.icons.source_label(),
                        true,
                        tokens,
                    ))
                    .child(metadata_row(
                        "Window App ID",
                        self.launch.app_id.clone(),
                        true,
                        tokens,
                    ))
                    .child(mono_metadata_row(
                        "Data Directory",
                        self.launch.paths.data_dir().display().to_string(),
                        mono.clone(),
                        true,
                        tokens,
                    ))
                    .child(mono_metadata_row(
                        "Daemon Socket",
                        self.launch.socket_path.display().to_string(),
                        mono.clone(),
                        true,
                        tokens,
                    ))
                    .child(metadata_row("Host Target", target, false, tokens)),
            )
    }
}
