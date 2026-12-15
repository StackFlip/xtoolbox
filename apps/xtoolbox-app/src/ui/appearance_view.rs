//! Cupertino **Settings / Appearance** page: System/Light/Dark appearance
//! switcher, the accent row (`Auto` system accent, the 8 macOS swatches, and a
//! custom color picker), toast preview, and live typography/environment
//! inspection.

use gpui_kit::assets::IconName;
use gpui_kit::component::color_picker::ColorPicker;
use gpui_kit::component::{Icon, Sizable as _};
use gpui_kit::{Anchor, Div, SharedString, Window, div, prelude::*, px};

use crate::theme::cupertino::{
    AccentColor, AccentPreference, AppearancePreference, CupertinoTokens, appearance_label,
};
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, accent_auto_pill,
    accent_custom_ring, accent_swatch_button, cupertino_button, cupertino_card,
    cupertino_segment_button, cupertino_segmented_bar, cupertino_settings_group,
    cupertino_settings_row, metadata_row, mono_metadata_row, section_heading,
};
use crate::ui::cupertino_toast::ToastKind;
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
        let auto_active = self.prefs.accent == AccentPreference::System;
        let custom_active = matches!(self.prefs.accent, AccentPreference::Custom(_));
        let mut controls = div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_end()
            .gap(px(7.))
            .max_w(px(330.))
            .child(
                accent_auto_pill(
                    "accent-auto",
                    self.system_accent.palette.accent,
                    auto_active,
                    tokens,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.set_accent(AccentPreference::System, window, cx);
                })),
            );
        for accent in AccentColor::ALL {
            let active = self.prefs.accent == AccentPreference::Preset(accent);
            controls = controls.child(
                accent_swatch_button(
                    SharedString::from(format!("accent-{}", accent.label())),
                    accent,
                    active,
                    Icon::new(IconName::Check),
                    tokens,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.set_accent(AccentPreference::Preset(accent), window, cx);
                })),
            );
        }
        let featured = AccentColor::ALL
            .into_iter()
            .map(|accent| accent.palette().accent)
            .collect();
        let picker = ColorPicker::new(&self.accent_picker_state)
            .featured_colors(featured)
            .small()
            .accessibility_label("Custom accent color")
            .anchor(Anchor::TopRight)
            .into_any_element();
        controls = controls.child(accent_custom_ring(picker, custom_active, tokens));

        let desc = self.prefs.accent.describe(&self.system_accent);
        cupertino_settings_row(
            "Accent color",
            &desc,
            controls.into_any_element(),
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
        .on_click(cx.listener(|this, _, _, cx| {
            let accent = this.prefs.accent.describe(&this.system_accent);
            this.push_toast(
                ToastKind::Success,
                "Appearance",
                format!("Cupertino theme updated ({accent})."),
                cx,
            );
        }))
        .into_any_element();

        cupertino_settings_row(
            "In-app notifications",
            "Preview the floating toast banner with the current light/dark and accent tokens",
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
