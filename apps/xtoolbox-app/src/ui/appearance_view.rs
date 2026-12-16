//! Cupertino **Settings / Appearance** page: the System/Light/Dark appearance
//! switcher and the accent row (`Auto` system accent, the 8 preset swatches, and
//! a custom color picker).

use gpui_kit::assets::IconName;
use gpui_kit::component::color_picker::ColorPicker;
use gpui_kit::component::{Icon, Sizable as _};
use gpui_kit::{Anchor, Div, SharedString, Window, WindowAppearance, div, prelude::*, px};

use crate::theme::cupertino::{
    AccentColor, AccentPreference, AppearancePreference, CupertinoTokens, appearance_label,
};
use crate::ui::cupertino_controls::{
    accent_auto_pill, accent_custom_ring, accent_swatch_button, cupertino_segment_button,
    cupertino_segmented_bar, cupertino_settings_group, cupertino_settings_row, section_heading,
};
use crate::ui::shell_view::AppShellWindow;

/// Describes the selected appearance beneath the `Appearance` setting.
///
/// `effective` is the appearance the window is using right now; it is only named for
/// [`AppearancePreference::System`], where it is not already implied by the selection.
fn appearance_description(pref: AppearancePreference, effective: WindowAppearance) -> String {
    match pref {
        AppearancePreference::System => format!(
            "Matches your system settings ({})",
            appearance_label(effective)
        ),
        AppearancePreference::Light => String::from("Always use Light appearance"),
        AppearancePreference::Dark => String::from("Always use Dark appearance"),
    }
}

impl AppShellWindow {
    /// Renders the Settings / Appearance page: one `Theme` group holding the
    /// `Appearance` and `Accent color` rows.
    pub(super) fn render_appearance_page(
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
                    .child(self.render_accent_row(tokens, cx)),
            )
    }

    fn render_appearance_row(
        &self,
        window: &Window,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let desc = appearance_description(self.prefs.appearance, self.effective_appearance(window));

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
                // Re-selecting the active segment is a no-op: nothing to save or redraw.
                .when(!active, |this| {
                    this.on_click(cx.listener(move |shell, _, window, cx| {
                        shell.set_appearance(pref, window, cx);
                    }))
                }),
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
                .when(!auto_active, |this| {
                    this.on_click(cx.listener(|shell, _, window, cx| {
                        shell.set_accent(AccentPreference::System, window, cx);
                    }))
                }),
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
                .when(!active, |this| {
                    this.on_click(cx.listener(move |shell, _, window, cx| {
                        shell.set_accent(AccentPreference::Preset(accent), window, cx);
                    }))
                }),
            );
        }
        let featured = AccentColor::ALL
            .into_iter()
            .map(|accent| accent.palette().accent)
            .collect();
        // The picker reports its own changes; re-picking the active custom color is ignored
        // by `apply_accent`, so no click handler is needed on the ring.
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
            false,
            tokens,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appearance_description_names_the_effective_mode_only_when_following_the_system() {
        assert_eq!(
            appearance_description(AppearancePreference::System, WindowAppearance::Dark),
            "Matches your system settings (Dark)"
        );
        assert_eq!(
            appearance_description(AppearancePreference::System, WindowAppearance::VibrantLight),
            "Matches your system settings (Light)"
        );
        // A forced mode describes itself and ignores what the system is doing.
        for effective in [WindowAppearance::Light, WindowAppearance::Dark] {
            assert_eq!(
                appearance_description(AppearancePreference::Light, effective),
                "Always use Light appearance"
            );
            assert_eq!(
                appearance_description(AppearancePreference::Dark, effective),
                "Always use Dark appearance"
            );
        }
    }

    #[test]
    fn appearance_description_is_os_neutral_for_every_choice() {
        for pref in AppearancePreference::ALL {
            for effective in [WindowAppearance::Light, WindowAppearance::Dark] {
                let text = appearance_description(pref, effective);
                for banned in ["macOS", "palette", "following OS", "manual override"] {
                    assert!(!text.contains(banned), "'{text}' contains '{banned}'");
                }
            }
        }
    }
}
