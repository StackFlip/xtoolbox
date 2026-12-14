//! macOS-style Light (`#ECECEC`) and Dark (`#1E1E1E`) color tokens modeled after
//! `AppKit` semantic colors and the 8 macOS system accent palettes, projected onto
//! `gpui-component`'s global [`Theme`].

use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{App, Hsla, SharedString, WindowAppearance, px, rgb};
use serde::{Deserialize, Serialize};

/// User-selected window appearance preference.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppearancePreference {
    /// Automatically follow the host OS light/dark appearance.
    #[default]
    System,
    /// Force macOS Light `#ECECEC` surfaces.
    Light,
    /// Force macOS Dark `#1E1E1E` surfaces.
    Dark,
}

impl AppearancePreference {
    /// All appearance choices in UI display order.
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    /// Human-readable label shown in the Appearance switcher.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }

    /// Resolves the effective [`WindowAppearance`] given the host OS `system` appearance.
    #[must_use]
    pub const fn resolve(self, system: WindowAppearance) -> WindowAppearance {
        match self {
            Self::System => system,
            Self::Light => WindowAppearance::Light,
            Self::Dark => WindowAppearance::Dark,
        }
    }
}

/// The 8 macOS system accent color choices.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccentColor {
    /// `NSColor.systemBlue` (`#0088FF`).
    #[default]
    Blue,
    /// `NSColor.systemPurple` (`#CB30E0`).
    Purple,
    /// `NSColor.systemPink` (`#FF2D55`).
    Pink,
    /// `NSColor.systemRed` (`#FF383C`).
    Red,
    /// `NSColor.systemOrange` (`#FF8D28`).
    Orange,
    /// `NSColor.systemYellow` (`#FFCC00`).
    Yellow,
    /// `NSColor.systemGreen` (`#34C759`).
    Green,
    /// `NSColor.systemGray` (`#8E8E93`).
    Graphite,
}

/// Accent fill, pressed fill, and contrasting label color pair.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AccentPalette {
    /// Primary accent fill.
    pub accent: Hsla,
    /// Pressed-state accent fill.
    pub pressed: Hsla,
    /// Contrasting foreground painted over `accent`.
    pub foreground: Hsla,
}

impl AccentColor {
    /// All 8 macOS accent colors in System Settings order.
    pub const ALL: [Self; 8] = [
        Self::Blue,
        Self::Purple,
        Self::Pink,
        Self::Red,
        Self::Orange,
        Self::Yellow,
        Self::Green,
        Self::Graphite,
    ];

    /// Display name shown in tooltips and settings labels.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Blue => "Blue",
            Self::Purple => "Purple",
            Self::Pink => "Pink",
            Self::Red => "Red",
            Self::Orange => "Orange",
            Self::Yellow => "Yellow",
            Self::Green => "Green",
            Self::Graphite => "Graphite",
        }
    }

    /// Representative `24-bit` RGB hex color for this accent swatch.
    #[must_use]
    pub const fn swatch_hex(self) -> u32 {
        match self {
            Self::Blue => 0x0000_88ff,
            Self::Purple => 0x00cb_30e0,
            Self::Pink => 0x00ff_2d55,
            Self::Red => 0x00ff_383c,
            Self::Orange => 0x00ff_8d28,
            Self::Yellow => 0x00ff_cc00,
            Self::Green => 0x0034_c759,
            Self::Graphite => 0x008e_8e93,
        }
    }

    /// Computes primary, pressed, and contrasting foreground colors for this accent.
    #[must_use]
    pub fn palette(self) -> AccentPalette {
        let (accent_hex, pressed_hex, fg_hex) = match self {
            Self::Blue => (0x0000_88ff, 0x0000_73db, 0x00ff_ffff),
            Self::Purple => (0x00cb_30e0, 0x00b2_24c7, 0x00ff_ffff),
            Self::Pink => (0x00ff_2d55, 0x00e0_2247, 0x00ff_ffff),
            Self::Red => (0x00ff_383c, 0x00e0_2c30, 0x00ff_ffff),
            Self::Orange => (0x00ff_8d28, 0x00e0_781b, 0x00ff_ffff),
            Self::Yellow => (0x00ff_cc00, 0x00e0_b200, 0x001e_1e1e),
            Self::Green => (0x0034_c759, 0x0028_ae4a, 0x00ff_ffff),
            Self::Graphite => (0x008e_8e93, 0x0075_757a, 0x00ff_ffff),
        };
        AccentPalette {
            accent: rgb(accent_hex).into(),
            pressed: rgb(pressed_hex).into(),
            foreground: rgb(fg_hex).into(),
        }
    }
}

/// Semantic Cupertino UI palette tokens for Light and Dark window appearances.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CupertinoTokens {
    /// `--mac-window`: primary content canvas (`#ECECEC` Light / `#1E1E1E` Dark).
    pub window: Hsla,
    /// `--mac-sidebar`: source-list / sidebar background.
    pub sidebar: Hsla,
    /// `--mac-panel`: grouped card and section surface.
    pub panel: Hsla,
    /// `--mac-inset`: recessed input / code surface.
    pub inset: Hsla,
    /// Hairline divider and card border stroke.
    pub separator: Hsla,
    /// `--mac-label`: primary foreground text.
    pub label: Hsla,
    /// `--mac-label-secondary`: muted caption text.
    pub label_secondary: Hsla,
    /// `--mac-label-tertiary`: disabled and placeholder text.
    pub label_tertiary: Hsla,
    /// `--mac-control`: bordered secondary button fill.
    pub control: Hsla,
    /// `--mac-control-pressed`: pressed secondary button fill.
    pub control_pressed: Hsla,
    /// `--mac-control-disabled`: disabled secondary button fill.
    pub control_disabled: Hsla,
    /// `--mac-fill-tertiary`: subtle hover tint for borderless controls.
    pub fill_tertiary: Hsla,
    /// Active macOS accent primary fill.
    pub accent: Hsla,
    /// Pressed accent button fill.
    pub accent_pressed: Hsla,
    /// Contrasting foreground text painted over `accent`.
    pub accent_foreground: Hsla,
    /// Healthy / ready status color.
    pub ok: Hsla,
    /// Caution / attention status color.
    pub warn: Hsla,
    /// Destructive / error status color.
    pub err: Hsla,
}

fn rgba(hex: u32, alpha: f32) -> Hsla {
    let mut color: Hsla = rgb(hex).into();
    color.a = alpha;
    color
}

impl CupertinoTokens {
    /// Neutral macOS Light `#ECECEC` appearance palette paired with `accent`.
    #[must_use]
    pub fn light(accent: AccentColor) -> Self {
        let palette = accent.palette();
        Self {
            window: rgb(0x00ec_ecec).into(),
            sidebar: rgb(0x00e3_e3e3).into(),
            panel: rgb(0x00f7_f7f7).into(),
            inset: rgb(0x00e2_e2e2).into(),
            separator: rgba(0x0000_0000, 0.10),
            label: rgba(0x0000_0000, 0.86),
            label_secondary: rgba(0x0000_0000, 0.52),
            label_tertiary: rgba(0x0000_0000, 0.28),
            control: rgba(0x0000_0000, 0.08),
            control_pressed: rgba(0x0000_0000, 0.16),
            control_disabled: rgba(0x0000_0000, 0.04),
            fill_tertiary: rgba(0x0000_0000, 0.05),
            accent: palette.accent,
            accent_pressed: palette.pressed,
            accent_foreground: palette.foreground,
            ok: rgb(0x0028_a745).into(),
            warn: rgb(0x00d9_7706).into(),
            err: rgb(0x00dc_2626).into(),
        }
    }

    /// Neutral macOS Dark `#1E1E1E` appearance palette paired with `accent`.
    #[must_use]
    pub fn dark(accent: AccentColor) -> Self {
        let palette = accent.palette();
        Self {
            window: rgb(0x001e_1e1e).into(),
            sidebar: rgb(0x0025_2525).into(),
            panel: rgb(0x0028_2828).into(),
            inset: rgb(0x0018_1818).into(),
            separator: rgba(0x00ff_ffff, 0.10),
            label: rgba(0x00ff_ffff, 0.88),
            label_secondary: rgba(0x00ff_ffff, 0.55),
            label_tertiary: rgba(0x00ff_ffff, 0.28),
            control: rgba(0x00ff_ffff, 0.08),
            control_pressed: rgba(0x00ff_ffff, 0.16),
            control_disabled: rgba(0x00ff_ffff, 0.04),
            fill_tertiary: rgba(0x00ff_ffff, 0.05),
            accent: palette.accent,
            accent_pressed: palette.pressed,
            accent_foreground: palette.foreground,
            ok: rgb(0x0034_c759).into(),
            warn: rgb(0x00ff_d60a).into(),
            err: rgb(0x00ff_453a).into(),
        }
    }

    /// Resolves Light or Dark Cupertino tokens from [`WindowAppearance`] and [`AccentColor`].
    #[must_use]
    pub fn for_appearance(appearance: WindowAppearance, accent: AccentColor) -> Self {
        match appearance {
            WindowAppearance::Light | WindowAppearance::VibrantLight => Self::light(accent),
            WindowAppearance::Dark | WindowAppearance::VibrantDark => Self::dark(accent),
        }
    }
}

/// Maps GPUI [`WindowAppearance`] to `gpui-component`'s [`ThemeMode`].
#[must_use]
pub const fn theme_mode_for_appearance(appearance: WindowAppearance) -> ThemeMode {
    match appearance {
        WindowAppearance::Light | WindowAppearance::VibrantLight => ThemeMode::Light,
        WindowAppearance::Dark | WindowAppearance::VibrantDark => ThemeMode::Dark,
    }
}

/// Returns `"Light"` or `"Dark"` for display in status badges.
#[must_use]
pub const fn appearance_label(appearance: WindowAppearance) -> &'static str {
    match appearance {
        WindowAppearance::Light | WindowAppearance::VibrantLight => "Light",
        WindowAppearance::Dark | WindowAppearance::VibrantDark => "Dark",
    }
}

/// Synchronizes `gpui-component`'s global [`Theme`] with the effective window
/// appearance, accent color, UI font, and monospace font.
///
/// Switches `ThemeMode` via [`Theme::change`] *before* applying Cupertino colors in a
/// separate [`Theme::update`], because mode switches reload the preset palette.
pub fn sync_component_theme(
    appearance: WindowAppearance,
    accent: AccentColor,
    ui_font: &SharedString,
    mono_font: &SharedString,
    cx: &mut App,
) {
    let mode = theme_mode_for_appearance(appearance);
    if Theme::global(cx).mode != mode {
        Theme::change(mode, None, cx);
    }
    let tokens = CupertinoTokens::for_appearance(appearance, accent);
    let font_family = ui_font.clone();
    let mono_font_family = mono_font.clone();
    Theme::update(cx, move |theme| {
        apply_tokens_to_theme(theme, &tokens, font_family, mono_font_family);
    });
}

fn apply_tokens_to_theme(
    theme: &mut Theme,
    tokens: &CupertinoTokens,
    font_family: SharedString,
    mono_font_family: SharedString,
) {
    theme.font_family = font_family;
    theme.font_size = px(13.);
    theme.mono_font_family = mono_font_family;
    theme.mono_font_size = px(12.);
    theme.radius = px(6.);
    theme.radius_lg = px(10.);
    theme.focus_ring = true;

    apply_surface_colors(theme, tokens);
    apply_control_colors(theme, tokens);
}

fn apply_surface_colors(theme: &mut Theme, tokens: &CupertinoTokens) {
    theme.colors.background = tokens.window;
    theme.colors.foreground = tokens.label;
    theme.colors.muted = tokens.inset;
    theme.colors.muted_foreground = tokens.label_secondary;
    theme.colors.border = tokens.separator;
    theme.colors.input = tokens.separator;
    theme.colors.caret = tokens.accent;
    theme.colors.ring = tokens.accent;
    theme.colors.selection = tokens.control_pressed;
    theme.colors.popover = tokens.panel;
    theme.colors.popover_foreground = tokens.label;
    theme.colors.group_box = tokens.panel;
    theme.colors.group_box_foreground = tokens.label;
    theme.colors.sidebar = tokens.sidebar;
    theme.colors.sidebar_foreground = tokens.label;
    theme.colors.sidebar_border = tokens.separator;
    theme.colors.sidebar_primary = tokens.accent;
    theme.colors.sidebar_primary_foreground = tokens.accent_foreground;
    theme.colors.sidebar_accent = tokens.control;
    theme.colors.sidebar_accent_foreground = tokens.label;
    theme.colors.title_bar = tokens.sidebar;
    theme.colors.title_bar_border = tokens.separator;
    theme.colors.status_bar = tokens.sidebar;
    theme.colors.status_bar_border = tokens.separator;
}

fn apply_control_colors(theme: &mut Theme, tokens: &CupertinoTokens) {
    theme.colors.accent = tokens.control;
    theme.colors.accent_foreground = tokens.label;
    theme.colors.primary = tokens.accent;
    theme.colors.primary_active = tokens.accent_pressed;
    theme.colors.primary_hover = tokens.accent;
    theme.colors.primary_foreground = tokens.accent_foreground;
    theme.colors.secondary = tokens.control;
    theme.colors.secondary_active = tokens.control_pressed;
    theme.colors.secondary_hover = tokens.fill_tertiary;
    theme.colors.secondary_foreground = tokens.label;
    theme.colors.button = tokens.control;
    theme.colors.button_active = tokens.control_pressed;
    theme.colors.button_hover = tokens.fill_tertiary;
    theme.colors.button_foreground = tokens.label;
    theme.colors.button_primary = tokens.accent;
    theme.colors.button_primary_active = tokens.accent_pressed;
    theme.colors.button_primary_hover = tokens.accent;
    theme.colors.button_primary_foreground = tokens.accent_foreground;
    theme.colors.switch = tokens.control_pressed;
    theme.colors.switch_thumb = rgb(0x00ff_ffff).into();
    theme.colors.success = tokens.ok;
    theme.colors.info = tokens.accent;
    theme.colors.warning = tokens.warn;
    theme.colors.danger = tokens.err;
    theme.colors.link = tokens.accent;
    theme.colors.link_hover = tokens.accent_pressed;
    theme.colors.link_active = tokens.accent_pressed;
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn light_ececec_and_dark_1e1e1e_surfaces_match_macos_palette() {
        let light = CupertinoTokens::light(AccentColor::Blue);
        let dark = CupertinoTokens::dark(AccentColor::Blue);
        assert_eq!(light.window, Hsla::from(rgb(0x00ec_ecec)));
        assert_eq!(dark.window, Hsla::from(rgb(0x001e_1e1e)));
        assert_ne!(light, dark);
        assert_eq!(
            CupertinoTokens::for_appearance(WindowAppearance::VibrantLight, AccentColor::Blue),
            light
        );
        assert_eq!(
            CupertinoTokens::for_appearance(WindowAppearance::VibrantDark, AccentColor::Blue),
            dark
        );
        assert_eq!(
            theme_mode_for_appearance(WindowAppearance::Light),
            ThemeMode::Light
        );
        assert_eq!(
            theme_mode_for_appearance(WindowAppearance::Dark),
            ThemeMode::Dark
        );
    }

    #[test]
    fn all_eight_accents_have_distinct_colors_and_yellow_uses_dark_foreground() {
        let mut seen = HashSet::new();
        for accent in AccentColor::ALL {
            assert!(seen.insert(accent.swatch_hex()));
            let palette = accent.palette();
            assert_eq!(palette.accent, Hsla::from(rgb(accent.swatch_hex())));
            assert_ne!(palette.accent, palette.pressed);
        }
        assert_eq!(seen.len(), 8);
        assert_eq!(
            AccentColor::Yellow.palette().foreground,
            Hsla::from(rgb(0x001e_1e1e))
        );
        assert_eq!(
            AccentColor::Blue.palette().foreground,
            Hsla::from(rgb(0x00ff_ffff))
        );
    }

    #[test]
    fn appearance_preference_resolves_system_and_explicit_modes() {
        assert_eq!(
            AppearancePreference::System.resolve(WindowAppearance::Dark),
            WindowAppearance::Dark
        );
        assert_eq!(
            AppearancePreference::System.resolve(WindowAppearance::Light),
            WindowAppearance::Light
        );
        assert_eq!(
            AppearancePreference::Light.resolve(WindowAppearance::Dark),
            WindowAppearance::Light
        );
        assert_eq!(
            AppearancePreference::Dark.resolve(WindowAppearance::Light),
            WindowAppearance::Dark
        );
    }
}
