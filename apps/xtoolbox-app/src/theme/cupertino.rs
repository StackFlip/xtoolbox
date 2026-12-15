//! macOS-style Light Cupertino (`#F5F5F7`) and Dark Sequoia (`#242426`) color
//! tokens modeled after `AppKit` semantic colors and the 8 macOS system accent
//! palettes, projected onto `gpui-component`'s global [`Theme`].

use std::process::{Command, Stdio};

use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{Anchor, App, Hsla, Rgba, SharedString, WindowAppearance, px, rgb};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// User-selected window appearance preference.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppearancePreference {
    /// Automatically follow the host OS light/dark appearance.
    #[default]
    System,
    /// Force macOS Light Cupertino (`#F5F5F7`) surfaces.
    Light,
    /// Force macOS Dark Sequoia (`#242426`) surfaces.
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

    /// Canonical lowercase identifier persisted in `<CONFIG>/desktop.toml`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Purple => "purple",
            Self::Pink => "pink",
            Self::Red => "red",
            Self::Orange => "orange",
            Self::Yellow => "yellow",
            Self::Green => "green",
            Self::Graphite => "graphite",
        }
    }

    /// Parses a preset accent identifier, case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "blue" => Some(Self::Blue),
            "purple" => Some(Self::Purple),
            "pink" => Some(Self::Pink),
            "red" => Some(Self::Red),
            "orange" => Some(Self::Orange),
            "yellow" => Some(Self::Yellow),
            "green" => Some(Self::Green),
            "graphite" | "gray" => Some(Self::Graphite),
            _ => None,
        }
    }
}

impl AccentPalette {
    /// Derives primary, pressed, and readable foreground colors from a `24-bit` RGB hex value.
    #[must_use]
    pub fn from_rgb_hex(hex: u32) -> Self {
        let clean = hex & 0x00ff_ffff;
        let r = ((clean >> 16) & 0xff) as u8;
        let g = ((clean >> 8) & 0xff) as u8;
        let b = (clean & 0xff) as u8;
        let pressed_hex = (u32::from(scale_channel(r, 86)) << 16)
            | (u32::from(scale_channel(g, 86)) << 8)
            | u32::from(scale_channel(b, 86));
        let luma = (0.299 * f64::from(r) + 0.587 * f64::from(g) + 0.114 * f64::from(b)) / 255.0;
        let fg_hex = if luma >= 0.60 {
            0x001e_1e1e
        } else {
            0x00ff_ffff
        };
        Self {
            accent: rgb(clean).into(),
            pressed: rgb(pressed_hex).into(),
            foreground: rgb(fg_hex).into(),
        }
    }
}

fn scale_channel(channel: u8, pct: u16) -> u8 {
    let scaled = (u16::from(channel) * pct) / 100;
    u8::try_from(scaled.min(255)).unwrap_or(channel)
}

/// Validates `[0.0, 1.0]` sRGB channels and packs them into `0x00RR_GGBB`.
#[must_use]
pub fn rgb_floats_to_hex(r: f64, g: f64, b: f64) -> Option<u32> {
    let to_u8 = |val: f64| -> Option<u8> {
        if !val.is_finite() || !(0.0..=1.0).contains(&val) {
            return None;
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "val is verified finite and clamped within 0.0..=1.0 before rounding"
        )]
        let byte = (val * 255.0).round().clamp(0.0, 255.0) as u8;
        Some(byte)
    };
    let r_u8 = to_u8(r)?;
    let g_u8 = to_u8(g)?;
    let b_u8 = to_u8(b)?;
    Some((u32::from(r_u8) << 16) | (u32::from(g_u8) << 8) | u32::from(b_u8))
}

/// Converts a GPUI `Hsla` value to `24-bit` RGB hex (`0x00RR_GGBB`).
#[must_use]
pub fn hsla_to_rgb_hex(color: Hsla) -> u32 {
    let rgba: Rgba = color.into();
    rgb_floats_to_hex(f64::from(rgba.r), f64::from(rgba.g), f64::from(rgba.b))
        .unwrap_or_else(|| AccentColor::Blue.swatch_hex())
}

/// Formats a `24-bit` RGB hex integer as `#RRGGBB`.
#[must_use]
pub fn format_rgb_hex(hex: u32) -> String {
    format!("#{:06X}", hex & 0x00ff_ffff)
}

/// Parses `#RRGGBB` or `RRGGBB` into `24-bit` `0x00RR_GGBB`.
#[must_use]
pub fn parse_rgb_hex(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(hex, 16).ok()
}

/// User-selected accent preference supporting OS detection, preset swatches, or custom hex.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccentPreference {
    /// Follow host OS / desktop portal accent color (falls back to Blue).
    #[default]
    System,
    /// Fixed macOS preset swatch.
    Preset(AccentColor),
    /// User-picked `24-bit` custom RGB color.
    Custom(u32),
}

impl AccentPreference {
    /// Resolves the effective [`AccentPalette`] against the current [`SystemAccent`].
    #[must_use]
    pub fn resolve_palette(self, system: &SystemAccent) -> AccentPalette {
        match self {
            Self::System => system.palette,
            Self::Preset(color) => color.palette(),
            Self::Custom(hex) => AccentPalette::from_rgb_hex(hex),
        }
    }

    /// Resolves the effective `24-bit` RGB hex color against `system`.
    #[must_use]
    pub fn resolve_hex(self, system: &SystemAccent) -> u32 {
        match self {
            Self::System => system.hex,
            Self::Preset(color) => color.swatch_hex(),
            Self::Custom(hex) => hex & 0x00ff_ffff,
        }
    }

    /// Human-readable description displayed in Settings / Appearance and toast previews.
    #[must_use]
    pub fn describe(self, system: &SystemAccent) -> String {
        match self {
            Self::System => format!("Following {} ({})", system.source, system.label),
            Self::Preset(color) => format!("{} preset", color.label()),
            Self::Custom(hex) => format!("Custom {}", format_rgb_hex(hex)),
        }
    }
}

impl Serialize for AccentPreference {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::System => serializer.serialize_str("system"),
            Self::Preset(color) => serializer.serialize_str(color.as_str()),
            Self::Custom(hex) => serializer.serialize_str(&format_rgb_hex(*hex)),
        }
    }
}

impl<'de> Deserialize<'de> for AccentPreference {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("system") {
            return Ok(Self::System);
        }
        if let Some(color) = AccentColor::parse(trimmed) {
            return Ok(Self::Preset(color));
        }
        if let Some(hex) = parse_rgb_hex(trimmed) {
            return Ok(Self::Custom(hex));
        }
        Err(serde::de::Error::custom(format!(
            "unsupported accent preference '{raw}' (expected system, preset name, or #RRGGBB)"
        )))
    }
}

/// Detected OS or desktop-portal system accent color.
#[derive(Debug, Clone, PartialEq)]
pub struct SystemAccent {
    /// Representative `24-bit` RGB hex (`0x00RR_GGBB`).
    pub hex: u32,
    /// Display name or `#RRGGBB` hex label.
    pub label: String,
    /// Human-readable source label (`macOS System Settings`, `Linux Desktop Portal`, `Default`).
    pub source: &'static str,
    /// Derived fill, pressed, and readable foreground colors.
    pub palette: AccentPalette,
}

impl Default for SystemAccent {
    fn default() -> Self {
        Self {
            hex: AccentColor::Blue.swatch_hex(),
            label: String::from(AccentColor::Blue.label()),
            source: "Default",
            palette: AccentColor::Blue.palette(),
        }
    }
}

/// Parses `defaults read -g AppleAccentColor` output into a matching [`AccentColor`].
#[must_use]
pub fn parse_macos_apple_accent_color(raw: &str) -> AccentColor {
    match raw.trim() {
        "-1" => AccentColor::Graphite,
        "0" => AccentColor::Red,
        "1" => AccentColor::Orange,
        "2" => AccentColor::Yellow,
        "3" => AccentColor::Green,
        "5" => AccentColor::Purple,
        "6" => AccentColor::Pink,
        _ => AccentColor::Blue,
    }
}

/// Parses `busctl --user call ... ReadOne ss org.freedesktop.appearance accent-color` output.
#[must_use]
pub fn parse_busctl_accent_color(raw: &str) -> Option<u32> {
    let rest = raw.trim().strip_prefix("v (ddd)")?.trim();
    let mut vals = rest
        .split_whitespace()
        .filter_map(|tok| tok.parse::<f64>().ok());
    let r = vals.next()?;
    let g = vals.next()?;
    let b = vals.next()?;
    rgb_floats_to_hex(r, g, b)
}

/// Parses `gdbus call --session ... Settings.ReadOne org.freedesktop.appearance accent-color` output.
#[must_use]
pub fn parse_gdbus_accent_color(raw: &str) -> Option<u32> {
    let start = raw.rfind('(')?;
    let end = raw.get(start..)?.find(')')?;
    let tuple = raw.get(start + 1..start + end)?;
    let mut vals = tuple
        .split(',')
        .filter_map(|part| part.trim().parse::<f64>().ok());
    let r = vals.next()?;
    let g = vals.next()?;
    let b = vals.next()?;
    rgb_floats_to_hex(r, g, b)
}

/// Queries the active OS system accent on macOS (`AppleAccentColor`) or Linux XDG Portal
/// (`org.freedesktop.appearance` `accent-color`), falling back cleanly to [`AccentColor::Blue`].
#[must_use]
pub fn detect_system_accent() -> SystemAccent {
    #[cfg(target_os = "macos")]
    {
        if let Some(color) = read_macos_accent_defaults() {
            return SystemAccent {
                hex: color.swatch_hex(),
                label: String::from(color.label()),
                source: "macOS System Settings",
                palette: color.palette(),
            };
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(hex) = read_linux_portal_accent() {
            return SystemAccent {
                hex,
                label: format_rgb_hex(hex),
                source: "Desktop Portal",
                palette: AccentPalette::from_rgb_hex(hex),
            };
        }
    }
    SystemAccent::default()
}

#[cfg(target_os = "macos")]
fn read_macos_accent_defaults() -> Option<AccentColor> {
    let output = Command::new("/usr/bin/defaults")
        .args(["read", "-g", "AppleAccentColor"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    Some(parse_macos_apple_accent_color(text))
}

#[cfg(target_os = "linux")]
fn read_linux_portal_accent() -> Option<u32> {
    if let Ok(output) = Command::new("busctl")
        .args([
            "--user",
            "call",
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.Settings",
            "ReadOne",
            "ss",
            "org.freedesktop.appearance",
            "accent-color",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        && output.status.success()
        && let Ok(text) = std::str::from_utf8(&output.stdout)
        && let Some(hex) = parse_busctl_accent_color(text)
    {
        return Some(hex);
    }

    let output = Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--dest",
            "org.freedesktop.portal.Desktop",
            "--object-path",
            "/org/freedesktop/portal/desktop",
            "--method",
            "org.freedesktop.portal.Settings.ReadOne",
            "org.freedesktop.appearance",
            "accent-color",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    parse_gdbus_accent_color(text)
}

/// Semantic Cupertino UI palette tokens for Light and Dark window appearances.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CupertinoTokens {
    /// `--mac-window`: primary content canvas (`#F5F5F7` Light / `#242426` Dark).
    pub window: Hsla,
    /// `--mac-sidebar`: source-list / sidebar background (`#EBEBEF` Light / `#202022` Dark).
    pub sidebar: Hsla,
    /// `--mac-panel`: grouped card and section surface (`#FFFFFF` Light / `#2D2D30` Dark).
    pub panel: Hsla,
    /// `--mac-inset`: recessed input / code surface (`#F2F2F5` Light / `#1B1B1D` Dark).
    pub inset: Hsla,
    /// `--mac-elevated`: elevated popover / floating surface (`#FFFFFF` Light / `#38383C` Dark).
    pub elevated: Hsla,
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
    /// Hovered accent button fill.
    pub accent_hover: Hsla,
    /// Pressed accent button fill.
    pub accent_pressed: Hsla,
    /// Contrasting foreground text painted over `accent`.
    pub accent_foreground: Hsla,
    /// Standard bordered push-button surface (`#FFFFFF` Light / lifted gray Dark).
    pub button_surface: Hsla,
    /// Hovered bordered push-button surface.
    pub button_hover: Hsla,
    /// Crisp hairline stroke shared by Sequoia push buttons.
    pub button_border: Hsla,
    /// Inset `1px` top specular rim for macOS Sequoia push buttons.
    pub button_highlight: Hsla,
    /// Subtle `0.5px` drop contact shadow beneath Sequoia push buttons.
    pub button_shadow: Hsla,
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
    /// Light Cupertino `#F5F5F7` appearance palette paired with `accent`.
    #[must_use]
    pub fn light(accent: AccentColor) -> Self {
        Self::light_with_palette(accent.palette())
    }

    /// Light Cupertino `#F5F5F7` appearance palette paired with an arbitrary [`AccentPalette`].
    #[must_use]
    pub fn light_with_palette(palette: AccentPalette) -> Self {
        let mut accent_hover = palette.accent;
        accent_hover.l = (accent_hover.l + 0.04).min(0.95);
        Self {
            window: rgb(0x00f5_f5f7).into(),
            sidebar: rgb(0x00eb_ebef).into(),
            panel: rgb(0x00ff_ffff).into(),
            inset: rgb(0x00f2_f2f5).into(),
            elevated: rgb(0x00ff_ffff).into(),
            separator: rgba(0x0000_0000, 0.10),
            label: rgba(0x0000_0000, 0.86),
            label_secondary: rgba(0x0000_0000, 0.54),
            label_tertiary: rgba(0x0000_0000, 0.30),
            control: rgba(0x0000_0000, 0.08),
            control_pressed: rgba(0x0000_0000, 0.16),
            control_disabled: rgba(0x0000_0000, 0.04),
            fill_tertiary: rgba(0x0000_0000, 0.05),
            accent: palette.accent,
            accent_hover,
            accent_pressed: palette.pressed,
            accent_foreground: palette.foreground,
            button_surface: rgb(0x00ff_ffff).into(),
            button_hover: rgb(0x00f7_f7f9).into(),
            button_border: rgba(0x0000_0000, 0.14),
            button_highlight: rgba(0x00ff_ffff, 0.85),
            button_shadow: rgba(0x0000_0000, 0.10),
            ok: rgb(0x0028_a745).into(),
            warn: rgb(0x00d9_7706).into(),
            err: rgb(0x00dc_2626).into(),
        }
    }

    /// Dark Sequoia `#242426` appearance palette paired with `accent`.
    #[must_use]
    pub fn dark(accent: AccentColor) -> Self {
        Self::dark_with_palette(accent.palette())
    }

    /// Dark Sequoia `#242426` appearance palette paired with an arbitrary [`AccentPalette`].
    #[must_use]
    pub fn dark_with_palette(palette: AccentPalette) -> Self {
        let mut accent_hover = palette.accent;
        accent_hover.l = (accent_hover.l + 0.04).min(0.95);
        Self {
            window: rgb(0x0024_2426).into(),
            sidebar: rgb(0x0020_2022).into(),
            panel: rgb(0x002d_2d30).into(),
            inset: rgb(0x001b_1b1d).into(),
            elevated: rgb(0x0038_383c).into(),
            separator: rgba(0x00ff_ffff, 0.10),
            label: rgba(0x00ff_ffff, 0.88),
            label_secondary: rgba(0x00ff_ffff, 0.56),
            label_tertiary: rgba(0x00ff_ffff, 0.30),
            control: rgba(0x00ff_ffff, 0.08),
            control_pressed: rgba(0x00ff_ffff, 0.16),
            control_disabled: rgba(0x00ff_ffff, 0.04),
            fill_tertiary: rgba(0x00ff_ffff, 0.05),
            accent: palette.accent,
            accent_hover,
            accent_pressed: palette.pressed,
            accent_foreground: palette.foreground,
            button_surface: rgba(0x00ff_ffff, 0.13),
            button_hover: rgba(0x00ff_ffff, 0.18),
            button_border: rgba(0x00ff_ffff, 0.11),
            button_highlight: rgba(0x00ff_ffff, 0.14),
            button_shadow: rgba(0x0000_0000, 0.36),
            ok: rgb(0x0034_c759).into(),
            warn: rgb(0x00ff_d60a).into(),
            err: rgb(0x00ff_453a).into(),
        }
    }

    /// Resolves Light or Dark Cupertino tokens from [`WindowAppearance`] and [`AccentColor`].
    #[must_use]
    pub fn for_appearance(appearance: WindowAppearance, accent: AccentColor) -> Self {
        Self::for_appearance_palette(appearance, accent.palette())
    }

    /// Resolves Light or Dark Cupertino tokens from [`WindowAppearance`] and [`AccentPalette`].
    #[must_use]
    pub fn for_appearance_palette(appearance: WindowAppearance, palette: AccentPalette) -> Self {
        match appearance {
            WindowAppearance::Light | WindowAppearance::VibrantLight => {
                Self::light_with_palette(palette)
            }
            WindowAppearance::Dark | WindowAppearance::VibrantDark => {
                Self::dark_with_palette(palette)
            }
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
    accent: AccentPalette,
    ui_font: &SharedString,
    mono_font: &SharedString,
    cx: &mut App,
) {
    let mode = theme_mode_for_appearance(appearance);
    if Theme::global(cx).mode != mode {
        Theme::change(mode, None, cx);
    }
    let tokens = CupertinoTokens::for_appearance_palette(appearance, accent);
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
    theme.notification.placement = Anchor::TopRight;
    theme.notification.margins.top = px(56.);
    theme.notification.margins.right = px(16.);
    theme.notification.margins.bottom = px(72.);
    theme.notification.margins.left = px(16.);
    theme.notification.width = px(320.);
    theme.notification.max_items = 3;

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
    theme.colors.popover = tokens.elevated;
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
    fn light_cupertino_and_dark_sequoia_surfaces_match_palette() {
        let light = CupertinoTokens::light(AccentColor::Blue);
        let dark = CupertinoTokens::dark(AccentColor::Blue);
        assert_eq!(light.window, Hsla::from(rgb(0x00f5_f5f7)));
        assert_eq!(light.sidebar, Hsla::from(rgb(0x00eb_ebef)));
        assert_eq!(light.panel, Hsla::from(rgb(0x00ff_ffff)));
        assert_eq!(light.inset, Hsla::from(rgb(0x00f2_f2f5)));
        assert_eq!(light.elevated, Hsla::from(rgb(0x00ff_ffff)));
        assert_eq!(dark.window, Hsla::from(rgb(0x0024_2426)));
        assert_eq!(dark.sidebar, Hsla::from(rgb(0x0020_2022)));
        assert_eq!(dark.panel, Hsla::from(rgb(0x002d_2d30)));
        assert_eq!(dark.inset, Hsla::from(rgb(0x001b_1b1d)));
        assert_eq!(dark.elevated, Hsla::from(rgb(0x0038_383c)));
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

    #[test]
    fn system_accent_parsers_and_custom_hex_palette_behave_deterministically() {
        assert_eq!(parse_macos_apple_accent_color("-1"), AccentColor::Graphite);
        assert_eq!(parse_macos_apple_accent_color("5\n"), AccentColor::Purple);
        assert_eq!(parse_macos_apple_accent_color("unknown"), AccentColor::Blue);

        assert_eq!(
            parse_busctl_accent_color("v (ddd) 1 0.611765 0.694118"),
            Some(0x00ff_9cb1)
        );
        assert_eq!(
            parse_gdbus_accent_color("(<(1.0, 0.61176472902297974, 0.69411766529083252)>,)"),
            Some(0x00ff_9cb1)
        );
        assert_eq!(parse_busctl_accent_color("v (ddd) 1.5 0.0 0.0"), None);
        assert_eq!(parse_gdbus_accent_color("()"), None);

        let light_pink = AccentPalette::from_rgb_hex(0x00ff_9cb1);
        assert_eq!(light_pink.foreground, Hsla::from(rgb(0x001e_1e1e)));
        let deep_blue = AccentPalette::from_rgb_hex(0x0000_88ff);
        assert_eq!(deep_blue.foreground, Hsla::from(rgb(0x00ff_ffff)));
    }

    #[test]
    fn accent_preference_serde_round_trips_presets_system_and_custom_hex() {
        #[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
        struct BoxPref {
            accent: AccentPreference,
        }
        for (raw, expected) in [
            ("accent = \"system\"\n", AccentPreference::System),
            (
                "accent = \"purple\"\n",
                AccentPreference::Preset(AccentColor::Purple),
            ),
            (
                "accent = \"#FF9CB1\"\n",
                AccentPreference::Custom(0x00ff_9cb1),
            ),
        ] {
            let parsed: BoxPref = toml::from_str(raw).unwrap();
            assert_eq!(parsed.accent, expected);
            let encoded = toml::to_string(&parsed).unwrap();
            assert_eq!(toml::from_str::<BoxPref>(&encoded).unwrap(), parsed);
        }
        assert!(toml::from_str::<BoxPref>("accent = \"not-a-color\"\n").is_err());
    }
}
