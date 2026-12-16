//! macOS-style Light Cupertino (`#F5F5F7`) and Dark Sequoia (`#242426`) color
//! tokens modeled after `AppKit` semantic colors and the 8 macOS system accent
//! palettes, projected onto `gpui-component`'s global [`Theme`].

use std::process::{Command, Stdio};

use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{Anchor, App, Hsla, Rgba, SharedString, WindowAppearance, px, rgb};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Near-black label (`#1E1E1E`) painted over accent fills too light for a white label.
const ACCENT_FOREGROUND_DARK_HEX: u32 = 0x001e_1e1e;
/// White label (`#FFFFFF`) painted over dark and saturated accent fills.
const ACCENT_FOREGROUND_LIGHT_HEX: u32 = 0x00ff_ffff;
/// WCAG 2.x minimum contrast for large text and UI components (3:1). The white Cupertino
/// label is kept on an accent fill only while it clears this ratio.
pub const ACCENT_FOREGROUND_CONTRAST_MIN: f64 = 3.0;
/// WCAG 2.x AA minimum contrast for body text (4.5:1), required of accent-tinted text on
/// every opaque surface of its appearance.
pub const ACCENT_TEXT_CONTRAST_MIN: f64 = 4.5;
/// Blend increment, in percent, tried while deriving accent-tinted text. `100 / 4` bounds
/// the search at 26 candidates, the last of which is the pure black or white anchor.
const ACCENT_TEXT_MIX_STEP_PCT: usize = 4;
/// Share of black (or white, for near-black accents) blended into a pressed accent fill.
const ACCENT_PRESSED_MIX_PCT: u32 = 14;
/// Relative luminance (about `#3F3F3F`) below which darkening an accent by
/// [`ACCENT_PRESSED_MIX_PCT`] is imperceptible, so its pressed fill lightens instead.
const ACCENT_PRESSED_LIGHTEN_LUMINANCE_MAX: f64 = 0.05;
/// Starting blend percent for hover shifts so pointer feedback is visible.
const ACCENT_HOVER_MIX_START_PCT: u32 = 8;
/// Increment percent tried while deriving a hover accent fill meeting [`ACCENT_TEXT_CONTRAST_MIN`].
const ACCENT_HOVER_MIX_STEP_PCT: usize = 4;
/// Relative luminance at or above which light accents with a dark label darken on hover.
const ACCENT_HOVER_DARKEN_LUMINANCE_MIN: f64 = 0.85;
/// Darkest opaque Light surface (`--mac-sidebar`): the binding case for dark tinted text.
const LIGHT_SIDEBAR_HEX: u32 = 0x00eb_ebef;
/// Lightest opaque Dark surface (`--mac-elevated`): the binding case for light tinted text.
const DARK_ELEVATED_HEX: u32 = 0x0038_383c;
/// [`SystemAccent::source`] value used when no OS or desktop-portal accent was detected.
const SYSTEM_ACCENT_SOURCE_DEFAULT: &str = "Default";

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
    ///
    /// The foreground follows the same WCAG rule as custom accents
    /// ([`accent_foreground_hex`]), so a preset and a custom color of the same hex agree:
    /// the light Orange, Yellow, and Green fills carry the dark label.
    #[must_use]
    pub fn palette(self) -> AccentPalette {
        let pressed_hex = match self {
            Self::Blue => 0x0000_73db,
            Self::Purple => 0x00b2_24c7,
            Self::Pink => 0x00e0_2247,
            Self::Red => 0x00e0_2c30,
            Self::Orange => 0x00e0_781b,
            Self::Yellow => 0x00e0_b200,
            Self::Green => 0x0028_ae4a,
            Self::Graphite => 0x0075_757a,
        };
        let accent_hex = self.swatch_hex();
        AccentPalette {
            accent: rgb(accent_hex).into(),
            pressed: rgb(pressed_hex).into(),
            foreground: rgb(accent_foreground_hex(accent_hex)).into(),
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
        Self {
            accent: rgb(clean).into(),
            pressed: rgb(accent_pressed_hex(clean)).into(),
            foreground: rgb(accent_foreground_hex(clean)).into(),
        }
    }
}

/// Linearizes one 8-bit sRGB channel per the WCAG 2.x relative-luminance definition.
fn linear_channel(channel: u8) -> f64 {
    let srgb = f64::from(channel) / 255.0;
    if srgb <= 0.040_45 {
        srgb / 12.92
    } else {
        ((srgb + 0.055) / 1.055).powf(2.4)
    }
}

/// WCAG 2.x relative luminance of a `24-bit` RGB hex color, from `0.0` (black) to `1.0` (white).
#[must_use]
pub fn relative_luminance(hex: u32) -> f64 {
    let [_, red, green, blue] = hex.to_be_bytes();
    0.2126 * linear_channel(red) + 0.7152 * linear_channel(green) + 0.0722 * linear_channel(blue)
}

/// WCAG 2.x contrast ratio between two `24-bit` RGB hex colors, from `1.0` to `21.0`.
#[must_use]
pub fn contrast_ratio(first_hex: u32, second_hex: u32) -> f64 {
    let first = relative_luminance(first_hex);
    let second = relative_luminance(second_hex);
    (first.max(second) + 0.05) / (first.min(second) + 0.05)
}

/// Picks the label color painted over an accent fill: the white Cupertino label while it
/// keeps [`ACCENT_FOREGROUND_CONTRAST_MIN`] against `accent_hex`, otherwise near-black.
///
/// Every fill too light for the white label gives the dark one more than 5:1, so the
/// result always clears the 3:1 minimum.
#[must_use]
pub fn accent_foreground_hex(accent_hex: u32) -> u32 {
    if contrast_ratio(ACCENT_FOREGROUND_LIGHT_HEX, accent_hex) >= ACCENT_FOREGROUND_CONTRAST_MIN {
        ACCENT_FOREGROUND_LIGHT_HEX
    } else {
        ACCENT_FOREGROUND_DARK_HEX
    }
}

/// Derives the pressed fill of a custom accent: darkened by [`ACCENT_PRESSED_MIX_PCT`],
/// or lightened by the same share when the accent is too dark for that to show.
fn accent_pressed_hex(accent_hex: u32) -> u32 {
    if relative_luminance(accent_hex) < ACCENT_PRESSED_LIGHTEN_LUMINANCE_MAX {
        mix_rgb_hex(accent_hex, 0x00ff_ffff, ACCENT_PRESSED_MIX_PCT)
    } else {
        mix_rgb_hex(accent_hex, 0x0000_0000, ACCENT_PRESSED_MIX_PCT)
    }
}

/// Derives accent-tinted text for one appearance: `accent_hex` itself when it already clears
/// [`ACCENT_TEXT_CONTRAST_MIN`] against `surface_hex`, otherwise the first blend toward
/// `anchor_hex` (black on Light surfaces, white on Dark ones) that does.
fn accent_text_hex(accent_hex: u32, surface_hex: u32, anchor_hex: u32) -> u32 {
    for pct in (0..=100_u32).step_by(ACCENT_TEXT_MIX_STEP_PCT) {
        let candidate = mix_rgb_hex(accent_hex, anchor_hex, pct);
        if contrast_ratio(candidate, surface_hex) >= ACCENT_TEXT_CONTRAST_MIN {
            return candidate;
        }
    }
    anchor_hex
}

/// Blends `pct` percent of `anchor_hex` into `source_hex`, channel by channel.
fn mix_rgb_hex(source_hex: u32, anchor_hex: u32, pct: u32) -> u32 {
    let mut mixed = [0_u8; 4];
    let channels = source_hex
        .to_be_bytes()
        .into_iter()
        .zip(anchor_hex.to_be_bytes());
    // Skip the unused high byte so the result stays a clean `0x00RR_GGBB`.
    for (slot, (source, anchor)) in mixed.iter_mut().zip(channels).skip(1) {
        *slot = mix_channel(source, anchor, pct);
    }
    u32::from_be_bytes(mixed)
}

fn mix_channel(source: u8, anchor: u8, pct: u32) -> u8 {
    let share = pct.min(100);
    let blended = (u32::from(source) * (100 - share) + u32::from(anchor) * share) / 100;
    u8::try_from(blended).unwrap_or(anchor)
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

    /// Human-readable description displayed beneath the Accent color setting.
    ///
    /// Names what the user chose in OS-neutral terms; it never exposes where the system
    /// accent was read from.
    #[must_use]
    pub fn describe(self, system: &SystemAccent) -> String {
        match self {
            Self::System if system.is_detected() => {
                String::from("Matches your system accent color")
            }
            Self::System => format!("Uses {} when a system accent is unavailable", system.label),
            Self::Preset(color) => color.label().to_owned(),
            Self::Custom(hex) => format!("Custom ({})", format_rgb_hex(hex)),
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
    /// Internal source label (`macOS System Settings`, `Desktop Portal`, or `Default`);
    /// diagnostic only and never shown in Settings.
    pub source: &'static str,
    /// Derived fill, pressed, and readable foreground colors.
    pub palette: AccentPalette,
}

impl Default for SystemAccent {
    fn default() -> Self {
        Self {
            hex: AccentColor::Blue.swatch_hex(),
            label: String::from(AccentColor::Blue.label()),
            source: SYSTEM_ACCENT_SOURCE_DEFAULT,
            palette: AccentColor::Blue.palette(),
        }
    }
}

impl SystemAccent {
    /// Returns `true` when the accent came from the OS or desktop portal rather than the
    /// built-in Blue fallback.
    #[must_use]
    pub fn is_detected(&self) -> bool {
        self.source != SYSTEM_ACCENT_SOURCE_DEFAULT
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
    /// Accent-tinted text, links, and glyphs drawn directly on a surface: `accent` when it is
    /// already readable there, otherwise darkened (Light) or lightened (Dark) to WCAG AA.
    pub accent_text: Hsla,
    /// Standard bordered push-button surface (`#FFFFFF` Light / lifted gray Dark).
    pub button_surface: Hsla,
    /// Hovered bordered push-button surface.
    pub button_hover: Hsla,
    /// Crisp hairline stroke shared by Sequoia push buttons.
    pub button_border: Hsla,
    /// Healthy / ready status color.
    pub ok: Hsla,
    /// Caution / attention status color.
    pub warn: Hsla,
    /// Destructive / error status color.
    pub err: Hsla,
}

fn search_hover_hex(accent_hex: u32, fg_hex: u32, anchor_hex: u32) -> u32 {
    for pct in (ACCENT_HOVER_MIX_START_PCT..=100_u32).step_by(ACCENT_HOVER_MIX_STEP_PCT) {
        let candidate = mix_rgb_hex(accent_hex, anchor_hex, pct);
        if contrast_ratio(fg_hex, candidate) >= ACCENT_TEXT_CONTRAST_MIN {
            return candidate;
        }
    }
    anchor_hex
}

fn accent_hover_hex(accent_hex: u32, fg_hex: u32) -> u32 {
    if fg_hex == ACCENT_FOREGROUND_DARK_HEX {
        if relative_luminance(accent_hex) >= ACCENT_HOVER_DARKEN_LUMINANCE_MIN {
            let darkened = mix_rgb_hex(accent_hex, 0x0000_0000, ACCENT_HOVER_MIX_START_PCT);
            if contrast_ratio(fg_hex, darkened) >= ACCENT_TEXT_CONTRAST_MIN {
                return darkened;
            }
        }
        return search_hover_hex(accent_hex, fg_hex, 0x00ff_ffff);
    }
    if relative_luminance(accent_hex) < ACCENT_PRESSED_LIGHTEN_LUMINANCE_MAX {
        let lightened = mix_rgb_hex(accent_hex, 0x00ff_ffff, ACCENT_HOVER_MIX_START_PCT);
        if contrast_ratio(fg_hex, lightened) >= ACCENT_TEXT_CONTRAST_MIN {
            return lightened;
        }
    }
    search_hover_hex(accent_hex, fg_hex, 0x0000_0000)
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
        let accent_hover = rgb(accent_hover_hex(
            hsla_to_rgb_hex(palette.accent),
            hsla_to_rgb_hex(palette.foreground),
        ))
        .into();
        Self {
            window: rgb(0x00f5_f5f7).into(),
            sidebar: rgb(LIGHT_SIDEBAR_HEX).into(),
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
            accent_text: rgb(accent_text_hex(
                hsla_to_rgb_hex(palette.accent),
                LIGHT_SIDEBAR_HEX,
                0x0000_0000,
            ))
            .into(),
            button_surface: rgb(0x00ff_ffff).into(),
            button_hover: rgb(0x00f5_f5f7).into(),
            button_border: rgba(0x0000_0000, 0.12),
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
        let accent_hover = rgb(accent_hover_hex(
            hsla_to_rgb_hex(palette.accent),
            hsla_to_rgb_hex(palette.foreground),
        ))
        .into();
        Self {
            window: rgb(0x0024_2426).into(),
            sidebar: rgb(0x0020_2022).into(),
            panel: rgb(0x002d_2d30).into(),
            inset: rgb(0x001b_1b1d).into(),
            elevated: rgb(DARK_ELEVATED_HEX).into(),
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
            accent_text: rgb(accent_text_hex(
                hsla_to_rgb_hex(palette.accent),
                DARK_ELEVATED_HEX,
                0x00ff_ffff,
            ))
            .into(),
            button_surface: rgba(0x00ff_ffff, 0.08),
            button_hover: rgba(0x00ff_ffff, 0.13),
            button_border: rgba(0x00ff_ffff, 0.10),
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
    theme.colors.caret = tokens.accent_text;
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
    // Links are text on a surface, so every state uses the readable tint rather than the
    // raw fill (whose pressed shade can vanish against the window).
    theme.colors.link = tokens.accent_text;
    theme.colors.link_hover = tokens.accent_text;
    theme.colors.link_active = tokens.accent_text;
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    const WHITE_HEX: u32 = 0x00ff_ffff;
    const BLACK_HEX: u32 = 0x0000_0000;

    /// The five opaque surfaces accent-tinted text can be drawn on.
    fn surface_hexes(tokens: &CupertinoTokens) -> [u32; 5] {
        [
            tokens.window,
            tokens.sidebar,
            tokens.panel,
            tokens.inset,
            tokens.elevated,
        ]
        .map(hsla_to_rgb_hex)
    }

    /// Asserts every contrast guarantee the tokens make for one accent in one appearance.
    fn assert_accent_tokens_readable(appearance: WindowAppearance, accent_hex: u32) {
        let palette = AccentPalette::from_rgb_hex(accent_hex);
        let tokens = CupertinoTokens::for_appearance_palette(appearance, palette);
        let label = hsla_to_rgb_hex(tokens.accent_foreground);
        let context = format!("{} on {appearance:?}", format_rgb_hex(accent_hex));

        // The fill is exactly the chosen color; only what is drawn over or beside it adapts.
        assert_eq!(hsla_to_rgb_hex(tokens.accent), accent_hex, "{context}");
        assert!(
            contrast_ratio(label, accent_hex) >= ACCENT_FOREGROUND_CONTRAST_MIN,
            "label on fill: {context}"
        );
        assert!(
            contrast_ratio(label, hsla_to_rgb_hex(tokens.accent_hover)) >= ACCENT_TEXT_CONTRAST_MIN,
            "label on hover fill: {context}"
        );
        assert!(
            contrast_ratio(label, hsla_to_rgb_hex(tokens.accent_pressed))
                >= ACCENT_FOREGROUND_CONTRAST_MIN,
            "label on pressed fill: {context}"
        );
        let tint = hsla_to_rgb_hex(tokens.accent_text);
        for surface in surface_hexes(&tokens) {
            assert!(
                contrast_ratio(tint, surface) >= ACCENT_TEXT_CONTRAST_MIN,
                "tinted text on {}: {context}",
                format_rgb_hex(surface)
            );
        }
    }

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
    fn wcag_luminance_and_contrast_match_reference_values() {
        assert!(relative_luminance(BLACK_HEX).abs() < 1e-12);
        assert!((relative_luminance(WHITE_HEX) - 1.0).abs() < 1e-12);
        assert!((contrast_ratio(WHITE_HEX, BLACK_HEX) - 21.0).abs() < 1e-9);
        assert!((contrast_ratio(BLACK_HEX, WHITE_HEX) - 21.0).abs() < 1e-9);
        assert!((contrast_ratio(0x0012_3456, 0x0012_3456) - 1.0).abs() < 1e-12);
        // The well-known AA boundary: #767676 passes 4.5:1 on white, #777777 does not.
        assert!(contrast_ratio(0x0076_7676, WHITE_HEX) >= 4.5);
        assert!(contrast_ratio(0x0077_7777, WHITE_HEX) < 4.5);
        // Bits above the 24-bit color are ignored.
        assert!((relative_luminance(0xff00_0000) - relative_luminance(BLACK_HEX)).abs() < 1e-12);
        // Luminance weights green far above blue, unlike a plain channel average.
        assert!(relative_luminance(0x0000_ff00) > relative_luminance(0x00ff_0000));
        assert!(relative_luminance(0x00ff_0000) > relative_luminance(0x0000_00ff));
    }

    #[test]
    fn accent_foreground_is_dark_on_bright_fills_and_white_on_dark_or_saturated_fills() {
        for bright in [
            WHITE_HEX,
            0x00ff_ff00,
            0x00ff_cc00,
            0x00ff_9cb1,
            0x0034_c759,
        ] {
            assert_eq!(
                accent_foreground_hex(bright),
                ACCENT_FOREGROUND_DARK_HEX,
                "{}",
                format_rgb_hex(bright)
            );
        }
        for deep in [
            BLACK_HEX,
            0x0000_88ff,
            0x00cb_30e0,
            0x00ff_383c,
            0x008e_8e93,
        ] {
            assert_eq!(
                accent_foreground_hex(deep),
                ACCENT_FOREGROUND_LIGHT_HEX,
                "{}",
                format_rgb_hex(deep)
            );
        }
        // A preset and a custom color of the same hex always agree on the label.
        for accent in AccentColor::ALL {
            assert_eq!(
                accent.palette().foreground,
                AccentPalette::from_rgb_hex(accent.swatch_hex()).foreground,
                "{}",
                accent.label()
            );
        }
        let dark_label: Vec<&str> = AccentColor::ALL
            .into_iter()
            .filter(|accent| {
                accent.palette().foreground == Hsla::from(rgb(ACCENT_FOREGROUND_DARK_HEX))
            })
            .map(AccentColor::label)
            .collect();
        assert_eq!(dark_label, ["Orange", "Yellow", "Green"]);
    }

    #[test]
    fn custom_white_and_black_accents_stay_readable_in_light_and_dark() {
        for appearance in [WindowAppearance::Light, WindowAppearance::Dark] {
            assert_accent_tokens_readable(appearance, WHITE_HEX);
            assert_accent_tokens_readable(appearance, BLACK_HEX);
        }
        let white = AccentPalette::from_rgb_hex(WHITE_HEX);
        let black = AccentPalette::from_rgb_hex(BLACK_HEX);
        assert_eq!(white.foreground, Hsla::from(rgb(0x001e_1e1e)));
        assert_eq!(black.foreground, Hsla::from(rgb(WHITE_HEX)));
        // Pressed feedback survives at both extremes: white darkens, black lightens.
        assert_eq!(hsla_to_rgb_hex(white.pressed), 0x00db_dbdb);
        assert_eq!(hsla_to_rgb_hex(black.pressed), 0x0023_2323);

        // Tinted text keeps the accent where it is already readable and adapts where it
        // would vanish: white on Light surfaces, black on Dark surfaces.
        let tint = |tokens: CupertinoTokens| hsla_to_rgb_hex(tokens.accent_text);
        assert_eq!(tint(CupertinoTokens::dark_with_palette(white)), WHITE_HEX);
        assert_eq!(tint(CupertinoTokens::light_with_palette(black)), BLACK_HEX);
        assert_ne!(tint(CupertinoTokens::light_with_palette(white)), WHITE_HEX);
        assert_ne!(tint(CupertinoTokens::dark_with_palette(black)), BLACK_HEX);
    }

    #[test]
    fn every_preset_and_a_sweep_of_custom_accents_stay_readable_in_light_and_dark() {
        for appearance in [WindowAppearance::Light, WindowAppearance::Dark] {
            for accent in AccentColor::ALL {
                let tokens = CupertinoTokens::for_appearance(appearance, accent);
                // Presets keep their exact macOS fill in both appearances.
                assert_eq!(hsla_to_rgb_hex(tokens.accent), accent.swatch_hex());
                assert_accent_tokens_readable(appearance, accent.swatch_hex());
            }
            // 16 levels per channel: 4,096 colors covering every corner of the RGB cube.
            for level in 0_u32..4096 {
                let red = ((level >> 8) & 0xf) * 0x11;
                let green = ((level >> 4) & 0xf) * 0x11;
                let blue = (level & 0xf) * 0x11;
                assert_accent_tokens_readable(appearance, (red << 16) | (green << 8) | blue);
            }
        }
    }

    #[test]
    fn accent_description_is_os_neutral_and_never_names_the_detection_source() {
        let fallback = SystemAccent::default();
        let detected = SystemAccent {
            hex: 0x00ff_9cb1,
            label: format_rgb_hex(0x00ff_9cb1),
            source: "Desktop Portal",
            palette: AccentPalette::from_rgb_hex(0x00ff_9cb1),
        };
        assert!(!fallback.is_detected());
        assert!(detected.is_detected());
        assert_eq!(
            AccentPreference::System.describe(&detected),
            "Matches your system accent color"
        );
        assert_eq!(
            AccentPreference::System.describe(&fallback),
            "Uses Blue when a system accent is unavailable"
        );
        assert_eq!(
            AccentPreference::Preset(AccentColor::Graphite).describe(&detected),
            "Graphite"
        );
        assert_eq!(
            AccentPreference::Custom(0xff12_ab0f).describe(&fallback),
            "Custom (#12AB0F)"
        );

        let every = [
            AccentPreference::System,
            AccentPreference::Preset(AccentColor::Blue),
            AccentPreference::Custom(WHITE_HEX),
        ];
        for system in [&fallback, &detected] {
            for pref in every {
                let text = pref.describe(system);
                for banned in ["Desktop Portal", "macOS", "Following", "Default", "preset"] {
                    assert!(!text.contains(banned), "'{text}' contains '{banned}'");
                }
            }
        }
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
