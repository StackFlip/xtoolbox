//! Persisted appearance choices shared by desktop settings and the setup flow.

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

impl AccentColor {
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

#[cfg(test)]
mod tests {
    use super::*;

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
