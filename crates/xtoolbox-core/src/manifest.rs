//! Manifest schema constants, channels, and component slot definitions.
//!
//! Per ADR-001 and ADR-002, `xsim` is reserved as a hidden `Preview` slot in
//! the manifest model until Stage 3 locks the refreshed `xsim` release
//! contract.

use serde::{Deserialize, Serialize};

/// Current signed manifest JSON schema version (ADR-002).
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted manifest payload size in bytes (1 MiB).
///
/// A real release manifest is a few kilobytes; capping reads at 1 MiB prevents
/// unbounded memory allocation on corrupt or hostile responses.
pub const MANIFEST_BYTES_MAX: u64 = 1_048_576;

/// Release stream for signed manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    /// Promoted releases vetted on nightly first.
    Stable,
    /// Scheduled builds from `main`.
    Nightly,
}

impl Channel {
    /// Canonical lowercase name used in manifests, URLs, and config files.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Nightly => "nightly",
        }
    }

    /// Parses a canonical channel name.
    ///
    /// # Panics
    ///
    /// Panics only if an internal canonical-name invariant is violated.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let parsed = match trimmed {
            "stable" => Some(Self::Stable),
            "nightly" => Some(Self::Nightly),
            _ => None,
        };
        if let Some(channel) = parsed {
            assert_eq!(channel.as_str(), trimmed);
        }
        parsed
    }
}

/// Versioned component managed by `xtoolbox`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComponentId {
    /// The `xtoolbox` static CLI binary itself.
    Xtoolbox,
    /// Pinned `xtool` `AppImage` managed by `xtoolbox`.
    Xtool,
    /// Pinned `swift.org` toolchain tarball.
    Swift,
    /// Reserved `xsim` simulator slot (hidden `preview` until Stage 3).
    Xsim,
}

impl ComponentId {
    /// Canonical lowercase identifier used on disk and in manifests.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xtoolbox => "xtoolbox",
            Self::Xtool => "xtool",
            Self::Swift => "swift",
            Self::Xsim => "xsim",
        }
    }

    /// Parses a canonical component identifier.
    ///
    /// # Panics
    ///
    /// Panics only if an internal canonical-name invariant is violated.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let parsed = match trimmed {
            "xtoolbox" => Some(Self::Xtoolbox),
            "xtool" => Some(Self::Xtool),
            "swift" => Some(Self::Swift),
            "xsim" => Some(Self::Xsim),
            _ => None,
        };
        if let Some(component) = parsed {
            assert_eq!(component.as_str(), trimmed);
        }
        parsed
    }
}

/// Visibility status of a component entry in a manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComponentStatus {
    /// Visible and installable by default.
    Stable,
    /// Hidden behind explicit `--preview` opt-in (ADR-001 Hard Boundary).
    Preview,
}

impl ComponentStatus {
    /// Canonical lowercase status string in `manifest.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Preview => "preview",
        }
    }

    /// Returns whether this component is visible for the given preview flag.
    #[must_use]
    pub const fn is_visible(self, include_preview: bool) -> bool {
        match self {
            Self::Stable => true,
            Self::Preview => include_preview,
        }
    }
}

/// Static declaration of a component slot in the toolbox manifest schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentSlot {
    /// Component identifier.
    pub id: ComponentId,
    /// Default exposure status before Stage 3 unlocks `xsim`.
    pub status: ComponentStatus,
}

/// Canonical component slots reserved in Stage 0 (ADR-001 & ADR-002).
pub const RESERVED_COMPONENT_SLOTS: [ComponentSlot; 4] = [
    ComponentSlot {
        id: ComponentId::Xtoolbox,
        status: ComponentStatus::Stable,
    },
    ComponentSlot {
        id: ComponentId::Xtool,
        status: ComponentStatus::Stable,
    },
    ComponentSlot {
        id: ComponentId::Swift,
        status: ComponentStatus::Stable,
    },
    ComponentSlot {
        id: ComponentId::Xsim,
        status: ComponentStatus::Preview,
    },
];

/// Looks up the Stage 0 default manifest slot for a component.
///
/// # Panics
///
/// Panics only if `RESERVED_COMPONENT_SLOTS` is missing a `ComponentId` variant.
#[must_use]
pub fn slot_for(component: ComponentId) -> ComponentSlot {
    for slot in RESERVED_COMPONENT_SLOTS {
        if slot.id == component {
            assert_eq!(slot.id.as_str(), component.as_str());
            return slot;
        }
    }
    unreachable!("every ComponentId variant is present in RESERVED_COMPONENT_SLOTS")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_round_trip_and_negative_space() {
        assert_eq!(Channel::parse("stable"), Some(Channel::Stable));
        assert_eq!(Channel::parse("nightly"), Some(Channel::Nightly));
        assert_eq!(Channel::parse(" stable "), Some(Channel::Stable));
        assert_eq!(Channel::parse("beta"), None);
        assert_eq!(Channel::parse(""), None);
        assert_eq!(Channel::Stable.as_str(), "stable");
        assert_eq!(Channel::Nightly.as_str(), "nightly");
    }

    #[test]
    fn component_id_round_trip_and_negative_space() {
        for component in [
            ComponentId::Xtoolbox,
            ComponentId::Xtool,
            ComponentId::Swift,
            ComponentId::Xsim,
        ] {
            assert_eq!(ComponentId::parse(component.as_str()), Some(component));
        }
        assert_eq!(ComponentId::parse("simctl"), None);
        assert_eq!(ComponentId::parse(""), None);
    }

    #[test]
    fn xsim_slot_is_hidden_preview_until_stage3() {
        let xsim_slot = slot_for(ComponentId::Xsim);
        assert_eq!(xsim_slot.status, ComponentStatus::Preview);
        assert_eq!(xsim_slot.status.as_str(), "preview");
        assert!(!xsim_slot.status.is_visible(false));
        assert!(xsim_slot.status.is_visible(true));

        for stable_id in [
            ComponentId::Xtoolbox,
            ComponentId::Xtool,
            ComponentId::Swift,
        ] {
            let slot = slot_for(stable_id);
            assert_eq!(slot.status, ComponentStatus::Stable);
            assert!(slot.status.is_visible(false));
        }
    }

    #[test]
    fn manifest_limits_are_sane() {
        assert_eq!(MANIFEST_SCHEMA_VERSION, 1);
        assert_eq!(MANIFEST_BYTES_MAX, 1_048_576);
    }
}
