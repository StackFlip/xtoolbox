//! Sidebar navigation groups and sections for the desktop shell.

use crate::theme::icons::AppIcon;

/// Top-level section grouping inside the macOS source-list sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavGroup {
    /// Core workflow, toolchain, and developer tooling screens.
    Workspace,
    /// Desktop appearance, version, and legal information.
    System,
}

impl NavGroup {
    /// Human-readable group heading shared by the sidebar and the top-bar breadcrumb.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Workspace => "Workspace",
            Self::System => "Settings",
        }
    }
}

/// Top-level pages accessible from the persistent sidebar.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavSection {
    /// Managed toolchain components (`xtool`, `swift`, `xsim`, `xdev`).
    #[default]
    Components,
    /// Simulator devices and standby pool.
    Simulators,
    /// Apple Artifact Store (`DATA/apple`).
    AppleStore,
    /// Native App Store Connect upload & distribution codesigning.
    UploadSign,
    /// Developer tools, MCP config, `.ips` crash logs, and LLDB debugging.
    ToolsMcp,
    /// System/Light/Dark appearance and accent color.
    Appearance,
    /// Version, update channel, `xdev`/`xsim` shim toggles, Welcome, and legal sheets.
    About,
}

impl NavSection {
    /// All sidebar items in macOS Settings display order.
    pub const ALL: [Self; 7] = [
        Self::Components,
        Self::Simulators,
        Self::AppleStore,
        Self::UploadSign,
        Self::ToolsMcp,
        Self::Appearance,
        Self::About,
    ];

    /// Short item label displayed in the sidebar and page header.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Components => "Overview",
            Self::Simulators => "Simulators",
            Self::AppleStore => "Xcode & Runtimes",
            Self::UploadSign => "Upload & Sign",
            Self::ToolsMcp => "Tools & MCP",
            Self::Appearance => "Appearance",
            Self::About => "About",
        }
    }

    /// Breadcrumb group prefix shown in the top toolbar (always the sidebar group heading).
    #[must_use]
    pub const fn breadcrumb(self) -> &'static str {
        self.group().label()
    }

    /// Subtitle displayed beneath the active page title.
    #[must_use]
    pub const fn subtitle(self) -> &'static str {
        match self {
            Self::Components => "Development environment readiness, iOS Build Tools, and updates",
            Self::Simulators => "Create, boot, and manage iOS Simulator devices and runtimes",
            Self::AppleStore => "Xcode SDKs and iOS Simulator runtimes downloaded from Apple",
            Self::UploadSign => {
                "Preflight checks, signature inspection, and App Store Connect CLI commands"
            }
            Self::ToolsMcp => "Developer helpers, AI integrations, and crash logs",
            Self::Appearance => "Choose light or dark mode and an accent color.",
            Self::About => "Application version, updates, and legal notices",
        }
    }

    /// Semantic [`AppIcon`] paired with this navigation section.
    #[must_use]
    pub const fn icon(self) -> AppIcon {
        match self {
            Self::Components => AppIcon::Components,
            Self::Simulators => AppIcon::Simulators,
            Self::AppleStore => AppIcon::AppleStore,
            Self::UploadSign => AppIcon::UploadSign,
            Self::ToolsMcp => AppIcon::ToolsMcp,
            Self::Appearance => AppIcon::Settings,
            Self::About => AppIcon::About,
        }
    }

    /// Sidebar section group owning this item.
    #[must_use]
    pub const fn group(self) -> NavGroup {
        match self {
            Self::Components
            | Self::Simulators
            | Self::AppleStore
            | Self::UploadSign
            | Self::ToolsMcp => NavGroup::Workspace,
            Self::Appearance | Self::About => NavGroup::System,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn tools_and_mcp_lives_in_workspace_and_settings_holds_only_appearance_and_about() {
        let workspace: Vec<NavSection> = NavSection::ALL
            .into_iter()
            .filter(|section| section.group() == NavGroup::Workspace)
            .collect();
        let settings: Vec<NavSection> = NavSection::ALL
            .into_iter()
            .filter(|section| section.group() == NavGroup::System)
            .collect();
        assert_eq!(
            workspace,
            [
                NavSection::Components,
                NavSection::Simulators,
                NavSection::AppleStore,
                NavSection::UploadSign,
                NavSection::ToolsMcp,
            ]
        );
        assert_eq!(settings, [NavSection::Appearance, NavSection::About]);
    }

    #[test]
    fn sidebar_group_heading_and_breadcrumb_match_for_every_section() {
        assert_eq!(NavGroup::Workspace.label(), "Workspace");
        assert_eq!(NavGroup::System.label(), "Settings");
        for section in NavSection::ALL {
            assert_eq!(section.breadcrumb(), section.group().label());
        }
        assert_eq!(NavSection::ToolsMcp.breadcrumb(), "Workspace");
        assert_eq!(NavSection::Appearance.breadcrumb(), "Settings");
    }

    #[test]
    fn section_labels_are_unique_and_subtitles_describe_shipped_pages() {
        let mut labels = HashSet::new();
        for section in NavSection::ALL {
            assert!(labels.insert(section.label()));
            assert_ne!(section.subtitle(), "");
        }
        // Appearance no longer ships a typography inspector or names a host OS.
        assert!(!NavSection::Appearance.subtitle().contains("typography"));
        assert!(!NavSection::Appearance.subtitle().contains("macOS"));
        assert_eq!(
            NavSection::Appearance.subtitle(),
            "Choose light or dark mode and an accent color."
        );
        assert_eq!(
            NavSection::UploadSign.subtitle(),
            "Preflight checks, signature inspection, and App Store Connect CLI commands"
        );
        assert_eq!(
            NavSection::About.subtitle(),
            "Application version, updates, and legal notices"
        );
    }
}
