//! Sidebar navigation sections for the Milestone 1 desktop shell.

use crate::theme::icons::AppIcon;

/// Top-level section grouping inside the macOS source-list sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavGroup {
    /// Core workflow and toolchain screens.
    Workspace,
    /// Desktop configuration, CLI shims, and legal information.
    System,
}

impl NavGroup {
    /// Human-readable section group heading.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Workspace => "Workspace",
            Self::System => "System",
        }
    }
}

/// Top-level pages accessible from the persistent sidebar.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavSection {
    /// Welcome & host readiness screen (`Setup Wizard` landing view).
    #[default]
    Setup,
    /// Managed toolchain components (`xtool`, `swift`, `xsim`, `xdev`).
    Components,
    /// Simulator devices and standby pool.
    Simulators,
    /// Apple Artifact Store (`DATA/apple`).
    AppleStore,
    /// Native App Store Connect upload & distribution codesigning.
    UploadSign,
    /// Developer tools, MCP config, `.ips` crash logs, and LLDB debugging.
    ToolsMcp,
    /// Cupertino light/dark mode, 8 macOS accents, and typography info.
    Appearance,
    /// Version, update track, `xdev`/`xsim` shim toggles, Welcome, and legal sheets.
    About,
}

impl NavSection {
    /// All sidebar items in macOS Settings display order.
    pub const ALL: [Self; 8] = [
        Self::Setup,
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
            Self::Setup => "Setup Wizard",
            Self::Components => "Components",
            Self::Simulators => "Simulators",
            Self::AppleStore => "Apple Store",
            Self::UploadSign => "Upload & Sign",
            Self::ToolsMcp => "Tools & MCP",
            Self::Appearance => "Appearance",
            Self::About => "About",
        }
    }

    /// Breadcrumb group prefix shown in the top toolbar.
    #[must_use]
    pub const fn breadcrumb(self) -> &'static str {
        match self.group() {
            NavGroup::Workspace => "Workspace",
            NavGroup::System => "Settings",
        }
    }

    /// Subtitle displayed beneath the active page title.
    #[must_use]
    pub const fn subtitle(self) -> &'static str {
        match self {
            Self::Setup => "Welcome & host environment overview",
            Self::Components => "Managed toolchain versions, pins, and offline rollback",
            Self::Simulators => "iOS Simulator runtimes, devices, and standby pool",
            Self::AppleStore => "Content-addressed Apple packages under DATA/apple",
            Self::UploadSign => "App Store Connect uploads and local distribution signing",
            Self::ToolsMcp => "MCP configuration, Browser Hub, and crash symbolication",
            Self::Appearance => "Window appearance, macOS system accent, and typography",
            Self::About => "Application version, release track, CLI shims, and legal notices",
        }
    }

    /// Semantic [`AppIcon`] paired with this navigation section.
    #[must_use]
    pub const fn icon(self) -> AppIcon {
        match self {
            Self::Setup => AppIcon::Setup,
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
            Self::Setup
            | Self::Components
            | Self::Simulators
            | Self::AppleStore
            | Self::UploadSign => NavGroup::Workspace,
            Self::ToolsMcp | Self::Appearance | Self::About => NavGroup::System,
        }
    }
}
