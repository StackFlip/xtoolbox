//! Semantic 30-pair icon registry mapping `SF Symbols` names (for macOS /
//! local `XTOOLBOX_ICON_SVG_DIR` preview) and bundled Phosphor (MIT) SVGs.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui_kit::component::Icon;

/// Upper bound on byte size for any single runtime override `.svg` file (256 KiB).
pub const ICON_SVG_BYTES_MAX: u64 = 256 * 1024;

/// Semantic icon set across navigation, setup, device lifecycle, actions, and status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppIcon {
    /// Welcome & Setup flow.
    Setup,
    /// Managed toolchain components (`xtool`, `swift`, `xsim`, `xdev`).
    Components,
    /// iOS Simulator devices and standby pool.
    Simulators,
    /// Apple Artifact Store (`DATA/apple`).
    AppleStore,
    /// App Store Connect upload & signing.
    UploadSign,
    /// Developer Tools, MCP, `.ips`, and LLDB debugging.
    ToolsMcp,
    /// Application / Appearance preferences.
    Settings,
    /// About, CLI shims, and legal notices.
    About,
    /// Host diagnostic doctor checks.
    Doctor,
    /// OCI container runtime (`podman` / `docker`).
    ContainerEngine,
    /// Shell snippet & binary shims (`xdev`, `xsim`, `bare_shims`).
    ShellShims,
    /// USB `usbmuxd` tethered device readiness.
    UsbDevice,
    /// iOS 27 Tailnet / local wireless device bridge.
    Tailnet,
    /// Apple Account keyring & session state.
    AppleKeyring,
    /// Download action or active transfer.
    Download,
    /// Import local Apple `.xip` / `.dmg` file.
    ImportFile,
    /// Boot or start a simulator.
    BootStart,
    /// Pause / enter pre-warmed standby.
    StandbyPause,
    /// Stop / shut down a simulator.
    ShutdownStop,
    /// Atomic offline version rollback.
    Rollback,
    /// Pin component version.
    PinVersion,
    /// Refresh / re-check state.
    Refresh,
    /// Copy path, digest, or diagnostic text.
    Copy,
    /// Search / `Cmd+K` / `Ctrl+K` command trigger.
    Search,
    /// Delete artifact or erase simulator.
    DeleteErase,
    /// Ready / verified state.
    ReadyOk,
    /// Caution / attention banner.
    Warning,
    /// Failure / invalid input state.
    Error,
    /// Light mode appearance option.
    LightMode,
    /// Dark mode appearance option.
    DarkMode,
}

impl AppIcon {
    /// All 30 semantic application icons in canonical order.
    pub const ALL: [Self; 30] = [
        Self::Setup,
        Self::Components,
        Self::Simulators,
        Self::AppleStore,
        Self::UploadSign,
        Self::ToolsMcp,
        Self::Settings,
        Self::About,
        Self::Doctor,
        Self::ContainerEngine,
        Self::ShellShims,
        Self::UsbDevice,
        Self::Tailnet,
        Self::AppleKeyring,
        Self::Download,
        Self::ImportFile,
        Self::BootStart,
        Self::StandbyPause,
        Self::ShutdownStop,
        Self::Rollback,
        Self::PinVersion,
        Self::Refresh,
        Self::Copy,
        Self::Search,
        Self::DeleteErase,
        Self::ReadyOk,
        Self::Warning,
        Self::Error,
        Self::LightMode,
        Self::DarkMode,
    ];

    /// Apple SF Symbol name matching this semantic role (`active = true` selects
    /// the `.fill` variant when one exists in the paired registry).
    #[must_use]
    pub const fn sf_symbol_name(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::Setup, _) => "wand.and.sparkles",
            (Self::Components, false) => "shippingbox",
            (Self::Components, true) => "shippingbox.fill",
            (Self::Simulators, _) => "iphone",
            (Self::AppleStore, false) => "internaldrive",
            (Self::AppleStore, true) => "internaldrive.fill",
            (Self::UploadSign, false) => "icloud.and.arrow.up",
            (Self::UploadSign, true) => "icloud.and.arrow.up.fill",
            (Self::ToolsMcp, false) => "wrench.and.screwdriver",
            (Self::ToolsMcp, true) => "wrench.and.screwdriver.fill",
            (Self::Settings, false) => "gearshape",
            (Self::Settings, true) => "gearshape.fill",
            (Self::About, false) => "info.circle",
            (Self::About, true) => "info.circle.fill",
            (Self::Doctor, _) => "stethoscope",
            (Self::ContainerEngine, false) => "cube",
            (Self::ContainerEngine, true) => "cube.fill",
            (Self::ShellShims, false) => "apple.terminal",
            (Self::ShellShims, true) => "apple.terminal.fill",
            (Self::UsbDevice, _) => "cable.connector",
            (Self::Tailnet, _) => "wifi",
            (Self::AppleKeyring, false) => "key",
            (Self::AppleKeyring, true) => "key.fill",
            (Self::Download, false) => "arrow.down.circle",
            (Self::Download, true) => "arrow.down.circle.fill",
            (Self::ImportFile, false) => "folder",
            (Self::ImportFile, true) => "folder.fill",
            (Self::BootStart, _) => "play.fill",
            (Self::StandbyPause, _) => "pause.fill",
            (Self::ShutdownStop, _) => "stop.fill",
            (Self::Rollback, _) => "arrow.uturn.backward",
            (Self::PinVersion, false) => "pin",
            (Self::PinVersion, true) => "pin.fill",
            (Self::Refresh, _) => "arrow.clockwise",
            (Self::Copy, false) => "document.on.document",
            (Self::Copy, true) => "document.on.document.fill",
            (Self::Search, _) => "magnifyingglass",
            (Self::DeleteErase, false) => "trash",
            (Self::DeleteErase, true) => "trash.fill",
            (Self::ReadyOk, false) => "checkmark.circle",
            (Self::ReadyOk, true) => "checkmark.circle.fill",
            (Self::Warning, false) => "exclamationmark.triangle",
            (Self::Warning, true) => "exclamationmark.triangle.fill",
            (Self::Error, false) => "xmark.circle",
            (Self::Error, true) => "xmark.circle.fill",
            (Self::LightMode, false) => "sun.max",
            (Self::LightMode, true) => "sun.max.fill",
            (Self::DarkMode, false) => "moon",
            (Self::DarkMode, true) => "moon.fill",
        }
    }

    /// Virtual asset path in [`crate::theme::phosphor_assets::AppAssets`]
    /// corresponding to this icon (`active = true` selects `-fill.svg` where
    /// specified in the approved 30-pair registry).
    #[must_use]
    pub const fn phosphor_asset_path(self, active: bool) -> &'static str {
        match (self, active) {
            (Self::Setup, _) => "icons/phosphor/magic-wand.svg",
            (Self::Components, false) => "icons/phosphor/package.svg",
            (Self::Components, true) => "icons/phosphor/package-fill.svg",
            (Self::Simulators, _) => "icons/phosphor/device-mobile-speaker.svg",
            (Self::AppleStore, false) => "icons/phosphor/hard-drive.svg",
            (Self::AppleStore, true) => "icons/phosphor/hard-drive-fill.svg",
            (Self::UploadSign, false) => "icons/phosphor/cloud-arrow-up.svg",
            (Self::UploadSign, true) => "icons/phosphor/cloud-arrow-up-fill.svg",
            (Self::ToolsMcp, false) => "icons/phosphor/wrench.svg",
            (Self::ToolsMcp, true) => "icons/phosphor/wrench-fill.svg",
            (Self::Settings, false) => "icons/phosphor/gear-fine.svg",
            (Self::Settings, true) => "icons/phosphor/gear-fine-fill.svg",
            (Self::About, false) => "icons/phosphor/info.svg",
            (Self::About, true) => "icons/phosphor/info-fill.svg",
            (Self::Doctor, _) => "icons/phosphor/stethoscope.svg",
            (Self::ContainerEngine, false) => "icons/phosphor/cube.svg",
            (Self::ContainerEngine, true) => "icons/phosphor/cube-fill.svg",
            (Self::ShellShims, false) => "icons/phosphor/terminal-window.svg",
            (Self::ShellShims, true) => "icons/phosphor/terminal-window-fill.svg",
            (Self::UsbDevice, _) => "icons/phosphor/usb.svg",
            (Self::Tailnet, _) => "icons/phosphor/wifi-high.svg",
            (Self::AppleKeyring, false) => "icons/phosphor/key.svg",
            (Self::AppleKeyring, true) => "icons/phosphor/key-fill.svg",
            (Self::Download, false) => "icons/phosphor/arrow-circle-down.svg",
            (Self::Download, true) => "icons/phosphor/arrow-circle-down-fill.svg",
            (Self::ImportFile, false) => "icons/phosphor/folder.svg",
            (Self::ImportFile, true) => "icons/phosphor/folder-fill.svg",
            (Self::BootStart, _) => "icons/phosphor/play-fill.svg",
            (Self::StandbyPause, _) => "icons/phosphor/pause-fill.svg",
            (Self::ShutdownStop, _) => "icons/phosphor/stop-fill.svg",
            (Self::Rollback, _) => "icons/phosphor/arrow-u-up-left.svg",
            (Self::PinVersion, false) => "icons/phosphor/push-pin.svg",
            (Self::PinVersion, true) => "icons/phosphor/push-pin-fill.svg",
            (Self::Refresh, _) => "icons/phosphor/arrows-clockwise.svg",
            (Self::Copy, false) => "icons/phosphor/copy.svg",
            (Self::Copy, true) => "icons/phosphor/copy-fill.svg",
            (Self::Search, _) => "icons/phosphor/magnifying-glass.svg",
            (Self::DeleteErase, false) => "icons/phosphor/trash.svg",
            (Self::DeleteErase, true) => "icons/phosphor/trash-fill.svg",
            (Self::ReadyOk, false) => "icons/phosphor/check-circle.svg",
            (Self::ReadyOk, true) => "icons/phosphor/check-circle-fill.svg",
            (Self::Warning, false) => "icons/phosphor/warning.svg",
            (Self::Warning, true) => "icons/phosphor/warning-fill.svg",
            (Self::Error, false) => "icons/phosphor/x-circle.svg",
            (Self::Error, true) => "icons/phosphor/x-circle-fill.svg",
            (Self::LightMode, false) => "icons/phosphor/sun.svg",
            (Self::LightMode, true) => "icons/phosphor/sun-fill.svg",
            (Self::DarkMode, false) => "icons/phosphor/moon.svg",
            (Self::DarkMode, true) => "icons/phosphor/moon-fill.svg",
        }
    }
}

/// Returns `true` when `name` is a safe single-segment symbol identifier (no separators or `..`).
#[must_use]
pub fn is_valid_symbol_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
}

/// Reads `<dir>/<symbol_name>.svg` from a regular non-symlink file capped at [`ICON_SVG_BYTES_MAX`].
#[must_use]
pub fn load_svg_override(dir: &Path, symbol_name: &str) -> Option<Arc<[u8]>> {
    if !is_valid_symbol_name(symbol_name) {
        return None;
    }
    let path = dir.join(format!("{symbol_name}.svg"));
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > ICON_SVG_BYTES_MAX {
        return None;
    }
    let file = File::open(&path).ok()?;
    let limit = usize::try_from(ICON_SVG_BYTES_MAX).ok()?;
    let mut buf = Vec::new();
    let read_res = file
        .take(ICON_SVG_BYTES_MAX.saturating_add(1))
        .read_to_end(&mut buf);
    if read_res.is_err() || buf.is_empty() || buf.len() > limit {
        return None;
    }
    Some(Arc::from(buf))
}

/// Preloaded runtime icon registry resolving bundled Phosphor (MIT) SVGs or
/// optional local `--sf-symbols` / `--sf` / `XTOOLBOX_ICON_SVG_DIR` SF Symbols SVG overrides.
#[derive(Debug, Clone, Default)]
pub struct IconRegistry {
    source_dir: Option<PathBuf>,
    entries: BTreeMap<String, Arc<[u8]>>,
}

/// Builds the ordered list of local SVG directories searched for `<sf-symbol>.svg` overrides.
#[must_use]
pub fn build_icon_svg_search_dirs(
    explicit_dir: Option<&Path>,
    prefer_sf: bool,
    data_dir: &Path,
    dev_sf_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |path: &Path| {
        if !path.as_os_str().is_empty() && !dirs.iter().any(|existing| existing == path) {
            dirs.push(path.to_path_buf());
        }
    };
    if let Some(dir) = explicit_dir {
        push_unique(dir);
    }
    if prefer_sf {
        let data_sf = data_dir.join("sf-symbols");
        push_unique(&data_sf);
        if let Some(dev_dir) = dev_sf_dir {
            push_unique(dev_dir);
        }
    }
    dirs
}

/// Builds default runtime SVG search directories (`--sf-symbols` first, then
/// `<DATA>/sf-symbols` and debug-only `assets/icons/sf-symbols` when `--sf` is enabled).
#[must_use]
pub fn default_icon_svg_search_dirs(
    explicit_dir: Option<&Path>,
    prefer_sf: bool,
    data_dir: &Path,
) -> Vec<PathBuf> {
    #[cfg(debug_assertions)]
    let dev_sf_dir = Some(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/assets/icons/sf-symbols"
    )));
    #[cfg(not(debug_assertions))]
    let dev_sf_dir: Option<&Path> = None;
    build_icon_svg_search_dirs(explicit_dir, prefer_sf, data_dir, dev_sf_dir)
}

fn load_svg_dir_entries(dir: &Path) -> BTreeMap<String, Arc<[u8]>> {
    let mut entries = BTreeMap::new();
    for app_icon in AppIcon::ALL {
        for active in [false, true] {
            let symbol = app_icon.sf_symbol_name(active);
            if !entries.contains_key(symbol)
                && let Some(bytes) = load_svg_override(dir, symbol)
            {
                entries.insert(symbol.to_owned(), bytes);
            }
        }
    }
    entries
}

impl IconRegistry {
    /// Preloads matching `AppIcon` SF Symbol SVGs from the first populated directory in `dirs`.
    #[must_use]
    pub fn preload_from_dirs(dirs: &[PathBuf], explicit_override: bool) -> Self {
        for dir in dirs {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let entries = load_svg_dir_entries(dir);
            if !entries.is_empty() {
                return Self {
                    source_dir: Some(dir.clone()),
                    entries,
                };
            }
        }
        Self {
            source_dir: explicit_override.then(|| dirs.first().cloned()).flatten(),
            entries: BTreeMap::new(),
        }
    }

    /// Preloads all 30 regular + active `AppIcon` SF Symbol SVGs from `dir` at
    /// startup so `render` performs zero disk I/O.
    #[must_use]
    pub fn preload(dir: Option<&Path>) -> Self {
        match dir.filter(|path| !path.as_os_str().is_empty()) {
            Some(path) => Self::preload_from_dirs(&[path.to_path_buf()], true),
            None => Self::default(),
        }
    }

    /// Concise human-readable status describing the active icon pack.
    #[must_use]
    pub fn source_label(&self) -> String {
        let Some(dir) = &self.source_dir else {
            return String::from("Phosphor Icons (MIT)");
        };
        if self.entries.is_empty() {
            String::from("Phosphor Icons (MIT) · override dir empty/unmatched")
        } else {
            format!(
                "SF Symbols SVG override ({} icons · {})",
                self.entries.len(),
                dir.display()
            )
        }
    }

    /// Builds a GPUI component [`Icon`] from local override bytes if loaded, or
    /// the bundled Phosphor SVG asset path via [`crate::theme::phosphor_assets::AppAssets`].
    #[must_use]
    pub fn icon(&self, app_icon: AppIcon, active: bool) -> Icon {
        let symbol = app_icon.sf_symbol_name(active);
        if let Some(bytes) = self.entries.get(symbol) {
            return Icon::default().data(bytes);
        }
        Icon::default().path(app_icon.phosphor_asset_path(active))
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::theme::phosphor_assets::load_phosphor_svg;

    #[test]
    fn all_30_app_icons_resolve_valid_symbols_and_bundled_phosphor_svgs() {
        assert_eq!(AppIcon::ALL.len(), 30);
        for app_icon in AppIcon::ALL {
            for active in [false, true] {
                let sf = app_icon.sf_symbol_name(active);
                assert!(
                    is_valid_symbol_name(sf),
                    "invalid SF symbol name '{sf}' for {app_icon:?}"
                );
                let path = app_icon.phosphor_asset_path(active);
                let bytes = load_phosphor_svg(path)
                    .unwrap_or_else(|| panic!("missing bundled Phosphor SVG: {path}"));
                let svg = std::str::from_utf8(bytes).unwrap();
                assert!(svg.contains("<svg"), "{path} must contain <svg");
            }
        }
    }

    #[test]
    fn symbol_name_validation_rejects_empty_and_path_traversal() {
        assert!(is_valid_symbol_name("gearshape.fill"));
        assert!(is_valid_symbol_name("arrow.down.circle"));

        assert!(!is_valid_symbol_name(""));
        assert!(!is_valid_symbol_name("../secret"));
        assert!(!is_valid_symbol_name("sub/icon"));
        assert!(!is_valid_symbol_name("sub\\icon"));
        assert!(!is_valid_symbol_name("foo..bar"));
        assert!(!is_valid_symbol_name("bad name"));
    }

    #[test]
    fn load_svg_override_enforces_size_type_and_symlink_guards() {
        let dir = TempDir::new().unwrap();
        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"></svg>"#;
        fs::write(dir.path().join("gearshape.svg"), svg).unwrap();
        fs::write(dir.path().join("empty.svg"), b"").unwrap();
        let huge = File::create(dir.path().join("huge.svg")).unwrap();
        huge.set_len(ICON_SVG_BYTES_MAX + 1).unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(
            dir.path().join("gearshape.svg"),
            dir.path().join("link.svg"),
        )
        .unwrap();

        assert_eq!(
            load_svg_override(dir.path(), "gearshape").as_deref(),
            Some(svg.as_slice())
        );
        assert!(load_svg_override(dir.path(), "empty").is_none());
        assert!(load_svg_override(dir.path(), "huge").is_none());
        assert!(load_svg_override(dir.path(), "missing").is_none());
        assert!(load_svg_override(dir.path(), "../gearshape").is_none());
        #[cfg(unix)]
        assert!(load_svg_override(dir.path(), "link").is_none());
    }

    #[test]
    fn preload_reports_source_labels_and_loads_matching_app_icons() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("gearshape.svg"), b"<svg/>").unwrap();
        fs::write(dir.path().join("gearshape.fill.svg"), b"<svg/>").unwrap();
        fs::write(dir.path().join("unrelated.svg"), b"<svg/>").unwrap();

        let default_registry = IconRegistry::preload(None);
        assert_eq!(default_registry.source_label(), "Phosphor Icons (MIT)");

        let empty_dir = TempDir::new().unwrap();
        let unmatched = IconRegistry::preload(Some(empty_dir.path()));
        assert_eq!(
            unmatched.source_label(),
            "Phosphor Icons (MIT) · override dir empty/unmatched"
        );

        let populated = IconRegistry::preload(Some(dir.path()));
        assert!(
            populated
                .source_label()
                .starts_with("SF Symbols SVG override (2 icons")
        );
        assert!(populated.entries.contains_key("gearshape"));
        assert!(populated.entries.contains_key("gearshape.fill"));
        assert!(!populated.entries.contains_key("unrelated"));

        let sf_dirs =
            build_icon_svg_search_dirs(Some(empty_dir.path()), true, dir.path(), Some(dir.path()));
        assert_eq!(sf_dirs.len(), 3);
        assert_eq!(sf_dirs[0], empty_dir.path());
        assert_eq!(sf_dirs[1], dir.path().join("sf-symbols"));
        assert_eq!(sf_dirs[2], dir.path());

        let fallback_populated = IconRegistry::preload_from_dirs(&sf_dirs, true);
        assert!(
            fallback_populated
                .source_label()
                .starts_with("SF Symbols SVG override (2 icons")
        );

        let sf_without_files =
            IconRegistry::preload_from_dirs(&[empty_dir.path().to_path_buf()], false);
        assert_eq!(sf_without_files.source_label(), "Phosphor Icons (MIT)");
    }
}
