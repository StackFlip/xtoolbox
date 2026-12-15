//! Embedded Phosphor (MIT) SVG icons and unified [`gpui_kit::AssetSource`]
//! composing bundled Phosphor icons with `gpui-kit-assets` defaults.

use std::borrow::Cow;

use gpui_kit::{AssetSource, Result, SharedString};

/// Virtual asset path for the full-color Toolcat application icon.
pub const BRAND_ICON_ASSET_PATH: &str = "brand/xtoolbox.svg";

const BRAND_ICON_SVG: &[u8] = include_bytes!("../../../../assets/brand/xtoolbox.svg");

const PHOSPHOR_ASSETS: &[(&str, &[u8])] = &[
    (
        "icons/phosphor/arrow-circle-down.svg",
        include_bytes!("../../assets/icons/phosphor/arrow-circle-down.svg"),
    ),
    (
        "icons/phosphor/arrow-circle-down-fill.svg",
        include_bytes!("../../assets/icons/phosphor/arrow-circle-down-fill.svg"),
    ),
    (
        "icons/phosphor/arrow-u-up-left.svg",
        include_bytes!("../../assets/icons/phosphor/arrow-u-up-left.svg"),
    ),
    (
        "icons/phosphor/arrows-clockwise.svg",
        include_bytes!("../../assets/icons/phosphor/arrows-clockwise.svg"),
    ),
    (
        "icons/phosphor/check-circle.svg",
        include_bytes!("../../assets/icons/phosphor/check-circle.svg"),
    ),
    (
        "icons/phosphor/check-circle-fill.svg",
        include_bytes!("../../assets/icons/phosphor/check-circle-fill.svg"),
    ),
    (
        "icons/phosphor/cloud-arrow-up.svg",
        include_bytes!("../../assets/icons/phosphor/cloud-arrow-up.svg"),
    ),
    (
        "icons/phosphor/cloud-arrow-up-fill.svg",
        include_bytes!("../../assets/icons/phosphor/cloud-arrow-up-fill.svg"),
    ),
    (
        "icons/phosphor/copy.svg",
        include_bytes!("../../assets/icons/phosphor/copy.svg"),
    ),
    (
        "icons/phosphor/copy-fill.svg",
        include_bytes!("../../assets/icons/phosphor/copy-fill.svg"),
    ),
    (
        "icons/phosphor/cube.svg",
        include_bytes!("../../assets/icons/phosphor/cube.svg"),
    ),
    (
        "icons/phosphor/cube-fill.svg",
        include_bytes!("../../assets/icons/phosphor/cube-fill.svg"),
    ),
    (
        "icons/phosphor/device-mobile-speaker.svg",
        include_bytes!("../../assets/icons/phosphor/device-mobile-speaker.svg"),
    ),
    (
        "icons/phosphor/device-mobile-speaker-fill.svg",
        include_bytes!("../../assets/icons/phosphor/device-mobile-speaker-fill.svg"),
    ),
    (
        "icons/phosphor/folder.svg",
        include_bytes!("../../assets/icons/phosphor/folder.svg"),
    ),
    (
        "icons/phosphor/folder-fill.svg",
        include_bytes!("../../assets/icons/phosphor/folder-fill.svg"),
    ),
    (
        "icons/phosphor/gear-fine.svg",
        include_bytes!("../../assets/icons/phosphor/gear-fine.svg"),
    ),
    (
        "icons/phosphor/gear-fine-fill.svg",
        include_bytes!("../../assets/icons/phosphor/gear-fine-fill.svg"),
    ),
    (
        "icons/phosphor/hard-drive.svg",
        include_bytes!("../../assets/icons/phosphor/hard-drive.svg"),
    ),
    (
        "icons/phosphor/hard-drive-fill.svg",
        include_bytes!("../../assets/icons/phosphor/hard-drive-fill.svg"),
    ),
    (
        "icons/phosphor/info.svg",
        include_bytes!("../../assets/icons/phosphor/info.svg"),
    ),
    (
        "icons/phosphor/info-fill.svg",
        include_bytes!("../../assets/icons/phosphor/info-fill.svg"),
    ),
    (
        "icons/phosphor/key.svg",
        include_bytes!("../../assets/icons/phosphor/key.svg"),
    ),
    (
        "icons/phosphor/key-fill.svg",
        include_bytes!("../../assets/icons/phosphor/key-fill.svg"),
    ),
    (
        "icons/phosphor/magic-wand.svg",
        include_bytes!("../../assets/icons/phosphor/magic-wand.svg"),
    ),
    (
        "icons/phosphor/magic-wand-fill.svg",
        include_bytes!("../../assets/icons/phosphor/magic-wand-fill.svg"),
    ),
    (
        "icons/phosphor/magnifying-glass.svg",
        include_bytes!("../../assets/icons/phosphor/magnifying-glass.svg"),
    ),
    (
        "icons/phosphor/moon.svg",
        include_bytes!("../../assets/icons/phosphor/moon.svg"),
    ),
    (
        "icons/phosphor/moon-fill.svg",
        include_bytes!("../../assets/icons/phosphor/moon-fill.svg"),
    ),
    (
        "icons/phosphor/package.svg",
        include_bytes!("../../assets/icons/phosphor/package.svg"),
    ),
    (
        "icons/phosphor/package-fill.svg",
        include_bytes!("../../assets/icons/phosphor/package-fill.svg"),
    ),
    (
        "icons/phosphor/pause-fill.svg",
        include_bytes!("../../assets/icons/phosphor/pause-fill.svg"),
    ),
    (
        "icons/phosphor/play-fill.svg",
        include_bytes!("../../assets/icons/phosphor/play-fill.svg"),
    ),
    (
        "icons/phosphor/push-pin.svg",
        include_bytes!("../../assets/icons/phosphor/push-pin.svg"),
    ),
    (
        "icons/phosphor/push-pin-fill.svg",
        include_bytes!("../../assets/icons/phosphor/push-pin-fill.svg"),
    ),
    (
        "icons/phosphor/stethoscope.svg",
        include_bytes!("../../assets/icons/phosphor/stethoscope.svg"),
    ),
    (
        "icons/phosphor/stop-fill.svg",
        include_bytes!("../../assets/icons/phosphor/stop-fill.svg"),
    ),
    (
        "icons/phosphor/sun.svg",
        include_bytes!("../../assets/icons/phosphor/sun.svg"),
    ),
    (
        "icons/phosphor/sun-fill.svg",
        include_bytes!("../../assets/icons/phosphor/sun-fill.svg"),
    ),
    (
        "icons/phosphor/terminal-window.svg",
        include_bytes!("../../assets/icons/phosphor/terminal-window.svg"),
    ),
    (
        "icons/phosphor/terminal-window-fill.svg",
        include_bytes!("../../assets/icons/phosphor/terminal-window-fill.svg"),
    ),
    (
        "icons/phosphor/trash.svg",
        include_bytes!("../../assets/icons/phosphor/trash.svg"),
    ),
    (
        "icons/phosphor/trash-fill.svg",
        include_bytes!("../../assets/icons/phosphor/trash-fill.svg"),
    ),
    (
        "icons/phosphor/usb.svg",
        include_bytes!("../../assets/icons/phosphor/usb.svg"),
    ),
    (
        "icons/phosphor/warning.svg",
        include_bytes!("../../assets/icons/phosphor/warning.svg"),
    ),
    (
        "icons/phosphor/warning-fill.svg",
        include_bytes!("../../assets/icons/phosphor/warning-fill.svg"),
    ),
    (
        "icons/phosphor/wifi-high.svg",
        include_bytes!("../../assets/icons/phosphor/wifi-high.svg"),
    ),
    (
        "icons/phosphor/wrench.svg",
        include_bytes!("../../assets/icons/phosphor/wrench.svg"),
    ),
    (
        "icons/phosphor/wrench-fill.svg",
        include_bytes!("../../assets/icons/phosphor/wrench-fill.svg"),
    ),
    (
        "icons/phosphor/x-circle.svg",
        include_bytes!("../../assets/icons/phosphor/x-circle.svg"),
    ),
    (
        "icons/phosphor/x-circle-fill.svg",
        include_bytes!("../../assets/icons/phosphor/x-circle-fill.svg"),
    ),
];

/// Looks up one embedded Phosphor SVG asset by virtual path (for example
/// `"icons/phosphor/gear-fine.svg"`).
#[must_use]
pub fn load_phosphor_svg(path: &str) -> Option<&'static [u8]> {
    PHOSPHOR_ASSETS
        .iter()
        .find(|(entry, _)| *entry == path)
        .map(|(_, bytes)| *bytes)
}

/// Lists embedded Phosphor SVG asset paths matching `prefix`.
#[must_use]
pub fn list_phosphor_paths(prefix: &str) -> Vec<SharedString> {
    PHOSPHOR_ASSETS
        .iter()
        .filter(|(entry, _)| entry.starts_with(prefix))
        .map(|(entry, _)| SharedString::from(*entry))
        .collect()
}

/// Combined desktop asset source serving embedded Phosphor SVGs alongside
/// `gpui-kit`'s default component assets.
#[derive(Debug, Clone, Copy, Default)]
pub struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path.is_empty() {
            return Ok(None);
        }
        if path == BRAND_ICON_ASSET_PATH {
            return Ok(Some(Cow::Borrowed(BRAND_ICON_SVG)));
        }
        if let Some(bytes) = load_phosphor_svg(path) {
            return Ok(Some(Cow::Borrowed(bytes)));
        }
        gpui_kit::assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut combined = list_phosphor_paths(path);
        if BRAND_ICON_ASSET_PATH.starts_with(path) {
            combined.push(SharedString::from(BRAND_ICON_ASSET_PATH));
        }
        combined.extend(gpui_kit::assets::Assets.list(path)?);
        Ok(combined)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_phosphor_svgs_are_non_empty_and_load_via_app_assets() {
        assert_eq!(PHOSPHOR_ASSETS.len(), 51);
        for (path, _) in PHOSPHOR_ASSETS {
            let loaded = AppAssets
                .load(path)
                .expect("asset load should succeed")
                .expect("bundled asset should exist");
            let text = std::str::from_utf8(&loaded).unwrap();
            assert!(text.contains("<svg"), "{path} must contain <svg");
        }
        assert_eq!(list_phosphor_paths("icons/phosphor/").len(), 51);
        assert!(AppAssets.load("").unwrap().is_none());
    }

    #[test]
    fn brand_icon_loads_and_lists_via_app_assets() {
        let loaded = AppAssets
            .load(BRAND_ICON_ASSET_PATH)
            .expect("brand asset load should succeed")
            .expect("brand asset should exist");
        let text = std::str::from_utf8(&loaded).unwrap();
        assert!(text.contains("<svg"));
        assert!(text.contains("viewBox=\"0 0 1024 1024\""));
        assert!(text.contains("Toolcat"));

        let listed = AppAssets
            .list("brand/")
            .expect("brand asset listing should succeed");
        assert!(listed.contains(&SharedString::from(BRAND_ICON_ASSET_PATH)));
    }
}
