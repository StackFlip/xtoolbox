//! Embedded Phosphor (MIT) SVG icons and unified [`gpui_kit::AssetSource`]
//! composing bundled Phosphor icons with `gpui-kit-assets` defaults.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use gpui_kit::{
    App, AssetSource, Image, ImageFormat, ImageSource, RenderImage, Result, SharedString,
};

/// Virtual asset path for the full-color Toolcat application icon.
pub const BRAND_ICON_ASSET_PATH: &str = "brand/xtoolbox.svg";

const HIDPI_SCALE_THRESHOLD: f32 = 1.15;

const BRAND_ICON_PNG_22: &[u8] = include_bytes!("../../assets/brand/xtoolbox-22.png");
const BRAND_ICON_PNG_44: &[u8] = include_bytes!("../../assets/brand/xtoolbox-44.png");
const BRAND_ICON_PNG_56: &[u8] = include_bytes!("../../assets/brand/xtoolbox-56.png");
const BRAND_ICON_PNG_112: &[u8] = include_bytes!("../../assets/brand/xtoolbox-112.png");
const BRAND_ICON_PNG_80: &[u8] = include_bytes!("../../assets/brand/xtoolbox-80.png");
const BRAND_ICON_PNG_160: &[u8] = include_bytes!("../../assets/brand/xtoolbox-160.png");

const BRAND_ICON_SVG: &[u8] = include_bytes!("../../../../assets/brand/xtoolbox.svg");

/// Exact Toolcat icon placement sizes rendered with `1×` and `2×` pre-scaled
/// `PNG`s so `gpui` draws 1:1 texels without un-mipmapped downscale aliasing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrandIconSize {
    /// `22×22` logical sidebar header mark (`22px` @ 1×, `44px` @ 2×).
    Sidebar22,
    /// `56×56` logical About identity mark (`56px` @ 1×, `112px` @ 2×).
    About56,
    /// `80×80` logical Welcome hero mark (`80px` @ 1×, `160px` @ 2×).
    Welcome80,
}

impl BrandIconSize {
    /// Logical display size in CSS pixels.
    #[must_use]
    pub const fn logical_px(self) -> f32 {
        match self {
            Self::Sidebar22 => 22.0,
            Self::About56 => 56.0,
            Self::Welcome80 => 80.0,
        }
    }

    /// Exact physical bitmap width/height for `1×` or `2×` display scale.
    #[must_use]
    pub const fn pixel_size(self, hidpi: bool) -> u32 {
        match (self, hidpi) {
            (Self::Sidebar22, false) => 22,
            (Self::Sidebar22, true) => 44,
            (Self::About56, false) => 56,
            (Self::About56, true) => 112,
            (Self::Welcome80, false) => 80,
            (Self::Welcome80, true) => 160,
        }
    }

    /// Embedded pre-rendered `PNG` bytes for `1×` or `2×` display scale.
    #[must_use]
    pub const fn png_bytes(self, hidpi: bool) -> &'static [u8] {
        match (self, hidpi) {
            (Self::Sidebar22, false) => BRAND_ICON_PNG_22,
            (Self::Sidebar22, true) => BRAND_ICON_PNG_44,
            (Self::About56, false) => BRAND_ICON_PNG_56,
            (Self::About56, true) => BRAND_ICON_PNG_112,
            (Self::Welcome80, false) => BRAND_ICON_PNG_80,
            (Self::Welcome80, true) => BRAND_ICON_PNG_160,
        }
    }
}

/// Pre-decoded `1×` and `2×` Toolcat [`RenderImage`] textures ready for
/// synchronous frame-0 `img(...)` painting without downscale aliasing.
#[derive(Clone)]
pub struct PreloadedBrandIcon {
    sidebar_1x: Arc<RenderImage>,
    sidebar_2x: Arc<RenderImage>,
    about_1x: Arc<RenderImage>,
    about_2x: Arc<RenderImage>,
    welcome_1x: Arc<RenderImage>,
    welcome_2x: Arc<RenderImage>,
}

fn decode_brand_png(bytes: &[u8], cx: &App) -> Option<Arc<RenderImage>> {
    Image::from_bytes(ImageFormat::Png, bytes.to_vec())
        .to_image_data(cx.svg_renderer())
        .ok()
}

impl PreloadedBrandIcon {
    /// Synchronously decodes all `1×` and `2×` brand `PNG` textures once at
    /// window startup so `img(...)` paints crisp 1:1 texels on frame 0.
    #[must_use]
    pub fn preload(cx: &App) -> Option<Self> {
        Some(Self {
            sidebar_1x: decode_brand_png(BRAND_ICON_PNG_22, cx)?,
            sidebar_2x: decode_brand_png(BRAND_ICON_PNG_44, cx)?,
            about_1x: decode_brand_png(BRAND_ICON_PNG_56, cx)?,
            about_2x: decode_brand_png(BRAND_ICON_PNG_112, cx)?,
            welcome_1x: decode_brand_png(BRAND_ICON_PNG_80, cx)?,
            welcome_2x: decode_brand_png(BRAND_ICON_PNG_160, cx)?,
        })
    }

    /// Returns a synchronous [`ImageSource::Render`] handle matched to `size`
    /// and the active display `scale_factor`.
    #[must_use]
    pub fn image_source(&self, size: BrandIconSize, scale_factor: f32) -> ImageSource {
        let hidpi = scale_factor > HIDPI_SCALE_THRESHOLD;
        let image = match (size, hidpi) {
            (BrandIconSize::Sidebar22, false) => &self.sidebar_1x,
            (BrandIconSize::Sidebar22, true) => &self.sidebar_2x,
            (BrandIconSize::About56, false) => &self.about_1x,
            (BrandIconSize::About56, true) => &self.about_2x,
            (BrandIconSize::Welcome80, false) => &self.welcome_1x,
            (BrandIconSize::Welcome80, true) => &self.welcome_2x,
        };
        ImageSource::Render(Arc::clone(image))
    }
}

impl fmt::Debug for PreloadedBrandIcon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreloadedBrandIcon")
            .field("welcome_1x", &self.welcome_1x.id)
            .field("welcome_2x", &self.welcome_2x.id)
            .finish_non_exhaustive()
    }
}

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

    #[test]
    fn bundled_brand_pngs_match_exact_1x_and_2x_dimensions() {
        for size in [
            BrandIconSize::Sidebar22,
            BrandIconSize::About56,
            BrandIconSize::Welcome80,
        ] {
            for hidpi in [false, true] {
                let bytes = size.png_bytes(hidpi);
                let expected = size.pixel_size(hidpi);
                assert!(
                    bytes.len() < 32 * 1024,
                    "{size:?} (hidpi={hidpi}) exceeded 32 KiB"
                );
                assert_eq!(
                    bytes.get(..8),
                    Some(&[0x89_u8, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a][..])
                );
                assert_eq!(bytes.get(12..16), Some(&b"IHDR"[..]));
                let width = bytes
                    .get(16..20)
                    .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
                    .map(u32::from_be_bytes);
                let height = bytes
                    .get(20..24)
                    .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
                    .map(u32::from_be_bytes);
                assert_eq!(width, Some(expected));
                assert_eq!(height, Some(expected));
            }
        }
    }
}
