//! Compiled-in SIL OFL 1.1 Linux typography assets (`Inter` + `Geist Mono`)
//! and bundled third-party license texts.

use std::borrow::Cow;

/// Full SIL Open Font License 1.1 text for the Inter typeface.
pub const INTER_OFL_TEXT: &str = include_str!("../../assets/fonts/bundled/inter/OFL.txt");

/// Full SIL Open Font License 1.1 text for the Geist Mono typeface.
pub const GEIST_MONO_OFL_TEXT: &str = include_str!("../../assets/fonts/bundled/geist-mono/OFL.txt");

/// MIT license text for bundled Phosphor SVG icons.
pub const PHOSPHOR_LICENSE_TEXT: &str = include_str!("../../assets/icons/phosphor/LICENSE");

#[cfg(not(target_os = "macos"))]
#[expect(
    clippy::large_include_file,
    reason = "bundled SIL OFL 1.1 Inter Regular static TTF for deterministic Linux UI typography"
)]
const INTER_REGULAR: &[u8] = include_bytes!("../../assets/fonts/bundled/inter/Inter-Regular.ttf");

#[cfg(not(target_os = "macos"))]
#[expect(
    clippy::large_include_file,
    reason = "bundled SIL OFL 1.1 Inter Medium static TTF for deterministic Linux UI typography"
)]
const INTER_MEDIUM: &[u8] = include_bytes!("../../assets/fonts/bundled/inter/Inter-Medium.ttf");

#[cfg(not(target_os = "macos"))]
#[expect(
    clippy::large_include_file,
    reason = "bundled SIL OFL 1.1 Inter SemiBold static TTF for deterministic Linux UI typography"
)]
const INTER_SEMIBOLD: &[u8] = include_bytes!("../../assets/fonts/bundled/inter/Inter-SemiBold.ttf");

#[cfg(not(target_os = "macos"))]
#[expect(
    clippy::large_include_file,
    reason = "bundled SIL OFL 1.1 Inter Bold static TTF for deterministic Linux UI typography"
)]
const INTER_BOLD: &[u8] = include_bytes!("../../assets/fonts/bundled/inter/Inter-Bold.ttf");

#[cfg(not(target_os = "macos"))]
#[expect(
    clippy::large_include_file,
    reason = "bundled SIL OFL 1.1 Geist Mono Regular static TTF for deterministic Linux monospace UI"
)]
const GEIST_MONO_REGULAR: &[u8] =
    include_bytes!("../../assets/fonts/bundled/geist-mono/GeistMono-Regular.ttf");

#[cfg(not(target_os = "macos"))]
#[expect(
    clippy::large_include_file,
    reason = "bundled SIL OFL 1.1 Geist Mono Medium static TTF for deterministic Linux monospace UI"
)]
const GEIST_MONO_MEDIUM: &[u8] =
    include_bytes!("../../assets/fonts/bundled/geist-mono/GeistMono-Medium.ttf");

/// Returns static OpenType (`TTF`) font slices compiled for Linux hosts.
///
/// On macOS, returns an empty `Vec` so native `.SystemUIFont` (`SF Pro` + `SF Mono`)
/// is used with zero bundled font bloat.
#[must_use]
pub fn bundled_linux_font_bytes() -> Vec<Cow<'static, [u8]>> {
    #[cfg(not(target_os = "macos"))]
    {
        vec![
            Cow::Borrowed(INTER_REGULAR),
            Cow::Borrowed(INTER_MEDIUM),
            Cow::Borrowed(INTER_SEMIBOLD),
            Cow::Borrowed(INTER_BOLD),
            Cow::Borrowed(GEIST_MONO_REGULAR),
            Cow::Borrowed(GEIST_MONO_MEDIUM),
        ]
    }
    #[cfg(target_os = "macos")]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_license_texts_are_populated() {
        assert!(INTER_OFL_TEXT.contains("SIL OPEN FONT LICENSE"));
        assert!(GEIST_MONO_OFL_TEXT.contains("SIL OPEN FONT LICENSE"));
        assert!(PHOSPHOR_LICENSE_TEXT.contains("MIT License"));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn bundled_linux_ttfs_carry_valid_sfnt_headers() {
        let slices = bundled_linux_font_bytes();
        assert_eq!(slices.len(), 6);
        for bytes in slices {
            assert!(bytes.len() > 100_000);
            assert_eq!(&bytes[..4], &[0x00, 0x01, 0x00, 0x00]);
        }
    }
}
