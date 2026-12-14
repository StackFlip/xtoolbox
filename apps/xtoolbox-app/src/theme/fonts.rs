//! Cross-platform UI and monospace typography resolution.
//!
//! - **macOS:** Uses native `.SystemUIFont` (`SF Pro`) and `SF Mono` (or `Menlo`).
//! - **Linux:** Registers bundled SIL OFL 1.1 `Inter` (`400/500/600/700`) and
//!   `Geist Mono` (`400/500`), while keeping `XTOOLBOX_UI_FONT` and bounded local
//!   font-directory overrides (`XTOOLBOX_FONT_DIR`, `DATA/fonts`, `<exe>/fonts`).

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use gpui_kit::{App, SharedString};

use crate::theme::bundled_fonts::bundled_linux_font_bytes;

/// Optional locally dropped licensed UI typeface family (`Suisse Screen`).
pub const UI_FONT_FAMILY: &str = "Suisse Screen";

/// Bundled SIL OFL 1.1 Linux UI typeface family (`Inter` v4.1).
pub const LINUX_BUNDLED_UI_FONT_FAMILY: &str = "Inter";

/// Bundled SIL OFL 1.1 Linux monospace typeface family (`Geist Mono` v1.10).
pub const LINUX_BUNDLED_MONO_FONT_FAMILY: &str = "Geist Mono";

/// GPUI platform alias for the native OS UI typeface (`SF Pro` on macOS).
pub const FALLBACK_FONT_FAMILY: &str = ".SystemUIFont";

/// Primary macOS monospace family.
pub const MACOS_MONO_FONT_FAMILY: &str = "SF Mono";

/// Secondary macOS monospace fallback family.
pub const MACOS_MONO_FALLBACK_FAMILY: &str = "Menlo";

/// Preferred local Apple UI font family names checked in priority order when `--sf` is active.
pub const SF_PRO_UI_CANDIDATES: &[&str] = &["SF Pro Text", "SF Pro", "SF Pro Display"];

/// Preferred local Apple monospace family names checked in priority order when `--sf` is active.
pub const SF_MONO_CANDIDATES: &[&str] = &[MACOS_MONO_FONT_FAMILY, MACOS_MONO_FALLBACK_FAMILY];

/// Generic monospace fallback family.
pub const FALLBACK_MONO_FONT_FAMILY: &str = "monospace";

/// Upper bound on font files loaded from any single search directory.
pub const FONT_FILES_MAX: usize = 16;

/// Upper bound on byte size for any single `.ttf` or `.otf` font file (8 MiB).
pub const FONT_FILE_BYTES_MAX: u64 = 8 * 1024 * 1024;

/// Maximum directory entries inspected when scanning a font folder.
const FONT_DIR_ENTRIES_MAX: usize = 128;

/// Origin from which the active UI font was resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FontSource {
    /// Selected explicitly via `--ui-font` or `XTOOLBOX_UI_FONT`.
    EnvOverride(String),
    /// Dev/test `--sf` (`XTOOLBOX_DEV_SF=1`) preset selecting a locally installed Apple UI font.
    DevSfPreset(String),
    /// Loaded from the explicit `XTOOLBOX_FONT_DIR` override.
    EnvDir(PathBuf),
    /// Loaded from `<DATA>/fonts`.
    DataDir(PathBuf),
    /// Loaded from `<exe-dir>/fonts`.
    ExeSiblingDir(PathBuf),
    /// Loaded from `assets/fonts` in a debug build.
    DevAssetsDir(PathBuf),
    /// Using bundled SIL OFL 1.1 `Inter` compiled for Linux.
    BundledLinux,
    /// Using the native platform system UI font (`.SystemUIFont` / `SF Pro`).
    SystemFallback,
}

impl FontSource {
    /// Concise human-readable description of where the active UI font came from.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::EnvOverride(name) => format!("UI override ({name})"),
            Self::DevSfPreset(name) => format!("Dev --sf preset ({name})"),
            Self::EnvDir(path) => format!("XTOOLBOX_FONT_DIR ({})", path.display()),
            Self::DataDir(path) => format!("DATA/fonts ({})", path.display()),
            Self::ExeSiblingDir(path) => format!("App fonts ({})", path.display()),
            Self::DevAssetsDir(path) => format!("Dev assets ({})", path.display()),
            Self::BundledLinux => String::from("Bundled Inter (SIL OFL 1.1)"),
            Self::SystemFallback => {
                if cfg!(target_os = "macos") {
                    String::from("macOS system UI (SF Pro)")
                } else {
                    String::from("Platform system UI fallback")
                }
            }
        }
    }
}

/// Runtime typography override options resolved from CLI flags and environment variables.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TypographyOptions<'a> {
    /// Prefer locally installed Apple `SF Pro` + `SF Mono` when available (`--sf` / `XTOOLBOX_DEV_SF=1`).
    pub prefer_sf: bool,
    /// Explicit UI font family override (`--ui-font` / `XTOOLBOX_UI_FONT`).
    pub ui_font_override: Option<&'a str>,
    /// Explicit monospace font family override (`--mono-font` / `XTOOLBOX_MONO_FONT`).
    pub mono_font_override: Option<&'a str>,
}

/// Active UI + monospace font families and provenance shown in settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypographyResolution {
    /// Resolved GPUI sans-serif UI font family name.
    pub ui_family: SharedString,
    /// Origin of `ui_family`.
    pub ui_source: FontSource,
    /// Resolved GPUI monospace font family name.
    pub mono_family: SharedString,
    /// Concise description of `mono_family` provenance.
    pub mono_source: String,
}

/// Builds the ordered list of runtime font directories without touching process globals.
#[must_use]
pub fn build_font_search_dirs(
    env_dir: Option<&Path>,
    data_dir: &Path,
    current_exe: Option<&Path>,
    dev_assets_dir: Option<&Path>,
) -> Vec<(FontSource, PathBuf)> {
    let mut dirs = Vec::new();
    if let Some(dir) = env_dir.filter(|p| !p.as_os_str().is_empty()) {
        dirs.push((FontSource::EnvDir(dir.to_path_buf()), dir.to_path_buf()));
    }
    let data_fonts = data_dir.join("fonts");
    dirs.push((FontSource::DataDir(data_fonts.clone()), data_fonts));
    if let Some(exe_fonts) = current_exe
        .and_then(Path::parent)
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.join("fonts"))
    {
        dirs.push((FontSource::ExeSiblingDir(exe_fonts.clone()), exe_fonts));
    }
    if let Some(dev_dir) = dev_assets_dir.filter(|p| !p.as_os_str().is_empty()) {
        dirs.push((
            FontSource::DevAssetsDir(dev_dir.to_path_buf()),
            dev_dir.to_path_buf(),
        ));
    }
    dirs
}

/// Builds the default search directories for optional local drop-in overrides
/// (including `assets/fonts` in debug builds; bundled fonts live under `assets/fonts/bundled/`).
#[must_use]
pub fn default_font_search_dirs(
    env_dir: Option<&Path>,
    data_dir: &Path,
    current_exe: Option<&Path>,
) -> Vec<(FontSource, PathBuf)> {
    #[cfg(debug_assertions)]
    let dev_assets = Some(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/assets/fonts"
    )));
    #[cfg(not(debug_assertions))]
    let dev_assets: Option<&Path> = None;
    build_font_search_dirs(env_dir, data_dir, current_exe, dev_assets)
}

/// Reads up to [`FONT_FILES_MAX`] non-symlink `.ttf`/`.otf` font files from `dir`,
/// rejecting empty or oversized files without failing on missing directories.
#[must_use]
pub fn collect_font_bytes_from_dir(dir: &Path) -> Vec<Cow<'static, [u8]>> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    for entry in entries.take(FONT_DIR_ENTRIES_MAX).flatten() {
        let path = entry.path();
        if is_supported_font_file(&path) {
            paths.push(path);
        }
    }
    paths.sort();
    let mut loaded = Vec::new();
    for path in paths.into_iter().take(FONT_FILES_MAX) {
        if let Some(bytes) = read_bounded_font_file(&path) {
            loaded.push(Cow::Owned(bytes));
        }
    }
    loaded
}

fn is_supported_font_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > FONT_FILE_BYTES_MAX {
        return false;
    }
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("ttf") || ext.eq_ignore_ascii_case("otf"))
}

fn read_bounded_font_file(path: &Path) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let limit = usize::try_from(FONT_FILE_BYTES_MAX).ok()?;
    let mut buf = Vec::new();
    let read_res = file
        .take(FONT_FILE_BYTES_MAX.saturating_add(1))
        .read_to_end(&mut buf);
    if read_res.is_err() || buf.is_empty() || buf.len() > limit {
        return None;
    }
    Some(buf)
}

fn has_font_family(cx: &App, family: &str) -> bool {
    cx.text_system()
        .all_font_names()
        .iter()
        .any(|name| name == family)
}

fn find_candidate(
    available_families: &[String],
    candidates: &[&'static str],
) -> Option<&'static str> {
    candidates
        .iter()
        .copied()
        .find(|candidate| available_families.iter().any(|family| family == *candidate))
}

/// Pure UI font selector supporting optional `--sf` (`SF Pro Text` / `SF Pro` / `SF Pro Display`)
/// preference while falling back to [`select_default_ui_font`].
#[must_use]
pub fn select_ui_font(
    available_families: &[String],
    prefer_sf: bool,
    is_macos: bool,
) -> (SharedString, FontSource) {
    if prefer_sf && let Some(family) = find_candidate(available_families, SF_PRO_UI_CANDIDATES) {
        return (family.into(), FontSource::DevSfPreset(family.to_owned()));
    }
    select_default_ui_font(available_families, is_macos)
}

/// Pure monospace font selector supporting `--mono-font`, `--sf` (`SF Mono` / `Menlo` on Linux),
/// and [`select_default_mono_font`].
#[must_use]
pub fn select_mono_font(
    available_families: &[String],
    mono_override: Option<&str>,
    prefer_sf: bool,
    is_macos: bool,
) -> (SharedString, String) {
    if let Some(name) = mono_override.map(str::trim).filter(|val| !val.is_empty())
        && available_families.iter().any(|family| family == name)
    {
        return (name.to_owned().into(), format!("Mono override ({name})"));
    }
    if prefer_sf
        && !is_macos
        && let Some(cand) = find_candidate(available_families, SF_MONO_CANDIDATES)
    {
        return (cand.into(), format!("Dev --sf preset ({cand})"));
    }
    select_default_mono_font(available_families, is_macos)
}

/// Pure platform selector for default UI font (`"Inter"` on Linux when available,
/// `.SystemUIFont` on macOS or when `Inter` is unavailable).
#[must_use]
pub fn select_default_ui_font(
    available_families: &[String],
    is_macos: bool,
) -> (SharedString, FontSource) {
    if !is_macos
        && available_families
            .iter()
            .any(|family| family == LINUX_BUNDLED_UI_FONT_FAMILY)
    {
        return (
            LINUX_BUNDLED_UI_FONT_FAMILY.into(),
            FontSource::BundledLinux,
        );
    }
    (FALLBACK_FONT_FAMILY.into(), FontSource::SystemFallback)
}

/// Pure platform selector for default monospace font (`"SF Mono"` / `"Menlo"` on
/// macOS, bundled `"Geist Mono"` on Linux).
#[must_use]
pub fn select_default_mono_font(
    available_families: &[String],
    is_macos: bool,
) -> (SharedString, String) {
    if is_macos {
        if available_families
            .iter()
            .any(|family| family == MACOS_MONO_FONT_FAMILY)
        {
            return (
                MACOS_MONO_FONT_FAMILY.into(),
                String::from("macOS system mono (SF Mono)"),
            );
        }
        if available_families
            .iter()
            .any(|family| family == MACOS_MONO_FALLBACK_FAMILY)
        {
            return (
                MACOS_MONO_FALLBACK_FAMILY.into(),
                String::from("macOS fallback mono (Menlo)"),
            );
        }
        return (
            FALLBACK_MONO_FONT_FAMILY.into(),
            String::from("Platform monospace"),
        );
    }

    if available_families
        .iter()
        .any(|family| family == LINUX_BUNDLED_MONO_FONT_FAMILY)
    {
        return (
            LINUX_BUNDLED_MONO_FONT_FAMILY.into(),
            String::from("Bundled Geist Mono (SIL OFL 1.1)"),
        );
    }
    (
        FALLBACK_MONO_FONT_FAMILY.into(),
        String::from("Platform monospace"),
    )
}

fn scan_font_dirs(
    cx: &mut App,
    search_dirs: &[(FontSource, PathBuf)],
    requested_override: Option<&str>,
) -> (bool, Option<FontSource>) {
    let mut suisse_source = None;
    for (source, dir) in search_dirs {
        let fonts = collect_font_bytes_from_dir(dir);
        if fonts.is_empty() {
            continue;
        }
        if cx.text_system().add_fonts(fonts).is_err() {
            continue;
        }
        if requested_override.is_some_and(|name| has_font_family(cx, name)) {
            return (true, suisse_source);
        }
        if suisse_source.is_none() && has_font_family(cx, UI_FONT_FAMILY) {
            suisse_source = Some(source.clone());
        }
    }
    (false, suisse_source)
}

/// Registers bundled SIL OFL Linux fonts (no-op on macOS), honors optional `--sf` /
/// `--ui-font` / `--mono-font` / `search_dirs` drop-ins, and resolves both UI and
/// monospace fonts cleanly.
pub fn load_typography(
    cx: &mut App,
    options: TypographyOptions<'_>,
    search_dirs: &[(FontSource, PathBuf)],
) -> TypographyResolution {
    let bundled = bundled_linux_font_bytes();
    if !bundled.is_empty() {
        drop(cx.text_system().add_fonts(bundled));
    }

    let (ui_family, ui_source) = resolve_ui_font(cx, options, search_dirs);
    let available = cx.text_system().all_font_names();
    let (mono_family, mono_source) = select_mono_font(
        &available,
        options.mono_font_override,
        options.prefer_sf,
        cfg!(target_os = "macos"),
    );

    TypographyResolution {
        ui_family,
        ui_source,
        mono_family,
        mono_source,
    }
}

fn resolve_ui_font(
    cx: &mut App,
    options: TypographyOptions<'_>,
    search_dirs: &[(FontSource, PathBuf)],
) -> (SharedString, FontSource) {
    let requested = options
        .ui_font_override
        .map(str::trim)
        .filter(|name| !name.is_empty());
    if let Some(name) = requested
        && has_font_family(cx, name)
    {
        return (
            name.to_owned().into(),
            FontSource::EnvOverride(name.to_owned()),
        );
    }

    let (override_loaded, dir_suisse_source) = scan_font_dirs(cx, search_dirs, requested);
    if override_loaded && let Some(name) = requested {
        return (
            name.to_owned().into(),
            FontSource::EnvOverride(name.to_owned()),
        );
    }

    let available = cx.text_system().all_font_names();
    if options.prefer_sf
        && let Some(family) = find_candidate(&available, SF_PRO_UI_CANDIDATES)
    {
        return (family.into(), FontSource::DevSfPreset(family.to_owned()));
    }
    if requested.is_none()
        && let Some(source) = dir_suisse_source
    {
        return (UI_FONT_FAMILY.into(), source);
    }

    select_default_ui_font(&available, cfg!(target_os = "macos"))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn search_dirs_preserve_priority_order_and_skip_empty_inputs() {
        let dirs = build_font_search_dirs(
            Some(Path::new("/tmp/override")),
            Path::new("/tmp/data"),
            Some(Path::new("/opt/bin/xtoolbox-app")),
            Some(Path::new("/repo/assets/fonts")),
        );
        assert_eq!(dirs.len(), 4);
        assert!(matches!(dirs[0].0, FontSource::EnvDir(_)));
        assert_eq!(dirs[1].1, PathBuf::from("/tmp/data/fonts"));
        assert_eq!(dirs[2].1, PathBuf::from("/opt/bin/fonts"));
        assert!(matches!(dirs[3].0, FontSource::DevAssetsDir(_)));
    }

    #[test]
    fn font_collection_ignores_missing_empty_oversize_nonfont_and_symlinks() {
        let dir = TempDir::new().unwrap();
        assert_eq!(
            collect_font_bytes_from_dir(&dir.path().join("missing")).len(),
            0
        );

        fs::write(dir.path().join("README.md"), b"not a font").unwrap();
        fs::write(dir.path().join("empty.ttf"), b"").unwrap();
        let big = File::create(dir.path().join("huge.ttf")).unwrap();
        big.set_len(FONT_FILE_BYTES_MAX + 1).unwrap();
        let target = dir.path().join("real_b.otf");
        fs::write(&target, b"OTTO-dummy").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, dir.path().join("link.ttf")).unwrap();

        let mut valid_a = File::create(dir.path().join("a.TTF")).unwrap();
        valid_a.write_all(b"ttf-bytes").unwrap();

        let loaded = collect_font_bytes_from_dir(dir.path());
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].as_ref(), b"ttf-bytes");
        assert_eq!(loaded[1].as_ref(), b"OTTO-dummy");
    }

    #[test]
    fn platform_selectors_choose_inter_plus_geist_mono_on_linux_and_sf_on_macos() {
        let linux_fonts = vec![
            String::from("Inter"),
            String::from("Geist Mono"),
            String::from("DejaVu Sans"),
        ];
        let (ui_fam, ui_src) = select_default_ui_font(&linux_fonts, false);
        assert_eq!(ui_fam.as_ref(), LINUX_BUNDLED_UI_FONT_FAMILY);
        assert_eq!(ui_src, FontSource::BundledLinux);

        let (mono_fam, mono_src) = select_default_mono_font(&linux_fonts, false);
        assert_eq!(mono_fam.as_ref(), LINUX_BUNDLED_MONO_FONT_FAMILY);
        assert!(mono_src.contains("Geist Mono"));

        let mac_fonts = vec![String::from("SF Mono"), String::from("Menlo")];
        let (mac_ui, mac_src) = select_default_ui_font(&linux_fonts, true);
        assert_eq!(mac_ui.as_ref(), FALLBACK_FONT_FAMILY);
        assert_eq!(mac_src, FontSource::SystemFallback);

        let (mac_mono, mac_mono_src) = select_default_mono_font(&mac_fonts, true);
        assert_eq!(mac_mono.as_ref(), MACOS_MONO_FONT_FAMILY);
        assert!(mac_mono_src.contains("SF Mono"));
    }

    #[test]
    fn sf_preset_and_mono_override_precedence_and_linux_fallback() {
        let with_sf = vec![
            String::from("Inter"),
            String::from("Geist Mono"),
            String::from("SF Pro Display"),
            String::from("SF Pro Text"),
            String::from("SF Mono"),
            String::from("JetBrains Mono"),
        ];
        let (ui_fam, ui_src) = select_ui_font(&with_sf, true, false);
        assert_eq!(ui_fam.as_ref(), "SF Pro Text");
        assert_eq!(ui_src, FontSource::DevSfPreset(String::from("SF Pro Text")));

        let (mono_fam, mono_src) = select_mono_font(&with_sf, None, true, false);
        assert_eq!(mono_fam.as_ref(), "SF Mono");
        assert!(mono_src.contains("--sf preset"));

        let (custom_mono, custom_mono_src) =
            select_mono_font(&with_sf, Some("JetBrains Mono"), true, false);
        assert_eq!(custom_mono.as_ref(), "JetBrains Mono");
        assert!(custom_mono_src.contains("JetBrains Mono"));

        let linux_only = vec![String::from("Inter"), String::from("Geist Mono")];
        let (fb_ui, fb_ui_src) = select_ui_font(&linux_only, true, false);
        assert_eq!(fb_ui.as_ref(), "Inter");
        assert_eq!(fb_ui_src, FontSource::BundledLinux);

        let (fb_mono, _) = select_mono_font(&linux_only, Some("MissingFont"), true, false);
        assert_eq!(fb_mono.as_ref(), "Geist Mono");
    }
}
