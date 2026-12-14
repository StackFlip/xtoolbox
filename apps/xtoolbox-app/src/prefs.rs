//! Persistent desktop appearance/accent preferences (`<CONFIG>/desktop.toml`)
//! and safe `DATA/bin` shim & update-channel configuration helpers.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use xtoolbox_core::atomic::{ensure_dir, read_bounded, remove_file_best_effort, write_atomic};
use xtoolbox_core::config::ToolboxConfig;
use xtoolbox_core::env_setup::set_bare_shims;
use xtoolbox_core::manifest::Channel;
use xtoolbox_core::paths::ToolboxPaths;
use xtoolbox_core::store::SHIM_RELATIVE_TARGET;
use xtoolbox_core::{CoreError, TOOLBOX_VERSION};

use crate::theme::cupertino::{AccentColor, AppearancePreference};

/// Maximum size accepted for `<CONFIG>/desktop.toml` (16 KiB).
pub const DESKTOP_PREFS_BYTES_MAX: u64 = 16_384;

/// Desktop-only UI preferences persisted in `<CONFIG>/desktop.toml`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopPrefs {
    /// Window light/dark/system appearance mode.
    #[serde(default)]
    pub appearance: AppearancePreference,
    /// Selected macOS system accent swatch.
    #[serde(default)]
    pub accent: AccentColor,
}

impl DesktopPrefs {
    /// Resolves `<CONFIG>/desktop.toml`.
    #[must_use]
    pub fn file_path(paths: &ToolboxPaths) -> PathBuf {
        paths.config_dir().join("desktop.toml")
    }

    /// Loads `<CONFIG>/desktop.toml`, returning [`DesktopPrefs::default`] when absent.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::FileTooLarge`], [`CoreError::ConfigParse`], or
    /// [`CoreError::Io`] on read or parse failure.
    pub fn load(paths: &ToolboxPaths) -> Result<Self, CoreError> {
        let path = Self::file_path(paths);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = read_bounded(&path, DESKTOP_PREFS_BYTES_MAX)?;
        let text = String::from_utf8(raw).map_err(|err| CoreError::ConfigParse {
            path: path.clone(),
            message: format!("invalid UTF-8: {err}"),
        })?;
        toml::from_str(&text).map_err(|err| CoreError::ConfigParse {
            path,
            message: err.to_string(),
        })
    }

    /// Atomically persists `<CONFIG>/desktop.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigInvalid`] or [`CoreError::Io`] on encode or write failure.
    pub fn save(&self, paths: &ToolboxPaths) -> Result<(), CoreError> {
        let rendered = toml::to_string_pretty(self).map_err(|err| CoreError::ConfigInvalid {
            message: format!("failed to encode desktop preferences: {err}"),
        })?;
        write_atomic(&Self::file_path(paths), rendered.as_bytes())
    }
}

/// Snapshot of managed CLI shims in `DATA/bin` and the active update track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShimInventory {
    /// Resolved `DATA/bin` directory.
    pub bin_dir: PathBuf,
    /// Whether `DATA/bin/xdev` points cleanly to `../current/bin/xtoolbox`.
    pub xdev_enabled: bool,
    /// Whether `DATA/bin/xsim` points cleanly to `../current/bin/xtoolbox`.
    pub xsim_enabled: bool,
    /// Whether bare `PATH` tool shims (`xtool`, `swift`, `simctl`) are enabled.
    pub bare_shims_enabled: bool,
    /// Effective release channel (`stable` or `nightly`).
    pub channel: Channel,
}

/// Returns `true` when `link_path` is a symlink targeting [`SHIM_RELATIVE_TARGET`].
#[must_use]
pub fn is_managed_shim_present(link_path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(link_path) else {
        return false;
    };
    if !meta.file_type().is_symlink() {
        return false;
    }
    fs::read_link(link_path).is_ok_and(|target| target == Path::new(SHIM_RELATIVE_TARGET))
}

/// Inspects `DATA/bin` and `CONFIG/config.toml` to build a [`ShimInventory`].
///
/// # Errors
///
/// Propagates `CONFIG/config.toml` load or validation errors.
pub fn inspect_shims(paths: &ToolboxPaths) -> Result<ShimInventory, CoreError> {
    let config = ToolboxConfig::load(paths)?;
    Ok(ShimInventory {
        bin_dir: paths.bin_dir(),
        xdev_enabled: is_managed_shim_present(&paths.shim_path("xdev")),
        xsim_enabled: is_managed_shim_present(&paths.shim_path("xsim")),
        bare_shims_enabled: config.bare_shims,
        channel: config.effective_channel(TOOLBOX_VERSION),
    })
}

/// Enables or disables a named managed shim (`"xdev"` or `"xsim"`) in `DATA/bin`.
///
/// Refuses to overwrite or delete any non-symlink user-owned file sitting at
/// the shim path.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] for unsupported shim names or conflicting
/// non-managed files, or [`CoreError::Io`] on filesystem failure.
pub fn set_named_shim(
    paths: &ToolboxPaths,
    shim_name: &str,
    enabled: bool,
) -> Result<bool, CoreError> {
    if !matches!(shim_name, "xdev" | "xsim") {
        return Err(CoreError::ConfigInvalid {
            message: format!("unsupported shim toggle '{shim_name}'; expected 'xdev' or 'xsim'"),
        });
    }
    let link = paths.shim_path(shim_name);
    let target = Path::new(SHIM_RELATIVE_TARGET);
    ensure_managed_or_absent(&link, target, shim_name)?;

    if enabled {
        ensure_dir(&paths.bin_dir())?;
        #[cfg(unix)]
        xtoolbox_core::atomic::swap_symlink_atomic(&link, target)?;
        #[cfg(not(unix))]
        return Err(CoreError::ConfigInvalid {
            message: String::from("symlink shims are only supported on Unix hosts"),
        });
        return Ok(true);
    }

    if fs::symlink_metadata(&link).is_ok() {
        remove_file_best_effort(&link);
    }
    Ok(false)
}

fn ensure_managed_or_absent(
    link: &Path,
    expected_target: &Path,
    name: &str,
) -> Result<(), CoreError> {
    match fs::symlink_metadata(link) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::io("stat shim path", link, &err)),
        Ok(meta) => {
            if !meta.file_type().is_symlink() {
                return Err(CoreError::ConfigInvalid {
                    message: format!(
                        "refusing to modify non-symlink file at '{}' for '{name}' shim",
                        link.display()
                    ),
                });
            }
            let current = fs::read_link(link)
                .map_err(|err| CoreError::io("read shim symlink", link, &err))?;
            if current != expected_target {
                return Err(CoreError::ConfigInvalid {
                    message: format!(
                        "refusing to replace external symlink '{}' (-> '{}')",
                        link.display(),
                        current.display()
                    ),
                });
            }
            Ok(())
        }
    }
}

/// Toggles optional bare tool shims (`xtool`, `swift`, `simctl`) while preserving
/// the current enabled/disabled state of `xdev` and `xsim`.
///
/// # Errors
///
/// Returns [`CoreError`] on config, snippet, or symlink errors.
pub fn set_bare_shims_preserving_named(
    paths: &ToolboxPaths,
    enabled: bool,
) -> Result<ShimInventory, CoreError> {
    let prior = inspect_shims(paths)?;
    let _outcome = set_bare_shims(paths, enabled)?;
    if !prior.xdev_enabled {
        set_named_shim(paths, "xdev", false)?;
    }
    if !prior.xsim_enabled {
        set_named_shim(paths, "xsim", false)?;
    }
    inspect_shims(paths)
}

/// Persists the selected update release track (`stable` or `nightly`) to `CONFIG/config.toml`.
///
/// # Errors
///
/// Propagates [`ToolboxConfig`] load, validation, or save errors.
pub fn set_update_channel(paths: &ToolboxPaths, channel: Channel) -> Result<Channel, CoreError> {
    let mut config = ToolboxConfig::load(paths)?;
    config.channel = Some(channel);
    config.save(paths)?;
    Ok(channel)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use xtoolbox_core::paths::EnvSnapshot;

    use super::*;

    fn temp_paths() -> (TempDir, ToolboxPaths) {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        (dir, paths)
    }

    #[test]
    fn desktop_prefs_defaults_round_trip_and_reject_unknown_or_oversize() {
        let (_dir, paths) = temp_paths();
        assert_eq!(DesktopPrefs::load(&paths).unwrap(), DesktopPrefs::default());

        let custom = DesktopPrefs {
            appearance: AppearancePreference::Dark,
            accent: AccentColor::Purple,
        };
        custom.save(&paths).unwrap();
        assert_eq!(DesktopPrefs::load(&paths).unwrap(), custom);

        write_atomic(&DesktopPrefs::file_path(&paths), b"unknown = 42\n").unwrap();
        assert!(matches!(
            DesktopPrefs::load(&paths),
            Err(CoreError::ConfigParse { .. })
        ));

        let oversized = vec![b'#'; usize::try_from(DESKTOP_PREFS_BYTES_MAX + 1).unwrap()];
        write_atomic(&DesktopPrefs::file_path(&paths), &oversized).unwrap();
        assert!(matches!(
            DesktopPrefs::load(&paths),
            Err(CoreError::FileTooLarge { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn named_shims_toggle_safely_and_refuse_non_managed_targets() {
        let (_dir, paths) = temp_paths();

        assert!(set_named_shim(&paths, "xdev", true).unwrap());
        assert!(set_named_shim(&paths, "xsim", true).unwrap());
        let inv = inspect_shims(&paths).unwrap();
        assert!(inv.xdev_enabled);
        assert!(inv.xsim_enabled);

        assert!(!set_named_shim(&paths, "xsim", false).unwrap());
        let after_off = inspect_shims(&paths).unwrap();
        assert!(after_off.xdev_enabled);
        assert!(!after_off.xsim_enabled);

        // Preserve disabled xsim when toggling bare shims.
        let after_bare = set_bare_shims_preserving_named(&paths, true).unwrap();
        assert!(after_bare.bare_shims_enabled);
        assert!(after_bare.xdev_enabled);
        assert!(!after_bare.xsim_enabled);
        assert!(is_managed_shim_present(&paths.shim_path("xtool")));

        // Negative cases: unsupported name & regular file collision.
        assert!(set_named_shim(&paths, "../evil", true).is_err());
        assert!(set_named_shim(&paths, "xtoolbox", true).is_err());

        fs::write(paths.shim_path("xsim"), b"user-script").unwrap();
        assert!(set_named_shim(&paths, "xsim", true).is_err());
        assert!(set_named_shim(&paths, "xsim", false).is_err());
    }

    #[test]
    fn update_channel_persists_to_config_toml() {
        let (_dir, paths) = temp_paths();
        assert_eq!(
            set_update_channel(&paths, Channel::Nightly).unwrap(),
            Channel::Nightly
        );
        assert_eq!(inspect_shims(&paths).unwrap().channel, Channel::Nightly);
        assert_eq!(
            set_update_channel(&paths, Channel::Stable).unwrap(),
            Channel::Stable
        );
        assert_eq!(inspect_shims(&paths).unwrap().channel, Channel::Stable);
    }
}
