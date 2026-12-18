//! Persistent desktop appearance/accent preferences (`<CONFIG>/desktop.toml`)
//! and safe `DATA/bin` shim & update-channel configuration helpers.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use xtoolbox_core::apple_catalog::ArchFilter;
use xtoolbox_core::atomic::{ensure_dir, read_bounded, remove_file_best_effort, write_atomic};
use xtoolbox_core::config::ToolboxConfig;
use xtoolbox_core::env_setup::{EnvSetupOptions, EnvSetupOutcome, set_bare_shims, setup_env};
use xtoolbox_core::manifest::Channel;
use xtoolbox_core::paths::ToolboxPaths;
#[cfg(unix)]
use xtoolbox_core::store::ComponentStore;
use xtoolbox_core::store::{SHIM_RELATIVE_TARGET, ensure_managed_shim_or_absent};
use xtoolbox_core::xsim::{ContainerEngine, normalize_ios_runtime_preference};
use xtoolbox_core::{CoreError, TOOLBOX_VERSION};

use crate::theme::cupertino::{AccentPreference, AppearancePreference};

/// Maximum size accepted for `<CONFIG>/desktop.toml` (16 KiB).
pub const DESKTOP_PREFS_BYTES_MAX: u64 = 16_384;

/// Desktop-only UI preferences persisted in `<CONFIG>/desktop.toml`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopPrefs {
    /// Window light/dark/system appearance mode.
    #[serde(default)]
    pub appearance: AppearancePreference,
    /// Selected accent preference (`system`, preset swatch name, or `#RRGGBB`).
    #[serde(default)]
    pub accent: AccentPreference,
    /// Persisted Setup Assistant dismissal (`Skip Setup` or `Finish`).
    #[serde(default)]
    pub setup_dismissed: bool,
    /// Last authenticated Apple Account email identifier (non-secret; cookies live in OS keyring).
    #[serde(default)]
    pub apple_account: Option<String>,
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

/// Snapshot of managed CLI shims in `DATA/bin` and the active update channel.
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
    ensure_managed_shim_or_absent(&link, shim_name)?;
    #[cfg(not(unix))]
    if enabled {
        return Err(CoreError::ConfigInvalid {
            message: String::from("symlink shims are only supported on Unix hosts"),
        });
    }

    let mut config = ToolboxConfig::load(paths)?;
    if shim_name == "xdev" {
        config.xdev_shim = enabled;
    } else {
        config.xsim_shim = enabled;
    }
    config.save(paths)?;

    if enabled {
        ensure_dir(&paths.bin_dir())?;
        #[cfg(unix)]
        xtoolbox_core::atomic::swap_symlink_atomic(&link, Path::new(SHIM_RELATIVE_TARGET))?;
        return Ok(true);
    }

    if fs::symlink_metadata(&link).is_ok() {
        remove_file_best_effort(&link);
    }
    Ok(false)
}

/// Synchronizes default `DATA/bin` CLI shims (`xtoolbox`, `xdev`, `xsim`) and optional
/// bare shims according to the persisted [`ToolboxConfig`] policy.
///
/// # Errors
///
/// Returns [`CoreError`] on config read errors, non-managed file conflicts, or symlink errors.
pub fn sync_cli_shims(paths: &ToolboxPaths) -> Result<ShimInventory, CoreError> {
    let config = ToolboxConfig::load(paths)?;
    #[cfg(unix)]
    ComponentStore::new(paths).sync_shims_with_policy(config.shim_policy())?;
    #[cfg(not(unix))]
    let _ = config;
    inspect_shims(paths)
}

/// Toggles optional bare tool shims (`xtool`, `swift`, `simctl`) while preserving
/// the persisted enabled/disabled policy of `xdev` and `xsim`.
///
/// # Errors
///
/// Returns [`CoreError`] on config, snippet, or symlink errors.
pub fn set_bare_shims_preserving_named(
    paths: &ToolboxPaths,
    enabled: bool,
) -> Result<ShimInventory, CoreError> {
    let _outcome = set_bare_shims(paths, enabled)?;
    inspect_shims(paths)
}

/// Persists the selected update release channel (`stable` or `nightly`) to `CONFIG/config.toml`.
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

/// Updates `setup_dismissed` in `<CONFIG>/desktop.toml` while preserving appearance and accent.
///
/// # Errors
///
/// Propagates [`DesktopPrefs`] load or save errors.
pub fn set_setup_dismissed(
    paths: &ToolboxPaths,
    dismissed: bool,
) -> Result<DesktopPrefs, CoreError> {
    let mut prefs = DesktopPrefs::load(paths)?;
    prefs.setup_dismissed = dismissed;
    prefs.save(paths)?;
    Ok(prefs)
}

/// Updates only `appearance` and `accent` in `<CONFIG>/desktop.toml`, re-reading the file
/// first so fields written elsewhere since startup (`apple_account`, `setup_dismissed`)
/// are preserved rather than overwritten from a stale in-memory copy.
///
/// # Errors
///
/// Propagates [`DesktopPrefs`] load or save errors; an unreadable or malformed file is
/// reported and left untouched instead of being replaced with defaults.
pub fn save_visual_prefs(
    paths: &ToolboxPaths,
    appearance: AppearancePreference,
    accent: AccentPreference,
) -> Result<DesktopPrefs, CoreError> {
    let mut prefs = DesktopPrefs::load(paths)?;
    prefs.appearance = appearance;
    prefs.accent = accent;
    prefs.save(paths)?;
    Ok(prefs)
}

/// Persists or clears the active Apple Account email label in `<CONFIG>/desktop.toml`
/// (cookies are never persisted in TOML; they live exclusively in the OS keyring).
///
/// # Errors
///
/// Rejects empty or whitespace-containing identifiers and propagates save errors.
pub fn set_apple_account(
    paths: &ToolboxPaths,
    account: Option<String>,
) -> Result<DesktopPrefs, CoreError> {
    let cleaned = match account {
        Some(raw) => {
            let trimmed = raw.trim().to_owned();
            if trimmed.is_empty()
                || trimmed.len() > 256
                || trimmed.contains(['"', '\\'])
                || trimmed.contains(char::is_whitespace)
            {
                return Err(CoreError::ConfigInvalid {
                    message: String::from("invalid Apple Account identifier"),
                });
            }
            Some(trimmed)
        }
        None => None,
    };
    let mut prefs = DesktopPrefs::load(paths)?;
    prefs.apple_account = cleaned;
    prefs.save(paths)?;
    Ok(prefs)
}

/// Persists the selected Linux container engine (`podman` or `docker`) to `CONFIG/config.toml`.
///
/// # Errors
///
/// Propagates [`ToolboxConfig`] load, validation, or save errors.
pub fn set_preferred_container_engine(
    paths: &ToolboxPaths,
    engine: ContainerEngine,
) -> Result<ContainerEngine, CoreError> {
    let mut config = ToolboxConfig::load(paths)?;
    config.container_engine = Some(engine);
    config.save(paths)?;
    Ok(engine)
}

/// Normalizes and persists the selected runtime version and architecture in `CONFIG/config.toml`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidVersion`] or [`ToolboxConfig`] load/save errors.
pub fn set_preferred_ios_runtime(
    paths: &ToolboxPaths,
    raw_runtime: &str,
    arch: ArchFilter,
) -> Result<String, CoreError> {
    let normalized = normalize_ios_runtime_preference(raw_runtime)?;
    let mut config = ToolboxConfig::load(paths)?;
    config.preferred_ios_runtime_arch = Some(arch);
    config.preferred_ios_runtime = Some(normalized.clone());
    config.save(paths)?;
    Ok(normalized)
}

/// Generates `CONFIG/env` and `CONFIG/env.fish` without mutating any user shell dotfiles.
///
/// # Errors
///
/// Propagates [`CoreError`] on config read or atomic snippet write errors.
pub fn generate_shell_snippets(
    paths: &ToolboxPaths,
    refresh_shims: bool,
) -> Result<EnvSetupOutcome, CoreError> {
    setup_env(
        paths,
        &EnvSetupOptions {
            refresh: refresh_shims,
            profile_path: None,
            shell: None,
        },
    )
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
            accent: AccentPreference::Preset(crate::theme::cupertino::AccentColor::Purple),
            setup_dismissed: true,
            apple_account: Some(String::from("dev@example.com")),
        };
        custom.save(&paths).unwrap();
        assert_eq!(DesktopPrefs::load(&paths).unwrap(), custom);

        let cleared = set_apple_account(&paths, None).unwrap();
        assert_eq!(cleared.apple_account, None);
        assert!(set_apple_account(&paths, Some(String::from("bad account"))).is_err());

        // Older desktop.toml without setup_dismissed defaults setup_dismissed to false.
        write_atomic(&DesktopPrefs::file_path(&paths), b"appearance = \"dark\"\n").unwrap();
        let legacy = DesktopPrefs::load(&paths).unwrap();
        assert_eq!(legacy.appearance, AppearancePreference::Dark);
        assert_eq!(legacy.accent, AccentPreference::System);
        assert!(!legacy.setup_dismissed);

        let updated = set_setup_dismissed(&paths, true).unwrap();
        assert!(updated.setup_dismissed);
        assert_eq!(updated.appearance, AppearancePreference::Dark);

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

    #[test]
    fn save_visual_prefs_preserves_account_and_setup_state_already_on_disk() {
        use crate::theme::cupertino::AccentColor;

        let (_dir, paths) = temp_paths();

        // Absent file: starts from defaults and persists only the visual choice.
        let first = save_visual_prefs(
            &paths,
            AppearancePreference::Light,
            AccentPreference::Preset(AccentColor::Green),
        )
        .unwrap();
        assert_eq!(first.appearance, AppearancePreference::Light);
        assert_eq!(first.apple_account, None);
        assert!(!first.setup_dismissed);
        assert_eq!(DesktopPrefs::load(&paths).unwrap(), first);

        // Another writer signs in and finishes Setup after this window loaded its prefs.
        set_apple_account(&paths, Some(String::from("dev@example.com"))).unwrap();
        set_setup_dismissed(&paths, true).unwrap();

        let merged = save_visual_prefs(
            &paths,
            AppearancePreference::Dark,
            AccentPreference::Custom(0x00ff_9cb1),
        )
        .unwrap();
        let expected = DesktopPrefs {
            appearance: AppearancePreference::Dark,
            accent: AccentPreference::Custom(0x00ff_9cb1),
            setup_dismissed: true,
            apple_account: Some(String::from("dev@example.com")),
        };
        assert_eq!(merged, expected);
        assert_eq!(DesktopPrefs::load(&paths).unwrap(), expected);
    }

    #[test]
    fn save_visual_prefs_reports_a_malformed_file_without_overwriting_it() {
        let (_dir, paths) = temp_paths();
        let malformed: &[u8] = b"apple_account = \"dev@example.com\"\nunknown = 42\n";
        write_atomic(&DesktopPrefs::file_path(&paths), malformed).unwrap();

        let outcome =
            save_visual_prefs(&paths, AppearancePreference::Dark, AccentPreference::System);
        assert!(matches!(outcome, Err(CoreError::ConfigParse { .. })));
        assert_eq!(
            fs::read(DesktopPrefs::file_path(&paths)).unwrap(),
            malformed
        );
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

    #[test]
    fn setup_environment_helpers_persist_engine_runtime_and_snippets() {
        let (_dir, paths) = temp_paths();

        assert_eq!(
            set_preferred_container_engine(&paths, ContainerEngine::Docker).unwrap(),
            ContainerEngine::Docker
        );
        assert_eq!(
            set_preferred_ios_runtime(&paths, "27.x", ArchFilter::Arm64).unwrap(),
            "27.0"
        );
        assert!(set_preferred_ios_runtime(&paths, "../evil", ArchFilter::All).is_err());

        let loaded = ToolboxConfig::load(&paths).unwrap();
        assert_eq!(loaded.container_engine, Some(ContainerEngine::Docker));
        assert_eq!(loaded.preferred_ios_runtime_arch, Some(ArchFilter::Arm64));
        assert_eq!(loaded.preferred_ios_runtime.as_deref(), Some("27.0"));

        let env_outcome = generate_shell_snippets(&paths, true).unwrap();
        assert!(env_outcome.snippets.posix_env.is_file());
        assert!(env_outcome.snippets.fish_env.is_file());
        assert_eq!(env_outcome.snippets.posix_env, paths.env_sh_path());
        assert_eq!(env_outcome.snippets.fish_env, paths.env_fish_path());
    }

    #[cfg(unix)]
    #[test]
    fn sync_cli_shims_enables_xdev_and_xsim_by_default_and_respects_opt_out() {
        let (_dir, paths) = temp_paths();

        let synced = sync_cli_shims(&paths).unwrap();
        assert!(synced.xdev_enabled);
        assert!(synced.xsim_enabled);
        assert!(!synced.bare_shims_enabled);
        assert!(is_managed_shim_present(&paths.shim_path("xtoolbox")));

        assert!(!set_named_shim(&paths, "xsim", false).unwrap());
        let after_sync = sync_cli_shims(&paths).unwrap();
        assert!(after_sync.xdev_enabled);
        assert!(!after_sync.xsim_enabled);
        assert!(!after_sync.bare_shims_enabled);

        let with_bare = set_bare_shims_preserving_named(&paths, true).unwrap();
        assert!(with_bare.xdev_enabled);
        assert!(!with_bare.xsim_enabled);
        assert!(with_bare.bare_shims_enabled);
    }
}
