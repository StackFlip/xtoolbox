//! User configuration (`CONFIG/config.toml`) for channels, pins, version
//! retention, and optional bare Shims (ADR-001 & ADR-002).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::atomic::{read_bounded, write_atomic};
use crate::manifest::{Channel, ComponentId};
use crate::paths::ToolboxPaths;
use crate::xsim::ContainerEngine;
use crate::{CoreError, validate_version_str};

/// Maximum size accepted for `CONFIG/config.toml` (64 KiB).
///
/// Configuration holds channel, retention, shim toggle, and component pins;
/// 64 KiB is orders of magnitude above any legitimate config.
pub const CONFIG_BYTES_MAX: u64 = 65_536;

/// Default number of installed versions retained per component for rollback.
pub const DEFAULT_KEEP_VERSIONS: u32 = 2;

/// Minimum retained versions per component.
pub const KEEP_VERSIONS_MIN: u32 = 1;

/// Maximum retained versions per component.
pub const KEEP_VERSIONS_MAX: u32 = 16;

/// Default base URL for published `StackFlip` channel manifests.
pub const DEFAULT_MANIFEST_BASE_URL: &str = "https://xtoolbox.dev/manifests";

/// Effective managed-shim link policy loaded from [`ToolboxConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShimPolicy {
    /// Whether the sibling `xdev` shim is managed in `DATA/bin`.
    pub xdev: bool,
    /// Whether the `xsim` simulator shim is managed in `DATA/bin`.
    pub xsim: bool,
    /// Whether optional bare shims (`xtool`, `swift`, `simctl`, `xcrun`) are managed in `DATA/bin`.
    pub bare: bool,
}

/// Parsed `CONFIG/config.toml` settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolboxConfig {
    /// Explicit release channel override; when omitted, inferred from binary version.
    #[serde(default)]
    pub channel: Option<Channel>,
    /// Optional explicit manifest URL override (for mirrors or isolated testing).
    #[serde(default)]
    pub manifest_url: Option<String>,
    /// Number of versions to keep per component when pruning (default: 2).
    #[serde(default = "default_keep_versions")]
    pub keep_versions: u32,
    /// Whether optional bare `PATH` symlinks (`xtool`, `swift`, `simctl`, `xcrun`) are managed
    /// alongside `xtoolbox`, `xdev`, and `xsim` in `DATA/bin`. Defaults to `false` per ADR-001.
    #[serde(default)]
    pub bare_shims: bool,
    /// Whether the sibling `xdev` shim is managed in `DATA/bin`. Defaults to `true`.
    #[serde(default = "default_true")]
    pub xdev_shim: bool,
    /// Whether the `xsim` simulator shim is managed in `DATA/bin`. Defaults to `true`.
    #[serde(default = "default_true")]
    pub xsim_shim: bool,
    /// Per-component version pins set via `xtoolbox pin <component> <version>`.
    #[serde(default)]
    pub pins: BTreeMap<ComponentId, String>,
    /// Persisted OCI container engine preference for Linux `xsim` (`podman` or `docker`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_engine: Option<ContainerEngine>,
    /// Persisted default iOS Simulator runtime preference (for example `"26.5"` or `"27.0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_ios_runtime: Option<String>,
    /// Explicit desktop architecture for the selected iOS runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_ios_runtime_arch: Option<crate::apple_catalog::ArchFilter>,
    /// Parent of the dedicated `xtoolbox` folder for Apple downloads, archives and runtimes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_folder: Option<PathBuf>,
    /// Default signed-in Apple Account email persisted by `xtoolbox apple login`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apple_account: Option<String>,
}

const fn default_keep_versions() -> u32 {
    DEFAULT_KEEP_VERSIONS
}

const fn default_true() -> bool {
    true
}

impl Default for ToolboxConfig {
    fn default() -> Self {
        Self {
            channel: None,
            manifest_url: None,
            keep_versions: DEFAULT_KEEP_VERSIONS,
            bare_shims: false,
            xdev_shim: true,
            xsim_shim: true,
            pins: BTreeMap::new(),
            container_engine: None,
            preferred_ios_runtime: None,
            preferred_ios_runtime_arch: None,
            storage_folder: None,
            apple_account: None,
        }
    }
}

fn validate_storage_folder(folder: &Path) -> Result<(), CoreError> {
    if !folder.is_absolute()
        || folder.parent().is_none()
        || folder.components().any(|part| part == Component::ParentDir)
        || folder
            .to_str()
            .is_none_or(|text| text.chars().any(char::is_control))
        || !folder.is_dir()
    {
        return Err(CoreError::ConfigInvalid {
            message: String::from(
                "Choose an existing absolute storage folder other than the filesystem root",
            ),
        });
    }
    let root = folder.join("xtoolbox");
    for path in [
        &root,
        &root.join("apple"),
        &root.join("downloads"),
        &root.join("runtimes"),
    ] {
        if path.is_symlink() || (path.exists() && !path.is_dir()) {
            return Err(CoreError::ConfigInvalid {
                message: format!("Storage requires a real directory at {}", path.display()),
            });
        }
    }
    Ok(())
}

impl ToolboxConfig {
    /// Switches Apple storage without copying or deleting existing archives.
    ///
    /// # Errors
    ///
    /// Rejects unsafe folders or an inaccessible configuration.
    pub fn set_storage_folder(
        paths: &ToolboxPaths,
        folder: Option<&Path>,
    ) -> Result<ToolboxPaths, CoreError> {
        let mut config = Self::load(paths)?;
        config.storage_folder = if let Some(folder) = folder {
            validate_storage_folder(folder)?;
            let canonical = folder
                .canonicalize()
                .map_err(|err| CoreError::io("resolve storage folder", folder, &err))?;
            validate_storage_folder(&canonical)?;
            crate::atomic::ensure_dir(&canonical.join("xtoolbox"))?;
            Some(canonical)
        } else {
            None
        };
        config.save(paths)?;
        paths.with_configured_storage()
    }

    /// Returns the combined [`ShimPolicy`] implied by this configuration.
    #[must_use]
    pub const fn shim_policy(&self) -> ShimPolicy {
        ShimPolicy {
            xdev: self.xdev_shim,
            xsim: self.xsim_shim,
            bare: self.bare_shims,
        }
    }
    /// Loads `CONFIG/config.toml`, returning defaults if the file does not exist yet.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::FileTooLarge`], [`CoreError::ConfigParse`],
    /// [`CoreError::ConfigInvalid`], or [`CoreError::Io`] on failure.
    pub fn load(paths: &ToolboxPaths) -> Result<Self, CoreError> {
        let path = paths.config_file_path();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = read_bounded(&path, CONFIG_BYTES_MAX)?;
        let text = String::from_utf8(raw).map_err(|err| CoreError::ConfigParse {
            path: path.clone(),
            message: format!("invalid UTF-8: {err}"),
        })?;
        let parsed: Self = toml::from_str(&text).map_err(|err| CoreError::ConfigParse {
            path,
            message: err.to_string(),
        })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validates and atomically persists `CONFIG/config.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigInvalid`] or [`CoreError::Io`] on failure.
    pub fn save(&self, paths: &ToolboxPaths) -> Result<(), CoreError> {
        self.validate()?;
        let rendered = toml::to_string_pretty(self).map_err(|err| CoreError::ConfigInvalid {
            message: format!("failed to encode config: {err}"),
        })?;
        let path = paths.config_file_path();
        write_atomic(&path, rendered.as_bytes())
    }

    /// Validates all semantic bounds in this config.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigInvalid`] or [`CoreError::InvalidVersion`] when
    /// any field is out of range.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.keep_versions < KEEP_VERSIONS_MIN || self.keep_versions > KEEP_VERSIONS_MAX {
            return Err(CoreError::ConfigInvalid {
                message: format!(
                    "keep_versions must be between {KEEP_VERSIONS_MIN} and {KEEP_VERSIONS_MAX}, \
                     got {}",
                    self.keep_versions
                ),
            });
        }
        if let Some(url) = &self.manifest_url
            && url.trim().is_empty()
        {
            return Err(CoreError::ConfigInvalid {
                message: String::from("manifest_url must not be empty when set"),
            });
        }
        for version in self.pins.values() {
            validate_version_str(version)?;
        }
        if let Some(runtime) = &self.preferred_ios_runtime {
            validate_version_str(runtime)?;
            if !runtime.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                return Err(CoreError::InvalidVersion {
                    version: runtime.clone(),
                    reason: "preferred_ios_runtime must start with a digit",
                });
            }
        }
        if let Some(folder) = &self.storage_folder {
            validate_storage_folder(folder)?;
        }
        if let Some(account) = &self.apple_account {
            crate::apple_auth::validate_keyring_account(account).map_err(|err| {
                CoreError::ConfigInvalid {
                    message: format!("invalid apple_account: {err}"),
                }
            })?;
        }
        Ok(())
    }

    /// Updates and atomically saves the persisted default `apple_account` in `CONFIG/config.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when loading, validating, or saving `CONFIG/config.toml` fails.
    pub fn set_apple_account(paths: &ToolboxPaths, account: Option<&str>) -> Result<(), CoreError> {
        let mut config = Self::load(paths)?;
        config.apple_account = account
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        config.save(paths)
    }

    /// Returns the effective release channel, falling back to inferring from `current_version`.
    #[must_use]
    pub fn effective_channel(&self, current_version: &str) -> Channel {
        if let Some(configured) = self.channel {
            return configured;
        }
        // Local builds with the exact `dev` suffix follow stable by default.
        let nightly = match Version::parse(current_version) {
            Ok(version) => !version.pre.is_empty() && version.pre.as_str() != "dev",
            Err(_) => current_version.contains("nightly") || current_version.contains("preview"),
        };
        if nightly {
            Channel::Nightly
        } else {
            Channel::Stable
        }
    }

    /// Resolves the manifest URL for `channel`, honoring any configured override.
    #[must_use]
    pub fn manifest_url_for(&self, channel: Channel) -> String {
        if let Some(url) = &self.manifest_url {
            return url.clone();
        }
        format!(
            "{DEFAULT_MANIFEST_BASE_URL}/{}/manifest.json",
            channel.as_str()
        )
    }

    /// Pins `component` to `version` after validating the version string.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVersion`] if `version` is malformed.
    pub fn pin(&mut self, component: ComponentId, version: &str) -> Result<(), CoreError> {
        validate_version_str(version)?;
        self.pins.insert(component, version.to_owned());
        Ok(())
    }

    /// Removes any version pin for `component`, returning `true` if one existed.
    pub fn unpin(&mut self, component: ComponentId) -> bool {
        self.pins.remove(&component).is_some()
    }

    /// Returns the pinned version for `component`, if any.
    #[must_use]
    pub fn pinned_version(&self, component: ComponentId) -> Option<&str> {
        self.pins.get(&component).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::EnvSnapshot;
    use tempfile::TempDir;

    fn test_paths() -> (TempDir, ToolboxPaths) {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        (dir, paths)
    }

    #[test]
    fn storage_follows_config_across_processes_without_moving_files() {
        let (home, paths) = test_paths();
        let storage = home.path().join("external drive");
        std::fs::create_dir(&storage).unwrap();
        std::fs::create_dir_all(paths.apple_store_dir()).unwrap();
        let marker = paths.apple_store_dir().join("original");
        std::fs::write(&marker, b"untouched").unwrap();
        let selected = ToolboxConfig::set_storage_folder(&paths, Some(&storage)).unwrap();
        let refreshed = paths.with_configured_storage().unwrap();
        assert_eq!(selected, refreshed);
        let root = storage.canonicalize().unwrap().join("xtoolbox");
        assert_eq!(selected.apple_store_dir(), root.join("apple"));
        assert_eq!(selected.apple_downloads_dir(), root.join("downloads"));
        assert_eq!(selected.runtimes_dir(), root.join("runtimes"));
        assert_eq!(selected.downloads_dir(), paths.downloads_dir());
        assert_eq!(selected.bin_dir(), paths.bin_dir());
        assert!(marker.is_file());
        for bad in [
            Path::new("relative"),
            Path::new("/"),
            &storage.join(".."),
            &marker,
            &storage.join("absent"),
        ] {
            assert!(ToolboxConfig::set_storage_folder(&paths, Some(bad)).is_err());
            assert_eq!(paths.with_configured_storage().unwrap(), selected);
        }
        assert_eq!(
            ToolboxConfig::set_storage_folder(&selected, None).unwrap(),
            paths
        );
    }

    #[test]
    fn effective_channel_infers_prereleases_unless_configured() {
        let mut config = ToolboxConfig::default();
        for version in ["0.1.0-dev", "0.1.0", "0.1.0+nightly", "custom"] {
            assert_eq!(
                config.effective_channel(version),
                Channel::Stable,
                "{version}"
            );
        }
        for version in [
            "0.1.0-preview.1",
            "0.2.0-nightly.1",
            "0.1.0-rc.1",
            "0.1.0-alpha.1",
            "0.1.0-beta.2",
            "0.1.0-dev.1",
            "custom-nightly",
            "custom-preview",
        ] {
            assert_eq!(
                config.effective_channel(version),
                Channel::Nightly,
                "{version}"
            );
        }

        config.channel = Some(Channel::Stable);
        assert_eq!(config.effective_channel("0.1.0-preview.1"), Channel::Stable);
        config.channel = Some(Channel::Nightly);
        assert_eq!(config.effective_channel("1.0.0"), Channel::Nightly);
    }

    #[test]
    fn loads_defaults_when_missing_and_round_trips_pins() {
        let (_dir, paths) = test_paths();
        let mut config = ToolboxConfig::load(&paths).unwrap();
        assert_eq!(config, ToolboxConfig::default());
        assert!(!config.bare_shims);
        assert_eq!(config.keep_versions, DEFAULT_KEEP_VERSIONS);

        config.channel = Some(Channel::Nightly);
        config.container_engine = Some(ContainerEngine::Docker);
        config.preferred_ios_runtime = Some(String::from("26.5"));
        config.pin(ComponentId::Xtool, "1.22.2").unwrap();
        config.save(&paths).unwrap();

        let reloaded = ToolboxConfig::load(&paths).unwrap();
        assert_eq!(reloaded.effective_channel("1.0.0"), Channel::Nightly);
        assert_eq!(reloaded.container_engine, Some(ContainerEngine::Docker));
        assert_eq!(reloaded.preferred_ios_runtime.as_deref(), Some("26.5"));
        assert_eq!(reloaded.pinned_version(ComponentId::Xtool), Some("1.22.2"));
        assert!(reloaded.pins.contains_key(&ComponentId::Xtool));

        let mut mutable = reloaded;
        assert!(mutable.unpin(ComponentId::Xtool));
        assert!(!mutable.unpin(ComponentId::Xtool));

        mutable.xdev_shim = false;
        mutable.xsim_shim = true;
        mutable.save(&paths).unwrap();
        let reloaded_policy = ToolboxConfig::load(&paths).unwrap();
        assert_eq!(
            reloaded_policy.shim_policy(),
            ShimPolicy {
                xdev: false,
                xsim: true,
                bare: false,
            }
        );
    }

    #[test]
    fn rejects_invalid_pins_unknown_keys_and_bad_retention() {
        let (_dir, paths) = test_paths();
        let mut config = ToolboxConfig::default();
        assert!(config.pin(ComponentId::Xtool, "../escape").is_err());

        config.keep_versions = 0;
        assert!(config.save(&paths).is_err());

        config.keep_versions = KEEP_VERSIONS_MAX + 1;
        assert!(config.save(&paths).is_err());

        write_atomic(&paths.config_file_path(), b"unknown_field = true\n").unwrap();
        assert!(matches!(
            ToolboxConfig::load(&paths),
            Err(CoreError::ConfigParse { .. })
        ));

        for invalid_rt in ["../bad", "latest"] {
            let mut invalid_cfg = ToolboxConfig {
                preferred_ios_runtime: Some(String::from(invalid_rt)),
                ..ToolboxConfig::default()
            };
            assert!(invalid_cfg.save(&paths).is_err());
            invalid_cfg.preferred_ios_runtime = None;
            assert!(invalid_cfg.validate().is_ok());
        }
    }

    #[test]
    fn apple_account_persistence_validates_and_clears() {
        let (_dir, paths) = test_paths();
        ToolboxConfig::set_apple_account(&paths, Some("dev@example.com")).unwrap();
        assert_eq!(
            ToolboxConfig::load(&paths)
                .unwrap()
                .apple_account
                .as_deref(),
            Some("dev@example.com")
        );
        assert!(ToolboxConfig::set_apple_account(&paths, Some("bad account")).is_err());
        ToolboxConfig::set_apple_account(&paths, None).unwrap();
        assert_eq!(ToolboxConfig::load(&paths).unwrap().apple_account, None);
    }
}
