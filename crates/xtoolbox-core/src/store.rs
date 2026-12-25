//! Versioned component store, `.install-complete.json` sentinels, atomic
//! `active.json` / `current` symlink activation, and offline `previous.json`
//! rollback (ADR-002).

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::atomic::{
    ComponentLock, ensure_dir, read_bounded, remove_dir_best_effort, remove_file_best_effort,
    swap_symlink_atomic, write_atomic,
};
use crate::config::{ShimPolicy, ToolboxConfig};
use crate::manifest::ComponentId;
use crate::paths::ToolboxPaths;
use crate::swift::SwiftProvider;
use crate::{CoreError, validate_version_str};

/// Maximum size accepted for `.install-complete.json`, `active.json`, or `previous.json`.
pub const SENTINEL_BYTES_MAX: u64 = 16_384;

/// Maximum version directories scanned inside one component store directory.
///
/// Retention defaults to 2 and is capped at 16; scanning up to 256 protects
/// against pathological directory trees while comfortably handling unpruned caches.
pub const INSTALLED_VERSIONS_SCAN_MAX: usize = 256;

/// Relative symlink target from `DATA/bin/<name>` to the active `xtoolbox` binary.
pub const SHIM_RELATIVE_TARGET: &str = "../current/bin/xtoolbox";

/// Trust provenance recorded in `.install-complete.json` when a version is installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallTrust {
    /// Installed and verified against a minisign-signed `StackFlip` release manifest.
    #[default]
    ManifestVerified,
    /// Installed directly from an upstream GitHub release without a `StackFlip` manifest signature.
    UpstreamUnverified,
}

/// Sentinel written inside a staged version directory before atomic rename.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallSentinel {
    /// Installed component version string.
    pub version: String,
    /// Verified lowercase hex SHA-256 of the downloaded asset.
    pub sha256: String,
    /// Exact byte size of the downloaded asset.
    pub bytes: u64,
    /// Source URL from the signed manifest or upstream release.
    pub source_url: String,
    /// UNIX epoch timestamp (seconds) when staging completed.
    pub installed_at_unix: u64,
    /// Trust provenance of this installation (defaults to `manifest_verified` for legacy sentinels).
    #[serde(default)]
    pub trust: InstallTrust,
}

/// Atomic pointer file (`active.json` or `previous.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerRecord {
    /// Target version string.
    pub version: String,
}

/// Summary of an atomic activation operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationResult {
    /// Component that was activated.
    pub component: ComponentId,
    /// Newly active version.
    pub active_version: String,
    /// Previously active version displaced into `previous.json`, if changed.
    pub previous_version: Option<String>,
    /// Older version names pruned beyond retention count.
    pub pruned_versions: Vec<String>,
}

/// Summary of an offline rollback operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackResult {
    /// Component that was rolled back.
    pub component: ComponentId,
    /// Version restored as active.
    pub restored_version: String,
    /// Displaced version moved into `previous.json`.
    pub displaced_version: Option<String>,
}

/// Snapshot of a single component's on-disk store state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentStoreReport {
    /// Component identifier.
    pub component: ComponentId,
    /// Active version, if any.
    pub active: Option<String>,
    /// Trust provenance of the currently active version, if installed and verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_trust: Option<InstallTrust>,
    /// Previous version available for rollback, if any.
    pub previous: Option<String>,
    /// Valid installed versions (each verified to carry `.install-complete.json`).
    pub installed: Vec<String>,
}

/// Manages versioned installs, sentinels, atomic pointers, and shims under [`ToolboxPaths`].
#[derive(Debug, Clone, Copy)]
pub struct ComponentStore<'a> {
    paths: &'a ToolboxPaths,
}

/// Ensures `link` is either absent or already a symlink pointing to [`SHIM_RELATIVE_TARGET`].
///
/// Refuses to overwrite non-symlink user files or symlinks pointing elsewhere.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if `link` is unmanaged, or [`CoreError::Io`] on stat errors.
pub fn ensure_managed_shim_or_absent(link: &Path, name: &str) -> Result<(), CoreError> {
    let target = Path::new(SHIM_RELATIVE_TARGET);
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
            if current != target {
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

#[cfg(unix)]
fn sync_optional_shim(link: &Path, name: &str, enabled: bool) -> Result<(), CoreError> {
    let target = Path::new(SHIM_RELATIVE_TARGET);
    if enabled {
        ensure_managed_shim_or_absent(link, name)?;
        swap_symlink_atomic(link, target)
    } else if fs::read_link(link).is_ok_and(|existing| existing == target) {
        remove_file_best_effort(link);
        Ok(())
    } else {
        Ok(())
    }
}

impl<'a> ComponentStore<'a> {
    /// Creates a store handle referencing `paths`.
    #[must_use]
    pub const fn new(paths: &'a ToolboxPaths) -> Self {
        Self { paths }
    }

    /// Acquires the blocking exclusive advisory lock for `component`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] on lock setup failure.
    pub fn acquire_lock(self, component: ComponentId) -> Result<ComponentLock, CoreError> {
        ComponentLock::acquire(self.paths, component)
    }

    /// Attempts to acquire the non-blocking exclusive advisory lock for `component`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::LockContended`] if busy or [`CoreError::Io`] on OS errors.
    pub fn try_acquire_lock(self, component: ComponentId) -> Result<ComponentLock, CoreError> {
        ComponentLock::try_acquire(self.paths, component)
    }

    /// Reads and validates `.install-complete.json` for `(component, version)`.
    ///
    /// Returns `Ok(None)` if the version directory or sentinel does not exist,
    /// or if the sentinel's recorded version disagrees with `version`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVersion`], [`CoreError::Io`],
    /// [`CoreError::FileTooLarge`], or [`CoreError::Json`] if an existing
    /// sentinel is corrupt.
    pub fn read_sentinel(
        self,
        component: ComponentId,
        version: &str,
    ) -> Result<Option<InstallSentinel>, CoreError> {
        validate_version_str(version)?;
        let version_dir = self.paths.component_version_dir(component, version)?;
        let sentinel_path = self.paths.install_complete_path(&version_dir);
        if !sentinel_path.is_file() {
            return Ok(None);
        }
        let bytes = read_bounded(&sentinel_path, SENTINEL_BYTES_MAX)?;
        let sentinel: InstallSentinel =
            serde_json::from_slice(&bytes).map_err(|err| CoreError::Json {
                context: "read .install-complete.json",
                message: err.to_string(),
            })?;
        if sentinel.version != version {
            return Ok(None);
        }
        Ok(Some(sentinel))
    }

    /// Returns `true` when `version` is present with a valid `.install-complete.json`.
    ///
    /// # Errors
    ///
    /// Propagates validation or JSON errors from [`Self::read_sentinel`].
    pub fn is_version_installed(
        self,
        component: ComponentId,
        version: &str,
    ) -> Result<bool, CoreError> {
        Ok(self.read_sentinel(component, version)?.is_some())
    }

    /// Returns the currently active version for `component`, if any.
    ///
    /// For `xtoolbox`, inspects the `DATA/current` symlink first (`versions/<ver>`)
    /// and falls back to `DATA/versions/active.json`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`], [`CoreError::Json`], or [`CoreError::InvalidVersion`]
    /// if pointer metadata on disk is corrupt.
    pub fn active_version(self, component: ComponentId) -> Result<Option<String>, CoreError> {
        if component == ComponentId::Xtoolbox {
            let current = self.paths.current_link();
            if let Ok(target) = fs::read_link(&current)
                && let Some(version) = parse_current_symlink_version(&target)
            {
                validate_version_str(&version)?;
                return Ok(Some(version));
            }
        }
        read_pointer_file(&self.paths.component_active_path(component))
    }

    /// Returns the recorded `previous.json` rollback version for `component`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`], [`CoreError::Json`], or [`CoreError::InvalidVersion`]
    /// if `previous.json` is corrupt.
    pub fn previous_version(self, component: ComponentId) -> Result<Option<String>, CoreError> {
        read_pointer_file(&self.paths.component_previous_path(component))
    }

    /// Lists all installed versions of `component` carrying a valid `.install-complete.json`.
    ///
    /// Staging directories (`.staging-*`) and incomplete installs without a valid
    /// sentinel are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] if reading the component directory fails.
    pub fn list_installed_versions(self, component: ComponentId) -> Result<Vec<String>, CoreError> {
        let root = self.paths.component_dir(component);
        if !root.is_dir() {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&root)
            .map_err(|err| CoreError::io("list component versions", &root, &err))?;

        let mut versions = Vec::new();
        for (scanned, entry_result) in entries.enumerate() {
            if scanned >= INSTALLED_VERSIONS_SCAN_MAX {
                break;
            }
            let entry =
                entry_result.map_err(|err| CoreError::io("read component entry", &root, &err))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if validate_version_str(&name).is_err() {
                continue;
            }
            if self
                .read_sentinel(component, &name)
                .ok()
                .flatten()
                .is_some()
            {
                versions.push(name);
            }
        }
        versions.sort();
        Ok(versions)
    }

    /// Collects a full store status report for `component`.
    ///
    /// # Errors
    ///
    /// Propagates store read errors.
    pub fn report(self, component: ComponentId) -> Result<ComponentStoreReport, CoreError> {
        let active = self.active_version(component)?;
        let active_trust = active.as_deref().and_then(|ver| {
            self.read_sentinel(component, ver)
                .ok()
                .flatten()
                .map(|sentinel| sentinel.trust)
        });
        Ok(ComponentStoreReport {
            component,
            active,
            active_trust,
            previous: self.previous_version(component)?,
            installed: self.list_installed_versions(component)?,
        })
    }

    /// Writes `.install-complete.json` into `staging_dir` and atomically renames it
    /// into the versioned store directory.
    ///
    /// Requires the caller to hold `lock` for `component`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVersion`], [`CoreError::Json`], or [`CoreError::Io`].
    ///
    /// # Panics
    ///
    /// Panics if `lock` is not held for `component`.
    pub fn commit_staged_dir(
        self,
        lock: &ComponentLock,
        component: ComponentId,
        staging_dir: &Path,
        sentinel: &InstallSentinel,
    ) -> Result<PathBuf, CoreError> {
        assert_eq!(lock.component(), component);
        validate_version_str(&sentinel.version)?;

        let target_dir = self
            .paths
            .component_version_dir(component, &sentinel.version)?;
        let sentinel_bytes =
            serde_json::to_vec_pretty(sentinel).map_err(|err| CoreError::Json {
                context: "encode .install-complete.json",
                message: err.to_string(),
            })?;
        write_atomic(
            &self.paths.install_complete_path(staging_dir),
            &sentinel_bytes,
        )?;

        if target_dir.exists() {
            if self.is_version_installed(component, &sentinel.version)? {
                remove_dir_best_effort(staging_dir);
                return Ok(target_dir);
            }
            fs::remove_dir_all(&target_dir)
                .map_err(|err| CoreError::io("remove incomplete install dir", &target_dir, &err))?;
        }

        if let Some(parent) = target_dir.parent() {
            ensure_dir(parent)?;
        }
        fs::rename(staging_dir, &target_dir)
            .map_err(|err| CoreError::io("commit staged version", &target_dir, &err))?;
        assert!(self.is_version_installed(component, &sentinel.version)?);
        Ok(target_dir)
    }

    /// Atomically activates an installed `version` of `component`, records `previous.json`,
    /// refreshes `DATA/bin` shims (when activating `xtoolbox`), and prunes old versions.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ComponentNotInstalled`] if `version` lacks a valid sentinel,
    /// or [`CoreError::Io`] / [`CoreError::Json`] on filesystem failure.
    ///
    /// # Panics
    ///
    /// Panics if `lock` is not held for `component` or if `keep_versions == 0`.
    pub fn activate(
        self,
        lock: &ComponentLock,
        component: ComponentId,
        version: &str,
        keep_versions: u32,
        bare_shims: bool,
    ) -> Result<ActivationResult, CoreError> {
        assert_eq!(lock.component(), component);
        assert!(keep_versions >= 1);
        validate_version_str(version)?;

        if !self.is_version_installed(component, version)? {
            return Err(CoreError::ComponentNotInstalled {
                component,
                version: version.to_owned(),
            });
        }

        let displaced = self.active_version(component)?;
        self.write_active_pointer(component, version)?;

        let previous_version = match displaced {
            Some(old) if old != version => {
                write_pointer_file(&self.paths.component_previous_path(component), &old)?;
                Some(old)
            }
            _ => self.previous_version(component)?,
        };

        if matches!(
            component,
            ComponentId::Xtoolbox | ComponentId::Xdev | ComponentId::Xsim
        ) {
            let config = ToolboxConfig::load(self.paths)?;
            self.sync_shims_with_policy(ShimPolicy {
                xdev: config.xdev_shim,
                xsim: config.xsim_shim,
                bare: bare_shims,
            })?;
        }

        let pruned_versions = self.prune_old_versions(
            component,
            version,
            previous_version.as_deref(),
            keep_versions,
        )?;

        Ok(ActivationResult {
            component,
            active_version: version.to_owned(),
            previous_version,
            pruned_versions,
        })
    }

    /// Performs an offline atomic rollback to the version recorded in `previous.json`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::NoRollbackTarget`] if no previous version is recorded,
    /// [`CoreError::ComponentNotInstalled`] if the previous version was removed, or
    /// [`CoreError::Io`] on filesystem failure.
    ///
    /// # Panics
    ///
    /// Panics if `lock` is not held for `component`.
    pub fn rollback(
        self,
        lock: &ComponentLock,
        component: ComponentId,
        keep_versions: u32,
        bare_shims: bool,
    ) -> Result<RollbackResult, CoreError> {
        assert_eq!(lock.component(), component);
        let Some(target) = self.previous_version(component)? else {
            return Err(CoreError::NoRollbackTarget { component });
        };
        let displaced = self.active_version(component)?;
        let result = self.activate(lock, component, &target, keep_versions, bare_shims)?;
        Ok(RollbackResult {
            component,
            restored_version: result.active_version,
            displaced_version: displaced,
        })
    }

    /// Synchronizes `DATA/bin` symlinks according to `bare_shims` and default `xdev`/`xsim` enabled.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] or [`CoreError::ConfigInvalid`] if symlink checks/ops fail.
    #[cfg(unix)]
    pub fn sync_shims(self, bare_shims: bool) -> Result<(), CoreError> {
        self.sync_shims_with_policy(ShimPolicy {
            xdev: true,
            xsim: true,
            bare: bare_shims,
        })
    }

    /// Synchronizes `DATA/bin` symlinks according to `policy` while guarding unmanaged files.
    ///
    /// Always creates `xtoolbox` pointing to `../current/bin/xtoolbox`. Creates `xdev`, `xsim`,
    /// and bare tool symlinks (`xtool`, `swift`, `simctl`, `xcrun`) when enabled by `policy`, or removes
    /// stale managed symlinks when disabled. Never overwrites non-symlink files or external links.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigInvalid`] if a target path holds a non-managed file/symlink,
    /// or [`CoreError::Io`] if symlink operations fail.
    #[cfg(unix)]
    pub fn sync_shims_with_policy(self, policy: ShimPolicy) -> Result<(), CoreError> {
        let bin_dir = self.paths.bin_dir();
        ensure_dir(&bin_dir)?;
        let target = Path::new(SHIM_RELATIVE_TARGET);
        let root_link = self.paths.shim_path("xtoolbox");
        ensure_managed_shim_or_absent(&root_link, "xtoolbox")?;
        swap_symlink_atomic(&root_link, target)?;

        sync_optional_shim(&self.paths.shim_path("xdev"), "xdev", policy.xdev)?;
        sync_optional_shim(&self.paths.shim_path("xsim"), "xsim", policy.xsim)?;
        for name in ["xtool", "swift", "simctl"] {
            sync_optional_shim(&self.paths.shim_path(name), name, policy.bare)?;
        }
        // On macOS `xcrun` is Apple's own.
        if cfg!(not(target_os = "macos")) {
            sync_optional_shim(&self.paths.shim_path("xcrun"), "xcrun", policy.bare)?;
        }
        Ok(())
    }

    /// Resolves the active executable file on disk for `component`.
    ///
    /// # Errors
    ///
    /// Propagates store read errors.
    pub fn active_executable_path(
        self,
        component: ComponentId,
        swift_provider: &dyn SwiftProvider,
    ) -> Result<Option<PathBuf>, CoreError> {
        match component {
            ComponentId::Xtoolbox => {
                let candidate = self.paths.current_link().join("bin").join("xtoolbox");
                Ok(candidate.is_file().then_some(candidate))
            }
            ComponentId::Swift => {
                let candidate = swift_provider.swift_binary_path(self.paths);
                Ok(candidate.is_file().then_some(candidate))
            }
            ComponentId::Xtool | ComponentId::Xsim | ComponentId::Xdev => {
                let Some(version) = self.active_version(component)? else {
                    return Ok(None);
                };
                self.executable_in_version_dir(component, &version)
            }
        }
    }

    /// Resolves the executable path for an explicitly requested `version` of `component`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVersion`], [`CoreError::ConfigInvalid`] (if the version
    /// directory is a symlink), or store read errors.
    pub fn executable_path_for_version(
        self,
        component: ComponentId,
        version: &str,
        swift_provider: &dyn SwiftProvider,
    ) -> Result<Option<PathBuf>, CoreError> {
        validate_version_str(version)?;
        if component == ComponentId::Swift {
            let tc_bin = self
                .paths
                .swiftly_home_dir()
                .join("toolchains")
                .join(version)
                .join("usr")
                .join("bin")
                .join("swift");
            if tc_bin.is_file() {
                return Ok(Some(tc_bin));
            }
            if self.active_version(ComponentId::Swift)?.as_deref() == Some(version) {
                let active_bin = swift_provider.swift_binary_path(self.paths);
                return Ok(active_bin.is_file().then_some(active_bin));
            }
            return self.executable_in_version_dir(ComponentId::Swift, version);
        }
        self.executable_in_version_dir(component, version)
    }

    /// Resolves the effective executable for `component`, preferring an explicit
    /// `project_pin` version (from `.xtool-version`) over the global active pointer.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigInvalid`] if `project_pin` specifies a version
    /// that is not installed, or propagates store/version validation errors.
    pub fn resolve_effective_executable(
        self,
        component: ComponentId,
        project_pin: Option<&str>,
        swift_provider: &dyn SwiftProvider,
    ) -> Result<Option<PathBuf>, CoreError> {
        match project_pin {
            Some(version) => {
                let resolved =
                    self.executable_path_for_version(component, version, swift_provider)?;
                let name = component.as_str();
                resolved.map(Some).ok_or_else(|| CoreError::ConfigInvalid {
                    message: format!(
                        ".xtool-version pins {name} '{version}' which is not installed; \
                         run 'xtoolbox install {name} {version}'"
                    ),
                })
            }
            None => self.active_executable_path(component, swift_provider),
        }
    }

    fn executable_in_version_dir(
        self,
        component: ComponentId,
        version: &str,
    ) -> Result<Option<PathBuf>, CoreError> {
        let dir = self.paths.component_version_dir(component, version)?;
        match fs::symlink_metadata(&dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::ConfigInvalid {
                        message: format!(
                            "refusing symlinked version directory '{}'",
                            dir.display()
                        ),
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(CoreError::io("stat component version dir", &dir, &err)),
        }
        let candidates: &[&str] = match component {
            ComponentId::Xtoolbox => &["bin/xtoolbox", "xtoolbox"],
            ComponentId::Xtool => &["xtool.AppImage", "xtool", "bin/xtool"],
            ComponentId::Swift => &["usr/bin/swift", "bin/swift"],
            ComponentId::Xsim => &["bin/xsim", "xsim"],
            ComponentId::Xdev => &["bin/xdev", "xdev"],
        };
        for rel in candidates {
            let candidate = dir.join(rel);
            if candidate.is_file() {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    }

    fn write_active_pointer(self, component: ComponentId, version: &str) -> Result<(), CoreError> {
        if component == ComponentId::Xtoolbox {
            let rel_target = Path::new("versions").join(version);
            swap_symlink_atomic(&self.paths.current_link(), &rel_target)?;
        }
        write_pointer_file(&self.paths.component_active_path(component), version)
    }

    fn prune_old_versions(
        self,
        component: ComponentId,
        active: &str,
        previous: Option<&str>,
        keep_versions: u32,
    ) -> Result<Vec<String>, CoreError> {
        let mut installed = self.list_installed_versions(component)?;
        let keep = usize::try_from(keep_versions).unwrap_or(2);
        if installed.len() <= keep {
            return Ok(Vec::new());
        }

        // Order oldest-first using sentinel timestamp, breaking ties by version name.
        installed.sort_by(|left, right| {
            let left_ts = self
                .read_sentinel(component, left)
                .ok()
                .flatten()
                .map_or(0, |s| s.installed_at_unix);
            let right_ts = self
                .read_sentinel(component, right)
                .ok()
                .flatten()
                .map_or(0, |s| s.installed_at_unix);
            left_ts.cmp(&right_ts).then_with(|| left.cmp(right))
        });

        let mut remaining = installed.len();
        let mut pruned = Vec::new();
        for version in installed {
            if remaining <= keep {
                break;
            }
            if version == active || previous == Some(version.as_str()) {
                continue;
            }
            let dir = self.paths.component_version_dir(component, &version)?;
            fs::remove_dir_all(&dir)
                .map_err(|err| CoreError::io("prune old version", &dir, &err))?;
            remaining = remaining.saturating_sub(1);
            pruned.push(version);
        }
        Ok(pruned)
    }
}

fn read_pointer_file(path: &Path) -> Result<Option<String>, CoreError> {
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = read_bounded(path, SENTINEL_BYTES_MAX)?;
    let record: PointerRecord = serde_json::from_slice(&bytes).map_err(|err| CoreError::Json {
        context: "read pointer json",
        message: err.to_string(),
    })?;
    validate_version_str(&record.version)?;
    Ok(Some(record.version))
}

fn write_pointer_file(path: &Path, version: &str) -> Result<(), CoreError> {
    validate_version_str(version)?;
    let bytes = serde_json::to_vec_pretty(&PointerRecord {
        version: version.to_owned(),
    })
    .map_err(|err| CoreError::Json {
        context: "encode pointer json",
        message: err.to_string(),
    })?;
    write_atomic(path, &bytes)
}

fn parse_current_symlink_version(target: &Path) -> Option<String> {
    let mut parts = target.iter();
    let first = parts.next()?.to_str()?;
    let second = parts.next()?.to_str()?;
    if first == "versions" && parts.next().is_none() {
        Some(second.to_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::EnvSnapshot;
    use tempfile::TempDir;

    fn make_store() -> (TempDir, ToolboxPaths) {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        (dir, paths)
    }

    fn stage_dummy(
        paths: &ToolboxPaths,
        store: ComponentStore<'_>,
        lock: &ComponentLock,
        component: ComponentId,
        version: &str,
        ts: u64,
    ) {
        let staging = paths
            .component_staging_dir(component, version, 1, ts)
            .unwrap();
        ensure_dir(&staging).unwrap();
        if component == ComponentId::Xtoolbox {
            ensure_dir(&staging.join("bin")).unwrap();
            write_atomic(&staging.join("bin").join("xtoolbox"), b"#!/bin/sh\n").unwrap();
        } else if component == ComponentId::Xsim {
            ensure_dir(&staging.join("bin")).unwrap();
            write_atomic(&staging.join("bin").join("xsim"), b"#!/bin/sh\n").unwrap();
        } else if component == ComponentId::Xdev {
            ensure_dir(&staging.join("bin")).unwrap();
            write_atomic(&staging.join("bin").join("xdev"), b"#!/bin/sh\n").unwrap();
        } else {
            write_atomic(&staging.join("xtool.AppImage"), b"dummy").unwrap();
        }
        let sentinel = InstallSentinel {
            version: version.to_owned(),
            sha256: "a".repeat(64),
            bytes: 5,
            source_url: "https://example.invalid/asset".to_owned(),
            installed_at_unix: ts,
            trust: InstallTrust::ManifestVerified,
        };
        store
            .commit_staged_dir(lock, component, &staging, &sentinel)
            .unwrap();
    }

    #[test]
    fn commit_activate_prune_and_rollback_cycle() {
        let (_dir, paths) = make_store();
        let store = ComponentStore::new(&paths);
        let lock = store.acquire_lock(ComponentId::Xtool).unwrap();

        // Incomplete directory without sentinel is ignored and cannot activate.
        let orphan = paths
            .component_version_dir(ComponentId::Xtool, "0.9.0")
            .unwrap();
        ensure_dir(&orphan).unwrap();
        assert_eq!(
            store.list_installed_versions(ComponentId::Xtool).unwrap(),
            Vec::<String>::new()
        );
        assert!(matches!(
            store.activate(&lock, ComponentId::Xtool, "0.9.0", 2, false),
            Err(CoreError::ComponentNotInstalled { .. })
        ));

        // Rollback before any previous version fails cleanly.
        assert_eq!(
            store.rollback(&lock, ComponentId::Xtool, 2, false),
            Err(CoreError::NoRollbackTarget {
                component: ComponentId::Xtool
            })
        );

        stage_dummy(&paths, store, &lock, ComponentId::Xtool, "1.0.0", 100);
        let a1 = store
            .activate(&lock, ComponentId::Xtool, "1.0.0", 2, false)
            .unwrap();
        assert_eq!(a1.active_version, "1.0.0");
        assert_eq!(a1.previous_version, None);

        stage_dummy(&paths, store, &lock, ComponentId::Xtool, "1.1.0", 200);
        let a2 = store
            .activate(&lock, ComponentId::Xtool, "1.1.0", 2, false)
            .unwrap();
        assert_eq!(a2.active_version, "1.1.0");
        assert_eq!(a2.previous_version.as_deref(), Some("1.0.0"));

        stage_dummy(&paths, store, &lock, ComponentId::Xtool, "1.2.0", 300);
        let a3 = store
            .activate(&lock, ComponentId::Xtool, "1.2.0", 2, false)
            .unwrap();
        assert_eq!(a3.active_version, "1.2.0");
        assert_eq!(a3.previous_version.as_deref(), Some("1.1.0"));
        assert_eq!(a3.pruned_versions, vec!["1.0.0".to_owned()]);

        // Rollback swaps back to 1.1.0 offline and records 1.2.0 as previous.
        let rb = store.rollback(&lock, ComponentId::Xtool, 2, false).unwrap();
        assert_eq!(rb.restored_version, "1.1.0");
        assert_eq!(rb.displaced_version.as_deref(), Some("1.2.0"));
        assert_eq!(
            store.active_version(ComponentId::Xtool).unwrap().as_deref(),
            Some("1.1.0")
        );
        assert_eq!(
            store
                .previous_version(ComponentId::Xtool)
                .unwrap()
                .as_deref(),
            Some("1.2.0")
        );
    }

    #[cfg(unix)]
    #[test]
    fn self_activation_updates_current_symlink_and_respects_bare_shims_flag() {
        let (_dir, paths) = make_store();
        let store = ComponentStore::new(&paths);
        let lock = store.acquire_lock(ComponentId::Xtoolbox).unwrap();

        stage_dummy(&paths, store, &lock, ComponentId::Xtoolbox, "1.0.0", 10);
        store
            .activate(&lock, ComponentId::Xtoolbox, "1.0.0", 2, false)
            .unwrap();

        assert_eq!(
            fs::read_link(paths.current_link()).unwrap(),
            Path::new("versions/1.0.0")
        );
        assert!(paths.shim_path("xtoolbox").is_symlink());
        assert!(paths.shim_path("xdev").is_symlink());
        assert!(paths.shim_path("xsim").is_symlink());
        assert!(!paths.shim_path("xtool").exists());
        assert!(!paths.shim_path("simctl").exists());

        // Enabling bare shims adds optional symlinks; disabling cleans them back up.
        store.sync_shims(true).unwrap();
        assert!(paths.shim_path("xdev").is_symlink());
        assert!(paths.shim_path("xsim").is_symlink());
        assert!(paths.shim_path("xtool").is_symlink());
        assert!(paths.shim_path("swift").is_symlink());
        assert!(paths.shim_path("simctl").is_symlink());
        assert_eq!(
            paths.shim_path("xcrun").is_symlink(),
            cfg!(not(target_os = "macos"))
        );

        store.sync_shims(false).unwrap();
        assert!(paths.shim_path("xtoolbox").is_symlink());
        assert!(paths.shim_path("xdev").is_symlink());
        assert!(paths.shim_path("xsim").is_symlink());
        assert!(!paths.shim_path("xtool").exists());
        assert!(!paths.shim_path("swift").exists());
        assert!(!paths.shim_path("simctl").exists());
        assert!(!paths.shim_path("xcrun").exists());
    }

    #[cfg(unix)]
    #[test]
    fn activation_and_sync_preserve_shim_opt_outs_and_refuse_unmanaged_files() {
        let (_dir, paths) = make_store();
        let store = ComponentStore::new(&paths);
        let mut cfg = ToolboxConfig {
            xdev_shim: false,
            xsim_shim: true,
            ..ToolboxConfig::default()
        };
        cfg.save(&paths).unwrap();

        let lock = store.acquire_lock(ComponentId::Xsim).unwrap();
        stage_dummy(&paths, store, &lock, ComponentId::Xsim, "0.1.0-dev", 10);
        store
            .activate(&lock, ComponentId::Xsim, "0.1.0-dev", 2, false)
            .unwrap();
        assert!(paths.shim_path("xtoolbox").is_symlink());
        assert!(!paths.shim_path("xdev").exists());
        assert!(paths.shim_path("xsim").is_symlink());

        // Refuses to overwrite a user-owned regular file or external symlink.
        ensure_dir(&paths.bin_dir()).unwrap();
        fs::write(paths.shim_path("xdev"), b"custom user script").unwrap();
        cfg.xdev_shim = true;
        assert!(store.sync_shims_with_policy(cfg.shim_policy()).is_err());
        assert_eq!(
            fs::read(paths.shim_path("xdev")).unwrap(),
            b"custom user script"
        );
    }

    #[test]
    fn active_executable_path_resolves_installed_xsim_binary() {
        let (_dir, paths) = make_store();
        let store = ComponentStore::new(&paths);
        let provider = crate::swift::IsolatedSwiftlyProvider;
        assert_eq!(
            store
                .active_executable_path(ComponentId::Xsim, &provider)
                .unwrap(),
            None
        );

        let lock = store.acquire_lock(ComponentId::Xsim).unwrap();
        stage_dummy(&paths, store, &lock, ComponentId::Xsim, "0.1.0-dev", 50);
        store
            .activate(&lock, ComponentId::Xsim, "0.1.0-dev", 2, false)
            .unwrap();
        let active = store
            .active_executable_path(ComponentId::Xsim, &provider)
            .unwrap()
            .unwrap();
        assert!(active.ends_with("tools/xsim/0.1.0-dev/bin/xsim"));
    }

    #[test]
    fn resolve_effective_executable_honors_project_pin_and_rejects_missing_pin() {
        let (_dir, paths) = make_store();
        let store = ComponentStore::new(&paths);
        let provider = crate::swift::IsolatedSwiftlyProvider;
        let lock = store.acquire_lock(ComponentId::Xtool).unwrap();

        stage_dummy(&paths, store, &lock, ComponentId::Xtool, "1.23.0", 10);
        stage_dummy(&paths, store, &lock, ComponentId::Xtool, "1.24.0", 20);
        store
            .activate(&lock, ComponentId::Xtool, "1.24.0", 3, false)
            .unwrap();

        let active = store
            .resolve_effective_executable(ComponentId::Xtool, None, &provider)
            .unwrap()
            .unwrap();
        assert!(active.ends_with("1.24.0/xtool.AppImage"));

        let pinned = store
            .resolve_effective_executable(ComponentId::Xtool, Some("1.23.0"), &provider)
            .unwrap()
            .unwrap();
        assert!(pinned.ends_with("1.23.0/xtool.AppImage"));

        let missing = store
            .resolve_effective_executable(ComponentId::Xtool, Some("9.9.9"), &provider)
            .unwrap_err();
        assert!(missing.to_string().contains("xtoolbox install xtool 9.9.9"));
    }

    #[test]
    fn install_trust_defaults_for_legacy_sentinels_and_tracks_upstream_unverified() {
        let legacy_json = serde_json::json!({
            "version": "1.24.0",
            "sha256": "a".repeat(64),
            "bytes": 123,
            "source_url": "https://example.invalid/xtool.AppImage",
            "installed_at_unix": 42
        });
        let parsed: InstallSentinel = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(parsed.trust, InstallTrust::ManifestVerified);

        let (_dir, paths) = make_store();
        let store = ComponentStore::new(&paths);
        let lock = store.acquire_lock(ComponentId::Xtool).unwrap();

        stage_dummy(&paths, store, &lock, ComponentId::Xtool, "1.24.0", 10);
        store
            .activate(&lock, ComponentId::Xtool, "1.24.0", 2, false)
            .unwrap();
        assert_eq!(
            store.report(ComponentId::Xtool).unwrap().active_trust,
            Some(InstallTrust::ManifestVerified)
        );

        let staging = paths
            .component_staging_dir(ComponentId::Xtool, "1.26.0", 1, 20)
            .unwrap();
        ensure_dir(&staging).unwrap();
        write_atomic(&staging.join("xtool.AppImage"), b"dummy").unwrap();
        let sentinel = InstallSentinel {
            version: String::from("1.26.0"),
            sha256: "b".repeat(64),
            bytes: 5,
            source_url: String::from("https://example.invalid/xtool-1.26.0.AppImage"),
            installed_at_unix: 20,
            trust: InstallTrust::UpstreamUnverified,
        };
        store
            .commit_staged_dir(&lock, ComponentId::Xtool, &staging, &sentinel)
            .unwrap();
        store
            .activate(&lock, ComponentId::Xtool, "1.26.0", 2, false)
            .unwrap();
        assert_eq!(
            store.report(ComponentId::Xtool).unwrap().active_trust,
            Some(InstallTrust::UpstreamUnverified)
        );

        store.rollback(&lock, ComponentId::Xtool, 2, false).unwrap();
        assert_eq!(
            store.report(ComponentId::Xtool).unwrap().active_trust,
            Some(InstallTrust::ManifestVerified)
        );
    }
}
