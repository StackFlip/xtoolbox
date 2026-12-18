//! XDG and `XTOOLBOX_HOME` directory resolution plus the reserved `XSIM_*`
//! environment contract (ADR-001 & ADR-002).

use std::env;
use std::path::{Path, PathBuf};

use crate::manifest::ComponentId;
use crate::{CoreError, validate_version_str};

/// Unified root override collapsing `data`, `cache`, `config`, and `state`.
pub const ENV_XTOOLBOX_HOME: &str = "XTOOLBOX_HOME";
/// Explicit `DATA` directory override.
pub const ENV_XTOOLBOX_DATA_DIR: &str = "XTOOLBOX_DATA_DIR";
/// Explicit `CACHE` directory override.
pub const ENV_XTOOLBOX_CACHE_DIR: &str = "XTOOLBOX_CACHE_DIR";
/// Explicit `CONFIG` directory override.
pub const ENV_XTOOLBOX_CONFIG_DIR: &str = "XTOOLBOX_CONFIG_DIR";
/// Explicit `STATE` directory override.
pub const ENV_XTOOLBOX_STATE_DIR: &str = "XTOOLBOX_STATE_DIR";

/// Reserved environment variable handing the Apple Artifact Store to `xsim`.
pub const ENV_XSIM_APPLE_STORE: &str = "XSIM_APPLE_STORE";
/// Reserved environment variable handing extracted runtimes to `xsim`.
pub const ENV_XSIM_RUNTIMES_DIR: &str = "XSIM_RUNTIMES_DIR";
/// Reserved environment variable handing mutable state/prefixes to `xsim`.
pub const ENV_XSIM_STATE_DIR: &str = "XSIM_STATE_DIR";

/// Snapshot of directory-related environment variables for pure path resolution.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EnvSnapshot {
    /// `HOME` directory path.
    pub home: Option<PathBuf>,
    /// `XTOOLBOX_HOME` override.
    pub xtoolbox_home: Option<PathBuf>,
    /// `XTOOLBOX_DATA_DIR` override.
    pub xtoolbox_data_dir: Option<PathBuf>,
    /// `XTOOLBOX_CACHE_DIR` override.
    pub xtoolbox_cache_dir: Option<PathBuf>,
    /// `XTOOLBOX_CONFIG_DIR` override.
    pub xtoolbox_config_dir: Option<PathBuf>,
    /// `XTOOLBOX_STATE_DIR` override.
    pub xtoolbox_state_dir: Option<PathBuf>,
    /// `XDG_DATA_HOME` directory.
    pub xdg_data_home: Option<PathBuf>,
    /// `XDG_CACHE_HOME` directory.
    pub xdg_cache_home: Option<PathBuf>,
    /// `XDG_CONFIG_HOME` directory.
    pub xdg_config_home: Option<PathBuf>,
    /// `XDG_STATE_HOME` directory.
    pub xdg_state_home: Option<PathBuf>,
}

impl EnvSnapshot {
    /// Captures directory variables from the current process environment.
    #[expect(
        clippy::disallowed_methods,
        reason = "explicit process-environment capture seam for ToolboxPaths"
    )]
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            home: env::var_os("HOME").map(PathBuf::from),
            xtoolbox_home: env::var_os(ENV_XTOOLBOX_HOME).map(PathBuf::from),
            xtoolbox_data_dir: env::var_os(ENV_XTOOLBOX_DATA_DIR).map(PathBuf::from),
            xtoolbox_cache_dir: env::var_os(ENV_XTOOLBOX_CACHE_DIR).map(PathBuf::from),
            xtoolbox_config_dir: env::var_os(ENV_XTOOLBOX_CONFIG_DIR).map(PathBuf::from),
            xtoolbox_state_dir: env::var_os(ENV_XTOOLBOX_STATE_DIR).map(PathBuf::from),
            xdg_data_home: env::var_os("XDG_DATA_HOME").map(PathBuf::from),
            xdg_cache_home: env::var_os("XDG_CACHE_HOME").map(PathBuf::from),
            xdg_config_home: env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
            xdg_state_home: env::var_os("XDG_STATE_HOME").map(PathBuf::from),
        }
    }
}

/// Resolved `xtoolbox` XDG directory roots (ADR-002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolboxPaths {
    storage: Option<PathBuf>,
    data: PathBuf,
    cache: PathBuf,
    config: PathBuf,
    state: PathBuf,
}

/// Reserved environment variable contract passed to `xsim` once Stage 3 lands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XsimEnvContract {
    apple_store: PathBuf,
    runtimes: PathBuf,
    state: PathBuf,
}

impl XsimEnvContract {
    /// Path exported as `XSIM_APPLE_STORE`.
    #[must_use]
    pub fn apple_store_dir(&self) -> &Path {
        &self.apple_store
    }

    /// Path exported as `XSIM_RUNTIMES_DIR`.
    #[must_use]
    pub fn runtimes_dir(&self) -> &Path {
        &self.runtimes
    }

    /// Path exported as `XSIM_STATE_DIR`.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state
    }

    /// Returns the three canonical `(key, path)` pairs for child process spawn.
    #[must_use]
    pub fn as_env_pairs(&self) -> [(&'static str, &Path); 3] {
        [
            (ENV_XSIM_APPLE_STORE, self.apple_store.as_path()),
            (ENV_XSIM_RUNTIMES_DIR, self.runtimes.as_path()),
            (ENV_XSIM_STATE_DIR, self.state.as_path()),
        ]
    }
}

impl ToolboxPaths {
    /// Resolves `DATA`, `CACHE`, `CONFIG`, and `STATE` directories using ADR-002 precedence.
    ///
    /// Precedence for each directory kind:
    /// 1. Explicit `XTOOLBOX_<KIND>_DIR`
    /// 2. `$XTOOLBOX_HOME/<kind>`
    /// 3. `$XDG_<KIND>_HOME/xtoolbox` (ignored if unset or relative per XDG spec)
    /// 4. `$HOME/<xdg-default>/xtoolbox`
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::EmptyPathOverride`] or [`CoreError::RelativePathOverride`] when an
    /// explicit `XTOOLBOX_*` override is empty or relative, or [`CoreError::MissingHomeDir`]
    /// when a directory falls back to `HOME` and `HOME` is unset or relative.
    ///
    /// # Panics
    ///
    /// Panics only if an internal resolved-path absoluteness invariant is violated.
    pub fn resolve(snapshot: &EnvSnapshot) -> Result<Self, CoreError> {
        let toolbox_home =
            validate_optional_override(ENV_XTOOLBOX_HOME, snapshot.xtoolbox_home.as_deref())?;

        let data = resolve_dir(
            ENV_XTOOLBOX_DATA_DIR,
            snapshot.xtoolbox_data_dir.as_deref(),
            toolbox_home,
            "data",
            snapshot.xdg_data_home.as_deref(),
            snapshot.home.as_deref(),
            ".local/share",
        )?;
        let cache = resolve_dir(
            ENV_XTOOLBOX_CACHE_DIR,
            snapshot.xtoolbox_cache_dir.as_deref(),
            toolbox_home,
            "cache",
            snapshot.xdg_cache_home.as_deref(),
            snapshot.home.as_deref(),
            ".cache",
        )?;
        let config = resolve_dir(
            ENV_XTOOLBOX_CONFIG_DIR,
            snapshot.xtoolbox_config_dir.as_deref(),
            toolbox_home,
            "config",
            snapshot.xdg_config_home.as_deref(),
            snapshot.home.as_deref(),
            ".config",
        )?;
        let state = resolve_dir(
            ENV_XTOOLBOX_STATE_DIR,
            snapshot.xtoolbox_state_dir.as_deref(),
            toolbox_home,
            "state",
            snapshot.xdg_state_home.as_deref(),
            snapshot.home.as_deref(),
            ".local/state",
        )?;

        assert!(data.is_absolute());
        assert!(cache.is_absolute());
        assert!(config.is_absolute());
        assert!(state.is_absolute());

        Ok(Self {
            storage: None,
            data,
            cache,
            config,
            state,
        })
    }

    /// Reloads the storage setting for a process launch or long-lived RPC connection.
    ///
    /// # Errors
    ///
    /// Returns the config error if the selected storage location cannot be used.
    pub fn with_configured_storage(&self) -> Result<Self, CoreError> {
        let mut resolved = self.clone();
        resolved.storage = crate::config::ToolboxConfig::load(self)?
            .storage_folder
            .map(|path| path.join("xtoolbox"));
        Ok(resolved)
    }

    /// Custom Apple storage root, if selected.
    #[must_use]
    pub fn storage_root(&self) -> Option<&Path> {
        self.storage.as_deref()
    }

    /// Apple staging follows custom storage while Component transfers stay under CACHE.
    #[must_use]
    pub fn apple_downloads_dir(&self) -> PathBuf {
        self.storage_root().unwrap_or(&self.cache).join("downloads")
    }

    /// Root `DATA` directory (`~/.local/share/xtoolbox`).
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data
    }

    /// Root `CACHE` directory (`~/.cache/xtoolbox`).
    #[must_use]
    pub fn cache_dir(&self) -> &Path {
        &self.cache
    }

    /// Root `CONFIG` directory (`~/.config/xtoolbox`).
    #[must_use]
    pub fn config_dir(&self) -> &Path {
        &self.config
    }

    /// Root `STATE` directory (`~/.local/state/xtoolbox`).
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state
    }

    /// Directory placed on `PATH` containing `argv[0]` Shims (`DATA/bin`).
    #[must_use]
    pub fn bin_dir(&self) -> PathBuf {
        self.data.join("bin")
    }

    /// Directory holding versioned `xtoolbox` binaries (`DATA/versions`).
    #[must_use]
    pub fn versions_dir(&self) -> PathBuf {
        self.data.join("versions")
    }

    /// Active `xtoolbox` symlink (`DATA/current`).
    #[must_use]
    pub fn current_link(&self) -> PathBuf {
        self.data.join("current")
    }

    /// Directory holding managed tool versions (`DATA/tools/<component>`).
    ///
    /// # Panics
    ///
    /// Panics only if an internal path absoluteness invariant is violated.
    #[must_use]
    pub fn component_dir(&self, component: ComponentId) -> PathBuf {
        let dir = match component {
            ComponentId::Xtoolbox => self.versions_dir(),
            ComponentId::Xtool | ComponentId::Swift | ComponentId::Xsim | ComponentId::Xdev => {
                self.data.join("tools").join(component.as_str())
            }
        };
        assert!(dir.is_absolute());
        dir
    }

    /// Content-addressed Apple Artifact Store root (`DATA/apple`).
    #[must_use]
    pub fn apple_store_dir(&self) -> PathBuf {
        self.storage_root().unwrap_or(&self.data).join("apple")
    }

    /// Content-addressed Apple blob directory (`DATA/apple/blobs/sha256`).
    #[must_use]
    pub fn apple_blobs_dir(&self) -> PathBuf {
        self.apple_store_dir().join("blobs").join("sha256")
    }

    /// Apple Artifact Store metadata index (`DATA/apple/index.json`).
    #[must_use]
    pub fn apple_index_path(&self) -> PathBuf {
        self.apple_store_dir().join("index.json")
    }

    /// Extracted runtimes directory (`DATA/runtimes`).
    #[must_use]
    pub fn runtimes_dir(&self) -> PathBuf {
        self.storage_root().unwrap_or(&self.data).join("runtimes")
    }

    /// Stage 3 extracted iOS runtime directory (`DATA/runtimes/ios/<version>`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVersion`] if `version` is unsafe as a directory component.
    pub fn ios_runtime_dir(&self, version: &str) -> Result<PathBuf, CoreError> {
        validate_version_str(version)?;
        Ok(self.runtimes_dir().join("ios").join(version))
    }

    /// Per-user `xsim` configuration directory (`CONFIG/xsim`).
    #[must_use]
    pub fn xsim_config_dir(&self) -> PathBuf {
        self.config.join("xsim")
    }

    /// Stage 3 per-runtime `xsim` prefix directory (`STATE/xsim/prefixes`).
    #[must_use]
    pub fn xsim_prefixes_dir(&self) -> PathBuf {
        self.state.join("xsim").join("prefixes")
    }

    /// Local UNIX domain RPC socket served by `xtoolbox serve` (`STATE/rpc.sock`).
    #[must_use]
    pub fn rpc_socket_path(&self) -> PathBuf {
        self.state.join("rpc.sock")
    }

    /// Per-component advisory lock directory (`STATE/locks`).
    #[must_use]
    pub fn locks_dir(&self) -> PathBuf {
        self.state.join("locks")
    }

    /// Operation log directory (`STATE/logs`).
    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.state.join("logs")
    }

    /// Resumable setup wizard state file (`STATE/setup.json`).
    #[must_use]
    pub fn setup_state_path(&self) -> PathBuf {
        self.state.join("setup.json")
    }

    /// User configuration file (`CONFIG/config.toml`).
    #[must_use]
    pub fn config_file_path(&self) -> PathBuf {
        self.config.join("config.toml")
    }

    /// Last verified manifest cache file (`CACHE/manifest.json`).
    #[must_use]
    pub fn manifest_cache_path(&self) -> PathBuf {
        self.cache.join("manifest.json")
    }

    /// Last verified manifest minisign signature (`CACHE/manifest.json.minisig`).
    #[must_use]
    pub fn manifest_sig_cache_path(&self) -> PathBuf {
        self.cache.join("manifest.json.minisig")
    }

    /// Resumable download staging directory (`CACHE/downloads`).
    #[must_use]
    pub fn downloads_dir(&self) -> PathBuf {
        self.cache.join("downloads")
    }

    /// Background update check metadata file (`CACHE/update-check.json`).
    #[must_use]
    pub fn update_check_path(&self) -> PathBuf {
        self.cache.join("update-check.json")
    }

    /// Shell environment snippet for POSIX shells (`CONFIG/env`).
    #[must_use]
    pub fn env_sh_path(&self) -> PathBuf {
        self.config.join("env")
    }

    /// Shell environment snippet for fish (`CONFIG/env.fish`).
    #[must_use]
    pub fn env_fish_path(&self) -> PathBuf {
        self.config.join("env.fish")
    }

    /// Advisory file lock path for `component` (`STATE/locks/<component>.lock`).
    #[must_use]
    pub fn component_lock_path(&self, component: ComponentId) -> PathBuf {
        self.locks_dir()
            .join(format!("{}.lock", component.as_str()))
    }

    /// Active version pointer JSON for `component` (`<component_dir>/active.json`).
    #[must_use]
    pub fn component_active_path(&self, component: ComponentId) -> PathBuf {
        self.component_dir(component).join("active.json")
    }

    /// Previous rollback pointer JSON for `component` (`<component_dir>/previous.json`).
    #[must_use]
    pub fn component_previous_path(&self, component: ComponentId) -> PathBuf {
        self.component_dir(component).join("previous.json")
    }

    /// Directory for a specific installed version of `component`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVersion`] if `version` is unsafe as a path component.
    pub fn component_version_dir(
        &self,
        component: ComponentId,
        version: &str,
    ) -> Result<PathBuf, CoreError> {
        validate_version_str(version)?;
        Ok(self.component_dir(component).join(version))
    }

    /// Sibling staging directory used before atomic commit into the component store.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVersion`] if `version` is malformed.
    pub fn component_staging_dir(
        &self,
        component: ComponentId,
        version: &str,
        pid: u32,
        nonce: u64,
    ) -> Result<PathBuf, CoreError> {
        validate_version_str(version)?;
        Ok(self
            .component_dir(component)
            .join(format!(".staging-{version}-{pid}-{nonce}")))
    }

    /// Sentinel path inside a version directory (`<version_dir>/.install-complete.json`).
    #[must_use]
    pub fn install_complete_path(&self, version_dir: &Path) -> PathBuf {
        let _ = self;
        version_dir.join(".install-complete.json")
    }

    /// Path to a symlink inside `DATA/bin`.
    #[must_use]
    pub fn shim_path(&self, name: &str) -> PathBuf {
        self.bin_dir().join(name)
    }

    /// Root directory for isolated Swift toolchain storage (`DATA/tools/swift`).
    #[must_use]
    pub fn swift_root_dir(&self) -> PathBuf {
        self.component_dir(ComponentId::Swift)
    }

    /// Isolated `SWIFTLY_HOME_DIR` (`DATA/tools/swift/home`).
    #[must_use]
    pub fn swiftly_home_dir(&self) -> PathBuf {
        self.swift_root_dir().join("home")
    }

    /// Isolated `SWIFTLY_BIN_DIR` (`DATA/tools/swift/bin`).
    #[must_use]
    pub fn swiftly_bin_dir(&self) -> PathBuf {
        self.swift_root_dir().join("bin")
    }

    /// Builds the reserved `XSIM_*` environment contract (ADR-001).
    ///
    /// # Panics
    ///
    /// Panics only if an internal path absoluteness invariant is violated.
    #[must_use]
    pub fn xsim_env_contract(&self) -> XsimEnvContract {
        let contract = XsimEnvContract {
            apple_store: self.apple_store_dir(),
            runtimes: self.runtimes_dir(),
            state: self.state.join("xsim"),
        };
        assert!(contract.apple_store.is_absolute());
        assert!(contract.runtimes.is_absolute());
        assert!(contract.state.is_absolute());
        contract
    }
}

fn validate_optional_override<'a>(
    variable: &'static str,
    value: Option<&'a Path>,
) -> Result<Option<&'a Path>, CoreError> {
    let Some(path) = value else {
        return Ok(None);
    };
    if path.as_os_str().is_empty() {
        return Err(CoreError::EmptyPathOverride { variable });
    }
    if !path.is_absolute() {
        return Err(CoreError::RelativePathOverride { variable });
    }
    assert!(path.is_absolute());
    Ok(Some(path))
}

fn resolve_dir(
    override_var: &'static str,
    explicit_override: Option<&Path>,
    toolbox_home: Option<&Path>,
    home_subdir: &str,
    xdg_home: Option<&Path>,
    home: Option<&Path>,
    home_default_suffix: &str,
) -> Result<PathBuf, CoreError> {
    if let Some(path) = validate_optional_override(override_var, explicit_override)? {
        return Ok(path.to_path_buf());
    }
    if let Some(root) = toolbox_home {
        let joined = root.join(home_subdir);
        assert!(joined.is_absolute());
        return Ok(joined);
    }
    // Per XDG Base Directory Specification, relative XDG_*_HOME values are ignored.
    if let Some(xdg) = xdg_home
        && xdg.is_absolute()
    {
        return Ok(xdg.join("xtoolbox"));
    }
    let Some(user_home) = home else {
        return Err(CoreError::MissingHomeDir);
    };
    if !user_home.is_absolute() {
        return Err(CoreError::MissingHomeDir);
    }
    let fallback = user_home.join(home_default_suffix).join("xtoolbox");
    assert!(fallback.is_absolute());
    Ok(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_default_xdg_paths_from_home() {
        let env = EnvSnapshot {
            home: Some(PathBuf::from("/home/dev")),
            ..EnvSnapshot::default()
        };
        let paths = ToolboxPaths::resolve(&env).unwrap();

        assert_eq!(
            paths.data_dir(),
            Path::new("/home/dev/.local/share/xtoolbox")
        );
        assert_eq!(paths.cache_dir(), Path::new("/home/dev/.cache/xtoolbox"));
        assert_eq!(paths.config_dir(), Path::new("/home/dev/.config/xtoolbox"));
        assert_eq!(
            paths.state_dir(),
            Path::new("/home/dev/.local/state/xtoolbox")
        );
        assert_eq!(
            paths.bin_dir(),
            Path::new("/home/dev/.local/share/xtoolbox/bin")
        );
        assert_eq!(
            paths.component_dir(ComponentId::Xtool),
            Path::new("/home/dev/.local/share/xtoolbox/tools/xtool")
        );
        assert_eq!(
            paths.component_dir(ComponentId::Xtoolbox),
            Path::new("/home/dev/.local/share/xtoolbox/versions")
        );
    }

    #[test]
    fn respects_xdg_overrides_and_ignores_relative_xdg() {
        let env = EnvSnapshot {
            home: Some(PathBuf::from("/home/dev")),
            xdg_data_home: Some(PathBuf::from("/srv/xdg-data")),
            xdg_cache_home: Some(PathBuf::from("relative/cache")),
            ..EnvSnapshot::default()
        };
        let paths = ToolboxPaths::resolve(&env).unwrap();

        assert_eq!(paths.data_dir(), Path::new("/srv/xdg-data/xtoolbox"));
        assert_eq!(paths.cache_dir(), Path::new("/home/dev/.cache/xtoolbox"));
    }

    #[test]
    fn xtoolbox_home_and_explicit_override_precedence() {
        let env = EnvSnapshot {
            home: Some(PathBuf::from("/home/dev")),
            xtoolbox_home: Some(PathBuf::from("/tmp/xt-root")),
            xtoolbox_data_dir: Some(PathBuf::from("/mnt/fast-nvme/xtoolbox-data")),
            xdg_config_home: Some(PathBuf::from("/ignored/xdg")),
            ..EnvSnapshot::default()
        };
        let paths = ToolboxPaths::resolve(&env).unwrap();

        assert_eq!(paths.data_dir(), Path::new("/mnt/fast-nvme/xtoolbox-data"));
        assert_eq!(paths.cache_dir(), Path::new("/tmp/xt-root/cache"));
        assert_eq!(paths.config_dir(), Path::new("/tmp/xt-root/config"));
        assert_eq!(paths.state_dir(), Path::new("/tmp/xt-root/state"));

        let contract = paths.xsim_env_contract();
        assert_eq!(
            contract.apple_store_dir(),
            Path::new("/mnt/fast-nvme/xtoolbox-data/apple")
        );
        assert_eq!(
            contract.runtimes_dir(),
            Path::new("/mnt/fast-nvme/xtoolbox-data/runtimes")
        );
        assert_eq!(contract.state_dir(), Path::new("/tmp/xt-root/state/xsim"));
        let pairs = contract.as_env_pairs();
        assert_eq!(pairs[0].0, "XSIM_APPLE_STORE");
        assert_eq!(pairs[1].0, "XSIM_RUNTIMES_DIR");
        assert_eq!(pairs[2].0, "XSIM_STATE_DIR");
        assert_eq!(
            paths.xsim_config_dir(),
            Path::new("/tmp/xt-root/config/xsim")
        );
        assert_eq!(
            paths.xsim_prefixes_dir(),
            Path::new("/tmp/xt-root/state/xsim/prefixes")
        );
        assert_eq!(
            paths.rpc_socket_path(),
            Path::new("/tmp/xt-root/state/rpc.sock")
        );
        assert_eq!(
            paths.ios_runtime_dir("26.5").unwrap(),
            Path::new("/mnt/fast-nvme/xtoolbox-data/runtimes/ios/26.5")
        );
    }

    #[test]
    fn rejects_missing_home_and_invalid_overrides() {
        assert_eq!(
            ToolboxPaths::resolve(&EnvSnapshot::default()),
            Err(CoreError::MissingHomeDir)
        );

        let empty_home = EnvSnapshot {
            xtoolbox_home: Some(PathBuf::new()),
            ..EnvSnapshot::default()
        };
        assert_eq!(
            ToolboxPaths::resolve(&empty_home),
            Err(CoreError::EmptyPathOverride {
                variable: ENV_XTOOLBOX_HOME
            })
        );

        let relative_data = EnvSnapshot {
            home: Some(PathBuf::from("/home/dev")),
            xtoolbox_data_dir: Some(PathBuf::from("local/data")),
            ..EnvSnapshot::default()
        };
        assert_eq!(
            ToolboxPaths::resolve(&relative_data),
            Err(CoreError::RelativePathOverride {
                variable: ENV_XTOOLBOX_DATA_DIR
            })
        );
    }
}
