//! Unified 10-step component installer, self-updater, and package-manager guard (ADR-002).

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::archive::{extract_tar_gz_safe, stage_single_executable};
use crate::artifact_downloader::NativeRangeDownloader;
use crate::atomic::{ensure_dir, remove_dir_best_effort, remove_file_best_effort};
use crate::config::ToolboxConfig;
use crate::downloader::DownloadClient;
use crate::env_setup::write_env_snippets;
use crate::manifest::{
    ASSET_BYTES_MAX, AssetSpec, CompatEvaluation, ComponentId, PRODUCTION_MINISIGN_PUBKEY,
    SignedManifest, host_asset_key, load_cached_manifest,
};
use crate::paths::ToolboxPaths;
use crate::store::{
    ActivationResult, ComponentStore, InstallSentinel, InstallTrust, RollbackResult,
};
use crate::swift::{
    IsolatedSwiftlyProvider, POST_INSTALL_HOOK_TIMEOUT_SECS, SUBPROCESS_TIMEOUT_SECS,
    SwiftProvider, build_isolated_path, forget_missing_packages, missing_packages_remedy,
    run_command_bounded, tail_snippet_bytes,
};
use crate::upstream::{
    DEFAULT_XTOOL_RELEASES_API_URL, UpstreamPolicy, resolve_xtool_upstream_release,
};
use crate::zsync::{
    ZsyncAttemptOutcome, ZsyncDownloadRequest, is_safe_seed_file, try_zsync_delta_download,
    write_deterministic_rsyncable_tar_gz,
};
use crate::{CoreError, TOOLBOX_VERSION, unix_timestamp_secs, validate_version_str};

static ZSYNC_SEED_NONCE: AtomicU64 = AtomicU64::new(0);

/// Detected external package manager owning the running `xtoolbox` binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageManagerOwner {
    /// Homebrew on macOS or Linuxbrew.
    Homebrew,
    /// Nix store installation.
    Nix,
    /// System Linux distribution package manager.
    SystemPackage,
}

impl PackageManagerOwner {
    /// Human-readable package manager name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Homebrew => "Homebrew",
            Self::Nix => "Nix",
            Self::SystemPackage => "your system package manager",
        }
    }

    /// Actionable upgrade instruction shown when self-update is refused.
    #[must_use]
    pub const fn upgrade_hint(self) -> &'static str {
        match self {
            Self::Homebrew => "brew upgrade xtoolbox",
            Self::Nix => "nix profile upgrade xtoolbox (or update your Nix configuration)",
            Self::SystemPackage => "your distro package manager (apt/dnf/pacman)",
        }
    }
}

/// Detects whether `exe_path` is owned by Homebrew, Nix, or a distro package manager.
///
/// Pure function taking a path so every ownership prefix can be unit-tested cleanly.
#[must_use]
pub fn detect_package_manager_owner(exe_path: &Path) -> Option<PackageManagerOwner> {
    let text = exe_path.to_str()?;
    if text.starts_with("/nix/store/") {
        return Some(PackageManagerOwner::Nix);
    }
    if text.starts_with("/opt/homebrew/")
        || text.starts_with("/usr/local/Cellar/")
        || text.starts_with("/home/linuxbrew/.linuxbrew/")
    {
        return Some(PackageManagerOwner::Homebrew);
    }
    if text.starts_with("/usr/bin/")
        || text.starts_with("/usr/sbin/")
        || text.starts_with("/bin/")
        || text.starts_with("/sbin/")
    {
        return Some(PackageManagerOwner::SystemPackage);
    }
    None
}

/// Options controlling component installation and self-update.
#[derive(Debug, Clone)]
pub struct InstallOptions {
    /// Allow installing components marked `preview` (such as `xsim`).
    pub allow_preview: bool,
    /// Run `<binary> --version` smoke validation before committing a staged install.
    pub verify_smoke: bool,
    /// Path to the currently running `xtoolbox` binary (used for package-manager guard).
    pub current_exe_path: Option<PathBuf>,
    /// Running `xtoolbox` version checked against `min_version_to_apply`.
    pub current_toolbox_version: String,
    /// Override host platform key (defaults to [`host_asset_key`]).
    pub asset_key_override: Option<String>,
}

impl Default for InstallOptions {
    fn default() -> Self {
        Self {
            allow_preview: false,
            verify_smoke: true,
            current_exe_path: std::env::current_exe().ok(),
            current_toolbox_version: TOOLBOX_VERSION.to_owned(),
            asset_key_override: None,
        }
    }
}

/// Options controlling opt-in upstream GitHub installation for `xtool`.
#[derive(Debug, Clone)]
pub struct UpstreamInstallOptions {
    /// GitHub Releases API URL (defaults to [`DEFAULT_XTOOL_RELEASES_API_URL`]).
    pub api_url: String,
    /// Version floor, major ceiling, and prerelease policy.
    pub policy: UpstreamPolicy,
    /// Run `--version` and CLI-contract smoke validation before committing.
    pub verify_smoke: bool,
    /// Override host platform key (defaults to [`host_asset_key`]).
    pub asset_key_override: Option<String>,
}

impl Default for UpstreamInstallOptions {
    fn default() -> Self {
        Self {
            api_url: DEFAULT_XTOOL_RELEASES_API_URL.to_owned(),
            policy: UpstreamPolicy::default(),
            verify_smoke: true,
            asset_key_override: None,
        }
    }
}

/// Result of installing and activating one component from a signed manifest or upstream release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallOutcome {
    /// Component installed.
    pub component: ComponentId,
    /// Installed and activated version.
    pub version: String,
    /// `true` when the version was already staged and verified on disk.
    pub already_installed: bool,
    /// Atomic activation and pruning result.
    pub activation: ActivationResult,
    /// Non-fatal compatibility warnings from the manifest's `compat` matrix.
    pub compat_warnings: Vec<String>,
    /// Non-fatal actionable notice from the post-install `xtool sdk status` hook.
    #[serde(default)]
    pub sdk_status_notice: Option<String>,
    /// Trust provenance recorded for the activated version.
    #[serde(default)]
    pub trust: InstallTrust,
    /// Verified or computed lowercase hex SHA-256 digest of the installed asset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Dry-run update check report for one component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckEntry {
    /// Component identifier.
    pub component: ComponentId,
    /// Currently active installed version, if any.
    pub installed_version: Option<String>,
    /// Version published in the signed manifest or upstream release.
    pub manifest_version: String,
    /// Pinned version from `config.toml`, if any.
    pub pinned_version: Option<String>,
    /// Whether an update would be applied.
    pub update_available: bool,
    /// Whether the update is held back by a user pin.
    pub skipped_due_to_pin: bool,
    /// Trust provenance of the candidate update source.
    #[serde(default)]
    pub trust: InstallTrust,
}

/// Executes the ADR-002 10-step verified install and atomic activation for `component`.
///
/// # Errors
///
/// Returns [`CoreError`] on preview gate denial, package-manager ownership,
/// `min_version_to_apply` mismatch, download/hash failure, unsafe archive,
/// smoke-check failure, or filesystem errors.
pub fn install_from_manifest(
    paths: &ToolboxPaths,
    config: &ToolboxConfig,
    downloader: &DownloadClient,
    manifest: &SignedManifest,
    component: ComponentId,
    requested_version: Option<&str>,
    options: &InstallOptions,
) -> Result<InstallOutcome, CoreError> {
    manifest.check_min_version(&options.current_toolbox_version)?;
    guard_self_update(component, options.current_exe_path.as_deref())?;

    let asset_key = options
        .asset_key_override
        .clone()
        .unwrap_or_else(host_asset_key);
    let (manifest_version, asset) =
        manifest.resolve_asset(component, &asset_key, options.allow_preview)?;

    if let Some(req) = requested_version {
        ensure_requested_matches_manifest(component, req, manifest_version)?;
    }

    let store = ComponentStore::new(paths);
    let lock = store.acquire_lock(component)?;
    let prior_swift = if component == ComponentId::Swift {
        store.active_version(ComponentId::Swift)?
    } else {
        None
    };

    let stage_req = StageRequest {
        paths,
        store,
        lock: &lock,
        downloader,
        component,
        version: manifest_version,
        asset,
        verify_smoke: options.verify_smoke,
    };
    let already_installed = ensure_component_staged(&stage_req)?;

    let activation = if component == ComponentId::Swift {
        activate_swift_with_rollback(
            paths,
            store,
            &lock,
            config,
            manifest_version,
            prior_swift.as_deref(),
            options.verify_smoke,
        )?
    } else {
        store.activate(
            &lock,
            component,
            manifest_version,
            config.keep_versions,
            config.bare_shims,
        )?
    };
    let compat_warnings = collect_compat_warnings(store, manifest)?;
    let sdk_status_notice = run_post_install_hooks(paths, component)?;

    Ok(InstallOutcome {
        component,
        version: manifest_version.to_owned(),
        already_installed,
        activation,
        compat_warnings,
        sdk_status_notice,
        trust: InstallTrust::ManifestVerified,
        sha256: Some(asset.sha256.clone()),
    })
}

fn ensure_requested_matches_manifest(
    component: ComponentId,
    requested: &str,
    manifest_version: &str,
) -> Result<(), CoreError> {
    validate_version_str(requested)?;
    if requested != manifest_version {
        let hint = if component == ComponentId::Xtool {
            "; pass --upstream to install directly from upstream GitHub"
        } else {
            ""
        };
        return Err(CoreError::ManifestInvalid {
            message: format!(
                "manifest pins '{}' at {manifest_version}, not requested version {requested}{hint}",
                component.as_str()
            ),
        });
    }
    Ok(())
}

/// Checks whether a newer compatible upstream `xtool` release is available from GitHub Releases.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] for components other than `xtool`, or propagates
/// resolver and store read errors.
pub fn plan_upstream_update(
    paths: &ToolboxPaths,
    config: &ToolboxConfig,
    downloader: &DownloadClient,
    component: ComponentId,
    explicitly_requested: bool,
    options: &UpstreamInstallOptions,
) -> Result<UpdateCheckEntry, CoreError> {
    if component != ComponentId::Xtool {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "--upstream is currently supported only for 'xtool', not '{}'",
                component.as_str()
            ),
        });
    }
    let asset_key = options
        .asset_key_override
        .clone()
        .unwrap_or_else(host_asset_key);
    let resolved = resolve_xtool_upstream_release(
        downloader,
        &options.api_url,
        None,
        &asset_key,
        options.policy,
    )?;
    let store = ComponentStore::new(paths);
    let installed_version = store.active_version(component)?;
    let pinned_version = config.pinned_version(component).map(str::to_owned);
    let skipped_due_to_pin = !explicitly_requested && pinned_version.is_some();
    let update_available =
        installed_version.as_deref() != Some(resolved.version.as_str()) && !skipped_due_to_pin;
    Ok(UpdateCheckEntry {
        component,
        installed_version,
        manifest_version: resolved.version,
        pinned_version,
        update_available,
        skipped_due_to_pin,
        trust: InstallTrust::UpstreamUnverified,
    })
}

/// Installs and atomically activates `xtool` directly from upstream GitHub Releases.
///
/// Records [`InstallTrust::UpstreamUnverified`] in `.install-complete.json` (unless that
/// exact version was already installed from a verified manifest).
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] for non-`xtool` components or policy rejections,
/// or propagates download, smoke-check, lock, and activation errors.
pub fn install_from_upstream(
    paths: &ToolboxPaths,
    config: &ToolboxConfig,
    downloader: &DownloadClient,
    component: ComponentId,
    requested_version: Option<&str>,
    options: &UpstreamInstallOptions,
) -> Result<InstallOutcome, CoreError> {
    if component != ComponentId::Xtool {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "--upstream is currently supported only for 'xtool', not '{}'",
                component.as_str()
            ),
        });
    }
    let asset_key = options
        .asset_key_override
        .clone()
        .unwrap_or_else(host_asset_key);
    let resolved = resolve_xtool_upstream_release(
        downloader,
        &options.api_url,
        requested_version,
        &asset_key,
        options.policy,
    )?;
    let store = ComponentStore::new(paths);
    let lock = store.acquire_lock(component)?;
    let (already_installed, trust, sha256) =
        ensure_upstream_staged(paths, store, &lock, downloader, &resolved, options)?;

    let activation = store.activate(
        &lock,
        component,
        &resolved.version,
        config.keep_versions,
        config.bare_shims,
    )?;
    let compat_warnings = match load_cached_manifest(
        paths,
        PRODUCTION_MINISIGN_PUBKEY,
        downloader.allow_loopback_http(),
    ) {
        Ok(Some(manifest)) => collect_compat_warnings(store, &manifest)?,
        _ => Vec::new(),
    };
    let sdk_status_notice = run_post_install_hooks(paths, component)?;
    Ok(InstallOutcome {
        component,
        version: resolved.version,
        already_installed,
        activation,
        compat_warnings,
        sdk_status_notice,
        trust,
        sha256,
    })
}

fn ensure_upstream_staged(
    paths: &ToolboxPaths,
    store: ComponentStore<'_>,
    lock: &crate::atomic::ComponentLock,
    downloader: &DownloadClient,
    resolved: &crate::upstream::ResolvedUpstreamRelease,
    options: &UpstreamInstallOptions,
) -> Result<(bool, InstallTrust, Option<String>), CoreError> {
    let component = resolved.component;
    if let Some(existing) = store.read_sentinel(component, &resolved.version)? {
        return Ok((true, existing.trust, Some(existing.sha256)));
    }
    let (part_path, computed_sha, actual_bytes) = downloader.download_upstream_asset(
        paths,
        component,
        &resolved.version,
        &resolved.url,
        resolved.expected_bytes,
        resolved.expected_sha256.as_deref(),
    )?;
    let staging_dir = paths.component_staging_dir(
        component,
        &resolved.version,
        std::process::id(),
        unix_timestamp_secs(),
    )?;
    if staging_dir.exists() {
        remove_dir_best_effort(&staging_dir);
    }
    if let Err(err) = stage_single_executable(&part_path, &staging_dir, Path::new("xtool.AppImage"))
    {
        remove_dir_best_effort(&staging_dir);
        return Err(err);
    }
    if options.verify_smoke
        && let Err(err) = run_xtool_cli_contract_smoke_check(
            &staging_dir,
            &resolved.version,
            !options.policy.allow_major_upgrade,
        )
    {
        remove_dir_best_effort(&staging_dir);
        return Err(err);
    }
    let sentinel = InstallSentinel {
        version: resolved.version.clone(),
        sha256: computed_sha.clone(),
        bytes: actual_bytes,
        source_url: resolved.url.clone(),
        installed_at_unix: unix_timestamp_secs(),
        trust: InstallTrust::UpstreamUnverified,
    };
    store.commit_staged_dir(lock, component, &staging_dir, &sentinel)?;
    remove_file_best_effort(&part_path);
    Ok((false, InstallTrust::UpstreamUnverified, Some(computed_sha)))
}

fn ensure_component_staged(req: &StageRequest<'_>) -> Result<bool, CoreError> {
    let already_installed = req.store.is_version_installed(req.component, req.version)?;
    if already_installed {
        if req.component == ComponentId::Swift {
            activate_existing_swift(req.paths, req.store, req.version, req.verify_smoke)?;
        }
        return Ok(true);
    }
    download_stage_and_commit(req)?;
    Ok(false)
}

/// Performs an offline rollback of `component`, switching `swiftly` when rolling back `swift`,
/// and refreshes `CONFIG/env*` snippets.
///
/// # Errors
///
/// Returns [`CoreError::NoRollbackTarget`], [`CoreError::ComponentNotInstalled`],
/// [`CoreError::SwiftProvisionFailed`], or [`CoreError::Io`] on failure.
pub fn rollback_component(
    paths: &ToolboxPaths,
    config: &ToolboxConfig,
    component: ComponentId,
) -> Result<RollbackResult, CoreError> {
    let store = ComponentStore::new(paths);
    let lock = store.acquire_lock(component)?;
    let Some(target) = store.previous_version(component)? else {
        return Err(CoreError::NoRollbackTarget { component });
    };
    if !store.is_version_installed(component, &target)? {
        return Err(CoreError::ComponentNotInstalled {
            component,
            version: target,
        });
    }
    if component == ComponentId::Swift
        && IsolatedSwiftlyProvider::swiftly_binary_path(paths).is_file()
    {
        IsolatedSwiftlyProvider.use_swift_toolchain(paths, &target)?;
    }
    let result = store.rollback(&lock, component, config.keep_versions, config.bare_shims)?;
    let _ = write_env_snippets(paths)?;
    Ok(result)
}

/// Runs the bounded non-fatal post-install `xtool sdk status` hook (ADR-002 step 10).
///
/// Never fails an installation or update; returns an actionable notice when
/// `xtool sdk status` fails, times out, or reports missing/outdated Darwin SDK state.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "subprocess seam: inherits host PATH and respects APPIMAGE_EXTRACT_AND_RUN"
)]
pub fn check_xtool_sdk_status(paths: &ToolboxPaths) -> Option<String> {
    let store = ComponentStore::new(paths);
    let provider = IsolatedSwiftlyProvider;
    let xtool_bin = store
        .active_executable_path(ComponentId::Xtool, &provider)
        .ok()
        .flatten()?;

    let mut command = Command::new(&xtool_bin);
    command.args(["sdk", "status"]);
    command.env(
        "PATH",
        build_isolated_path(
            &provider.path_prepend_dir(paths),
            std::env::var_os("PATH").as_deref(),
        ),
    );
    for (key, value) in provider.env_pairs(paths) {
        command.env(key, value);
    }
    #[cfg(target_os = "linux")]
    if !Path::new("/dev/fuse").exists() && std::env::var_os("APPIMAGE_EXTRACT_AND_RUN").is_none() {
        command.env("APPIMAGE_EXTRACT_AND_RUN", "1");
    }

    match run_command_bounded(&mut command, POST_INSTALL_HOOK_TIMEOUT_SECS) {
        Ok(out) => evaluate_sdk_status_output(&out),
        Err(err) => Some(format!(
            "could not inspect Darwin SDK via 'xtool sdk status' ({err}); \
             run 'xtoolbox xtool sdk status' to verify your SDK."
        )),
    }
}

/// Computes what `xtoolbox update --check` would update without modifying disk.
///
/// # Errors
///
/// Propagates manifest or store read errors.
pub fn plan_updates(
    paths: &ToolboxPaths,
    config: &ToolboxConfig,
    manifest: &SignedManifest,
    targets: &[ComponentId],
    allow_preview: bool,
) -> Result<Vec<UpdateCheckEntry>, CoreError> {
    let store = ComponentStore::new(paths);
    let components = resolve_update_targets(manifest, targets, allow_preview);
    let mut plan = Vec::with_capacity(components.len());

    for component in components {
        let (manifest_version, _assets) = manifest.component_release(component, allow_preview)?;
        let installed_version = store.active_version(component)?;
        let pinned_version = config.pinned_version(component).map(str::to_owned);
        let explicitly_requested = targets.contains(&component);
        let skipped_due_to_pin = !explicitly_requested && pinned_version.is_some();
        let update_available =
            installed_version.as_deref() != Some(manifest_version) && !skipped_due_to_pin;

        plan.push(UpdateCheckEntry {
            component,
            installed_version,
            manifest_version: manifest_version.to_owned(),
            pinned_version,
            update_available,
            skipped_due_to_pin,
            trust: InstallTrust::ManifestVerified,
        });
    }
    Ok(plan)
}

/// Evaluates compatibility between the currently active `xtool` and `swift` versions.
///
/// # Errors
///
/// Propagates store read errors.
pub fn collect_compat_warnings(
    store: ComponentStore<'_>,
    manifest: &SignedManifest,
) -> Result<Vec<String>, CoreError> {
    let mut warnings = Vec::new();
    let Some(xtool_ver) = store.active_version(ComponentId::Xtool)? else {
        return Ok(warnings);
    };
    let Some(swift_ver) = store.active_version(ComponentId::Swift)? else {
        return Ok(warnings);
    };

    match manifest.evaluate_compat(&xtool_ver, &swift_ver) {
        CompatEvaluation::Supported => {}
        CompatEvaluation::Unsupported { rule } => {
            warnings.push(format!(
                "unsupported pair: xtool {xtool_ver} with swift {swift_ver} \
                 (matched compat rule xtool '{}', swift '{}')",
                rule.xtool, rule.swift
            ));
        }
        CompatEvaluation::Unknown => {
            warnings.push(format!(
                "untested pair: xtool {xtool_ver} with swift {swift_ver} \
                 is not listed in this manifest's compat matrix"
            ));
        }
    }
    Ok(warnings)
}

fn resolve_update_targets(
    manifest: &SignedManifest,
    requested: &[ComponentId],
    allow_preview: bool,
) -> Vec<ComponentId> {
    if !requested.is_empty() {
        return requested.to_vec();
    }
    let mut list = vec![ComponentId::Xtoolbox];
    if manifest.components.xtool.is_some() {
        list.push(ComponentId::Xtool);
    }
    if manifest.components.swift.is_some() {
        list.push(ComponentId::Swift);
    }
    if manifest
        .components
        .xsim
        .as_ref()
        .is_some_and(|entry| entry.status.is_visible(allow_preview))
    {
        list.push(ComponentId::Xsim);
    }
    if manifest
        .components
        .xdev
        .as_ref()
        .is_some_and(|entry| entry.status.is_visible(allow_preview))
    {
        list.push(ComponentId::Xdev);
    }
    list
}

fn guard_self_update(
    component: ComponentId,
    current_exe_path: Option<&Path>,
) -> Result<(), CoreError> {
    if component != ComponentId::Xtoolbox {
        return Ok(());
    }
    if let Some(exe) = current_exe_path
        && let Some(owner) = detect_package_manager_owner(exe)
    {
        return Err(CoreError::PackageManagerOwned {
            manager: owner.name(),
            upgrade_hint: owner.upgrade_hint(),
        });
    }
    Ok(())
}

struct StageRequest<'a> {
    paths: &'a ToolboxPaths,
    store: ComponentStore<'a>,
    lock: &'a crate::atomic::ComponentLock,
    downloader: &'a DownloadClient,
    component: ComponentId,
    version: &'a str,
    asset: &'a AssetSpec,
    verify_smoke: bool,
}

fn download_stage_and_commit(req: &StageRequest<'_>) -> Result<(), CoreError> {
    let part_path = download_component_part(req)?;
    let staging_dir = req.paths.component_staging_dir(
        req.component,
        req.version,
        std::process::id(),
        unix_timestamp_secs(),
    )?;
    if staging_dir.exists() {
        remove_dir_best_effort(&staging_dir);
    }

    if let Err(err) = stage_asset(&part_path, &staging_dir, req.component, req.asset) {
        remove_dir_best_effort(&staging_dir);
        return Err(err);
    }

    let hook_res = if req.component == ComponentId::Swift {
        if let Some(staged_swiftly) = find_staged_swiftly(&staging_dir) {
            provision_staged_swift(req.paths, &staged_swiftly, req.version, req.verify_smoke)
        } else if req.verify_smoke {
            run_version_smoke_check(&staging_dir, req.component, req.version)
        } else {
            Ok(())
        }
    } else if req.verify_smoke {
        run_version_smoke_check(&staging_dir, req.component, req.version)
    } else {
        Ok(())
    };
    if let Err(err) = hook_res {
        remove_dir_best_effort(&staging_dir);
        return Err(err);
    }

    let sentinel = InstallSentinel {
        version: req.version.to_owned(),
        sha256: req.asset.sha256.clone(),
        bytes: req.asset.bytes,
        source_url: req.asset.url.clone(),
        installed_at_unix: unix_timestamp_secs(),
        trust: InstallTrust::ManifestVerified,
    };
    req.store
        .commit_staged_dir(req.lock, req.component, &staging_dir, &sentinel)?;
    remove_file_best_effort(&part_path);
    Ok(())
}

enum PreparedZsyncSeed {
    Direct(PathBuf),
    TemporaryTarball(PathBuf),
}

impl PreparedZsyncSeed {
    fn path(&self) -> &Path {
        match self {
            Self::Direct(path) | Self::TemporaryTarball(path) => path,
        }
    }
}

impl Drop for PreparedZsyncSeed {
    fn drop(&mut self) {
        if let Self::TemporaryTarball(path) = self {
            remove_file_best_effort(path);
        }
    }
}

fn is_tar_gz_url(url: &str) -> bool {
    let url_no_frag = url.split('#').next().unwrap_or(url);
    let clean_url = url_no_frag.split('?').next().unwrap_or(url_no_frag);
    let url_path = Path::new(clean_url);
    let is_tgz = url_path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tgz"));
    clean_url.to_ascii_lowercase().ends_with(".tar.gz") || is_tgz
}

fn deterministic_tarball_entry_path(component: ComponentId) -> Option<&'static str> {
    match component {
        ComponentId::Xtoolbox => Some("bin/xtoolbox"),
        ComponentId::Xsim => Some("bin/xsim"),
        ComponentId::Xdev => Some("bin/xdev"),
        ComponentId::Xtool | ComponentId::Swift => None,
    }
}

fn resolve_active_zsync_seed(
    req: &StageRequest<'_>,
    downloads_dir: &Path,
) -> Option<PreparedZsyncSeed> {
    if req.component == ComponentId::Swift {
        return None;
    }
    let active_version = req.store.active_version(req.component).ok().flatten()?;
    let exec_path = req
        .store
        .executable_path_for_version(req.component, &active_version, &IsolatedSwiftlyProvider)
        .ok()
        .flatten()?;
    if !is_safe_seed_file(&exec_path) {
        return None;
    }
    if !is_tar_gz_url(&req.asset.url) {
        return Some(PreparedZsyncSeed::Direct(exec_path));
    }
    let entry_path = deterministic_tarball_entry_path(req.component)?;
    let nonce = ZSYNC_SEED_NONCE.fetch_add(1, Ordering::Relaxed);
    let seed_tar = downloads_dir.join(format!(
        ".{}-seed.{}.{nonce}.tar.gz",
        req.component.as_str(),
        std::process::id()
    ));
    let out_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&seed_tar)
        .ok()?;
    let guard = PreparedZsyncSeed::TemporaryTarball(seed_tar);
    write_deterministic_rsyncable_tar_gz(
        &exec_path,
        entry_path,
        out_file,
        guard.path(),
        ASSET_BYTES_MAX,
    )
    .ok()?;
    Some(guard)
}

fn download_component_part(req: &StageRequest<'_>) -> Result<PathBuf, CoreError> {
    if let Some(zsync_url) = req.asset.zsync.as_deref() {
        validate_version_str(req.version)?;
        let downloads_dir = req.paths.downloads_dir();
        ensure_dir(&downloads_dir)?;
        if let Some(seed) = resolve_active_zsync_seed(req, &downloads_dir) {
            let part_path =
                downloads_dir.join(format!("{}-{}.part", req.component.as_str(), req.version));
            let range_dl = NativeRangeDownloader::default();
            let zsync_req = ZsyncDownloadRequest {
                zsync_url,
                fallback_asset_url: &req.asset.url,
                seed_path: seed.path(),
                part_path: &part_path,
                expected_bytes: req.asset.bytes,
                expected_sha256: &req.asset.sha256,
                allow_loopback_http: req.downloader.allow_loopback_http(),
            };
            if let Ok(ZsyncAttemptOutcome::Completed { part_path, .. }) =
                try_zsync_delta_download(req.downloader, &range_dl, &zsync_req)
            {
                return Ok(part_path);
            }
            remove_file_best_effort(&part_path);
        }
    }

    req.downloader
        .download_asset_resumable(req.paths, req.component, req.version, req.asset)
}

fn stage_asset(
    part_path: &Path,
    staging_dir: &Path,
    component: ComponentId,
    asset: &AssetSpec,
) -> Result<(), CoreError> {
    if is_tar_gz_url(&asset.url) {
        let _ = extract_tar_gz_safe(part_path, staging_dir)?;
        return Ok(());
    }

    let rel_dest = match component {
        ComponentId::Xtoolbox => Path::new("bin/xtoolbox"),
        ComponentId::Xtool => Path::new("xtool.AppImage"),
        ComponentId::Swift => Path::new("bin/swiftly"),
        ComponentId::Xsim => Path::new("bin/xsim"),
        ComponentId::Xdev => Path::new("bin/xdev"),
    };
    let _ = stage_single_executable(part_path, staging_dir, rel_dest)?;
    Ok(())
}

#[cfg_attr(
    target_os = "linux",
    expect(
        clippy::disallowed_methods,
        reason = "subprocess seam: respects user APPIMAGE_EXTRACT_AND_RUN override"
    )
)]
fn run_version_smoke_check(
    staging_dir: &Path,
    component: ComponentId,
    expected_version: &str,
) -> Result<(), CoreError> {
    let Some(binary) = find_staged_binary(staging_dir, component) else {
        return Err(CoreError::SmokeCheckFailed {
            component,
            message: String::from("staged archive contains no recognized executable"),
        });
    };

    let mut command = Command::new(&binary);
    if component == ComponentId::Xsim {
        command.args(["version", "--json"]);
    } else {
        command.arg("--version");
    }
    #[cfg(target_os = "linux")]
    if component == ComponentId::Xtool
        && !Path::new("/dev/fuse").exists()
        && std::env::var_os("APPIMAGE_EXTRACT_AND_RUN").is_none()
    {
        command.env("APPIMAGE_EXTRACT_AND_RUN", "1");
    }
    let output = run_command_bounded(&mut command, SUBPROCESS_TIMEOUT_SECS).map_err(|err| {
        CoreError::SmokeCheckFailed {
            component,
            message: format!("failed to execute '{}': {err}", binary.display()),
        }
    })?;
    if output.timed_out {
        return Err(CoreError::SmokeCheckFailed {
            component,
            message: format!(
                "'{} --version' timed out after {SUBPROCESS_TIMEOUT_SECS}s",
                binary.display()
            ),
        });
    }
    if !output.success {
        return Err(CoreError::SmokeCheckFailed {
            component,
            message: format!(
                "'{} --version' exited with {:?}",
                binary.display(),
                output.exit_code
            ),
        });
    }

    if !output.stdout.contains(expected_version) && !output.stderr.contains(expected_version) {
        return Err(CoreError::SmokeCheckFailed {
            component,
            message: format!(
                "version output did not contain expected '{expected_version}' (stdout: '{}')",
                output.stdout.trim()
            ),
        });
    }
    Ok(())
}

#[cfg_attr(
    target_os = "linux",
    expect(
        clippy::disallowed_methods,
        reason = "subprocess seam: respects user APPIMAGE_EXTRACT_AND_RUN override"
    )
)]
fn run_xtool_cli_contract_smoke_check(
    staging_dir: &Path,
    expected_version: &str,
    check_v1_subcommands: bool,
) -> Result<(), CoreError> {
    run_version_smoke_check(staging_dir, ComponentId::Xtool, expected_version)?;
    if !check_v1_subcommands {
        return Ok(());
    }
    let Some(binary) = find_staged_binary(staging_dir, ComponentId::Xtool) else {
        return Err(CoreError::SmokeCheckFailed {
            component: ComponentId::Xtool,
            message: String::from("staged archive contains no recognized executable"),
        });
    };
    for subcommand in ["sdk", "install"] {
        let mut command = Command::new(&binary);
        command.args([subcommand, "--help"]);
        #[cfg(target_os = "linux")]
        if !Path::new("/dev/fuse").exists()
            && std::env::var_os("APPIMAGE_EXTRACT_AND_RUN").is_none()
        {
            command.env("APPIMAGE_EXTRACT_AND_RUN", "1");
        }
        let output = run_command_bounded(&mut command, SUBPROCESS_TIMEOUT_SECS).map_err(|err| {
            CoreError::SmokeCheckFailed {
                component: ComponentId::Xtool,
                message: format!(
                    "failed to execute '{} {subcommand} --help': {err}",
                    binary.display()
                ),
            }
        })?;
        if output.timed_out || !output.success {
            return Err(CoreError::SmokeCheckFailed {
                component: ComponentId::Xtool,
                message: format!(
                    "'{subcommand} --help' failed (timed_out={}, code={:?})",
                    output.timed_out, output.exit_code
                ),
            });
        }
    }
    Ok(())
}

fn find_staged_swiftly(staging_dir: &Path) -> Option<PathBuf> {
    for rel in ["bin/swiftly", "swiftly"] {
        let candidate = staging_dir.join(rel);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn verify_swiftly_smoke(
    provider: IsolatedSwiftlyProvider,
    paths: &ToolboxPaths,
    swiftly_bin: &Path,
) -> Result<(), CoreError> {
    let mut swiftly_check = Command::new(swiftly_bin);
    swiftly_check.arg("--version");
    swiftly_check.current_dir(paths.swiftly_home_dir());
    for (key, value) in provider.env_pairs(paths) {
        swiftly_check.env(key, value);
    }
    let out = run_command_bounded(&mut swiftly_check, SUBPROCESS_TIMEOUT_SECS).map_err(|err| {
        CoreError::SmokeCheckFailed {
            component: ComponentId::Swift,
            message: format!("failed to execute '{}': {err}", swiftly_bin.display()),
        }
    })?;
    if out.timed_out || !out.success || out.stdout.trim().is_empty() {
        return Err(CoreError::SmokeCheckFailed {
            component: ComponentId::Swift,
            message: format!(
                "'{} --version' failed (timed_out={}, code={:?})",
                swiftly_bin.display(),
                out.timed_out,
                out.exit_code
            ),
        });
    }
    Ok(())
}

fn provision_staged_swift(
    paths: &ToolboxPaths,
    staged_swiftly: &Path,
    swift_version: &str,
    verify_smoke: bool,
) -> Result<(), CoreError> {
    let provider = IsolatedSwiftlyProvider;
    let had_config = IsolatedSwiftlyProvider::swiftly_config_path(paths).is_file();
    if verify_smoke && had_config {
        verify_swiftly_smoke(provider, paths, staged_swiftly)?;
    }

    let installed_swiftly = provider.bootstrap_swiftly(paths, staged_swiftly)?;
    if verify_smoke && !had_config {
        verify_swiftly_smoke(provider, paths, &installed_swiftly)?;
    }
    let _ = provider.install_swift_toolchain(paths, swift_version)?;
    Ok(())
}

fn activate_swift_with_rollback(
    paths: &ToolboxPaths,
    store: ComponentStore<'_>,
    lock: &crate::atomic::ComponentLock,
    config: &ToolboxConfig,
    version: &str,
    prior_swift: Option<&str>,
    verify_smoke: bool,
) -> Result<ActivationResult, CoreError> {
    let provider = IsolatedSwiftlyProvider;
    if let Err(err) = provider.use_swift_toolchain(paths, version) {
        restore_prior_swift(provider, paths, prior_swift);
        return Err(err);
    }
    if verify_smoke {
        let swift_bin = provider.swift_binary_path(paths);
        if let Err(err) = verify_swift_binary_version(provider, paths, &swift_bin, version) {
            restore_prior_swift(provider, paths, prior_swift);
            return Err(err);
        }
    }
    match store.activate(
        lock,
        ComponentId::Swift,
        version,
        config.keep_versions,
        config.bare_shims,
    ) {
        Ok(res) => Ok(res),
        Err(err) => {
            restore_prior_swift(provider, paths, prior_swift);
            Err(err)
        }
    }
}

fn restore_prior_swift(
    provider: IsolatedSwiftlyProvider,
    paths: &ToolboxPaths,
    prior_swift: Option<&str>,
) {
    if let Some(prev) = prior_swift
        && provider.use_swift_toolchain(paths, prev).is_err()
    {}
}

/// Maximum bytes of Swift's own error repeated when it does not start.
const SWIFT_FAILURE_BYTES_MAX: usize = 256;

#[expect(
    clippy::disallowed_methods,
    reason = "subprocess seam: inherits host PATH while prepending isolated swiftly bin dir"
)]
fn verify_swift_binary_version(
    provider: IsolatedSwiftlyProvider,
    paths: &ToolboxPaths,
    swift_bin: &Path,
    expected_version: &str,
) -> Result<(), CoreError> {
    let mut command = Command::new(swift_bin);
    command.arg("--version");
    command.env(
        "PATH",
        build_isolated_path(
            &provider.path_prepend_dir(paths),
            std::env::var_os("PATH").as_deref(),
        ),
    );
    for (key, value) in provider.env_pairs(paths) {
        command.env(key, value);
    }

    let out = run_command_bounded(&mut command, SUBPROCESS_TIMEOUT_SECS).map_err(|err| {
        CoreError::SmokeCheckFailed {
            component: ComponentId::Swift,
            message: format!("failed to execute '{}': {err}", swift_bin.display()),
        }
    })?;
    if out.timed_out || !out.success {
        let detail = tail_snippet_bytes(&out.stderr, SWIFT_FAILURE_BYTES_MAX);
        let remedy =
            missing_packages_remedy(paths).map_or_else(String::new, |remedy| format!("\n{remedy}"));
        return Err(CoreError::SmokeCheckFailed {
            component: ComponentId::Swift,
            message: format!(
                "'{} --version' failed (timed_out={}, code={:?}): {detail}{remedy}",
                swift_bin.display(),
                out.timed_out,
                out.exit_code
            ),
        });
    }
    forget_missing_packages(paths);
    if !out.stdout.contains(expected_version) && !out.stderr.contains(expected_version) {
        return Err(CoreError::SmokeCheckFailed {
            component: ComponentId::Swift,
            message: format!(
                "managed swift --version did not contain '{expected_version}' (stdout: '{}')",
                out.stdout.trim()
            ),
        });
    }
    Ok(())
}

fn activate_existing_swift(
    paths: &ToolboxPaths,
    store: ComponentStore<'_>,
    version: &str,
    verify_smoke: bool,
) -> Result<(), CoreError> {
    let provider = IsolatedSwiftlyProvider;
    let active = store.active_version(ComponentId::Swift)?;
    let swift_exists = provider.swift_binary_path(paths).is_file();
    if active.as_deref() == Some(version) && swift_exists {
        return Ok(());
    }

    if !IsolatedSwiftlyProvider::swiftly_binary_path(paths).is_file() {
        let version_dir = paths.component_version_dir(ComponentId::Swift, version)?;
        if let Some(staged_swiftly) = find_staged_swiftly(&version_dir) {
            provision_staged_swift(paths, &staged_swiftly, version, verify_smoke)?;
        }
    }
    Ok(())
}

fn run_post_install_hooks(
    paths: &ToolboxPaths,
    component: ComponentId,
) -> Result<Option<String>, CoreError> {
    let _ = write_env_snippets(paths)?;
    let notice = if matches!(component, ComponentId::Xtool | ComponentId::Swift) {
        check_xtool_sdk_status(paths)
    } else {
        None
    };
    Ok(notice)
}

fn evaluate_sdk_status_output(output: &crate::swift::BoundedProcessOutput) -> Option<String> {
    if output.timed_out {
        return Some(format!(
            "'xtool sdk status' timed out after {POST_INSTALL_HOOK_TIMEOUT_SECS}s; \
             run 'xtoolbox xtool sdk status' to verify your Darwin SDK."
        ));
    }

    let combined = if output.stderr.trim().is_empty() {
        output.stdout.trim()
    } else {
        output.stderr.trim()
    };
    let summary: String = combined.chars().take(160).collect();

    if !output.success {
        let detail = if summary.is_empty() {
            format!("exit code {:?}", output.exit_code)
        } else {
            summary
        };
        return Some(format!(
            "Darwin SDK check reported an issue ({detail}). \
             Run 'xtoolbox xtool sdk install <path/to/Xcode.xip>' or 'xtoolbox xtool sdk status'."
        ));
    }

    let lower = format!(
        "{}\n{}",
        output.stdout.to_ascii_lowercase(),
        output.stderr.to_ascii_lowercase()
    );
    let action_keywords = [
        "not installed",
        "no sdk",
        "missing",
        "outdated",
        "incompatible",
        "needs update",
        "update required",
        "legacy",
        "rebuild",
    ];
    if action_keywords.iter().any(|kw| lower.contains(kw)) {
        return Some(format!(
            "Darwin SDK may need updating ({summary}). \
             Run 'xtoolbox xtool sdk install <path/to/Xcode.xip>'."
        ));
    }
    None
}

fn find_staged_binary(staging_dir: &Path, component: ComponentId) -> Option<PathBuf> {
    let candidates: &[&str] = match component {
        ComponentId::Xtoolbox => &["bin/xtoolbox", "xtoolbox"],
        ComponentId::Xtool => &["xtool.AppImage", "xtool", "bin/xtool"],
        ComponentId::Swift => &["bin/swift", "bin/swiftly", "swiftly"],
        ComponentId::Xsim => &["bin/xsim", "xsim"],
        ComponentId::Xdev => &["bin/xdev", "xdev"],
    };
    for rel in candidates {
        let candidate = staging_dir.join(rel);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{BufRead, BufReader, Cursor, Write};
    use std::net::TcpListener;
    use std::thread;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest, Sha256};
    use tar::{Builder, Header};
    use tempfile::TempDir;

    use super::*;
    use crate::downloader::DownloadConfig;
    use crate::manifest::verify_and_parse_manifest;
    use crate::paths::EnvSnapshot;

    fn hex_sha256(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    fn drain_http_headers(reader: &mut BufReader<std::net::TcpStream>) {
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
        }
    }

    fn make_tar_gz_binary(rel_path: &str, version_line: &str) -> Vec<u8> {
        let script = format!("#!/bin/sh\necho \"{version_line}\"\n");
        let encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let mut builder = Builder::new(encoder);
        let mut header = Header::new_gnu();
        header.set_size(script.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, rel_path, script.as_bytes())
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap()
    }

    fn write_served_file(stream: &mut std::net::TcpStream, body: Option<&[u8]>) {
        let res = match body {
            Some(bytes) => {
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                stream
                    .write_all(header.as_bytes())
                    .and_then(|()| stream.write_all(bytes))
            }
            None => stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
        };
        if let Err(_err) = res.and_then(|()| stream.flush()) {}
    }

    fn serve_files(files: Vec<(&'static str, Vec<u8>)>) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let count = files.len();

        let handle = thread::spawn(move || {
            for _ in 0..count {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                drain_http_headers(&mut reader);
                let body = files
                    .iter()
                    .find(|(p, _)| *p == path)
                    .map(|(_, b)| b.as_slice());
                write_served_file(&mut stream, body);
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn detects_package_manager_owners_accurately() {
        assert_eq!(
            detect_package_manager_owner(Path::new("/opt/homebrew/bin/xtoolbox")),
            Some(PackageManagerOwner::Homebrew)
        );
        assert_eq!(
            detect_package_manager_owner(Path::new("/home/linuxbrew/.linuxbrew/bin/xtoolbox")),
            Some(PackageManagerOwner::Homebrew)
        );
        assert_eq!(
            detect_package_manager_owner(Path::new("/nix/store/abc123-xtoolbox/bin/xtoolbox")),
            Some(PackageManagerOwner::Nix)
        );
        assert_eq!(
            detect_package_manager_owner(Path::new("/usr/bin/xtoolbox")),
            Some(PackageManagerOwner::SystemPackage)
        );
        assert_eq!(
            detect_package_manager_owner(Path::new(
                "/home/example/.local/share/xtoolbox/versions/1.0.0/bin/xtoolbox"
            )),
            None
        );
    }

    fn build_signed_toolbox_manifest(
        kp: &minisign::KeyPair,
        asset_key: &str,
        base_url: &str,
        ver: &str,
        bytes: &[u8],
        url_path: &str,
    ) -> SignedManifest {
        let pubkey = kp.pk.to_base64();
        let raw = serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "channel": "stable",
            "published_at": "2026-12-03T00:00:00Z",
            "xtoolbox": {
                "version": ver,
                "min_version_to_apply": "0.1.0-dev",
                "assets": {
                    asset_key: {
                        "url": format!("{base_url}{url_path}"),
                        "sha256": hex_sha256(bytes),
                        "bytes": bytes.len()
                    }
                }
            },
            "components": {},
            "compat": []
        }))
        .unwrap();
        let sig = minisign::sign(Some(&kp.pk), &kp.sk, Cursor::new(&raw), None, None)
            .unwrap()
            .to_string();
        verify_and_parse_manifest(&raw, &sig, &pubkey, true).unwrap()
    }

    fn test_client() -> DownloadClient {
        DownloadClient::new(DownloadConfig {
            allow_loopback_http: true,
            retries_max: 2,
            retry_backoff_ms: 1,
            ..DownloadConfig::default()
        })
    }

    #[cfg(unix)]
    #[test]
    fn full_self_update_install_smoke_and_rollback_end_to_end() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let config = ToolboxConfig::default();

        let tar_v1 = make_tar_gz_binary("bin/xtoolbox", "xtoolbox 1.0.0");
        let tar_v2 = make_tar_gz_binary("bin/xtoolbox", "xtoolbox 1.1.0");
        let (base_url, handle) = serve_files(vec![
            ("/xtoolbox-1.0.0.tar.gz", tar_v1.clone()),
            ("/xtoolbox-1.1.0.tar.gz", tar_v2.clone()),
        ]);

        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let key = host_asset_key();
        let m1 = build_signed_toolbox_manifest(
            &kp,
            &key,
            &base_url,
            "1.0.0",
            &tar_v1,
            "/xtoolbox-1.0.0.tar.gz",
        );
        let m2 = build_signed_toolbox_manifest(
            &kp,
            &key,
            &base_url,
            "1.1.0",
            &tar_v2,
            "/xtoolbox-1.1.0.tar.gz",
        );
        let client = test_client();
        let opts = InstallOptions {
            allow_preview: false,
            verify_smoke: true,
            current_exe_path: Some(dir.path().join("bin/xtoolbox")),
            current_toolbox_version: "0.1.0-dev".to_owned(),
            asset_key_override: Some(key),
        };

        let out1 = install_from_manifest(
            &paths,
            &config,
            &client,
            &m1,
            ComponentId::Xtoolbox,
            None,
            &opts,
        )
        .unwrap();
        assert_eq!(out1.version, "1.0.0");
        assert!(!out1.already_installed);

        let out2 = install_from_manifest(
            &paths,
            &config,
            &client,
            &m2,
            ComponentId::Xtoolbox,
            None,
            &opts,
        )
        .unwrap();
        assert_eq!(out2.version, "1.1.0");
        assert_eq!(out2.activation.previous_version.as_deref(), Some("1.0.0"));
        handle.join().unwrap();

        let store = ComponentStore::new(&paths);
        let lock = store.acquire_lock(ComponentId::Xtoolbox).unwrap();
        let rb = store
            .rollback(&lock, ComponentId::Xtoolbox, 2, false)
            .unwrap();
        assert_eq!(rb.restored_version, "1.0.0");
    }

    #[test]
    fn package_manager_guard_and_plan_updates_respect_pins() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let key = host_asset_key();
        let manifest = build_signed_toolbox_manifest(
            &kp,
            &key,
            "http://127.0.0.1:9",
            "1.2.0",
            b"payload",
            "/xtoolbox-1.2.0.tar.gz",
        );
        let mut config = ToolboxConfig::default();
        let brew_opts = InstallOptions {
            current_exe_path: Some(PathBuf::from("/opt/homebrew/bin/xtoolbox")),
            current_toolbox_version: "0.1.0-dev".to_owned(),
            asset_key_override: Some(key),
            ..InstallOptions::default()
        };
        assert!(matches!(
            install_from_manifest(
                &paths,
                &config,
                &test_client(),
                &manifest,
                ComponentId::Xtoolbox,
                None,
                &brew_opts,
            ),
            Err(CoreError::PackageManagerOwned {
                manager: "Homebrew",
                ..
            })
        ));

        config.pin(ComponentId::Xtoolbox, "1.0.0").unwrap();
        let plan = plan_updates(&paths, &config, &manifest, &[], false).unwrap();
        assert_eq!(plan.len(), 1);
        assert!(plan[0].skipped_due_to_pin);
        assert!(!plan[0].update_available);
    }

    fn make_tar_gz_raw(rel_path: &str, script: &str) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let mut builder = Builder::new(encoder);
        let mut header = Header::new_gnu();
        header.set_size(script.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, rel_path, script.as_bytes())
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap()
    }

    fn build_component_manifest(
        kp: &minisign::KeyPair,
        component: &str,
        base_url: &str,
        ver: &str,
        bytes: &[u8],
        url_path: &str,
    ) -> SignedManifest {
        let pubkey = kp.pk.to_base64();
        let key = host_asset_key();
        let raw = serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "channel": "stable",
            "published_at": "2026-12-03T00:00:00Z",
            "xtoolbox": { "version": "0.1.0", "min_version_to_apply": "0.1.0-dev", "assets": {} },
            "components": {
                component: {
                    "version": ver,
                    "status": "stable",
                    "assets": {
                        key: {
                            "url": format!("{base_url}{url_path}"),
                            "sha256": hex_sha256(bytes),
                            "bytes": bytes.len()
                        }
                    }
                }
            },
            "compat": []
        }))
        .unwrap();
        let sig = minisign::sign(Some(&kp.pk), &kp.sk, Cursor::new(&raw), None, None)
            .unwrap()
            .to_string();
        verify_and_parse_manifest(&raw, &sig, &pubkey, true).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn swift_manifest_install_populates_isolated_swiftly_and_supports_rollback() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let swiftly_script = "#!/bin/sh\nset -eu\nmkdir -p \"$SWIFTLY_HOME_DIR\" \"$SWIFTLY_BIN_DIR\"\ncase \"${1:-}\" in\n  --version) if [ ! -f \"$SWIFTLY_HOME_DIR/config.json\" ]; then echo \"Could not load swiftly's configuration file\" >&2; exit 1; fi; echo 'swiftly 1.2.0' ;;\n  init) printf '{}' > \"$SWIFTLY_HOME_DIR/config.json\" ;;\n  install) : > \"$SWIFTLY_HOME_DIR/installed-$2\" ;;\n  use) ver=\"\"; for a in \"$@\"; do case \"$a\" in -*|use) ;; *) ver=\"$a\" ;; esac; done; printf '#!/bin/sh\\necho \"Swift version %s\"\\n' \"$ver\" > \"$SWIFTLY_BIN_DIR/swift\" && chmod 0755 \"$SWIFTLY_BIN_DIR/swift\" ;;\n  *) exit 1 ;;\nesac\n";
        let tar = make_tar_gz_raw("bin/swiftly", swiftly_script);
        let (base_url, handle) = serve_files(vec![
            ("/s63.tar.gz", tar.clone()),
            ("/s64.tar.gz", tar.clone()),
        ]);
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let m1 = build_component_manifest(&kp, "swift", &base_url, "6.3.0", &tar, "/s63.tar.gz");
        let m2 = build_component_manifest(&kp, "swift", &base_url, "6.4.0", &tar, "/s64.tar.gz");
        let opts = InstallOptions {
            current_exe_path: Some(dir.path().join("bin/xtoolbox")),
            ..InstallOptions::default()
        };
        let config = ToolboxConfig::default();
        let client = test_client();

        install_from_manifest(
            &paths,
            &config,
            &client,
            &m1,
            ComponentId::Swift,
            None,
            &opts,
        )
        .unwrap();
        install_from_manifest(
            &paths,
            &config,
            &client,
            &m2,
            ComponentId::Swift,
            None,
            &opts,
        )
        .unwrap();
        handle.join().unwrap();

        assert!(paths.env_sh_path().is_file());
        assert!(paths.env_fish_path().is_file());
        let swift_bin = IsolatedSwiftlyProvider.swift_binary_path(&paths);
        assert!(
            String::from_utf8(
                Command::new(&swift_bin)
                    .arg("--version")
                    .output()
                    .unwrap()
                    .stdout
            )
            .unwrap()
            .contains("6.4.0")
        );

        let rb = rollback_component(&paths, &config, ComponentId::Swift).unwrap();
        assert_eq!(rb.restored_version, "6.3.0");
        assert!(
            String::from_utf8(
                Command::new(&swift_bin)
                    .arg("--version")
                    .output()
                    .unwrap()
                    .stdout
            )
            .unwrap()
            .contains("6.3.0")
        );
    }

    #[cfg(unix)]
    #[test]
    fn post_install_xtool_sdk_status_hook_is_non_fatal_and_injects_swift_env() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let xtool_bad = "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then echo 'xtool 1.0.0'; exit 0; fi\nif [ \"${1:-} ${2:-}\" = \"sdk status\" ]; then echo \"missing SDK env=$SWIFTLY_HOME_DIR\" >&2; exit 1; fi\n";
        let xtool_ok = "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then echo 'xtool 1.1.0'; exit 0; fi\nif [ \"${1:-} ${2:-}\" = \"sdk status\" ]; then echo 'Darwin SDK 18.0 installed'; exit 0; fi\n";
        let t1 = make_tar_gz_raw("xtool.AppImage", xtool_bad);
        let t2 = make_tar_gz_raw("xtool.AppImage", xtool_ok);
        let (base_url, handle) =
            serve_files(vec![("/x1.tar.gz", t1.clone()), ("/x2.tar.gz", t2.clone())]);
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let m1 = build_component_manifest(&kp, "xtool", &base_url, "1.0.0", &t1, "/x1.tar.gz");
        let m2 = build_component_manifest(&kp, "xtool", &base_url, "1.1.0", &t2, "/x2.tar.gz");
        let opts = InstallOptions::default();

        let out1 = install_from_manifest(
            &paths,
            &ToolboxConfig::default(),
            &test_client(),
            &m1,
            ComponentId::Xtool,
            None,
            &opts,
        )
        .unwrap();
        let notice1 = out1.sdk_status_notice.expect("expected SDK notice");
        assert!(notice1.contains("missing SDK"));
        assert!(notice1.contains(&paths.swiftly_home_dir().display().to_string()));

        let out2 = install_from_manifest(
            &paths,
            &ToolboxConfig::default(),
            &test_client(),
            &m2,
            ComponentId::Xtool,
            None,
            &opts,
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(out2.sdk_status_notice, None);
    }

    #[cfg(unix)]
    #[cfg(unix)]
    #[test]
    fn swift_that_cannot_start_names_the_missing_packages() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let home = paths.swiftly_home_dir();
        fs::create_dir_all(&home).unwrap();
        let swift = dir.path().join("swift");
        let write_swift = |body: &str| {
            fs::write(&swift, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&swift, fs::Permissions::from_mode(0o755)).unwrap();
        };
        let verify =
            || verify_swift_binary_version(IsolatedSwiftlyProvider, &paths, &swift, "6.4.3");
        let kept = home.join("xtoolbox-missing-packages.sh");
        fs::write(&kept, "apt-get -y install libncurses-dev").unwrap();

        write_swift("echo 'libncurses.so.6: cannot open shared object file' >&2; exit 127");
        let text = verify().unwrap_err().to_string();
        assert!(text.contains("libncurses.so.6"), "{text}");
        assert!(
            text.contains("`sudo apt-get -y install libncurses-dev`"),
            "{text}"
        );
        assert!(kept.exists());

        write_swift("echo 'Swift version 6.4.3'");
        verify().unwrap();
        assert!(!kept.exists());

        // Without missing packages, only Swift's own error is shown.
        write_swift("exit 1");
        assert!(!verify().unwrap_err().to_string().contains("sudo"));
    }

    #[test]
    fn failed_swift_upgrade_smoke_check_restores_prior_swiftly_toolchain() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let swiftly_script = "#!/bin/sh\nset -eu\nmkdir -p \"$SWIFTLY_HOME_DIR\" \"$SWIFTLY_BIN_DIR\"\ncase \"${1:-}\" in\n  --version) if [ ! -f \"$SWIFTLY_HOME_DIR/config.json\" ]; then echo \"Could not load swiftly's configuration file\" >&2; exit 1; fi; echo 'swiftly 1.2.0' ;;\n  init) printf '{}' > \"$SWIFTLY_HOME_DIR/config.json\" ;;\n  install) : > \"$SWIFTLY_HOME_DIR/installed-$2\" ;;\n  use) ver=\"\"; for a in \"$@\"; do case \"$a\" in -*|use) ;; *) ver=\"$a\" ;; esac; done; if [ \"$ver\" = \"6.4.0\" ]; then printf '#!/bin/sh\\necho \"Swift broken\"\\n' > \"$SWIFTLY_BIN_DIR/swift\"; else printf '#!/bin/sh\\necho \"Swift version %s\"\\n' \"$ver\" > \"$SWIFTLY_BIN_DIR/swift\"; fi; chmod 0755 \"$SWIFTLY_BIN_DIR/swift\" ;;\n  *) exit 1 ;;\nesac\n";
        let tar = make_tar_gz_raw("bin/swiftly", swiftly_script);
        let (base_url, handle) = serve_files(vec![
            ("/s63.tar.gz?token=a", tar.clone()),
            ("/s64.tar.gz?token=b", tar.clone()),
        ]);
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let m1 = build_component_manifest(
            &kp,
            "swift",
            &base_url,
            "6.3.0",
            &tar,
            "/s63.tar.gz?token=a",
        );
        let m2 = build_component_manifest(
            &kp,
            "swift",
            &base_url,
            "6.4.0",
            &tar,
            "/s64.tar.gz?token=b",
        );
        let opts = InstallOptions::default();
        let cfg = ToolboxConfig::default();
        let client = test_client();

        install_from_manifest(&paths, &cfg, &client, &m1, ComponentId::Swift, None, &opts).unwrap();
        let err =
            install_from_manifest(&paths, &cfg, &client, &m2, ComponentId::Swift, None, &opts)
                .unwrap_err();
        handle.join().unwrap();
        assert!(matches!(err, CoreError::SmokeCheckFailed { .. }));

        let store = ComponentStore::new(&paths);
        assert_eq!(
            store.active_version(ComponentId::Swift).unwrap().as_deref(),
            Some("6.3.0")
        );
        let swift_bin = IsolatedSwiftlyProvider.swift_binary_path(&paths);
        let ver_out = String::from_utf8(
            Command::new(&swift_bin)
                .arg("--version")
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        assert!(ver_out.contains("6.3.0"));
    }

    #[test]
    fn stage_asset_handles_tar_gz_query_and_sdk_status_matches_upstream() {
        let dir = TempDir::new().unwrap();
        let tar_bytes = make_tar_gz_raw("bin/xtoolbox", "#!/bin/sh\necho ok\n");
        let part = dir.path().join("asset.part");
        fs::write(&part, &tar_bytes).unwrap();
        let staging = dir.path().join("stage");
        let asset = AssetSpec {
            url: String::from("https://example.com/pkg.tar.gz?sig=secret#frag"),
            sha256: String::from("unused"),
            bytes: tar_bytes.len() as u64,
            zsync: None,
            sig: None,
        };
        stage_asset(&part, &staging, ComponentId::Xtoolbox, &asset).unwrap();
        assert!(staging.join("bin/xtoolbox").is_file());

        let ok = crate::swift::BoundedProcessOutput {
            success: true,
            exit_code: Some(0),
            stdout: String::from(
                "Darwin SDK is installed\n  Path: /tmp/sdk\n  Flavor: ios\n  Version: 18.0\n",
            ),
            stderr: String::new(),
            timed_out: false,
        };
        assert_eq!(evaluate_sdk_status_output(&ok), None);

        let not_inst = crate::swift::BoundedProcessOutput {
            success: true,
            exit_code: Some(0),
            stdout: String::from("Not installed\n"),
            stderr: String::new(),
            timed_out: false,
        };
        assert!(evaluate_sdk_status_output(&not_inst).is_some());

        let legacy = crate::swift::BoundedProcessOutput {
            success: true,
            exit_code: Some(0),
            stdout: String::from("Darwin SDK is installed\n  Flavor: legacy\n"),
            stderr: String::new(),
            timed_out: false,
        };
        assert!(evaluate_sdk_status_output(&legacy).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn xsim_install_smoke_check_update_and_offline_rollback() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();

        let make_xsim_tar = |ver: &str| {
            let script = format!(
                "#!/bin/sh\nif [ \"$1\" = \"version\" ] && [ \"$2\" = \"--json\" ]; then echo '{{\"name\":\"xsim\",\"version\":\"{ver}\"}}'; exit 0; fi\nexit 1\n"
            );
            make_tar_gz_raw("bin/xsim", &script)
        };
        let t1 = make_xsim_tar("0.1.0-dev");
        let t2 = make_xsim_tar("0.2.0-dev");
        let (base_url, handle) = serve_files(vec![
            ("/xsim-1.tar.gz", t1.clone()),
            ("/xsim-2.tar.gz", t2.clone()),
        ]);

        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let m1 =
            build_component_manifest(&kp, "xsim", &base_url, "0.1.0-dev", &t1, "/xsim-1.tar.gz");
        let m2 =
            build_component_manifest(&kp, "xsim", &base_url, "0.2.0-dev", &t2, "/xsim-2.tar.gz");
        let opts = InstallOptions::default();
        let cfg = ToolboxConfig::default();

        let out1 = install_from_manifest(
            &paths,
            &cfg,
            &test_client(),
            &m1,
            ComponentId::Xsim,
            None,
            &opts,
        )
        .unwrap();
        assert_eq!(out1.version, "0.1.0-dev");
        let out2 = install_from_manifest(
            &paths,
            &cfg,
            &test_client(),
            &m2,
            ComponentId::Xsim,
            None,
            &opts,
        )
        .unwrap();
        assert_eq!(out2.version, "0.2.0-dev");
        handle.join().unwrap();

        let store = ComponentStore::new(&paths);
        let provider = IsolatedSwiftlyProvider;
        let active_bin = store
            .active_executable_path(ComponentId::Xsim, &provider)
            .unwrap()
            .unwrap();
        assert!(active_bin.ends_with("tools/xsim/0.2.0-dev/bin/xsim"));

        let rb = rollback_component(&paths, &cfg, ComponentId::Xsim).unwrap();
        assert_eq!(rb.restored_version, "0.1.0-dev");
        let rb_bin = store
            .active_executable_path(ComponentId::Xsim, &provider)
            .unwrap()
            .unwrap();
        assert!(rb_bin.ends_with("tools/xsim/0.1.0-dev/bin/xsim"));
    }

    #[cfg(unix)]
    fn make_mock_appimage(ver: &str) -> Vec<u8> {
        let mut out = format!("#!/bin/sh\necho 'xtool {ver}'\nexit 0\n").into_bytes();
        out.resize(16_384, b'#');
        for (i, b) in out[1024..15_360].iter_mut().enumerate() {
            *b = u8::try_from((i * 31 + 7) % 251).unwrap();
        }
        out
    }

    #[cfg(unix)]
    fn build_multipart_test_response(
        body: &[u8],
        ranges: &[(usize, usize)],
    ) -> (String, Vec<u8>, usize) {
        let boundary = "XTOOLBOX_ZSYNC_TEST_B";
        let mut mp = Vec::new();
        let mut raw_bytes = 0usize;
        for &(a, b) in ranges {
            let end = b.min(body.len().saturating_sub(1));
            let slice = &body[a..=end];
            raw_bytes = raw_bytes.saturating_add(slice.len());
            mp.extend_from_slice(
                format!(
                    "--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {a}-{end}/{}\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            mp.extend_from_slice(slice);
            mp.extend_from_slice(b"\r\n");
        }
        mp.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        let hdr = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Type: multipart/byteranges; boundary={boundary}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            mp.len()
        );
        (hdr, mp, raw_bytes)
    }

    #[cfg(unix)]
    fn serve_zsync_upgrade_request(
        stream: &mut std::net::TcpStream,
        routes: &[(&'static str, Vec<u8>)],
        range_hits: &std::sync::atomic::AtomicUsize,
        bytes_on_v2: &AtomicU64,
    ) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).is_err() {
            return;
        }
        let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_owned();
        let ranges = parse_test_range_headers(&mut reader);
        let Some((_, body)) = routes.iter().find(|(p, _)| *p == path) else {
            if let Err(_err) = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ) {}
            return;
        };
        let (hdr, payload_owned, payload_bytes) = match ranges.as_slice() {
            [] => (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                ),
                body.clone(),
                body.len(),
            ),
            &[(a, b)] => {
                let end = b.min(body.len().saturating_sub(1));
                range_hits.fetch_add(1, Ordering::SeqCst);
                let slice = &body[a..=end];
                (
                    format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {a}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len(),
                        slice.len()
                    ),
                    slice.to_vec(),
                    slice.len(),
                )
            }
            many => {
                range_hits.fetch_add(1, Ordering::SeqCst);
                build_multipart_test_response(body, many)
            }
        };
        if matches!(
            path.as_str(),
            "/xtool-1.25.0.AppImage" | "/xtool-1.25.1.AppImage" | "/xtoolbox-1.1.0.tar.gz"
        ) {
            bytes_on_v2.fetch_add(u64::try_from(payload_bytes).unwrap_or(0), Ordering::SeqCst);
        }
        if let Err(_err) = stream
            .write_all(hdr.as_bytes())
            .and_then(|()| stream.write_all(&payload_owned))
        {}
    }

    #[cfg(unix)]
    fn parse_test_range_headers(
        reader: &mut BufReader<std::net::TcpStream>,
    ) -> Vec<(usize, usize)> {
        let mut spans = Vec::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                break;
            }
            let lower = line.to_ascii_lowercase();
            let Some(rest) = lower.strip_prefix("range: bytes=") else {
                continue;
            };
            spans.extend(rest.trim().split(',').filter_map(|spec| {
                let (s, e) = spec.trim().split_once('-')?;
                Some((s.parse::<usize>().ok()?, e.parse::<usize>().ok()?))
            }));
        }
        spans
    }

    #[cfg(unix)]
    struct ZsyncTestServer {
        base_url: String,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        range_hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        bytes_on_v2: std::sync::Arc<AtomicU64>,
        handle: Option<thread::JoinHandle<()>>,
    }

    #[cfg(unix)]
    fn run_zsync_accept_loop(
        listener: &TcpListener,
        routes: &[(&'static str, Vec<u8>)],
        stop: &std::sync::atomic::AtomicBool,
        range_hits: &std::sync::atomic::AtomicUsize,
        bytes_on_v2: &AtomicU64,
    ) {
        while !stop.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            drop(stream.set_nonblocking(false));
            serve_zsync_upgrade_request(&mut stream, routes, range_hits, bytes_on_v2);
        }
    }

    #[cfg(unix)]
    impl ZsyncTestServer {
        fn start(routes: Vec<(&'static str, Vec<u8>)>) -> Self {
            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, AtomicUsize};

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let base_url = format!("http://{}", listener.local_addr().unwrap());
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let range_hits = Arc::new(AtomicUsize::new(0));
            let range_hits_bg = Arc::clone(&range_hits);
            let bytes_on_v2 = Arc::new(AtomicU64::new(0));
            let bytes_on_v2_bg = Arc::clone(&bytes_on_v2);
            let handle = thread::spawn(move || {
                run_zsync_accept_loop(
                    &listener,
                    &routes,
                    &stop_bg,
                    &range_hits_bg,
                    &bytes_on_v2_bg,
                );
            });
            Self {
                base_url,
                stop,
                range_hits,
                bytes_on_v2,
                handle: Some(handle),
            }
        }
    }

    #[cfg(unix)]
    impl Drop for ZsyncTestServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                drop(handle.join());
            }
        }
    }

    #[cfg(unix)]
    fn build_xtool_manifest_with_zsync(
        kp: &minisign::KeyPair,
        base_url: &str,
        version: &str,
        payload: &[u8],
        bin_path: &str,
        zsync_path: &str,
    ) -> SignedManifest {
        let mut manifest =
            build_component_manifest(kp, "xtool", base_url, version, payload, bin_path);
        let asset_key = host_asset_key();
        if let Some(asset) = manifest
            .components
            .xtool
            .as_mut()
            .and_then(|c| c.assets.get_mut(&asset_key))
        {
            asset.zsync = Some(format!("{base_url}{zsync_path}"));
        }
        manifest
    }

    #[cfg(unix)]
    fn build_mock_xtool_zsync(path: &Path, payload: &[u8]) -> Vec<u8> {
        use crate::zsync::{ZsyncBuildOptions, ZsyncHashLengths, build_zsync_for_file};

        fs::write(path, payload).unwrap();
        build_zsync_for_file(
            path,
            &ZsyncBuildOptions {
                filename: Some(String::from("xtool-1.25.0.AppImage")),
                url: String::from("xtool-1.25.0.AppImage"),
                blocksize: 1024,
                hash_lengths: ZsyncHashLengths::default(),
            },
        )
        .unwrap()
        .encode()
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn xtool_upgrade_uses_zsync_delta_range_and_falls_back_on_missing_zsync() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let v1_bin = make_mock_appimage("1.24.0");
        let v2_bin = make_mock_appimage("1.25.0");
        let v3_bin = make_mock_appimage("1.25.1");
        let zsync_ctrl = build_mock_xtool_zsync(&dir.path().join("xtool-1.25.0.AppImage"), &v2_bin);

        let srv = ZsyncTestServer::start(vec![
            ("/xtool-1.24.0.AppImage", v1_bin.clone()),
            ("/xtool-1.25.0.AppImage", v2_bin.clone()),
            ("/xtool-1.25.0.AppImage.zsync", zsync_ctrl),
            ("/xtool-1.25.1.AppImage", v3_bin.clone()),
        ]);
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let m1 = build_component_manifest(
            &kp,
            "xtool",
            &srv.base_url,
            "1.24.0",
            &v1_bin,
            "/xtool-1.24.0.AppImage",
        );
        let m2 = build_xtool_manifest_with_zsync(
            &kp,
            &srv.base_url,
            "1.25.0",
            &v2_bin,
            "/xtool-1.25.0.AppImage",
            "/xtool-1.25.0.AppImage.zsync",
        );
        let m3 = build_xtool_manifest_with_zsync(
            &kp,
            &srv.base_url,
            "1.25.1",
            &v3_bin,
            "/xtool-1.25.1.AppImage",
            "/missing.zsync",
        );

        let cfg = ToolboxConfig::default();
        let client = test_client();
        let opts = InstallOptions::default();
        install_from_manifest(&paths, &cfg, &client, &m1, ComponentId::Xtool, None, &opts).unwrap();
        let out2 =
            install_from_manifest(&paths, &cfg, &client, &m2, ComponentId::Xtool, None, &opts)
                .unwrap();
        assert_eq!(out2.version, "1.25.0");
        assert!(srv.range_hits.load(Ordering::SeqCst) >= 1);
        assert_eq!(srv.bytes_on_v2.load(Ordering::SeqCst), 1_024);

        let out3 =
            install_from_manifest(&paths, &cfg, &client, &m3, ComponentId::Xtool, None, &opts)
                .unwrap();
        assert_eq!(out3.version, "1.25.1");
        assert_eq!(srv.bytes_on_v2.load(Ordering::SeqCst), 1_024 + 16_384);
    }

    #[cfg(unix)]
    fn make_mock_xtoolbox_binary(version: &str, patch_mid: bool) -> Vec<u8> {
        let mut out = format!("#!/bin/sh\necho 'xtoolbox {version}'\nexit 0\n#").into_bytes();
        let header_len = out.len();
        out.resize(256 * 1024, b'#');
        let mut state: u32 = 0x51a7_29c3;
        for (idx, byte) in out[header_len..].iter_mut().enumerate() {
            if idx % 16 < 4 {
                *byte = u8::try_from((idx / 16) % 251).unwrap();
            } else {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = u8::try_from((state >> 24) & 0xff).unwrap();
            }
        }
        if patch_mid {
            for byte in &mut out[128 * 1024..128 * 1024 + 256] {
                *byte ^= 0x5a;
            }
        }
        out
    }

    #[cfg(unix)]
    fn build_rsyncable_xtoolbox_fixture(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use crate::zsync::{
            ZSYNC_DEFAULT_BLOCKSIZE, ZsyncBuildOptions, ZsyncHashLengths, build_zsync_for_file,
        };

        let bin1_path = dir.join("xtoolbox-1.0.0.bin");
        let bin2_path = dir.join("xtoolbox-1.1.0.bin");
        fs::write(&bin1_path, make_mock_xtoolbox_binary("1.0.0", false)).unwrap();
        fs::write(&bin2_path, make_mock_xtoolbox_binary("1.1.0", true)).unwrap();

        let tar1_path = dir.join("xtoolbox-1.0.0.tar.gz");
        let tar2_path = dir.join("xtoolbox-1.1.0.tar.gz");
        write_deterministic_rsyncable_tar_gz(
            &bin1_path,
            "bin/xtoolbox",
            fs::File::create(&tar1_path).unwrap(),
            &tar1_path,
            ASSET_BYTES_MAX,
        )
        .unwrap();
        write_deterministic_rsyncable_tar_gz(
            &bin2_path,
            "bin/xtoolbox",
            fs::File::create(&tar2_path).unwrap(),
            &tar2_path,
            ASSET_BYTES_MAX,
        )
        .unwrap();
        let tar1 = fs::read(&tar1_path).unwrap();
        let tar2 = fs::read(&tar2_path).unwrap();
        let zsync2 = build_zsync_for_file(
            &tar2_path,
            &ZsyncBuildOptions {
                filename: Some(String::from("xtoolbox-1.1.0.tar.gz")),
                url: String::from("xtoolbox-1.1.0.tar.gz"),
                blocksize: ZSYNC_DEFAULT_BLOCKSIZE,
                hash_lengths: ZsyncHashLengths::default(),
            },
        )
        .unwrap()
        .encode()
        .unwrap();
        (tar1, tar2, zsync2)
    }

    #[cfg(unix)]
    fn build_xtoolbox_zsync_manifests(
        kp: &minisign::KeyPair,
        key: &str,
        base_url: &str,
        tar1: &[u8],
        tar2: &[u8],
    ) -> (SignedManifest, SignedManifest) {
        let m1 = build_signed_toolbox_manifest(
            kp,
            key,
            base_url,
            "1.0.0",
            tar1,
            "/xtoolbox-1.0.0.tar.gz",
        );
        let mut m2 = build_signed_toolbox_manifest(
            kp,
            key,
            base_url,
            "1.1.0",
            tar2,
            "/xtoolbox-1.1.0.tar.gz",
        );
        if let Some(asset) = m2.xtoolbox.assets.get_mut(key) {
            asset.zsync = Some(format!("{base_url}/xtoolbox-1.1.0.tar.gz.zsync"));
        }
        (m1, m2)
    }

    #[cfg(unix)]
    #[test]
    fn xtoolbox_self_upgrade_uses_rsyncable_zsync_delta_and_multirange() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let (tar1, tar2, zsync2) = build_rsyncable_xtoolbox_fixture(dir.path());
        let srv = ZsyncTestServer::start(vec![
            ("/xtoolbox-1.0.0.tar.gz", tar1.clone()),
            ("/xtoolbox-1.1.0.tar.gz", tar2.clone()),
            ("/xtoolbox-1.1.0.tar.gz.zsync", zsync2),
        ]);
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let key = host_asset_key();
        let (m1, m2) = build_xtoolbox_zsync_manifests(&kp, &key, &srv.base_url, &tar1, &tar2);
        let cfg = ToolboxConfig::default();
        let client = test_client();
        let opts = InstallOptions {
            allow_preview: false,
            verify_smoke: true,
            current_exe_path: Some(dir.path().join("bin/xtoolbox")),
            current_toolbox_version: String::from("0.1.0-dev"),
            asset_key_override: Some(key),
        };
        let out1 = install_from_manifest(
            &paths,
            &cfg,
            &client,
            &m1,
            ComponentId::Xtoolbox,
            None,
            &opts,
        )
        .unwrap();
        assert_eq!(out1.version, "1.0.0");
        let out2 = install_from_manifest(
            &paths,
            &cfg,
            &client,
            &m2,
            ComponentId::Xtoolbox,
            None,
            &opts,
        )
        .unwrap();
        assert_eq!(out2.version, "1.1.0");
        assert_eq!(out2.activation.previous_version.as_deref(), Some("1.0.0"));

        let transferred = srv.bytes_on_v2.load(Ordering::SeqCst);
        let tar2_len = tar2.len() as u64;
        assert!(
            transferred > 0 && transferred.saturating_mul(100) < tar2_len.saturating_mul(50),
            "expected >50% real compressed delta savings, transferred {transferred}/{tar2_len} bytes"
        );
        assert_eq!(srv.range_hits.load(Ordering::SeqCst), 1);
        assert!(
            !fs::read_dir(paths.downloads_dir())
                .unwrap()
                .filter_map(Result::ok)
                .any(|entry| entry.file_name().to_string_lossy().contains("seed"))
        );
        let rb = rollback_component(&paths, &cfg, ComponentId::Xtoolbox).unwrap();
        assert_eq!(rb.restored_version, "1.0.0");
    }

    #[cfg(unix)]
    fn start_upstream_test_server(
        asset_name: &str,
        xtool_124: Vec<u8>,
        xtool_126_ok: Vec<u8>,
        xtool_126_bad: Vec<u8>,
    ) -> (String, thread::JoinHandle<()>) {
        let srv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let releases_ok = serde_json::json!([{
            "tag_name": "1.26.0",
            "draft": false,
            "prerelease": false,
            "assets": [{
                "name": asset_name,
                "browser_download_url": format!("http://{srv_addr}/good/{asset_name}"),
                "size": xtool_126_ok.len(),
                "digest": format!("sha256:{}", hex_sha256(&xtool_126_ok))
            }]
        }])
        .to_string()
        .into_bytes();
        let releases_bad = serde_json::json!([{
            "tag_name": "1.26.0",
            "draft": false,
            "prerelease": false,
            "assets": [{
                "name": asset_name,
                "browser_download_url": format!("http://{srv_addr}/bad/{asset_name}"),
                "size": xtool_126_bad.len(),
                "digest": format!("sha256:{}", hex_sha256(&xtool_126_bad))
            }]
        }])
        .to_string()
        .into_bytes();
        let routes = [
            ("/xtool-1.24.0", xtool_124),
            ("/releases-ok", releases_ok),
            ("/releases-bad", releases_bad),
            ("/good/xtool-x86_64.AppImage", xtool_126_ok.clone()),
            ("/good/xtool-aarch64.AppImage", xtool_126_ok),
            ("/bad/xtool-x86_64.AppImage", xtool_126_bad.clone()),
            ("/bad/xtool-aarch64.AppImage", xtool_126_bad),
        ];
        let handle = thread::spawn(move || {
            for _ in 0..6 {
                let (mut stream, _) = srv_listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                drain_http_headers(&mut reader);
                let body = routes
                    .iter()
                    .find(|(p, _)| *p == path)
                    .map(|(_, b)| b.as_slice());
                write_served_file(&mut stream, body);
            }
        });
        (format!("http://{srv_addr}"), handle)
    }

    #[cfg(unix)]
    fn seed_verified_xtool_124(
        paths: &ToolboxPaths,
        cfg: &ToolboxConfig,
        client: &DownloadClient,
        key: &str,
        base_url: &str,
        xtool_124: &[u8],
    ) {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let m1_raw = serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "channel": "stable",
            "published_at": "2026-12-03T00:00:00Z",
            "xtoolbox": { "version": "1.0.0", "min_version_to_apply": "0.1.0-dev", "assets": {} },
            "components": {
                "xtool": {
                    "version": "1.24.0",
                    "status": "stable",
                    "assets": {
                        key: {
                            "url": format!("{base_url}/xtool-1.24.0"),
                            "sha256": hex_sha256(xtool_124),
                            "bytes": xtool_124.len()
                        }
                    }
                }
            },
            "compat": []
        }))
        .unwrap();
        let sig = minisign::sign(Some(&kp.pk), &kp.sk, Cursor::new(&m1_raw), None, None)
            .unwrap()
            .to_string();
        let m1 = verify_and_parse_manifest(&m1_raw, &sig, &kp.pk.to_base64(), true).unwrap();
        install_from_manifest(
            paths,
            cfg,
            client,
            &m1,
            ComponentId::Xtool,
            None,
            &InstallOptions {
                asset_key_override: Some(key.to_owned()),
                ..InstallOptions::default()
            },
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn upstream_install_verifies_cli_contract_tracks_provenance_and_rolls_back() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let cfg = ToolboxConfig::default();
        // Upstream publishes Linux AppImages. The fixture uses portable shell scripts.
        let key = format!("linux-{}", std::env::consts::ARCH);
        let store = ComponentStore::new(&paths);
        let xtool_124 = b"#!/bin/sh\necho 1.24.0\n".to_vec();
        let xtool_126_ok = b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"xtool 1.26.0\"; exit 0; fi\nif [ \"$1\" = \"sdk\" ] && [ \"$2\" = \"--help\" ]; then echo \"sdk help\"; exit 0; fi\nif [ \"$1\" = \"install\" ] && [ \"$2\" = \"--help\" ]; then echo \"install help\"; exit 0; fi\nexit 1\n".to_vec();
        let xtool_126_bad = b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"xtool 1.26.0\"; exit 0; fi\nexit 1\n".to_vec();
        let asset_name = crate::upstream::xtool_asset_filename(&key).unwrap();
        let (base_url, handle) = start_upstream_test_server(
            asset_name,
            xtool_124.clone(),
            xtool_126_ok.clone(),
            xtool_126_bad,
        );
        let client = test_client();
        seed_verified_xtool_124(&paths, &cfg, &client, &key, &base_url, &xtool_124);

        let bad_opts = UpstreamInstallOptions {
            api_url: format!("{base_url}/releases-bad"),
            asset_key_override: Some(key.clone()),
            ..UpstreamInstallOptions::default()
        };
        assert!(matches!(
            install_from_upstream(
                &paths,
                &cfg,
                &client,
                ComponentId::Xtool,
                Some("1.26.0"),
                &bad_opts
            ),
            Err(CoreError::SmokeCheckFailed { .. })
        ));
        assert_eq!(
            store.active_version(ComponentId::Xtool).unwrap().as_deref(),
            Some("1.24.0")
        );

        let ok_opts = UpstreamInstallOptions {
            api_url: format!("{base_url}/releases-ok"),
            asset_key_override: Some(key),
            ..UpstreamInstallOptions::default()
        };
        let planned =
            plan_upstream_update(&paths, &cfg, &client, ComponentId::Xtool, true, &ok_opts)
                .unwrap();
        assert!(planned.update_available);
        assert_eq!(planned.manifest_version, "1.26.0");
        assert_eq!(planned.trust, InstallTrust::UpstreamUnverified);

        let installed =
            install_from_upstream(&paths, &cfg, &client, ComponentId::Xtool, None, &ok_opts)
                .unwrap();
        assert_eq!(installed.version, "1.26.0");
        assert_eq!(installed.trust, InstallTrust::UpstreamUnverified);
        assert_eq!(installed.sha256, Some(hex_sha256(&xtool_126_ok)));
        assert_eq!(
            store.report(ComponentId::Xtool).unwrap().active_trust,
            Some(InstallTrust::UpstreamUnverified)
        );
        let rb = rollback_component(&paths, &cfg, ComponentId::Xtool).unwrap();
        assert_eq!(rb.restored_version, "1.24.0");
        assert_eq!(
            store.report(ComponentId::Xtool).unwrap().active_trust,
            Some(InstallTrust::ManifestVerified)
        );
        handle.join().unwrap();
    }
}
