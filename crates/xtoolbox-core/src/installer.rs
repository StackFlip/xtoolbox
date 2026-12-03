//! Unified 10-step component installer, self-updater, and package-manager guard (ADR-002).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::archive::{extract_tar_gz_safe, stage_single_executable};
use crate::config::ToolboxConfig;
use crate::downloader::DownloadClient;
use crate::manifest::{AssetSpec, CompatEvaluation, ComponentId, SignedManifest, host_asset_key};
use crate::paths::ToolboxPaths;
use crate::store::{ActivationResult, ComponentStore, InstallSentinel};
use crate::{CoreError, TOOLBOX_VERSION, unix_timestamp_secs, validate_version_str};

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
            current_toolbox_version: TOOLBOX_VERSION.to_string(),
            asset_key_override: None,
        }
    }
}

/// Result of installing and activating one component from a signed manifest.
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
}

/// Dry-run update check report for one component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckEntry {
    /// Component identifier.
    pub component: ComponentId,
    /// Currently active installed version, if any.
    pub installed_version: Option<String>,
    /// Version published in the signed manifest.
    pub manifest_version: String,
    /// Pinned version from `config.toml`, if any.
    pub pinned_version: Option<String>,
    /// Whether an update would be applied.
    pub update_available: bool,
    /// Whether the update is held back by a user pin.
    pub skipped_due_to_pin: bool,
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
        validate_version_str(req)?;
        if req != manifest_version {
            return Err(CoreError::ManifestInvalid {
                message: format!(
                    "manifest pins '{}' at {manifest_version}, not requested version {req}",
                    component.as_str()
                ),
            });
        }
    }

    let store = ComponentStore::new(paths);
    let lock = store.acquire_lock(component)?;

    let already_installed = store.is_version_installed(component, manifest_version)?;
    if !already_installed {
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
        download_stage_and_commit(&stage_req)?;
    }

    let activation = store.activate(
        &lock,
        component,
        manifest_version,
        config.keep_versions,
        config.bare_shims,
    )?;
    let compat_warnings = collect_compat_warnings(store, manifest)?;

    Ok(InstallOutcome {
        component,
        version: manifest_version.to_string(),
        already_installed,
        activation,
        compat_warnings,
    })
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
        let pinned_version = config.pinned_version(component).map(str::to_string);
        let explicitly_requested = targets.contains(&component);
        let skipped_due_to_pin = !explicitly_requested && pinned_version.is_some();
        let update_available =
            installed_version.as_deref() != Some(manifest_version) && !skipped_due_to_pin;

        plan.push(UpdateCheckEntry {
            component,
            installed_version,
            manifest_version: manifest_version.to_string(),
            pinned_version,
            update_available,
            skipped_due_to_pin,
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
    if allow_preview && manifest.components.xsim.is_some() {
        list.push(ComponentId::Xsim);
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
    let part_path = req.downloader.download_asset_resumable(
        req.paths,
        req.component,
        req.version,
        req.asset,
    )?;
    let staging_dir = req.paths.component_staging_dir(
        req.component,
        req.version,
        std::process::id(),
        unix_timestamp_secs(),
    )?;
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }

    if let Err(err) = stage_asset(&part_path, &staging_dir, req.component, req.asset) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    if req.verify_smoke
        && let Err(err) = run_version_smoke_check(&staging_dir, req.component, req.version)
    {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    let sentinel = InstallSentinel {
        version: req.version.to_string(),
        sha256: req.asset.sha256.clone(),
        bytes: req.asset.bytes,
        source_url: req.asset.url.clone(),
        installed_at_unix: unix_timestamp_secs(),
    };
    req.store
        .commit_staged_dir(req.lock, req.component, &staging_dir, &sentinel)?;
    let _ = fs::remove_file(&part_path);
    Ok(())
}

fn stage_asset(
    part_path: &Path,
    staging_dir: &Path,
    component: ComponentId,
    asset: &AssetSpec,
) -> Result<(), CoreError> {
    let url_path = Path::new(&asset.url);
    let is_tgz = url_path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tgz"));
    if asset.url.to_ascii_lowercase().ends_with(".tar.gz") || is_tgz {
        let _ = extract_tar_gz_safe(part_path, staging_dir)?;
        return Ok(());
    }

    let rel_dest = match component {
        ComponentId::Xtoolbox => Path::new("bin/xtoolbox"),
        ComponentId::Xtool => Path::new("xtool.AppImage"),
        ComponentId::Swift => Path::new("bin/swiftly"),
        ComponentId::Xsim => Path::new("bin/xsim"),
    };
    let _ = stage_single_executable(part_path, staging_dir, rel_dest)?;
    Ok(())
}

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

    let output = Command::new(&binary)
        .arg("--version")
        .output()
        .map_err(|err| CoreError::SmokeCheckFailed {
            component,
            message: format!("failed to execute '{}': {err}", binary.display()),
        })?;
    if !output.status.success() {
        return Err(CoreError::SmokeCheckFailed {
            component,
            message: format!(
                "'{} --version' exited with {}",
                binary.display(),
                output.status
            ),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stdout.contains(expected_version) && !stderr.contains(expected_version) {
        return Err(CoreError::SmokeCheckFailed {
            component,
            message: format!(
                "version output did not contain expected '{expected_version}' (stdout: '{}')",
                stdout.trim()
            ),
        });
    }
    Ok(())
}

fn find_staged_binary(staging_dir: &Path, component: ComponentId) -> Option<PathBuf> {
    let candidates: &[&str] = match component {
        ComponentId::Xtoolbox => &["bin/xtoolbox", "xtoolbox"],
        ComponentId::Xtool => &["xtool.AppImage", "xtool", "bin/xtool"],
        ComponentId::Swift => &["bin/swift", "bin/swiftly", "swiftly"],
        ComponentId::Xsim => &["bin/xsim", "xsim"],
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
        use std::fmt::Write as _;
        let mut out = String::new();
        for b in Sha256::digest(bytes) {
            let _ = write!(out, "{b:02x}");
        }
        out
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
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                }
                if let Some((_, body)) = files.iter().find(|(p, _)| *p == path) {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(body);
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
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
                "/home/sal/.local/share/xtoolbox/versions/1.0.0/bin/xtoolbox"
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
            current_toolbox_version: "0.1.0-dev".to_string(),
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
            current_toolbox_version: "0.1.0-dev".to_string(),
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
}
