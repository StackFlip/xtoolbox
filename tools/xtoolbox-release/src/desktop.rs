//! Desktop release packaging signing and verification for `xtoolbox-app` releases (ADR-002).
//!
//! Aggregates platform `xtoolbox-app-<os>-<arch>.tar.gz` archives and canonical
//! desktop installers (`xtoolbox-app-linux-<arch>.AppImage` and
//! `xtoolbox-app-macos-<arch>.dmg`) produced by `scripts/build-desktop-release.sh`,
//! writes a sorted `xtoolbox-app-SHA256SUMS` checksum file, signs
//! `xtoolbox-app-SHA256SUMS.minisig`, and verifies the resulting bundle while
//! refusing symlinks and non-canonical Apple `.xip`/`.dmg` artifacts.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use minisign::PublicKey;
use serde::{Deserialize, Serialize};
use xtoolbox_core::atomic::{ensure_dir, read_bounded, write_atomic};
use xtoolbox_core::manifest::{
    MINISIG_BYTES_MAX, PRODUCTION_MINISIGN_PUBKEY, is_valid_semver, is_valid_sha256_hex,
    verify_minisign_and_extract_trusted_comment,
};

use crate::{
    RELEASE_TARGETS, RedactedSecretKey, ReleaseError, SHA256SUMS_BYTES_MAX, SecretKeySource,
    TempDirGuard, copy_artifact_if_needed, hash_file_streaming, load_unencrypted_secret_key,
    parent_dir, refuse_symlink_if_present, strip_trailing_dot_and_slashes, sync_dir,
    validate_version_str,
};

/// Maximum compressed `.tar.gz` desktop release archive size accepted (512 MiB).
pub const DESKTOP_TARBALL_BYTES_MAX: u64 = 512 * 1024 * 1024;

/// Maximum desktop installer (`.AppImage` or canonical macOS `.dmg`) size accepted (512 MiB).
pub const DESKTOP_INSTALLER_BYTES_MAX: u64 = 512 * 1024 * 1024;

const DESKTOP_SUMS_FILENAME: &str = "xtoolbox-app-SHA256SUMS";
const DESKTOP_SUMS_SIG_FILENAME: &str = "xtoolbox-app-SHA256SUMS.minisig";
const DESKTOP_TRUSTED_COMMENT_PREFIX: &str = "xtoolbox-app:";
const DESKTOP_DIR_ENTRIES_MAX: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DesktopArtifactKind {
    Tarball,
    AppImage,
    Dmg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DesktopArtifactSpec {
    target: &'static str,
    kind: DesktopArtifactKind,
    max_bytes: u64,
}

/// Options for [`run_sign_desktop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignDesktopOptions {
    /// Directory containing staged `xtoolbox-app-<os>-<arch>.tar.gz` archives.
    pub artifacts_dir: PathBuf,
    /// Destination directory where archives and signed checksums are written.
    pub out_dir: PathBuf,
    /// Target release `SemVer` version cryptographically bound into the desktop signature.
    pub version: String,
    /// Unencrypted minisign secret key source used to sign `xtoolbox-app-SHA256SUMS`.
    pub secret_key: SecretKeySource,
    /// When `true`, verifies the derived public key matches `PRODUCTION_MINISIGN_PUBKEY`.
    pub require_production_pubkey: bool,
    /// When `true`, requires all four canonical platform targets to be present.
    pub require_all_targets: bool,
}

/// Public-only output metadata returned by [`run_sign_desktop`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignDesktopReport {
    /// Verified output directory containing archives and signed checksum files.
    pub out_dir: PathBuf,
    /// Release `SemVer` version cryptographically bound into the desktop signature.
    pub version: String,
    /// Sorted list of platform targets included in `xtoolbox-app-SHA256SUMS`.
    pub targets: Vec<String>,
    /// Path to the generated `xtoolbox-app-SHA256SUMS` file.
    pub sha256sums_path: PathBuf,
    /// Path to the generated `xtoolbox-app-SHA256SUMS.minisig` signature file.
    pub sha256sums_signature_path: PathBuf,
    /// Base64 minisign public key corresponding to the signing secret key.
    pub public_key_base64: String,
    /// Always `true` once signing and self-verification succeed.
    pub ok: bool,
}

/// Options for [`run_verify_desktop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyDesktopOptions {
    /// Directory containing desktop archives, `xtoolbox-app-SHA256SUMS`, and its signature.
    pub dir: PathBuf,
    /// Expected release `SemVer` version bound inside `xtoolbox-app-SHA256SUMS.minisig`.
    pub expected_version: String,
    /// Base64 minisign public key used to verify `xtoolbox-app-SHA256SUMS.minisig`.
    pub pubkey: String,
    /// When `true`, requires all four canonical platform targets to be present.
    pub require_all_targets: bool,
}

/// Output metadata returned by [`run_verify_desktop`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyDesktopReport {
    /// Verified desktop directory.
    pub dir: PathBuf,
    /// Authenticated release `SemVer` version from `xtoolbox-app-SHA256SUMS.minisig`.
    pub version: String,
    /// Sorted list of verified platform targets.
    pub verified_targets: Vec<String>,
    /// Number of archive entries recorded in `xtoolbox-app-SHA256SUMS`.
    pub sha256sums_entries: u64,
    /// Path to the verified `xtoolbox-app-SHA256SUMS.minisig` file.
    pub sha256sums_signature_path: PathBuf,
    /// Always `true` once signature and archive checks succeed.
    pub ok: bool,
}

fn classify_desktop_artifact(name: &str) -> Option<DesktopArtifactSpec> {
    match name {
        "xtoolbox-app-linux-x86_64.tar.gz" => Some(DesktopArtifactSpec {
            target: "linux-x86_64",
            kind: DesktopArtifactKind::Tarball,
            max_bytes: DESKTOP_TARBALL_BYTES_MAX,
        }),
        "xtoolbox-app-linux-aarch64.tar.gz" => Some(DesktopArtifactSpec {
            target: "linux-aarch64",
            kind: DesktopArtifactKind::Tarball,
            max_bytes: DESKTOP_TARBALL_BYTES_MAX,
        }),
        "xtoolbox-app-macos-x86_64.tar.gz" => Some(DesktopArtifactSpec {
            target: "macos-x86_64",
            kind: DesktopArtifactKind::Tarball,
            max_bytes: DESKTOP_TARBALL_BYTES_MAX,
        }),
        "xtoolbox-app-macos-aarch64.tar.gz" => Some(DesktopArtifactSpec {
            target: "macos-aarch64",
            kind: DesktopArtifactKind::Tarball,
            max_bytes: DESKTOP_TARBALL_BYTES_MAX,
        }),
        "xtoolbox-app-linux-x86_64.AppImage" => Some(DesktopArtifactSpec {
            target: "linux-x86_64",
            kind: DesktopArtifactKind::AppImage,
            max_bytes: DESKTOP_INSTALLER_BYTES_MAX,
        }),
        "xtoolbox-app-linux-aarch64.AppImage" => Some(DesktopArtifactSpec {
            target: "linux-aarch64",
            kind: DesktopArtifactKind::AppImage,
            max_bytes: DESKTOP_INSTALLER_BYTES_MAX,
        }),
        "xtoolbox-app-macos-x86_64.dmg" => Some(DesktopArtifactSpec {
            target: "macos-x86_64",
            kind: DesktopArtifactKind::Dmg,
            max_bytes: DESKTOP_INSTALLER_BYTES_MAX,
        }),
        "xtoolbox-app-macos-aarch64.dmg" => Some(DesktopArtifactSpec {
            target: "macos-aarch64",
            kind: DesktopArtifactKind::Dmg,
            max_bytes: DESKTOP_INSTALLER_BYTES_MAX,
        }),
        _ => None,
    }
}

fn desktop_target_from_archive_filename(name: &str) -> Option<&'static str> {
    classify_desktop_artifact(name).map(|spec| spec.target)
}

fn is_forbidden_apple_artifact(name: &str) -> bool {
    if matches!(
        classify_desktop_artifact(name),
        Some(DesktopArtifactSpec {
            kind: DesktopArtifactKind::Dmg,
            ..
        })
    ) {
        return false;
    }
    Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("xip") || ext.eq_ignore_ascii_case("dmg"))
}

fn validate_desktop_version(version: &str) -> Result<(), ReleaseError> {
    validate_version_str(version)?;
    if !is_valid_semver(version) {
        return Err(ReleaseError::InvalidArgument(format!(
            "desktop release version '{version}' is not valid SemVer"
        )));
    }
    Ok(())
}

struct SignedDesktopBundle<'a> {
    discovered: &'a BTreeMap<String, (DesktopArtifactSpec, PathBuf)>,
    sums_bytes: &'a [u8],
    signature_text: &'a str,
    public_key_base64: &'a str,
    verify_key: &'a str,
    version: &'a str,
    require_all_targets: bool,
}

fn stage_verify_and_commit_desktop(
    out_dir: &Path,
    bundle: &SignedDesktopBundle<'_>,
) -> Result<SignDesktopReport, ReleaseError> {
    let out_dir = strip_trailing_dot_and_slashes(out_dir);
    let mut stage_guard = TempDirGuard::create_in(parent_dir(&out_dir)?, "desktop-sign.tmp")?;
    write_desktop_bundle(
        stage_guard.path(),
        bundle.discovered,
        bundle.sums_bytes,
        bundle.signature_text,
    )?;

    let verified = run_verify_desktop(&VerifyDesktopOptions {
        dir: stage_guard.path().to_path_buf(),
        expected_version: bundle.version.to_owned(),
        pubkey: bundle.verify_key.to_owned(),
        require_all_targets: bundle.require_all_targets,
    })?;
    let filenames = desktop_bundle_filenames(bundle.discovered);
    commit_desktop_stage_dir(&mut stage_guard, &out_dir, &filenames)?;

    Ok(SignDesktopReport {
        out_dir: out_dir.clone(),
        version: verified.version,
        targets: verified.verified_targets,
        sha256sums_path: out_dir.join(DESKTOP_SUMS_FILENAME),
        sha256sums_signature_path: out_dir.join(DESKTOP_SUMS_SIG_FILENAME),
        public_key_base64: bundle.public_key_base64.to_owned(),
        ok: verified.ok,
    })
}

/// Aggregates `xtoolbox-app-<os>-<arch>.tar.gz` archives and canonical desktop
/// installers (`xtoolbox-app-linux-<arch>.AppImage`, `xtoolbox-app-macos-<arch>.dmg`)
/// from `options.artifacts_dir`, writes `xtoolbox-app-SHA256SUMS` + version-bound
/// `xtoolbox-app-SHA256SUMS.minisig` in a sibling staging directory, self-verifies the
/// staged bundle, and commits it into an absent or empty `options.out_dir`.
///
/// # Errors
///
/// Returns [`ReleaseError`] on invalid `SemVer`, unsafe symlinks, non-empty destination
/// directory, Apple `.xip` or non-canonical `.dmg` artifacts, unexpected files,
/// missing targets, 0-byte or oversized artifacts, key loading or signing errors,
/// self-verification failures, or commit/rollback I/O errors.
pub fn run_sign_desktop(options: &SignDesktopOptions) -> Result<SignDesktopReport, ReleaseError> {
    validate_desktop_version(&options.version)?;
    refuse_symlink_if_present(&options.artifacts_dir, "desktop artifacts directory")?;
    let out_dir = strip_trailing_dot_and_slashes(&options.out_dir);
    validate_desktop_out_dir(&out_dir)?;

    let discovered =
        discover_desktop_archives(&options.artifacts_dir, options.require_all_targets)?;
    let sums_text = build_desktop_sums(&discovered)?;

    let secret_key = load_unencrypted_secret_key(&options.secret_key)?;
    let (signature_text, public_key_base64, verify_key) = sign_desktop_sums(
        &secret_key,
        sums_text.as_bytes(),
        &options.version,
        options.require_production_pubkey,
    )?;

    stage_verify_and_commit_desktop(
        &out_dir,
        &SignedDesktopBundle {
            discovered: &discovered,
            sums_bytes: sums_text.as_bytes(),
            signature_text: &signature_text,
            public_key_base64: &public_key_base64,
            verify_key: &verify_key,
            version: &options.version,
            require_all_targets: options.require_all_targets,
        },
    )
}

/// Verifies a desktop release directory containing `xtoolbox-app-<os>-<arch>.tar.gz`
/// archives (and optional canonical `.AppImage`/`.dmg` desktop installers),
/// `xtoolbox-app-SHA256SUMS`, and version-bound `xtoolbox-app-SHA256SUMS.minisig`.
///
/// # Errors
///
/// Returns [`ReleaseError`] on invalid expected `SemVer`, symlinks, Apple `.xip` or
/// non-canonical `.dmg` files, unexpected files, invalid or version-mismatched
/// signatures, malformed checksums, missing targets, or artifact digest mismatches.
pub fn run_verify_desktop(
    options: &VerifyDesktopOptions,
) -> Result<VerifyDesktopReport, ReleaseError> {
    validate_desktop_version(&options.expected_version)?;
    refuse_symlink_if_present(&options.dir, "desktop release directory")?;

    let dir_archives = scan_desktop_verify_dir(&options.dir)?;
    let (version, sums) =
        read_and_verify_desktop_sums(&options.dir, &options.pubkey, &options.expected_version)?;

    let sum_archives: BTreeSet<String> = sums.keys().cloned().collect();
    if dir_archives != sum_archives {
        return Err(ReleaseError::VerificationFailed(format!(
            "desktop archives on disk ({dir_archives:?}) do not match {DESKTOP_SUMS_FILENAME} ({sum_archives:?})"
        )));
    }
    if options.require_all_targets {
        assert_all_desktop_targets(&sum_archives, false)?;
    }

    let verified_targets = verify_desktop_tarballs(&options.dir, &sums)?;
    Ok(VerifyDesktopReport {
        dir: options.dir.clone(),
        version,
        verified_targets,
        sha256sums_entries: u64::try_from(sums.len()).unwrap_or(u64::MAX),
        sha256sums_signature_path: options.dir.join(DESKTOP_SUMS_SIG_FILENAME),
        ok: true,
    })
}

fn discover_desktop_archives(
    dir: &Path,
    require_all_targets: bool,
) -> Result<BTreeMap<String, (DesktopArtifactSpec, PathBuf)>, ReleaseError> {
    let entries =
        fs::read_dir(dir).map_err(|err| ReleaseError::io("list desktop artifacts", dir, &err))?;
    let mut found = BTreeMap::new();
    for (count, entry_res) in entries.enumerate() {
        if count >= DESKTOP_DIR_ENTRIES_MAX {
            return Err(ReleaseError::SpecInvalid(format!(
                "desktop artifacts directory exceeds {DESKTOP_DIR_ENTRIES_MAX}-entry safety cap"
            )));
        }
        let entry = entry_res.map_err(|err| ReleaseError::io("read desktop entry", dir, &err))?;
        let (name, path) = validate_desktop_source_entry(dir, &entry)?;
        let spec = classify_desktop_artifact(&name).ok_or_else(|| {
            ReleaseError::SpecInvalid(format!(
                "unexpected file '{name}' in desktop artifacts dir '{}'",
                dir.display()
            ))
        })?;
        found.insert(name, (spec, path));
    }
    if found.is_empty() {
        return Err(ReleaseError::SpecInvalid(format!(
            "no xtoolbox-app desktop archives or installers found in '{}'",
            dir.display()
        )));
    }
    if require_all_targets {
        let present: BTreeSet<String> = found.keys().cloned().collect();
        assert_all_desktop_targets(&present, true)?;
    }
    Ok(found)
}

fn validate_desktop_source_entry(
    dir: &Path,
    entry: &fs::DirEntry,
) -> Result<(String, PathBuf), ReleaseError> {
    let file_type = entry
        .file_type()
        .map_err(|err| ReleaseError::io("stat desktop entry", entry.path(), &err))?;
    if file_type.is_symlink() {
        return Err(ReleaseError::PathUnsafe {
            path: entry.path(),
            reason: String::from("refusing symlink inside desktop artifacts directory"),
        });
    }
    let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
        return Err(ReleaseError::SpecInvalid(format!(
            "desktop artifacts dir '{}' contains non-UTF-8 entry name",
            dir.display()
        )));
    };
    if is_forbidden_apple_artifact(&name) {
        return Err(ReleaseError::SpecInvalid(format!(
            "ADR-002 violation: refusing Apple artifact '{name}' in desktop artifacts dir"
        )));
    }
    if !file_type.is_file() {
        return Err(ReleaseError::SpecInvalid(format!(
            "unexpected non-regular entry '{name}' in desktop artifacts dir '{}'",
            dir.display()
        )));
    }
    Ok((name, entry.path()))
}

fn build_desktop_sums(
    discovered: &BTreeMap<String, (DesktopArtifactSpec, PathBuf)>,
) -> Result<String, ReleaseError> {
    let mut sums_text = String::new();
    for (filename, (spec, path)) in discovered {
        let (sha256, bytes) = hash_file_streaming(path, spec.max_bytes)?;
        if bytes == 0 {
            return Err(ReleaseError::ArchiveInvalid {
                path: path.clone(),
                message: String::from("desktop artifact is empty"),
            });
        }
        sums_text.push_str(&sha256);
        sums_text.push_str("  ");
        sums_text.push_str(filename);
        sums_text.push('\n');
    }
    Ok(sums_text)
}

fn sign_desktop_sums(
    secret_key: &RedactedSecretKey,
    sums: &[u8],
    version: &str,
    require_production_pubkey: bool,
) -> Result<(String, String, String), ReleaseError> {
    let pk = PublicKey::from_secret_key(&secret_key.0)
        .map_err(|err| ReleaseError::Crypto(format!("derive public key: {err}")))?;
    let pubkey_b64 = pk.to_base64();
    if require_production_pubkey && pubkey_b64 != PRODUCTION_MINISIGN_PUBKEY {
        return Err(ReleaseError::Crypto(String::from(
            "signing key public key does not match compiled-in PRODUCTION_MINISIGN_PUBKEY",
        )));
    }
    let trusted_comment = format!("{DESKTOP_TRUSTED_COMMENT_PREFIX}{version}");
    let sig_text = minisign::sign(
        Some(&pk),
        &secret_key.0,
        Cursor::new(sums),
        Some(&trusted_comment),
        Some("xtoolbox desktop checksum signature"),
    )
    .map_err(|err| ReleaseError::Crypto(format!("sign {DESKTOP_SUMS_FILENAME}: {err}")))?
    .to_string();

    let verify_key = if require_production_pubkey {
        String::from(PRODUCTION_MINISIGN_PUBKEY)
    } else {
        pubkey_b64.clone()
    };
    verify_desktop_sums_signature(sums, &sig_text, &verify_key, version)?;
    Ok((sig_text, pubkey_b64, verify_key))
}

fn verify_desktop_sums_signature(
    sums: &[u8],
    signature: &str,
    pubkey: &str,
    expected_version: &str,
) -> Result<String, ReleaseError> {
    if !signature.starts_with("untrusted comment: ") || signature.lines().count() != 4 {
        return Err(ReleaseError::VerificationFailed(format!(
            "malformed {DESKTOP_SUMS_SIG_FILENAME}"
        )));
    }
    let comment =
        verify_minisign_and_extract_trusted_comment(sums, signature, pubkey).map_err(|err| {
            ReleaseError::VerificationFailed(format!("invalid {DESKTOP_SUMS_SIG_FILENAME}: {err}"))
        })?;
    let Some(signed_ver) = comment.strip_prefix(DESKTOP_TRUSTED_COMMENT_PREFIX) else {
        return Err(ReleaseError::VerificationFailed(String::from(
            "desktop signature missing version-bound trusted comment",
        )));
    };
    if signed_ver != expected_version {
        return Err(ReleaseError::VerificationFailed(format!(
            "desktop signature version '{signed_ver}' does not match expected release version '{expected_version}'"
        )));
    }
    Ok(signed_ver.to_owned())
}

fn validate_desktop_out_dir(out_dir: &Path) -> Result<bool, ReleaseError> {
    let normalized = strip_trailing_dot_and_slashes(out_dir);
    match fs::symlink_metadata(&normalized) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ReleaseError::PathUnsafe {
            path: out_dir.to_path_buf(),
            reason: String::from("refusing symlink at desktop output directory"),
        }),
        Ok(meta) if !meta.is_dir() => Err(ReleaseError::PathUnsafe {
            path: out_dir.to_path_buf(),
            reason: String::from("desktop output path must be a directory"),
        }),
        Ok(_) => {
            let mut entries = fs::read_dir(&normalized)
                .map_err(|err| ReleaseError::io("list desktop output directory", out_dir, &err))?;
            match entries.next() {
                Some(Ok(_)) => Err(ReleaseError::PathUnsafe {
                    path: out_dir.to_path_buf(),
                    reason: String::from("desktop output directory must be empty"),
                }),
                Some(Err(err)) => Err(ReleaseError::io("read desktop output entry", out_dir, &err)),
                None => Ok(true),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(ReleaseError::io(
            "stat desktop output directory",
            out_dir,
            &err,
        )),
    }
}

fn desktop_bundle_filenames(
    discovered: &BTreeMap<String, (DesktopArtifactSpec, PathBuf)>,
) -> Vec<String> {
    let mut names: Vec<String> = discovered.keys().cloned().collect();
    names.push(String::from(DESKTOP_SUMS_FILENAME));
    names.push(String::from(DESKTOP_SUMS_SIG_FILENAME));
    names
}

fn rollback_empty_desktop_commit(
    out_dir: &Path,
    committed: &[String],
    primary: ReleaseError,
) -> ReleaseError {
    let mut rollback_errors = Vec::new();
    for name in committed.iter().rev() {
        let dest = out_dir.join(name);
        if let Err(err) = fs::remove_file(&dest)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            rollback_errors.push(format!("remove '{}': {err}", dest.display()));
        }
    }
    sync_dir(out_dir);
    if rollback_errors.is_empty() {
        return primary;
    }
    ReleaseError::Io {
        operation: "rollback desktop output directory",
        path: out_dir.to_path_buf(),
        message: format!("{primary}; rollback errors: {}", rollback_errors.join("; ")),
    }
}

fn commit_files_into_empty_desktop_dir<F>(
    stage_dir: &Path,
    out_dir: &Path,
    filenames: &[String],
    rename_fn: F,
) -> Result<(), ReleaseError>
where
    F: Fn(&Path, &Path) -> std::io::Result<()>,
{
    if !validate_desktop_out_dir(out_dir)? {
        return Err(ReleaseError::PathUnsafe {
            path: out_dir.to_path_buf(),
            reason: String::from("desktop output directory disappeared before commit"),
        });
    }
    let mut committed = Vec::with_capacity(filenames.len());
    for name in filenames {
        let (src, dest) = (stage_dir.join(name), out_dir.join(name));
        if let Err(err) = rename_fn(&src, &dest) {
            let primary = ReleaseError::io("commit desktop file", &dest, &err);
            return Err(rollback_empty_desktop_commit(out_dir, &committed, primary));
        }
        committed.push(name.clone());
    }
    sync_dir(out_dir);
    Ok(())
}

fn commit_desktop_stage_dir(
    stage_guard: &mut TempDirGuard,
    out_dir: &Path,
    filenames: &[String],
) -> Result<(), ReleaseError> {
    if !validate_desktop_out_dir(out_dir)? {
        fs::rename(stage_guard.path(), out_dir)
            .map_err(|err| ReleaseError::io("commit desktop directory", out_dir, &err))?;
        stage_guard.disarm();
        sync_dir(parent_dir(out_dir)?);
        return Ok(());
    }
    commit_files_into_empty_desktop_dir(stage_guard.path(), out_dir, filenames, |src, dst| {
        fs::rename(src, dst)
    })
}

fn write_desktop_bundle(
    out_dir: &Path,
    discovered: &BTreeMap<String, (DesktopArtifactSpec, PathBuf)>,
    sums_bytes: &[u8],
    signature_text: &str,
) -> Result<(), ReleaseError> {
    ensure_dir(out_dir)?;
    let sums_path = out_dir.join(DESKTOP_SUMS_FILENAME);
    let sig_path = out_dir.join(DESKTOP_SUMS_SIG_FILENAME);
    refuse_symlink_if_present(&sums_path, DESKTOP_SUMS_FILENAME)?;
    refuse_symlink_if_present(&sig_path, DESKTOP_SUMS_SIG_FILENAME)?;

    for (filename, (spec, src_path)) in discovered {
        copy_artifact_if_needed(src_path, &out_dir.join(filename), spec.max_bytes)?;
    }
    write_atomic(&sums_path, sums_bytes)?;
    write_atomic(&sig_path, signature_text.as_bytes())?;
    Ok(())
}

fn scan_desktop_verify_dir(dir: &Path) -> Result<BTreeSet<String>, ReleaseError> {
    let entries =
        fs::read_dir(dir).map_err(|err| ReleaseError::io("list desktop dir", dir, &err))?;
    let mut archives = BTreeSet::new();
    for (count, entry_res) in entries.enumerate() {
        if count >= DESKTOP_DIR_ENTRIES_MAX {
            return Err(ReleaseError::VerificationFailed(format!(
                "desktop directory exceeds {DESKTOP_DIR_ENTRIES_MAX}-entry safety cap"
            )));
        }
        let entry = entry_res.map_err(|err| ReleaseError::io("read desktop entry", dir, &err))?;
        if let Some(archive_name) = classify_desktop_verify_entry(dir, &entry)? {
            archives.insert(archive_name);
        }
    }
    Ok(archives)
}

fn classify_desktop_verify_entry(
    dir: &Path,
    entry: &fs::DirEntry,
) -> Result<Option<String>, ReleaseError> {
    let file_type = entry
        .file_type()
        .map_err(|err| ReleaseError::io("stat desktop entry", entry.path(), &err))?;
    if file_type.is_symlink() {
        return Err(ReleaseError::PathUnsafe {
            path: entry.path(),
            reason: String::from("refusing symlink inside desktop directory"),
        });
    }
    let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
        return Err(ReleaseError::VerificationFailed(String::from(
            "desktop directory contains non-UTF-8 entry name",
        )));
    };
    if is_forbidden_apple_artifact(&name) {
        return Err(ReleaseError::VerificationFailed(format!(
            "ADR-002 violation: forbidden Apple artifact '{name}' in desktop directory"
        )));
    }
    if name == DESKTOP_SUMS_FILENAME || name == DESKTOP_SUMS_SIG_FILENAME {
        if !file_type.is_file() {
            return Err(ReleaseError::VerificationFailed(format!(
                "expected '{name}' in '{}' to be a regular file",
                dir.display()
            )));
        }
        return Ok(None);
    }
    if desktop_target_from_archive_filename(&name).is_some() {
        if !file_type.is_file() {
            return Err(ReleaseError::VerificationFailed(format!(
                "expected desktop archive '{name}' in '{}' to be a regular file",
                dir.display()
            )));
        }
        return Ok(Some(name));
    }
    Err(ReleaseError::VerificationFailed(format!(
        "unexpected entry '{name}' in desktop directory '{}'",
        dir.display()
    )))
}

fn read_and_verify_desktop_sums(
    dir: &Path,
    pubkey: &str,
    expected_version: &str,
) -> Result<(String, BTreeMap<String, String>), ReleaseError> {
    let sums_path = dir.join(DESKTOP_SUMS_FILENAME);
    let sig_path = dir.join(DESKTOP_SUMS_SIG_FILENAME);
    refuse_symlink_if_present(&sums_path, DESKTOP_SUMS_FILENAME)?;
    refuse_symlink_if_present(&sig_path, DESKTOP_SUMS_SIG_FILENAME)?;

    let sums_bytes = read_bounded(&sums_path, SHA256SUMS_BYTES_MAX)?;
    let sig_bytes = read_bounded(&sig_path, MINISIG_BYTES_MAX).map_err(|err| {
        ReleaseError::VerificationFailed(format!("cannot read {DESKTOP_SUMS_SIG_FILENAME}: {err}"))
    })?;
    let sig_text = std::str::from_utf8(&sig_bytes).map_err(|err| {
        ReleaseError::VerificationFailed(format!("{DESKTOP_SUMS_SIG_FILENAME} is not UTF-8: {err}"))
    })?;
    let signed_version =
        verify_desktop_sums_signature(&sums_bytes, sig_text, pubkey, expected_version)?;
    let map = parse_desktop_sha256sums(&sums_bytes)?;
    Ok((signed_version, map))
}

fn parse_desktop_sha256sums(bytes: &[u8]) -> Result<BTreeMap<String, String>, ReleaseError> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ReleaseError::VerificationFailed(format!("{DESKTOP_SUMS_FILENAME} is not UTF-8: {err}"))
    })?;
    let mut map = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((digest, filename)) = trimmed.split_once("  ") else {
            return Err(ReleaseError::VerificationFailed(format!(
                "malformed {DESKTOP_SUMS_FILENAME} line {} (expected '<sha256>  <filename>')",
                idx + 1
            )));
        };
        if !is_valid_sha256_hex(digest) {
            return Err(ReleaseError::VerificationFailed(format!(
                "invalid SHA-256 digest on {DESKTOP_SUMS_FILENAME} line {}",
                idx + 1
            )));
        }
        if is_forbidden_apple_artifact(filename) {
            return Err(ReleaseError::VerificationFailed(format!(
                "ADR-002 violation: forbidden Apple artifact '{filename}' in {DESKTOP_SUMS_FILENAME}"
            )));
        }
        if desktop_target_from_archive_filename(filename).is_none() {
            return Err(ReleaseError::VerificationFailed(format!(
                "unexpected filename '{filename}' in {DESKTOP_SUMS_FILENAME}"
            )));
        }
        if map.insert(filename.to_owned(), digest.to_owned()).is_some() {
            return Err(ReleaseError::VerificationFailed(format!(
                "duplicate {DESKTOP_SUMS_FILENAME} entry for '{filename}'"
            )));
        }
    }
    if map.is_empty() {
        return Err(ReleaseError::VerificationFailed(format!(
            "{DESKTOP_SUMS_FILENAME} contains no entries"
        )));
    }
    Ok(map)
}

fn assert_all_desktop_targets(
    archive_names: &BTreeSet<String>,
    for_sign: bool,
) -> Result<(), ReleaseError> {
    for target in RELEASE_TARGETS {
        let expected_name = format!("xtoolbox-app-{target}.tar.gz");
        if !archive_names.contains(&expected_name) {
            let msg =
                format!("missing required desktop target '{target}' (expected '{expected_name}')");
            return Err(if for_sign {
                ReleaseError::SpecInvalid(msg)
            } else {
                ReleaseError::VerificationFailed(msg)
            });
        }
    }
    Ok(())
}

fn verify_desktop_tarballs(
    dir: &Path,
    sums: &BTreeMap<String, String>,
) -> Result<Vec<String>, ReleaseError> {
    let mut verified_targets = BTreeSet::new();
    for (filename, expected_sha) in sums {
        let spec = classify_desktop_artifact(filename).ok_or_else(|| {
            ReleaseError::VerificationFailed(format!("invalid desktop artifact name '{filename}'"))
        })?;
        let artifact_path = dir.join(filename);
        refuse_symlink_if_present(&artifact_path, filename)?;
        let (actual_sha, actual_bytes) = hash_file_streaming(&artifact_path, spec.max_bytes)?;
        if actual_bytes == 0 {
            return Err(ReleaseError::ArchiveInvalid {
                path: artifact_path,
                message: String::from("desktop artifact is empty"),
            });
        }
        if actual_sha != *expected_sha {
            return Err(ReleaseError::VerificationFailed(format!(
                "{DESKTOP_SUMS_FILENAME} mismatch for '{filename}': expected {expected_sha}, got {actual_sha}"
            )));
        }
        verified_targets.insert(spec.target.to_owned());
    }
    Ok(verified_targets.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KeygenOptions, KeygenReport, run_keygen};
    use tempfile::TempDir;

    fn write_dummy_desktop_archives(dir: &Path, targets: &[&str]) {
        fs::create_dir_all(dir).unwrap();
        for target in targets {
            let name = format!("xtoolbox-app-{target}.tar.gz");
            fs::write(dir.join(name), format!("desktop-tarball-{target}")).unwrap();
        }
    }

    fn setup_signed_four_target_bundle(
        root: &Path,
        version: &str,
    ) -> (KeygenReport, PathBuf, PathBuf) {
        let keys = run_keygen(&KeygenOptions {
            out_dir: root.join("keys"),
            force: false,
        })
        .unwrap();
        let staged = root.join("staged");
        let out = root.join("out");
        write_dummy_desktop_archives(&staged, &RELEASE_TARGETS);
        let report = run_sign_desktop(&SignDesktopOptions {
            artifacts_dir: staged.clone(),
            out_dir: out.clone(),
            version: version.to_owned(),
            secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
            require_production_pubkey: false,
            require_all_targets: true,
        })
        .unwrap();
        assert!(report.ok);
        assert_eq!(report.version, version);
        (keys, staged, out)
    }

    #[test]
    fn sign_and_verify_desktop_four_target_roundtrip() {
        let dir = TempDir::new().unwrap();
        let (keys, _staged, out) = setup_signed_four_target_bundle(dir.path(), "0.1.0-nightly.1");
        let verified = run_verify_desktop(&VerifyDesktopOptions {
            dir: out.clone(),
            expected_version: String::from("0.1.0-nightly.1"),
            pubkey: keys.public_key_base64,
            require_all_targets: true,
        })
        .unwrap();
        assert!(verified.ok);
        assert_eq!(verified.version, "0.1.0-nightly.1");
        assert_eq!(verified.sha256sums_entries, 4);
        assert_eq!(
            verified.verified_targets,
            vec![
                "linux-aarch64",
                "linux-x86_64",
                "macos-aarch64",
                "macos-x86_64"
            ]
        );
        let sums = fs::read_to_string(out.join(DESKTOP_SUMS_FILENAME)).unwrap();
        assert_eq!(sums.lines().count(), 4);
    }

    #[test]
    fn sign_desktop_rejects_missing_target_and_dmg_artifacts() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let partial = dir.path().join("partial");
        write_dummy_desktop_archives(&partial, &["linux-x86_64"]);
        let err = run_sign_desktop(&SignDesktopOptions {
            artifacts_dir: partial.clone(),
            out_dir: dir.path().join("out"),
            version: String::from("0.1.0"),
            secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
            require_production_pubkey: false,
            require_all_targets: true,
        })
        .unwrap_err();
        assert!(matches!(err, ReleaseError::SpecInvalid(msg) if msg.contains("linux-aarch64")));

        fs::write(partial.join("iOS_Runtime.DMG"), b"apple").unwrap();
        let dmg_err = run_sign_desktop(&SignDesktopOptions {
            artifacts_dir: partial,
            out_dir: dir.path().join("out2"),
            version: String::from("0.1.0"),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            require_production_pubkey: false,
            require_all_targets: false,
        })
        .unwrap_err();
        assert!(matches!(dmg_err, ReleaseError::SpecInvalid(msg) if msg.contains("ADR-002")));
    }

    #[test]
    fn verify_desktop_rejects_tampering_wrong_pubkey_stray_file_and_missing_target() {
        let dir = TempDir::new().unwrap();
        let (keys, _staged, out) = setup_signed_four_target_bundle(dir.path(), "0.1.0");
        let other = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("other-keys"),
            force: false,
        })
        .unwrap();

        let wrong_key = run_verify_desktop(&VerifyDesktopOptions {
            dir: out.clone(),
            expected_version: String::from("0.1.0"),
            pubkey: other.public_key_base64,
            require_all_targets: true,
        })
        .unwrap_err();
        assert!(matches!(wrong_key, ReleaseError::VerificationFailed(_)));

        let stray = dir.path().join("stray");
        fs::create_dir_all(&stray).unwrap();
        fs::write(stray.join("unexpected.txt"), b"x").unwrap();
        let stray_err = run_verify_desktop(&VerifyDesktopOptions {
            dir: stray,
            expected_version: String::from("0.1.0"),
            pubkey: keys.public_key_base64.clone(),
            require_all_targets: false,
        })
        .unwrap_err();
        assert!(
            matches!(stray_err, ReleaseError::VerificationFailed(msg) if msg.contains("unexpected.txt"))
        );

        fs::write(out.join("xtoolbox-app-linux-x86_64.tar.gz"), b"tampered").unwrap();
        let tamper_err = run_verify_desktop(&VerifyDesktopOptions {
            dir: out,
            expected_version: String::from("0.1.0"),
            pubkey: keys.public_key_base64,
            require_all_targets: true,
        })
        .unwrap_err();
        assert!(
            matches!(tamper_err, ReleaseError::VerificationFailed(msg) if msg.contains("mismatch"))
        );
    }

    #[test]
    fn verify_desktop_rejects_partial_signed_bundle_and_version_replay() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let partial = dir.path().join("partial");
        let out = dir.path().join("out");
        write_dummy_desktop_archives(&partial, &["linux-x86_64", "macos-aarch64"]);
        let report = run_sign_desktop(&SignDesktopOptions {
            artifacts_dir: partial,
            out_dir: out.clone(),
            version: String::from("0.1.0"),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            require_production_pubkey: false,
            require_all_targets: false,
        })
        .unwrap();
        assert_eq!(report.targets, vec!["linux-x86_64", "macos-aarch64"]);

        let replay_err = run_verify_desktop(&VerifyDesktopOptions {
            dir: out.clone(),
            expected_version: String::from("0.2.0"),
            pubkey: keys.public_key_base64.clone(),
            require_all_targets: false,
        })
        .unwrap_err();
        assert!(matches!(
            replay_err,
            ReleaseError::VerificationFailed(msg)
                if msg.contains("0.1.0") && msg.contains("0.2.0")
        ));

        let err = run_verify_desktop(&VerifyDesktopOptions {
            dir: out,
            expected_version: String::from("0.1.0"),
            pubkey: keys.public_key_base64,
            require_all_targets: true,
        })
        .unwrap_err();
        assert!(
            matches!(err, ReleaseError::VerificationFailed(msg) if msg.contains("linux-aarch64"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_desktop_rejects_dmg_and_symlink_entries() {
        let dir = TempDir::new().unwrap();
        let (keys, _staged, out) = setup_signed_four_target_bundle(dir.path(), "0.1.0");

        let dmg_dir = dir.path().join("dmg-dir");
        fs::create_dir_all(&dmg_dir).unwrap();
        fs::write(dmg_dir.join("Simulator.dmg"), b"apple").unwrap();
        let dmg_err = run_verify_desktop(&VerifyDesktopOptions {
            dir: dmg_dir,
            expected_version: String::from("0.1.0"),
            pubkey: keys.public_key_base64.clone(),
            require_all_targets: false,
        })
        .unwrap_err();
        assert!(
            matches!(dmg_err, ReleaseError::VerificationFailed(msg) if msg.contains("ADR-002"))
        );

        std::os::unix::fs::symlink(
            out.join("xtoolbox-app-linux-x86_64.tar.gz"),
            out.join("link.tar.gz"),
        )
        .unwrap();
        let sym_err = run_verify_desktop(&VerifyDesktopOptions {
            dir: out,
            expected_version: String::from("0.1.0"),
            pubkey: keys.public_key_base64,
            require_all_targets: true,
        })
        .unwrap_err();
        assert!(matches!(sym_err, ReleaseError::PathUnsafe { .. }));
    }

    #[test]
    fn sign_desktop_rejects_nonempty_output_and_preserves_existing_bundle() {
        let dir = TempDir::new().unwrap();
        let (keys, staged, existing_out) = setup_signed_four_target_bundle(dir.path(), "0.1.0");

        let err = run_sign_desktop(&SignDesktopOptions {
            artifacts_dir: staged.clone(),
            out_dir: existing_out.clone(),
            version: String::from("0.2.0"),
            secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
            require_production_pubkey: false,
            require_all_targets: true,
        })
        .unwrap_err();
        assert!(matches!(
            err,
            ReleaseError::PathUnsafe { ref reason, .. } if reason.contains("must be empty")
        ));
        let preserved = run_verify_desktop(&VerifyDesktopOptions {
            dir: existing_out,
            expected_version: String::from("0.1.0"),
            pubkey: keys.public_key_base64.clone(),
            require_all_targets: true,
        })
        .unwrap();
        assert_eq!(preserved.version, "0.1.0");
        assert_eq!(preserved.verified_targets.len(), 4);

        let empty_out = dir.path().join("empty-out");
        fs::create_dir_all(&empty_out).unwrap();
        let report = run_sign_desktop(&SignDesktopOptions {
            artifacts_dir: staged,
            out_dir: empty_out.clone(),
            version: String::from("0.2.0"),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            require_production_pubkey: false,
            require_all_targets: true,
        })
        .unwrap();
        assert_eq!(report.version, "0.2.0");
        assert!(empty_out.join(DESKTOP_SUMS_SIG_FILENAME).is_file());
        let stray_tmp = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .contains("desktop-sign.tmp")
            });
        assert!(!stray_tmp);
    }

    #[test]
    fn sign_desktop_staged_failure_and_empty_dir_commit_rollback_leave_clean_output() {
        let dir = TempDir::new().unwrap();
        let (keys, staged, staged_bundle_dir) =
            setup_signed_four_target_bundle(dir.path(), "0.1.0");

        let bad_artifacts = dir.path().join("bad-artifacts");
        fs::create_dir_all(&bad_artifacts).unwrap();
        fs::write(bad_artifacts.join("xtoolbox-app-linux-x86_64.tar.gz"), b"").unwrap();
        let never_created = dir.path().join("never-created");
        let bad_err = run_sign_desktop(&SignDesktopOptions {
            artifacts_dir: bad_artifacts,
            out_dir: never_created.clone(),
            version: String::from("0.1.0"),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            require_production_pubkey: false,
            require_all_targets: false,
        })
        .unwrap_err();
        assert!(matches!(bad_err, ReleaseError::ArchiveInvalid { .. }));
        assert!(!never_created.exists());

        let discovered = discover_desktop_archives(&staged, true).unwrap();
        let filenames = desktop_bundle_filenames(&discovered);
        let empty_out = dir.path().join("empty-out");
        fs::create_dir_all(&empty_out).unwrap();
        let commit_err = commit_files_into_empty_desktop_dir(
            &staged_bundle_dir,
            &empty_out,
            &filenames,
            |src, dst| {
                if dst.ends_with(DESKTOP_SUMS_SIG_FILENAME) {
                    return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                }
                fs::rename(src, dst)
            },
        )
        .unwrap_err();
        assert!(matches!(
            commit_err,
            ReleaseError::Io {
                operation: "commit desktop file",
                ..
            }
        ));
        assert!(fs::read_dir(&empty_out).unwrap().next().is_none());
        let stray_tmp = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .contains("desktop-sign.tmp")
            });
        assert!(!stray_tmp);
    }

    #[cfg(unix)]
    #[test]
    fn sign_desktop_rejects_symlink_output_with_trailing_slash_or_dot() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let staged = dir.path().join("staged");
        write_dummy_desktop_archives(&staged, &RELEASE_TARGETS);

        let real_empty = dir.path().join("real-empty");
        fs::create_dir_all(&real_empty).unwrap();
        let out_link = dir.path().join("out-link");
        std::os::unix::fs::symlink(&real_empty, &out_link).unwrap();

        let real_nonempty = dir.path().join("real-nonempty");
        fs::create_dir_all(&real_nonempty).unwrap();
        fs::write(real_nonempty.join("keep.txt"), b"keep").unwrap();
        let nonempty_link = dir.path().join("nonempty-link");
        std::os::unix::fs::symlink(&real_nonempty, &nonempty_link).unwrap();

        let link_variants = [
            out_link.clone(),
            PathBuf::from(format!("{}/", out_link.display())),
            PathBuf::from(format!("{}/.", out_link.display())),
            PathBuf::from(format!("{}/./.", out_link.display())),
            PathBuf::from(format!("{}/", nonempty_link.display())),
            PathBuf::from(format!("{}/.", nonempty_link.display())),
        ];
        for candidate in link_variants {
            let err = run_sign_desktop(&SignDesktopOptions {
                artifacts_dir: staged.clone(),
                out_dir: candidate,
                version: String::from("0.1.0"),
                secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
                require_production_pubkey: false,
                require_all_targets: true,
            })
            .unwrap_err();
            assert!(matches!(
                err,
                ReleaseError::PathUnsafe { ref reason, .. } if reason.contains("refusing symlink")
            ));
        }
        assert!(fs::read_dir(&real_empty).unwrap().next().is_none());
        assert_eq!(fs::read(real_nonempty.join("keep.txt")).unwrap(), b"keep");
        let stray_tmp = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .contains("desktop-sign.tmp")
            });
        assert!(!stray_tmp);
    }

    #[test]
    fn sign_desktop_staged_verification_failure_leaves_output_untouched() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let wrong_keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("wrong-keys"),
            force: false,
        })
        .unwrap();
        let staged = dir.path().join("staged");
        write_dummy_desktop_archives(&staged, &RELEASE_TARGETS);
        let discovered = discover_desktop_archives(&staged, true).unwrap();
        let sums_text = build_desktop_sums(&discovered).unwrap();
        let secret_key =
            load_unencrypted_secret_key(&SecretKeySource::File(keys.secret_key_path)).unwrap();
        let (signature_text, public_key_base64, _) =
            sign_desktop_sums(&secret_key, sums_text.as_bytes(), "0.1.0", false).unwrap();

        let absent_out = dir.path().join("absent-out");
        let empty_out = dir.path().join("empty-out");
        fs::create_dir_all(&empty_out).unwrap();
        for target_out in [&absent_out, &empty_out] {
            let err = stage_verify_and_commit_desktop(
                target_out,
                &SignedDesktopBundle {
                    discovered: &discovered,
                    sums_bytes: sums_text.as_bytes(),
                    signature_text: &signature_text,
                    public_key_base64: &public_key_base64,
                    verify_key: &wrong_keys.public_key_base64,
                    version: "0.1.0",
                    require_all_targets: true,
                },
            )
            .unwrap_err();
            assert!(matches!(err, ReleaseError::VerificationFailed(_)));
        }
        assert!(!absent_out.exists());
        assert!(fs::read_dir(&empty_out).unwrap().next().is_none());
        let stray_tmp = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .contains("desktop-sign.tmp")
            });
        assert!(!stray_tmp);
    }

    fn write_dummy_desktop_installers(dir: &Path) {
        fs::create_dir_all(dir).unwrap();
        for name in [
            "xtoolbox-app-linux-x86_64.AppImage",
            "xtoolbox-app-linux-aarch64.AppImage",
            "xtoolbox-app-macos-x86_64.dmg",
            "xtoolbox-app-macos-aarch64.dmg",
        ] {
            fs::write(dir.join(name), format!("desktop-installer-{name}")).unwrap();
        }
    }

    #[test]
    fn sign_and_verify_desktop_tarballs_plus_canonical_installers_roundtrip() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let staged = dir.path().join("staged");
        let out = dir.path().join("out");
        write_dummy_desktop_archives(&staged, &RELEASE_TARGETS);
        write_dummy_desktop_installers(&staged);

        let signed = run_sign_desktop(&SignDesktopOptions {
            artifacts_dir: staged,
            out_dir: out.clone(),
            version: String::from("0.1.0-preview.2"),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            require_production_pubkey: false,
            require_all_targets: true,
        })
        .unwrap();
        assert!(signed.ok);
        assert_eq!(signed.targets.len(), 4);

        let verified = run_verify_desktop(&VerifyDesktopOptions {
            dir: out.clone(),
            expected_version: String::from("0.1.0-preview.2"),
            pubkey: keys.public_key_base64,
            require_all_targets: true,
        })
        .unwrap();
        assert!(verified.ok);
        assert_eq!(verified.sha256sums_entries, 8);
        assert_eq!(
            verified.verified_targets,
            vec![
                "linux-aarch64",
                "linux-x86_64",
                "macos-aarch64",
                "macos-x86_64"
            ]
        );
        let sums = fs::read_to_string(out.join(DESKTOP_SUMS_FILENAME)).unwrap();
        assert_eq!(sums.lines().count(), 8);
        assert!(sums.contains("xtoolbox-app-linux-x86_64.AppImage"));
        assert!(sums.contains("xtoolbox-app-macos-aarch64.dmg"));
    }

    #[test]
    fn sign_and_verify_desktop_reject_tampered_or_empty_installers() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let staged = dir.path().join("staged");
        let out = dir.path().join("out");
        write_dummy_desktop_archives(&staged, &RELEASE_TARGETS);
        write_dummy_desktop_installers(&staged);
        run_sign_desktop(&SignDesktopOptions {
            artifacts_dir: staged.clone(),
            out_dir: out.clone(),
            version: String::from("0.1.0-preview.2"),
            secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
            require_production_pubkey: false,
            require_all_targets: true,
        })
        .unwrap();

        fs::write(out.join("xtoolbox-app-macos-aarch64.dmg"), b"tampered-dmg").unwrap();
        let tamper_err = run_verify_desktop(&VerifyDesktopOptions {
            dir: out,
            expected_version: String::from("0.1.0-preview.2"),
            pubkey: keys.public_key_base64,
            require_all_targets: true,
        })
        .unwrap_err();
        assert!(matches!(
            tamper_err,
            ReleaseError::VerificationFailed(msg) if msg.contains("mismatch")
        ));

        fs::write(staged.join("xtoolbox-app-linux-x86_64.AppImage"), b"").unwrap();
        let empty_err = run_sign_desktop(&SignDesktopOptions {
            artifacts_dir: staged,
            out_dir: dir.path().join("out-empty"),
            version: String::from("0.1.0-preview.2"),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            require_production_pubkey: false,
            require_all_targets: true,
        })
        .unwrap_err();
        assert!(matches!(empty_err, ReleaseError::ArchiveInvalid { .. }));
    }

    #[test]
    fn sign_and_verify_desktop_reject_non_canonical_dmg_and_xip_files() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();

        let bad_apple_names = [
            "iOS_26.5_Simulator_23F77.dmg",
            "runtime.dmg",
            "Xcode.xip",
            "xtoolbox-app-macos-x86_64.DMG",
            "xtoolbox-app-linux-x86_64.dmg",
            "xtoolbox-app-macos-universal.dmg",
        ];
        for (idx, bad_name) in bad_apple_names.iter().enumerate() {
            let staged = dir.path().join(format!("staged-{idx}"));
            write_dummy_desktop_archives(&staged, &["linux-x86_64"]);
            fs::write(staged.join(bad_name), b"forbidden").unwrap();
            let sign_err = run_sign_desktop(&SignDesktopOptions {
                artifacts_dir: staged,
                out_dir: dir.path().join(format!("out-{idx}")),
                version: String::from("0.1.0-preview.2"),
                secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
                require_production_pubkey: false,
                require_all_targets: false,
            })
            .unwrap_err();
            assert!(
                matches!(sign_err, ReleaseError::SpecInvalid(ref msg) if msg.contains("ADR-002")),
                "expected ADR-002 SpecInvalid for {bad_name}, got {sign_err:?}"
            );

            let vdir = dir.path().join(format!("verify-{idx}"));
            fs::create_dir_all(&vdir).unwrap();
            fs::write(vdir.join(bad_name), b"forbidden").unwrap();
            let verify_err = run_verify_desktop(&VerifyDesktopOptions {
                dir: vdir,
                expected_version: String::from("0.1.0-preview.2"),
                pubkey: keys.public_key_base64.clone(),
                require_all_targets: false,
            })
            .unwrap_err();
            assert!(
                matches!(verify_err, ReleaseError::VerificationFailed(ref msg) if msg.contains("ADR-002")),
                "expected ADR-002 VerificationFailed for {bad_name}, got {verify_err:?}"
            );
        }

        let staged_wrong_os = dir.path().join("staged-wrong-os");
        write_dummy_desktop_archives(&staged_wrong_os, &["macos-x86_64"]);
        fs::write(
            staged_wrong_os.join("xtoolbox-app-macos-x86_64.AppImage"),
            b"bad",
        )
        .unwrap();
        let wrong_os_err = run_sign_desktop(&SignDesktopOptions {
            artifacts_dir: staged_wrong_os,
            out_dir: dir.path().join("out-wrong-os"),
            version: String::from("0.1.0-preview.2"),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            require_production_pubkey: false,
            require_all_targets: false,
        })
        .unwrap_err();
        assert!(matches!(wrong_os_err, ReleaseError::SpecInvalid(_)));
    }

    #[test]
    fn verify_desktop_rejects_signed_sums_containing_non_canonical_dmg() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let out = dir.path().join("bundle");
        fs::create_dir_all(&out).unwrap();
        let rogue_name = "iOS_26.5_Simulator_23F77.dmg";
        let sums = format!("{}  {rogue_name}\n", "a".repeat(64));
        let sk = load_unencrypted_secret_key(&SecretKeySource::File(keys.secret_key_path)).unwrap();
        let (sig, _, _) =
            sign_desktop_sums(&sk, sums.as_bytes(), "0.1.0-preview.2", false).unwrap();
        fs::write(out.join(DESKTOP_SUMS_FILENAME), sums.as_bytes()).unwrap();
        fs::write(out.join(DESKTOP_SUMS_SIG_FILENAME), sig.as_bytes()).unwrap();

        let err = run_verify_desktop(&VerifyDesktopOptions {
            dir: out,
            expected_version: String::from("0.1.0-preview.2"),
            pubkey: keys.public_key_base64,
            require_all_targets: false,
        })
        .unwrap_err();
        assert!(matches!(
            err,
            ReleaseError::VerificationFailed(msg) if msg.contains("ADR-002")
        ));
    }
}
