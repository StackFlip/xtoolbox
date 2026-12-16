//! Desktop archive signing and verification for `xtoolbox-app` releases (ADR-002).
//!
//! Aggregates platform `xtoolbox-app-<os>-<arch>.tar.gz` archives produced by
//! `scripts/build-desktop-release.sh`, writes a sorted `xtoolbox-app-SHA256SUMS`
//! checksum file, signs `xtoolbox-app-SHA256SUMS.minisig`, and verifies the
//! resulting bundle while refusing symlinks and Apple `.xip`/`.dmg` files.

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
    copy_artifact_if_needed, hash_file_streaming, load_unencrypted_secret_key,
    refuse_symlink_if_present, validate_version_str,
};

/// Maximum compressed `.tar.gz` desktop release archive size accepted (512 MiB).
pub const DESKTOP_TARBALL_BYTES_MAX: u64 = 512 * 1024 * 1024;

const DESKTOP_SUMS_FILENAME: &str = "xtoolbox-app-SHA256SUMS";
const DESKTOP_SUMS_SIG_FILENAME: &str = "xtoolbox-app-SHA256SUMS.minisig";
const DESKTOP_TRUSTED_COMMENT_PREFIX: &str = "xtoolbox-app:";
const DESKTOP_DIR_ENTRIES_MAX: usize = 256;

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

fn desktop_target_from_archive_filename(name: &str) -> Option<&'static str> {
    let middle = name
        .strip_prefix("xtoolbox-app-")?
        .strip_suffix(".tar.gz")?;
    RELEASE_TARGETS
        .iter()
        .copied()
        .find(|target| *target == middle)
}

fn is_forbidden_apple_artifact(name: &str) -> bool {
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

/// Aggregates `xtoolbox-app-<os>-<arch>.tar.gz` archives from `options.artifacts_dir`,
/// writes `xtoolbox-app-SHA256SUMS` + version-bound `xtoolbox-app-SHA256SUMS.minisig`
/// into `options.out_dir`, and self-verifies the output directory.
///
/// # Errors
///
/// Returns [`ReleaseError`] on invalid `SemVer`, unsafe symlinks, Apple `.xip`/`.dmg`
/// artifacts, unexpected files, missing targets, 0-byte or oversized archives, key
/// loading or signing errors, or self-verification failures.
pub fn run_sign_desktop(options: &SignDesktopOptions) -> Result<SignDesktopReport, ReleaseError> {
    validate_desktop_version(&options.version)?;
    refuse_symlink_if_present(&options.artifacts_dir, "desktop artifacts directory")?;
    refuse_symlink_if_present(&options.out_dir, "desktop output directory")?;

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

    let (sha256sums_path, sha256sums_signature_path) = write_desktop_bundle(
        &options.out_dir,
        &discovered,
        sums_text.as_bytes(),
        &signature_text,
    )?;

    let verified = run_verify_desktop(&VerifyDesktopOptions {
        dir: options.out_dir.clone(),
        expected_version: options.version.clone(),
        pubkey: verify_key,
        require_all_targets: options.require_all_targets,
    })?;

    Ok(SignDesktopReport {
        out_dir: options.out_dir.clone(),
        version: verified.version,
        targets: verified.verified_targets,
        sha256sums_path,
        sha256sums_signature_path,
        public_key_base64,
        ok: verified.ok,
    })
}

/// Verifies a desktop release directory containing `xtoolbox-app-<os>-<arch>.tar.gz`
/// archives, `xtoolbox-app-SHA256SUMS`, and version-bound `xtoolbox-app-SHA256SUMS.minisig`.
///
/// # Errors
///
/// Returns [`ReleaseError`] on invalid expected `SemVer`, symlinks, unexpected files,
/// invalid or version-mismatched signatures, malformed checksums, missing targets,
/// or archive digest mismatches.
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
) -> Result<BTreeMap<String, (&'static str, PathBuf)>, ReleaseError> {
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
        let target = desktop_target_from_archive_filename(&name).ok_or_else(|| {
            ReleaseError::SpecInvalid(format!(
                "unexpected file '{name}' in desktop artifacts dir '{}'",
                dir.display()
            ))
        })?;
        found.insert(name, (target, path));
    }
    if found.is_empty() {
        return Err(ReleaseError::SpecInvalid(format!(
            "no xtoolbox-app-<os>-<arch>.tar.gz archives found in '{}'",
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
    discovered: &BTreeMap<String, (&'static str, PathBuf)>,
) -> Result<String, ReleaseError> {
    let mut sums_text = String::new();
    for (filename, (_target, path)) in discovered {
        let (sha256, bytes) = hash_file_streaming(path, DESKTOP_TARBALL_BYTES_MAX)?;
        if bytes == 0 {
            return Err(ReleaseError::ArchiveInvalid {
                path: path.clone(),
                message: String::from("desktop tarball is empty"),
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

fn write_desktop_bundle(
    out_dir: &Path,
    discovered: &BTreeMap<String, (&'static str, PathBuf)>,
    sums_bytes: &[u8],
    signature_text: &str,
) -> Result<(PathBuf, PathBuf), ReleaseError> {
    ensure_dir(out_dir)?;
    let sums_path = out_dir.join(DESKTOP_SUMS_FILENAME);
    let sig_path = out_dir.join(DESKTOP_SUMS_SIG_FILENAME);
    refuse_symlink_if_present(&sums_path, DESKTOP_SUMS_FILENAME)?;
    refuse_symlink_if_present(&sig_path, DESKTOP_SUMS_SIG_FILENAME)?;

    for (filename, (_target, src_path)) in discovered {
        copy_artifact_if_needed(src_path, &out_dir.join(filename), DESKTOP_TARBALL_BYTES_MAX)?;
    }
    write_atomic(&sums_path, sums_bytes)?;
    write_atomic(&sig_path, signature_text.as_bytes())?;
    Ok((sums_path, sig_path))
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
    let mut verified_targets = Vec::new();
    for (filename, expected_sha) in sums {
        let target = desktop_target_from_archive_filename(filename).ok_or_else(|| {
            ReleaseError::VerificationFailed(format!("invalid desktop archive name '{filename}'"))
        })?;
        let tarball_path = dir.join(filename);
        refuse_symlink_if_present(&tarball_path, filename)?;
        let (actual_sha, actual_bytes) =
            hash_file_streaming(&tarball_path, DESKTOP_TARBALL_BYTES_MAX)?;
        if actual_bytes == 0 {
            return Err(ReleaseError::ArchiveInvalid {
                path: tarball_path,
                message: String::from("desktop tarball is empty"),
            });
        }
        if actual_sha != *expected_sha {
            return Err(ReleaseError::VerificationFailed(format!(
                "{DESKTOP_SUMS_FILENAME} mismatch for '{filename}': expected {expected_sha}, got {actual_sha}"
            )));
        }
        verified_targets.push(target.to_owned());
    }
    verified_targets.sort();
    Ok(verified_targets)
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
}
