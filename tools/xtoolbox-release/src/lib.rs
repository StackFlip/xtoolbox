#![forbid(unsafe_code)]

//! Release packaging, minisign key generation, signed manifest construction, and
//! release-directory verification for `xtoolbox` (ADR-001 & ADR-002).
//!
//! Enforces the Hard Boundary with `xsim-linux` (ADR-001) and the zero-Apple-hosting
//! invariant (ADR-002): `xsim` stays strictly `"status": "preview"`, and release
//! specs/manifests reject `.xip` or `.dmg` URLs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};
use minisign::{KeyPair, PublicKey, SecretKey, SecretKeyBox};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::{Archive, Builder, EntryType, Header};
use xtoolbox_core::archive::extract_tar_gz_safe;
use xtoolbox_core::atomic::{ensure_dir, read_bounded, write_atomic};
use xtoolbox_core::manifest::{
    AssetSpec, Channel, CompatRule, ComponentStatus, MANIFEST_BYTES_MAX, MANIFEST_SCHEMA_VERSION,
    MINISIG_BYTES_MAX, ManifestComponents, SignedManifest, ToolboxReleaseEntry,
    is_allowed_download_url, is_valid_sha256_hex, verify_and_parse_manifest,
};
use xtoolbox_core::{CoreError, unix_timestamp_secs, validate_version_str};
use zeroize::Zeroizing;

/// Maximum input `xtoolbox` binary size accepted for tarball packaging (256 MiB).
///
/// Matches `install.sh`'s `ARCHIVE_MAX_BYTES` cap; static musl binaries stay far smaller.
pub const RELEASE_BIN_BYTES_MAX: u64 = 256 * 1024 * 1024;

/// Maximum compressed `.tar.gz` release archive size accepted (256 MiB).
pub const RELEASE_TARBALL_BYTES_MAX: u64 = 256 * 1024 * 1024;

/// Maximum release spec JSON file size accepted (1 MiB).
pub const RELEASE_SPEC_BYTES_MAX: u64 = 1_048_576;

/// Maximum minisign secret key file size accepted (4 KiB).
pub const SECRET_KEY_BYTES_MAX: u64 = 4_096;

/// Maximum `SHA256SUMS` file size accepted (64 KiB, matching `install.sh`).
pub const SHA256SUMS_BYTES_MAX: u64 = 65_536;

/// Maximum `<channel>/latest` pointer file size accepted (1 KiB, matching `install.sh`).
pub const LATEST_FILE_BYTES_MAX: u64 = 1_024;

/// Fixed streaming I/O buffer size (64 KiB) for hashing and copying archives.
pub const IO_BUFFER_BYTES: usize = 65_536;

/// Canonical relative entry path inside every `xtoolbox` release tarball.
pub const RELEASE_ARCHIVE_ENTRY_PATH: &str = "bin/xtoolbox";

/// Supported `xtoolbox` release platform targets.
pub const RELEASE_TARGETS: [&str; 4] = [
    "linux-x86_64",
    "linux-aarch64",
    "macos-x86_64",
    "macos-aarch64",
];

static TEMP_DIR_NONCE: AtomicU64 = AtomicU64::new(0);

/// Errors returned by `xtoolbox-release` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseError {
    /// Filesystem or OS I/O error.
    Io {
        /// Short operation label.
        operation: &'static str,
        /// Path associated with the failure.
        path: PathBuf,
        /// OS error description.
        message: String,
    },
    /// Error propagated from `xtoolbox-core`.
    Core(CoreError),
    /// Invalid CLI flag or caller option.
    InvalidArgument(String),
    /// Unsafe filesystem state (symlink refusal or existing file without `--force`).
    PathUnsafe {
        /// Offending filesystem path.
        path: PathBuf,
        /// Explanation of why the path was refused.
        reason: String,
    },
    /// Minisign key generation, loading, or signing error (never contains secret bytes).
    Crypto(String),
    /// Release spec JSON parse or semantic validation error.
    SpecInvalid(String),
    /// Release tarball validation failure.
    ArchiveInvalid {
        /// Archive path.
        path: PathBuf,
        /// Explanation of why the archive was rejected.
        message: String,
    },
    /// Release directory verification failure.
    VerificationFailed(String),
}

impl ReleaseError {
    fn io(operation: &'static str, path: impl Into<PathBuf>, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.into(),
            message: err.to_string(),
        }
    }
}

impl From<CoreError> for ReleaseError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "{operation} '{}': {message}", path.display()),
            Self::Core(err) => write!(f, "{err}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::PathUnsafe { path, reason } => {
                write!(f, "unsafe path '{}': {reason}", path.display())
            }
            Self::Crypto(msg) => write!(f, "minisign error: {msg}"),
            Self::SpecInvalid(msg) => write!(f, "invalid release spec: {msg}"),
            Self::ArchiveInvalid { path, message } => {
                write!(f, "invalid archive '{}': {message}", path.display())
            }
            Self::VerificationFailed(msg) => write!(f, "release verification failed: {msg}"),
        }
    }
}

impl std::error::Error for ReleaseError {}

/// Options for [`run_keygen`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenOptions {
    /// Destination directory where `release.key`, `release.pub`, and `release.pubkey.txt` are written.
    pub out_dir: PathBuf,
    /// Overwrite existing regular key files when `true`; symlinks are always refused.
    pub force: bool,
}

/// Public-only output metadata returned by [`run_keygen`].
///
/// Secret key material is never stored in or serialized by this report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeygenReport {
    /// Path to the mode-`0o600` unencrypted CI secret key file.
    pub secret_key_path: PathBuf,
    /// Path to the minisign `.pub` key file.
    pub public_key_path: PathBuf,
    /// Path to the raw single-line base64 public key file (`PRODUCTION_MINISIGN_PUBKEY` format).
    pub pubkey_txt_path: PathBuf,
    /// Base64 minisign public key string.
    pub public_key_base64: String,
    /// Uppercase 16-character hex minisign key identifier.
    pub key_id_hex: String,
}

/// Options for [`run_package_tarball`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageTarballOptions {
    /// Path to the compiled `xtoolbox` executable.
    pub bin_path: PathBuf,
    /// Destination `.tar.gz` archive path.
    pub out_path: PathBuf,
}

/// Output metadata returned by [`run_package_tarball`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageTarballReport {
    /// Source binary path.
    pub bin_path: PathBuf,
    /// Destination tarball path.
    pub out_path: PathBuf,
    /// Entry path written inside the tarball (`bin/xtoolbox`).
    pub entry_path: String,
    /// Lowercase hex SHA-256 digest of the compressed `.tar.gz` file.
    pub sha256: String,
    /// Exact compressed byte size of the `.tar.gz` file.
    pub bytes: u64,
    /// Exact uncompressed byte size of the packaged binary.
    pub binary_bytes: u64,
}

/// Source for the unencrypted CI minisign secret key used by [`run_build_manifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretKeySource {
    /// Path to a `release.key` file on disk.
    File(PathBuf),
    /// Environment variable name holding the minisign secret key box or base64 payload.
    EnvVar(String),
}

/// Input release specification JSON schema consumed by [`run_build_manifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseSpec {
    /// Published `xtoolbox` `SemVer` version string.
    pub version: String,
    /// Minimum running `xtoolbox` `SemVer` version capable of applying this manifest.
    pub min_version_to_apply: String,
    /// Optional RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`); defaults to current UTC time.
    #[serde(default)]
    pub published_at: Option<String>,
    /// Base URL where release artifacts are hosted (HTTPS unless loopback HTTP is allowed).
    pub release_base_url: String,
    /// Optional list of required `xtoolbox` platform targets when scanning `--artifacts-dir`.
    #[serde(default)]
    pub xtoolbox_targets: Vec<String>,
    /// Optional explicit `xtoolbox` asset map (overridden/extended by `--artifacts-dir` tarballs).
    #[serde(default)]
    pub xtoolbox_assets: BTreeMap<String, AssetSpec>,
    /// Pinned managed components (`xtool`, `swift`, and optional `"status": "preview"` `xsim`).
    #[serde(default)]
    pub components: ManifestComponents,
    /// Compatibility matrix rules (`xtool` / `swift` `VersionReq` pairs).
    #[serde(default)]
    pub compat: Vec<CompatRule>,
}

/// Options for [`run_build_manifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildManifestOptions {
    /// Path to the input release spec JSON file.
    pub spec_path: PathBuf,
    /// Target release channel (`stable` or `nightly`).
    pub channel: Channel,
    /// Destination directory where manifest, signature, `latest`, and `SHA256SUMS` are written.
    pub out_dir: PathBuf,
    /// Optional directory containing `xtoolbox-<os>-<arch>.tar.gz` archives to hash and pin.
    pub artifacts_dir: Option<PathBuf>,
    /// Source of the unencrypted minisign secret key.
    pub secret_key: SecretKeySource,
    /// Permit `http://127.0.0.1:*` / `localhost` URLs for offline local release tests.
    pub allow_loopback_http: bool,
}

/// Output metadata returned by [`run_build_manifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildManifestReport {
    /// Release channel.
    pub channel: Channel,
    /// Published `xtoolbox` version.
    pub version: String,
    /// RFC 3339 UTC publication timestamp embedded in `manifest.json`.
    pub published_at: String,
    /// Written `manifest.json` path.
    pub manifest_path: PathBuf,
    /// Written `manifest.json.minisig` path.
    pub signature_path: PathBuf,
    /// Written `<channel>/latest` path.
    pub latest_path: PathBuf,
    /// Written `SHA256SUMS` path when `--artifacts-dir` was supplied.
    pub sha256sums_path: Option<PathBuf>,
    /// Base64 minisign public key derived from the signing key.
    pub public_key_base64: String,
    /// Sorted `xtoolbox` platform targets included in the manifest.
    pub xtoolbox_targets: Vec<String>,
}

/// Options for [`run_verify_release`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReleaseOptions {
    /// Release directory containing `manifest.json`, `manifest.json.minisig`, `SHA256SUMS`,
    /// `<channel>/latest`, and release tarballs.
    pub dir: PathBuf,
    /// Expected release channel (`stable` or `nightly`).
    pub channel: Channel,
    /// Base64 (or `PublicKeyBox`) minisign public key to verify against.
    pub pubkey: String,
    /// Permit loopback HTTP URLs during offline tests.
    pub allow_loopback_http: bool,
}

/// Output metadata returned by [`run_verify_release`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReleaseReport {
    /// Verified release directory.
    pub dir: PathBuf,
    /// Verified channel.
    pub channel: Channel,
    /// Verified `xtoolbox` version.
    pub version: String,
    /// Publication timestamp from the signed manifest.
    pub published_at: String,
    /// Sorted target keys verified across `manifest.json`, `SHA256SUMS`, and tarballs.
    pub verified_targets: Vec<String>,
    /// Number of verified `SHA256SUMS` entries.
    pub sha256sums_entries: usize,
    /// Always `true` when verification succeeds.
    pub ok: bool,
}

struct RedactedSecretKey(SecretKey);

impl fmt::Debug for RedactedSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedSecretKey(<redacted>)")
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create_in(parent: &Path, prefix: &str) -> Result<Self, ReleaseError> {
        ensure_dir(parent)?;
        let pid = std::process::id();
        let nonce = TEMP_DIR_NONCE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".{prefix}-{pid}-{nonce}"));
        fs::create_dir(&path).map_err(|err| ReleaseError::io("create temp dir", &path, &err))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Generates an unencrypted CI minisign Ed25519 keypair under `options.out_dir`.
///
/// Writes `release.key` (mode `0o600` on Unix), `release.pub`, and `release.pubkey.txt`,
/// refusing symlinks and refusing overwrite unless `options.force` is `true`.
///
/// # Errors
///
/// Returns [`ReleaseError`] on unsafe paths, overwrite refusal, key generation failure,
/// or filesystem errors.
///
/// # Panics
///
/// Panics only if an internal postcondition on the freshly written keypair fails.
pub fn run_keygen(options: &KeygenOptions) -> Result<KeygenReport, ReleaseError> {
    refuse_symlink_if_present(&options.out_dir, "output directory")?;
    ensure_dir(&options.out_dir)?;

    let secret_key_path = options.out_dir.join("release.key");
    let public_key_path = options.out_dir.join("release.pub");
    let pubkey_txt_path = options.out_dir.join("release.pubkey.txt");

    for path in [&secret_key_path, &public_key_path, &pubkey_txt_path] {
        check_writable_target(path, options.force)?;
    }

    let keypair = KeyPair::generate_unencrypted_keypair()
        .map_err(|err| ReleaseError::Crypto(format!("keypair generation failed: {err}")))?;
    let public_key_base64 = keypair.pk.to_base64();
    let key_id_hex = format_key_id_hex(keypair.pk.keynum())?;
    let pk_box = keypair
        .pk
        .to_box()
        .map_err(|err| ReleaseError::Crypto(format!("encode public key box: {err}")))?
        .into_string();
    let sk_box = Zeroizing::new(
        keypair
            .sk
            .to_box(Some("xtoolbox release secret key (unencrypted CI key)"))
            .map_err(|err| ReleaseError::Crypto(format!("encode secret key box: {err}")))?
            .into_string(),
    );

    write_file_guarded(&secret_key_path, sk_box.as_bytes(), options.force, true)?;
    drop(sk_box);
    write_file_guarded(&public_key_path, pk_box.as_bytes(), options.force, false)?;
    let pubkey_txt = format!("{public_key_base64}\n");
    write_file_guarded(
        &pubkey_txt_path,
        pubkey_txt.as_bytes(),
        options.force,
        false,
    )?;

    verify_generated_keypair(&secret_key_path, &public_key_base64)?;
    Ok(KeygenReport {
        secret_key_path,
        public_key_path,
        pubkey_txt_path,
        public_key_base64,
        key_id_hex,
    })
}

/// Packages a single `xtoolbox` binary into a deterministic `.tar.gz` containing only
/// `bin/xtoolbox` (mode `0o755`, mtime `0`, uid `0`, gid `0`) and verifies extraction.
///
/// # Errors
///
/// Returns [`ReleaseError`] if `bin_path` is a symlink, empty, or exceeds
/// [`RELEASE_BIN_BYTES_MAX`], if `out_path` is a symlink, or if packaging/verification fails.
///
/// # Panics
///
/// Panics only if an internal postcondition on the packaged archive fails.
pub fn run_package_tarball(
    options: &PackageTarballOptions,
) -> Result<PackageTarballReport, ReleaseError> {
    let bin_meta = fs::symlink_metadata(&options.bin_path)
        .map_err(|err| ReleaseError::io("stat binary", &options.bin_path, &err))?;
    if bin_meta.file_type().is_symlink() {
        return Err(ReleaseError::PathUnsafe {
            path: options.bin_path.clone(),
            reason: String::from("binary input must not be a symlink"),
        });
    }
    if !bin_meta.file_type().is_file() {
        return Err(ReleaseError::PathUnsafe {
            path: options.bin_path.clone(),
            reason: String::from("binary input must be a regular file"),
        });
    }
    let binary_bytes = bin_meta.len();
    if binary_bytes == 0 || binary_bytes > RELEASE_BIN_BYTES_MAX {
        return Err(ReleaseError::ArchiveInvalid {
            path: options.bin_path.clone(),
            message: format!(
                "binary size ({binary_bytes} bytes) must be in 1..={RELEASE_BIN_BYTES_MAX}"
            ),
        });
    }

    refuse_symlink_if_present(&options.out_path, "output tarball")?;
    let parent = parent_dir(&options.out_path)?;
    ensure_dir(parent)?;

    let temp_path = sibling_temp_path(parent, &options.out_path, "tar.tmp");
    let build_result = write_deterministic_tar_gz(&options.bin_path, binary_bytes, &temp_path);
    if let Err(err) = build_result {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    let verify_result = verify_packaged_tarball(&temp_path, parent, Some(binary_bytes));
    let (sha256, bytes) = match verify_result {
        Ok(stats) => stats,
        Err(err) => {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }
    };

    if let Err(err) = fs::rename(&temp_path, &options.out_path) {
        let _ = fs::remove_file(&temp_path);
        return Err(ReleaseError::io(
            "atomic rename tarball",
            &options.out_path,
            &err,
        ));
    }
    sync_dir(parent);
    assert!(is_valid_sha256_hex(&sha256));
    assert!(bytes > 0);
    Ok(PackageTarballReport {
        bin_path: options.bin_path.clone(),
        out_path: options.out_path.clone(),
        entry_path: String::from(RELEASE_ARCHIVE_ENTRY_PATH),
        sha256,
        bytes,
        binary_bytes,
    })
}

/// Builds, signs, self-verifies, and atomically writes `manifest.json`,
/// `manifest.json.minisig`, `<channel>/latest`, and (when `--artifacts-dir` is given)
/// `SHA256SUMS` plus verified release tarballs.
///
/// # Errors
///
/// Returns [`ReleaseError`] on invalid spec JSON, forbidden URLs or Apple artifacts,
/// non-preview `xsim`, missing target archives, secret-key loading/signing errors, or
/// signature verification failure.
///
/// # Panics
///
/// Panics only if an internal postcondition on the signed manifest fails.
pub fn run_build_manifest(
    options: &BuildManifestOptions,
) -> Result<BuildManifestReport, ReleaseError> {
    refuse_symlink_if_present(&options.spec_path, "release spec")?;
    refuse_symlink_if_present(&options.out_dir, "output directory")?;
    let spec_bytes = read_bounded(&options.spec_path, RELEASE_SPEC_BYTES_MAX)?;
    let spec: ReleaseSpec = serde_json::from_slice(&spec_bytes)
        .map_err(|err| ReleaseError::SpecInvalid(format!("JSON parse error: {err}")))?;
    validate_release_spec(&spec, options.allow_loopback_http)?;

    let published_at = resolve_published_at(spec.published_at.as_deref())?;
    let (xtoolbox_assets, discovered_tarballs) =
        collect_xtoolbox_assets(&spec, options.artifacts_dir.as_deref(), &options.out_dir)?;

    let manifest = SignedManifest {
        schema: MANIFEST_SCHEMA_VERSION,
        channel: options.channel,
        published_at: published_at.clone(),
        xtoolbox: ToolboxReleaseEntry {
            version: spec.version.clone(),
            min_version_to_apply: spec.min_version_to_apply.clone(),
            assets: xtoolbox_assets,
        },
        components: spec.components,
        compat: spec.compat,
    };
    enforce_manifest_policy(&manifest)?;

    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| ReleaseError::SpecInvalid(format!("encode manifest JSON: {err}")))?;
    manifest_bytes.push(b'\n');

    let secret_key = load_unencrypted_secret_key(&options.secret_key)?;
    let (signature_text, public_key_base64) = sign_and_verify_manifest(
        &secret_key,
        &manifest_bytes,
        options.channel,
        &manifest.xtoolbox.version,
        options.allow_loopback_http,
    )?;

    write_release_outputs(
        options,
        &manifest,
        &manifest_bytes,
        &signature_text,
        &discovered_tarballs,
        public_key_base64,
    )
}

/// Verifies a complete release directory against `options.pubkey` and `options.channel`.
///
/// Checks minisign signature, schema v1 validity, ADR-001/ADR-002 policy, `<channel>/latest`,
/// `SHA256SUMS`, tarball archive safety, and exact SHA-256 + byte-size agreement across all
/// release tarballs and `manifest.json`.
///
/// # Errors
///
/// Returns [`ReleaseError`] on any signature, schema, checksum, byte-size, archive-safety,
/// missing-file, or unexpected-file mismatch.
///
/// # Panics
///
/// Panics only if an internal postcondition on the verified target list fails.
pub fn run_verify_release(
    options: &VerifyReleaseOptions,
) -> Result<VerifyReleaseReport, ReleaseError> {
    refuse_symlink_if_present(&options.dir, "release directory")?;
    let manifest_path = options.dir.join("manifest.json");
    let sig_path = options.dir.join("manifest.json.minisig");
    refuse_symlink_if_present(&manifest_path, "manifest.json")?;
    refuse_symlink_if_present(&sig_path, "manifest.json.minisig")?;

    let manifest_bytes = read_bounded(&manifest_path, MANIFEST_BYTES_MAX)?;
    let sig_bytes = read_bounded(&sig_path, MINISIG_BYTES_MAX)?;
    let sig_text = String::from_utf8(sig_bytes).map_err(|err| {
        ReleaseError::VerificationFailed(format!("manifest.json.minisig is not UTF-8: {err}"))
    })?;
    let manifest = verify_and_parse_manifest(
        &manifest_bytes,
        &sig_text,
        &options.pubkey,
        options.allow_loopback_http,
    )?;
    if manifest.channel != options.channel {
        return Err(ReleaseError::VerificationFailed(format!(
            "manifest channel '{}' does not match expected '{}'",
            manifest.channel.as_str(),
            options.channel.as_str()
        )));
    }
    enforce_manifest_policy(&manifest)?;

    verify_latest_pointer(&options.dir, options.channel, &manifest.xtoolbox.version)?;
    let sums = read_and_parse_sha256sums(&options.dir.join("SHA256SUMS"))?;
    let verified_targets = verify_tarballs_against_manifest(&options.dir, &manifest, &sums)?;
    assert_eq!(verified_targets.len(), sums.len());

    Ok(VerifyReleaseReport {
        dir: options.dir.clone(),
        channel: manifest.channel,
        version: manifest.xtoolbox.version,
        published_at: manifest.published_at,
        verified_targets,
        sha256sums_entries: sums.len(),
        ok: true,
    })
}

/// Formats a UNIX epoch timestamp in seconds as an RFC 3339 UTC string (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// # Panics
///
/// Panics only if an internal formatting length invariant is violated.
#[must_use]
pub fn format_rfc3339_utc(unix_secs: u64) -> String {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm for the proleptic Gregorian calendar.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year_base = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year_base + 1 } else { year_base };

    let formatted = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
    assert_eq!(formatted.len(), 20);
    formatted
}

/// Returns `true` if `raw` is a valid `YYYY-MM-DDTHH:MM:SSZ` UTC timestamp.
#[must_use]
pub fn is_valid_rfc3339_utc(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 20 {
        return false;
    }
    let sep_ok = bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && bytes.get(10) == Some(&b'T')
        && bytes.get(13) == Some(&b':')
        && bytes.get(16) == Some(&b':')
        && bytes.get(19) == Some(&b'Z');
    if !sep_ok {
        return false;
    }
    let parse_two = |start: usize| -> Option<u32> {
        let slice = raw.get(start..start + 2)?;
        if !slice.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        slice.parse::<u32>().ok()
    };
    let year_ok = raw
        .get(0..4)
        .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()));
    let (Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_two(5),
        parse_two(8),
        parse_two(11),
        parse_two(14),
        parse_two(17),
    ) else {
        return false;
    };
    year_ok
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 60
}

/// Computes the streaming lowercase hex SHA-256 digest and exact byte length of a file.
///
/// # Errors
///
/// Returns [`ReleaseError::Io`] or [`ReleaseError::ArchiveInvalid`] if reading fails or
/// exceeds `max_bytes`.
pub fn hash_file_streaming(path: &Path, max_bytes: u64) -> Result<(String, u64), ReleaseError> {
    let mut file = File::open(path).map_err(|err| ReleaseError::io("open file", path, &err))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; IO_BUFFER_BYTES];
    let mut total_bytes: u64 = 0;

    loop {
        let read_count = file
            .read(&mut buffer)
            .map_err(|err| ReleaseError::io("read file", path, &err))?;
        if read_count == 0 {
            break;
        }
        total_bytes = total_bytes.checked_add(read_count as u64).ok_or_else(|| {
            ReleaseError::ArchiveInvalid {
                path: path.to_path_buf(),
                message: String::from("file byte count overflow"),
            }
        })?;
        if total_bytes > max_bytes {
            return Err(ReleaseError::ArchiveInvalid {
                path: path.to_path_buf(),
                message: format!("file exceeds maximum allowed size of {max_bytes} bytes"),
            });
        }
        let chunk = buffer.get(..read_count).unwrap_or(&[]);
        hasher.update(chunk);
    }

    let mut hex = String::with_capacity(64);
    for byte in hasher.finalize() {
        let _ = write!(hex, "{byte:02x}");
    }
    Ok((hex, total_bytes))
}

fn format_key_id_hex(keynum: &[u8]) -> Result<String, ReleaseError> {
    let bytes: [u8; 8] = keynum
        .try_into()
        .map_err(|_| ReleaseError::Crypto(String::from("unexpected minisign keynum length")))?;
    let id = u64::from_le_bytes(bytes);
    Ok(format!("{id:016X}"))
}

fn verify_generated_keypair(
    secret_key_path: &Path,
    expected_pubkey_b64: &str,
) -> Result<(), ReleaseError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = fs::symlink_metadata(secret_key_path)
            .map_err(|err| ReleaseError::io("stat secret key", secret_key_path, &err))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let reloaded =
        load_unencrypted_secret_key(&SecretKeySource::File(secret_key_path.to_path_buf()))?;
    let derived_pk = PublicKey::from_secret_key(&reloaded.0)
        .map_err(|err| ReleaseError::Crypto(format!("derive public key: {err}")))?;
    assert_eq!(derived_pk.to_base64(), expected_pubkey_b64);
    Ok(())
}

fn check_writable_target(path: &Path, force: bool) -> Result<(), ReleaseError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ReleaseError::PathUnsafe {
                    path: path.to_path_buf(),
                    reason: String::from("refusing to write through symlink"),
                });
            }
            if !force {
                return Err(ReleaseError::PathUnsafe {
                    path: path.to_path_buf(),
                    reason: String::from("file already exists (pass --force to overwrite)"),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ReleaseError::io("stat target", path, &err)),
    }
}

fn refuse_symlink_if_present(path: &Path, label: &str) -> Result<(), ReleaseError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ReleaseError::PathUnsafe {
            path: path.to_path_buf(),
            reason: format!("refusing symlink at {label}"),
        }),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ReleaseError::io("stat path", path, &err)),
    }
}

fn write_file_guarded(
    path: &Path,
    contents: &[u8],
    force: bool,
    secret_mode: bool,
) -> Result<(), ReleaseError> {
    check_writable_target(path, force)?;
    let parent = parent_dir(path)?;
    ensure_dir(parent)?;

    let temp_path = sibling_temp_path(parent, path, "tmp");
    let mut file = open_new_temp_file(&temp_path, secret_mode)?;
    if let Err(err) = file.write_all(contents).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(ReleaseError::io("write temp file", &temp_path, &err));
    }
    drop(file);
    set_file_mode(&temp_path, secret_mode)?;

    let commit_res = if force {
        refuse_symlink_if_present(path, "target file")?;
        fs::rename(&temp_path, path)
    } else {
        fs::hard_link(&temp_path, path).map(|()| {
            let _ = fs::remove_file(&temp_path);
        })
    };
    if let Err(err) = commit_res {
        let _ = fs::remove_file(&temp_path);
        return Err(ReleaseError::io("commit file", path, &err));
    }
    sync_dir(parent);
    Ok(())
}

#[cfg(unix)]
fn open_new_temp_file(path: &Path, secret_mode: bool) -> Result<File, ReleaseError> {
    use std::os::unix::fs::OpenOptionsExt;

    let mode = if secret_mode { 0o600 } else { 0o644 };
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|err| ReleaseError::io("create temp file", path, &err))
}

#[cfg(not(unix))]
fn open_new_temp_file(path: &Path, _secret_mode: bool) -> Result<File, ReleaseError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| ReleaseError::io("create temp file", path, &err))
}

#[cfg(unix)]
fn set_file_mode(path: &Path, secret_mode: bool) -> Result<(), ReleaseError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = if secret_mode { 0o600 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|err| ReleaseError::io("set permissions", path, &err))
}

#[cfg(not(unix))]
fn set_file_mode(_path: &Path, _secret_mode: bool) -> Result<(), ReleaseError> {
    Ok(())
}

fn write_deterministic_tar_gz(
    bin_path: &Path,
    binary_bytes: u64,
    out_temp_path: &Path,
) -> Result<(), ReleaseError> {
    let src =
        File::open(bin_path).map_err(|err| ReleaseError::io("open binary", bin_path, &err))?;
    let mut limited_src = src.take(binary_bytes);

    let out_file = open_new_temp_file(out_temp_path, false)?;
    let gz = GzBuilder::new()
        .mtime(0)
        .operating_system(3)
        .write(out_file, Compression::default());
    let mut builder = Builder::new(gz);

    let mut header = Header::new_ustar();
    header.set_entry_type(EntryType::Regular);
    header.set_size(binary_bytes);
    header.set_mode(0o755);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_cksum();

    builder
        .append_data(&mut header, RELEASE_ARCHIVE_ENTRY_PATH, &mut limited_src)
        .map_err(|err| ReleaseError::io("append tar entry", out_temp_path, &err))?;
    if limited_src.limit() != 0 {
        return Err(ReleaseError::ArchiveInvalid {
            path: bin_path.to_path_buf(),
            message: String::from("input binary truncated while packaging"),
        });
    }
    builder
        .finish()
        .map_err(|err| ReleaseError::io("finish tar", out_temp_path, &err))?;
    let gz = builder
        .into_inner()
        .map_err(|err| ReleaseError::io("unwrap gzip encoder", out_temp_path, &err))?;
    let file = gz
        .finish()
        .map_err(|err| ReleaseError::io("finish gzip", out_temp_path, &err))?;
    file.sync_all()
        .map_err(|err| ReleaseError::io("sync tarball", out_temp_path, &err))?;
    Ok(())
}

fn verify_packaged_tarball(
    tarball_path: &Path,
    temp_parent: &Path,
    expected_binary_bytes: Option<u64>,
) -> Result<(String, u64), ReleaseError> {
    let (sha256, compressed_bytes) = hash_file_streaming(tarball_path, RELEASE_TARBALL_BYTES_MAX)?;
    if compressed_bytes == 0 {
        return Err(ReleaseError::ArchiveInvalid {
            path: tarball_path.to_path_buf(),
            message: String::from("tarball is empty"),
        });
    }

    inspect_single_binary_tarball(tarball_path)?;

    let verify_dir = TempDirGuard::create_in(temp_parent, "xtoolbox-verify")?;
    let summary = extract_tar_gz_safe(tarball_path, verify_dir.path())?;
    if summary.entry_count != 1 {
        return Err(ReleaseError::ArchiveInvalid {
            path: tarball_path.to_path_buf(),
            message: format!(
                "expected exactly 1 archive entry, found {}",
                summary.entry_count
            ),
        });
    }
    if let Some(expected_bin) = expected_binary_bytes
        && summary.total_bytes != expected_bin
    {
        return Err(ReleaseError::ArchiveInvalid {
            path: tarball_path.to_path_buf(),
            message: format!(
                "extracted binary size {} does not match input {expected_bin}",
                summary.total_bytes
            ),
        });
    }
    let extracted_bin = verify_dir.path().join(RELEASE_ARCHIVE_ENTRY_PATH);
    let meta = fs::symlink_metadata(&extracted_bin)
        .map_err(|err| ReleaseError::io("stat extracted binary", &extracted_bin, &err))?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(ReleaseError::ArchiveInvalid {
            path: tarball_path.to_path_buf(),
            message: String::from("extracted bin/xtoolbox is not a regular file"),
        });
    }
    Ok((sha256, compressed_bytes))
}

fn inspect_single_binary_tarball(tarball_path: &Path) -> Result<(), ReleaseError> {
    let file = File::open(tarball_path)
        .map_err(|err| ReleaseError::io("open tarball", tarball_path, &err))?;
    let mut archive = Archive::new(GzDecoder::new(file));
    let entries = archive
        .entries()
        .map_err(|err| ReleaseError::io("read tar entries", tarball_path, &err))?;

    let mut count: u32 = 0;
    for entry_result in entries {
        count = count.saturating_add(1);
        if count > 1 {
            return Err(ReleaseError::ArchiveInvalid {
                path: tarball_path.to_path_buf(),
                message: String::from("tarball must contain only bin/xtoolbox"),
            });
        }
        let entry =
            entry_result.map_err(|err| ReleaseError::io("read tar entry", tarball_path, &err))?;
        let raw_path = entry
            .path()
            .map_err(|err| ReleaseError::ArchiveInvalid {
                path: tarball_path.to_path_buf(),
                message: format!("invalid entry path: {err}"),
            })?
            .into_owned();
        if raw_path != Path::new(RELEASE_ARCHIVE_ENTRY_PATH) {
            return Err(ReleaseError::ArchiveInvalid {
                path: tarball_path.to_path_buf(),
                message: format!(
                    "unexpected archive entry '{}' (expected '{RELEASE_ARCHIVE_ENTRY_PATH}')",
                    raw_path.display()
                ),
            });
        }
        if entry.header().entry_type() != EntryType::Regular {
            return Err(ReleaseError::ArchiveInvalid {
                path: tarball_path.to_path_buf(),
                message: String::from("bin/xtoolbox entry must be a regular file"),
            });
        }
        let mode = entry.header().mode().unwrap_or(0);
        if (mode & 0o111) == 0 {
            return Err(ReleaseError::ArchiveInvalid {
                path: tarball_path.to_path_buf(),
                message: String::from("bin/xtoolbox entry must be executable"),
            });
        }
    }
    if count != 1 {
        return Err(ReleaseError::ArchiveInvalid {
            path: tarball_path.to_path_buf(),
            message: String::from("tarball contains no entries"),
        });
    }
    Ok(())
}

fn validate_release_spec(
    spec: &ReleaseSpec,
    allow_loopback_http: bool,
) -> Result<(), ReleaseError> {
    validate_version_str(&spec.version)?;
    validate_version_str(&spec.min_version_to_apply)?;
    if !is_allowed_download_url(&spec.release_base_url, allow_loopback_http) {
        return Err(ReleaseError::SpecInvalid(format!(
            "disallowed release_base_url '{}'",
            spec.release_base_url
        )));
    }
    for target in &spec.xtoolbox_targets {
        if !RELEASE_TARGETS.contains(&target.as_str()) {
            return Err(ReleaseError::SpecInvalid(format!(
                "unsupported xtoolbox target '{target}'"
            )));
        }
    }
    Ok(())
}

fn resolve_published_at(raw: Option<&str>) -> Result<String, ReleaseError> {
    match raw {
        Some(ts) if !ts.trim().is_empty() => {
            let trimmed = ts.trim();
            if !is_valid_rfc3339_utc(trimmed) {
                return Err(ReleaseError::SpecInvalid(format!(
                    "published_at '{trimmed}' must be RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ)"
                )));
            }
            Ok(trimmed.to_string())
        }
        _ => Ok(format_rfc3339_utc(unix_timestamp_secs())),
    }
}

struct DiscoveredTarball {
    filename: String,
    source_path: PathBuf,
    sha256: String,
}

fn collect_xtoolbox_assets(
    spec: &ReleaseSpec,
    artifacts_dir: Option<&Path>,
    out_dir: &Path,
) -> Result<(BTreeMap<String, AssetSpec>, Vec<DiscoveredTarball>), ReleaseError> {
    let mut assets = spec.xtoolbox_assets.clone();
    let mut discovered = Vec::new();
    let base_url = spec.release_base_url.trim_end_matches('/');

    if let Some(dir) = artifacts_dir {
        refuse_symlink_if_present(dir, "artifacts directory")?;
        ensure_dir(out_dir)?;
        for target in RELEASE_TARGETS {
            let filename = format!("xtoolbox-{target}.tar.gz");
            let candidate = dir.join(&filename);
            match fs::symlink_metadata(&candidate) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return Err(ReleaseError::PathUnsafe {
                            path: candidate,
                            reason: String::from("artifact tarball must be a regular non-symlink"),
                        });
                    }
                    let (sha256, bytes) = verify_packaged_tarball(&candidate, out_dir, None)?;
                    let url = format!("{base_url}/{}/{filename}", spec.version);
                    assets.insert(
                        target.to_string(),
                        AssetSpec {
                            url,
                            sha256: sha256.clone(),
                            bytes,
                            zsync: None,
                            sig: None,
                        },
                    );
                    discovered.push(DiscoveredTarball {
                        filename,
                        source_path: candidate,
                        sha256,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(ReleaseError::io("stat artifact", &candidate, &err)),
            }
        }
        if discovered.is_empty() {
            return Err(ReleaseError::SpecInvalid(format!(
                "no xtoolbox-<os>-<arch>.tar.gz archives found in '{}'",
                dir.display()
            )));
        }
    }

    for required in &spec.xtoolbox_targets {
        if !assets.contains_key(required) {
            return Err(ReleaseError::SpecInvalid(format!(
                "missing required xtoolbox target asset '{required}'"
            )));
        }
    }
    if assets.is_empty() {
        return Err(ReleaseError::SpecInvalid(String::from(
            "manifest must define at least one xtoolbox target asset",
        )));
    }
    Ok((assets, discovered))
}

fn enforce_manifest_policy(manifest: &SignedManifest) -> Result<(), ReleaseError> {
    if let Some(xsim) = &manifest.components.xsim
        && xsim.status != ComponentStatus::Preview
    {
        return Err(ReleaseError::SpecInvalid(String::from(
            "xsim component must remain status \"preview\" prior to Stage 3 (ADR-001)",
        )));
    }
    for (target, asset) in &manifest.xtoolbox.assets {
        reject_apple_artifact_url(target, &asset.url)?;
    }
    for entry in [
        manifest.components.xtool.as_ref(),
        manifest.components.swift.as_ref(),
        manifest.components.xsim.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        for (target, asset) in &entry.assets {
            reject_apple_artifact_url(target, &asset.url)?;
        }
    }
    Ok(())
}

fn reject_apple_artifact_url(target: &str, url: &str) -> Result<(), ReleaseError> {
    let without_query = url.split('?').next().unwrap_or(url);
    let path = Path::new(without_query);
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("xip") || ext.eq_ignore_ascii_case("dmg"))
    {
        return Err(ReleaseError::SpecInvalid(format!(
            "asset '{target}' must not reference Apple .xip or .dmg artifacts (ADR-002): '{url}'"
        )));
    }
    Ok(())
}

fn load_unencrypted_secret_key(
    source: &SecretKeySource,
) -> Result<RedactedSecretKey, ReleaseError> {
    let raw_text: Zeroizing<String> = match source {
        SecretKeySource::File(path) => {
            refuse_symlink_if_present(path, "secret key file")?;
            let bytes = Zeroizing::new(read_bounded(path, SECRET_KEY_BYTES_MAX)?);
            let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
                ReleaseError::Crypto(format!(
                    "secret key file '{}' is not valid UTF-8",
                    path.display()
                ))
            })?;
            Zeroizing::new(text)
        }
        SecretKeySource::EnvVar(name) => {
            if name.trim().is_empty() {
                return Err(ReleaseError::InvalidArgument(String::from(
                    "secret key environment variable name must not be empty",
                )));
            }
            let val = std::env::var(name).map_err(|_| {
                ReleaseError::Crypto(format!(
                    "secret key environment variable '{name}' is not set"
                ))
            })?;
            Zeroizing::new(val)
        }
    };
    parse_unencrypted_secret_key(&raw_text)
}

fn parse_unencrypted_secret_key(
    raw_text: &Zeroizing<String>,
) -> Result<RedactedSecretKey, ReleaseError> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return Err(ReleaseError::Crypto(String::from(
            "secret key input is empty",
        )));
    }
    let normalized = if trimmed.contains('\n') {
        Zeroizing::new(format!("{trimmed}\n"))
    } else {
        Zeroizing::new(format!("untrusted comment: xtoolbox ci key\n{trimmed}\n"))
    };
    let sk_box = SecretKeyBox::from_string(&normalized)
        .map_err(|err| ReleaseError::Crypto(format!("parse secret key box: {err}")))?;
    let sk = sk_box.into_unencrypted_secret_key().map_err(|_| {
        ReleaseError::Crypto(String::from(
            "failed to load unencrypted minisign secret key (encrypted or malformed key)",
        ))
    })?;
    if sk.is_encrypted() {
        return Err(ReleaseError::Crypto(String::from(
            "encrypted minisign keys are not supported in non-interactive CI mode",
        )));
    }
    Ok(RedactedSecretKey(sk))
}

fn sign_and_verify_manifest(
    secret_key: &RedactedSecretKey,
    manifest_bytes: &[u8],
    channel: Channel,
    version: &str,
    allow_loopback_http: bool,
) -> Result<(String, String), ReleaseError> {
    let pk = PublicKey::from_secret_key(&secret_key.0)
        .map_err(|err| ReleaseError::Crypto(format!("derive public key: {err}")))?;
    let pubkey_b64 = pk.to_base64();
    let trusted_comment = format!("xtoolbox:{}:{version}", channel.as_str());
    let sig_box = minisign::sign(
        Some(&pk),
        &secret_key.0,
        Cursor::new(manifest_bytes),
        Some(&trusted_comment),
        Some("xtoolbox release manifest signature"),
    )
    .map_err(|err| ReleaseError::Crypto(format!("sign manifest: {err}")))?;
    let sig_text = sig_box.to_string();

    // Dual-path verification before writing any output files.
    let parsed =
        verify_and_parse_manifest(manifest_bytes, &sig_text, &pubkey_b64, allow_loopback_http)?;
    assert_eq!(parsed.channel, channel);
    assert_eq!(parsed.xtoolbox.version, version);
    Ok((sig_text, pubkey_b64))
}

fn write_release_outputs(
    options: &BuildManifestOptions,
    manifest: &SignedManifest,
    manifest_bytes: &[u8],
    signature_text: &str,
    discovered: &[DiscoveredTarball],
    public_key_base64: String,
) -> Result<BuildManifestReport, ReleaseError> {
    ensure_dir(&options.out_dir)?;
    let manifest_path = options.out_dir.join("manifest.json");
    let signature_path = options.out_dir.join("manifest.json.minisig");
    let latest_path = options
        .out_dir
        .join(options.channel.as_str())
        .join("latest");
    refuse_symlink_if_present(&manifest_path, "manifest.json")?;
    refuse_symlink_if_present(&signature_path, "manifest.json.minisig")?;
    refuse_symlink_if_present(&latest_path, "latest pointer")?;

    let sha256sums_path = if discovered.is_empty() {
        None
    } else {
        let mut sums_text = String::new();
        for item in discovered {
            copy_artifact_if_needed(&item.source_path, &options.out_dir.join(&item.filename))?;
            let _ = writeln!(sums_text, "{}  {}", item.sha256, item.filename);
        }
        let sums_path = options.out_dir.join("SHA256SUMS");
        refuse_symlink_if_present(&sums_path, "SHA256SUMS")?;
        write_atomic(&sums_path, sums_text.as_bytes())?;
        Some(sums_path)
    };

    write_atomic(&manifest_path, manifest_bytes)?;
    write_atomic(&signature_path, signature_text.as_bytes())?;
    let latest_body = format!("{}\n", manifest.xtoolbox.version);
    write_atomic(&latest_path, latest_body.as_bytes())?;

    let xtoolbox_targets = manifest.xtoolbox.assets.keys().cloned().collect();
    Ok(BuildManifestReport {
        channel: manifest.channel,
        version: manifest.xtoolbox.version.clone(),
        published_at: manifest.published_at.clone(),
        manifest_path,
        signature_path,
        latest_path,
        sha256sums_path,
        public_key_base64,
        xtoolbox_targets,
    })
}

fn copy_artifact_if_needed(source: &Path, dest: &Path) -> Result<(), ReleaseError> {
    refuse_symlink_if_present(dest, "destination tarball")?;
    let src_canon =
        fs::canonicalize(source).map_err(|err| ReleaseError::io("canonicalize", source, &err))?;
    if dest.exists() {
        let dst_canon =
            fs::canonicalize(dest).map_err(|err| ReleaseError::io("canonicalize", dest, &err))?;
        if src_canon == dst_canon {
            return Ok(());
        }
    }
    let parent = parent_dir(dest)?;
    let temp_path = sibling_temp_path(parent, dest, "copy.tmp");
    let mut reader =
        File::open(source).map_err(|err| ReleaseError::io("open artifact", source, &err))?;
    let mut writer = open_new_temp_file(&temp_path, false)?;
    let mut buffer = vec![0u8; IO_BUFFER_BYTES];
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|err| ReleaseError::io("read artifact", source, &err))?;
        if count == 0 {
            break;
        }
        let slice = buffer.get(..count).unwrap_or(&[]);
        if let Err(err) = writer.write_all(slice) {
            drop(writer);
            let _ = fs::remove_file(&temp_path);
            return Err(ReleaseError::io("write artifact copy", &temp_path, &err));
        }
    }
    if let Err(err) = writer.sync_all() {
        drop(writer);
        let _ = fs::remove_file(&temp_path);
        return Err(ReleaseError::io("sync artifact copy", &temp_path, &err));
    }
    drop(writer);
    if let Err(err) = fs::rename(&temp_path, dest) {
        let _ = fs::remove_file(&temp_path);
        return Err(ReleaseError::io("rename artifact copy", dest, &err));
    }
    sync_dir(parent);
    Ok(())
}

fn verify_latest_pointer(
    release_dir: &Path,
    channel: Channel,
    expected_version: &str,
) -> Result<(), ReleaseError> {
    let latest_path = release_dir.join(channel.as_str()).join("latest");
    refuse_symlink_if_present(&latest_path, "latest pointer")?;
    let bytes = read_bounded(&latest_path, LATEST_FILE_BYTES_MAX)?;
    let text = String::from_utf8(bytes).map_err(|err| {
        ReleaseError::VerificationFailed(format!("latest pointer is not UTF-8: {err}"))
    })?;
    let actual = text.trim();
    if actual != expected_version {
        return Err(ReleaseError::VerificationFailed(format!(
            "{}/latest contains '{actual}', expected '{expected_version}'",
            channel.as_str()
        )));
    }
    Ok(())
}

fn read_and_parse_sha256sums(path: &Path) -> Result<BTreeMap<String, String>, ReleaseError> {
    refuse_symlink_if_present(path, "SHA256SUMS")?;
    let bytes = read_bounded(path, SHA256SUMS_BYTES_MAX)?;
    let text = String::from_utf8(bytes)
        .map_err(|err| ReleaseError::VerificationFailed(format!("SHA256SUMS not UTF-8: {err}")))?;

    let mut map = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((digest, filename)) = trimmed.split_once("  ") else {
            return Err(ReleaseError::VerificationFailed(format!(
                "malformed SHA256SUMS line {} (expected '<sha256>  <filename>')",
                idx + 1
            )));
        };
        if !is_valid_sha256_hex(digest) {
            return Err(ReleaseError::VerificationFailed(format!(
                "invalid SHA-256 digest on SHA256SUMS line {}",
                idx + 1
            )));
        }
        if target_from_archive_filename(filename).is_none() {
            return Err(ReleaseError::VerificationFailed(format!(
                "unexpected filename '{filename}' in SHA256SUMS"
            )));
        }
        if map
            .insert(filename.to_string(), digest.to_string())
            .is_some()
        {
            return Err(ReleaseError::VerificationFailed(format!(
                "duplicate SHA256SUMS entry for '{filename}'"
            )));
        }
    }
    if map.is_empty() {
        return Err(ReleaseError::VerificationFailed(String::from(
            "SHA256SUMS contains no entries",
        )));
    }
    Ok(map)
}

fn verify_tarballs_against_manifest(
    release_dir: &Path,
    manifest: &SignedManifest,
    sums: &BTreeMap<String, String>,
) -> Result<Vec<String>, ReleaseError> {
    let dir_tarballs = list_release_dir_tarballs(release_dir)?;
    let sum_names: BTreeSet<String> = sums.keys().cloned().collect();
    if dir_tarballs != sum_names {
        return Err(ReleaseError::VerificationFailed(format!(
            "tarballs on disk ({dir_tarballs:?}) do not match SHA256SUMS ({sum_names:?})"
        )));
    }

    let mut verified_targets = Vec::new();
    for (filename, expected_sum) in sums {
        let target = target_from_archive_filename(filename).ok_or_else(|| {
            ReleaseError::VerificationFailed(format!("invalid archive name '{filename}'"))
        })?;
        let asset = manifest.xtoolbox.assets.get(target).ok_or_else(|| {
            ReleaseError::VerificationFailed(format!(
                "SHA256SUMS lists '{filename}' but manifest.xtoolbox.assets lacks '{target}'"
            ))
        })?;
        let tarball_path = release_dir.join(filename);
        refuse_symlink_if_present(&tarball_path, filename)?;
        let (actual_sha, actual_bytes) = verify_packaged_tarball(&tarball_path, release_dir, None)?;
        if actual_sha != *expected_sum {
            return Err(ReleaseError::VerificationFailed(format!(
                "SHA256SUMS mismatch for '{filename}': expected {expected_sum}, got {actual_sha}"
            )));
        }
        if actual_sha != asset.sha256 {
            return Err(ReleaseError::VerificationFailed(format!(
                "manifest sha256 mismatch for '{target}': expected {}, got {actual_sha}",
                asset.sha256
            )));
        }
        if actual_bytes != asset.bytes {
            return Err(ReleaseError::VerificationFailed(format!(
                "manifest byte-size mismatch for '{target}': expected {}, got {actual_bytes}",
                asset.bytes
            )));
        }
        verified_targets.push(target.to_string());
    }

    if verified_targets.len() != manifest.xtoolbox.assets.len() {
        return Err(ReleaseError::VerificationFailed(String::from(
            "manifest.xtoolbox.assets contains targets missing from SHA256SUMS",
        )));
    }
    verified_targets.sort();
    Ok(verified_targets)
}

fn list_release_dir_tarballs(release_dir: &Path) -> Result<BTreeSet<String>, ReleaseError> {
    let entries = fs::read_dir(release_dir)
        .map_err(|err| ReleaseError::io("list release dir", release_dir, &err))?;
    let mut found = BTreeSet::new();
    for (count, entry_res) in entries.enumerate() {
        if count >= 256 {
            return Err(ReleaseError::VerificationFailed(String::from(
                "release directory exceeds 256-entry safety cap",
            )));
        }
        let entry =
            entry_res.map_err(|err| ReleaseError::io("read release entry", release_dir, &err))?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.starts_with("xtoolbox-") && name.ends_with(".tar.gz") {
            found.insert(name);
        }
    }
    Ok(found)
}

fn target_from_archive_filename(filename: &str) -> Option<&'static str> {
    let middle = filename
        .strip_prefix("xtoolbox-")?
        .strip_suffix(".tar.gz")?;
    RELEASE_TARGETS
        .iter()
        .copied()
        .find(|target| *target == middle)
}

fn parent_dir(path: &Path) -> Result<&Path, ReleaseError> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => Ok(parent),
        Some(_) => Ok(Path::new(".")),
        None => Err(ReleaseError::InvalidArgument(format!(
            "path '{}' has no parent directory",
            path.display()
        ))),
    }
}

fn sibling_temp_path(parent: &Path, target: &Path, suffix: &str) -> PathBuf {
    let base = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let pid = std::process::id();
    let seq = TEMP_DIR_NONCE.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{base}.{suffix}.{pid}.{seq}"))
}

fn sync_dir(path: &Path) {
    if let Ok(dir) = File::open(path) {
        let _ = dir.sync_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::process::Command;
    use std::thread;
    use tempfile::TempDir;

    fn sample_spec_json(base_url: &str, targets: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "version": "1.2.3",
            "min_version_to_apply": "0.1.0",
            "published_at": "2026-12-03T12:00:00Z",
            "release_base_url": base_url,
            "xtoolbox_targets": targets,
            "components": {
                "xtool": {
                    "version": "1.22.2",
                    "status": "stable",
                    "assets": {
                        "linux-x86_64": {
                            "url": "https://github.com/xtool-org/xtool/releases/download/1.22.2/xtool-x86_64.AppImage",
                            "sha256": "b".repeat(64),
                            "bytes": 4096
                        }
                    }
                },
                "swift": {
                    "version": "6.4.0",
                    "status": "stable",
                    "assets": {
                        "linux-x86_64": {
                            "url": "https://download.swift.org/swiftly/linux/swiftly-x86_64.tar.gz",
                            "sha256": "c".repeat(64),
                            "bytes": 2048
                        }
                    }
                },
                "xsim": {
                    "version": "0.1.0-preview.0",
                    "status": "preview",
                    "assets": {}
                }
            },
            "compat": [
                { "xtool": "1.22.x", "swift": "6.4.x", "status": "supported" }
            ]
        })
    }

    fn write_fake_binary(path: &Path, body: &[u8]) {
        fs::write(path, body).unwrap();
    }

    #[test]
    fn rfc3339_utc_formatting_and_validation_cases() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(946_684_800), "2000-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_709_251_200), "2024-03-01T00:00:00Z");
        assert!(is_valid_rfc3339_utc("2026-12-03T12:34:56Z"));
        assert!(!is_valid_rfc3339_utc("2026-12-03 12:34:56Z"));
        assert!(!is_valid_rfc3339_utc("2026-13-03T12:34:56Z"));
        assert!(!is_valid_rfc3339_utc("not-a-timestamp"));
    }

    #[test]
    fn keygen_writes_0600_secret_refuses_overwrite_and_symlinks() {
        let dir = TempDir::new().unwrap();
        let keys_dir = dir.path().join("keys");
        let report = run_keygen(&KeygenOptions {
            out_dir: keys_dir.clone(),
            force: false,
        })
        .unwrap();

        assert!(report.secret_key_path.is_file());
        assert!(report.public_key_path.is_file());
        assert!(report.pubkey_txt_path.is_file());
        assert_eq!(
            fs::read_to_string(&report.pubkey_txt_path).unwrap().trim(),
            report.public_key_base64
        );
        let secret_contents = fs::read_to_string(&report.secret_key_path).unwrap();
        let report_json = serde_json::to_string(&report).unwrap();
        assert!(!report_json.contains(secret_contents.lines().nth(1).unwrap()));

        // Refuses overwrite without --force.
        assert!(matches!(
            run_keygen(&KeygenOptions {
                out_dir: keys_dir.clone(),
                force: false,
            }),
            Err(ReleaseError::PathUnsafe { .. })
        ));

        // Allows overwrite with --force.
        let rotated = run_keygen(&KeygenOptions {
            out_dir: keys_dir.clone(),
            force: true,
        })
        .unwrap();
        assert_ne!(rotated.public_key_base64, report.public_key_base64);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_dir = dir.path().join("sym-keys");
            fs::create_dir_all(&sym_dir).unwrap();
            symlink(dir.path().join("elsewhere"), sym_dir.join("release.key")).unwrap();
            assert!(matches!(
                run_keygen(&KeygenOptions {
                    out_dir: sym_dir,
                    force: true,
                }),
                Err(ReleaseError::PathUnsafe { .. })
            ));
        }
    }

    #[test]
    fn package_tarball_is_deterministic_and_rejects_bad_inputs() {
        let dir = TempDir::new().unwrap();
        let bin = dir.path().join("xtoolbox");
        write_fake_binary(&bin, b"#!/bin/sh\necho xtoolbox 1.2.3\n");

        let out1 = dir.path().join("a.tar.gz");
        let out2 = dir.path().join("b.tar.gz");
        let r1 = run_package_tarball(&PackageTarballOptions {
            bin_path: bin.clone(),
            out_path: out1.clone(),
        })
        .unwrap();
        let r2 = run_package_tarball(&PackageTarballOptions {
            bin_path: bin.clone(),
            out_path: out2.clone(),
        })
        .unwrap();
        assert_eq!(r1.sha256, r2.sha256);
        assert_eq!(fs::read(&out1).unwrap(), fs::read(&out2).unwrap());

        // Reject empty binary.
        let empty = dir.path().join("empty");
        fs::write(&empty, b"").unwrap();
        assert!(matches!(
            run_package_tarball(&PackageTarballOptions {
                bin_path: empty,
                out_path: dir.path().join("empty.tar.gz"),
            }),
            Err(ReleaseError::ArchiveInvalid { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym = dir.path().join("sym-bin");
            symlink(&bin, &sym).unwrap();
            assert!(matches!(
                run_package_tarball(&PackageTarballOptions {
                    bin_path: sym,
                    out_path: dir.path().join("sym.tar.gz"),
                }),
                Err(ReleaseError::PathUnsafe { .. })
            ));
        }
    }

    fn build_synthetic_release(dir: &Path) -> (KeygenReport, PathBuf) {
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.join("keys"),
            force: false,
        })
        .unwrap();
        let artifacts = dir.join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        let bin = dir.join("fake-bin");
        write_fake_binary(&bin, b"#!/bin/sh\necho xtoolbox 1.2.3\n");
        for target in ["linux-x86_64", "macos-aarch64"] {
            run_package_tarball(&PackageTarballOptions {
                bin_path: bin.clone(),
                out_path: artifacts.join(format!("xtoolbox-{target}.tar.gz")),
            })
            .unwrap();
        }
        let spec_path = dir.join("spec.json");
        let spec = sample_spec_json(
            "https://xtoolbox.dev/releases",
            &["linux-x86_64", "macos-aarch64"],
        );
        fs::write(&spec_path, serde_json::to_vec_pretty(&spec).unwrap()).unwrap();

        let out_dir = dir.join("release");
        run_build_manifest(&BuildManifestOptions {
            spec_path,
            channel: Channel::Stable,
            out_dir: out_dir.clone(),
            artifacts_dir: Some(artifacts),
            secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
            allow_loopback_http: false,
        })
        .unwrap();
        (keys, out_dir)
    }

    #[test]
    fn full_release_verify_succeeds_and_detects_tampering() {
        let dir = TempDir::new().unwrap();
        let (keys, out_dir) = build_synthetic_release(dir.path());

        let verified = run_verify_release(&VerifyReleaseOptions {
            dir: out_dir.clone(),
            channel: Channel::Stable,
            pubkey: keys.public_key_base64.clone(),
            allow_loopback_http: false,
        })
        .unwrap();
        assert!(verified.ok);
        assert_eq!(verified.version, "1.2.3");
        assert_eq!(
            verified.verified_targets,
            vec!["linux-x86_64", "macos-aarch64"]
        );

        // Wrong public key fails.
        let other = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("other-keys"),
            force: false,
        })
        .unwrap();
        assert!(
            run_verify_release(&VerifyReleaseOptions {
                dir: out_dir.clone(),
                channel: Channel::Stable,
                pubkey: other.public_key_base64,
                allow_loopback_http: false,
            })
            .is_err()
        );

        // Tampered SHA256SUMS fails.
        let sums_path = out_dir.join("SHA256SUMS");
        let orig_sums = fs::read_to_string(&sums_path).unwrap();
        let mut tampered_sums = orig_sums.clone();
        tampered_sums.replace_range(0..1, if orig_sums.starts_with('0') { "1" } else { "0" });
        fs::write(&sums_path, &tampered_sums).unwrap();
        assert!(
            run_verify_release(&VerifyReleaseOptions {
                dir: out_dir.clone(),
                channel: Channel::Stable,
                pubkey: keys.public_key_base64.clone(),
                allow_loopback_http: false,
            })
            .is_err()
        );
        fs::write(&sums_path, &orig_sums).unwrap();

        // Tampered latest pointer fails.
        let latest_path = out_dir.join("stable/latest");
        fs::write(&latest_path, "9.9.9\n").unwrap();
        assert!(
            run_verify_release(&VerifyReleaseOptions {
                dir: out_dir.clone(),
                channel: Channel::Stable,
                pubkey: keys.public_key_base64.clone(),
                allow_loopback_http: false,
            })
            .is_err()
        );
        fs::write(&latest_path, "1.2.3\n").unwrap();

        // Tampered manifest.json fails.
        let manifest_path = out_dir.join("manifest.json");
        let mut manifest_bytes = fs::read(&manifest_path).unwrap();
        manifest_bytes.push(b' ');
        fs::write(&manifest_path, manifest_bytes).unwrap();
        assert!(
            run_verify_release(&VerifyReleaseOptions {
                dir: out_dir,
                channel: Channel::Stable,
                pubkey: keys.public_key_base64,
                allow_loopback_http: false,
            })
            .is_err()
        );
    }

    #[test]
    fn rejects_non_preview_xsim_and_apple_artifact_urls() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let bin = dir.path().join("bin");
        write_fake_binary(&bin, b"#!/bin/sh\necho ok\n");
        let artifacts = dir.path().join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        run_package_tarball(&PackageTarballOptions {
            bin_path: bin,
            out_path: artifacts.join("xtoolbox-linux-x86_64.tar.gz"),
        })
        .unwrap();

        let mut bad_xsim = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        bad_xsim["components"]["xsim"]["status"] = serde_json::json!("stable");
        let bad_xsim_path = dir.path().join("bad-xsim.json");
        fs::write(&bad_xsim_path, serde_json::to_vec(&bad_xsim).unwrap()).unwrap();
        assert!(matches!(
            run_build_manifest(&BuildManifestOptions {
                spec_path: bad_xsim_path,
                channel: Channel::Stable,
                out_dir: dir.path().join("out1"),
                artifacts_dir: Some(artifacts.clone()),
                secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
                allow_loopback_http: false,
            }),
            Err(ReleaseError::SpecInvalid(_))
        ));

        let mut bad_apple = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        bad_apple["components"]["xtool"]["assets"]["linux-x86_64"]["url"] =
            serde_json::json!("https://example.invalid/Xcode_16.xip");
        let bad_apple_path = dir.path().join("bad-apple.json");
        fs::write(&bad_apple_path, serde_json::to_vec(&bad_apple).unwrap()).unwrap();
        assert!(matches!(
            run_build_manifest(&BuildManifestOptions {
                spec_path: bad_apple_path,
                channel: Channel::Stable,
                out_dir: dir.path().join("out2"),
                artifacts_dir: Some(artifacts),
                secret_key: SecretKeySource::File(keys.secret_key_path),
                allow_loopback_http: false,
            }),
            Err(ReleaseError::SpecInvalid(_))
        ));
    }

    fn spawn_static_server(
        listener: TcpListener,
        routes: Vec<(String, Vec<u8>)>,
        expected_requests: usize,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for _ in 0..expected_requests {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req = String::new();
                reader.read_line(&mut req).unwrap();
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                }
                if let Some((_, body)) = routes.iter().find(|(p, _)| p == path) {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(body);
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            }
        })
    }

    #[cfg(unix)]
    fn build_loopback_host_release(dir: &Path, base_url: &str) -> (String, PathBuf, KeygenReport) {
        let target = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        let archive_name = format!("xtoolbox-{target}.tar.gz");
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.join("keys"),
            force: false,
        })
        .unwrap();

        let fake_bin = dir.join("xtoolbox");
        write_fake_binary(
            &fake_bin,
            b"#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"${XTOOLBOX_HOME}/handoff.log\"\n",
        );
        let release_dir = dir.join("release");
        fs::create_dir_all(&release_dir).unwrap();
        run_package_tarball(&PackageTarballOptions {
            bin_path: fake_bin,
            out_path: release_dir.join(&archive_name),
        })
        .unwrap();

        let spec_path = dir.join("spec.json");
        let spec = sample_spec_json(base_url, &[target.as_str()]);
        fs::write(&spec_path, serde_json::to_vec_pretty(&spec).unwrap()).unwrap();

        run_build_manifest(&BuildManifestOptions {
            spec_path,
            channel: Channel::Stable,
            out_dir: release_dir.clone(),
            artifacts_dir: Some(release_dir.clone()),
            secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
            allow_loopback_http: true,
        })
        .unwrap();
        run_verify_release(&VerifyReleaseOptions {
            dir: release_dir.clone(),
            channel: Channel::Stable,
            pubkey: keys.public_key_base64.clone(),
            allow_loopback_http: true,
        })
        .unwrap();
        (archive_name, release_dir, keys)
    }

    #[cfg(unix)]
    #[test]
    fn generated_release_works_with_install_sh_over_loopback_http() {
        let dir = TempDir::new().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let (archive_name, release_dir, _keys) = build_loopback_host_release(dir.path(), &base_url);

        let server = spawn_static_server(
            listener,
            vec![
                (
                    "/stable/latest".into(),
                    fs::read(release_dir.join("stable/latest")).unwrap(),
                ),
                (
                    "/1.2.3/SHA256SUMS".into(),
                    fs::read(release_dir.join("SHA256SUMS")).unwrap(),
                ),
                (
                    format!("/1.2.3/{archive_name}"),
                    fs::read(release_dir.join(&archive_name)).unwrap(),
                ),
            ],
            3,
        );

        let home = dir.path().join("home");
        let tmp = dir.path().join("tmp");
        fs::create_dir_all(&tmp).unwrap();
        let install_sh = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../install.sh");
        let out = Command::new("sh")
            .arg(&install_sh)
            .env("XTOOLBOX_HOME", &home)
            .env("XTOOLBOX_RELEASE_BASE_URL", &base_url)
            .env("XTOOLBOX_SKIP_SETUP", "0")
            .env("TMPDIR", &tmp)
            .env_remove("XTOOLBOX_DATA_DIR")
            .env_remove("XTOOLBOX_VERSION")
            .output()
            .unwrap();
        server.join().unwrap();

        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read_to_string(home.join("handoff.log")).unwrap().trim(),
            "setup --from-installer"
        );
    }

    #[test]
    fn parses_single_line_secret_key_and_rejects_symlink_tarball() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let full_key = fs::read_to_string(&keys.secret_key_path).unwrap();
        let b64_line = Zeroizing::new(full_key.lines().nth(1).unwrap().to_string());
        let parsed = parse_unencrypted_secret_key(&b64_line).unwrap();
        assert_eq!(format!("{parsed:?}"), "RedactedSecretKey(<redacted>)");

        // Craft a tarball containing a symlink at bin/xtoolbox and confirm verification rejects it.
        let bad_tar = dir.path().join("bad.tar.gz");
        let file = File::create(&bad_tar).unwrap();
        let gz = GzBuilder::new().write(file, Compression::fast());
        let mut builder = Builder::new(gz);
        let mut header = Header::new_ustar();
        header.set_entry_type(EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        builder
            .append_link(&mut header, RELEASE_ARCHIVE_ENTRY_PATH, "/etc/passwd")
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();
        assert!(matches!(
            verify_packaged_tarball(&bad_tar, dir.path(), None),
            Err(ReleaseError::ArchiveInvalid { .. })
        ));
    }

    #[test]
    fn component_template_file_deserializes_as_valid_release_spec() {
        let template_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../release/components.template.json");
        let bytes = read_bounded(&template_path, RELEASE_SPEC_BYTES_MAX).unwrap();
        let spec: ReleaseSpec = serde_json::from_slice(&bytes).unwrap();
        validate_release_spec(&spec, false).unwrap();
        assert!(spec.components.xtool.is_some());
        assert!(spec.components.swift.is_some());
        if let Some(xsim) = &spec.components.xsim {
            assert_eq!(xsim.status, ComponentStatus::Preview);
        }
    }
}
