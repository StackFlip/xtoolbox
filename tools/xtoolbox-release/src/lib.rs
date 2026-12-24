#![forbid(unsafe_code)]

//! Release packaging, minisign key generation, signed manifest construction, and
//! release-directory verification for `xtoolbox` (ADR-001 & ADR-002).
//!
//! Enforces the Hard Boundary and signed OCI contract (ADR-001 & ADR-004) plus the
//! zero-Apple-hosting invariant (ADR-002): release specs/manifests reject `.xip` or
//! `.dmg` URLs and enforce verified digests on all managed components.

mod desktop;

pub use desktop::{
    DESKTOP_INSTALLER_BYTES_MAX, DESKTOP_TARBALL_BYTES_MAX, SignDesktopOptions, SignDesktopReport,
    VerifyDesktopOptions, VerifyDesktopReport, run_sign_desktop, run_verify_desktop,
};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::GzDecoder;
use minisign::{KeyPair, PublicKey, SecretKey, SecretKeyBox};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::{Archive, EntryType};
use xtoolbox_core::apple_catalog::{
    CATALOG_RESPONSE_BYTES_MAX, SdkToSimulatorMapping, normalize_catalog_platform,
    parse_sdk_to_simulator_mappings,
};
use xtoolbox_core::apple_compat::{
    AppleVersion, COMPAT_MATRIX_BYTES_MAX, SimRuntimeRow, bundled_compat_sha256,
    parse_and_validate_compat_json,
};
use xtoolbox_core::archive::extract_tar_gz_safe;
use xtoolbox_core::atomic::{
    ensure_dir, read_bounded, remove_dir_best_effort, remove_file_best_effort, write_atomic,
};
use xtoolbox_core::manifest::{
    AssetSpec, Channel, CompatRule, ComponentAdvisory, ComponentStatus, MANIFEST_BYTES_MAX,
    MANIFEST_SCHEMA_VERSION, MINISIG_BYTES_MAX, ManifestComponents, PRODUCTION_MINISIGN_PUBKEY,
    SignedManifest, ToolboxReleaseEntry, is_allowed_download_url, is_prerelease_version,
    is_valid_sha256_hex, verify_and_parse_manifest, verify_manifest_signature,
};
use xtoolbox_core::zsync::{
    ZSYNC_CONTROL_BYTES_MAX, ZSYNC_DEFAULT_BLOCKSIZE, ZsyncBuildOptions, ZsyncControl,
    ZsyncHashLengths, build_zsync_for_file, write_deterministic_rsyncable_tar_gz, write_zsync_file,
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

const PLACEHOLDER_ZERO_PREFIX_LEN: usize = 48;
const TAR_DECOMPRESS_OVERHEAD_BYTES: u64 = 65_536;
const ELF_HEADER_BYTES: usize = 64;
const ELF_PHDR_ENTRY_BYTES_MIN: u16 = 56;
const ELF_PHDR_COUNT_MAX: u16 = 1_024;
const ELF_PHDR_TABLE_BYTES_MAX: usize = 262_144;
const ELF_MACHINE_X86_64: u16 = 62;
const ELF_MACHINE_AARCH64: u16 = 183;
const ELF_PT_INTERP: u32 = 3;
const MACHO_CPU_TYPE_X86_64: u32 = 0x0100_0007;
const MACHO_CPU_TYPE_ARM64: u32 = 0x0100_000c;
const MACHO_FAT_ARCH_MAX: u32 = 32;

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

/// Options for [`run_build_zsync`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildZsyncOptions {
    /// Input packaged artifact path (e.g. `dist/xtoolbox-linux-x86_64.tar.gz`).
    pub in_path: PathBuf,
    /// Destination `.zsync` control file path.
    pub out_path: PathBuf,
    /// Optional `Filename:` header override (defaults to `in_path` basename).
    pub filename: Option<String>,
    /// Optional `URL:` header override (defaults to `filename`).
    pub url: Option<String>,
    /// Power-of-two zsync block size (`512..=65536`; defaults to `4096`).
    pub blocksize: u32,
}

/// Output metadata returned by [`run_build_zsync`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildZsyncReport {
    /// Source artifact path.
    pub in_path: PathBuf,
    /// Generated `.zsync` control file path.
    pub out_path: PathBuf,
    /// `Filename:` header embedded in the `.zsync` control file.
    pub filename: String,
    /// `URL:` header embedded in the `.zsync` control file.
    pub url: String,
    /// Block size in bytes.
    pub blocksize: u32,
    /// Target artifact length in bytes.
    pub length: u64,
    /// Lowercase SHA-1 digest of the target artifact.
    pub sha1: String,
    /// Number of block hash entries in the `.zsync` table.
    pub blocks: usize,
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
    /// Known-bad Component versions published to `xtoolbox` and `xdev`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<ComponentAdvisory>,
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
    /// Require the signing key's derived public key to match compiled-in
    /// [`xtoolbox_core::manifest::PRODUCTION_MINISIGN_PUBKEY`].
    pub require_production_pubkey: bool,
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
    /// Written `SHA256SUMS.minisig` path when the release includes tarballs.
    pub sha256sums_signature_path: Option<PathBuf>,
    /// Base64 minisign public key derived from the signing key.
    pub public_key_base64: String,
    /// Sorted `xtoolbox` platform targets included in the manifest.
    pub xtoolbox_targets: Vec<String>,
}

/// `prepare-release` uses the same output as `build-manifest --artifacts-dir`.
pub type PrepareReleaseReport = BuildManifestReport;

/// Options for [`run_verify_release`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReleaseOptions {
    /// Release directory containing `manifest.json`, `manifest.json.minisig`, `SHA256SUMS`,
    /// `SHA256SUMS.minisig`, `<channel>/latest`, and release tarballs.
    pub dir: PathBuf,
    /// Expected release channel (`stable` or `nightly`).
    pub channel: Channel,
    /// Base64 (or `PublicKeyBox`) minisign public key to verify against.
    pub pubkey: String,
    /// Permit loopback HTTP URLs during offline tests.
    pub allow_loopback_http: bool,
    /// Verify extracted `bin/xtoolbox` executable format (`ELF` `e_machine` or `Mach-O` CPU type)
    /// matches each release target.
    pub verify_binary_format: bool,
    /// Require Linux target executables to be static (ELF64 without a `PT_INTERP` header).
    pub require_static_linux: bool,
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
    /// Detached signature verified against the exact `SHA256SUMS` bytes.
    pub sha256sums_signature_path: PathBuf,
    /// Always `true` when verification succeeds.
    pub ok: bool,
}

/// Verification options shared between `verify-release` checks during promotion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PromoteVerifyOptions {
    /// Permit `http://127.0.0.1:*` / `localhost` URLs for offline local release tests.
    pub allow_loopback_http: bool,
    /// Verify extracted `bin/xtoolbox` executable format matches each target.
    pub verify_binary_format: bool,
    /// Require Linux target executables to be static (ELF64 without `PT_INTERP`).
    pub require_static_linux: bool,
}

/// Options for [`run_promote_release`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromoteReleaseOptions {
    /// Verified `nightly` release directory containing `manifest.json`, `.minisig`, `SHA256SUMS`,
    /// `nightly/latest`, and target tarballs.
    pub from_dir: PathBuf,
    /// Distinct destination directory for the promoted `stable` release bundle.
    pub out_dir: PathBuf,
    /// Base64 (or `PublicKeyBox`) minisign public key used to verify the `nightly` source release.
    pub verify_pubkey: String,
    /// Source of the unencrypted minisign secret key used to sign the promoted `stable` manifest.
    pub secret_key: SecretKeySource,
    /// Optional RFC 3339 UTC publication timestamp override; defaults to current UTC time.
    pub published_at: Option<String>,
    /// Require the signing key's derived public key to match compiled-in
    /// [`xtoolbox_core::manifest::PRODUCTION_MINISIGN_PUBKEY`].
    pub require_production_pubkey: bool,
    /// URL and binary-format verification checks applied to both source `nightly` and promoted `stable`.
    pub verify: PromoteVerifyOptions,
}

/// Output metadata returned by [`run_promote_release`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromoteReleaseReport {
    /// Source `nightly` release directory.
    pub source_dir: PathBuf,
    /// Promoted `stable` release directory.
    pub out_dir: PathBuf,
    /// Source channel (`nightly`).
    pub from_channel: Channel,
    /// Promoted destination channel (`stable`).
    pub to_channel: Channel,
    /// Promoted `xtoolbox` version preserved from the verified `nightly` manifest.
    pub version: String,
    /// RFC 3339 UTC publication timestamp recorded in the promoted `stable` manifest.
    pub published_at: String,
    /// Sorted verified target keys copied and signed into `stable`.
    pub promoted_targets: Vec<String>,
    /// Base64 minisign public key derived from the signing key.
    pub public_key_base64: String,
    /// Always `true` when both source verification and destination self-verification succeed.
    pub ok: bool,
}

/// Options for [`run_compat_check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatCheckOptions {
    /// Path to candidate `compatibility.json`.
    pub file: PathBuf,
    /// Require the file's SHA-256 digest to match the compiled-in matrix in `xtoolbox-core`.
    pub require_embedded_match: bool,
}

/// Output metadata returned by [`run_compat_check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatCheckReport {
    /// Validated `compatibility.json` path.
    pub file: PathBuf,
    /// Matrix schema version.
    pub schema: u32,
    /// Matrix release sequence number.
    pub sequence: u64,
    /// Exact UTF-8 file length in bytes.
    pub bytes: u64,
    /// Lowercase hex SHA-256 digest of the validated file.
    pub sha256: String,
    /// Number of Xcode rows validated.
    pub xcodes: usize,
    /// Number of Simulator runtime rows validated.
    pub runtimes: usize,
    /// Whether the file digest matches the compiled-in `xtoolbox-core` matrix.
    pub matches_embedded: bool,
}

/// Validates an offline `compatibility.json` matrix file against all release and schema gates.
///
/// # Errors
///
/// Returns [`ReleaseError`] on unsafe symlinks, size violations, schema/semantic validation
/// errors, or an embedded digest mismatch when `options.require_embedded_match` is set.
pub fn run_compat_check(options: &CompatCheckOptions) -> Result<CompatCheckReport, ReleaseError> {
    let raw = read_compat_input(&options.file, COMPAT_MATRIX_BYTES_MAX as u64)?;
    let matrix = parse_and_validate_compat_json(&raw)?;
    let sha256 = format!("{:x}", Sha256::digest(&raw));
    let matches_embedded = sha256 == bundled_compat_sha256();
    if options.require_embedded_match && !matches_embedded {
        return Err(ReleaseError::VerificationFailed(format!(
            "'{}' SHA-256 ({sha256}) does not match compiled-in xtoolbox-core compatibility.json ({})",
            options.file.display(),
            bundled_compat_sha256()
        )));
    }
    Ok(CompatCheckReport {
        file: options.file.clone(),
        schema: matrix.schema,
        sequence: matrix.sequence,
        bytes: u64::try_from(raw.len()).unwrap_or(0),
        sha256,
        xcodes: matrix.xcodes.len(),
        runtimes: matrix.runtimes.len(),
        matches_embedded,
    })
}

fn read_compat_input(path: &Path, limit_bytes: u64) -> Result<Vec<u8>, ReleaseError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| ReleaseError::io("stat compatibility input", path, &err))?;
    if !meta.is_file() {
        return Err(ReleaseError::PathUnsafe {
            path: path.to_owned(),
            reason: String::from("compatibility input must be a regular non-symlink file"),
        });
    }
    Ok(read_bounded(path, limit_bytes)?)
}

/// Local files checked by the offline simulator index verifier.
#[derive(Debug)]
pub struct CompatVerifyIndexOptions {
    pub file: PathBuf,
    pub index: PathBuf,
}

/// All evidence for one matrix runtime, including the strictest floors across variants.
#[derive(Debug, Serialize)]
pub struct RuntimeMatch {
    pub version: String,
    pub build: String,
    pub downloadables: u32,
    pub min_host_version: Option<String>,
    pub min_xcode_version: Option<String>,
    pub sdk_builds: Vec<String>,
}

/// A discrepancy between the matrix and the simulator index.
#[derive(Debug, Serialize)]
pub struct RuntimeDrift {
    pub version: String,
    pub build: String,
    pub field: &'static str,
    pub matrix: String,
    pub index: String,
    pub hard: bool,
}

/// A matrix row, downloadable, or SDK mapping with no corresponding entry.
#[derive(Debug, Serialize)]
pub struct UnmatchedRuntime {
    pub source: &'static str,
    pub version: Option<String>,
    pub build: Option<String>,
}

/// A complete report remains available to the caller even when hard floors fail.
#[derive(Debug, Serialize)]
pub struct CompatVerifyIndexReport {
    pub ok: bool,
    pub sequence: u64,
    pub matches: Vec<RuntimeMatch>,
    pub drifts: Vec<RuntimeDrift>,
    pub unmatched: Vec<UnmatchedRuntime>,
}

// Mirror the core catalog limit for offline operator inputs.
const INDEX_DOWNLOADABLES_MAX: usize = 4096;

#[derive(Deserialize)]
struct SimulatorIndex {
    downloadables: Vec<Downloadable>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Downloadable {
    platform: Option<String>,
    version: Option<String>,
    #[serde(alias = "Build", alias = "buildUpdate")]
    build: Option<String>,
    #[serde(default)]
    simulator_version: SimulatorVersion,
    #[serde(default)]
    user_info: SimulatorVersion,
    #[serde(default)]
    host_requirements: HostRequirements,
}

#[derive(Default, Deserialize)]
struct SimulatorVersion {
    #[serde(alias = "SimulatorVersion")]
    version: Option<String>,
    #[serde(rename = "buildUpdate", alias = "BuildUpdate")]
    build: Option<String>,
}

#[derive(Default, Deserialize)]
struct HostRequirements {
    #[serde(
        rename = "minHostVersion",
        alias = "minMacOSVersion",
        alias = "minOSVersion"
    )]
    macos: Option<String>,
    #[serde(rename = "minXcodeVersion", alias = "minXCodeVersion")]
    xcode: Option<String>,
}

/// Checks a validated compatibility matrix against local iOS downloadables and SDK mappings.
///
/// # Errors
///
/// Returns an error for unsafe, oversized, unreadable, or malformed inputs.
/// Inspect [`CompatVerifyIndexReport::ok`] for release-blocking minimum version drift.
pub fn run_compat_verify_index(
    options: &CompatVerifyIndexOptions,
) -> Result<CompatVerifyIndexReport, ReleaseError> {
    let raw = read_compat_input(&options.file, COMPAT_MATRIX_BYTES_MAX as u64)?;
    let matrix = parse_and_validate_compat_json(&raw)?;
    let bytes = read_compat_input(&options.index, CATALOG_RESPONSE_BYTES_MAX)?;
    // The core parser enforces binary object and SDK mapping limits before typed decoding.
    let mappings = parse_sdk_to_simulator_mappings(&bytes)?;
    let index: SimulatorIndex =
        xtoolbox_core::command_schema::decode_plist(&bytes).map_err(|_| {
            ReleaseError::VerificationFailed("invalid simulator index downloadables".into())
        })?;
    if index.downloadables.len() > INDEX_DOWNLOADABLES_MAX {
        return Err(ReleaseError::VerificationFailed(
            "too many simulator downloadables".into(),
        ));
    }
    let mut report = CompatVerifyIndexReport {
        ok: true,
        sequence: matrix.sequence,
        matches: Vec::new(),
        drifts: Vec::new(),
        unmatched: Vec::new(),
    };
    let mut rows = matrix
        .runtimes
        .iter()
        .filter(|row| row.platform.eq_ignore_ascii_case("iOS"))
        .map(RuntimeEvidence::new)
        .collect::<Vec<_>>();
    for entry in index.downloadables {
        if entry
            .platform
            .as_deref()
            .and_then(normalize_catalog_platform)
            == Some("iOS")
        {
            check_downloadable(entry, &mut rows, &mut report)?;
        }
    }
    for mapping in mappings {
        check_sdk_mapping(mapping, &mut rows, &mut report)?;
    }
    for row in rows {
        row.finish(&mut report)?;
    }
    report.ok = !report.drifts.iter().any(|drift| drift.hard);
    Ok(report)
}

struct RuntimeEvidence<'a> {
    row: &'a SimRuntimeRow,
    downloadables: u32,
    min_host: Option<AppleVersion>,
    min_xcode: Option<AppleVersion>,
    sdk_builds: Vec<String>,
}

impl<'a> RuntimeEvidence<'a> {
    const fn new(row: &'a SimRuntimeRow) -> Self {
        Self {
            row,
            downloadables: 0,
            min_host: None,
            min_xcode: None,
            sdk_builds: Vec::new(),
        }
    }

    fn finish(self, report: &mut CompatVerifyIndexReport) -> Result<(), ReleaseError> {
        let row = self.row;
        if self.downloadables == 0 {
            report.unmatched.push(UnmatchedRuntime {
                source: "matrix",
                version: Some(row.version.clone()),
                build: Some(row.build.clone()),
            });
            if self.sdk_builds.is_empty() {
                return Ok(());
            }
        }
        for (field, minimum, floor) in [
            ("macos_min", &row.macos_min, self.min_host),
            ("xcode_min", &row.xcode_min, self.min_xcode),
        ] {
            let Some(floor) = floor else { continue };
            let declared = index_version(minimum, field)?.triple();
            if declared != floor.triple() {
                report.drifts.push(RuntimeDrift {
                    version: row.version.clone(),
                    build: row.build.clone(),
                    field,
                    matrix: minimum.clone(),
                    index: floor.to_string(),
                    hard: declared < floor.triple(),
                });
            }
        }
        report.matches.push(RuntimeMatch {
            version: row.version.clone(),
            build: row.build.clone(),
            downloadables: self.downloadables,
            min_host_version: self.min_host.map(|v| v.to_string()),
            min_xcode_version: self.min_xcode.map(|v| v.to_string()),
            sdk_builds: self.sdk_builds,
        });
        Ok(())
    }
}

fn index_version(raw: &str, field: &str) -> Result<AppleVersion, ReleaseError> {
    AppleVersion::parse(raw).ok_or_else(|| {
        ReleaseError::VerificationFailed(format!("invalid numeric version in {field}"))
    })
}

fn index_floor(raw: Option<&str>, field: &str) -> Result<Option<AppleVersion>, ReleaseError> {
    raw.map(|version| index_version(version, field)).transpose()
}

fn check_downloadable(
    entry: Downloadable,
    rows: &mut [RuntimeEvidence<'_>],
    report: &mut CompatVerifyIndexReport,
) -> Result<(), ReleaseError> {
    let build = entry
        .simulator_version
        .build
        .or(entry.user_info.build)
        .or(entry.build);
    let build = build.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(id) = build {
        validate_version_str(id)?;
    }
    let version = entry
        .simulator_version
        .version
        .or(entry.user_info.version)
        .or(entry.version);
    let numeric = version.as_deref().and_then(AppleVersion::parse);
    if build.is_none() && numeric.is_none() {
        return Err(ReleaseError::VerificationFailed(
            "iOS downloadable lacks build or version".into(),
        ));
    }
    let host = index_floor(entry.host_requirements.macos.as_deref(), "minHostVersion")?;
    let xcode = index_floor(entry.host_requirements.xcode.as_deref(), "minXcodeVersion")?;
    let mut matched = false;
    for evidence in rows {
        let row = evidence.row;
        let same_version = numeric.is_some_and(|v| {
            AppleVersion::parse(&row.version)
                .is_some_and(|candidate| candidate.triple() == v.triple())
        });
        // An explicit build takes precedence over a shared marketing version.
        if !build.map_or(same_version, |id| id == row.build) {
            continue;
        }
        if let Some(actual) = numeric
            && !same_version
        {
            report.drifts.push(RuntimeDrift {
                version: row.version.clone(),
                build: row.build.clone(),
                field: "version",
                matrix: row.version.clone(),
                index: actual.to_string(),
                hard: false,
            });
        }
        matched = true;
        evidence.downloadables = evidence.downloadables.saturating_add(1);
        evidence.min_host = evidence.min_host.max(host);
        evidence.min_xcode = evidence.min_xcode.max(xcode);
    }
    if !matched {
        report.unmatched.push(UnmatchedRuntime {
            source: "downloadable",
            version: numeric.map(|v| v.to_string()),
            build: build.map(str::to_owned),
        });
    }
    Ok(())
}

fn check_sdk_mapping(
    mapping: SdkToSimulatorMapping,
    rows: &mut [RuntimeEvidence<'_>],
    report: &mut CompatVerifyIndexReport,
) -> Result<(), ReleaseError> {
    if mapping
        .sdk_identifier
        .as_deref()
        .and_then(normalize_catalog_platform)
        .is_some_and(|platform| platform != "iOS")
    {
        return Ok(());
    }
    let build = mapping.simulator_build_update;
    validate_version_str(&build)?;
    validate_version_str(&mapping.sdk_build_update)?;
    let mut matched = false;
    for evidence in rows {
        let row = evidence.row;
        if row.build == build {
            evidence.sdk_builds.push(mapping.sdk_build_update.clone());
            matched = true;
        } else if mapping
            .simulator_identifier
            .as_deref()
            .is_some_and(|id| row.variants.iter().any(|v| v.identifier == id))
        {
            report.drifts.push(RuntimeDrift {
                version: row.version.clone(),
                build: row.build.clone(),
                field: "simulatorBuildUpdate",
                matrix: row.build.clone(),
                index: build.clone(),
                hard: false,
            });
        }
    }
    if !matched {
        report.unmatched.push(UnmatchedRuntime {
            source: "sdkToSimulatorMappings",
            version: None,
            build: Some(build),
        });
    }
    Ok(())
}

struct RedactedSecretKey(SecretKey);

impl fmt::Debug for RedactedSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedSecretKey(<redacted>)")
    }
}

struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl TempDirGuard {
    fn create_in(parent: &Path, prefix: &str) -> Result<Self, ReleaseError> {
        ensure_dir(parent)?;
        let pid = std::process::id();
        let nonce = TEMP_DIR_NONCE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".{prefix}-{pid}-{nonce}"));
        fs::create_dir(&path).map_err(|err| ReleaseError::io("create temp dir", &path, &err))?;
        Ok(Self { path, armed: true })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            remove_dir_best_effort(&self.path);
        }
    }
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            remove_file_best_effort(&self.path);
        }
    }
}

/// Generates an unencrypted CI minisign Ed25519 keypair under `options.out_dir`.
///
/// Writes `release.pub` and `release.pubkey.txt` before committing `release.key` (mode
/// `0o600` on Unix), refusing symlinks and refusing overwrite unless `options.force` is `true`.
/// Cleans up newly written files if committing or self-verifying fails.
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
    let pubkey_txt = format!("{public_key_base64}\n");

    write_keygen_files(
        &public_key_path,
        &pubkey_txt_path,
        &secret_key_path,
        pk_box.as_bytes(),
        pubkey_txt.as_bytes(),
        sk_box.as_bytes(),
        options.force,
    )?;
    drop(sk_box);

    if let Err(err) = verify_generated_keypair(&secret_key_path, &public_key_base64) {
        remove_file_best_effort(&secret_key_path);
        remove_file_best_effort(&pubkey_txt_path);
        remove_file_best_effort(&public_key_path);
        return Err(err);
    }
    Ok(KeygenReport {
        secret_key_path,
        public_key_path,
        pubkey_txt_path,
        public_key_base64,
        key_id_hex,
    })
}

fn write_keygen_files(
    public_key_path: &Path,
    pubkey_txt_path: &Path,
    secret_key_path: &Path,
    pk_box_bytes: &[u8],
    pubkey_txt_bytes: &[u8],
    sk_box_bytes: &[u8],
    force: bool,
) -> Result<(), ReleaseError> {
    write_file_guarded(public_key_path, pk_box_bytes, force, false)?;
    if let Err(err) = write_file_guarded(pubkey_txt_path, pubkey_txt_bytes, force, false) {
        remove_file_best_effort(public_key_path);
        return Err(err);
    }
    if let Err(err) = write_file_guarded(secret_key_path, sk_box_bytes, force, true) {
        remove_file_best_effort(pubkey_txt_path);
        remove_file_best_effort(public_key_path);
        return Err(err);
    }
    Ok(())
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

    let mut temp_guard =
        TempFileGuard::new(sibling_temp_path(parent, &options.out_path, "tar.tmp"));
    write_deterministic_tar_gz(&options.bin_path, binary_bytes, temp_guard.path())?;
    let (sha256, bytes) = verify_packaged_tarball(temp_guard.path(), Some(binary_bytes))?;

    fs::rename(temp_guard.path(), &options.out_path)
        .map_err(|err| ReleaseError::io("atomic rename tarball", &options.out_path, &err))?;
    temp_guard.disarm();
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

/// Generates a deterministic `.zsync` (`0.6.2`) control file for a packaged artifact.
///
/// Refuses symlinks and prohibited Apple artifact formats (`.xip` / `.dmg` per ADR-002).
///
/// # Errors
///
/// Returns [`ReleaseError`] on unsafe paths, prohibited Apple extensions, invalid
/// blocksize/URL metadata, or I/O failures.
pub fn run_build_zsync(options: &BuildZsyncOptions) -> Result<BuildZsyncReport, ReleaseError> {
    refuse_symlink_if_present(&options.in_path, "input artifact")?;
    refuse_symlink_if_present(&options.out_path, "output zsync")?;
    reject_apple_artifact_path(&options.in_path)?;
    reject_apple_artifact_path(&options.out_path)?;

    let fallback_name = options
        .in_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            ReleaseError::InvalidArgument(String::from("input artifact lacks valid UTF-8 filename"))
        })?
        .to_owned();
    let filename = options.filename.clone().unwrap_or(fallback_name);
    let url = options.url.clone().unwrap_or_else(|| filename.clone());
    let blocksize = if options.blocksize == 0 {
        ZSYNC_DEFAULT_BLOCKSIZE
    } else {
        options.blocksize
    };

    let parent = parent_dir(&options.out_path)?;
    ensure_dir(parent)?;
    let control = write_zsync_file(
        &options.in_path,
        &options.out_path,
        &ZsyncBuildOptions {
            filename: Some(filename),
            url,
            blocksize,
            hash_lengths: ZsyncHashLengths::default(),
        },
    )?;
    Ok(BuildZsyncReport {
        in_path: options.in_path.clone(),
        out_path: options.out_path.clone(),
        filename: control.filename,
        url: control.url,
        blocksize: control.blocksize,
        length: control.length,
        sha1: control.sha1,
        blocks: control.blocks.len(),
    })
}

fn reject_apple_artifact_path(path: &Path) -> Result<(), ReleaseError> {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if matches!(lower.as_str(), "xip" | "dmg") {
            return Err(ReleaseError::SpecInvalid(format!(
                "refusing Apple artifact path '{}' in release pipeline (ADR-002)",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Builds, signs, self-verifies, and atomically writes `manifest.json`,
/// `manifest.json.minisig`, `<channel>/latest`, and (when `--artifacts-dir` is given)
/// `SHA256SUMS`, `SHA256SUMS.minisig`, and verified release tarballs.
///
/// # Errors
///
/// Returns [`ReleaseError`] on invalid spec JSON, forbidden URLs or Apple artifacts,
/// non-preview `xsim`, placeholder digests/sizes, missing target archives, secret-key
/// loading/signing errors, production pubkey mismatch, or signature verification failure.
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
        collect_xtoolbox_assets(&spec, options.artifacts_dir.as_deref())?;

    let manifest = SignedManifest {
        schema: MANIFEST_SCHEMA_VERSION,
        channel: options.channel,
        published_at,
        xtoolbox: ToolboxReleaseEntry {
            version: spec.version.clone(),
            min_version_to_apply: spec.min_version_to_apply.clone(),
            assets: xtoolbox_assets,
        },
        components: spec.components,
        compat: spec.compat,
        advisories: spec.advisories,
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
        options.require_production_pubkey,
    )?;

    write_release_bundle(
        &options.out_dir,
        &secret_key,
        SignedManifestArtifacts {
            manifest: &manifest,
            manifest_bytes: &manifest_bytes,
            signature_text: &signature_text,
            public_key_base64,
        },
        &discovered_tarballs,
        Sha256SumsMode::GenerateAndSign,
    )
}

struct VerifiedSha256Sums {
    raw_bytes: Vec<u8>,
    signature: String,
    entries: BTreeMap<String, String>,
}

struct VerifiedReleaseBundle {
    report: VerifyReleaseReport,
    manifest: SignedManifest,
    sha256sums_bytes: Vec<u8>,
    sha256sums_signature: String,
}

/// Options for [`run_verify_manifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyManifestOptions {
    /// Directory containing only `manifest.json`, `manifest.json.minisig`, and optional `<channel>/latest`.
    pub dir: PathBuf,
    /// Expected release channel (`stable` or `nightly`).
    pub channel: Channel,
    /// Base64 (or `PublicKeyBox`) minisign public key to verify against.
    pub pubkey: String,
    /// Permit loopback HTTP URLs during offline tests.
    pub allow_loopback_http: bool,
}

/// Output metadata returned by [`run_verify_manifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyManifestReport {
    /// Verified manifest directory.
    pub dir: PathBuf,
    /// Verified channel.
    pub channel: Channel,
    /// Verified `xtoolbox` version embedded in the manifest.
    pub version: String,
    /// Publication timestamp from the signed manifest.
    pub published_at: String,
    /// Sorted `xtoolbox` platform target keys declared in the manifest.
    pub xtoolbox_targets: Vec<String>,
    /// Always `true` when verification succeeds.
    pub ok: bool,
}

/// Verifies a manifest-only directory (`manifest.json`, `manifest.json.minisig`, and
/// optional `<channel>/latest`) against `options.pubkey` and `options.channel`.
///
/// Rejects symlinks, unexpected files (preventing secret or tarball leaks), wrong
/// channels, empty `xtoolbox.assets`, policy violations, and mismatched `<channel>/latest`.
///
/// # Errors
///
/// Returns [`ReleaseError`] on any unsafe path, unexpected file, signature error,
/// schema error, channel mismatch, or policy violation.
pub fn run_verify_manifest(
    options: &VerifyManifestOptions,
) -> Result<VerifyManifestReport, ReleaseError> {
    refuse_symlink_if_present(&options.dir, "manifest directory")?;
    let has_latest = verify_manifest_only_dir_entries(&options.dir, options.channel)?;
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
    if manifest.xtoolbox.assets.is_empty() {
        return Err(ReleaseError::VerificationFailed(String::from(
            "manifest.xtoolbox.assets must declare at least one platform target",
        )));
    }
    if has_latest {
        verify_latest_pointer(&options.dir, options.channel, &manifest.xtoolbox.version)?;
    }
    Ok(VerifyManifestReport {
        dir: options.dir.clone(),
        channel: manifest.channel,
        version: manifest.xtoolbox.version.clone(),
        published_at: manifest.published_at.clone(),
        xtoolbox_targets: manifest.xtoolbox.assets.keys().cloned().collect(),
        ok: true,
    })
}

fn verify_manifest_only_dir_entries(dir: &Path, channel: Channel) -> Result<bool, ReleaseError> {
    let entries =
        fs::read_dir(dir).map_err(|err| ReleaseError::io("read manifest dir", dir, &err))?;
    let mut has_manifest = false;
    let mut has_sig = false;
    let mut has_latest = false;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| ReleaseError::io("read manifest entry", dir, &err))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let file_type = entry
            .file_type()
            .map_err(|err| ReleaseError::io("stat manifest entry", entry.path(), &err))?;
        if file_type.is_symlink() {
            return Err(ReleaseError::PathUnsafe {
                path: entry.path(),
                reason: String::from("refusing symlink in manifest directory"),
            });
        }
        if name == "manifest.json" && file_type.is_file() {
            has_manifest = true;
        } else if name == "manifest.json.minisig" && file_type.is_file() {
            has_sig = true;
        } else if name == channel.as_str() && file_type.is_dir() {
            has_latest = verify_manifest_channel_dir(&entry.path(), channel)?;
        } else {
            return Err(ReleaseError::VerificationFailed(format!(
                "unexpected entry '{name}' in manifest-only directory"
            )));
        }
    }
    if !has_manifest || !has_sig {
        return Err(ReleaseError::VerificationFailed(String::from(
            "manifest directory must contain manifest.json and manifest.json.minisig",
        )));
    }
    Ok(has_latest)
}

fn verify_manifest_channel_dir(channel_dir: &Path, channel: Channel) -> Result<bool, ReleaseError> {
    let entries = fs::read_dir(channel_dir)
        .map_err(|err| ReleaseError::io("read channel dir", channel_dir, &err))?;
    let mut has_latest = false;
    for entry_res in entries {
        let entry =
            entry_res.map_err(|err| ReleaseError::io("read channel entry", channel_dir, &err))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let file_type = entry
            .file_type()
            .map_err(|err| ReleaseError::io("stat channel entry", entry.path(), &err))?;
        if file_type.is_symlink() || !file_type.is_file() || name != "latest" {
            return Err(ReleaseError::VerificationFailed(format!(
                "unexpected entry '{name}' inside '{}'",
                channel.as_str()
            )));
        }
        has_latest = true;
    }
    Ok(has_latest)
}

/// Verifies a complete release directory against `options.pubkey` and `options.channel`.
///
/// Checks the release-directory file set, both minisign signatures, schema v1 validity,
/// ADR-001/ADR-002 policy, `<channel>/latest`, `SHA256SUMS`, compressed size + SHA-256
/// agreement before extraction, tarball archive safety, and optional executable format /
/// static Linux ELF linkage checks.
///
/// # Errors
///
/// Returns [`ReleaseError`] on any signature, schema, checksum, byte-size, archive-safety,
/// binary-format, missing-file, or unexpected-file mismatch.
///
/// # Panics
///
/// Panics only if an internal postcondition on the verified target list fails.
pub fn run_verify_release(
    options: &VerifyReleaseOptions,
) -> Result<VerifyReleaseReport, ReleaseError> {
    Ok(verify_release_authenticated(options)?.report)
}

fn verify_release_authenticated(
    options: &VerifyReleaseOptions,
) -> Result<VerifiedReleaseBundle, ReleaseError> {
    refuse_symlink_if_present(&options.dir, "release directory")?;
    let (dir_tarballs, dir_zsyncs) = verify_release_dir_entries(&options.dir, options.channel)?;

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
    let sha256sums_signature_path = options.dir.join("SHA256SUMS.minisig");
    let sums = read_and_verify_sha256sums(
        &options.dir.join("SHA256SUMS"),
        &sha256sums_signature_path,
        &options.pubkey,
    )?;
    let verified_targets =
        verify_tarballs_against_manifest(options, &manifest, &sums.entries, &dir_tarballs)?;
    verify_zsync_sidecars(options, &manifest, &dir_zsyncs)?;
    assert_eq!(verified_targets.len(), sums.entries.len());

    let report = VerifyReleaseReport {
        dir: options.dir.clone(),
        channel: manifest.channel,
        version: manifest.xtoolbox.version.clone(),
        published_at: manifest.published_at.clone(),
        verified_targets,
        sha256sums_entries: sums.entries.len(),
        sha256sums_signature_path,
        ok: true,
    };
    Ok(VerifiedReleaseBundle {
        report,
        manifest,
        sha256sums_bytes: sums.raw_bytes,
        sha256sums_signature: sums.signature,
    })
}

/// Promotes an already-verified `nightly` release directory to `stable` in a distinct
/// `options.out_dir`, preserving `SHA256SUMS` unchanged, reusing verified `SHA256SUMS.minisig`
/// when signing with the same key (re-signing on key rotation), re-signing `manifest.json`,
/// writing a plaintext `stable/latest` version pointer, and self-verifying the staged bundle
/// before committing it to `options.out_dir`.
///
/// Preserves the exact verified target tarballs, `xtoolbox` release entry, managed
/// component pins (including `xsim.oci`), and `compat` matrix while promoting `channel`
/// from `nightly` to `stable`.
///
/// # Errors
///
/// Returns [`ReleaseError`] on unsafe paths, matching `from_dir`/`out_dir`, failed source
/// `nightly` verification, policy violation, signing error, staged bundle self-verification
/// failure, or commit/rollback I/O failure.
pub fn run_promote_release(
    options: &PromoteReleaseOptions,
) -> Result<PromoteReleaseReport, ReleaseError> {
    validate_promote_dirs(&options.from_dir, &options.out_dir)?;
    let verified_nightly = verify_release_authenticated(&VerifyReleaseOptions {
        dir: options.from_dir.clone(),
        channel: Channel::Nightly,
        pubkey: options.verify_pubkey.clone(),
        allow_loopback_http: options.verify.allow_loopback_http,
        verify_binary_format: options.verify.verify_binary_format,
        require_static_linux: options.verify.require_static_linux,
    })?;
    promote_from_verified_bundle(options, verified_nightly)
}

fn promote_from_verified_bundle(
    options: &PromoteReleaseOptions,
    verified_nightly: VerifiedReleaseBundle,
) -> Result<PromoteReleaseReport, ReleaseError> {
    validate_promote_dirs(&options.from_dir, &options.out_dir)?;
    let source_sums_bytes = verified_nightly.sha256sums_bytes;
    let source_sums_sig = verified_nightly.sha256sums_signature;
    let promoted = build_promoted_manifest(
        verified_nightly.manifest,
        options.published_at.as_deref(),
        options.verify.allow_loopback_http,
    )?;
    let mut manifest_bytes = serde_json::to_vec_pretty(&promoted).map_err(|err| {
        ReleaseError::SpecInvalid(format!("encode promoted manifest JSON: {err}"))
    })?;
    manifest_bytes.push(b'\n');

    let secret_key = load_unencrypted_secret_key(&options.secret_key)?;
    let (signature_text, public_key_base64) = sign_and_verify_manifest(
        &secret_key,
        &manifest_bytes,
        Channel::Stable,
        &promoted.xtoolbox.version,
        options.verify.allow_loopback_http,
        options.require_production_pubkey,
    )?;

    let tarballs = collect_promoted_tarballs(
        &options.from_dir,
        &verified_nightly.report.verified_targets,
        &promoted,
    )?;
    let reusable_sig =
        (options.verify_pubkey == public_key_base64).then_some(source_sums_sig.as_str());
    let mut stage_guard = TempDirGuard::create_in(parent_dir(&options.out_dir)?, "promote.tmp")?;
    let _report = write_release_bundle(
        stage_guard.path(),
        &secret_key,
        SignedManifestArtifacts {
            manifest: &promoted,
            manifest_bytes: &manifest_bytes,
            signature_text: &signature_text,
            public_key_base64: public_key_base64.clone(),
        },
        &tarballs,
        Sha256SumsMode::PreserveSource {
            sums_bytes: &source_sums_bytes,
            reusable_signature: reusable_sig,
        },
    )?;

    let verified_stable = verify_promoted_dir(stage_guard.path(), options, &public_key_base64)?;
    commit_promoted_stage_dir(&mut stage_guard, &options.out_dir, &tarballs)?;
    Ok(PromoteReleaseReport {
        source_dir: options.from_dir.clone(),
        out_dir: options.out_dir.clone(),
        from_channel: Channel::Nightly,
        to_channel: Channel::Stable,
        version: verified_stable.version,
        published_at: verified_stable.published_at,
        promoted_targets: verified_stable.verified_targets,
        public_key_base64,
        ok: true,
    })
}

fn verify_promoted_dir(
    dir: &Path,
    options: &PromoteReleaseOptions,
    public_key_base64: &str,
) -> Result<VerifyReleaseReport, ReleaseError> {
    let verify_out_pubkey = if options.require_production_pubkey {
        String::from(PRODUCTION_MINISIGN_PUBKEY)
    } else {
        public_key_base64.to_owned()
    };
    run_verify_release(&VerifyReleaseOptions {
        dir: dir.to_path_buf(),
        channel: Channel::Stable,
        pubkey: verify_out_pubkey,
        allow_loopback_http: options.verify.allow_loopback_http,
        verify_binary_format: options.verify.verify_binary_format,
        require_static_linux: options.verify.require_static_linux,
    })
}

struct CommittedFile {
    rel: PathBuf,
    had_previous: bool,
}

fn build_promoted_rel_files(tarballs: &[DiscoveredTarball]) -> Vec<PathBuf> {
    let mut rel_files = Vec::new();
    for item in tarballs {
        rel_files.push(PathBuf::from(&item.filename));
        if item.zsync_source_path.is_some() {
            rel_files.push(PathBuf::from(format!("{}.zsync", item.filename)));
        }
    }
    for name in [
        "SHA256SUMS",
        "SHA256SUMS.minisig",
        "manifest.json",
        "manifest.json.minisig",
    ] {
        rel_files.push(PathBuf::from(name));
    }
    rel_files.push(Path::new(Channel::Stable.as_str()).join("latest"));
    rel_files
}

pub(crate) fn strip_trailing_dot_and_slashes(path: &Path) -> PathBuf {
    let normalized: PathBuf = path.components().collect();
    if normalized.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        normalized
    }
}

fn path_exists_strict(path: &Path) -> Result<bool, ReleaseError> {
    let normalized = strip_trailing_dot_and_slashes(path);
    match fs::symlink_metadata(&normalized) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(ReleaseError::io("stat promoted path", path, &err)),
    }
}

fn stat_existing_dest(dest: &Path) -> Result<bool, ReleaseError> {
    let normalized = strip_trailing_dot_and_slashes(dest);
    match fs::symlink_metadata(&normalized) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ReleaseError::PathUnsafe {
            path: dest.to_path_buf(),
            reason: String::from("refusing symlink at promoted destination file"),
        }),
        Ok(meta) if meta.is_dir() => Err(ReleaseError::PathUnsafe {
            path: dest.to_path_buf(),
            reason: String::from("promoted destination file conflicts with a directory"),
        }),
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(ReleaseError::io(
            "stat promoted destination file",
            dest,
            &err,
        )),
    }
}

fn reject_stale_managed_release_files(
    normalized_out: &Path,
    rel_files: &[PathBuf],
) -> Result<(), ReleaseError> {
    let mut managed = Vec::with_capacity(RELEASE_TARGETS.len() * 2 + 1);
    for target in RELEASE_TARGETS {
        managed.push(PathBuf::from(format!("xtoolbox-{target}.tar.gz")));
        managed.push(PathBuf::from(format!("xtoolbox-{target}.tar.gz.zsync")));
    }
    managed.push(PathBuf::from(Channel::Nightly.as_str()));
    for candidate in managed {
        if !rel_files.contains(&candidate) && path_exists_strict(&normalized_out.join(&candidate))?
        {
            return Err(ReleaseError::PathUnsafe {
                path: normalized_out.join(&candidate),
                reason: format!(
                    "stale managed release entry '{}' in existing output directory is absent from the promoted bundle; remove it or promote into a clean directory",
                    candidate.display()
                ),
            });
        }
    }
    Ok(())
}

fn preflight_existing_dir_commit(
    out_dir: &Path,
    out_channel_dir: &Path,
    rel_files: &[PathBuf],
) -> Result<(), ReleaseError> {
    let normalized_out = strip_trailing_dot_and_slashes(out_dir);
    let out_meta = fs::symlink_metadata(&normalized_out)
        .map_err(|err| ReleaseError::io("stat promoted output directory", out_dir, &err))?;
    if out_meta.file_type().is_symlink() || !out_meta.is_dir() {
        return Err(ReleaseError::PathUnsafe {
            path: out_dir.to_path_buf(),
            reason: String::from("promoted output path must be a directory"),
        });
    }
    let normalized_channel = strip_trailing_dot_and_slashes(out_channel_dir);
    match fs::symlink_metadata(&normalized_channel) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(ReleaseError::PathUnsafe {
                path: out_channel_dir.to_path_buf(),
                reason: String::from("refusing symlink at channel directory"),
            });
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(ReleaseError::PathUnsafe {
                path: out_channel_dir.to_path_buf(),
                reason: String::from("promoted channel path must be a directory"),
            });
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(ReleaseError::io(
                "stat channel directory",
                out_channel_dir,
                &err,
            ));
        }
    }
    for rel in rel_files {
        let _exists = stat_existing_dest(&normalized_out.join(rel))?;
    }
    reject_stale_managed_release_files(&normalized_out, rel_files)?;
    Ok(())
}

struct RollbackReport {
    errors: Vec<String>,
    has_unrecovered_backups: bool,
}

struct ExistingDirCommitTxn<'a> {
    out_dir: &'a Path,
    backup_guard: TempDirGuard,
    committed: Vec<CommittedFile>,
    created_channel_dir: bool,
}

impl ExistingDirCommitTxn<'_> {
    fn rollback<F>(&mut self, rename_fn: &F) -> RollbackReport
    where
        F: Fn(&Path, &Path) -> std::io::Result<()>,
    {
        let mut errors = Vec::new();
        let mut has_unrecovered_backups = false;
        for entry in self.committed.iter().rev() {
            let dest = self.out_dir.join(&entry.rel);
            if entry.had_previous {
                let backup = self.backup_guard.path().join(&entry.rel);
                if let Err(err) = rename_fn(&backup, &dest) {
                    has_unrecovered_backups = true;
                    errors.push(format!("restore '{}': {err}", dest.display()));
                }
            } else if let Err(err) = fs::remove_file(&dest)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                errors.push(format!("remove '{}': {err}", dest.display()));
            }
        }
        let out_channel_dir = self.out_dir.join(Channel::Stable.as_str());
        if self.created_channel_dir
            && let Err(err) = fs::remove_dir(&out_channel_dir)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            errors.push(format!("remove '{}': {err}", out_channel_dir.display()));
        }
        if has_unrecovered_backups {
            self.backup_guard.disarm();
            sync_dir(&self.backup_guard.path().join(Channel::Stable.as_str()));
            sync_dir(self.backup_guard.path());
            if let Ok(parent) = parent_dir(self.out_dir) {
                sync_dir(parent);
            }
        }
        sync_dir(&out_channel_dir);
        sync_dir(self.out_dir);
        RollbackReport {
            errors,
            has_unrecovered_backups,
        }
    }

    fn fail<F>(&mut self, primary_err: ReleaseError, rename_fn: &F) -> ReleaseError
    where
        F: Fn(&Path, &Path) -> std::io::Result<()>,
    {
        let report = self.rollback(rename_fn);
        if report.errors.is_empty() {
            return primary_err;
        }
        let rollback_summary = report.errors.join("; ");
        let message = if report.has_unrecovered_backups {
            format!(
                "{primary_err}; rollback errors: {rollback_summary}; unrecovered originals preserved in '{}'",
                self.backup_guard.path().display()
            )
        } else {
            format!("{primary_err}; rollback errors: {rollback_summary}")
        };
        ReleaseError::Io {
            operation: "rollback promoted directory",
            path: self.out_dir.to_path_buf(),
            message,
        }
    }
}

fn commit_files_into_existing_dir<F>(
    stage_dir: &Path,
    out_dir: &Path,
    rel_files: &[PathBuf],
    rename_fn: F,
) -> Result<(), ReleaseError>
where
    F: Fn(&Path, &Path) -> std::io::Result<()>,
{
    let out_channel_dir = out_dir.join(Channel::Stable.as_str());
    preflight_existing_dir_commit(out_dir, &out_channel_dir, rel_files)?;
    let backup_guard = TempDirGuard::create_in(parent_dir(out_dir)?, "promote-backup.tmp")?;
    ensure_dir(&backup_guard.path().join(Channel::Stable.as_str()))?;

    let created_channel_dir = !path_exists_strict(&out_channel_dir)?;
    if created_channel_dir {
        fs::create_dir(&out_channel_dir)
            .map_err(|err| ReleaseError::io("create channel directory", &out_channel_dir, &err))?;
    }
    let mut txn = ExistingDirCommitTxn {
        out_dir,
        backup_guard,
        committed: Vec::with_capacity(rel_files.len()),
        created_channel_dir,
    };
    for rel in rel_files {
        let (src, dest, backup) = (
            stage_dir.join(rel),
            out_dir.join(rel),
            txn.backup_guard.path().join(rel),
        );
        let had_previous = match stat_existing_dest(&dest) {
            Ok(exists) => exists,
            Err(err) => return Err(txn.fail(err, &rename_fn)),
        };
        if had_previous && let Err(err) = rename_fn(&dest, &backup) {
            return Err(txn.fail(
                ReleaseError::io("backup existing promoted file", &dest, &err),
                &rename_fn,
            ));
        }
        if let Err(err) = rename_fn(&src, &dest) {
            if had_previous {
                txn.committed.push(CommittedFile {
                    rel: rel.clone(),
                    had_previous: true,
                });
            }
            return Err(txn.fail(
                ReleaseError::io("commit promoted file", &dest, &err),
                &rename_fn,
            ));
        }
        txn.committed.push(CommittedFile {
            rel: rel.clone(),
            had_previous,
        });
    }
    sync_dir(&out_channel_dir);
    sync_dir(out_dir);
    Ok(())
}

fn commit_promoted_stage_dir(
    stage_guard: &mut TempDirGuard,
    out_dir: &Path,
    tarballs: &[DiscoveredTarball],
) -> Result<(), ReleaseError> {
    refuse_symlink_if_present(out_dir, "promoted output directory")?;
    if !path_exists_strict(out_dir)? {
        fs::rename(stage_guard.path(), out_dir)
            .map_err(|err| ReleaseError::io("commit promoted directory", out_dir, &err))?;
        stage_guard.disarm();
        sync_dir(parent_dir(out_dir)?);
        return Ok(());
    }
    let rel_files = build_promoted_rel_files(tarballs);
    commit_files_into_existing_dir(stage_guard.path(), out_dir, &rel_files, |src, dst| {
        fs::rename(src, dst)
    })
}

fn validate_promote_dirs(from_dir: &Path, out_dir: &Path) -> Result<(), ReleaseError> {
    refuse_symlink_if_present(from_dir, "source nightly directory")?;
    refuse_symlink_if_present(out_dir, "promoted output directory")?;
    let from_canon = fs::canonicalize(from_dir)
        .map_err(|err| ReleaseError::io("canonicalize source nightly dir", from_dir, &err))?;
    if path_exists_strict(out_dir)? {
        if !out_dir.is_dir() {
            return Err(ReleaseError::PathUnsafe {
                path: out_dir.to_path_buf(),
                reason: String::from("promoted output path must be a directory"),
            });
        }
        let out_canon = fs::canonicalize(out_dir)
            .map_err(|err| ReleaseError::io("canonicalize promoted output dir", out_dir, &err))?;
        if from_canon == out_canon {
            return Err(ReleaseError::InvalidArgument(String::from(
                "promote requires distinct --from-dir and --out-dir directories",
            )));
        }
    }
    Ok(())
}

fn build_promoted_manifest(
    src: SignedManifest,
    published_at_override: Option<&str>,
    allow_loopback_http: bool,
) -> Result<SignedManifest, ReleaseError> {
    let mut url_errors = Vec::new();
    for (target, asset) in &src.xtoolbox.assets {
        if !is_allowed_download_url(&asset.url, allow_loopback_http) {
            url_errors.push(format!("{target}: {}", asset.url));
        }
    }
    if let Some(bad) = url_errors.first() {
        return Err(ReleaseError::SpecInvalid(format!(
            "disallowed URL in source manifest asset '{bad}'"
        )));
    }
    let promoted = SignedManifest {
        schema: src.schema,
        channel: Channel::Stable,
        published_at: resolve_published_at(published_at_override)?,
        xtoolbox: src.xtoolbox,
        components: src.components,
        compat: src.compat,
        advisories: src.advisories,
    };
    enforce_manifest_policy(&promoted)?;
    Ok(promoted)
}

fn collect_promoted_tarballs(
    from_dir: &Path,
    targets: &[String],
    manifest: &SignedManifest,
) -> Result<Vec<DiscoveredTarball>, ReleaseError> {
    let mut out = Vec::with_capacity(targets.len());
    for target in targets {
        let asset = manifest.xtoolbox.assets.get(target).ok_or_else(|| {
            ReleaseError::VerificationFailed(format!(
                "source manifest missing promoted target '{target}'"
            ))
        })?;
        let filename = format!("xtoolbox-{target}.tar.gz");
        let zsync_candidate = from_dir.join(format!("{filename}.zsync"));
        let zsync_source_path = zsync_candidate.is_file().then_some(zsync_candidate);
        out.push(DiscoveredTarball {
            filename: filename.clone(),
            source_path: from_dir.join(filename),
            sha256: asset.sha256.clone(),
            zsync_source_path,
        });
    }
    Ok(out)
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

/// Returns `true` if `raw` is a valid `YYYY-MM-DDTHH:MM:SSZ` UTC timestamp with
/// calendar-accurate day counts (including Gregorian leap years) and seconds in `00..=59`.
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
    let parse_digits = |start: usize, len: usize| -> Option<u32> {
        let slice = raw.get(start..start.checked_add(len)?)?;
        if !slice.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        slice.parse::<u32>().ok()
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_digits(0, 4),
        parse_digits(5, 2),
        parse_digits(8, 2),
        parse_digits(11, 2),
        parse_digits(14, 2),
        parse_digits(17, 2),
    ) else {
        return false;
    };
    let max_day = days_in_month(year, month);
    max_day > 0 && (1..=max_day).contains(&day) && hour <= 23 && minute <= 59 && second <= 59
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let is_leap =
                (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
            if is_leap { 29 } else { 28 }
        }
        _ => 0,
    }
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

    let hex = format!("{:x}", hasher.finalize());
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
    let normalized = strip_trailing_dot_and_slashes(path);
    match fs::symlink_metadata(&normalized) {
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

    let mut temp_guard = TempFileGuard::new(sibling_temp_path(parent, path, "tmp"));
    let mut file = open_new_temp_file(temp_guard.path(), secret_mode)?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .map_err(|err| ReleaseError::io("write temp file", temp_guard.path(), &err))?;
    drop(file);
    set_file_mode(temp_guard.path(), secret_mode)?;

    if force {
        refuse_symlink_if_present(path, "target file")?;
        fs::rename(temp_guard.path(), path)
            .map_err(|err| ReleaseError::io("commit file", path, &err))?;
        temp_guard.disarm();
    } else {
        fs::hard_link(temp_guard.path(), path)
            .map_err(|err| ReleaseError::io("commit file", path, &err))?;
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
    let out_file = open_new_temp_file(out_temp_path, false)?;
    let written = write_deterministic_rsyncable_tar_gz(
        bin_path,
        RELEASE_ARCHIVE_ENTRY_PATH,
        out_file,
        out_temp_path,
        RELEASE_BIN_BYTES_MAX,
    )?;
    if written != binary_bytes {
        return Err(ReleaseError::ArchiveInvalid {
            path: bin_path.to_path_buf(),
            message: String::from("input binary size changed while packaging"),
        });
    }
    Ok(())
}

fn verify_packaged_tarball(
    tarball_path: &Path,
    expected_binary_bytes: Option<u64>,
) -> Result<(String, u64), ReleaseError> {
    let (sha256, compressed_bytes) = hash_file_streaming(tarball_path, RELEASE_TARBALL_BYTES_MAX)?;
    if compressed_bytes == 0 {
        return Err(ReleaseError::ArchiveInvalid {
            path: tarball_path.to_path_buf(),
            message: String::from("tarball is empty"),
        });
    }
    extract_and_verify_tarball(tarball_path, expected_binary_bytes, None)?;
    Ok((sha256, compressed_bytes))
}

struct BinaryFormatCheck<'a> {
    target: &'a str,
    verify_binary_format: bool,
    require_static_linux: bool,
}

#[expect(
    clippy::disallowed_methods,
    reason = "uses OS temp_dir so read-only release directories can still be verified"
)]
fn extract_and_verify_tarball(
    tarball_path: &Path,
    expected_binary_bytes: Option<u64>,
    format_check: Option<&BinaryFormatCheck<'_>>,
) -> Result<(), ReleaseError> {
    inspect_single_binary_tarball(tarball_path)?;

    let verify_dir = TempDirGuard::create_in(&std::env::temp_dir(), "xtoolbox-verify")?;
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
    if let Some(check) = format_check {
        verify_extracted_binary_format(
            &extracted_bin,
            check.target,
            check.verify_binary_format,
            check.require_static_linux,
        )?;
    }
    Ok(())
}

fn inspect_single_binary_tarball(tarball_path: &Path) -> Result<(), ReleaseError> {
    let file = File::open(tarball_path)
        .map_err(|err| ReleaseError::io("open tarball", tarball_path, &err))?;
    let limited_gz = GzDecoder::new(file)
        .take(RELEASE_BIN_BYTES_MAX.saturating_add(TAR_DECOMPRESS_OVERHEAD_BYTES));
    let mut archive = Archive::new(limited_gz);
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
        validate_single_tar_entry(tarball_path, &entry)?;
    }
    if count != 1 {
        return Err(ReleaseError::ArchiveInvalid {
            path: tarball_path.to_path_buf(),
            message: String::from("tarball contains no entries"),
        });
    }
    Ok(())
}

fn validate_single_tar_entry<R: Read>(
    tarball_path: &Path,
    entry: &tar::Entry<'_, R>,
) -> Result<(), ReleaseError> {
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
    let entry_size = entry
        .header()
        .size()
        .map_err(|err| ReleaseError::ArchiveInvalid {
            path: tarball_path.to_path_buf(),
            message: format!("invalid tar entry size: {err}"),
        })?;
    if entry_size == 0 || entry_size > RELEASE_BIN_BYTES_MAX {
        return Err(ReleaseError::ArchiveInvalid {
            path: tarball_path.to_path_buf(),
            message: format!(
                "bin/xtoolbox entry size ({entry_size} bytes) must be in 1..={RELEASE_BIN_BYTES_MAX}"
            ),
        });
    }
    let mode = entry.header().mode().unwrap_or(0);
    if (mode & 0o111) == 0 {
        return Err(ReleaseError::ArchiveInvalid {
            path: tarball_path.to_path_buf(),
            message: String::from("bin/xtoolbox entry must be executable"),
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
            Ok(trimmed.to_owned())
        }
        _ => Ok(format_rfc3339_utc(unix_timestamp_secs())),
    }
}

struct DiscoveredTarball {
    filename: String,
    source_path: PathBuf,
    sha256: String,
    zsync_source_path: Option<PathBuf>,
}

fn collect_xtoolbox_assets(
    spec: &ReleaseSpec,
    artifacts_dir: Option<&Path>,
) -> Result<(BTreeMap<String, AssetSpec>, Vec<DiscoveredTarball>), ReleaseError> {
    let mut assets = spec.xtoolbox_assets.clone();
    let mut discovered = Vec::new();
    let base_url = spec.release_base_url.trim_end_matches('/');

    if let Some(dir) = artifacts_dir {
        refuse_symlink_if_present(dir, "artifacts directory")?;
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
                    let (sha256, bytes) = verify_packaged_tarball(&candidate, None)?;
                    let url = format!("{base_url}/{}/{filename}", spec.version);
                    let (zsync_url, zsync_source_path) = inspect_optional_zsync_sidecar(
                        dir,
                        &filename,
                        base_url,
                        &spec.version,
                        bytes,
                    )?;
                    assets.insert(
                        target.to_owned(),
                        AssetSpec {
                            url,
                            sha256: sha256.clone(),
                            bytes,
                            zsync: zsync_url,
                            sig: None,
                        },
                    );
                    discovered.push(DiscoveredTarball {
                        filename,
                        source_path: candidate,
                        sha256,
                        zsync_source_path,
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
    if manifest.channel == Channel::Stable && is_prerelease_version(&manifest.xtoolbox.version) {
        return Err(ReleaseError::SpecInvalid(format!(
            "stable channel manifest must not publish prerelease xtoolbox version '{}'",
            manifest.xtoolbox.version
        )));
    }
    if let Err(err) = manifest.check_min_version(&manifest.xtoolbox.version) {
        return Err(ReleaseError::SpecInvalid(format!(
            "published xtoolbox version '{}' cannot satisfy min_version_to_apply '{}': {err}",
            manifest.xtoolbox.version, manifest.xtoolbox.min_version_to_apply
        )));
    }
    if let Some(xsim) = &manifest.components.xsim {
        validate_xsim_policy(xsim)?;
    }
    for (target, asset) in &manifest.xtoolbox.assets {
        validate_manifest_asset("xtoolbox", target, asset)?;
    }
    for (component, entry) in [
        ("xtool", manifest.components.xtool.as_ref()),
        ("swift", manifest.components.swift.as_ref()),
        ("xsim", manifest.components.xsim.as_ref()),
        ("xdev", manifest.components.xdev.as_ref()),
    ] {
        if let Some(entry) = entry {
            for (target, asset) in &entry.assets {
                validate_manifest_asset(component, target, asset)?;
            }
        }
    }
    Ok(())
}

fn validate_xsim_policy(
    xsim: &xtoolbox_core::manifest::ComponentEntry,
) -> Result<(), ReleaseError> {
    if xsim.status == ComponentStatus::Stable {
        if xsim.assets.is_empty() {
            return Err(ReleaseError::SpecInvalid(String::from(
                "stable xsim component must include platform host assets",
            )));
        }
        if xsim.oci.is_none() {
            return Err(ReleaseError::SpecInvalid(String::from(
                "stable xsim component must include pinned oci metadata",
            )));
        }
    }
    if let Some(oci) = &xsim.oci {
        let hex_digest = oci.digest.strip_prefix("sha256:").unwrap_or("");
        if is_placeholder_sha256(hex_digest) || is_placeholder_sha256(&oci.image_id) {
            return Err(ReleaseError::SpecInvalid(String::from(
                "xsim.oci contains placeholder digest or image_id",
            )));
        }
        if let Some(url) = &oci.gpl_source_url {
            reject_apple_artifact_url("xsim.oci.gpl_source_url", url)?;
        }
        if let Some(sha) = &oci.gpl_source_sha256
            && is_placeholder_sha256(sha)
        {
            return Err(ReleaseError::SpecInvalid(String::from(
                "xsim.oci.gpl_source_sha256 contains placeholder digest",
            )));
        }
    }
    Ok(())
}

fn validate_manifest_asset(
    component: &str,
    target: &str,
    asset: &AssetSpec,
) -> Result<(), ReleaseError> {
    let label = format!("{component}.{target}");
    if asset.bytes <= 1 {
        return Err(ReleaseError::SpecInvalid(format!(
            "asset '{label}' has placeholder byte size ({}); populate verified upstream size",
            asset.bytes
        )));
    }
    if is_placeholder_sha256(&asset.sha256) {
        return Err(ReleaseError::SpecInvalid(format!(
            "asset '{label}' has placeholder SHA-256 digest; populate verified upstream hash"
        )));
    }
    reject_apple_artifact_url(&label, &asset.url)?;
    if let Some(zsync) = &asset.zsync {
        reject_apple_artifact_url(&format!("{label}.zsync"), zsync)?;
    }
    if let Some(sig) = &asset.sig {
        reject_apple_artifact_url(&format!("{label}.sig"), sig)?;
    }
    Ok(())
}

fn is_placeholder_sha256(digest: &str) -> bool {
    let mut zero_prefix = 0usize;
    for byte in digest.bytes().take(PLACEHOLDER_ZERO_PREFIX_LEN) {
        if byte == b'0' {
            zero_prefix += 1;
        } else {
            break;
        }
    }
    zero_prefix >= PLACEHOLDER_ZERO_PREFIX_LEN
}

fn reject_apple_artifact_url(target: &str, url: &str) -> Result<(), ReleaseError> {
    let clean = url.split(['?', '#']).next().unwrap_or(url);
    let path = Path::new(clean);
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

#[expect(
    clippy::disallowed_methods,
    reason = "CI signing seam: reads signing secret from explicit --secret-key-env variable"
)]
fn load_unencrypted_secret_key(
    source: &SecretKeySource,
) -> Result<RedactedSecretKey, ReleaseError> {
    match source {
        SecretKeySource::File(path) => {
            refuse_symlink_if_present(path, "secret key file")?;
            let bytes = Zeroizing::new(read_bounded(path, SECRET_KEY_BYTES_MAX)?);
            let text = std::str::from_utf8(&bytes).map_err(|_| {
                ReleaseError::Crypto(format!(
                    "secret key file '{}' is not valid UTF-8",
                    path.display()
                ))
            })?;
            parse_unencrypted_secret_key(text)
        }
        SecretKeySource::EnvVar(name) => {
            if name.trim().is_empty() {
                return Err(ReleaseError::InvalidArgument(String::from(
                    "secret key environment variable name must not be empty",
                )));
            }
            let val = Zeroizing::new(std::env::var(name).map_err(|_| {
                ReleaseError::Crypto(format!(
                    "secret key environment variable '{name}' is not set"
                ))
            })?);
            parse_unencrypted_secret_key(&val)
        }
    }
}

fn parse_unencrypted_secret_key(raw_text: &str) -> Result<RedactedSecretKey, ReleaseError> {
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
    require_production_pubkey: bool,
) -> Result<(String, String), ReleaseError> {
    let pk = PublicKey::from_secret_key(&secret_key.0)
        .map_err(|err| ReleaseError::Crypto(format!("derive public key: {err}")))?;
    let pubkey_b64 = pk.to_base64();
    if require_production_pubkey && pubkey_b64 != PRODUCTION_MINISIGN_PUBKEY {
        return Err(ReleaseError::Crypto(String::from(
            "signing key public key does not match compiled-in PRODUCTION_MINISIGN_PUBKEY",
        )));
    }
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
    let verify_key = if require_production_pubkey {
        PRODUCTION_MINISIGN_PUBKEY
    } else {
        &pubkey_b64
    };
    let parsed =
        verify_and_parse_manifest(manifest_bytes, &sig_text, verify_key, allow_loopback_http)?;
    assert_eq!(parsed.channel, channel);
    assert_eq!(parsed.xtoolbox.version, version);
    Ok((sig_text, pubkey_b64))
}

struct SignedManifestArtifacts<'a> {
    manifest: &'a SignedManifest,
    manifest_bytes: &'a [u8],
    signature_text: &'a str,
    public_key_base64: String,
}

#[derive(Clone, Copy)]
enum Sha256SumsMode<'a> {
    GenerateAndSign,
    PreserveSource {
        sums_bytes: &'a [u8],
        reusable_signature: Option<&'a str>,
    },
}

fn stage_discovered_tarballs(
    out_dir: &Path,
    discovered: &[DiscoveredTarball],
    collect_sums: bool,
) -> Result<String, ReleaseError> {
    let mut sums_text = String::new();
    for item in discovered {
        copy_artifact_if_needed(
            &item.source_path,
            &out_dir.join(&item.filename),
            RELEASE_TARBALL_BYTES_MAX,
        )?;
        if let Some(zsync_src) = &item.zsync_source_path {
            copy_artifact_if_needed(
                zsync_src,
                &out_dir.join(format!("{}.zsync", item.filename)),
                ZSYNC_CONTROL_BYTES_MAX,
            )?;
        }
        if collect_sums {
            sums_text.push_str(&item.sha256);
            sums_text.push_str("  ");
            sums_text.push_str(&item.filename);
            sums_text.push('\n');
        }
    }
    Ok(sums_text)
}

fn write_release_bundle(
    out_dir: &Path,
    secret_key: &RedactedSecretKey,
    artifacts: SignedManifestArtifacts<'_>,
    discovered: &[DiscoveredTarball],
    sums_mode: Sha256SumsMode<'_>,
) -> Result<BuildManifestReport, ReleaseError> {
    let SignedManifestArtifacts {
        manifest,
        manifest_bytes,
        signature_text,
        public_key_base64,
    } = artifacts;
    ensure_dir(out_dir)?;
    let manifest_path = out_dir.join("manifest.json");
    let signature_path = out_dir.join("manifest.json.minisig");
    let channel_dir = out_dir.join(manifest.channel.as_str());
    refuse_symlink_if_present(&channel_dir, "channel directory")?;
    let latest_path = channel_dir.join("latest");
    refuse_symlink_if_present(&manifest_path, "manifest.json")?;
    refuse_symlink_if_present(&signature_path, "manifest.json.minisig")?;
    refuse_symlink_if_present(&latest_path, "latest pointer")?;

    let (sha256sums_path, sha256sums_signature_path) = if discovered.is_empty() {
        (None, None)
    } else {
        let sums_text = stage_discovered_tarballs(
            out_dir,
            discovered,
            matches!(sums_mode, Sha256SumsMode::GenerateAndSign),
        )?;
        let (sums_bytes, reusable_signature) = match sums_mode {
            Sha256SumsMode::GenerateAndSign => (sums_text.as_bytes(), None),
            Sha256SumsMode::PreserveSource {
                sums_bytes,
                reusable_signature,
            } => (sums_bytes, reusable_signature),
        };
        let (sums_path, sig_path) = write_signed_sha256sums(
            out_dir,
            sums_bytes,
            reusable_signature,
            secret_key,
            &public_key_base64,
        )?;
        (Some(sums_path), Some(sig_path))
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
        sha256sums_signature_path,
        public_key_base64,
        xtoolbox_targets,
    })
}

fn write_signed_sha256sums(
    out_dir: &Path,
    sums: &[u8],
    reusable_signature: Option<&str>,
    secret_key: &RedactedSecretKey,
    pubkey: &str,
) -> Result<(PathBuf, PathBuf), ReleaseError> {
    let sums_path = out_dir.join("SHA256SUMS");
    let sig_path = out_dir.join("SHA256SUMS.minisig");
    refuse_symlink_if_present(&sums_path, "SHA256SUMS")?;
    refuse_symlink_if_present(&sig_path, "SHA256SUMS.minisig")?;
    let signature = if let Some(existing_sig) = reusable_signature {
        verify_sha256sums_signature(sums, existing_sig, pubkey)?;
        existing_sig.to_owned()
    } else {
        let fresh = minisign::sign(
            None,
            &secret_key.0,
            Cursor::new(sums),
            Some("xtoolbox SHA256SUMS"),
            None,
        )
        .map_err(|err| ReleaseError::Crypto(format!("sign SHA256SUMS: {err}")))?
        .to_string();
        verify_sha256sums_signature(sums, &fresh, pubkey)?;
        fresh
    };
    write_atomic(&sums_path, sums)?;
    write_atomic(&sig_path, signature.as_bytes())?;
    Ok((sums_path, sig_path))
}

fn copy_reader_bounded(
    reader: &mut impl Read,
    writer: &mut File,
    source: &Path,
    temp_path: &Path,
    max_bytes: u64,
) -> Result<u64, ReleaseError> {
    let mut buffer = vec![0u8; IO_BUFFER_BYTES];
    let mut total_bytes: u64 = 0;
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|err| ReleaseError::io("read artifact", source, &err))?;
        if count == 0 {
            return Ok(total_bytes);
        }
        let chunk_len = u64::try_from(count).unwrap_or(u64::MAX);
        total_bytes =
            total_bytes
                .checked_add(chunk_len)
                .ok_or_else(|| ReleaseError::ArchiveInvalid {
                    path: source.to_path_buf(),
                    message: String::from("file byte count overflow"),
                })?;
        if total_bytes > max_bytes {
            return Err(ReleaseError::ArchiveInvalid {
                path: source.to_path_buf(),
                message: format!("file exceeds maximum allowed size of {max_bytes} bytes"),
            });
        }
        let slice = buffer.get(..count).unwrap_or(&[]);
        writer
            .write_all(slice)
            .map_err(|err| ReleaseError::io("write artifact copy", temp_path, &err))?;
    }
}

fn copy_artifact_if_needed(source: &Path, dest: &Path, max_bytes: u64) -> Result<(), ReleaseError> {
    refuse_symlink_if_present(source, "source artifact")?;
    refuse_symlink_if_present(dest, "destination artifact")?;
    let src_canon =
        fs::canonicalize(source).map_err(|err| ReleaseError::io("canonicalize", source, &err))?;
    if dest.exists() {
        let dst_canon =
            fs::canonicalize(dest).map_err(|err| ReleaseError::io("canonicalize", dest, &err))?;
        if src_canon == dst_canon {
            return Ok(());
        }
    }
    let mut reader =
        File::open(source).map_err(|err| ReleaseError::io("open artifact", source, &err))?;
    let meta = reader
        .metadata()
        .map_err(|err| ReleaseError::io("stat artifact", source, &err))?;
    if !meta.is_file() {
        return Err(ReleaseError::PathUnsafe {
            path: source.to_path_buf(),
            reason: String::from("source artifact must be a regular file"),
        });
    }
    if meta.len() > max_bytes {
        return Err(ReleaseError::ArchiveInvalid {
            path: source.to_path_buf(),
            message: format!("file exceeds maximum allowed size of {max_bytes} bytes"),
        });
    }
    let parent = parent_dir(dest)?;
    let mut temp_guard = TempFileGuard::new(sibling_temp_path(parent, dest, "copy.tmp"));
    let mut writer = open_new_temp_file(temp_guard.path(), false)?;
    copy_reader_bounded(
        &mut reader,
        &mut writer,
        source,
        temp_guard.path(),
        max_bytes,
    )?;
    writer
        .sync_all()
        .map_err(|err| ReleaseError::io("sync artifact copy", temp_guard.path(), &err))?;
    drop(writer);
    fs::rename(temp_guard.path(), dest)
        .map_err(|err| ReleaseError::io("rename artifact copy", dest, &err))?;
    temp_guard.disarm();
    sync_dir(parent);
    Ok(())
}

fn verify_latest_pointer(
    release_dir: &Path,
    channel: Channel,
    expected_version: &str,
) -> Result<(), ReleaseError> {
    let channel_dir = release_dir.join(channel.as_str());
    refuse_symlink_if_present(&channel_dir, "channel directory")?;
    let latest_path = channel_dir.join("latest");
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

fn verify_sha256sums_signature(
    sums: &[u8],
    signature: &str,
    pubkey: &str,
) -> Result<(), ReleaseError> {
    // The minisign decoder ignores trailing lines and the untrusted comment prefix.
    if !signature.starts_with("untrusted comment: ") || signature.lines().count() != 4 {
        return Err(ReleaseError::VerificationFailed(String::from(
            "malformed SHA256SUMS.minisig",
        )));
    }
    verify_manifest_signature(sums, signature, pubkey).map_err(|err| {
        ReleaseError::VerificationFailed(format!("invalid SHA256SUMS.minisig: {err}"))
    })
}

fn read_and_verify_sha256sums(
    path: &Path,
    signature_path: &Path,
    pubkey: &str,
) -> Result<VerifiedSha256Sums, ReleaseError> {
    refuse_symlink_if_present(path, "SHA256SUMS")?;
    refuse_symlink_if_present(signature_path, "SHA256SUMS.minisig")?;
    let bytes = read_bounded(path, SHA256SUMS_BYTES_MAX)?;
    let sig_bytes = read_bounded(signature_path, MINISIG_BYTES_MAX).map_err(|err| {
        ReleaseError::VerificationFailed(format!("cannot read SHA256SUMS.minisig: {err}"))
    })?;
    let signature = String::from_utf8(sig_bytes).map_err(|err| {
        ReleaseError::VerificationFailed(format!("SHA256SUMS.minisig is not UTF-8: {err}"))
    })?;
    verify_sha256sums_signature(&bytes, &signature, pubkey)?;
    let text = String::from_utf8(bytes)
        .map_err(|err| ReleaseError::VerificationFailed(format!("SHA256SUMS not UTF-8: {err}")))?;

    let mut entries = BTreeMap::new();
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
        if entries
            .insert(filename.to_owned(), digest.to_owned())
            .is_some()
        {
            return Err(ReleaseError::VerificationFailed(format!(
                "duplicate SHA256SUMS entry for '{filename}'"
            )));
        }
    }
    if entries.is_empty() {
        return Err(ReleaseError::VerificationFailed(String::from(
            "SHA256SUMS contains no entries",
        )));
    }
    Ok(VerifiedSha256Sums {
        raw_bytes: text.into_bytes(),
        signature,
        entries,
    })
}

fn verify_tarballs_against_manifest(
    options: &VerifyReleaseOptions,
    manifest: &SignedManifest,
    sums: &BTreeMap<String, String>,
    dir_tarballs: &BTreeSet<String>,
) -> Result<Vec<String>, ReleaseError> {
    let sum_names: BTreeSet<String> = sums.keys().cloned().collect();
    if *dir_tarballs != sum_names {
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
        verify_single_release_tarball(options, filename, target, expected_sum, asset)?;
        verified_targets.push(target.to_owned());
    }

    if verified_targets.len() != manifest.xtoolbox.assets.len() {
        return Err(ReleaseError::VerificationFailed(String::from(
            "manifest.xtoolbox.assets contains targets missing from SHA256SUMS",
        )));
    }
    verified_targets.sort();
    Ok(verified_targets)
}

fn verify_single_release_tarball(
    options: &VerifyReleaseOptions,
    filename: &str,
    target: &str,
    expected_sum: &str,
    asset: &AssetSpec,
) -> Result<(), ReleaseError> {
    let tarball_path = options.dir.join(filename);
    refuse_symlink_if_present(&tarball_path, filename)?;

    // Verify compressed size and SHA-256 BEFORE decompressing or extracting any tarball.
    let (actual_sha, actual_bytes) = hash_file_streaming(&tarball_path, RELEASE_TARBALL_BYTES_MAX)?;
    if actual_bytes == 0 {
        return Err(ReleaseError::ArchiveInvalid {
            path: tarball_path,
            message: String::from("tarball is empty"),
        });
    }
    if actual_bytes != asset.bytes {
        return Err(ReleaseError::VerificationFailed(format!(
            "manifest byte-size mismatch for '{target}': expected {}, got {actual_bytes}",
            asset.bytes
        )));
    }
    if actual_sha != expected_sum {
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

    let format_check = if options.verify_binary_format || options.require_static_linux {
        Some(BinaryFormatCheck {
            target,
            verify_binary_format: options.verify_binary_format,
            require_static_linux: options.require_static_linux,
        })
    } else {
        None
    };
    extract_and_verify_tarball(&tarball_path, None, format_check.as_ref())
}

fn verify_release_dir_entries(
    release_dir: &Path,
    channel: Channel,
) -> Result<(BTreeSet<String>, BTreeSet<String>), ReleaseError> {
    let entries = fs::read_dir(release_dir)
        .map_err(|err| ReleaseError::io("list release dir", release_dir, &err))?;
    let mut found_tarballs = BTreeSet::new();
    let mut found_zsyncs = BTreeSet::new();
    for (count, entry_res) in entries.enumerate() {
        if count >= 256 {
            return Err(ReleaseError::VerificationFailed(String::from(
                "release directory exceeds 256-entry safety cap",
            )));
        }
        let entry =
            entry_res.map_err(|err| ReleaseError::io("read release entry", release_dir, &err))?;
        let file_type = entry
            .file_type()
            .map_err(|err| ReleaseError::io("stat release entry", entry.path(), &err))?;
        if file_type.is_symlink() {
            return Err(ReleaseError::PathUnsafe {
                path: entry.path(),
                reason: String::from("refusing symlink inside release directory"),
            });
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(ReleaseError::VerificationFailed(String::from(
                "release directory contains non-UTF-8 entry name",
            )));
        };
        classify_release_entry(
            release_dir,
            &name,
            file_type,
            channel,
            &mut found_tarballs,
            &mut found_zsyncs,
        )?;
    }
    Ok((found_tarballs, found_zsyncs))
}

fn classify_release_entry(
    release_dir: &Path,
    name: &str,
    file_type: fs::FileType,
    channel: Channel,
    found_tarballs: &mut BTreeSet<String>,
    found_zsyncs: &mut BTreeSet<String>,
) -> Result<(), ReleaseError> {
    match name {
        "manifest.json" | "manifest.json.minisig" | "SHA256SUMS" | "SHA256SUMS.minisig" => {
            if !file_type.is_file() {
                return Err(ReleaseError::VerificationFailed(format!(
                    "expected '{name}' in '{}' to be a regular file",
                    release_dir.display()
                )));
            }
            Ok(())
        }
        other if other == channel.as_str() => {
            if !file_type.is_dir() {
                return Err(ReleaseError::VerificationFailed(format!(
                    "expected channel entry '{other}' in '{}' to be a directory",
                    release_dir.display()
                )));
            }
            Ok(())
        }
        other if target_from_archive_filename(other).is_some() => {
            if !file_type.is_file() {
                return Err(ReleaseError::VerificationFailed(format!(
                    "expected tarball '{other}' in '{}' to be a regular file",
                    release_dir.display()
                )));
            }
            found_tarballs.insert(other.to_owned());
            Ok(())
        }
        other if target_from_zsync_filename(other).is_some() => {
            if !file_type.is_file() {
                return Err(ReleaseError::VerificationFailed(format!(
                    "expected zsync file '{other}' in '{}' to be a regular file",
                    release_dir.display()
                )));
            }
            found_zsyncs.insert(other.to_owned());
            Ok(())
        }
        unexpected => Err(ReleaseError::VerificationFailed(format!(
            "unexpected entry '{unexpected}' in release directory '{}'",
            release_dir.display()
        ))),
    }
}

fn verify_extracted_binary_format(
    bin_path: &Path,
    target: &str,
    verify_binary_format: bool,
    require_static_linux: bool,
) -> Result<(), ReleaseError> {
    match target {
        "linux-x86_64" => {
            if verify_binary_format || require_static_linux {
                verify_elf64_binary(bin_path, target, ELF_MACHINE_X86_64, require_static_linux)?;
            }
            Ok(())
        }
        "linux-aarch64" => {
            if verify_binary_format || require_static_linux {
                verify_elf64_binary(bin_path, target, ELF_MACHINE_AARCH64, require_static_linux)?;
            }
            Ok(())
        }
        "macos-x86_64" => {
            if verify_binary_format {
                verify_macho_binary(bin_path, target, MACHO_CPU_TYPE_X86_64)?;
            }
            Ok(())
        }
        "macos-aarch64" => {
            if verify_binary_format {
                verify_macho_binary(bin_path, target, MACHO_CPU_TYPE_ARM64)?;
            }
            Ok(())
        }
        other => Err(ReleaseError::VerificationFailed(format!(
            "unsupported target '{other}' for binary format verification"
        ))),
    }
}

fn verify_elf64_binary(
    bin_path: &Path,
    target: &str,
    expected_machine: u16,
    require_static_linux: bool,
) -> Result<(), ReleaseError> {
    let mut file = File::open(bin_path)
        .map_err(|err| ReleaseError::io("open extracted bin", bin_path, &err))?;
    let file_len = file
        .metadata()
        .map_err(|err| ReleaseError::io("stat extracted bin", bin_path, &err))?
        .len();
    let mut header = [0u8; ELF_HEADER_BYTES];
    file.read_exact(&mut header).map_err(|_| {
        ReleaseError::VerificationFailed(format!(
            "binary for '{target}' is smaller than 64-byte ELF64 header"
        ))
    })?;
    if header.get(0..4) != Some(&[0x7f, b'E', b'L', b'F'])
        || header.get(4) != Some(&2)
        || header.get(5) != Some(&1)
    {
        return Err(ReleaseError::VerificationFailed(format!(
            "binary for '{target}' is not a 64-bit little-endian ELF executable"
        )));
    }
    let machine = read_u16_le(&header, 18, target)?;
    if machine != expected_machine {
        return Err(ReleaseError::VerificationFailed(format!(
            "ELF e_machine mismatch for '{target}': expected {expected_machine}, got {machine}"
        )));
    }
    if require_static_linux {
        verify_elf64_no_pt_interp(&mut file, file_len, &header, target)?;
    }
    Ok(())
}

fn verify_elf64_no_pt_interp(
    file: &mut File,
    file_len: u64,
    header: &[u8; ELF_HEADER_BYTES],
    target: &str,
) -> Result<(), ReleaseError> {
    let phoff = read_u64_le(header, 32, target)?;
    let phentsize = read_u16_le(header, 54, target)?;
    let phnum = read_u16_le(header, 56, target)?;
    if phnum == 0 || phnum > ELF_PHDR_COUNT_MAX || phentsize < ELF_PHDR_ENTRY_BYTES_MIN {
        return Err(ReleaseError::VerificationFailed(format!(
            "invalid ELF64 program header metadata for '{target}' (phnum={phnum}, phentsize={phentsize})"
        )));
    }
    let table_bytes_u64 = u64::from(phnum)
        .checked_mul(u64::from(phentsize))
        .ok_or_else(|| {
            ReleaseError::VerificationFailed(format!("ELF64 phdr size overflow for '{target}'"))
        })?;
    let table_end = phoff.checked_add(table_bytes_u64).ok_or_else(|| {
        ReleaseError::VerificationFailed(format!("ELF64 phdr offset overflow for '{target}'"))
    })?;
    let table_bytes = usize::try_from(table_bytes_u64).unwrap_or(usize::MAX);
    if phoff < ELF_HEADER_BYTES as u64
        || table_bytes > ELF_PHDR_TABLE_BYTES_MAX
        || table_end > file_len
    {
        return Err(ReleaseError::VerificationFailed(format!(
            "ELF64 program header table out of bounds for '{target}'"
        )));
    }
    file.seek(SeekFrom::Start(phoff)).map_err(|err| {
        ReleaseError::VerificationFailed(format!("seek ELF64 phdr table for '{target}': {err}"))
    })?;
    let mut table = vec![0u8; table_bytes];
    file.read_exact(&mut table).map_err(|err| {
        ReleaseError::VerificationFailed(format!("read ELF64 phdr table for '{target}': {err}"))
    })?;
    let stride = usize::from(phentsize);
    for idx in 0..usize::from(phnum) {
        let p_type = read_u32_le(&table, idx.saturating_mul(stride), target)?;
        if p_type == ELF_PT_INTERP {
            return Err(ReleaseError::VerificationFailed(format!(
                "Linux binary for '{target}' is dynamically linked (contains PT_INTERP)"
            )));
        }
    }
    Ok(())
}

fn verify_macho_binary(
    bin_path: &Path,
    target: &str,
    expected_cputype: u32,
) -> Result<(), ReleaseError> {
    let mut file = File::open(bin_path)
        .map_err(|err| ReleaseError::io("open extracted bin", bin_path, &err))?;
    let file_len = file
        .metadata()
        .map_err(|err| ReleaseError::io("stat extracted bin", bin_path, &err))?
        .len();
    let mut header = [0u8; 8];
    file.read_exact(&mut header).map_err(|_| {
        ReleaseError::VerificationFailed(format!(
            "binary for '{target}' is smaller than 8-byte Mach-O header"
        ))
    })?;
    match header.get(0..4) {
        Some(&[0xcf, 0xfa, 0xed, 0xfe]) => {
            let cpu = read_u32_le(&header, 4, target)?;
            verify_macho_cputype(target, cpu, expected_cputype)
        }
        Some(&[0xfe, 0xed, 0xfa, 0xcf]) => {
            let cpu = read_u32_be(&header, 4, target)?;
            verify_macho_cputype(target, cpu, expected_cputype)
        }
        Some(&[0xca, 0xfe, 0xba, 0xbe]) => {
            let nfat = read_u32_be(&header, 4, target)?;
            verify_macho_fat_binary(&mut file, file_len, nfat, 20, target, expected_cputype)
        }
        Some(&[0xca, 0xfe, 0xba, 0xbf]) => {
            let nfat = read_u32_be(&header, 4, target)?;
            verify_macho_fat_binary(&mut file, file_len, nfat, 32, target, expected_cputype)
        }
        _ => Err(ReleaseError::VerificationFailed(format!(
            "binary for '{target}' is not a valid 64-bit or fat Mach-O executable"
        ))),
    }
}

fn verify_macho_cputype(target: &str, actual: u32, expected: u32) -> Result<(), ReleaseError> {
    if actual != expected {
        return Err(ReleaseError::VerificationFailed(format!(
            "Mach-O cputype mismatch for '{target}': expected 0x{expected:08x}, got 0x{actual:08x}"
        )));
    }
    Ok(())
}

fn verify_macho_fat_binary(
    file: &mut File,
    file_len: u64,
    nfat: u32,
    entry_size: usize,
    target: &str,
    expected_cputype: u32,
) -> Result<(), ReleaseError> {
    if nfat == 0 || nfat > MACHO_FAT_ARCH_MAX {
        return Err(ReleaseError::VerificationFailed(format!(
            "invalid fat Mach-O architecture count ({nfat}) for '{target}'"
        )));
    }
    let count = usize::try_from(nfat).unwrap_or(0);
    let table_bytes = count.checked_mul(entry_size).ok_or_else(|| {
        ReleaseError::VerificationFailed(format!("fat Mach-O header overflow for '{target}'"))
    })?;
    let required_len = 8u64.checked_add(table_bytes as u64).ok_or_else(|| {
        ReleaseError::VerificationFailed(format!("fat Mach-O length overflow for '{target}'"))
    })?;
    if required_len > file_len {
        return Err(ReleaseError::VerificationFailed(format!(
            "fat Mach-O header truncated for '{target}'"
        )));
    }
    let mut table = vec![0u8; table_bytes];
    file.read_exact(&mut table).map_err(|err| {
        ReleaseError::VerificationFailed(format!(
            "read fat Mach-O arch table for '{target}': {err}"
        ))
    })?;
    for idx in 0..count {
        let cpu = read_u32_be(&table, idx.saturating_mul(entry_size), target)?;
        if cpu == expected_cputype {
            return Ok(());
        }
    }
    Err(ReleaseError::VerificationFailed(format!(
        "fat Mach-O binary for '{target}' does not contain expected cputype 0x{expected_cputype:08x}"
    )))
}

fn read_u16_le(buf: &[u8], offset: usize, target: &str) -> Result<u16, ReleaseError> {
    let end = offset.checked_add(2).ok_or_else(|| {
        ReleaseError::VerificationFailed(format!("binary header offset overflow for '{target}'"))
    })?;
    let bytes: [u8; 2] = buf
        .get(offset..end)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| {
            ReleaseError::VerificationFailed(format!("truncated binary header for '{target}'"))
        })?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], offset: usize, target: &str) -> Result<u32, ReleaseError> {
    let end = offset.checked_add(4).ok_or_else(|| {
        ReleaseError::VerificationFailed(format!("binary header offset overflow for '{target}'"))
    })?;
    let bytes: [u8; 4] = buf
        .get(offset..end)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| {
            ReleaseError::VerificationFailed(format!("truncated binary header for '{target}'"))
        })?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u32_be(buf: &[u8], offset: usize, target: &str) -> Result<u32, ReleaseError> {
    let end = offset.checked_add(4).ok_or_else(|| {
        ReleaseError::VerificationFailed(format!("binary header offset overflow for '{target}'"))
    })?;
    let bytes: [u8; 4] = buf
        .get(offset..end)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| {
            ReleaseError::VerificationFailed(format!("truncated binary header for '{target}'"))
        })?;
    Ok(u32::from_be_bytes(bytes))
}

fn read_u64_le(buf: &[u8], offset: usize, target: &str) -> Result<u64, ReleaseError> {
    let end = offset.checked_add(8).ok_or_else(|| {
        ReleaseError::VerificationFailed(format!("binary header offset overflow for '{target}'"))
    })?;
    let bytes: [u8; 8] = buf
        .get(offset..end)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| {
            ReleaseError::VerificationFailed(format!("truncated binary header for '{target}'"))
        })?;
    Ok(u64::from_le_bytes(bytes))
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

fn target_from_zsync_filename(filename: &str) -> Option<&'static str> {
    let archive_name = filename.strip_suffix(".zsync")?;
    target_from_archive_filename(archive_name)
}

fn inspect_optional_zsync_sidecar(
    dir: &Path,
    archive_filename: &str,
    base_url: &str,
    version: &str,
    expected_bytes: u64,
) -> Result<(Option<String>, Option<PathBuf>), ReleaseError> {
    let zsync_name = format!("{archive_filename}.zsync");
    let zsync_path = dir.join(&zsync_name);
    match fs::symlink_metadata(&zsync_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(ReleaseError::PathUnsafe {
                    path: zsync_path,
                    reason: String::from("zsync sidecar must be a regular non-symlink"),
                });
            }
            let raw = read_bounded(&zsync_path, ZSYNC_CONTROL_BYTES_MAX)?;
            let ctrl = ZsyncControl::parse(&raw)?;
            if ctrl.length != expected_bytes {
                return Err(ReleaseError::VerificationFailed(format!(
                    "zsync length {} for '{zsync_name}' does not match tarball size {expected_bytes}",
                    ctrl.length
                )));
            }
            let zsync_url = format!("{base_url}/{version}/{zsync_name}");
            Ok((Some(zsync_url), Some(zsync_path)))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok((None, None)),
        Err(err) => Err(ReleaseError::io("stat zsync sidecar", &zsync_path, &err)),
    }
}

fn verify_zsync_sidecars(
    options: &VerifyReleaseOptions,
    manifest: &SignedManifest,
    dir_zsyncs: &BTreeSet<String>,
) -> Result<(), ReleaseError> {
    for (target, asset) in &manifest.xtoolbox.assets {
        if let Some(url) = &asset.zsync {
            let name = format!("xtoolbox-{target}.tar.gz.zsync");
            if !is_allowed_download_url(url, options.allow_loopback_http)
                || !url.ends_with(&format!("/{name}"))
            {
                return Err(ReleaseError::VerificationFailed(format!(
                    "manifest zsync URL '{url}' for '{target}' is invalid"
                )));
            }
            if !dir_zsyncs.contains(&name) {
                return Err(ReleaseError::VerificationFailed(format!(
                    "missing advertised zsync sidecar '{name}'"
                )));
            }
        }
    }
    for zsync_name in dir_zsyncs {
        let target = target_from_zsync_filename(zsync_name).ok_or_else(|| {
            ReleaseError::VerificationFailed(format!("invalid zsync filename '{zsync_name}'"))
        })?;
        let asset = manifest.xtoolbox.assets.get(target).ok_or_else(|| {
            ReleaseError::VerificationFailed(format!(
                "zsync file '{zsync_name}' present without target '{target}' in manifest"
            ))
        })?;
        let path = options.dir.join(zsync_name);
        refuse_symlink_if_present(&path, zsync_name)?;
        let raw = read_bounded(&path, ZSYNC_CONTROL_BYTES_MAX)?;
        let ctrl = ZsyncControl::parse(&raw)?;
        if ctrl.length != asset.bytes {
            return Err(ReleaseError::VerificationFailed(format!(
                "zsync sidecar '{zsync_name}' length does not match manifest bytes"
            )));
        }
        let archive = format!("xtoolbox-{target}.tar.gz");
        // Reuse the core streaming SHA-1 implementation with the smallest block table.
        let actual = build_zsync_for_file(
            &options.dir.join(&archive),
            &ZsyncBuildOptions {
                url: archive,
                blocksize: xtoolbox_core::zsync::ZSYNC_BLOCKSIZE_MAX,
                ..ZsyncBuildOptions::default()
            },
        )?;
        if ctrl.length != actual.length {
            return Err(ReleaseError::VerificationFailed(format!(
                "zsync sidecar '{zsync_name}' length does not match packaged tarball"
            )));
        }
        if ctrl.sha1 != actual.sha1 {
            return Err(ReleaseError::VerificationFailed(format!(
                "zsync sidecar '{zsync_name}' SHA-1 does not match packaged tarball"
            )));
        }
    }
    Ok(())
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
    if let Ok(dir) = File::open(path)
        && let Err(_err) = dir.sync_all()
    {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, GzBuilder};
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::process::Command;
    use std::thread;
    use tar::{Builder, Header};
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
                            "sha256": "b1c2d3e4f5061728394a5b6c7d8e9f01a2b3c4d5e6f708192a3b4c5d6e7f8091",
                            "bytes": 4_194_304
                        }
                    }
                },
                "swift": {
                    "version": "6.4.0",
                    "status": "stable",
                    "assets": {
                        "linux-x86_64": {
                            "url": "https://download.swift.org/swiftly/linux/swiftly-x86_64.tar.gz",
                            "sha256": "c2d3e4f5061728394a5b6c7d8e9f01a2b3c4d5e6f708192a3b4c5d6e7f8091a2",
                            "bytes": 8_388_608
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
            ],
            "advisories": [{
                "component": "xtool",
                "known_bad": "<1.26.0",
                "min_known_good": "1.26.0",
                "reason": "known Apple sign-in failure"
            }]
        })
    }

    fn write_fake_binary(path: &Path, body: &[u8]) {
        fs::write(path, body).unwrap();
    }

    fn manifest_advisories(release_dir: &Path) -> serde_json::Value {
        let bytes = read_bounded(&release_dir.join("manifest.json"), MANIFEST_BYTES_MAX).unwrap();
        let mut manifest: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        manifest["advisories"].take()
    }

    #[test]
    fn rfc3339_utc_formatting_and_validation_cases() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(946_684_800), "2000-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_709_251_200), "2024-03-01T00:00:00Z");
        assert!(is_valid_rfc3339_utc("2026-12-03T12:34:56Z"));
        assert!(is_valid_rfc3339_utc("2024-02-29T23:59:59Z"));
        assert!(is_valid_rfc3339_utc("2000-02-29T00:00:00Z"));
        assert!(is_valid_rfc3339_utc("2026-04-30T23:59:59Z"));
        assert!(!is_valid_rfc3339_utc("2025-02-29T00:00:00Z"));
        assert!(!is_valid_rfc3339_utc("1900-02-29T00:00:00Z"));
        assert!(!is_valid_rfc3339_utc("2026-04-31T00:00:00Z"));
        assert!(!is_valid_rfc3339_utc("2026-06-31T00:00:00Z"));
        assert!(!is_valid_rfc3339_utc("2026-12-31T23:59:60Z"));
        assert!(!is_valid_rfc3339_utc("2026-00-10T00:00:00Z"));
        assert!(!is_valid_rfc3339_utc("2026-01-00T00:00:00Z"));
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
            out_dir: keys_dir,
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
            require_production_pubkey: false,
        })
        .unwrap();
        (keys, out_dir)
    }

    fn verify_opts(dir: PathBuf, pubkey: String) -> VerifyReleaseOptions {
        VerifyReleaseOptions {
            dir,
            channel: Channel::Stable,
            pubkey,
            allow_loopback_http: false,
            verify_binary_format: false,
            require_static_linux: false,
        }
    }

    #[test]
    fn verifies_sha256sums_signature_over_exact_bytes() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let (keys, out) = build_synthetic_release(dir.path());
        let options = verify_opts(out.clone(), keys.public_key_base64);
        let sums_path = out.join("SHA256SUMS");
        let mut sums = fs::read(&sums_path)?;
        let signature = fs::read_to_string(out.join("SHA256SUMS.minisig"))?;
        verify_manifest_signature(&sums, &signature, &options.pubkey)?;
        assert!(run_verify_release(&options)?.ok);

        // The checksum parser ignores blank lines. The signature must cover them.
        sums.push(b'\n');
        fs::write(sums_path, sums)?;
        assert!(matches!(
            run_verify_release(&options),
            Err(ReleaseError::VerificationFailed(message)) if message.contains("SHA256SUMS.minisig")
        ));
        Ok(())
    }

    #[test]
    fn rejects_missing_malformed_and_forged_sha256sums_signature() -> std::io::Result<()> {
        let dir = TempDir::new()?;
        let (keys, out) = build_synthetic_release(dir.path());
        let options = verify_opts(out.clone(), keys.public_key_base64);
        let path = out.join("SHA256SUMS.minisig");
        let assert_rejected = || {
            assert!(matches!(
                run_verify_release(&options),
                Err(ReleaseError::VerificationFailed(message)) if message.contains("SHA256SUMS.minisig")
            ));
        };
        let mut trailing = fs::read(&path)?;
        trailing.extend_from_slice(b"extra line\n");
        fs::remove_file(&path)?;
        assert_rejected();
        for invalid in [
            b"invalid".to_vec(),
            vec![0xff],
            vec![b'a'; 4097],
            trailing,
            fs::read(out.join("manifest.json.minisig"))?,
        ] {
            fs::write(&path, invalid)?;
            assert_rejected();
        }
        Ok(())
    }

    #[test]
    fn full_release_verify_succeeds_and_detects_tampering() {
        let dir = TempDir::new().unwrap();
        let (keys, out_dir) = build_synthetic_release(dir.path());

        let verified = run_verify_release(&verify_opts(
            out_dir.clone(),
            keys.public_key_base64.clone(),
        ))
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
            run_verify_release(&verify_opts(out_dir.clone(), other.public_key_base64)).is_err()
        );

        // Tampered SHA256SUMS fails.
        let sums_path = out_dir.join("SHA256SUMS");
        let orig_sums = fs::read_to_string(&sums_path).unwrap();
        let mut tampered_sums = orig_sums.clone();
        tampered_sums.replace_range(0..1, if orig_sums.starts_with('0') { "1" } else { "0" });
        fs::write(&sums_path, &tampered_sums).unwrap();
        assert!(
            run_verify_release(&verify_opts(
                out_dir.clone(),
                keys.public_key_base64.clone()
            ))
            .is_err()
        );
        fs::write(&sums_path, &orig_sums).unwrap();

        // Tampered latest pointer fails.
        let latest_path = out_dir.join("stable/latest");
        fs::write(&latest_path, "9.9.9\n").unwrap();
        assert!(
            run_verify_release(&verify_opts(
                out_dir.clone(),
                keys.public_key_base64.clone()
            ))
            .is_err()
        );
        fs::write(&latest_path, "1.2.3\n").unwrap();

        // Tampered manifest.json fails.
        let manifest_path = out_dir.join("manifest.json");
        let mut manifest_bytes = fs::read(&manifest_path).unwrap();
        manifest_bytes.push(b' ');
        fs::write(&manifest_path, manifest_bytes).unwrap();
        assert!(run_verify_release(&verify_opts(out_dir, keys.public_key_base64)).is_err());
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
                require_production_pubkey: false,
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
                require_production_pubkey: false,
            }),
            Err(ReleaseError::SpecInvalid(_))
        ));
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

    fn write_route_response(stream: &mut std::net::TcpStream, body: Option<&[u8]>) {
        let res = match body {
            Some(bytes) => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                stream
                    .write_all(hdr.as_bytes())
                    .and_then(|()| stream.write_all(bytes))
            }
            None => stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
        };
        if let Err(_err) = res.and_then(|()| stream.flush()) {}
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
                drain_http_headers(&mut reader);
                let body = routes
                    .iter()
                    .find(|(p, _)| p == path)
                    .map(|(_, b)| b.as_slice());
                write_route_response(&mut stream, body);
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
            require_production_pubkey: false,
        })
        .unwrap();
        run_verify_release(&VerifyReleaseOptions {
            dir: release_dir.clone(),
            channel: Channel::Stable,
            pubkey: keys.public_key_base64.clone(),
            allow_loopback_http: true,
            verify_binary_format: false,
            require_static_linux: false,
        })
        .unwrap();
        (archive_name, release_dir, keys)
    }

    #[cfg(unix)]
    #[test]
    fn generated_release_works_with_install_sh_over_loopback_http() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new()?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let base_url = format!("http://{}", listener.local_addr()?);
        let (archive_name, release_dir, keys) = build_loopback_host_release(dir.path(), &base_url);

        // The release fixture has already verified both signatures cryptographically.
        // Check that install.sh passes the exact verified files to minisign.
        let verifier = dir.path().join("minisign");
        fs::write(
            &verifier,
            r#"#!/bin/sh
set -eu
[ "$4" = "$XTOOLBOX_MINISIGN_PUBKEY" ]
cmp "$6" "$RELEASE_DIR/SHA256SUMS"
cmp "$8" "$RELEASE_DIR/SHA256SUMS.minisig"
"#,
        )?;
        fs::set_permissions(verifier, fs::Permissions::from_mode(0o755))?;

        let mut routes = vec![(
            "/stable/latest".into(),
            fs::read(release_dir.join("stable/latest"))?,
        )];
        for name in ["SHA256SUMS", "SHA256SUMS.minisig", &archive_name] {
            routes.push((format!("/1.2.3/{name}"), fs::read(release_dir.join(name))?));
        }
        let server = spawn_static_server(listener, routes, 4);

        let home = dir.path().join("home");
        let tmp = dir.path().join("tmp");
        fs::create_dir_all(&tmp)?;
        let install_sh = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../install.sh");
        let out = Command::new("/bin/sh")
            .arg(&install_sh)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
            .env("RELEASE_DIR", &release_dir)
            .env("XTOOLBOX_MINISIGN_PUBKEY", keys.public_key_base64)
            .env("HOME", &home)
            .env("XTOOLBOX_HOME", &home)
            .env("XTOOLBOX_RELEASE_BASE_URL", &base_url)
            .env("XTOOLBOX_SKIP_SETUP", "0")
            .env("TMPDIR", &tmp)
            .output()?;

        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        if cfg!(target_os = "macos") {
            assert!(!home.join("handoff.log").exists());
            assert!(
                String::from_utf8_lossy(&out.stderr)
                    .contains("skipping automatic 'xtoolbox setup' on macOS")
            );
        } else {
            assert_eq!(
                fs::read_to_string(home.join("handoff.log"))?.trim(),
                "setup --from-installer"
            );
        }
        assert!(server.join().is_ok());
        Ok(())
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
        let b64_line = full_key.lines().nth(1).unwrap();
        let parsed = parse_unencrypted_secret_key(b64_line).unwrap();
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
            verify_packaged_tarball(&bad_tar, None),
            Err(ReleaseError::ArchiveInvalid { .. })
        ));
    }

    #[test]
    fn component_template_deserializes_and_builds_valid_manifest() {
        let dir = TempDir::new().unwrap();
        let template_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../release/components.template.json");
        let bytes = read_bounded(&template_path, RELEASE_SPEC_BYTES_MAX).unwrap();
        let spec: ReleaseSpec = serde_json::from_slice(&bytes).unwrap();
        validate_release_spec(&spec, false).unwrap();
        let xtool = spec.components.xtool.as_ref().unwrap();
        assert!(xtool.assets.contains_key("linux-x86_64"));
        assert!(xtool.assets.contains_key("linux-aarch64"));
        let swift = spec.components.swift.as_ref().unwrap();
        assert!(swift.assets.contains_key("linux-x86_64"));
        assert!(swift.assets.contains_key("linux-aarch64"));
        assert!(swift.assets["linux-x86_64"].url.contains("swiftly-1.2.0-"));
        assert!(!swift.assets.contains_key("macos-x86_64"));
        assert!(!swift.assets.contains_key("macos-aarch64"));
        if let Some(xsim) = &spec.components.xsim {
            assert_eq!(xsim.status, ComponentStatus::Stable);
            assert!(xsim.assets.contains_key("linux-x86_64"));
            let oci = xsim
                .oci
                .as_ref()
                .expect("components.template.json must pin xsim OCI image");
            assert_eq!(oci.repository, "ghcr.io/stackflip/xsim-runtime");
            assert!(oci.digest.starts_with("sha256:"));
        }
        let xdev = spec
            .components
            .xdev
            .as_ref()
            .expect("components.template.json must pin xdev");
        assert_eq!(xdev.status, ComponentStatus::Stable);
        assert!(xdev.assets.contains_key("linux-x86_64"));

        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let artifacts = dir.path().join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        let bin = dir.path().join("bin");
        write_fake_binary(&bin, b"#!/bin/sh\necho ok\n");
        for target in RELEASE_TARGETS {
            run_package_tarball(&PackageTarballOptions {
                bin_path: bin.clone(),
                out_path: artifacts.join(format!("xtoolbox-{target}.tar.gz")),
            })
            .unwrap();
        }
        let out_dir = dir.path().join("out");
        run_build_manifest(&BuildManifestOptions {
            spec_path: template_path,
            channel: Channel::Nightly,
            out_dir: out_dir.clone(),
            artifacts_dir: Some(artifacts),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            allow_loopback_http: false,
            require_production_pubkey: false,
        })
        .unwrap();
        run_verify_release(&VerifyReleaseOptions {
            dir: out_dir,
            channel: Channel::Nightly,
            pubkey: keys.public_key_base64,
            allow_loopback_http: false,
            verify_binary_format: false,
            require_static_linux: false,
        })
        .unwrap();
    }

    #[test]
    fn nightly_template_release_applies_to_itself_and_rejects_higher_minimum() {
        let dir = TempDir::new().unwrap();
        let (keys, artifacts) = setup_nightly_tarballs_fixture(dir.path());
        let template_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../release/components.template.json");
        let mut spec: serde_json::Value =
            serde_json::from_slice(&read_bounded(&template_path, RELEASE_SPEC_BYTES_MAX).unwrap())
                .unwrap();
        spec["version"] = serde_json::json!("0.1.0-nightly.1");

        let valid_spec = dir.path().join("nightly-spec.json");
        fs::write(&valid_spec, serde_json::to_vec(&spec).unwrap()).unwrap();
        let out_dir = dir.path().join("out-nightly");
        run_build_manifest(&BuildManifestOptions {
            spec_path: valid_spec,
            channel: Channel::Nightly,
            out_dir: out_dir.clone(),
            artifacts_dir: Some(artifacts.clone()),
            secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
            allow_loopback_http: false,
            require_production_pubkey: false,
        })
        .unwrap();
        run_verify_release(&VerifyReleaseOptions {
            dir: out_dir.clone(),
            channel: Channel::Nightly,
            pubkey: keys.public_key_base64,
            allow_loopback_http: false,
            verify_binary_format: false,
            require_static_linux: false,
        })
        .unwrap();
        let manifest: SignedManifest = serde_json::from_slice(
            &read_bounded(&out_dir.join("manifest.json"), MANIFEST_BYTES_MAX).unwrap(),
        )
        .unwrap();
        manifest.check_min_version("0.1.0-nightly.1").unwrap();
        let advisories = manifest_advisories(&out_dir);
        assert_eq!(advisories[0]["component"], "xtool");
        assert_eq!(advisories[0]["known_bad"], "<1.26.0");
        assert_eq!(advisories[0]["min_known_good"], "1.26.0");
        assert_eq!(advisories[0]["remedy"], "xtoolbox update xtool");

        spec["min_version_to_apply"] = serde_json::json!("0.1.0");
        let bad_spec = dir.path().join("bad-nightly-spec.json");
        fs::write(&bad_spec, serde_json::to_vec(&spec).unwrap()).unwrap();
        let err = run_build_manifest(&BuildManifestOptions {
            spec_path: bad_spec,
            channel: Channel::Nightly,
            out_dir: dir.path().join("out-bad"),
            artifacts_dir: Some(artifacts),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            allow_loopback_http: false,
            require_production_pubkey: false,
        })
        .unwrap_err();
        assert!(matches!(err, ReleaseError::SpecInvalid(msg) if msg.contains("0.1.0-nightly.1")));
    }

    fn setup_nightly_tarballs_fixture(root: &Path) -> (KeygenReport, PathBuf) {
        let keys = run_keygen(&KeygenOptions {
            out_dir: root.join("keys"),
            force: false,
        })
        .unwrap();
        let artifacts = root.join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        let bin = root.join("bin");
        write_fake_binary(&bin, b"#!/bin/sh\necho ok\n");
        for target in RELEASE_TARGETS {
            run_package_tarball(&PackageTarballOptions {
                bin_path: bin.clone(),
                out_path: artifacts.join(format!("xtoolbox-{target}.tar.gz")),
            })
            .unwrap();
        }
        (keys, artifacts)
    }

    fn assert_specs_rejected(cases: &[serde_json::Value]) {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let artifacts = dir.path().join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        let bin = dir.path().join("bin");
        write_fake_binary(&bin, b"#!/bin/sh\necho ok\n");
        run_package_tarball(&PackageTarballOptions {
            bin_path: bin,
            out_path: artifacts.join("xtoolbox-linux-x86_64.tar.gz"),
        })
        .unwrap();

        for (idx, spec) in cases.iter().enumerate() {
            let spec_path = dir.path().join(format!("bad-{idx}.json"));
            fs::write(&spec_path, serde_json::to_vec(spec).unwrap()).unwrap();
            let res = run_build_manifest(&BuildManifestOptions {
                spec_path,
                channel: Channel::Stable,
                out_dir: dir.path().join(format!("out-{idx}")),
                artifacts_dir: Some(artifacts.clone()),
                secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
                allow_loopback_http: false,
                require_production_pubkey: false,
            });
            assert!(
                matches!(res, Err(ReleaseError::SpecInvalid(_))),
                "case {idx} should fail SpecInvalid, got {res:?}"
            );
        }
    }

    #[test]
    fn enforces_placeholder_pin_boundaries() {
        let mut small_bytes = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        small_bytes["components"]["xtool"]["assets"]["linux-x86_64"]["bytes"] =
            serde_json::json!(1);

        let mut zero_hash = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        zero_hash["components"]["xtool"]["assets"]["linux-x86_64"]["sha256"] =
            serde_json::json!(format!("{}{}", "0".repeat(48), "a".repeat(16)));

        assert_specs_rejected(&[small_bytes, zero_hash]);
        assert!(!is_placeholder_sha256(&format!(
            "{}{}",
            "0".repeat(47),
            "1".repeat(17)
        )));
        assert!(is_placeholder_sha256(&format!(
            "{}{}",
            "0".repeat(48),
            "1".repeat(16)
        )));
    }

    #[test]
    fn rejects_invalid_xsim_policy_and_apple_urls_in_zsync_sig_and_fragments() {
        let mut xsim_bad_gpl = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        xsim_bad_gpl["components"]["xsim"] = serde_json::json!({
            "version": "0.1.0-dev",
            "status": "stable",
            "assets": {
                "linux-x86_64": {
                    "url": "https://xtoolbox.dev/xsim.tar.gz",
                    "sha256": "d".repeat(64),
                    "bytes": 4096
                }
            },
            "oci": {
                "repository": "ghcr.io/stackflip/xsim-runtime",
                "tag": "wave6.27e",
                "digest": format!("sha256:{}", "d".repeat(64)),
                "image_id": "e".repeat(64),
                "platform": "linux/amd64",
                "gpl_source_url": "https://example.invalid/runtime.dmg"
            }
        });

        let mut xsim_missing_oci =
            sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        xsim_missing_oci["components"]["xsim"] = serde_json::json!({
            "version": "0.1.0-dev",
            "status": "stable",
            "assets": {
                "linux-x86_64": {
                    "url": "https://xtoolbox.dev/xsim.tar.gz",
                    "sha256": "d".repeat(64),
                    "bytes": 4096
                }
            }
        });

        let mut frag_xip = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        frag_xip["components"]["xtool"]["assets"]["linux-x86_64"]["url"] =
            serde_json::json!("https://example.invalid/Xcode.xip#download");

        let mut zsync_dmg = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        zsync_dmg["components"]["xtool"]["assets"]["linux-x86_64"]["zsync"] =
            serde_json::json!("https://example.invalid/runtime.dmg?token=1#frag");

        let mut sig_xip = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        sig_xip["components"]["swift"]["assets"]["linux-x86_64"]["sig"] =
            serde_json::json!("https://example.invalid/Xcode.xip#sig");

        assert_specs_rejected(&[xsim_bad_gpl, xsim_missing_oci, frag_xip, zsync_dmg, sig_xip]);
    }

    #[test]
    fn rejects_invalid_xdev_pins_and_apple_urls() {
        let mut bad_bytes = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        bad_bytes["components"]["xdev"] = serde_json::json!({
            "version": "0.1.0-dev",
            "status": "stable",
            "assets": {
                "linux-x86_64": {
                    "url": "https://releases.stackflip.dev/xdev/0.1.0-dev/xdev-linux-x86_64.tar.gz",
                    "sha256": "c".repeat(64),
                    "bytes": 1
                }
            }
        });

        let mut bad_hash = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        bad_hash["components"]["xdev"] = serde_json::json!({
            "version": "0.1.0-dev",
            "status": "stable",
            "assets": {
                "linux-x86_64": {
                    "url": "https://releases.stackflip.dev/xdev/0.1.0-dev/xdev-linux-x86_64.tar.gz",
                    "sha256": format!("{}{}", "0".repeat(48), "a".repeat(16)),
                    "bytes": 4096
                }
            }
        });

        let mut bad_url = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        bad_url["components"]["xdev"] = serde_json::json!({
            "version": "0.1.0-dev",
            "status": "stable",
            "assets": {
                "linux-x86_64": {
                    "url": "https://example.invalid/Xcode.xip",
                    "sha256": "c".repeat(64),
                    "bytes": 4096
                }
            }
        });

        assert_specs_rejected(&[bad_bytes, bad_hash, bad_url]);
    }

    #[test]
    fn inspect_tarball_rejects_oversized_entry_header() {
        let dir = TempDir::new().unwrap();
        let bad_tar = dir.path().join("oversized.tar.gz");
        let mut header = Header::new_ustar();
        header.set_entry_type(EntryType::Regular);
        header.set_path(RELEASE_ARCHIVE_ENTRY_PATH).unwrap();
        header.set_size(RELEASE_BIN_BYTES_MAX + 1);
        header.set_mode(0o755);
        header.set_cksum();

        let file = File::create(&bad_tar).unwrap();
        let mut gz = GzBuilder::new().write(file, Compression::fast());
        gz.write_all(header.as_bytes()).unwrap();
        gz.write_all(&[0u8; 1024]).unwrap();
        gz.finish().unwrap();

        let err = inspect_single_binary_tarball(&bad_tar).unwrap_err();
        assert!(matches!(err, ReleaseError::ArchiveInvalid { .. }), "{err}");
    }

    #[test]
    fn require_production_pubkey_rejects_non_production_signing_key() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let artifacts = dir.path().join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        let bin = dir.path().join("bin");
        write_fake_binary(&bin, b"#!/bin/sh\necho ok\n");
        run_package_tarball(&PackageTarballOptions {
            bin_path: bin,
            out_path: artifacts.join("xtoolbox-linux-x86_64.tar.gz"),
        })
        .unwrap();

        let spec_path = dir.path().join("spec.json");
        let spec = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();
        let out_dir = dir.path().join("out");
        let err = run_build_manifest(&BuildManifestOptions {
            spec_path,
            channel: Channel::Stable,
            out_dir: out_dir.clone(),
            artifacts_dir: Some(artifacts),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            allow_loopback_http: false,
            require_production_pubkey: true,
        })
        .unwrap_err();
        assert!(matches!(err, ReleaseError::Crypto(_)), "{err}");
        assert!(!out_dir.join("manifest.json").exists());
    }

    #[test]
    fn verify_rejects_stray_entries_checks_hash_before_gunzip_and_handles_readonly_dir() {
        let dir = TempDir::new().unwrap();
        let (keys, out_dir) = build_synthetic_release(dir.path());

        // Stray file in release_dir is rejected.
        let stray = out_dir.join("unexpected.txt");
        fs::write(&stray, b"stray").unwrap();
        let err = run_verify_release(&verify_opts(
            out_dir.clone(),
            keys.public_key_base64.clone(),
        ))
        .unwrap_err();
        assert!(matches!(err, ReleaseError::VerificationFailed(_)), "{err}");
        fs::remove_file(&stray).unwrap();

        // Corrupt tarball with wrong size fails with VerificationFailed before decompression.
        let tar_path = out_dir.join("xtoolbox-linux-x86_64.tar.gz");
        let orig_tar = fs::read(&tar_path).unwrap();
        fs::write(&tar_path, b"not-gzip-at-all").unwrap();
        let err = run_verify_release(&verify_opts(
            out_dir.clone(),
            keys.public_key_base64.clone(),
        ))
        .unwrap_err();
        assert!(matches!(err, ReleaseError::VerificationFailed(_)), "{err}");

        // Same byte length as manifest, corrupt content -> SHA-256 mismatch before decompression.
        fs::write(&tar_path, vec![0x55u8; orig_tar.len()]).unwrap();
        let err = run_verify_release(&verify_opts(
            out_dir.clone(),
            keys.public_key_base64.clone(),
        ))
        .unwrap_err();
        assert!(
            matches!(err, ReleaseError::VerificationFailed(ref msg) if msg.contains("SHA256SUMS mismatch")),
            "{err}"
        );
        fs::write(&tar_path, &orig_tar).unwrap();

        // Read-only release directory still verifies because extraction uses temp_dir().
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let verified =
                run_verify_release(&verify_opts(out_dir.clone(), keys.public_key_base64));
            fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(verified.unwrap().ok);
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_channel_directory_on_write_and_verify() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let (keys, out_dir) = build_synthetic_release(dir.path());

        let real_channel = dir.path().join("real-stable");
        fs::create_dir_all(&real_channel).unwrap();
        fs::copy(out_dir.join("stable/latest"), real_channel.join("latest")).unwrap();
        fs::remove_dir_all(out_dir.join("stable")).unwrap();
        symlink(&real_channel, out_dir.join("stable")).unwrap();

        let err =
            run_verify_release(&verify_opts(out_dir.clone(), keys.public_key_base64)).unwrap_err();
        assert!(matches!(err, ReleaseError::PathUnsafe { .. }), "{err}");

        // Also refused during build-manifest output writing.
        let spec_path = dir.path().join("spec.json");
        let spec = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();
        let build_out = dir.path().join("build-out");
        fs::create_dir_all(&build_out).unwrap();
        symlink(&real_channel, build_out.join("stable")).unwrap();
        let err = run_build_manifest(&BuildManifestOptions {
            spec_path,
            channel: Channel::Stable,
            out_dir: build_out,
            artifacts_dir: Some(out_dir),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            allow_loopback_http: false,
            require_production_pubkey: false,
        })
        .unwrap_err();
        assert!(matches!(err, ReleaseError::PathUnsafe { .. }), "{err}");
    }

    fn synthetic_elf64(machine: u16, include_pt_interp: bool) -> Vec<u8> {
        let phnum: u16 = if include_pt_interp { 2 } else { 1 };
        let mut buf = vec![0u8; ELF_HEADER_BYTES + usize::from(phnum) * 56];
        buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        buf[32..40].copy_from_slice(&(ELF_HEADER_BYTES as u64).to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());
        // First program header: PT_LOAD (1).
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        if include_pt_interp {
            // Second program header: PT_INTERP (3).
            buf[120..124].copy_from_slice(&ELF_PT_INTERP.to_le_bytes());
        }
        buf
    }

    fn synthetic_macho64(cputype: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 32];
        buf[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        buf[4..8].copy_from_slice(&cputype.to_le_bytes());
        buf
    }

    fn synthetic_macho_fat(cputypes: &[u32]) -> Vec<u8> {
        let mut buf = vec![0u8; 8 + cputypes.len() * 20];
        buf[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        let count = u32::try_from(cputypes.len()).unwrap();
        buf[4..8].copy_from_slice(&count.to_be_bytes());
        for (idx, cpu) in cputypes.iter().enumerate() {
            let off = 8 + idx * 20;
            buf[off..off + 4].copy_from_slice(&cpu.to_be_bytes());
        }
        buf
    }

    #[test]
    fn verifies_static_elf_and_macho_binary_formats_and_rejects_mismatches() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let artifacts = dir.path().join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();

        let bins: [(&str, Vec<u8>); 4] = [
            ("linux-x86_64", synthetic_elf64(ELF_MACHINE_X86_64, false)),
            ("linux-aarch64", synthetic_elf64(ELF_MACHINE_AARCH64, false)),
            ("macos-x86_64", synthetic_macho64(MACHO_CPU_TYPE_X86_64)),
            (
                "macos-aarch64",
                synthetic_macho_fat(&[MACHO_CPU_TYPE_X86_64, MACHO_CPU_TYPE_ARM64]),
            ),
        ];
        for (target, bytes) in &bins {
            let bin = dir.path().join(format!("bin-{target}"));
            write_fake_binary(&bin, bytes);
            run_package_tarball(&PackageTarballOptions {
                bin_path: bin,
                out_path: artifacts.join(format!("xtoolbox-{target}.tar.gz")),
            })
            .unwrap();
        }
        let spec_path = dir.path().join("spec.json");
        fs::write(
            &spec_path,
            serde_json::to_vec(&sample_spec_json(
                "https://xtoolbox.dev/releases",
                &RELEASE_TARGETS,
            ))
            .unwrap(),
        )
        .unwrap();
        let out_dir = dir.path().join("release");
        run_build_manifest(&BuildManifestOptions {
            spec_path,
            channel: Channel::Stable,
            out_dir: out_dir.clone(),
            artifacts_dir: Some(artifacts),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            allow_loopback_http: false,
            require_production_pubkey: false,
        })
        .unwrap();

        let report = run_verify_release(&VerifyReleaseOptions {
            dir: out_dir,
            channel: Channel::Stable,
            pubkey: keys.public_key_base64,
            allow_loopback_http: false,
            verify_binary_format: true,
            require_static_linux: true,
        })
        .unwrap();
        assert!(report.ok);
        assert_eq!(report.verified_targets.len(), 4);
    }

    #[test]
    fn binary_format_checks_reject_dynamic_elf_and_wrong_arch_binaries() {
        let dir = TempDir::new().unwrap();
        let dyn_elf = dir.path().join("dyn-elf");
        write_fake_binary(&dyn_elf, &synthetic_elf64(ELF_MACHINE_X86_64, true));
        assert!(matches!(
            verify_extracted_binary_format(&dyn_elf, "linux-x86_64", true, true),
            Err(ReleaseError::VerificationFailed(msg)) if msg.contains("PT_INTERP")
        ));

        let wrong_elf = dir.path().join("wrong-elf");
        write_fake_binary(&wrong_elf, &synthetic_elf64(ELF_MACHINE_AARCH64, false));
        assert!(matches!(
            verify_extracted_binary_format(&wrong_elf, "linux-x86_64", true, true),
            Err(ReleaseError::VerificationFailed(msg)) if msg.contains("e_machine")
        ));

        let wrong_macho = dir.path().join("wrong-macho");
        write_fake_binary(&wrong_macho, &synthetic_macho64(MACHO_CPU_TYPE_X86_64));
        assert!(matches!(
            verify_extracted_binary_format(&wrong_macho, "macos-aarch64", true, false),
            Err(ReleaseError::VerificationFailed(msg)) if msg.contains("cputype")
        ));

        let wrong_fat = dir.path().join("wrong-fat");
        write_fake_binary(&wrong_fat, &synthetic_macho_fat(&[MACHO_CPU_TYPE_X86_64]));
        assert!(matches!(
            verify_extracted_binary_format(&wrong_fat, "macos-aarch64", true, false),
            Err(ReleaseError::VerificationFailed(_))
        ));

        let script = dir.path().join("script");
        write_fake_binary(&script, b"#!/bin/sh\necho hi\n");
        assert!(verify_extracted_binary_format(&script, "macos-x86_64", true, false).is_err());
        assert!(verify_extracted_binary_format(&script, "linux-x86_64", false, true).is_err());
    }

    #[test]
    fn keygen_cleans_up_on_commit_failure_and_rejects_non_utf8_secret() {
        let dir = TempDir::new().unwrap();
        let keys_dir = dir.path().join("keys-fail");
        fs::create_dir_all(keys_dir.join("release.key")).unwrap();

        // Directory at release.key causes atomic rename to fail even with --force;
        // public files written beforehand and any temp files must be cleaned up.
        let err = run_keygen(&KeygenOptions {
            out_dir: keys_dir.clone(),
            force: true,
        })
        .unwrap_err();
        assert!(matches!(err, ReleaseError::Io { .. }), "{err}");
        assert!(!keys_dir.join("release.pub").exists());
        assert!(!keys_dir.join("release.pubkey.txt").exists());
        let leftover_tmps: Vec<_> = fs::read_dir(&keys_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftover_tmps.is_empty());

        // Non-UTF-8 secret key file fails cleanly without panic.
        let bad_sk = dir.path().join("bad.key");
        fs::write(&bad_sk, [0xffu8, 0xfe, 0x00, 0x80]).unwrap();
        let err = load_unencrypted_secret_key(&SecretKeySource::File(bad_sk)).unwrap_err();
        assert!(matches!(err, ReleaseError::Crypto(_)), "{err}");
    }

    fn nightly_build_options(dir: &Path, version: &str) -> (KeygenReport, BuildManifestOptions) {
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.join("keys"),
            force: false,
        })
        .unwrap();
        let artifacts = dir.join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        let bin = dir.path_helper_join(dir);
        let spec_path = dir.join("spec.json");
        let mut spec = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        spec["version"] = serde_json::json!(version);
        spec["min_version_to_apply"] = serde_json::json!("0.1.0-dev");
        fs::write(&spec_path, serde_json::to_vec_pretty(&spec).unwrap()).unwrap();
        run_package_tarball(&PackageTarballOptions {
            bin_path: bin,
            out_path: artifacts.join("xtoolbox-linux-x86_64.tar.gz"),
        })
        .unwrap();
        let options = BuildManifestOptions {
            spec_path,
            channel: Channel::Nightly,
            out_dir: dir.join("nightly"),
            artifacts_dir: Some(artifacts),
            secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
            allow_loopback_http: false,
            require_production_pubkey: false,
        };
        (keys, options)
    }

    fn setup_nightly_promote_fixture(dir: &Path, version: &str) -> (KeygenReport, PathBuf) {
        let (keys, options) = nightly_build_options(dir, version);
        run_build_manifest(&options).unwrap();
        (keys, options.out_dir)
    }

    trait TempPromoteBinHelper {
        fn path_helper_join(&self, dir: &Path) -> PathBuf;
    }

    impl TempPromoteBinHelper for Path {
        fn path_helper_join(&self, dir: &Path) -> PathBuf {
            let bin = dir.join("bin-x86");
            write_fake_binary(&bin, &synthetic_elf64(ELF_MACHINE_X86_64, false));
            bin
        }
    }

    #[test]
    fn build_manifest_accepts_prerelease_only_on_nightly() {
        let dir = TempDir::new().unwrap();
        let (_, mut options) = nightly_build_options(dir.path(), "0.1.0-preview.1");
        let report = run_build_manifest(&options).unwrap();
        assert_eq!(report.version, "0.1.0-preview.1");
        assert_eq!(report.channel, Channel::Nightly);

        options.channel = Channel::Stable;
        options.out_dir = dir.path().join("stable");
        assert!(matches!(
            run_build_manifest(&options),
            Err(ReleaseError::SpecInvalid(message)) if message.contains("0.1.0-preview.1")
        ));
        assert!(!options.out_dir.join("manifest.json").exists());
    }

    #[test]
    fn promote_rejects_verified_nightly_prerelease() {
        let dir = TempDir::new().unwrap();
        let (keys, nightly_dir) = setup_nightly_promote_fixture(dir.path(), "0.1.0-preview.1");
        let options = PromoteReleaseOptions {
            from_dir: nightly_dir,
            out_dir: dir.path().join("stable"),
            verify_pubkey: keys.public_key_base64,
            secret_key: SecretKeySource::File(keys.secret_key_path),
            published_at: Some(String::from("2026-12-09T12:00:00Z")),
            require_production_pubkey: false,
            verify: PromoteVerifyOptions {
                allow_loopback_http: false,
                verify_binary_format: true,
                require_static_linux: true,
            },
        };
        assert!(matches!(
            run_promote_release(&options),
            Err(ReleaseError::SpecInvalid(message)) if message.contains("0.1.0-preview.1")
        ));
        assert!(!options.out_dir.join("manifest.json").exists());
    }

    #[test]
    fn promotes_verified_nightly_to_stable_roundtrip() {
        let dir = TempDir::new().unwrap();
        let (keys, nightly_dir) = setup_nightly_promote_fixture(dir.path(), "1.2.3");
        let stable_dir = dir.path().join("stable");
        let strict = PromoteVerifyOptions {
            allow_loopback_http: false,
            verify_binary_format: true,
            require_static_linux: true,
        };

        let promoted = run_promote_release(&PromoteReleaseOptions {
            from_dir: nightly_dir,
            out_dir: stable_dir.clone(),
            verify_pubkey: keys.public_key_base64,
            secret_key: SecretKeySource::File(keys.secret_key_path),
            published_at: Some(String::from("2026-12-09T12:00:00Z")),
            require_production_pubkey: false,
            verify: strict,
        })
        .unwrap();
        assert!(promoted.ok);
        assert_eq!(promoted.from_channel, Channel::Nightly);
        assert_eq!(promoted.to_channel, Channel::Stable);
        assert_eq!(promoted.version, "1.2.3");
        assert_eq!(promoted.published_at, "2026-12-09T12:00:00Z");
        assert_eq!(promoted.promoted_targets, vec!["linux-x86_64"]);
        assert!(stable_dir.join("stable/latest").is_file());
        assert!(stable_dir.join("xtoolbox-linux-x86_64.tar.gz").is_file());
        assert_eq!(
            manifest_advisories(&stable_dir)[0]["min_known_good"],
            "1.26.0"
        );
    }

    #[test]
    fn promote_rejects_same_dir_wrong_pubkey_and_tampered_nightly() {
        let dir = TempDir::new().unwrap();
        let (keys, nightly_dir) = setup_nightly_promote_fixture(dir.path(), "1.2.3");
        let other_keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("other-keys"),
            force: false,
        })
        .unwrap();
        let strict = PromoteVerifyOptions {
            allow_loopback_http: false,
            verify_binary_format: true,
            require_static_linux: true,
        };

        assert!(matches!(
            run_promote_release(&PromoteReleaseOptions {
                from_dir: nightly_dir.clone(),
                out_dir: nightly_dir.clone(),
                verify_pubkey: keys.public_key_base64.clone(),
                secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
                published_at: None,
                require_production_pubkey: false,
                verify: strict,
            }),
            Err(ReleaseError::InvalidArgument(_))
        ));

        assert!(
            run_promote_release(&PromoteReleaseOptions {
                from_dir: nightly_dir.clone(),
                out_dir: dir.path().join("stable-badkey"),
                verify_pubkey: other_keys.public_key_base64,
                secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
                published_at: None,
                require_production_pubkey: false,
                verify: strict,
            })
            .is_err()
        );

        fs::write(
            nightly_dir.join("xtoolbox-linux-x86_64.tar.gz"),
            b"tampered",
        )
        .unwrap();
        assert!(
            run_promote_release(&PromoteReleaseOptions {
                from_dir: nightly_dir,
                out_dir: dir.path().join("stable-tampered"),
                verify_pubkey: keys.public_key_base64,
                secret_key: SecretKeySource::File(keys.secret_key_path),
                published_at: None,
                require_production_pubkey: false,
                verify: strict,
            })
            .is_err()
        );
    }

    fn create_four_target_artifacts_with_zsync(base_dir: &Path, artifacts_dir: &Path) {
        fs::create_dir_all(artifacts_dir).unwrap();
        for target in RELEASE_TARGETS {
            let bin = base_dir.join(format!("xtoolbox-bin-{target}"));
            let body = format!("#!/bin/sh\necho 'xtoolbox {target}'\n");
            write_fake_binary(&bin, body.as_bytes());
            let tarball = artifacts_dir.join(format!("xtoolbox-{target}.tar.gz"));
            run_package_tarball(&PackageTarballOptions {
                bin_path: bin,
                out_path: tarball.clone(),
            })
            .unwrap();
            let report = run_build_zsync(&BuildZsyncOptions {
                in_path: tarball,
                out_path: artifacts_dir.join(format!("xtoolbox-{target}.tar.gz.zsync")),
                filename: None,
                url: None,
                blocksize: 512,
            })
            .unwrap();
            assert!(report.blocks >= 1);
            assert!(report.length > 0);
        }
    }

    #[test]
    fn build_zsync_all_four_targets_manifest_and_verify() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let artifacts_dir = dir.path().join("artifacts");
        create_four_target_artifacts_with_zsync(dir.path(), &artifacts_dir);

        let spec_path = dir.path().join("spec.json");
        let spec_json = sample_spec_json("https://xtoolbox.dev/releases", &RELEASE_TARGETS);
        fs::write(&spec_path, serde_json::to_vec_pretty(&spec_json).unwrap()).unwrap();
        let release_dir = dir.path().join("release");
        let manifest_rep = run_build_manifest(&BuildManifestOptions {
            spec_path,
            channel: Channel::Nightly,
            out_dir: release_dir.clone(),
            artifacts_dir: Some(artifacts_dir),
            secret_key: SecretKeySource::File(keys.secret_key_path),
            allow_loopback_http: false,
            require_production_pubkey: false,
        })
        .unwrap();
        assert_eq!(
            manifest_rep.xtoolbox_targets,
            vec![
                "linux-aarch64",
                "linux-x86_64",
                "macos-aarch64",
                "macos-x86_64",
            ]
        );
        let options = VerifyReleaseOptions {
            dir: release_dir.clone(),
            channel: Channel::Nightly,
            pubkey: keys.public_key_base64,
            allow_loopback_http: false,
            verify_binary_format: false,
            require_static_linux: false,
        };
        let verified = run_verify_release(&options).unwrap();
        assert_eq!(verified.verified_targets.len(), 4);

        let sidecar = release_dir.join("xtoolbox-linux-x86_64.tar.gz.zsync");
        let mut control = ZsyncControl::parse(&fs::read(&sidecar).unwrap()).unwrap();
        fs::remove_file(&sidecar).unwrap();
        assert!(run_verify_release(&options).is_err());

        control.length += 1;
        fs::write(&sidecar, control.encode().unwrap()).unwrap();
        assert!(run_verify_release(&options).is_err());

        control.length -= 1;
        control.sha1 = "0".repeat(40);
        fs::write(&sidecar, control.encode().unwrap()).unwrap();
        assert!(run_verify_release(&options).is_err());

        fs::write(sidecar, b"bad zsync").unwrap();
        assert!(run_verify_release(&options).is_err());
    }

    fn build_four_target_nightly_fixture(base_dir: &Path, keys: &KeygenReport, out_dir: &Path) {
        let artifacts_dir = base_dir.join("artifacts");
        create_four_target_artifacts_with_zsync(base_dir, &artifacts_dir);
        let spec_path = base_dir.join("spec.json");
        let spec_json = sample_spec_json("https://xtoolbox.dev/releases", &RELEASE_TARGETS);
        fs::write(&spec_path, serde_json::to_vec_pretty(&spec_json).unwrap()).unwrap();
        run_build_manifest(&BuildManifestOptions {
            spec_path,
            channel: Channel::Nightly,
            out_dir: out_dir.to_path_buf(),
            artifacts_dir: Some(artifacts_dir),
            secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
            allow_loopback_http: false,
            require_production_pubkey: false,
        })
        .unwrap();
    }

    #[test]
    fn promote_preserves_four_target_sha256sums_and_signature_across_retries() {
        let dir = TempDir::new().unwrap();
        let keys_1 = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys-1"),
            force: false,
        })
        .unwrap();
        let keys_2 = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys-2"),
            force: false,
        })
        .unwrap();
        let nightly_dir = dir.path().join("nightly");
        build_four_target_nightly_fixture(dir.path(), &keys_1, &nightly_dir);

        let leniency = PromoteVerifyOptions {
            allow_loopback_http: false,
            verify_binary_format: false,
            require_static_linux: false,
        };
        let stable_1 = dir.path().join("stable-1");
        let stable_2 = dir.path().join("stable-2");
        for out_dir in [&stable_1, &stable_2] {
            run_promote_release(&PromoteReleaseOptions {
                from_dir: nightly_dir.clone(),
                out_dir: out_dir.clone(),
                verify_pubkey: keys_1.public_key_base64.clone(),
                secret_key: SecretKeySource::File(keys_1.secret_key_path.clone()),
                published_at: Some(String::from("2026-12-16T00:00:00Z")),
                require_production_pubkey: false,
                verify: leniency,
            })
            .unwrap();
        }
        assert_eq!(
            fs::read(stable_1.join("SHA256SUMS")).unwrap(),
            fs::read(nightly_dir.join("SHA256SUMS")).unwrap()
        );
        assert_eq!(
            fs::read(stable_1.join("SHA256SUMS.minisig")).unwrap(),
            fs::read(nightly_dir.join("SHA256SUMS.minisig")).unwrap()
        );
        assert_eq!(
            fs::read(stable_2.join("SHA256SUMS.minisig")).unwrap(),
            fs::read(nightly_dir.join("SHA256SUMS.minisig")).unwrap()
        );

        let stable_rotated = dir.path().join("stable-rotated");
        run_promote_release(&PromoteReleaseOptions {
            from_dir: nightly_dir.clone(),
            out_dir: stable_rotated.clone(),
            verify_pubkey: keys_1.public_key_base64,
            secret_key: SecretKeySource::File(keys_2.secret_key_path),
            published_at: Some(String::from("2026-12-16T00:00:00Z")),
            require_production_pubkey: false,
            verify: leniency,
        })
        .unwrap();
        assert_eq!(
            fs::read(stable_rotated.join("SHA256SUMS")).unwrap(),
            fs::read(nightly_dir.join("SHA256SUMS")).unwrap()
        );
        assert_ne!(
            fs::read(stable_rotated.join("SHA256SUMS.minisig")).unwrap(),
            fs::read(nightly_dir.join("SHA256SUMS.minisig")).unwrap()
        );
    }

    fn test_verify_nightly(dir: &Path, pubkey: &str) -> VerifiedReleaseBundle {
        verify_release_authenticated(&VerifyReleaseOptions {
            dir: dir.to_path_buf(),
            channel: Channel::Nightly,
            pubkey: pubkey.to_owned(),
            allow_loopback_http: false,
            verify_binary_format: false,
            require_static_linux: false,
        })
        .unwrap()
    }

    fn rotated_promote_opts(
        from_dir: &Path,
        out_dir: &Path,
        verify_pubkey: &str,
        secret_key_path: &Path,
    ) -> PromoteReleaseOptions {
        PromoteReleaseOptions {
            from_dir: from_dir.to_path_buf(),
            out_dir: out_dir.to_path_buf(),
            verify_pubkey: verify_pubkey.to_owned(),
            secret_key: SecretKeySource::File(secret_key_path.to_path_buf()),
            published_at: Some(String::from("2026-12-16T00:00:00Z")),
            require_production_pubkey: false,
            verify: PromoteVerifyOptions {
                allow_loopback_http: false,
                verify_binary_format: false,
                require_static_linux: false,
            },
        }
    }

    fn corrupt_source_metadata(dir: &Path) {
        fs::write(dir.join("manifest.json"), b"{\"version\":\"9.9.9\"}").unwrap();
        fs::write(
            dir.join("SHA256SUMS"),
            format!("{}  x.tar.gz\n", "f".repeat(64)),
        )
        .unwrap();
        fs::write(dir.join("SHA256SUMS.minisig"), b"tampered").unwrap();
    }

    #[test]
    fn promote_uses_authenticated_snapshot_and_rejects_concurrent_source_tampering() {
        let dir = TempDir::new().unwrap();
        let keys_1 = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys-1"),
            force: false,
        })
        .unwrap();
        let keys_2 = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys-2"),
            force: false,
        })
        .unwrap();
        let nightly_dir = dir.path().join("nightly");
        build_four_target_nightly_fixture(dir.path(), &keys_1, &nightly_dir);
        let orig_sums = fs::read(nightly_dir.join("SHA256SUMS")).unwrap();
        let orig_sig = fs::read(nightly_dir.join("SHA256SUMS.minisig")).unwrap();

        let verified_same = test_verify_nightly(&nightly_dir, &keys_1.public_key_base64);
        let verified_rotated = test_verify_nightly(&nightly_dir, &keys_1.public_key_base64);
        corrupt_source_metadata(&nightly_dir);

        let stable_same = dir.path().join("stable-same-isolated");
        let rep_same = promote_from_verified_bundle(
            &rotated_promote_opts(
                &nightly_dir,
                &stable_same,
                &keys_1.public_key_base64,
                &keys_1.secret_key_path,
            ),
            verified_same,
        )
        .unwrap();
        assert_eq!(rep_same.version, "1.2.3");
        assert_eq!(fs::read(stable_same.join("SHA256SUMS")).unwrap(), orig_sums);
        assert_eq!(
            fs::read(stable_same.join("SHA256SUMS.minisig")).unwrap(),
            orig_sig
        );

        let stable_rot = dir.path().join("stable-rotated-isolated");
        let rep_rot = promote_from_verified_bundle(
            &rotated_promote_opts(
                &nightly_dir,
                &stable_rot,
                &keys_1.public_key_base64,
                &keys_2.secret_key_path,
            ),
            verified_rotated,
        )
        .unwrap();
        assert_eq!(rep_rot.version, "1.2.3");
        assert_eq!(fs::read(stable_rot.join("SHA256SUMS")).unwrap(), orig_sums);

        let nightly_2 = dir.path().join("nightly-2");
        build_four_target_nightly_fixture(dir.path(), &keys_1, &nightly_2);
        let verified_2 = test_verify_nightly(&nightly_2, &keys_1.public_key_base64);
        fs::write(nightly_2.join("xtoolbox-linux-x86_64.tar.gz"), b"swapped").unwrap();
        let bad_out = dir.path().join("stable-bad-tarball");
        let swap_res = promote_from_verified_bundle(
            &rotated_promote_opts(
                &nightly_2,
                &bad_out,
                &keys_1.public_key_base64,
                &keys_2.secret_key_path,
            ),
            verified_2,
        );
        assert!(matches!(
            swap_res,
            Err(ReleaseError::VerificationFailed(ref msg)) if msg.contains("byte-size mismatch") || msg.contains("SHA256SUMS mismatch")
        ));
        assert!(!bad_out.exists());
    }

    fn dir_entry_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn copy_artifact_if_needed_enforces_byte_limit_and_cleans_up_temp_file() {
        let dir = TempDir::new().unwrap();
        let (src_ok, src_over) = (dir.path().join("ok.bin"), dir.path().join("over.bin"));
        let (dest, out_temp) = (dir.path().join("dest.bin"), dir.path().join("stream.tmp"));
        fs::write(&src_ok, b"0123456789abcdef").unwrap();
        fs::write(&src_over, b"0123456789abcdefX").unwrap();

        copy_artifact_if_needed(&src_ok, &dest, 16).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"0123456789abcdef");
        let err = copy_artifact_if_needed(&src_over, &dest, 16).unwrap_err();
        assert!(
            matches!(err, ReleaseError::ArchiveInvalid { ref message, .. } if message.contains("exceeds maximum allowed size of 16"))
        );
        assert_eq!(fs::read(&dest).unwrap(), b"0123456789abcdef");

        let mut writer = open_new_temp_file(&out_temp, false).unwrap();
        let stream_err = copy_reader_bounded(
            &mut Cursor::new(b"0123456789abcdefX"),
            &mut writer,
            &src_over,
            &out_temp,
            16,
        )
        .unwrap_err();
        assert!(
            matches!(stream_err, ReleaseError::ArchiveInvalid { ref message, .. } if message.contains("exceeds maximum allowed size of 16"))
        );

        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let nightly = dir.path().join("nightly-sparse");
        build_four_target_nightly_fixture(dir.path(), &keys, &nightly);
        let verified = test_verify_nightly(&nightly, &keys.public_key_base64);
        File::options()
            .write(true)
            .open(nightly.join("xtoolbox-linux-x86_64.tar.gz"))
            .unwrap()
            .set_len(RELEASE_TARBALL_BYTES_MAX + 1)
            .unwrap();
        let stable_out = dir.path().join("stable-oversize");
        let promo_err = promote_from_verified_bundle(
            &rotated_promote_opts(
                &nightly,
                &stable_out,
                &keys.public_key_base64,
                &keys.secret_key_path,
            ),
            verified,
        )
        .unwrap_err();
        assert!(
            matches!(promo_err, ReleaseError::ArchiveInvalid { ref message, .. } if message.contains("exceeds maximum allowed size"))
        );
        assert!(!stable_out.exists());
        assert!(
            !dir_entry_names(dir.path())
                .iter()
                .any(|n| n.contains("promote.tmp") || n.contains("copy.tmp"))
        );
    }

    #[test]
    fn promote_staging_leaves_no_new_entries_and_preserves_existing_dir() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let nightly_bad = dir.path().join("nightly-bad");
        build_four_target_nightly_fixture(dir.path(), &keys, &nightly_bad);
        let verified = test_verify_nightly(&nightly_bad, &keys.public_key_base64);
        File::options()
            .write(true)
            .open(nightly_bad.join("xtoolbox-linux-x86_64.tar.gz"))
            .unwrap()
            .set_len(RELEASE_TARBALL_BYTES_MAX + 1)
            .unwrap();

        let existing_out = dir.path().join("existing-out");
        fs::create_dir_all(&existing_out).unwrap();
        fs::write(existing_out.join("keep.txt"), b"preserve-me").unwrap();

        let err = promote_from_verified_bundle(
            &rotated_promote_opts(
                &nightly_bad,
                &existing_out,
                &keys.public_key_base64,
                &keys.secret_key_path,
            ),
            verified,
        )
        .unwrap_err();
        assert!(matches!(err, ReleaseError::ArchiveInvalid { .. }));
        assert_eq!(
            dir_entry_names(&existing_out),
            vec![String::from("keep.txt")]
        );
        assert_eq!(
            fs::read(existing_out.join("keep.txt")).unwrap(),
            b"preserve-me"
        );
        assert!(
            !dir_entry_names(dir.path())
                .iter()
                .any(|n| n.contains("promote.tmp"))
        );

        let nightly_ok = dir.path().join("nightly-ok");
        build_four_target_nightly_fixture(dir.path(), &keys, &nightly_ok);
        run_promote_release(&rotated_promote_opts(
            &nightly_ok,
            &existing_out,
            &keys.public_key_base64,
            &keys.secret_key_path,
        ))
        .unwrap();
        assert_eq!(
            fs::read(existing_out.join("keep.txt")).unwrap(),
            b"preserve-me"
        );
        assert!(existing_out.join("stable/latest").is_file());
        assert!(existing_out.join("manifest.json").is_file());
        assert!(
            !dir_entry_names(dir.path())
                .iter()
                .any(|n| n.contains("promote.tmp"))
        );
    }

    fn four_target_rel_files() -> Vec<PathBuf> {
        let tarballs = RELEASE_TARGETS
            .iter()
            .map(|target| DiscoveredTarball {
                filename: format!("xtoolbox-{target}.tar.gz"),
                source_path: PathBuf::new(),
                sha256: String::new(),
                zsync_source_path: Some(PathBuf::new()),
            })
            .collect::<Vec<_>>();
        build_promoted_rel_files(&tarballs)
    }

    fn build_staged_promotion_fixture(root: &Path) -> (PathBuf, Vec<PathBuf>) {
        let keys = run_keygen(&KeygenOptions {
            out_dir: root.join("keys"),
            force: false,
        })
        .unwrap();
        let nightly = root.join("nightly");
        build_four_target_nightly_fixture(root, &keys, &nightly);
        let stage_dir = root.join("staged");
        run_promote_release(&rotated_promote_opts(
            &nightly,
            &stage_dir,
            &keys.public_key_base64,
            &keys.secret_key_path,
        ))
        .unwrap();
        (stage_dir, four_target_rel_files())
    }

    #[cfg(unix)]
    struct ModeRestoreGuard(PathBuf);

    #[cfg(unix)]
    impl Drop for ModeRestoreGuard {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;

            if let Err(_err) = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755)) {}
        }
    }

    #[test]
    fn promote_existing_dir_rolls_back_on_late_rename_failure() {
        let dir = TempDir::new().unwrap();
        let (stage_dir, rel_files) = build_staged_promotion_fixture(dir.path());

        let existing_out = dir.path().join("existing-out");
        fs::create_dir_all(&existing_out).unwrap();
        fs::write(existing_out.join("keep.txt"), b"preserve-me").unwrap();
        fs::write(existing_out.join("manifest.json"), b"old-manifest").unwrap();

        let err =
            commit_files_into_existing_dir(&stage_dir, &existing_out, &rel_files, |src, dst| {
                if dst.ends_with("latest") {
                    return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                }
                fs::rename(src, dst)
            })
            .unwrap_err();
        assert!(matches!(
            err,
            ReleaseError::Io {
                operation: "commit promoted file",
                ..
            }
        ));
        assert_eq!(
            dir_entry_names(&existing_out),
            vec![String::from("keep.txt"), String::from("manifest.json")]
        );
        assert_eq!(
            fs::read(existing_out.join("manifest.json")).unwrap(),
            b"old-manifest"
        );
        assert_eq!(
            fs::read(existing_out.join("keep.txt")).unwrap(),
            b"preserve-me"
        );
        assert!(
            !dir_entry_names(dir.path())
                .iter()
                .any(|n| n.contains("promote.tmp") || n.contains("promote-backup.tmp"))
        );
    }

    #[test]
    fn promote_existing_dir_preserves_backup_when_rollback_restore_fails() {
        let dir = TempDir::new().unwrap();
        let (stage_dir, rel_files) = build_staged_promotion_fixture(dir.path());
        let existing_out = dir.path().join("existing-out");
        fs::create_dir_all(existing_out.join("stable")).unwrap();
        fs::write(existing_out.join("keep.txt"), b"preserve-me").unwrap();
        fs::write(existing_out.join("manifest.json"), b"old-manifest").unwrap();
        fs::write(existing_out.join("stable/latest"), b"0.0.9\n").unwrap();

        let err =
            commit_files_into_existing_dir(&stage_dir, &existing_out, &rel_files, |src, dst| {
                let is_stage_commit = src.starts_with(&stage_dir);
                if (is_stage_commit && dst.ends_with("latest"))
                    || (!is_stage_commit && dst.starts_with(&existing_out))
                {
                    return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                }
                fs::rename(src, dst)
            })
            .unwrap_err();
        let ReleaseError::Io {
            operation: "rollback promoted directory",
            path,
            message,
        } = err
        else {
            panic!("unexpected error variant: {err}");
        };
        assert_eq!(path, existing_out);
        for needle in [
            "commit promoted file",
            "rollback errors:",
            "restore ",
            "manifest.json",
            "latest",
            "unrecovered originals preserved in '",
        ] {
            assert!(message.contains(needle), "missing '{needle}' in {message}");
        }
        let backups: Vec<String> = dir_entry_names(dir.path())
            .into_iter()
            .filter(|name| name.contains("promote-backup.tmp"))
            .collect();
        assert_eq!(backups.len(), 1);
        let backup_dir = dir.path().join(backups.into_iter().next().unwrap());
        assert!(message.contains(&backup_dir.display().to_string()));
        assert_eq!(
            fs::read(backup_dir.join("manifest.json")).unwrap(),
            b"old-manifest"
        );
        assert_eq!(
            fs::read(backup_dir.join("stable/latest")).unwrap(),
            b"0.0.9\n"
        );
        assert_eq!(
            dir_entry_names(&existing_out),
            vec![
                String::from("keep.txt"),
                String::from("manifest.json"),
                String::from("stable"),
            ]
        );
        assert_eq!(
            dir_entry_names(&existing_out.join("stable")),
            Vec::<String>::new()
        );
        assert_eq!(
            fs::read(existing_out.join("keep.txt")).unwrap(),
            b"preserve-me"
        );
    }

    #[cfg(unix)]
    #[test]
    fn promote_existing_dir_rolls_back_on_readonly_channel_subdir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let nightly = dir.path().join("nightly");
        build_four_target_nightly_fixture(dir.path(), &keys, &nightly);

        let ro_out = dir.path().join("ro-out");
        let ro_stable = ro_out.join("stable");
        fs::create_dir_all(&ro_stable).unwrap();
        fs::write(ro_out.join("keep.txt"), b"preserve-me").unwrap();
        fs::write(ro_out.join("manifest.json"), b"old-manifest").unwrap();
        let restore = ModeRestoreGuard(ro_stable.clone());
        fs::set_permissions(&ro_stable, fs::Permissions::from_mode(0o555)).unwrap();
        if File::create(ro_stable.join("probe")).is_ok() {
            return;
        }
        let err = run_promote_release(&rotated_promote_opts(
            &nightly,
            &ro_out,
            &keys.public_key_base64,
            &keys.secret_key_path,
        ))
        .unwrap_err();
        drop(restore);

        assert!(matches!(
            err,
            ReleaseError::Io {
                operation: "commit promoted file",
                ..
            }
        ));
        assert_eq!(
            dir_entry_names(&ro_out),
            vec![
                String::from("keep.txt"),
                String::from("manifest.json"),
                String::from("stable")
            ]
        );
        assert_eq!(
            fs::read(ro_out.join("manifest.json")).unwrap(),
            b"old-manifest"
        );
        assert_eq!(fs::read(ro_out.join("keep.txt")).unwrap(), b"preserve-me");
        assert_eq!(dir_entry_names(&ro_stable), Vec::<String>::new());
        assert!(
            !dir_entry_names(dir.path())
                .iter()
                .any(|n| n.contains("promote.tmp") || n.contains("promote-backup.tmp"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn promote_existing_dir_rejects_stat_error_and_rolls_back() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let (stage_dir, rel_files) = build_staged_promotion_fixture(dir.path());
        let existing_out = dir.path().join("existing-out");
        let stable_dir = existing_out.join("stable");
        fs::create_dir_all(&stable_dir).unwrap();
        fs::write(existing_out.join("keep.txt"), b"preserve-me").unwrap();
        fs::write(existing_out.join("manifest.json"), b"old-manifest").unwrap();

        let restore = ModeRestoreGuard(stable_dir.clone());
        fs::set_permissions(&stable_dir, fs::Permissions::from_mode(0o000)).unwrap();
        if !matches!(
            stat_existing_dest(&stable_dir.join("latest")),
            Err(ReleaseError::Io {
                operation: "stat promoted destination file",
                ..
            })
        ) {
            return;
        }
        fs::set_permissions(&stable_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let err =
            commit_files_into_existing_dir(&stage_dir, &existing_out, &rel_files, |src, dst| {
                fs::rename(src, dst)?;
                if dst.ends_with("manifest.json.minisig") {
                    fs::set_permissions(&stable_dir, fs::Permissions::from_mode(0o000))?;
                }
                Ok(())
            })
            .unwrap_err();
        drop(restore);

        assert!(matches!(
            err,
            ReleaseError::Io {
                operation: "stat promoted destination file",
                ..
            }
        ));
        assert_eq!(
            dir_entry_names(&existing_out),
            vec![
                String::from("keep.txt"),
                String::from("manifest.json"),
                String::from("stable")
            ]
        );
        assert_eq!(
            fs::read(existing_out.join("manifest.json")).unwrap(),
            b"old-manifest"
        );
        assert_eq!(
            fs::read(existing_out.join("keep.txt")).unwrap(),
            b"preserve-me"
        );
        assert_eq!(dir_entry_names(&stable_dir), Vec::<String>::new());
        assert!(
            !dir_entry_names(dir.path())
                .iter()
                .any(|n| n.contains("promote-backup.tmp"))
        );
    }

    #[test]
    fn build_zsync_rejects_apple_xip_and_dmg_artifacts() {
        let dir = TempDir::new().unwrap();
        let apple_xip = dir.path().join("Xcode.xip");
        let apple_dmg = dir.path().join("iOS_Simulator_Runtime.dmg");
        write_fake_binary(&apple_xip, b"xip");
        write_fake_binary(&apple_dmg, b"dmg");
        assert!(
            run_build_zsync(&BuildZsyncOptions {
                in_path: apple_xip,
                out_path: dir.path().join("Xcode.xip.zsync"),
                filename: None,
                url: None,
                blocksize: 512,
            })
            .is_err()
        );
        assert!(
            run_build_zsync(&BuildZsyncOptions {
                in_path: apple_dmg,
                out_path: dir.path().join("runtime.dmg.zsync"),
                filename: None,
                url: None,
                blocksize: 512,
            })
            .is_err()
        );
        let canonical_desktop_dmg = dir.path().join("xtoolbox-app-macos-aarch64.dmg");
        write_fake_binary(&canonical_desktop_dmg, b"dmg");
        assert!(
            run_build_zsync(&BuildZsyncOptions {
                in_path: canonical_desktop_dmg,
                out_path: dir.path().join("desktop.dmg.zsync"),
                filename: None,
                url: None,
                blocksize: 512,
            })
            .is_err()
        );
    }

    #[test]
    fn package_tarball_and_build_zsync_achieve_over_50_percent_delta_reuse() {
        let dir = TempDir::new().unwrap();
        let mut bin_v1 = vec![0u8; 256 * 1024];
        let mut state: u32 = 0x2468_ace1;
        for (idx, byte) in bin_v1.iter_mut().enumerate() {
            if idx % 16 < 4 {
                *byte = u8::try_from((idx / 16) % 251).unwrap();
            } else {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = u8::try_from((state >> 24) & 0xff).unwrap();
            }
        }
        let banner_v1 = b"#!/bin/sh\necho 'xtoolbox 1.0.0'\n";
        bin_v1[..banner_v1.len()].copy_from_slice(banner_v1);
        let mut bin_v2 = bin_v1.clone();
        let banner_v2 = b"#!/bin/sh\necho 'xtoolbox 1.0.1'\n";
        bin_v2[..banner_v2.len()].copy_from_slice(banner_v2);

        let bin1_path = dir.path().join("xtoolbox-v1");
        let bin2_path = dir.path().join("xtoolbox-v2");
        write_fake_binary(&bin1_path, &bin_v1);
        write_fake_binary(&bin2_path, &bin_v2);

        let tar1 = dir.path().join("xtoolbox-v1.tar.gz");
        let tar2 = dir.path().join("xtoolbox-v2.tar.gz");
        let zsync2 = dir.path().join("xtoolbox-v2.tar.gz.zsync");
        run_package_tarball(&PackageTarballOptions {
            bin_path: bin1_path,
            out_path: tar1.clone(),
        })
        .unwrap();
        run_package_tarball(&PackageTarballOptions {
            bin_path: bin2_path,
            out_path: tar2.clone(),
        })
        .unwrap();
        run_build_zsync(&BuildZsyncOptions {
            in_path: tar2,
            out_path: zsync2.clone(),
            filename: Some(String::from("xtoolbox-linux-x86_64.tar.gz")),
            url: Some(String::from("xtoolbox-linux-x86_64.tar.gz")),
            blocksize: ZSYNC_DEFAULT_BLOCKSIZE,
        })
        .unwrap();

        let ctrl = ZsyncControl::parse(&fs::read(&zsync2).unwrap()).unwrap();
        let plan = xtoolbox_core::zsync::match_seed_blocks(&ctrl, &tar1).unwrap();
        assert!(
            plan.matched_bytes.saturating_mul(100) > ctrl.length.saturating_mul(50),
            "expected >50% real compressed reuse, got {}/{} bytes",
            plan.matched_bytes,
            ctrl.length
        );
    }

    #[test]
    fn compat_check_validates_committed_matrix_and_rejects_tampered() {
        let matrix_path = PathBuf::from("../../crates/xtoolbox-core/data/compatibility.json");
        let report = run_compat_check(&CompatCheckOptions {
            file: matrix_path,
            require_embedded_match: true,
        })
        .unwrap();
        assert_eq!(report.schema, 1);
        assert!(report.sequence >= 2_026_121_201);
        assert!(report.matches_embedded);
        assert!(report.xcodes >= 5);
        assert!(report.runtimes >= 5);

        let dir = TempDir::new().unwrap();
        let bad_file = dir.path().join("bad-compat.json");
        fs::write(&bad_file, b"{}").unwrap();
        assert!(
            run_compat_check(&CompatCheckOptions {
                file: bad_file,
                require_embedded_match: false,
            })
            .is_err()
        );
    }

    const INDEX_FIXTURE: &str = r#"<?xml version="1.0"?>
<plist version="1.0"><dict>
<key>downloadables</key><array>
<dict>
  <key>platform</key><string>com.apple.platform.iphonesimulator</string>
  <key>simulatorVersion</key><dict>
    <key>version</key><string>26.5.0</string>
    <key>buildUpdate</key><string>23F77</string>
  </dict>
  <key>hostRequirements</key><dict>
    <key>minHostVersion</key><string>26.2.0</string>
    <key>minXcodeVersion</key><string>26.5.0</string>
  </dict>
</dict>
<dict>
  <key>platform</key><string>tvOS</string>
  <key>version</key><string>26.5</string>
  <key>hostRequirements</key><dict><key>minHostVersion</key><string>99</string></dict>
</dict>
</array>
<key>sdkToSimulatorMappings</key><array><dict>
  <key>sdkBuildUpdate</key><string>23F76</string>
  <key>simulatorBuildUpdate</key><string>23F77</string>
  <key>simulatorIdentifier</key><string>com.apple.dmg.iPhoneSimulatorSDK26_5</string>
</dict></array>
</dict></plist>"#;

    fn index_options(dir: &TempDir) -> CompatVerifyIndexOptions {
        CompatVerifyIndexOptions {
            file: PathBuf::from("../../crates/xtoolbox-core/data/compatibility.json"),
            index: dir.path().join("index2.dvtdownloadableindex"),
        }
    }

    #[test]
    fn compat_verify_index_matches_ios_build_and_sdk_and_reports_missing_rows() {
        let dir = TempDir::new().unwrap();
        let options = index_options(&dir);
        fs::write(&options.index, INDEX_FIXTURE).unwrap();
        let report = run_compat_verify_index(&options).unwrap();
        assert!(report.ok);
        assert!(report.drifts.is_empty());
        assert_eq!(report.matches.len(), 1);
        assert_eq!(report.matches[0].build, "23F77");
        assert_eq!(report.matches[0].sdk_builds, ["23F76"]);
        assert!(
            report
                .unmatched
                .iter()
                .any(|row| row.build.as_deref() == Some("24C40"))
        );
    }

    #[test]
    fn compat_verify_index_checks_each_floor_numerically_and_detects_mapping_drift() {
        let dir = TempDir::new().unwrap();
        let options = index_options(&dir);
        for (before, after, field) in [
            ("26.2.0", "26.10", "macos_min"),
            (
                "<key>minXcodeVersion</key><string>26.5.0",
                "<key>minXcodeVersion</key><string>26.6",
                "xcode_min",
            ),
        ] {
            fs::write(&options.index, INDEX_FIXTURE.replace(before, after)).unwrap();
            let report = run_compat_verify_index(&options).unwrap();
            assert!(!report.ok);
            assert_eq!(report.drifts.len(), 1);
            assert_eq!(report.drifts[0].field, field);
            assert!(report.drifts[0].hard);
        }
        let mismatch = INDEX_FIXTURE.replace(
            "simulatorBuildUpdate</key><string>23F77",
            "simulatorBuildUpdate</key><string>23F78",
        );
        fs::write(&options.index, mismatch).unwrap();
        let report = run_compat_verify_index(&options).unwrap();
        assert!(report.ok);
        assert_eq!(report.drifts[0].field, "simulatorBuildUpdate");
        assert!(!report.drifts[0].hard);
        assert_eq!(report.matches[0].sdk_builds, Vec::<String>::new());
    }

    #[test]
    fn compat_verify_index_uses_strictest_matching_build_across_variants() {
        let dir = TempDir::new().unwrap();
        let options = index_options(&dir);
        let variant = r"<dict>
            <key>platform</key><string>iOS</string>
            <key>userInfo</key><dict>
                <key>BuildUpdate</key><string>23F77</string>
                <key>SimulatorVersion</key><string>26.5</string>
            </dict>
            <key>hostRequirements</key><dict>
                <key>minHostVersion</key><string>26.3</string>
            </dict>
        </dict>";
        let fixture = INDEX_FIXTURE.replacen("<array>", &format!("<array>{variant}"), 1);
        fs::write(&options.index, &fixture).unwrap();
        let report = run_compat_verify_index(&options).unwrap();
        assert!(!report.ok);
        assert_eq!(report.matches[0].downloadables, 2);
        assert_eq!(report.drifts[0].index, "26.3");

        let other_build = fixture
            .replacen("23F77", "23F78", 1)
            .replace("26.2.0", "15.6");
        fs::write(&options.index, other_build).unwrap();
        let report = run_compat_verify_index(&options).unwrap();
        assert!(report.ok);
        assert_eq!(report.matches[0].downloadables, 1);
        assert!(
            report
                .unmatched
                .iter()
                .any(|row| row.build.as_deref() == Some("23F78"))
        );
        assert_eq!(report.drifts[0].index, "15.6");
        assert!(!report.drifts[0].hard);
    }

    fn build_linux_only_nightly_fixture_no_zsync(
        base_dir: &Path,
        keys: &KeygenReport,
        out_dir: &Path,
    ) {
        let artifacts_dir = base_dir.join("artifacts");
        fs::create_dir_all(&artifacts_dir).unwrap();
        let bin = base_dir.join("xtoolbox-bin-linux-x86_64");
        write_fake_binary(&bin, b"#!/bin/sh\necho 'xtoolbox linux-x86_64'\n");
        run_package_tarball(&PackageTarballOptions {
            bin_path: bin,
            out_path: artifacts_dir.join("xtoolbox-linux-x86_64.tar.gz"),
        })
        .unwrap();
        let spec_path = base_dir.join("spec-linux-only.json");
        let spec_json = sample_spec_json("https://xtoolbox.dev/releases", &["linux-x86_64"]);
        fs::write(&spec_path, serde_json::to_vec_pretty(&spec_json).unwrap()).unwrap();
        run_build_manifest(&BuildManifestOptions {
            spec_path,
            channel: Channel::Nightly,
            out_dir: out_dir.to_path_buf(),
            artifacts_dir: Some(artifacts_dir),
            secret_key: SecretKeySource::File(keys.secret_key_path.clone()),
            allow_loopback_http: false,
            require_production_pubkey: false,
        })
        .unwrap();
    }

    #[test]
    fn promote_existing_dir_rejects_stale_managed_archive_and_zsync_sidecar() {
        let dir = TempDir::new().unwrap();
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.path().join("keys"),
            force: false,
        })
        .unwrap();
        let nightly_linux = dir.path().join("nightly-linux");
        build_linux_only_nightly_fixture_no_zsync(dir.path(), &keys, &nightly_linux);

        let existing_out = dir.path().join("existing-out");
        fs::create_dir_all(&existing_out).unwrap();
        fs::write(existing_out.join("keep.txt"), b"preserve-me").unwrap();
        fs::write(existing_out.join("manifest.json"), b"old-manifest").unwrap();

        let stale_macos = existing_out.join("xtoolbox-macos-aarch64.tar.gz");
        fs::write(&stale_macos, b"stale-macos").unwrap();
        let opts = rotated_promote_opts(
            &nightly_linux,
            &existing_out,
            &keys.public_key_base64,
            &keys.secret_key_path,
        );
        let macos_err = run_promote_release(&opts).unwrap_err();
        assert!(matches!(
            macos_err,
            ReleaseError::PathUnsafe { ref reason, .. }
                if reason.contains("stale managed release entry")
        ));
        assert_eq!(
            fs::read(existing_out.join("manifest.json")).unwrap(),
            b"old-manifest"
        );
        fs::remove_file(&stale_macos).unwrap();

        let stale_zsync = existing_out.join("xtoolbox-linux-x86_64.tar.gz.zsync");
        fs::write(&stale_zsync, b"stale-zsync").unwrap();
        let zsync_err = run_promote_release(&opts).unwrap_err();
        assert!(matches!(
            zsync_err,
            ReleaseError::PathUnsafe { ref reason, .. }
                if reason.contains("stale managed release entry")
        ));
        assert_eq!(
            fs::read(existing_out.join("manifest.json")).unwrap(),
            b"old-manifest"
        );
        fs::remove_file(&stale_zsync).unwrap();

        run_promote_release(&opts).unwrap();
        assert!(existing_out.join("stable/latest").is_file());
        assert_eq!(
            fs::read(existing_out.join("keep.txt")).unwrap(),
            b"preserve-me"
        );
        assert!(
            !dir_entry_names(dir.path())
                .iter()
                .any(|n| n.contains("promote.tmp") || n.contains("promote-backup.tmp"))
        );
    }

    #[test]
    fn compat_verify_index_rejects_corrupt_or_oversized_metadata() {
        let dir = TempDir::new().unwrap();
        let mut options = index_options(&dir);
        for invalid in [
            String::from("corrupt"),
            INDEX_FIXTURE.replace("26.2.0", "unknown"),
            INDEX_FIXTURE.replace("downloadables", "missing"),
        ] {
            fs::write(&options.index, invalid).unwrap();
            assert!(run_compat_verify_index(&options).is_err());
        }
        File::create(&options.index)
            .unwrap()
            .set_len(8 * 1024 * 1024 + 1)
            .unwrap();
        assert!(matches!(
            run_compat_verify_index(&options),
            Err(ReleaseError::Core(CoreError::FileTooLarge { .. }))
        ));
        options.file = dir.path().join("broken.json");
        fs::write(&options.file, b"{}").unwrap();
        fs::write(&options.index, INDEX_FIXTURE).unwrap();
        assert!(run_compat_verify_index(&options).is_err());
    }

    fn build_manifest_only_fixture(dir: &Path) -> (PathBuf, String) {
        let keys = run_keygen(&KeygenOptions {
            out_dir: dir.join("keys"),
            force: false,
        })
        .unwrap();
        let spec_path = dir.join("spec.json");
        fs::write(
            &spec_path,
            serde_json::to_vec(&serde_json::json!({
                "version": "1.0.0",
                "min_version_to_apply": "0.1.0-0",
                "release_base_url": "https://xtoolbox.dev/releases",
                "xtoolbox_assets": {
                    "linux-x86_64": {
                        "url": "https://xtoolbox.dev/releases/1.0.0/xtoolbox-linux-x86_64.tar.gz",
                        "sha256": "a".repeat(64),
                        "bytes": 4096
                    }
                },
                "components": {
                    "xtool": {
                        "version": "1.26.0",
                        "status": "stable",
                        "assets": {
                            "linux-x86_64": {
                                "url": "https://github.com/xtool-org/xtool/releases/download/1.26.0/xtool-x86_64.AppImage",
                                "sha256": "b".repeat(64),
                                "bytes": 57_289_208_u64
                            }
                        }
                    }
                },
                "compat": [
                    { "xtool": ">=1.24, <2.0", "swift": "6.4.x", "status": "supported" },
                    { "xtool": ">=2.0.0-0", "swift": "*", "status": "unsupported" }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let out_dir = dir.join("manifest-out");
        run_build_manifest(&BuildManifestOptions {
            spec_path,
            channel: Channel::Nightly,
            out_dir: out_dir.clone(),
            artifacts_dir: None,
            secret_key: SecretKeySource::File(keys.secret_key_path),
            allow_loopback_http: false,
            require_production_pubkey: false,
        })
        .unwrap();
        (out_dir, keys.public_key_base64)
    }

    #[test]
    fn verify_manifest_round_trips_manifest_only_bundle_and_rejects_tamper_or_stray_files() {
        let dir = TempDir::new().unwrap();
        let (out_dir, pubkey) = build_manifest_only_fixture(dir.path());
        let report = run_verify_manifest(&VerifyManifestOptions {
            dir: out_dir.clone(),
            channel: Channel::Nightly,
            pubkey: pubkey.clone(),
            allow_loopback_http: false,
        })
        .unwrap();
        assert!(report.ok);
        assert_eq!(report.channel, Channel::Nightly);
        assert_eq!(report.version, "1.0.0");

        let wrong_channel = run_verify_manifest(&VerifyManifestOptions {
            dir: out_dir.clone(),
            channel: Channel::Stable,
            pubkey: pubkey.clone(),
            allow_loopback_http: false,
        });
        assert!(wrong_channel.is_err());

        fs::write(out_dir.join("stray.txt"), b"unexpected").unwrap();
        let stray = run_verify_manifest(&VerifyManifestOptions {
            dir: out_dir.clone(),
            channel: Channel::Nightly,
            pubkey: pubkey.clone(),
            allow_loopback_http: false,
        });
        assert!(stray.is_err());
        fs::remove_file(out_dir.join("stray.txt")).unwrap();

        let original = fs::read_to_string(out_dir.join("manifest.json")).unwrap();
        fs::write(
            out_dir.join("manifest.json"),
            original.replace("1.26.0", "1.27.0"),
        )
        .unwrap();
        let tampered = run_verify_manifest(&VerifyManifestOptions {
            dir: out_dir,
            channel: Channel::Nightly,
            pubkey,
            allow_loopback_http: false,
        });
        assert!(tampered.is_err());
    }
}
