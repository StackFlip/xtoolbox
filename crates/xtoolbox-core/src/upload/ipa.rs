//! Bounded `.ipa` ZIP inspection, `Info.plist` parsing, and streaming checksums.
//!
//! Validates ZIP archive entry names before reading metadata, reads `Info.plist`
//! with an explicit uncompressed byte cap, checks code signature and provisioning
//! profile presence, and computes MD5 + SHA-256 digests in a single streaming pass.

use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use md5::Md5;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

/// Maximum ZIP archive entries inspected in a single `.ipa`.
pub const IPA_ENTRIES_MAX: usize = 65_536;

/// Maximum ZIP central directory byte size permitted before parsing (64 MiB).
pub const ZIP_CENTRAL_DIR_BYTES_MAX: u64 = 64 * 1024 * 1024;

/// Maximum `Info.plist` size permitted when inspecting an `.ipa` (1 MiB).
pub const INFO_PLIST_BYTES_MAX: u64 = 1_048_576;

/// Fixed 64 KiB streaming I/O buffer used for checksum computation.
pub const STREAM_BUFFER_BYTES: usize = 65_536;

/// Fixed 5 MiB part size used for App Store Connect composite MD5 checksums.
pub const COMPOSITE_MD5_CHUNK_BYTES: u64 = 5 * 1024 * 1024;

/// Maximum optional `--asset-description` plist size permitted (1 MiB).
pub const ASSET_DESCRIPTION_BYTES_MAX: u64 = 1_048_576;

/// Maximum directory nesting depth permitted for `.ipa` archive entries.
pub const PATH_DEPTH_MAX: usize = 64;

const ZIP_EOCD_MIN_LEN: usize = 22;
const ZIP_EOCD_SCAN_BYTES_MAX: u64 = 65_557;
const ZIP_EOCD_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];

/// File identity captured during `.ipa` preflight to detect mid-upload mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    pub file_size: u64,
    pub unix_dev_ino: Option<(u64, u64)>,
}

/// Target Apple platform mapped to App Store Connect API `platform` enum values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum AscPlatform {
    /// iOS / iPadOS (`IOS`).
    #[serde(rename = "IOS")]
    Ios,
    /// macOS (`MAC_OS`).
    #[serde(rename = "MAC_OS")]
    MacOs,
    /// tvOS (`TV_OS`).
    #[serde(rename = "TV_OS")]
    TvOs,
    /// visionOS (`VISION_OS`).
    #[serde(rename = "VISION_OS")]
    VisionOs,
}

impl AscPlatform {
    /// Returns the App Store Connect API string representation.
    #[must_use]
    pub const fn as_api_str(self) -> &'static str {
        match self {
            Self::Ios => "IOS",
            Self::MacOs => "MAC_OS",
            Self::TvOs => "TV_OS",
            Self::VisionOs => "VISION_OS",
        }
    }

    fn parse_platform_token(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "iphoneos" | "iphonesimulator" => Some(Self::Ios),
            "macosx" => Some(Self::MacOs),
            "appletvos" | "appletvsimulator" => Some(Self::TvOs),
            "xros" | "xrsimulator" | "visionos" => Some(Self::VisionOs),
            _ => None,
        }
    }
}

/// Controls whether `.ipa` preflight requires `_CodeSignature` and provisioning profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignaturePolicy {
    /// Reject archives missing `_CodeSignature` or `embedded.mobileprovision`.
    RequireSigned,
    /// Record booleans in metadata without failing on missing signature artifacts.
    AllowUnsigned,
}

/// Streaming MD5, SHA-256, and composite MD5 digests alongside exact byte size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileChecksums {
    /// Lowercase hexadecimal MD5 digest (32 characters).
    pub md5_hex: String,
    /// Lowercase hexadecimal SHA-256 digest (64 characters).
    pub sha256_hex: String,
    /// Multipart composite MD5 formatted as `<md5>-<parts>-5242880`.
    pub composite_md5: String,
    /// Exact number of bytes hashed.
    pub file_size: u64,
}

/// Validated optional `ASSET_DESCRIPTION` plist metadata (zero filename restriction).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssetDescriptionMetadata {
    /// Base file name of the supplied plist (any valid filename accepted).
    pub file_name: String,
    /// Total file size in bytes.
    pub file_size: u64,
    /// App Store Connect UTI (`com.apple.xml-property-list` or `com.apple.binary-property-list`).
    pub uti: String,
    /// Streaming MD5, SHA-256, and composite MD5 checksums.
    pub checksums: FileChecksums,
    /// Captured file size and Unix `(dev, ino)` used to detect mid-upload mutation.
    #[serde(skip)]
    pub(crate) file_identity: Option<FileIdentity>,
}

/// Extracted `.ipa` metadata and streaming checksums produced by local preflight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IpaMetadata {
    /// Base file name of the `.ipa` archive.
    pub file_name: String,
    /// Total file size in bytes.
    pub file_size: u64,
    /// Relative bundle directory inside the archive (e.g. `Payload/App.app`).
    pub app_bundle_dir: String,
    /// `CFBundleIdentifier` extracted from `Info.plist`.
    pub bundle_id: String,
    /// `CFBundleShortVersionString` extracted from `Info.plist`.
    pub short_version: String,
    /// `CFBundleVersion` extracted from `Info.plist`.
    pub bundle_version: String,
    /// Target App Store Connect platform.
    pub platform: AscPlatform,
    /// Whether `Payload/<App>.app/_CodeSignature` was present.
    pub has_code_signature: bool,
    /// Whether `Payload/<App>.app/embedded.mobileprovision` was present.
    pub has_mobileprovision: bool,
    /// Total ZIP entry count observed.
    pub entry_count: u64,
    /// Single-pass streaming MD5 and SHA-256 checksums.
    pub checksums: FileChecksums,
    /// Captured file size and Unix `(dev, ino)` used to detect mid-upload mutation.
    #[serde(skip)]
    pub(crate) file_identity: Option<FileIdentity>,
}

/// Errors returned while inspecting or hashing an `.ipa` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpaError {
    /// Filesystem I/O failure.
    Io {
        /// Short operation label.
        operation: &'static str,
        /// Path associated with the failure.
        path: PathBuf,
        /// OS error detail.
        message: String,
    },
    /// Archive is not a valid non-empty `.ipa` ZIP file.
    InvalidArchive {
        /// Archive path.
        path: PathBuf,
        /// Explanation.
        message: String,
    },
    /// Archive exceeds [`IPA_ENTRIES_MAX`].
    TooManyEntries {
        /// Reported archive entry count.
        count: usize,
        /// Configured cap.
        max: usize,
    },
    /// Archive contains an unsafe or escaping entry path.
    UnsafeEntryPath {
        /// Raw entry path.
        entry: String,
        /// Rejection reason.
        reason: &'static str,
    },
    /// Archive contains multiple `.app` bundles under `Payload/`.
    MultipleAppBundles {
        /// First bundle directory encountered.
        first: String,
        /// Conflicting bundle directory encountered.
        second: String,
    },
    /// Archive lacks `Payload/<App>.app/Info.plist`.
    MissingInfoPlist,
    /// `Info.plist` exceeds [`INFO_PLIST_BYTES_MAX`].
    InfoPlistTooLarge {
        /// Observed size in bytes.
        size: u64,
        /// Configured cap.
        max: u64,
    },
    /// `Info.plist` could not be decoded as XML or binary plist.
    InvalidInfoPlist {
        /// Decoder error detail.
        message: String,
    },
    /// Required `Info.plist` key is missing or empty.
    MissingPlistField {
        /// Missing plist key name.
        field: &'static str,
    },
    /// Could not map `DTPlatformName` or `CFBundleSupportedPlatforms` to an ASC platform.
    UnsupportedPlatform {
        /// Raw platform value observed, or `"<none>"`.
        raw: String,
    },
    /// Archive lacks signing or provisioning artifacts under [`SignaturePolicy::RequireSigned`].
    UnsignedArchive {
        /// Whether `_CodeSignature` was found.
        has_code_signature: bool,
        /// Whether `embedded.mobileprovision` was found.
        has_mobileprovision: bool,
    },
    /// Optional `--asset-description` plist failed local validation.
    InvalidAssetDescription {
        /// Plist path.
        path: PathBuf,
        /// Safe failure explanation.
        message: String,
    },
}

impl fmt::Display for IpaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "{operation} '{}': {message}", path.display()),
            Self::InvalidArchive { path, message } => {
                write!(f, "invalid .ipa archive '{}': {message}", path.display())
            }
            Self::TooManyEntries { count, max } => {
                write!(f, ".ipa contains {count} entries, exceeding max {max}")
            }
            Self::UnsafeEntryPath { entry, reason } => {
                write!(f, "unsafe .ipa entry '{entry}': {reason}")
            }
            Self::MultipleAppBundles { first, second } => {
                write!(
                    f,
                    ".ipa contains multiple app bundles under Payload/: '{first}' and '{second}'"
                )
            }
            Self::MissingInfoPlist => {
                write!(f, ".ipa is missing Payload/<App>.app/Info.plist")
            }
            Self::InfoPlistTooLarge { size, max } => {
                write!(f, "Info.plist size {size} bytes exceeds {max}-byte cap")
            }
            Self::InvalidInfoPlist { message } => {
                write!(f, "failed to parse Info.plist: {message}")
            }
            Self::MissingPlistField { field } => {
                write!(f, "Info.plist is missing non-empty '{field}'")
            }
            Self::UnsupportedPlatform { raw } => {
                write!(f, "unsupported Info.plist platform '{raw}'")
            }
            Self::UnsignedArchive {
                has_code_signature,
                has_mobileprovision,
            } => write!(
                f,
                ".ipa preflight failed signing check \
                 (has_code_signature={has_code_signature}, \
                 has_mobileprovision={has_mobileprovision}); pass --allow-unsigned to override"
            ),
            Self::InvalidAssetDescription { path, message } => {
                write!(
                    f,
                    "invalid asset description '{}': {message}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for IpaError {}

#[derive(Debug, Deserialize)]
struct RawInfoPlist {
    #[serde(rename = "CFBundleIdentifier")]
    bundle_id: Option<String>,
    #[serde(rename = "CFBundleShortVersionString")]
    short_version: Option<String>,
    #[serde(rename = "CFBundleVersion")]
    bundle_version: Option<String>,
    #[serde(rename = "DTPlatformName")]
    dt_platform_name: Option<String>,
    #[serde(rename = "CFBundleSupportedPlatforms")]
    supported_platforms: Option<Vec<String>>,
}

struct ParsedInfoPlist {
    bundle_id: String,
    short_version: String,
    bundle_version: String,
    platform: AscPlatform,
}

struct ArchiveScan {
    app_bundle_name: String,
    info_plist_index: usize,
    has_code_signature: bool,
    has_mobileprovision: bool,
    entry_count: u64,
}

/// Inspects an `.ipa` archive, parses `Info.plist`, checks signature presence,
/// and computes streaming MD5 + SHA-256 digests from the same opened file handle.
///
/// # Errors
///
/// Returns [`IpaError`] if the archive is unreadable, malformed, contains path
/// traversal entries, exceeds metadata or central-directory caps, mutates during
/// hashing, lacks required `Info.plist` fields, or fails [`SignaturePolicy::RequireSigned`].
pub fn inspect_ipa(
    path: &Path,
    signature_policy: SignaturePolicy,
) -> Result<IpaMetadata, IpaError> {
    let mut file = File::open(path).map_err(|err| io_err("open .ipa", path, &err))?;
    let (file_name, identity) = validate_open_ipa_file(&file, path)?;
    validate_zip_central_dir_size(&mut file, identity.file_size, path)?;

    let mut hash_file = file
        .try_clone()
        .map_err(|err| io_err("clone .ipa handle", path, &err))?;
    let mut archive = ZipArchive::new(file).map_err(|err| IpaError::InvalidArchive {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;

    let scan = scan_archive_entries(&mut archive, path)?;
    let plist_bytes = read_info_plist_bounded(&mut archive, scan.info_plist_index, path)?;
    let parsed = parse_info_plist(&plist_bytes)?;
    enforce_signature_policy(
        signature_policy,
        scan.has_code_signature,
        scan.has_mobileprovision,
    )?;
    drop(archive);

    hash_file
        .seek(SeekFrom::Start(0))
        .map_err(|err| io_err("rewind .ipa for checksums", path, &err))?;
    let checksums = compute_reader_checksums(&mut hash_file, path, identity.file_size)?;
    verify_file_unchanged(&hash_file, path, identity, checksums.file_size)?;

    Ok(IpaMetadata {
        file_name,
        file_size: identity.file_size,
        app_bundle_dir: format!("Payload/{}", scan.app_bundle_name),
        bundle_id: parsed.bundle_id,
        short_version: parsed.short_version,
        bundle_version: parsed.bundle_version,
        platform: parsed.platform,
        has_code_signature: scan.has_code_signature,
        has_mobileprovision: scan.has_mobileprovision,
        entry_count: scan.entry_count,
        checksums,
        file_identity: Some(identity),
    })
}

/// Validates an optional `--asset-description` plist file at any path or filename
/// and computes streaming checksums without mutating the file.
///
/// Unlike `iTMSTransporter`, any valid XML or binary property-list dictionary path
/// is accepted (no `AppStoreInfo.plist` filename restriction).
///
/// # Errors
///
/// Returns [`IpaError::Io`] or [`IpaError::InvalidAssetDescription`] if the file is
/// missing, exceeds [`ASSET_DESCRIPTION_BYTES_MAX`], is not a valid plist dictionary,
/// or changes on disk during hashing.
pub fn inspect_asset_description(path: &Path) -> Result<AssetDescriptionMetadata, IpaError> {
    let file =
        File::open(path).map_err(|err| io_err("open asset description plist", path, &err))?;
    let (file_name, identity) = validate_open_ipa_file(&file, path)?;
    if identity.file_size > ASSET_DESCRIPTION_BYTES_MAX {
        return Err(IpaError::InvalidAssetDescription {
            path: path.to_path_buf(),
            message: format!(
                "file size {} exceeds {ASSET_DESCRIPTION_BYTES_MAX}-byte cap",
                identity.file_size
            ),
        });
    }
    let mut hash_file = file
        .try_clone()
        .map_err(|err| io_err("clone asset description handle", path, &err))?;
    let mut bytes = Vec::new();
    file.take(ASSET_DESCRIPTION_BYTES_MAX.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| io_err("read asset description plist", path, &err))?;
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_len > ASSET_DESCRIPTION_BYTES_MAX {
        return Err(IpaError::InvalidAssetDescription {
            path: path.to_path_buf(),
            message: format!("plist exceeds {ASSET_DESCRIPTION_BYTES_MAX}-byte cap"),
        });
    }
    let parsed: plist::Value =
        plist::from_bytes(&bytes).map_err(|err| IpaError::InvalidAssetDescription {
            path: path.to_path_buf(),
            message: format!("failed to parse plist: {err}"),
        })?;
    if !matches!(parsed, plist::Value::Dictionary(_)) {
        return Err(IpaError::InvalidAssetDescription {
            path: path.to_path_buf(),
            message: String::from("asset description plist root must be a dictionary"),
        });
    }
    let uti = if bytes.starts_with(b"bplist") {
        String::from("com.apple.binary-property-list")
    } else {
        String::from("com.apple.xml-property-list")
    };
    hash_file
        .seek(SeekFrom::Start(0))
        .map_err(|err| io_err("rewind asset description plist", path, &err))?;
    let checksums = compute_reader_checksums(&mut hash_file, path, identity.file_size)?;
    verify_file_unchanged(&hash_file, path, identity, checksums.file_size)?;
    Ok(AssetDescriptionMetadata {
        file_name,
        file_size: identity.file_size,
        uti,
        checksums,
        file_identity: Some(identity),
    })
}

/// Computes streaming MD5, SHA-256, and composite MD5 digests in a single pass.
///
/// # Errors
///
/// Returns [`IpaError::Io`] on read failure or [`IpaError::InvalidArchive`] on byte-count overflow.
///
/// # Panics
///
/// Panics only if the internal MD5 (32 hex) or SHA-256 (64 hex) digest length invariant fails.
pub fn compute_file_checksums(path: &Path) -> Result<FileChecksums, IpaError> {
    let mut file = File::open(path).map_err(|err| io_err("open .ipa for checksums", path, &err))?;
    let expected = file
        .metadata()
        .map_err(|err| io_err("stat .ipa", path, &err))?;
    let identity = capture_metadata_identity(&expected);
    let sums = compute_reader_checksums(&mut file, path, identity.file_size)?;
    verify_file_unchanged(&file, path, identity, sums.file_size)?;
    Ok(sums)
}

struct CompositeMd5Hasher {
    part_hasher: Md5,
    composite_hasher: Md5,
    part_bytes: u64,
    part_count: u64,
}

impl CompositeMd5Hasher {
    fn new() -> Self {
        Self {
            part_hasher: Md5::new(),
            composite_hasher: Md5::new(),
            part_bytes: 0,
            part_count: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let remaining = COMPOSITE_MD5_CHUNK_BYTES.saturating_sub(self.part_bytes);
            let take = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(data.len());
            let chunk = data.get(..take).unwrap_or(&[]);
            self.part_hasher.update(chunk);
            self.part_bytes = self
                .part_bytes
                .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            data = data.get(take..).unwrap_or(&[]);
            if self.part_bytes == COMPOSITE_MD5_CHUNK_BYTES {
                self.flush_part();
            }
        }
    }

    fn flush_part(&mut self) {
        let part_digest = self.part_hasher.finalize_reset();
        self.composite_hasher.update(part_digest);
        self.part_bytes = 0;
        self.part_count = self.part_count.saturating_add(1);
    }

    fn finish(mut self) -> String {
        if self.part_bytes > 0 || self.part_count == 0 {
            self.flush_part();
        }
        assert!(self.part_count >= 1);
        let hex = encode_lower_hex(&self.composite_hasher.finalize());
        assert_eq!(hex.len(), 32);
        format!("{hex}-{}-{COMPOSITE_MD5_CHUNK_BYTES}", self.part_count)
    }
}

fn compute_reader_checksums<R: Read>(
    reader: &mut R,
    path: &Path,
    expected_bytes: u64,
) -> Result<FileChecksums, IpaError> {
    let mut md5_hasher = Md5::new();
    let mut sha256_hasher = Sha256::new();
    let mut composite = CompositeMd5Hasher::new();
    let mut buffer = vec![0u8; STREAM_BUFFER_BYTES];
    let mut total_bytes: u64 = 0;

    // A growing file must not extend preflight indefinitely.
    let mut reader = reader.take(expected_bytes.saturating_add(1));
    while reader.limit() > 0 {
        let count = reader
            .read(&mut buffer)
            .map_err(|err| io_err("read .ipa for checksums", path, &err))?;
        if count == 0 {
            break;
        }
        let slice = buffer.get(..count).unwrap_or(&[]);
        md5_hasher.update(slice);
        sha256_hasher.update(slice);
        composite.update(slice);
        let delta = u64::try_from(count).map_err(|_| IpaError::InvalidArchive {
            path: path.to_path_buf(),
            message: String::from("read chunk size exceeds u64"),
        })?;
        total_bytes = total_bytes
            .checked_add(delta)
            .ok_or_else(|| IpaError::InvalidArchive {
                path: path.to_path_buf(),
                message: String::from("file byte size overflow"),
            })?;
    }

    let md5_hex = encode_lower_hex(&md5_hasher.finalize());
    let sha256_hex = encode_lower_hex(&sha256_hasher.finalize());
    let composite_md5 = composite.finish();
    assert_eq!(md5_hex.len(), 32);
    assert_eq!(sha256_hex.len(), 64);

    Ok(FileChecksums {
        md5_hex,
        sha256_hex,
        composite_md5,
        file_size: total_bytes,
    })
}

/// Encodes raw bytes as lowercase hexadecimal.
pub(crate) fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        if let Some(&hi) = HEX.get(usize::from(byte >> 4)) {
            out.push(hi);
        }
        if let Some(&lo) = HEX.get(usize::from(byte & 0x0f)) {
            out.push(lo);
        }
    }
    out
}

pub(crate) fn capture_metadata_identity(meta: &fs::Metadata) -> FileIdentity {
    #[cfg(unix)]
    let unix_dev_ino = {
        use std::os::unix::fs::MetadataExt as _;
        Some((meta.dev(), meta.ino()))
    };
    #[cfg(not(unix))]
    let unix_dev_ino = None;

    FileIdentity {
        file_size: meta.len(),
        unix_dev_ino,
    }
}

pub(crate) fn metadata_matches_identity(meta: &fs::Metadata, expected: FileIdentity) -> bool {
    if !meta.is_file() || meta.len() != expected.file_size {
        return false;
    }
    let current = capture_metadata_identity(meta);
    match (expected.unix_dev_ino, current.unix_dev_ino) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

fn validate_open_ipa_file(file: &File, path: &Path) -> Result<(String, FileIdentity), IpaError> {
    let meta = file
        .metadata()
        .map_err(|err| io_err("stat .ipa", path, &err))?;
    if !meta.is_file() {
        return Err(IpaError::InvalidArchive {
            path: path.to_path_buf(),
            message: String::from("path is not a regular file"),
        });
    }
    let identity = capture_metadata_identity(&meta);
    if identity.file_size == 0 {
        return Err(IpaError::InvalidArchive {
            path: path.to_path_buf(),
            message: String::from("file is empty"),
        });
    }
    let file_name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| IpaError::InvalidArchive {
            path: path.to_path_buf(),
            message: String::from("path lacks a valid UTF-8 file name"),
        })?;
    Ok((file_name, identity))
}

fn verify_file_unchanged(
    file: &File,
    path: &Path,
    expected: FileIdentity,
    hashed_bytes: u64,
) -> Result<(), IpaError> {
    if hashed_bytes != expected.file_size {
        return Err(IpaError::InvalidArchive {
            path: path.to_path_buf(),
            message: format!(
                ".ipa size changed during inspection (expected {}, hashed {hashed_bytes})",
                expected.file_size
            ),
        });
    }
    let meta = file
        .metadata()
        .map_err(|err| io_err("stat .ipa", path, &err))?;
    if !metadata_matches_identity(&meta, expected) {
        return Err(IpaError::InvalidArchive {
            path: path.to_path_buf(),
            message: String::from(".ipa file changed or was replaced during inspection"),
        });
    }
    Ok(())
}

fn validate_zip_central_dir_size(
    file: &mut File,
    file_size: u64,
    path: &Path,
) -> Result<(), IpaError> {
    if file_size < ZIP_EOCD_MIN_LEN as u64 {
        return Err(IpaError::InvalidArchive {
            path: path.to_path_buf(),
            message: String::from("file is smaller than minimum ZIP EOCD record"),
        });
    }
    let scan_len = file_size.min(ZIP_EOCD_SCAN_BYTES_MAX);
    let scan_start = file_size.saturating_sub(scan_len);
    file.seek(SeekFrom::Start(scan_start))
        .map_err(|err| io_err("seek ZIP EOCD", path, &err))?;
    let mut tail = Vec::new();
    file.take(scan_len)
        .read_to_end(&mut tail)
        .map_err(|err| io_err("read ZIP EOCD", path, &err))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|err| io_err("rewind ZIP after EOCD", path, &err))?;

    if let Some(cd_bytes) = find_eocd_central_dir_bytes(&tail)
        && cd_bytes > ZIP_CENTRAL_DIR_BYTES_MAX
    {
        return Err(IpaError::InvalidArchive {
            path: path.to_path_buf(),
            message: format!(
                "ZIP central directory size {cd_bytes} bytes exceeds {ZIP_CENTRAL_DIR_BYTES_MAX}-byte cap"
            ),
        });
    }
    Ok(())
}

fn find_eocd_central_dir_bytes(tail: &[u8]) -> Option<u64> {
    let max_offset = tail.len().checked_sub(ZIP_EOCD_MIN_LEN)?;
    for pos in (0..=max_offset).rev() {
        let sig = tail.get(pos..pos.saturating_add(4))?;
        if sig != ZIP_EOCD_SIGNATURE {
            continue;
        }
        let c0 = *tail.get(pos.saturating_add(20))?;
        let c1 = *tail.get(pos.saturating_add(21))?;
        let comment_len = usize::from(u16::from_le_bytes([c0, c1]));
        if pos
            .saturating_add(ZIP_EOCD_MIN_LEN)
            .saturating_add(comment_len)
            != tail.len()
        {
            continue;
        }
        let s0 = *tail.get(pos.saturating_add(12))?;
        let s1 = *tail.get(pos.saturating_add(13))?;
        let s2 = *tail.get(pos.saturating_add(14))?;
        let s3 = *tail.get(pos.saturating_add(15))?;
        let cd_size = u32::from_le_bytes([s0, s1, s2, s3]);
        if cd_size != u32::MAX {
            return Some(u64::from(cd_size));
        }
        return None;
    }
    None
}

fn scan_archive_entries(
    archive: &mut ZipArchive<File>,
    path: &Path,
) -> Result<ArchiveScan, IpaError> {
    let entry_count = archive.len();
    if entry_count > IPA_ENTRIES_MAX {
        return Err(IpaError::TooManyEntries {
            count: entry_count,
            max: IPA_ENTRIES_MAX,
        });
    }

    let mut app_bundle_name: Option<String> = None;
    let mut info_plist_index: Option<usize> = None;
    let mut has_code_signature = false;
    let mut has_mobileprovision = false;

    for idx in 0..entry_count {
        let entry = archive
            .by_index_raw(idx)
            .map_err(|err| IpaError::InvalidArchive {
                path: path.to_path_buf(),
                message: format!("failed reading ZIP entry #{idx}: {err}"),
            })?;
        let is_non_empty_file = !entry.is_dir() && entry.size() > 0;
        let segments = validate_zip_entry_path(entry.name(), entry.enclosed_name().as_deref())?;
        if segments.first().map(String::as_str) != Some("Payload") {
            continue;
        }
        let Some(bundle) = segments.get(1) else {
            continue;
        };
        if !is_valid_app_bundle_dir(bundle) {
            continue;
        }
        record_app_bundle(&mut app_bundle_name, bundle)?;
        if !is_non_empty_file {
            continue;
        }
        match segments.get(2).map(String::as_str) {
            Some("Info.plist") if segments.len() == 3 => info_plist_index = Some(idx),
            Some("_CodeSignature") if segments.len() >= 4 => has_code_signature = true,
            Some("embedded.mobileprovision") if segments.len() == 3 => has_mobileprovision = true,
            _ => {}
        }
    }

    let app_bundle_name = app_bundle_name.ok_or(IpaError::MissingInfoPlist)?;
    let info_plist_index = info_plist_index.ok_or(IpaError::MissingInfoPlist)?;
    let entry_count_u64 = u64::try_from(entry_count).unwrap_or(u64::MAX);
    Ok(ArchiveScan {
        app_bundle_name,
        info_plist_index,
        has_code_signature,
        has_mobileprovision,
        entry_count: entry_count_u64,
    })
}

fn is_valid_app_bundle_dir(name: &str) -> bool {
    name.strip_suffix(".app")
        .is_some_and(|stem| !stem.is_empty())
}

fn record_app_bundle(current: &mut Option<String>, candidate: &str) -> Result<(), IpaError> {
    if let Some(existing) = current.as_deref() {
        if existing != candidate {
            return Err(IpaError::MultipleAppBundles {
                first: existing.to_owned(),
                second: candidate.to_owned(),
            });
        }
    } else {
        *current = Some(candidate.to_owned());
    }
    Ok(())
}

fn validate_zip_entry_path(
    raw_name: &str,
    enclosed: Option<&Path>,
) -> Result<Vec<String>, IpaError> {
    if raw_name.is_empty() {
        return Err(unsafe_entry(raw_name, "entry name is empty"));
    }
    if raw_name.contains('\0') {
        return Err(unsafe_entry(raw_name, "entry name contains NUL byte"));
    }
    if raw_name.contains('\\') {
        return Err(unsafe_entry(raw_name, "entry name contains backslash"));
    }
    if raw_name.starts_with('/') {
        return Err(unsafe_entry(raw_name, "entry path is absolute"));
    }
    if enclosed.is_none() {
        return Err(unsafe_entry(raw_name, "entry path escapes archive root"));
    }

    let trimmed = raw_name.strip_suffix('/').unwrap_or(raw_name);
    let mut segments = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(unsafe_entry(
                raw_name,
                "entry contains traversal or empty segment",
            ));
        }
        if segments.is_empty() && segment.contains(':') {
            return Err(unsafe_entry(
                raw_name,
                "entry contains Windows drive prefix",
            ));
        }
        segments.push(segment.to_owned());
        if segments.len() > PATH_DEPTH_MAX {
            return Err(unsafe_entry(raw_name, "entry exceeds max path depth"));
        }
    }
    Ok(segments)
}

fn unsafe_entry(entry: &str, reason: &'static str) -> IpaError {
    IpaError::UnsafeEntryPath {
        entry: entry.to_owned(),
        reason,
    }
}

fn read_info_plist_bounded(
    archive: &mut ZipArchive<File>,
    index: usize,
    path: &Path,
) -> Result<Vec<u8>, IpaError> {
    let entry = archive
        .by_index(index)
        .map_err(|err| IpaError::InvalidArchive {
            path: path.to_path_buf(),
            message: format!("failed opening Info.plist entry: {err}"),
        })?;
    let declared_size = entry.size();
    if declared_size > INFO_PLIST_BYTES_MAX {
        return Err(IpaError::InfoPlistTooLarge {
            size: declared_size,
            max: INFO_PLIST_BYTES_MAX,
        });
    }

    let mut bytes = Vec::new();
    entry
        .take(INFO_PLIST_BYTES_MAX.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| IpaError::InvalidArchive {
            path: path.to_path_buf(),
            message: format!("failed reading Info.plist: {err}"),
        })?;
    let actual_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_size > INFO_PLIST_BYTES_MAX {
        return Err(IpaError::InfoPlistTooLarge {
            size: actual_size,
            max: INFO_PLIST_BYTES_MAX,
        });
    }
    Ok(bytes)
}

fn parse_info_plist(bytes: &[u8]) -> Result<ParsedInfoPlist, IpaError> {
    let raw: RawInfoPlist = plist::from_bytes(bytes).map_err(|err| IpaError::InvalidInfoPlist {
        message: err.to_string(),
    })?;
    let bundle_id = require_plist_str(raw.bundle_id, "CFBundleIdentifier")?;
    let short_version = require_plist_str(raw.short_version, "CFBundleShortVersionString")?;
    let bundle_version = require_plist_str(raw.bundle_version, "CFBundleVersion")?;
    let platform = resolve_platform(
        raw.dt_platform_name.as_deref(),
        raw.supported_platforms.as_deref(),
    )?;

    Ok(ParsedInfoPlist {
        bundle_id,
        short_version,
        bundle_version,
        platform,
    })
}

fn require_plist_str(value: Option<String>, field: &'static str) -> Result<String, IpaError> {
    let Some(raw) = value else {
        return Err(IpaError::MissingPlistField { field });
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IpaError::MissingPlistField { field });
    }
    Ok(trimmed.to_owned())
}

fn resolve_platform(
    dt_platform_name: Option<&str>,
    supported_platforms: Option<&[String]>,
) -> Result<AscPlatform, IpaError> {
    if let Some(dt_raw) = dt_platform_name.map(str::trim).filter(|s| !s.is_empty()) {
        return AscPlatform::parse_platform_token(dt_raw).ok_or_else(|| {
            IpaError::UnsupportedPlatform {
                raw: dt_raw.to_owned(),
            }
        });
    }
    if let Some(entries) = supported_platforms {
        for item in entries {
            if let Some(parsed) = AscPlatform::parse_platform_token(item) {
                return Ok(parsed);
            }
        }
        if let Some(first) = entries.first() {
            return Err(IpaError::UnsupportedPlatform { raw: first.clone() });
        }
    }
    Err(IpaError::UnsupportedPlatform {
        raw: String::from("<none>"),
    })
}

const fn enforce_signature_policy(
    policy: SignaturePolicy,
    has_code_signature: bool,
    has_mobileprovision: bool,
) -> Result<(), IpaError> {
    if matches!(policy, SignaturePolicy::RequireSigned)
        && (!has_code_signature || !has_mobileprovision)
    {
        return Err(IpaError::UnsignedArchive {
            has_code_signature,
            has_mobileprovision,
        });
    }
    Ok(())
}

fn io_err(operation: &'static str, path: &Path, err: &std::io::Error) -> IpaError {
    IpaError::Io {
        operation,
        path: path.to_path_buf(),
        message: err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Write;

    use tempfile::TempDir;
    use zip::CompressionMethod;
    use zip::write::{SimpleFileOptions, ZipWriter};

    use super::*;

    fn sample_plist_dict(dt_platform: Option<&str>, supported: Option<&str>) -> plist::Dictionary {
        let mut dict = plist::Dictionary::new();
        dict.insert(
            String::from("CFBundleIdentifier"),
            plist::Value::String(String::from("dev.stackflip.Throwaway")),
        );
        dict.insert(
            String::from("CFBundleShortVersionString"),
            plist::Value::String(String::from("1.2.3")),
        );
        dict.insert(
            String::from("CFBundleVersion"),
            plist::Value::String(String::from("42")),
        );
        if let Some(dt) = dt_platform {
            dict.insert(
                String::from("DTPlatformName"),
                plist::Value::String(String::from(dt)),
            );
        }
        if let Some(sup) = supported {
            dict.insert(
                String::from("CFBundleSupportedPlatforms"),
                plist::Value::Array(vec![plist::Value::String(String::from(sup))]),
            );
        }
        dict
    }

    fn encode_xml_plist(dict: &plist::Dictionary) -> Vec<u8> {
        let mut out = Vec::new();
        plist::to_writer_xml(&mut out, dict).unwrap();
        out
    }

    fn encode_binary_plist(dict: &plist::Dictionary) -> Vec<u8> {
        let mut out = Vec::new();
        plist::to_writer_binary(&mut out, dict).unwrap();
        out
    }

    fn write_synthetic_ipa(dir: &TempDir, name: &str, entries: BTreeMap<&str, Vec<u8>>) -> PathBuf {
        let path = dir.path().join(name);
        let file = File::create(&path).unwrap();
        let mut writer = ZipWriter::new(file);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (entry_name, bytes) in entries {
            writer.start_file(entry_name, options).unwrap();
            writer.write_all(&bytes).unwrap();
        }
        writer.finish().unwrap();
        path
    }

    #[test]
    fn inspects_valid_xml_ipa_and_computes_streaming_checksums() {
        let dir = TempDir::new().unwrap();
        let plist_bytes = encode_xml_plist(&sample_plist_dict(Some("iphoneos"), Some("iPhoneOS")));
        let mut entries = BTreeMap::new();
        entries.insert("Payload/Demo.app/Info.plist", plist_bytes);
        entries.insert("Payload/Demo.app/Demo", vec![0xCA, 0xFE, 0xBA, 0xBE]);
        entries.insert(
            "Payload/Demo.app/_CodeSignature/CodeResources",
            b"<plist/>".to_vec(),
        );
        entries.insert(
            "Payload/Demo.app/embedded.mobileprovision",
            b"prov".to_vec(),
        );

        let ipa_path = write_synthetic_ipa(&dir, "demo.ipa", entries);
        let raw_bytes = fs::read(&ipa_path).unwrap();
        let expected_sha256 = encode_lower_hex(&Sha256::digest(&raw_bytes));
        let expected_md5 = encode_lower_hex(&Md5::digest(&raw_bytes));

        let meta = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        assert_eq!(meta.file_name, "demo.ipa");
        assert_eq!(meta.app_bundle_dir, "Payload/Demo.app");
        assert_eq!(meta.bundle_id, "dev.stackflip.Throwaway");
        assert_eq!(meta.short_version, "1.2.3");
        assert_eq!(meta.bundle_version, "42");
        assert_eq!(meta.platform, AscPlatform::Ios);
        assert!(meta.has_code_signature);
        assert!(meta.has_mobileprovision);
        assert_eq!(meta.checksums.sha256_hex, expected_sha256);
        assert_eq!(meta.checksums.md5_hex, expected_md5);
        assert_eq!(meta.checksums.file_size, raw_bytes.len() as u64);
    }

    #[test]
    fn parses_binary_plist_and_supported_platforms_fallback() {
        let dir = TempDir::new().unwrap();
        let vision_plist = encode_binary_plist(&sample_plist_dict(Some("xros"), None));
        assert!(vision_plist.starts_with(b"bplist00"));
        let mut vision_entries = BTreeMap::new();
        vision_entries.insert("Payload/Vision.app/Info.plist", vision_plist);
        vision_entries.insert("Payload/Vision.app/_CodeSignature/CodeResources", vec![1]);
        vision_entries.insert("Payload/Vision.app/embedded.mobileprovision", vec![2]);
        let vision_ipa = write_synthetic_ipa(&dir, "vision.ipa", vision_entries);
        let vision_meta = inspect_ipa(&vision_ipa, SignaturePolicy::RequireSigned).unwrap();
        assert_eq!(vision_meta.platform, AscPlatform::VisionOs);

        let mac_plist = encode_binary_plist(&sample_plist_dict(None, Some("MacOSX")));
        let mut mac_entries = BTreeMap::new();
        mac_entries.insert("Payload/Mac.app/Info.plist", mac_plist);
        let mac_ipa = write_synthetic_ipa(&dir, "mac.ipa", mac_entries);
        let mac_meta = inspect_ipa(&mac_ipa, SignaturePolicy::AllowUnsigned).unwrap();
        assert_eq!(mac_meta.platform, AscPlatform::MacOs);
    }

    #[test]
    fn fails_without_code_signature_unless_allow_unsigned() {
        let dir = TempDir::new().unwrap();
        let plist_bytes = encode_xml_plist(&sample_plist_dict(Some("iphoneos"), None));
        let mut entries = BTreeMap::new();
        entries.insert("Payload/Demo.app/Info.plist", plist_bytes);
        entries.insert(
            "Payload/Demo.app/embedded.mobileprovision",
            b"prov".to_vec(),
        );
        let ipa_path = write_synthetic_ipa(&dir, "nosig.ipa", entries);

        let err = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap_err();
        assert_eq!(
            err,
            IpaError::UnsignedArchive {
                has_code_signature: false,
                has_mobileprovision: true,
            }
        );

        let ok = inspect_ipa(&ipa_path, SignaturePolicy::AllowUnsigned).unwrap();
        assert!(!ok.has_code_signature);
        assert!(ok.has_mobileprovision);
    }

    #[test]
    fn fails_without_mobileprovision_unless_allow_unsigned() {
        let dir = TempDir::new().unwrap();
        let plist_bytes = encode_xml_plist(&sample_plist_dict(Some("iphoneos"), None));
        let mut entries = BTreeMap::new();
        entries.insert("Payload/Demo.app/Info.plist", plist_bytes);
        entries.insert(
            "Payload/Demo.app/_CodeSignature/CodeResources",
            b"sig".to_vec(),
        );
        let ipa_path = write_synthetic_ipa(&dir, "noprov.ipa", entries);

        let err = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap_err();
        assert_eq!(
            err,
            IpaError::UnsignedArchive {
                has_code_signature: true,
                has_mobileprovision: false,
            }
        );

        let ok = inspect_ipa(&ipa_path, SignaturePolicy::AllowUnsigned).unwrap();
        assert!(ok.has_code_signature);
        assert!(!ok.has_mobileprovision);
    }

    #[test]
    fn rejects_path_traversal_and_absolute_zip_entries() {
        let dir = TempDir::new().unwrap();
        let plist_bytes = encode_xml_plist(&sample_plist_dict(Some("iphoneos"), None));

        let mut traversal = BTreeMap::new();
        traversal.insert("Payload/Demo.app/Info.plist", plist_bytes.clone());
        traversal.insert("Payload/Demo.app/../../evil.txt", b"bad".to_vec());
        let traversal_ipa = write_synthetic_ipa(&dir, "traversal.ipa", traversal);
        let err = inspect_ipa(&traversal_ipa, SignaturePolicy::AllowUnsigned).unwrap_err();
        assert!(matches!(err, IpaError::UnsafeEntryPath { .. }));

        let mut absolute = BTreeMap::new();
        absolute.insert("Payload/Demo.app/Info.plist", plist_bytes);
        absolute.insert("/etc/passwd", b"root".to_vec());
        let abs_ipa = write_synthetic_ipa(&dir, "abs.ipa", absolute);
        let err2 = inspect_ipa(&abs_ipa, SignaturePolicy::AllowUnsigned).unwrap_err();
        assert!(matches!(err2, IpaError::UnsafeEntryPath { .. }));
    }

    #[test]
    fn rejects_oversized_info_plist() {
        let dir = TempDir::new().unwrap();
        let oversized_len = usize::try_from(INFO_PLIST_BYTES_MAX + 32).unwrap();
        let big_plist = vec![b' '; oversized_len];
        let mut entries = BTreeMap::new();
        entries.insert("Payload/Demo.app/Info.plist", big_plist);
        let ipa_path = write_synthetic_ipa(&dir, "big_plist.ipa", entries);

        let err = inspect_ipa(&ipa_path, SignaturePolicy::AllowUnsigned).unwrap_err();
        assert!(matches!(err, IpaError::InfoPlistTooLarge { .. }));
    }

    #[test]
    fn rejects_empty_signing_dirs_zero_byte_files_oversized_cd_and_size_drift() {
        let dir = TempDir::new().unwrap();
        let plist_bytes = encode_xml_plist(&sample_plist_dict(Some("iphoneos"), None));
        let empty_dir_ipa = dir.path().join("empty_dirs.ipa");
        {
            let file = File::create(&empty_dir_ipa).unwrap();
            let mut writer = ZipWriter::new(file);
            let opts = SimpleFileOptions::default();
            writer
                .start_file("Payload/Demo.app/Info.plist", opts)
                .unwrap();
            writer.write_all(&plist_bytes).unwrap();
            writer
                .add_directory("Payload/Demo.app/_CodeSignature/", opts)
                .unwrap();
            writer
                .add_directory("Payload/Demo.app/embedded.mobileprovision/", opts)
                .unwrap();
            writer.finish().unwrap();
        }
        let err = inspect_ipa(&empty_dir_ipa, SignaturePolicy::RequireSigned).unwrap_err();
        assert_eq!(
            err,
            IpaError::UnsignedArchive {
                has_code_signature: false,
                has_mobileprovision: false,
            }
        );

        let mut eocd = [0u8; 22];
        eocd[..4].copy_from_slice(&ZIP_EOCD_SIGNATURE);
        let huge_cd = u32::try_from(ZIP_CENTRAL_DIR_BYTES_MAX + 1).unwrap();
        eocd[12..16].copy_from_slice(&huge_cd.to_le_bytes());
        let big_cd_path = dir.path().join("huge_cd.ipa");
        fs::write(&big_cd_path, eocd).unwrap();
        let cd_err = inspect_ipa(&big_cd_path, SignaturePolicy::AllowUnsigned).unwrap_err();
        assert!(matches!(cd_err, IpaError::InvalidArchive { .. }));

        let f = File::open(&empty_dir_ipa).unwrap();
        let id = capture_metadata_identity(&f.metadata().unwrap());
        let drift_err =
            verify_file_unchanged(&f, &empty_dir_ipa, id, id.file_size + 1).unwrap_err();
        assert!(matches!(drift_err, IpaError::InvalidArchive { .. }));
    }

    #[test]
    fn computes_composite_md5_across_single_and_multi_5mib_boundaries() {
        // Independent known answers for MD5 of the concatenated binary part digests.
        // Distinct fill bytes make the order of the 5 MiB parts observable.
        let chunk = COMPOSITE_MD5_CHUNK_BYTES;
        for (total_len, expected) in [
            (100, "f0de34a965b1c8831a2939e153b21929-1-5242880"),
            (chunk, "ad68245c78c0fbbbe87df8ecf43247bf-1-5242880"),
            (chunk + 1, "f508fb2124051f6498dc6fd2018a7c29-2-5242880"),
            (chunk * 2 + 17, "f1f831a9b49097eea1bb59ce58828640-3-5242880"),
        ] {
            let mut reader = std::io::repeat(b'A')
                .take(chunk)
                .chain(std::io::repeat(b'B').take(chunk))
                .chain(std::io::repeat(b'C'))
                .take(total_len);
            let sums =
                compute_reader_checksums(&mut reader, Path::new("mem.ipa"), total_len).unwrap();
            assert_eq!(sums.file_size, total_len);
            assert_eq!(sums.composite_md5, expected, "len={total_len}");
        }
    }

    #[test]
    fn inspect_asset_description_accepts_arbitrary_names_and_rejects_invalid() {
        let dir = TempDir::new().unwrap();
        let xml_path = dir.path().join("custom-metadata-v2.plist");
        let dict = sample_plist_dict(Some("iphoneos"), Some("iPhoneOS"));
        fs::write(&xml_path, encode_xml_plist(&dict)).unwrap();
        let xml_meta = inspect_asset_description(&xml_path).unwrap();
        assert_eq!(xml_meta.file_name, "custom-metadata-v2.plist");
        assert_eq!(xml_meta.uti, "com.apple.xml-property-list");

        let bin_path = dir.path().join("anything.binplist");
        fs::write(&bin_path, encode_binary_plist(&dict)).unwrap();
        let bin_meta = inspect_asset_description(&bin_path).unwrap();
        assert_eq!(bin_meta.file_name, "anything.binplist");
        assert_eq!(bin_meta.uti, "com.apple.binary-property-list");

        let array_path = dir.path().join("not-dict.plist");
        let mut array_bytes = Vec::new();
        plist::to_writer_xml(&mut array_bytes, &vec!["one", "two"]).unwrap();
        fs::write(&array_path, array_bytes).unwrap();
        assert!(matches!(
            inspect_asset_description(&array_path),
            Err(IpaError::InvalidAssetDescription { .. })
        ));

        let bad_xml = dir.path().join("corrupt.plist");
        fs::write(&bad_xml, b"not a plist").unwrap();
        assert!(matches!(
            inspect_asset_description(&bad_xml),
            Err(IpaError::InvalidAssetDescription { .. })
        ));

        let big = dir.path().join("huge.plist");
        fs::write(
            &big,
            vec![b' '; usize::try_from(ASSET_DESCRIPTION_BYTES_MAX + 8).unwrap()],
        )
        .unwrap();
        assert!(matches!(
            inspect_asset_description(&big),
            Err(IpaError::InvalidAssetDescription { .. })
        ));
    }
}
