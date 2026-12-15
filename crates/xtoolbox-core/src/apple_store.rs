//! Content-addressed Apple Artifact Store (`DATA/apple/blobs/sha256/<sha256>`
//! and `DATA/apple/index.json`) for `Xcode.xip` and iOS simulator runtime DMGs (ADR-002).
//!
//! Artifacts are never modified, patched, or re-signed. Cross-filesystem imports
//! verify SHA-256 and `sync_all` before removing any source file and require
//! explicit confirmation (or `--yes`).

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::atomic::{ensure_dir, read_bounded, remove_file_best_effort, write_atomic};
use crate::downloader::{DOWNLOAD_BUFFER_BYTES, sha256_file_streaming};
use crate::manifest::is_valid_sha256_hex;
use crate::paths::ToolboxPaths;
use crate::{CoreError, unix_timestamp_secs};

/// Exclusive advisory file lock guarding mutations to `DATA/apple/index.json` and `blobs/`.
#[derive(Debug)]
pub struct AppleStoreLock {
    file: File,
    path: PathBuf,
}

impl Drop for AppleStoreLock {
    fn drop(&mut self) {
        if self.file.unlock().is_err() {}
    }
}

impl AppleStoreLock {
    /// Acquires `STATE/locks/apple-store.lock`, blocking until released by any peer holder.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] if the lock file cannot be opened or locked.
    pub fn acquire(paths: &ToolboxPaths) -> Result<Self, CoreError> {
        let locks_dir = paths.locks_dir();
        ensure_dir(&locks_dir)?;
        let path = locks_dir.join("apple-store.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|err| CoreError::io("open apple store lock", &path, &err))?;
        file.lock()
            .map_err(|err| CoreError::io("acquire apple store lock", &path, &err))?;
        Ok(Self { file, path })
    }

    /// Returns the underlying lock file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Current JSON schema version for `DATA/apple/index.json`.
pub const APPLE_INDEX_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted `DATA/apple/index.json` size (16 MiB).
pub const APPLE_INDEX_BYTES_MAX: u64 = 16 * 1024 * 1024;

/// Default disk-space safety margin kept free above incoming artifact size (2 GiB).
pub const DEFAULT_DISK_SPACE_FLOOR_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Maximum compressed and uncompressed XIP XAR TOC XML size (4 MiB).
pub const XIP_TOC_BYTES_MAX: u64 = 4 * 1024 * 1024;

/// Minimum hex prefix length accepted when resolving stored artifacts.
pub const ARTIFACT_HASH_PREFIX_MIN: usize = 8;

/// Maximum artifact records permitted in `DATA/apple/index.json`.
pub const APPLE_INDEX_ENTRIES_MAX: usize = 4_096;

/// Maximum reference labels tracked on a single Apple Artifact.
pub const ARTIFACT_REFERENCES_MAX: usize = 256;

/// Minimum valid XAR header length in bytes.
pub const XAR_HEADER_LEN_MIN: usize = 28;

/// Exact Apple UDIF `koly` trailer size at EOF in bytes.
pub const DMG_KOLY_TRAILER_LEN: u64 = 512;

/// Expected UDIF `koly` trailer format version.
pub const DMG_KOLY_VERSION: u32 = 4;

const XAR_HEADER_LEN_MAX: usize = 1_024;
const DMG_PLIST_XML_BYTES_MAX: u64 = 4 * 1024 * 1024;
const ANCESTOR_WALK_MAX: usize = 128;

static PART_NONCE: AtomicU64 = AtomicU64::new(0);

/// Kind of official Apple archive held in the Apple Artifact Store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppleArtifactKind {
    /// Apple `Xcode.xip` (XAR archive containing compressed payload + TOC).
    XcodeXip,
    /// Apple UDIF `.dmg` simulator runtime or toolchain image.
    SimulatorRuntimeDmg,
}

impl AppleArtifactKind {
    /// Canonical identifier used in CLI text and `index.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XcodeXip => "xcode_xip",
            Self::SimulatorRuntimeDmg => "simulator_runtime_dmg",
        }
    }
}

/// Result of inspecting and streaming-hashing a candidate Apple Artifact file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedArtifact {
    /// Detected archive format.
    pub kind: AppleArtifactKind,
    /// Version hint extracted from TOC/plist metadata or filename, if found.
    pub version_hint: Option<String>,
    /// Verified lowercase hex SHA-256 digest of the file.
    pub sha256: String,
    /// Exact byte length of the file.
    pub bytes: u64,
}

/// Persistent metadata record for one stored Apple Artifact in `DATA/apple/index.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleArtifactRecord {
    /// Lowercase 64-character hex SHA-256 digest (`blobs/sha256/<sha256>`).
    pub sha256: String,
    /// Detected Apple archive kind.
    pub kind: AppleArtifactKind,
    /// Detected version string, if known.
    #[serde(default)]
    pub version: Option<String>,
    /// Original filename supplied at import or download time.
    pub original_filename: String,
    /// Exact artifact size in bytes.
    pub bytes: u64,
    /// UNIX timestamp in seconds when imported.
    pub imported_at_unix: u64,
    /// Active reference tags preventing deletion until released.
    #[serde(default)]
    pub references: Vec<String>,
}

/// On-disk metadata index at `DATA/apple/index.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleArtifactIndex {
    /// Index schema version (must equal [`APPLE_INDEX_SCHEMA_VERSION`]).
    pub schema: u32,
    /// Stored artifact records keyed by lowercase 64-char SHA-256 digest.
    #[serde(default)]
    pub artifacts: BTreeMap<String, AppleArtifactRecord>,
}

impl Default for AppleArtifactIndex {
    fn default() -> Self {
        Self {
            schema: APPLE_INDEX_SCHEMA_VERSION,
            artifacts: BTreeMap::new(),
        }
    }
}

/// Mechanism used to place an imported artifact into the Apple Artifact Store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportMode {
    /// Atomic `rename(2)` on the same filesystem.
    SameFsMove,
    /// Streaming copy preserving the original file (`--copy`).
    Copy,
    /// Cross-filesystem copy (`EXDEV` fallback) with verified SHA-256 + `sync_all`.
    CrossFsCopy,
    /// Existing verified blob reused without writing duplicate bytes.
    Deduplicated,
}

/// Options controlling [`import_artifact`] and [`import_artifact_with_confirm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportOptions {
    /// Copy into the store instead of moving (`--copy`).
    pub copy: bool,
    /// Auto-confirm source deletion after cross-filesystem `EXDEV` copy (`--yes`).
    pub yes: bool,
    /// Minimum bytes that must remain free on the target filesystem.
    pub disk_space_floor_bytes: u64,
    /// Force the cross-filesystem `EXDEV` copy path (for deterministic tests).
    pub force_cross_fs: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            copy: false,
            yes: false,
            disk_space_floor_bytes: DEFAULT_DISK_SPACE_FLOOR_BYTES,
            force_cross_fs: false,
        }
    }
}

/// Summary returned after importing or committing an Apple Artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportOutcome {
    /// Persisted index record.
    pub record: AppleArtifactRecord,
    /// Path to the content-addressed blob under `DATA/apple/blobs/sha256/`.
    pub blob_path: PathBuf,
    /// Placement mode executed.
    pub mode: ImportMode,
    /// `true` when an identical verified blob was already in the store.
    pub deduplicated: bool,
    /// `true` when cross-filesystem import deleted the source after confirmation.
    pub source_deleted: bool,
    /// `true` when cross-filesystem copy completed without source deletion confirmation.
    pub source_deletion_pending: bool,
}

/// Filesystem total and unprivileged available capacities returned by `statvfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpaceStats {
    /// Total filesystem capacity in bytes (`f_blocks * unit`).
    pub total_bytes: u64,
    /// Available unprivileged space in bytes (`f_bavail * unit`).
    pub available_bytes: u64,
}

/// Returns available unprivileged bytes on the filesystem containing `path`.
///
/// Walks up to the nearest existing ancestor (bounded to 128 components) and
/// queries `statvfs` safely via `rustix` using checked arithmetic.
///
/// # Errors
///
/// Returns [`CoreError::Io`] if no existing ancestor can be resolved, `path`
/// contains an interior NUL byte, `statvfs` fails, or block arithmetic overflows.
pub fn available_disk_space_bytes(path: &Path) -> Result<u64, CoreError> {
    disk_space_stats_bytes(path).map(|stats| stats.available_bytes)
}

/// Returns total and available unprivileged bytes on the filesystem containing `path`.
///
/// Walks up to the nearest existing ancestor (bounded to 128 components) and
/// queries `statvfs` safely via `rustix` using checked arithmetic.
///
/// # Errors
///
/// Returns [`CoreError::Io`] if no existing ancestor can be resolved, `path`
/// contains an interior NUL byte, `statvfs` fails, or block arithmetic overflows.
pub fn disk_space_stats_bytes(path: &Path) -> Result<DiskSpaceStats, CoreError> {
    let existing = find_existing_ancestor(path)?;
    statvfs_disk_space(&existing)
}

#[cfg(unix)]
fn statvfs_disk_space(existing: &Path) -> Result<DiskSpaceStats, CoreError> {
    use std::os::unix::ffi::OsStrExt as _;

    let raw_bytes = existing.as_os_str().as_bytes();
    let c_path = CString::new(raw_bytes).map_err(|_| CoreError::Io {
        operation: "statvfs path",
        path: existing.to_path_buf(),
        message: String::from("path contains an interior NUL byte"),
    })?;
    let stat = rustix::fs::statvfs(c_path.as_c_str()).map_err(|errno| {
        let io_err = io::Error::from_raw_os_error(errno.raw_os_error());
        CoreError::io("statvfs", existing, &io_err)
    })?;
    let unit = if stat.f_frsize > 0 {
        stat.f_frsize
    } else {
        stat.f_bsize
    };
    let total_bytes = stat
        .f_blocks
        .checked_mul(unit)
        .ok_or_else(|| CoreError::Io {
            operation: "statvfs capacity",
            path: existing.to_path_buf(),
            message: String::from("filesystem total space exceeds u64 range"),
        })?;
    let available_bytes = stat
        .f_bavail
        .checked_mul(unit)
        .ok_or_else(|| CoreError::Io {
            operation: "statvfs capacity",
            path: existing.to_path_buf(),
            message: String::from("filesystem available space exceeds u64 range"),
        })?;
    Ok(DiskSpaceStats {
        total_bytes,
        available_bytes,
    })
}

#[cfg(not(unix))]
fn statvfs_disk_space(existing: &Path) -> Result<DiskSpaceStats, CoreError> {
    Err(CoreError::Io {
        operation: "statvfs",
        path: existing.to_path_buf(),
        message: String::from("statvfs disk-space check requires a Unix host"),
    })
}

fn find_existing_ancestor(path: &Path) -> Result<PathBuf, CoreError> {
    let mut current: Option<&Path> = Some(path);
    for _ in 0..ANCESTOR_WALK_MAX {
        let Some(candidate) = current else {
            break;
        };
        if candidate.exists() {
            return Ok(candidate.to_path_buf());
        }
        current = candidate.parent();
    }
    Err(CoreError::Io {
        operation: "resolve existing ancestor",
        path: path.to_path_buf(),
        message: String::from("no existing parent directory found"),
    })
}

/// Verifies that the filesystem at `target_dir` holds at least `incoming_bytes + floor_bytes`.
///
/// Uses checked addition so overflow triggers [`CoreError::InsufficientDiskSpace`]
/// rather than wrapping or panicking.
///
/// # Errors
///
/// Returns [`CoreError::InsufficientDiskSpace`] when space is insufficient or
/// arithmetic overflows, or [`CoreError::Io`] if `statvfs` fails.
///
/// # Panics
///
/// Panics only if an internal postcondition invariant on available bytes fails.
pub fn ensure_disk_space(
    target_dir: &Path,
    incoming_bytes: u64,
    floor_bytes: u64,
) -> Result<u64, CoreError> {
    let available_bytes = available_disk_space_bytes(target_dir)?;
    let Some(required_bytes) = incoming_bytes.checked_add(floor_bytes) else {
        return Err(CoreError::InsufficientDiskSpace {
            path: target_dir.to_path_buf(),
            available_bytes,
            required_bytes: u64::MAX,
        });
    };
    if available_bytes < required_bytes {
        return Err(CoreError::InsufficientDiskSpace {
            path: target_dir.to_path_buf(),
            available_bytes,
            required_bytes,
        });
    }
    assert!(available_bytes >= required_bytes);
    Ok(available_bytes)
}

/// Validates an XIP or DMG archive header/trailer and streams its SHA-256 digest.
///
/// # Errors
///
/// Returns [`CoreError::ArtifactInvalid`] for non-files, empty files, unknown
/// magic bytes, truncated headers, or invalid bounded TOC/plist structures, and
/// [`CoreError::Io`] on filesystem read failures.
///
/// # Panics
///
/// Panics only if an internal SHA-256 hex length invariant is violated.
pub fn inspect_artifact(path: &Path) -> Result<DetectedArtifact, CoreError> {
    let mut file = File::open(path).map_err(|err| CoreError::io("open artifact", path, &err))?;
    let meta = file
        .metadata()
        .map_err(|err| CoreError::io("stat artifact", path, &err))?;
    if !meta.is_file() {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: String::from("artifact path must be a regular file"),
        });
    }
    let file_len = meta.len();
    if file_len == 0 {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: String::from("artifact file is empty"),
        });
    }

    let (kind, meta_version) = detect_kind_and_version(&mut file, path, file_len)?;
    drop(file);

    let (sha256, streamed_bytes) = sha256_file_streaming(path)?;
    if streamed_bytes != file_len {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: format!(
                "artifact size changed during hashing (expected {file_len}, hashed {streamed_bytes})"
            ),
        });
    }
    assert!(is_valid_sha256_hex(&sha256));

    let version_hint = meta_version.or_else(|| extract_version_from_filename(path));
    Ok(DetectedArtifact {
        kind,
        version_hint,
        sha256,
        bytes: file_len,
    })
}

fn detect_kind_and_version(
    file: &mut File,
    path: &Path,
    file_len: u64,
) -> Result<(AppleArtifactKind, Option<String>), CoreError> {
    let mut magic = [0u8; 4];
    if file_len >= 4 {
        file.read_exact(&mut magic)
            .map_err(|err| CoreError::io("read artifact magic", path, &err))?;
    }
    if &magic == b"xar!" {
        let version = inspect_xip_header_and_toc(file, path, file_len)?;
        return Ok((AppleArtifactKind::XcodeXip, version));
    }
    if file_len >= DMG_KOLY_TRAILER_LEN {
        let version = inspect_dmg_koly_trailer(file, path, file_len)?;
        return Ok((AppleArtifactKind::SimulatorRuntimeDmg, version));
    }
    Err(CoreError::ArtifactInvalid {
        path: path.to_path_buf(),
        message: String::from("unrecognized Apple artifact (expected XIP 'xar!' or DMG 'koly')"),
    })
}

fn inspect_xip_header_and_toc(
    file: &mut File,
    path: &Path,
    file_len: u64,
) -> Result<Option<String>, CoreError> {
    if file_len < XAR_HEADER_LEN_MIN as u64 {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: String::from("truncated XIP/XAR header"),
        });
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|err| CoreError::io("seek XIP header", path, &err))?;
    let mut hdr = [0u8; XAR_HEADER_LEN_MIN];
    file.read_exact(&mut hdr)
        .map_err(|err| CoreError::io("read XIP header", path, &err))?;

    let header_size = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
    let toc_compressed = u64::from_be_bytes([
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
    ]);
    let toc_uncompressed = u64::from_be_bytes([
        hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
    ]);
    validate_xip_header_bounds(
        path,
        file_len,
        header_size,
        toc_compressed,
        toc_uncompressed,
    )?;

    file.seek(SeekFrom::Start(header_size as u64))
        .map_err(|err| CoreError::io("seek XIP TOC", path, &err))?;
    let compressed_reader = file.take(toc_compressed);
    let mut decoder = ZlibDecoder::new(compressed_reader).take(XIP_TOC_BYTES_MAX.saturating_add(1));
    let mut toc_bytes = Vec::new();
    decoder
        .read_to_end(&mut toc_bytes)
        .map_err(|err| CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: format!("invalid zlib-compressed XIP TOC: {err}"),
        })?;

    if (toc_bytes.len() as u64) > XIP_TOC_BYTES_MAX || (toc_bytes.len() as u64) != toc_uncompressed
    {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: format!(
                "XIP TOC uncompressed length {} did not match declared {toc_uncompressed}",
                toc_bytes.len()
            ),
        });
    }
    let toc_xml = String::from_utf8(toc_bytes).map_err(|err| CoreError::ArtifactInvalid {
        path: path.to_path_buf(),
        message: format!("XIP TOC is not valid UTF-8 XML: {err}"),
    })?;
    if !toc_xml.contains("<xar") {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: String::from("XIP TOC XML missing '<xar' root element"),
        });
    }
    Ok(extract_xip_version_hint(&toc_xml))
}

fn validate_xip_header_bounds(
    path: &Path,
    file_len: u64,
    header_size: usize,
    toc_compressed: u64,
    toc_uncompressed: u64,
) -> Result<(), CoreError> {
    if !(XAR_HEADER_LEN_MIN..=XAR_HEADER_LEN_MAX).contains(&header_size) {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: format!("invalid XAR header size {header_size}"),
        });
    }
    if toc_compressed == 0 || toc_compressed > XIP_TOC_BYTES_MAX {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: format!("XIP compressed TOC size {toc_compressed} out of bounds"),
        });
    }
    if toc_uncompressed == 0 || toc_uncompressed > XIP_TOC_BYTES_MAX {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: format!("XIP uncompressed TOC size {toc_uncompressed} exceeds 4 MiB cap"),
        });
    }
    let Some(toc_end) = (header_size as u64).checked_add(toc_compressed) else {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: String::from("XIP header offset arithmetic overflow"),
        });
    };
    if toc_end > file_len {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: String::from("XIP archive truncated before end of compressed TOC"),
        });
    }
    Ok(())
}

fn inspect_dmg_koly_trailer(
    file: &mut File,
    path: &Path,
    file_len: u64,
) -> Result<Option<String>, CoreError> {
    let trailer_offset = file_len.saturating_sub(DMG_KOLY_TRAILER_LEN);
    file.seek(SeekFrom::Start(trailer_offset))
        .map_err(|err| CoreError::io("seek DMG koly trailer", path, &err))?;
    let mut trailer = [0u8; 512];
    file.read_exact(&mut trailer)
        .map_err(|err| CoreError::io("read DMG koly trailer", path, &err))?;

    if &trailer[0..4] != b"koly" {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: String::from("missing Apple UDIF 'koly' trailer at EOF"),
        });
    }
    let version = u32::from_be_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    let header_size = u32::from_be_bytes([trailer[8], trailer[9], trailer[10], trailer[11]]);
    if version != DMG_KOLY_VERSION || u64::from(header_size) != DMG_KOLY_TRAILER_LEN {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: format!(
                "invalid UDIF koly trailer metadata (version={version}, header_size={header_size})"
            ),
        });
    }

    let xml_offset = read_be_u64(&trailer, 216);
    let xml_length = read_be_u64(&trailer, 224);
    read_dmg_xml_version_hint(file, path, trailer_offset, xml_offset, xml_length)
}

fn read_dmg_xml_version_hint(
    file: &mut File,
    path: &Path,
    trailer_offset: u64,
    xml_offset: u64,
    xml_length: u64,
) -> Result<Option<String>, CoreError> {
    if xml_length == 0 {
        return Ok(None);
    }
    if xml_length > DMG_PLIST_XML_BYTES_MAX {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: format!("DMG XML plist size {xml_length} exceeds cap"),
        });
    }
    let Some(xml_end) = xml_offset.checked_add(xml_length) else {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: String::from("DMG XML offset arithmetic overflow"),
        });
    };
    if xml_end > trailer_offset {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: String::from("DMG XML plist extends past koly trailer"),
        });
    }
    file.seek(SeekFrom::Start(xml_offset))
        .map_err(|err| CoreError::io("seek DMG plist XML", path, &err))?;
    let mut xml_bytes = Vec::new();
    file.take(xml_length)
        .read_to_end(&mut xml_bytes)
        .map_err(|err| CoreError::io("read DMG plist XML", path, &err))?;
    let text = String::from_utf8_lossy(&xml_bytes);
    Ok(extract_xml_tag_value(&text, "version")
        .or_else(|| extract_plist_string_after_key(&text, "CFBundleShortVersionString")))
}

fn read_be_u64(buf: &[u8; 512], offset: usize) -> u64 {
    let slice = buf.get(offset..offset.saturating_add(8)).unwrap_or(&[]);
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(slice);
    u64::from_be_bytes(bytes)
}

fn extract_xip_version_hint(toc_xml: &str) -> Option<String> {
    extract_xml_tag_value(toc_xml, "version")
        .or_else(|| extract_prefixed_version(toc_xml, "Xcode_"))
        .or_else(|| extract_prefixed_version(toc_xml, "Xcode-"))
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?.checked_add(open.len())?;
    let rest = xml.get(start..)?;
    let end = rest.find(&close)?;
    let candidate = rest.get(..end)?.trim();
    sanitize_version_token(candidate)
}

fn extract_plist_string_after_key(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let pos = xml.find(&needle)?.checked_add(needle.len())?;
    let rest = xml.get(pos..)?;
    extract_xml_tag_value(rest, "string")
}

fn extract_version_from_filename(path: &Path) -> Option<String> {
    let stem = path.file_stem()?.to_str()?;
    for prefix in ["Xcode_", "Xcode-", "iOS_", "iOS-"] {
        if let Some(found) = extract_prefixed_version(stem, prefix) {
            return Some(found);
        }
    }
    None
}

fn extract_prefixed_version(text: &str, prefix: &str) -> Option<String> {
    let start = text.find(prefix)?.checked_add(prefix.len())?;
    let rest = text.get(start..)?;
    let end = rest
        .find(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_')))
        .unwrap_or(rest.len());
    let token = rest
        .get(..end)?
        .trim_end_matches(".xip")
        .trim_end_matches(".dmg");
    sanitize_version_token(token)
}

fn sanitize_version_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 48 || !trimmed.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    let valid = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'));
    valid.then(|| trimmed.to_owned())
}

/// Returns the expected blob file path for lowercase hex `sha256`.
///
/// # Panics
///
/// Panics if `sha256` is not a valid 64-character lowercase hex digest.
#[must_use]
pub fn blob_path_for(paths: &ToolboxPaths, sha256: &str) -> PathBuf {
    assert!(is_valid_sha256_hex(sha256));
    paths.apple_blobs_dir().join(sha256)
}

/// Loads and validates `DATA/apple/index.json` (returning an empty index if absent).
///
/// # Errors
///
/// Returns [`CoreError::FileTooLarge`], [`CoreError::Io`], [`CoreError::Json`],
/// or [`CoreError::ArtifactInvalid`] if the stored index violates schema invariants.
pub fn load_index(paths: &ToolboxPaths) -> Result<AppleArtifactIndex, CoreError> {
    let index_path = paths.apple_index_path();
    if !index_path.is_file() {
        return Ok(AppleArtifactIndex::default());
    }
    let bytes = read_bounded(&index_path, APPLE_INDEX_BYTES_MAX)?;
    let index: AppleArtifactIndex =
        serde_json::from_slice(&bytes).map_err(|err| CoreError::Json {
            context: "parse apple index.json",
            message: err.to_string(),
        })?;
    validate_index(&index, &index_path)?;
    Ok(index)
}

/// Validates and atomically persists `DATA/apple/index.json`.
///
/// # Errors
///
/// Returns [`CoreError::ArtifactInvalid`], [`CoreError::FileTooLarge`],
/// [`CoreError::Json`], or [`CoreError::Io`].
pub fn save_index(paths: &ToolboxPaths, index: &AppleArtifactIndex) -> Result<(), CoreError> {
    let bytes = encode_validated_index(paths, index)?;
    write_atomic(&paths.apple_index_path(), &bytes)
}

fn encode_validated_index(
    paths: &ToolboxPaths,
    index: &AppleArtifactIndex,
) -> Result<Vec<u8>, CoreError> {
    let index_path = paths.apple_index_path();
    validate_index(index, &index_path)?;
    let bytes = serde_json::to_vec_pretty(index).map_err(|err| CoreError::Json {
        context: "encode apple index.json",
        message: err.to_string(),
    })?;
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_len > APPLE_INDEX_BYTES_MAX {
        return Err(CoreError::FileTooLarge {
            path: index_path,
            limit_bytes: APPLE_INDEX_BYTES_MAX,
        });
    }
    Ok(bytes)
}

fn validate_index(index: &AppleArtifactIndex, index_path: &Path) -> Result<(), CoreError> {
    if index.schema != APPLE_INDEX_SCHEMA_VERSION {
        return Err(CoreError::ArtifactInvalid {
            path: index_path.to_path_buf(),
            message: format!(
                "unsupported apple index schema {}; expected {APPLE_INDEX_SCHEMA_VERSION}",
                index.schema
            ),
        });
    }
    if index.artifacts.len() > APPLE_INDEX_ENTRIES_MAX {
        return Err(CoreError::ArtifactInvalid {
            path: index_path.to_path_buf(),
            message: format!("apple index exceeds {APPLE_INDEX_ENTRIES_MAX}-entry cap"),
        });
    }
    for (key, record) in &index.artifacts {
        if !is_valid_sha256_hex(key) || key != &record.sha256 {
            return Err(CoreError::ArtifactInvalid {
                path: index_path.to_path_buf(),
                message: format!("invalid or mismatched sha256 key '{key}' in apple index"),
            });
        }
    }
    Ok(())
}

/// Imports a local `Xcode.xip` or simulator runtime `.dmg` into the Apple Artifact Store.
///
/// On cross-filesystem `EXDEV` without `options.yes`, the source file is preserved
/// and [`ImportOutcome::source_deletion_pending`] is set to `true`.
///
/// # Errors
///
/// Propagates validation, disk-space, verification, and I/O errors from
/// [`import_artifact_with_confirm`].
pub fn import_artifact(
    paths: &ToolboxPaths,
    source_path: &Path,
    options: &ImportOptions,
) -> Result<ImportOutcome, CoreError> {
    import_artifact_with_confirm(paths, source_path, options, |_| false)
}

/// Imports an Apple Artifact with an interactive confirmation hook for cross-FS `EXDEV` deletion.
///
/// # Errors
///
/// Returns [`CoreError::ArtifactInvalid`], [`CoreError::InsufficientDiskSpace`],
/// [`CoreError::ChecksumMismatch`], [`CoreError::ByteCountMismatch`], [`CoreError::Json`],
/// or [`CoreError::Io`].
pub fn import_artifact_with_confirm<F>(
    paths: &ToolboxPaths,
    source_path: &Path,
    options: &ImportOptions,
    confirm_delete: F,
) -> Result<ImportOutcome, CoreError>
where
    F: FnMut(&Path) -> bool,
{
    let _lock = AppleStoreLock::acquire(paths)?;
    let blobs_dir = paths.apple_blobs_dir();
    ensure_dir(&blobs_dir)?;
    let (source_id, is_symlink) = capture_source_identity(source_path)?;
    let detected = inspect_artifact(source_path)?;
    if detected.bytes != source_id.bytes {
        return Err(CoreError::ByteCountMismatch {
            expected: source_id.bytes,
            actual: detected.bytes,
        });
    }
    let filename = original_filename_for(source_path);
    let mut index = load_index(paths)?;

    let blob_path = blob_path_for(paths, &detected.sha256);
    if let Some(outcome) =
        try_deduplicate_blob(paths, &mut index, &blob_path, &detected, &filename)?
    {
        return Ok(outcome);
    }

    ensure_index_capacity_for(paths, &index, &detected, &filename)?;
    let placement = place_blob_for_import(
        source_path,
        &blob_path,
        &blobs_dir,
        &detected,
        source_id,
        is_symlink,
        options,
    )?;

    let record = match upsert_index_record(paths, &mut index, &detected, &filename) {
        Ok(rec) => rec,
        Err(err) => {
            if placement.mode != ImportMode::SameFsMove {
                remove_file_best_effort(&blob_path);
            }
            return Err(err);
        }
    };
    let (source_deleted, source_deletion_pending) = finalize_cross_fs_source(
        source_path,
        source_id,
        placement.cross_fs_copied,
        options,
        confirm_delete,
    )?;

    Ok(ImportOutcome {
        record,
        blob_path,
        mode: placement.mode,
        deduplicated: false,
        source_deleted,
        source_deletion_pending,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SourceIdentity {
    modified: std::time::SystemTime,
    bytes: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

fn capture_source_identity(path: &Path) -> Result<(SourceIdentity, bool), CoreError> {
    let sym_meta = fs::symlink_metadata(path)
        .map_err(|err| CoreError::io("stat apple artifact", path, &err))?;
    let is_symlink = sym_meta.file_type().is_symlink();
    let meta = if is_symlink {
        fs::metadata(path).map_err(|err| CoreError::io("stat artifact target", path, &err))?
    } else {
        sym_meta
    };
    Ok((metadata_to_identity(path, &meta)?, is_symlink))
}

fn metadata_to_identity(path: &Path, meta: &fs::Metadata) -> Result<SourceIdentity, CoreError> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt as _;

    Ok(SourceIdentity {
        modified: meta
            .modified()
            .map_err(|err| CoreError::io("read artifact mtime", path, &err))?,
        bytes: meta.len(),
        #[cfg(unix)]
        dev: meta.dev(),
        #[cfg(unix)]
        ino: meta.ino(),
    })
}

fn ensure_index_capacity_for(
    paths: &ToolboxPaths,
    index: &AppleArtifactIndex,
    detected: &DetectedArtifact,
    filename: &str,
) -> Result<(), CoreError> {
    let mut trial = index.clone();
    if !trial.artifacts.contains_key(&detected.sha256) {
        trial.artifacts.insert(
            detected.sha256.clone(),
            AppleArtifactRecord {
                sha256: detected.sha256.clone(),
                kind: detected.kind,
                version: detected.version_hint.clone(),
                original_filename: filename.to_owned(),
                bytes: detected.bytes,
                imported_at_unix: unix_timestamp_secs(),
                references: Vec::new(),
            },
        );
    }
    let _ = encode_validated_index(paths, &trial)?;
    Ok(())
}

struct PlacementResult {
    mode: ImportMode,
    cross_fs_copied: bool,
}

fn place_blob_for_import(
    source_path: &Path,
    blob_path: &Path,
    blobs_dir: &Path,
    detected: &DetectedArtifact,
    source_id: SourceIdentity,
    is_symlink: bool,
    options: &ImportOptions,
) -> Result<PlacementResult, CoreError> {
    if options.copy || is_symlink {
        ensure_disk_space(blobs_dir, detected.bytes, options.disk_space_floor_bytes)?;
        stream_copy_verify_and_commit(
            source_path,
            blob_path,
            blobs_dir,
            detected,
            Some(source_id),
        )?;
        return Ok(PlacementResult {
            mode: ImportMode::Copy,
            cross_fs_copied: false,
        });
    }
    if !options.force_cross_fs {
        ensure_disk_space(blobs_dir, 0, options.disk_space_floor_bytes)?;
        match fs::rename(source_path, blob_path) {
            Ok(()) => {
                let moved_meta = fs::metadata(blob_path)
                    .map_err(|err| CoreError::io("verify moved blob identity", blob_path, &err))?;
                if metadata_to_identity(blob_path, &moved_meta)? != source_id {
                    return Err(CoreError::ArtifactInvalid {
                        path: blob_path.to_path_buf(),
                        message: String::from("source artifact mutated concurrently during move"),
                    });
                }
                sync_dir_best_effort(blobs_dir);
                return Ok(PlacementResult {
                    mode: ImportMode::SameFsMove,
                    cross_fs_copied: false,
                });
            }
            Err(err) if is_exdev_error(&err) => {}
            Err(err) => {
                return Err(CoreError::io("move apple artifact", blob_path, &err));
            }
        }
    }
    ensure_disk_space(blobs_dir, detected.bytes, options.disk_space_floor_bytes)?;
    stream_copy_verify_and_commit(source_path, blob_path, blobs_dir, detected, Some(source_id))?;
    Ok(PlacementResult {
        mode: ImportMode::CrossFsCopy,
        cross_fs_copied: true,
    })
}

fn finalize_cross_fs_source<F>(
    source_path: &Path,
    source_id: SourceIdentity,
    cross_fs_copied: bool,
    options: &ImportOptions,
    mut confirm_delete: F,
) -> Result<(bool, bool), CoreError>
where
    F: FnMut(&Path) -> bool,
{
    if !cross_fs_copied {
        return Ok((false, false));
    }
    let confirmed = options.yes || confirm_delete(source_path);
    if !confirmed {
        return Ok((false, true));
    }
    let meta = fs::symlink_metadata(source_path)
        .map_err(|err| CoreError::io("recheck imported source", source_path, &err))?;
    check_deletion_candidate(source_path, &meta, source_id)?;
    remove_confirmed_source(source_path, source_id)?;
    Ok((true, false))
}

fn check_deletion_candidate(
    path: &Path,
    meta: &fs::Metadata,
    expected: SourceIdentity,
) -> Result<(), CoreError> {
    if !meta.is_file() || metadata_to_identity(path, meta)? != expected {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_owned(),
            message: String::from("source changed after import, refusing deletion"),
        });
    }
    Ok(())
}

// Move into a private directory before unlinking. A replacement racing the first
// check must pass a second check here or be returned without overwriting anything.
fn remove_confirmed_source(path: &Path, expected: SourceIdentity) -> Result<(), CoreError> {
    use rustix::fs::{CWD, Mode, OFlags, RenameFlags, open, renameat_with};
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};

    let nonce = PART_NONCE.fetch_add(1, Ordering::Relaxed);
    let dir = path.with_file_name(format!(".xtoolbox-import-{}-{nonce}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|err| CoreError::io("create private removal directory", &dir, &err))?;
    let result = (|| {
        let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY;
        let private = File::from(
            open(&dir, flags, Mode::empty())
                .map_err(|err| CoreError::io("open removal directory", &dir, &err.into()))?,
        );
        let meta = private
            .metadata()
            .map_err(|err| CoreError::io("inspect removal directory", &dir, &err))?;
        if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
            return Err(CoreError::ArtifactInvalid {
                path: dir.clone(),
                message: String::from("removal directory is not private"),
            });
        }
        renameat_with(CWD, path, &private, "source", RenameFlags::NOREPLACE)
            .map_err(|err| CoreError::io("isolate imported source", path, &err.into()))?;
        let removal = unlink_isolated_source(&private, path, expected);
        if removal.is_err() {
            renameat_with(&private, "source", CWD, path, RenameFlags::NOREPLACE).map_err(
                |err| {
                    CoreError::io(
                        "restore retained source from",
                        dir.join("source"),
                        &err.into(),
                    )
                },
            )?;
        }
        removal
    })();
    // Never recursively remove a retained file if restoration failed.
    let _cleanup = fs::remove_dir(&dir);
    result
}

fn unlink_isolated_source(
    private: &File,
    path: &Path,
    expected: SourceIdentity,
) -> Result<(), CoreError> {
    use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};

    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::RDONLY;
    let held = File::from(
        openat(private, "source", flags, Mode::empty())
            .map_err(|err| CoreError::io("open isolated source", path, &err.into()))?,
    );
    let meta = held
        .metadata()
        .map_err(|err| CoreError::io("inspect isolated source", path, &err))?;
    check_deletion_candidate(path, &meta, expected)?;
    unlinkat(private, "source", AtFlags::empty())
        .map_err(|err| CoreError::io("remove imported source artifact", path, &err.into()))
}

fn try_deduplicate_blob(
    paths: &ToolboxPaths,
    index: &mut AppleArtifactIndex,
    blob_path: &Path,
    detected: &DetectedArtifact,
    filename: &str,
) -> Result<Option<ImportOutcome>, CoreError> {
    if !blob_path.is_file() {
        return Ok(None);
    }
    let existing_ok = match sha256_file_streaming(blob_path) {
        Ok((sha, len)) => sha == detected.sha256 && len == detected.bytes,
        Err(_) => false,
    };
    if !existing_ok {
        remove_file_best_effort(blob_path);
        return Ok(None);
    }
    let record = upsert_index_record(paths, index, detected, filename)?;
    Ok(Some(ImportOutcome {
        record,
        blob_path: blob_path.to_path_buf(),
        mode: ImportMode::Deduplicated,
        deduplicated: true,
        source_deleted: false,
        source_deletion_pending: false,
    }))
}

fn upsert_index_record(
    paths: &ToolboxPaths,
    index: &mut AppleArtifactIndex,
    detected: &DetectedArtifact,
    filename: &str,
) -> Result<AppleArtifactRecord, CoreError> {
    let record = if let Some(existing) = index.artifacts.get_mut(&detected.sha256) {
        if existing.version.is_none() {
            existing.version.clone_from(&detected.version_hint);
        }
        existing.clone()
    } else {
        let created = AppleArtifactRecord {
            sha256: detected.sha256.clone(),
            kind: detected.kind,
            version: detected.version_hint.clone(),
            original_filename: filename.to_owned(),
            bytes: detected.bytes,
            imported_at_unix: unix_timestamp_secs(),
            references: Vec::new(),
        };
        index
            .artifacts
            .insert(detected.sha256.clone(), created.clone());
        created
    };
    save_index(paths, index)?;
    Ok(record)
}

fn stream_copy_verify_and_commit(
    source_path: &Path,
    blob_path: &Path,
    blobs_dir: &Path,
    detected: &DetectedArtifact,
    expected_source: Option<SourceIdentity>,
) -> Result<(), CoreError> {
    let nonce = PART_NONCE.fetch_add(1, Ordering::Relaxed);
    let part_path = blobs_dir.join(format!(
        ".{}.{}.{nonce}.part",
        detected.sha256,
        std::process::id()
    ));
    if let Err(err) = stream_copy_and_hash(source_path, &part_path, detected, expected_source) {
        remove_file_best_effort(&part_path);
        return Err(err);
    }
    if let Err(err) = verify_staged_blob(&part_path, detected) {
        remove_file_best_effort(&part_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&part_path, blob_path) {
        remove_file_best_effort(&part_path);
        return Err(CoreError::io("commit apple artifact blob", blob_path, &err));
    }
    sync_dir_best_effort(blobs_dir);
    Ok(())
}

fn stream_copy_and_hash(
    source_path: &Path,
    part_path: &Path,
    detected: &DetectedArtifact,
    expected_source: Option<SourceIdentity>,
) -> Result<(), CoreError> {
    let mut reader = File::open(source_path)
        .map_err(|err| CoreError::io("open artifact for copy", source_path, &err))?;
    if let Some(expected_id) = expected_source {
        let meta = reader
            .metadata()
            .map_err(|err| CoreError::io("stat open artifact", source_path, &err))?;
        if metadata_to_identity(source_path, &meta)? != expected_id {
            return Err(CoreError::ArtifactInvalid {
                path: source_path.to_path_buf(),
                message: String::from("source artifact replaced before copy"),
            });
        }
    }
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(part_path)
        .map_err(|err| CoreError::io("create staging blob", part_path, &err))?;

    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; DOWNLOAD_BUFFER_BYTES];
    let mut total_bytes: u64 = 0;

    loop {
        let read_count = reader
            .read(&mut buffer)
            .map_err(|err| CoreError::io("read artifact chunk", source_path, &err))?;
        if read_count == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(read_count as u64);
        if total_bytes > detected.bytes {
            return Err(CoreError::ByteCountMismatch {
                expected: detected.bytes,
                actual: total_bytes,
            });
        }
        let slice = buffer.get(..read_count).unwrap_or(&[]);
        hasher.update(slice);
        writer
            .write_all(slice)
            .map_err(|err| CoreError::io("write staging blob", part_path, &err))?;
    }
    writer
        .sync_all()
        .map_err(|err| CoreError::io("sync staging blob", part_path, &err))?;
    if total_bytes != detected.bytes {
        return Err(CoreError::ByteCountMismatch {
            expected: detected.bytes,
            actual: total_bytes,
        });
    }
    let copied_sha = encode_lower_hex(&hasher.finalize());
    if copied_sha != detected.sha256 {
        return Err(CoreError::ChecksumMismatch {
            expected: detected.sha256.clone(),
            actual: copied_sha,
        });
    }
    Ok(())
}

fn verify_staged_blob(part_path: &Path, detected: &DetectedArtifact) -> Result<(), CoreError> {
    let (actual_sha, actual_bytes) = sha256_file_streaming(part_path)?;
    if actual_bytes != detected.bytes {
        return Err(CoreError::ByteCountMismatch {
            expected: detected.bytes,
            actual: actual_bytes,
        });
    }
    if actual_sha != detected.sha256 {
        return Err(CoreError::ChecksumMismatch {
            expected: detected.sha256.clone(),
            actual: actual_sha,
        });
    }
    Ok(())
}

/// Commits a verified downloaded `.part` file into `DATA/apple/blobs/sha256/<sha256>`.
///
/// # Errors
///
/// Returns [`CoreError::ArtifactInvalid`], [`CoreError::InsufficientDiskSpace`],
/// [`CoreError::ChecksumMismatch`], [`CoreError::ByteCountMismatch`], [`CoreError::Json`],
/// or [`CoreError::Io`].
pub fn commit_downloaded_artifact(
    paths: &ToolboxPaths,
    staged_part_path: &Path,
    original_filename: &str,
    disk_space_floor_bytes: u64,
) -> Result<ImportOutcome, CoreError> {
    let _lock = AppleStoreLock::acquire(paths)?;
    let blobs_dir = paths.apple_blobs_dir();
    ensure_dir(&blobs_dir)?;
    let mut detected = inspect_artifact(staged_part_path)?;
    if detected.version_hint.is_none() {
        detected.version_hint = extract_version_from_filename(Path::new(original_filename));
    }

    let mut index = load_index(paths)?;
    let blob_path = blob_path_for(paths, &detected.sha256);
    if let Some(outcome) =
        try_deduplicate_blob(paths, &mut index, &blob_path, &detected, original_filename)?
    {
        remove_file_best_effort(staged_part_path);
        return Ok(outcome);
    }

    ensure_index_capacity_for(paths, &index, &detected, original_filename)?;
    let mode = move_or_copy_part(
        staged_part_path,
        &blob_path,
        &blobs_dir,
        &detected,
        disk_space_floor_bytes,
    )?;
    let record = match upsert_index_record(paths, &mut index, &detected, original_filename) {
        Ok(rec) => rec,
        Err(err) => {
            if mode != ImportMode::SameFsMove {
                remove_file_best_effort(&blob_path);
            }
            return Err(err);
        }
    };
    Ok(ImportOutcome {
        record,
        blob_path,
        mode,
        deduplicated: false,
        source_deleted: false,
        source_deletion_pending: false,
    })
}

fn move_or_copy_part(
    staged_part_path: &Path,
    blob_path: &Path,
    blobs_dir: &Path,
    detected: &DetectedArtifact,
    disk_space_floor_bytes: u64,
) -> Result<ImportMode, CoreError> {
    ensure_disk_space(blobs_dir, 0, disk_space_floor_bytes)?;
    match fs::rename(staged_part_path, blob_path) {
        Ok(()) => {
            sync_dir_best_effort(blobs_dir);
            Ok(ImportMode::SameFsMove)
        }
        Err(err) if is_exdev_error(&err) => {
            ensure_disk_space(blobs_dir, detected.bytes, disk_space_floor_bytes)?;
            stream_copy_verify_and_commit(staged_part_path, blob_path, blobs_dir, detected, None)?;
            remove_file_best_effort(staged_part_path);
            Ok(ImportMode::CrossFsCopy)
        }
        Err(err) => Err(CoreError::io("commit downloaded blob", blob_path, &err)),
    }
}

/// Lists all Apple Artifacts recorded in `DATA/apple/index.json`, sorted deterministically.
///
/// # Errors
///
/// Propagates [`load_index`] errors.
pub fn list_artifacts(paths: &ToolboxPaths) -> Result<Vec<AppleArtifactRecord>, CoreError> {
    let index = load_index(paths)?;
    let mut records: Vec<AppleArtifactRecord> = index.artifacts.into_values().collect();
    records.sort_by(|left, right| {
        left.imported_at_unix
            .cmp(&right.imported_at_unix)
            .then_with(|| left.sha256.cmp(&right.sha256))
    });
    Ok(records)
}

/// Resolves an exact 64-character SHA-256 hash or unambiguous >=8-character hex prefix.
///
/// # Errors
///
/// Returns [`CoreError::ArtifactNotFound`] when no record matches (or input is
/// shorter than 8 hex chars / non-hex), [`CoreError::ArtifactAmbiguous`] when
/// multiple artifacts share the prefix, or index read errors.
pub fn resolve_artifact_hash(
    paths: &ToolboxPaths,
    hash_or_prefix: &str,
) -> Result<String, CoreError> {
    let query = hash_or_prefix.trim().to_ascii_lowercase();
    if query.len() < ARTIFACT_HASH_PREFIX_MIN
        || query.len() > 64
        || !query.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CoreError::ArtifactNotFound {
            query: hash_or_prefix.to_owned(),
        });
    }
    let index = load_index(paths)?;
    if is_valid_sha256_hex(&query) {
        return if index.artifacts.contains_key(&query) {
            Ok(query)
        } else {
            Err(CoreError::ArtifactNotFound {
                query: hash_or_prefix.to_owned(),
            })
        };
    }

    let matches: Vec<String> = index
        .artifacts
        .keys()
        .filter(|sha| sha.starts_with(&query))
        .cloned()
        .collect();
    match matches.as_slice() {
        [] => Err(CoreError::ArtifactNotFound {
            query: hash_or_prefix.to_owned(),
        }),
        [single] => Ok(single.clone()),
        many => Err(CoreError::ArtifactAmbiguous {
            prefix: hash_or_prefix.to_owned(),
            match_count: u32::try_from(many.len()).unwrap_or(u32::MAX),
        }),
    }
}

/// Attaches a reference tag (such as `xtool-sdk-16.2`) to a stored Apple Artifact.
///
/// # Errors
///
/// Returns [`CoreError::ArtifactNotFound`], [`CoreError::ArtifactAmbiguous`],
/// [`CoreError::ArtifactInvalid`] when `reference` is empty or exceeds the cap,
/// or index persistence errors.
pub fn add_reference(
    paths: &ToolboxPaths,
    hash_or_prefix: &str,
    reference: &str,
) -> Result<AppleArtifactRecord, CoreError> {
    let _lock = AppleStoreLock::acquire(paths)?;
    let full_hash = resolve_artifact_hash(paths, hash_or_prefix)?;
    let mut index = load_index(paths)?;
    let record = reference_record(&mut index, &full_hash)?;
    let changed = attach_reference(paths, record, reference)?;
    let updated = record.clone();
    if changed {
        save_index(paths, &index)?;
    }
    Ok(updated)
}

/// Reserves a stored blob under the Apple Artifact Store lock.
/// Returns whether the reference was newly added.
///
/// # Errors
///
/// Returns an error if the record or blob is missing or the reference cannot be saved.
pub fn reserve_reference_if_blob_exists(
    paths: &ToolboxPaths,
    sha256: &str,
    tag: &str,
) -> Result<bool, CoreError> {
    let _lock = AppleStoreLock::acquire(paths)?;
    let mut index = load_index(paths)?;
    let record = reference_record_with_blob(paths, &mut index, sha256)?;
    let added = attach_reference(paths, record, tag)?;
    if added {
        save_index(paths, &index)?;
    }
    Ok(added)
}

/// Keeps a reference on one blob and clears it from all other records of its kind.
///
/// # Errors
///
/// Returns an error if the retained record or blob is missing or the index cannot be saved.
pub fn replace_exclusive_reference(
    paths: &ToolboxPaths,
    keep_sha256: &str,
    tag: &str,
) -> Result<(), CoreError> {
    let _lock = AppleStoreLock::acquire(paths)?;
    let mut index = load_index(paths)?;
    let keep = reference_record_with_blob(paths, &mut index, keep_sha256)?;
    let kind = keep.kind;
    attach_reference(paths, keep, tag)?;
    let tag = tag.trim();
    for record in index.artifacts.values_mut() {
        if record.kind == kind && record.sha256 != keep_sha256 {
            record.references.retain(|reference| reference != tag);
        }
    }
    save_index(paths, &index)
}

fn reference_record<'a>(
    index: &'a mut AppleArtifactIndex,
    sha256: &str,
) -> Result<&'a mut AppleArtifactRecord, CoreError> {
    index
        .artifacts
        .get_mut(sha256)
        .ok_or_else(|| CoreError::ArtifactNotFound {
            query: sha256.into(),
        })
}

fn reference_record_with_blob<'a>(
    paths: &ToolboxPaths,
    index: &'a mut AppleArtifactIndex,
    sha256: &str,
) -> Result<&'a mut AppleArtifactRecord, CoreError> {
    let record = reference_record(index, sha256)?;
    if !blob_path_for(paths, &record.sha256).is_file() {
        return Err(CoreError::ArtifactInvalid {
            path: blob_path_for(paths, &record.sha256),
            message: String::from("stored Apple Artifact blob is missing"),
        });
    }
    Ok(record)
}

fn attach_reference(
    paths: &ToolboxPaths,
    record: &mut AppleArtifactRecord,
    reference: &str,
) -> Result<bool, CoreError> {
    let tag = reference.trim();
    if tag.is_empty() {
        return Err(CoreError::ArtifactInvalid {
            path: paths.apple_index_path(),
            message: String::from("artifact reference tag must not be empty"),
        });
    }
    if record.references.iter().any(|reference| reference == tag) {
        return Ok(false);
    }
    if record.references.len() >= ARTIFACT_REFERENCES_MAX {
        return Err(CoreError::ArtifactInvalid {
            path: paths.apple_index_path(),
            message: format!("artifact reference count exceeds {ARTIFACT_REFERENCES_MAX}"),
        });
    }
    record.references.push(tag.into());
    Ok(true)
}

/// Removes a reference tag from a stored Apple Artifact.
///
/// # Errors
///
/// Returns [`CoreError::ArtifactNotFound`], [`CoreError::ArtifactAmbiguous`],
/// or index persistence errors.
pub fn remove_reference(
    paths: &ToolboxPaths,
    hash_or_prefix: &str,
    reference: &str,
) -> Result<AppleArtifactRecord, CoreError> {
    let _lock = AppleStoreLock::acquire(paths)?;
    let trimmed = reference.trim();
    let full_hash = resolve_artifact_hash(paths, hash_or_prefix)?;
    let mut index = load_index(paths)?;
    let record = reference_record(&mut index, &full_hash)?;
    record.references.retain(|r| r != trimmed);
    let updated = record.clone();
    save_index(paths, &index)?;
    Ok(updated)
}

/// Removes an unreferenced Apple Artifact blob and updates `DATA/apple/index.json`.
///
/// # Errors
///
/// Refuses deletion with [`CoreError::ArtifactReferenced`] if any reference exists,
/// or returns [`CoreError::ArtifactNotFound`], [`CoreError::ArtifactAmbiguous`],
/// [`CoreError::Io`], or [`CoreError::Json`].
pub fn remove_artifact(
    paths: &ToolboxPaths,
    hash_or_prefix: &str,
) -> Result<AppleArtifactRecord, CoreError> {
    let _lock = AppleStoreLock::acquire(paths)?;
    let full_hash = resolve_artifact_hash(paths, hash_or_prefix)?;
    let mut index = load_index(paths)?;
    let Some(record) = index.artifacts.get(&full_hash).cloned() else {
        return Err(CoreError::ArtifactNotFound {
            query: hash_or_prefix.to_owned(),
        });
    };
    if !record.references.is_empty() {
        return Err(CoreError::ArtifactReferenced {
            sha256: full_hash,
            references: record.references,
        });
    }

    index.artifacts.remove(&full_hash);
    save_index(paths, &index)?;

    let blob_path = blob_path_for(paths, &full_hash);
    if blob_path.exists() {
        fs::remove_file(&blob_path)
            .map_err(|err| CoreError::io("remove apple artifact blob", &blob_path, &err))?;
    }
    Ok(record)
}

fn original_filename_for(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .map_or_else(|| String::from("artifact"), str::to_owned)
}

fn is_exdev_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::CrossesDevices || err.raw_os_error() == Some(18)
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(handle) = File::open(dir)
        && handle.sync_all().is_err()
    {}
}

fn encode_lower_hex(bytes: &[u8]) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::EnvSnapshot;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use tempfile::TempDir;

    fn make_paths() -> (TempDir, ToolboxPaths) {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        (dir, paths)
    }

    fn build_synthetic_xip(version: &str, payload: &[u8]) -> Vec<u8> {
        let toc_xml = format!("<xar><toc><version>{version}</version></toc></xar>");
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(toc_xml.as_bytes()).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut out = Vec::with_capacity(28 + compressed.len() + payload.len());
        out.extend_from_slice(b"xar!");
        out.extend_from_slice(&28u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(compressed.len() as u64).to_be_bytes());
        out.extend_from_slice(&(toc_xml.len() as u64).to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&compressed);
        out.extend_from_slice(payload);
        out
    }

    fn build_synthetic_dmg(version: &str, body: &[u8]) -> Vec<u8> {
        let plist = format!(
            "<plist><dict><key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>"
        );
        let xml_offset = body.len() as u64;
        let xml_len = plist.len() as u64;

        let mut trailer = [0u8; 512];
        trailer[0..4].copy_from_slice(b"koly");
        trailer[4..8].copy_from_slice(&4u32.to_be_bytes());
        trailer[8..12].copy_from_slice(&512u32.to_be_bytes());
        trailer[216..224].copy_from_slice(&xml_offset.to_be_bytes());
        trailer[224..232].copy_from_slice(&xml_len.to_be_bytes());

        let mut out = Vec::with_capacity(body.len() + plist.len() + 512);
        out.extend_from_slice(body);
        out.extend_from_slice(plist.as_bytes());
        out.extend_from_slice(&trailer);
        out
    }

    #[test]
    fn inspects_xip_and_dmg_and_rejects_malformed_artifacts() {
        let (dir, _paths) = make_paths();
        let xip_path = dir.path().join("Xcode_16.2.xip");
        fs::write(&xip_path, build_synthetic_xip("16.2", b"payload-bytes")).unwrap();
        let xip = inspect_artifact(&xip_path).unwrap();
        assert_eq!(xip.kind, AppleArtifactKind::XcodeXip);
        assert_eq!(xip.version_hint.as_deref(), Some("16.2"));
        assert!(is_valid_sha256_hex(&xip.sha256));

        let dmg_path = dir.path().join("iOS_18.2_Simulator_Runtime.dmg");
        fs::write(&dmg_path, build_synthetic_dmg("18.2", b"dmg-blocks")).unwrap();
        let dmg = inspect_artifact(&dmg_path).unwrap();
        assert_eq!(dmg.kind, AppleArtifactKind::SimulatorRuntimeDmg);
        assert_eq!(dmg.version_hint.as_deref(), Some("18.2"));

        let empty_path = dir.path().join("empty.xip");
        fs::write(&empty_path, b"").unwrap();
        assert!(matches!(
            inspect_artifact(&empty_path),
            Err(CoreError::ArtifactInvalid { .. })
        ));

        let bogus_path = dir.path().join("bogus.bin");
        fs::write(&bogus_path, vec![0xAA; 600]).unwrap();
        assert!(matches!(
            inspect_artifact(&bogus_path),
            Err(CoreError::ArtifactInvalid { .. })
        ));
    }

    #[test]
    fn import_move_copy_and_deduplication_cycle() {
        let (dir, paths) = make_paths();
        let src_copy = dir.path().join("Xcode_16.1.xip");
        let bytes = build_synthetic_xip("16.1", b"apple-xip-data");
        fs::write(&src_copy, &bytes).unwrap();

        let copy_opts = ImportOptions {
            copy: true,
            disk_space_floor_bytes: 1_024,
            ..ImportOptions::default()
        };
        let copied = import_artifact(&paths, &src_copy, &copy_opts).unwrap();
        assert_eq!(copied.mode, ImportMode::Copy);
        assert!(!copied.deduplicated);
        assert!(src_copy.exists());
        assert!(copied.blob_path.is_file());

        let src_move = dir.path().join("Xcode_16.1_dup.xip");
        fs::write(&src_move, &bytes).unwrap();
        let move_opts = ImportOptions {
            disk_space_floor_bytes: 1_024,
            ..ImportOptions::default()
        };
        let dedup = import_artifact(&paths, &src_move, &move_opts).unwrap();
        assert_eq!(dedup.mode, ImportMode::Deduplicated);
        assert!(dedup.deduplicated);

        let unique_dmg = dir.path().join("iOS_18.0_Simulator_Runtime.dmg");
        fs::write(&unique_dmg, build_synthetic_dmg("18.0", b"unique-dmg")).unwrap();
        let moved = import_artifact(&paths, &unique_dmg, &move_opts).unwrap();
        assert_eq!(moved.mode, ImportMode::SameFsMove);
        assert!(!unique_dmg.exists());
        assert_eq!(list_artifacts(&paths).unwrap().len(), 2);
    }

    #[test]
    fn cross_fs_exdev_respects_source_deletion_confirmation() {
        let (dir, paths) = make_paths();
        let unconfirmed_src = dir.path().join("Xcode_16.3.xip");
        fs::write(&unconfirmed_src, build_synthetic_xip("16.3", b"exdev-1")).unwrap();

        let opts_prompt_no = ImportOptions {
            yes: false,
            disk_space_floor_bytes: 1_024,
            force_cross_fs: true,
            ..ImportOptions::default()
        };
        let first =
            import_artifact_with_confirm(&paths, &unconfirmed_src, &opts_prompt_no, |_| false)
                .unwrap();
        assert_eq!(first.mode, ImportMode::CrossFsCopy);
        assert!(!first.source_deleted);
        assert!(first.source_deletion_pending);
        assert!(unconfirmed_src.exists());

        let confirmed_src = dir.path().join("Xcode_16.4.xip");
        fs::write(&confirmed_src, build_synthetic_xip("16.4", b"exdev-2")).unwrap();
        let opts_yes = ImportOptions {
            yes: true,
            disk_space_floor_bytes: 1_024,
            force_cross_fs: true,
            ..ImportOptions::default()
        };
        let second = import_artifact(&paths, &confirmed_src, &opts_yes).unwrap();
        assert_eq!(second.mode, ImportMode::CrossFsCopy);
        assert!(second.source_deleted);
        assert!(!second.source_deletion_pending);
        assert!(!confirmed_src.exists());
    }

    #[test]
    fn cross_fs_confirmation_cannot_delete_replaced_or_modified_source() {
        for replace in [true, false] {
            let (dir, paths) = make_paths();
            let source = dir.path().join("Xcode.xip");
            let original = build_synthetic_xip("16.4", b"original");
            fs::write(&source, &original).unwrap();
            let modified = fs::metadata(&source).unwrap().modified().unwrap();
            let mut changed = original.clone();
            *changed.last_mut().unwrap() ^= 1;
            let options = ImportOptions {
                disk_space_floor_bytes: 1_024,
                force_cross_fs: true,
                ..ImportOptions::default()
            };
            let result = import_artifact_with_confirm(&paths, &source, &options, |path| {
                if replace {
                    fs::rename(path, path.with_extension("old")).unwrap();
                }
                fs::write(path, &changed).unwrap();
                let timestamp = if replace {
                    modified
                } else {
                    std::time::UNIX_EPOCH
                };
                File::options()
                    .write(true)
                    .open(path)
                    .unwrap()
                    .set_modified(timestamp)
                    .unwrap();
                true
            });
            assert!(matches!(result, Err(CoreError::ArtifactInvalid { .. })));
            assert_eq!(fs::read(&source).unwrap(), changed);
            let index = load_index(&paths).unwrap();
            let hash = index.artifacts.keys().next().unwrap();
            assert_eq!(fs::read(blob_path_for(&paths, hash)).unwrap(), original);
        }
    }

    #[test]
    fn replacement_after_restat_is_restored_without_deletion() {
        let (dir, _) = make_paths();
        let path = dir.path().join("archive.xip");
        fs::write(&path, b"first").unwrap();
        let (id, _) = capture_source_identity(&path).unwrap();
        fs::rename(&path, dir.path().join("prior")).unwrap();
        fs::write(&path, b"other").unwrap();
        assert!(remove_confirmed_source(&path, id).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"other");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn enforces_disk_space_floor_and_checked_overflow() {
        let (dir, paths) = make_paths();
        let avail = available_disk_space_bytes(dir.path()).unwrap();
        assert!(avail > 0);

        let overflow = ensure_disk_space(dir.path(), u64::MAX, 1).unwrap_err();
        assert!(matches!(overflow, CoreError::InsufficientDiskSpace { .. }));

        let deficit = ensure_disk_space(dir.path(), avail, 64 * 1024 * 1024 * 1024).unwrap_err();
        assert!(matches!(deficit, CoreError::InsufficientDiskSpace { .. }));

        let xip = dir.path().join("Xcode_16.5.xip");
        fs::write(&xip, build_synthetic_xip("16.5", b"disk-floor")).unwrap();
        let opts = ImportOptions {
            copy: true,
            disk_space_floor_bytes: u64::MAX,
            ..ImportOptions::default()
        };
        assert!(matches!(
            import_artifact(&paths, &xip, &opts),
            Err(CoreError::InsufficientDiskSpace { .. })
        ));
    }

    #[test]
    fn sdk_reference_reservation_requires_blob_and_releases_only_superseded_xips() {
        let (temp, paths) = make_paths();
        let import = |name: &str, bytes: Vec<u8>| {
            let source = temp.path().join(name);
            fs::write(&source, bytes).unwrap();
            import_artifact(&paths, &source, &ImportOptions::default()).unwrap()
        };
        let old = import("Xcode_16.2.xip", build_synthetic_xip("16.2", b"old"));
        let new = import("Xcode_16.3.xip", build_synthetic_xip("16.3", b"new"));
        let runtime = import("Runtime.dmg", build_synthetic_dmg("18.2", b"runtime"));
        let tag = "xtool-sdk";
        assert!(reserve_reference_if_blob_exists(&paths, &old.record.sha256, tag).unwrap());
        assert!(!reserve_reference_if_blob_exists(&paths, &old.record.sha256, tag).unwrap());
        add_reference(&paths, &runtime.record.sha256, tag).unwrap();
        fs::remove_file(&new.blob_path).unwrap();
        assert!(reserve_reference_if_blob_exists(&paths, &new.record.sha256, tag).is_err());
        assert!(replace_exclusive_reference(&paths, &new.record.sha256, tag).is_err());
        assert!(remove_artifact(&paths, &old.record.sha256).is_err());

        fs::write(&new.blob_path, build_synthetic_xip("16.3", b"new")).unwrap();
        replace_exclusive_reference(&paths, &new.record.sha256, tag).unwrap();
        remove_artifact(&paths, &old.record.sha256).unwrap();
        assert!(remove_artifact(&paths, &new.record.sha256).is_err());
        assert!(remove_artifact(&paths, &runtime.record.sha256).is_err());
    }

    #[test]
    fn prefix_resolution_reference_guard_and_commit_downloaded_artifact() {
        let (dir, paths) = make_paths();
        let part = dir.path().join("download.part");
        fs::write(&part, build_synthetic_xip("16.6", b"downloaded-xip")).unwrap();

        let outcome = commit_downloaded_artifact(&paths, &part, "Xcode_16.6.xip", 1_024).unwrap();
        assert!(!part.exists());
        let sha = outcome.record.sha256;
        let prefix = sha.get(..10).unwrap();
        assert_eq!(resolve_artifact_hash(&paths, prefix).unwrap(), sha);

        let updated = add_reference(&paths, prefix, "xtool-sdk-16.6").unwrap();
        assert_eq!(updated.references, vec!["xtool-sdk-16.6".to_owned()]);

        let refused = remove_artifact(&paths, prefix).unwrap_err();
        assert!(matches!(refused, CoreError::ArtifactReferenced { .. }));

        remove_reference(&paths, prefix, "xtool-sdk-16.6").unwrap();
        let removed = remove_artifact(&paths, prefix).unwrap();
        assert_eq!(removed.sha256, sha);
        assert_eq!(
            list_artifacts(&paths).unwrap(),
            Vec::<AppleArtifactRecord>::new()
        );
    }

    #[test]
    fn save_index_rejects_bad_schema_and_oversized_entries_without_panicking() {
        let (_dir, paths) = make_paths();
        let bad_schema = AppleArtifactIndex {
            schema: 99,
            artifacts: BTreeMap::new(),
        };
        assert!(matches!(
            save_index(&paths, &bad_schema),
            Err(CoreError::ArtifactInvalid { .. })
        ));

        let mut too_many = AppleArtifactIndex::default();
        for idx in 0..=APPLE_INDEX_ENTRIES_MAX {
            let sha = format!("{idx:064x}");
            too_many.artifacts.insert(
                sha.clone(),
                AppleArtifactRecord {
                    sha256: sha,
                    kind: AppleArtifactKind::XcodeXip,
                    version: None,
                    original_filename: String::from("Xcode.xip"),
                    bytes: 128,
                    imported_at_unix: 1,
                    references: Vec::new(),
                },
            );
        }
        assert!(matches!(
            save_index(&paths, &too_many),
            Err(CoreError::ArtifactInvalid { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_import_copies_target_never_renaming_symlink_and_lock_serializes() {
        let (dir, paths) = make_paths();
        let target = dir.path().join("real-Xcode_16.9.xip");
        let link = dir.path().join("link-Xcode_16.9.xip");
        let bytes = build_synthetic_xip("16.9", b"symlink-target-payload");
        fs::write(&target, &bytes).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let opts = ImportOptions {
            copy: false,
            disk_space_floor_bytes: 1_024,
            ..ImportOptions::default()
        };
        let outcome = import_artifact(&paths, &link, &opts).unwrap();
        assert_eq!(outcome.mode, ImportMode::Copy);
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let blob_meta = fs::symlink_metadata(&outcome.blob_path).unwrap();
        assert!(!blob_meta.file_type().is_symlink());
        assert_eq!(fs::read(&outcome.blob_path).unwrap(), bytes);

        let lock = AppleStoreLock::acquire(&paths).unwrap();
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(lock.path())
            .unwrap();
        assert!(lock_file.try_lock().is_err());
        drop(lock);
        assert!(lock_file.try_lock().is_ok());
    }

    #[test]
    fn disk_space_stats_matches_available_bytes_and_reports_total() {
        let (dir, _paths) = make_paths();
        let probe = dir.path().join("nonexistent-nested/subdir");
        let stats = disk_space_stats_bytes(&probe).unwrap();
        let avail = available_disk_space_bytes(&probe).unwrap();
        assert!(stats.total_bytes > 0);
        assert!(stats.total_bytes >= stats.available_bytes);
        assert!(avail > 0);
        assert!(stats.total_bytes >= avail);
    }
}
