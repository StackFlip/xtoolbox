//! Content-addressed Apple Artifact Store (`DATA/apple/blobs/sha256/<sha256>`
//! and `DATA/apple/index.json`) for `Xcode.xip` and iOS simulator runtime DMGs (ADR-002).
//!
//! Artifacts are never modified, patched, or re-signed. Cross-filesystem imports
//! verify SHA-256 and `sync_all` before removing any source file and require
//! explicit confirmation (or `--yes`).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::atomic::{
    ComponentLock, acquire_lock_file_with_notice, ensure_dir, format_lock_held_error, read_bounded,
    read_lock_holder, remove_file_best_effort, write_atomic,
};
use crate::downloader::{
    format_bytes_human, retry_interrupted, sha256_file_streaming_with_buffer, write_all_bounded,
};
use crate::manifest::{ComponentId, is_valid_sha256_hex};
use crate::paths::ToolboxPaths;
use crate::store::ComponentStore;
use crate::xsim::{discover_ios_runtimes, is_unneeded_runtime_dmg};
use crate::{CoreError, unix_timestamp_secs};

/// Exclusive advisory file lock guarding mutations to `DATA/apple/index.json` and `blobs/`.
#[derive(Debug)]
pub struct AppleStoreLock {
    file: File,
    path: PathBuf,
}

impl Drop for AppleStoreLock {
    fn drop(&mut self) {
        drop(self.file.set_len(0));
        if self.file.unlock().is_err() {}
    }
}

impl AppleStoreLock {
    /// Acquires `STATE/locks/apple-store.lock`, emitting a diagnostic notice on `stderr`
    /// if contended before blocking until released by any peer holder.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] if the lock file cannot be opened or locked.
    pub fn acquire(paths: &ToolboxPaths) -> Result<Self, CoreError> {
        Self::acquire_with_wait(paths, true, None)
    }

    /// Acquires `STATE/locks/apple-store.lock` with explicit blocking behavior and optional
    /// contention writer.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] when `wait == false` and the lock is already held or on OS errors.
    pub fn acquire_with_wait(
        paths: &ToolboxPaths,
        wait: bool,
        stderr: Option<&mut dyn Write>,
    ) -> Result<Self, CoreError> {
        let path = paths.locks_dir().join("apple-store.lock");
        match acquire_lock_file_with_notice(&path, wait, stderr)? {
            Ok(file) => Ok(Self { file, path }),
            Err(holder) => {
                let message = format_lock_held_error(&path, &holder);
                Err(CoreError::Io {
                    operation: "acquire apple store lock",
                    path,
                    message,
                })
            }
        }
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

/// Large 4 MiB streaming I/O buffer for multi-gigabyte Apple Artifact hashing and copy.
pub const APPLE_IMPORT_BUFFER_BYTES: usize = 4 * 1024 * 1024;

const APPLE_IMPORT_PROGRESS_STEP_BYTES: u64 = APPLE_IMPORT_BUFFER_BYTES as u64;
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

/// Lifecycle phase emitted by [`import_artifact_with_progress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportProgressPhase {
    /// Streaming initial SHA-256 verification of the source archive.
    Hashing,
    /// Copying bytes into staging during `--copy` or cross-filesystem `EXDEV` import.
    Copying,
    /// Verifying the staged copy's SHA-256 digest before atomic commit.
    VerifyingStagedBlob,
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
    inspect_artifact_with_progress(path, |_, _| {})
}

/// Validates an XIP or DMG archive header/trailer and streams its SHA-256 digest with
/// throttled `(bytes_hashed, total_bytes)` progress callbacks.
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
pub fn inspect_artifact_with_progress<F>(
    path: &Path,
    mut on_progress: F,
) -> Result<DetectedArtifact, CoreError>
where
    F: FnMut(u64, u64),
{
    let (kind, version_hint, file_len) = inspect_artifact_metadata(path)?;

    on_progress(0, file_len);
    let (sha256, streamed_bytes) = sha256_file_streaming_with_buffer(
        path,
        APPLE_IMPORT_BUFFER_BYTES,
        APPLE_IMPORT_PROGRESS_STEP_BYTES,
        on_progress,
    )?;
    if streamed_bytes != file_len {
        return Err(CoreError::ArtifactInvalid {
            path: path.to_path_buf(),
            message: format!(
                "artifact size changed during hashing (expected {file_len}, hashed {streamed_bytes})"
            ),
        });
    }
    assert!(is_valid_sha256_hex(&sha256));

    Ok(DetectedArtifact {
        kind,
        version_hint,
        sha256,
        bytes: file_len,
    })
}

fn inspect_artifact_metadata(
    path: &Path,
) -> Result<(AppleArtifactKind, Option<String>, u64), CoreError> {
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
    let version_hint = meta_version.or_else(|| extract_version_from_filename(path));
    Ok((kind, version_hint, file_len))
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
    import_artifact_with_progress(paths, source_path, options, confirm_delete, |_, _, _| {})
}

/// Imports an Apple Artifact with an interactive source-deletion hook and phased byte progress
/// callbacks `(phase, bytes_done, total_bytes)`.
///
/// # Errors
///
/// Returns [`CoreError::ArtifactInvalid`], [`CoreError::InsufficientDiskSpace`],
/// [`CoreError::ChecksumMismatch`], [`CoreError::ByteCountMismatch`], [`CoreError::Json`],
/// or [`CoreError::Io`].
pub fn import_artifact_with_progress<C, P>(
    paths: &ToolboxPaths,
    source_path: &Path,
    options: &ImportOptions,
    confirm_delete: C,
    on_progress: P,
) -> Result<ImportOutcome, CoreError>
where
    C: FnMut(&Path) -> bool,
    P: FnMut(ImportProgressPhase, u64, u64),
{
    import_artifact_with_wait_progress(
        paths,
        source_path,
        options,
        true,
        confirm_delete,
        on_progress,
    )
}

/// Imports an Apple Artifact with explicit lock wait policy, interactive deletion confirmation,
/// and phased byte progress callbacks.
///
/// # Errors
///
/// Returns [`CoreError::ArtifactInvalid`], [`CoreError::InsufficientDiskSpace`],
/// [`CoreError::ChecksumMismatch`], [`CoreError::ByteCountMismatch`], [`CoreError::Json`],
/// or [`CoreError::Io`].
pub fn import_artifact_with_wait_progress<C, P>(
    paths: &ToolboxPaths,
    source_path: &Path,
    options: &ImportOptions,
    wait: bool,
    confirm_delete: C,
    mut on_progress: P,
) -> Result<ImportOutcome, CoreError>
where
    C: FnMut(&Path) -> bool,
    P: FnMut(ImportProgressPhase, u64, u64),
{
    let _lock = AppleStoreLock::acquire_with_wait(paths, wait, None)?;
    let blobs_dir = paths.apple_blobs_dir();
    ensure_dir(&blobs_dir)?;
    remove_abandoned_parts(&blobs_dir);
    let (source_id, is_symlink) = capture_source_identity(source_path)?;
    let (kind, version_hint, file_len) = inspect_artifact_metadata(source_path)?;
    if file_len != source_id.bytes {
        return Err(CoreError::ByteCountMismatch {
            expected: source_id.bytes,
            actual: file_len,
        });
    }
    let filename = original_filename_for(source_path);
    let mut index = load_index(paths)?;

    let attempt_same_fs_move = !options.copy
        && !is_symlink
        && !options.force_cross_fs
        && is_same_filesystem(source_id, &blobs_dir);
    let has_dedup_candidate = index
        .artifacts
        .values()
        .any(|rec| rec.bytes == source_id.bytes && rec.kind == kind);

    if attempt_same_fs_move || has_dedup_candidate {
        return import_prehashed_artifact(
            paths,
            source_path,
            &blobs_dir,
            &mut index,
            PrehashSpec {
                kind,
                version_hint,
                filename,
                source_id,
                is_symlink,
                options,
            },
            confirm_delete,
            &mut on_progress,
        );
    }

    import_single_pass_copy(
        paths,
        source_path,
        &blobs_dir,
        &mut index,
        SinglePassSpec {
            kind,
            version_hint,
            filename,
            source_id,
            is_symlink,
            options,
        },
        confirm_delete,
        &mut on_progress,
    )
}

/// Removes copies that a killed import left behind. Only the holder of the store lock writes
/// `.part` files here, so every one found under the lock is abandoned.
fn remove_abandoned_parts(blobs_dir: &Path) {
    let Ok(entries) = fs::read_dir(blobs_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let bytes = name.as_encoded_bytes();
        if bytes.starts_with(b".") && bytes.ends_with(b".part") {
            remove_file_best_effort(&entry.path());
        }
    }
}

struct PrehashSpec<'a> {
    kind: AppleArtifactKind,
    version_hint: Option<String>,
    filename: String,
    source_id: SourceIdentity,
    is_symlink: bool,
    options: &'a ImportOptions,
}

type SinglePassSpec<'a> = PrehashSpec<'a>;

fn import_prehashed_artifact<C>(
    paths: &ToolboxPaths,
    source_path: &Path,
    blobs_dir: &Path,
    index: &mut AppleArtifactIndex,
    spec: PrehashSpec<'_>,
    confirm_delete: C,
    on_progress: &mut dyn FnMut(ImportProgressPhase, u64, u64),
) -> Result<ImportOutcome, CoreError>
where
    C: FnMut(&Path) -> bool,
{
    on_progress(ImportProgressPhase::Hashing, 0, spec.source_id.bytes);
    let (sha256, streamed_bytes) = sha256_file_streaming_with_buffer(
        source_path,
        APPLE_IMPORT_BUFFER_BYTES,
        APPLE_IMPORT_PROGRESS_STEP_BYTES,
        |done, total| on_progress(ImportProgressPhase::Hashing, done, total),
    )?;
    if streamed_bytes != spec.source_id.bytes {
        return Err(CoreError::ByteCountMismatch {
            expected: spec.source_id.bytes,
            actual: streamed_bytes,
        });
    }
    assert!(is_valid_sha256_hex(&sha256));
    let detected = DetectedArtifact {
        kind: spec.kind,
        version_hint: spec.version_hint,
        sha256,
        bytes: spec.source_id.bytes,
    };

    let blob_path = blob_path_for(paths, &detected.sha256);
    if let Some(outcome) =
        try_deduplicate_blob(paths, index, &blob_path, &detected, &spec.filename)?
    {
        return Ok(outcome);
    }

    ensure_index_capacity_for(paths, index, &detected, &spec.filename)?;
    let placement = place_blob_for_import(
        source_path,
        &blob_path,
        blobs_dir,
        &detected,
        PlacementSpec {
            source_id: spec.source_id,
            is_symlink: spec.is_symlink,
            options: spec.options,
        },
        on_progress,
    )?;

    commit_imported_record(
        paths,
        source_path,
        &blob_path,
        index,
        &detected,
        &spec.filename,
        spec.source_id,
        placement,
        spec.options,
        confirm_delete,
    )
}

fn import_single_pass_copy<C>(
    paths: &ToolboxPaths,
    source_path: &Path,
    blobs_dir: &Path,
    index: &mut AppleArtifactIndex,
    spec: SinglePassSpec<'_>,
    confirm_delete: C,
    on_progress: &mut dyn FnMut(ImportProgressPhase, u64, u64),
) -> Result<ImportOutcome, CoreError>
where
    C: FnMut(&Path) -> bool,
{
    ensure_index_slot_available(paths, index)?;
    ensure_disk_space(
        blobs_dir,
        spec.source_id.bytes,
        spec.options.disk_space_floor_bytes,
    )?;
    let nonce = PART_NONCE.fetch_add(1, Ordering::Relaxed);
    let part_path = blobs_dir.join(format!(".importing.{}.{nonce}.part", std::process::id()));
    let sha256 = match copy_and_hash_stream(
        source_path,
        &part_path,
        spec.source_id.bytes,
        Some(spec.source_id),
        on_progress,
    ) {
        Ok(hash) => hash,
        Err(err) => {
            remove_file_best_effort(&part_path);
            return Err(err);
        }
    };
    let detected = DetectedArtifact {
        kind: spec.kind,
        version_hint: spec.version_hint,
        sha256,
        bytes: spec.source_id.bytes,
    };
    finalize_single_pass_blob(
        paths,
        source_path,
        &part_path,
        blobs_dir,
        index,
        &detected,
        &spec.filename,
        spec.source_id,
        spec.is_symlink,
        spec.options,
        confirm_delete,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "commits a single-pass staged part file into the blob store and index"
)]
fn finalize_single_pass_blob<C>(
    paths: &ToolboxPaths,
    source_path: &Path,
    part_path: &Path,
    blobs_dir: &Path,
    index: &mut AppleArtifactIndex,
    detected: &DetectedArtifact,
    filename: &str,
    source_id: SourceIdentity,
    is_symlink: bool,
    options: &ImportOptions,
    confirm_delete: C,
) -> Result<ImportOutcome, CoreError>
where
    C: FnMut(&Path) -> bool,
{
    if let Err(err) = ensure_index_capacity_for(paths, index, detected, filename) {
        remove_file_best_effort(part_path);
        return Err(err);
    }
    let blob_path = blob_path_for(paths, &detected.sha256);
    match try_deduplicate_blob(paths, index, &blob_path, detected, filename) {
        Ok(Some(outcome)) => {
            remove_file_best_effort(part_path);
            return Ok(outcome);
        }
        Ok(None) => {}
        Err(err) => {
            remove_file_best_effort(part_path);
            return Err(err);
        }
    }
    if let Err(err) = fs::rename(part_path, &blob_path) {
        remove_file_best_effort(part_path);
        return Err(CoreError::io(
            "commit apple artifact blob",
            &blob_path,
            &err,
        ));
    }
    sync_dir_best_effort(blobs_dir);
    let placement = if options.copy || is_symlink {
        PlacementResult {
            mode: ImportMode::Copy,
            cross_fs_copied: false,
            source_linked: false,
        }
    } else {
        PlacementResult {
            mode: ImportMode::CrossFsCopy,
            cross_fs_copied: true,
            source_linked: false,
        }
    };
    commit_imported_record(
        paths,
        source_path,
        &blob_path,
        index,
        detected,
        filename,
        source_id,
        placement,
        options,
        confirm_delete,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "commits index record and runs cross-FS source deletion confirmation after placement"
)]
fn commit_imported_record<C>(
    paths: &ToolboxPaths,
    source_path: &Path,
    blob_path: &Path,
    index: &mut AppleArtifactIndex,
    detected: &DetectedArtifact,
    filename: &str,
    source_id: SourceIdentity,
    placement: PlacementResult,
    options: &ImportOptions,
    confirm_delete: C,
) -> Result<ImportOutcome, CoreError>
where
    C: FnMut(&Path) -> bool,
{
    let record = match upsert_index_record(paths, index, detected, filename) {
        Ok(rec) => rec,
        Err(err) => {
            if placement.mode != ImportMode::SameFsMove || placement.source_linked {
                remove_file_best_effort(blob_path);
            }
            return Err(err);
        }
    };
    if placement.source_linked {
        remove_confirmed_source(source_path, source_id)?;
    }
    let (source_deleted, source_deletion_pending) = finalize_cross_fs_source(
        source_path,
        source_id,
        placement.cross_fs_copied,
        options,
        confirm_delete,
    )?;

    Ok(ImportOutcome {
        record,
        blob_path: blob_path.to_path_buf(),
        mode: placement.mode,
        deduplicated: false,
        source_deleted,
        source_deletion_pending,
    })
}

fn ensure_index_slot_available(
    paths: &ToolboxPaths,
    index: &AppleArtifactIndex,
) -> Result<(), CoreError> {
    if index.artifacts.len() >= APPLE_INDEX_ENTRIES_MAX {
        return Err(CoreError::ArtifactInvalid {
            path: paths.apple_index_path(),
            message: format!("apple index exceeds {APPLE_INDEX_ENTRIES_MAX}-entry cap"),
        });
    }
    Ok(())
}

#[cfg(unix)]
fn is_same_filesystem(source_id: SourceIdentity, target_dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    fs::metadata(target_dir).is_ok_and(|meta| meta.dev() == source_id.dev)
}

#[cfg(not(unix))]
fn is_same_filesystem(_source_id: SourceIdentity, _target_dir: &Path) -> bool {
    true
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

#[derive(Clone, Copy)]
struct PlacementResult {
    mode: ImportMode,
    cross_fs_copied: bool,
    /// The source is a second name of the blob until the index is saved.
    source_linked: bool,
}

#[derive(Clone, Copy)]
struct PlacementSpec<'a> {
    source_id: SourceIdentity,
    is_symlink: bool,
    options: &'a ImportOptions,
}

fn place_blob_for_import(
    source_path: &Path,
    blob_path: &Path,
    blobs_dir: &Path,
    detected: &DetectedArtifact,
    spec: PlacementSpec<'_>,
    on_progress: &mut dyn FnMut(ImportProgressPhase, u64, u64),
) -> Result<PlacementResult, CoreError> {
    let source_id = spec.source_id;
    let is_symlink = spec.is_symlink;
    let options = spec.options;
    if options.copy || is_symlink {
        ensure_disk_space(blobs_dir, detected.bytes, options.disk_space_floor_bytes)?;
        stream_copy_verify_and_commit(
            source_path,
            blob_path,
            blobs_dir,
            detected,
            Some(source_id),
            on_progress,
        )?;
        return Ok(PlacementResult {
            mode: ImportMode::Copy,
            cross_fs_copied: false,
            source_linked: false,
        });
    }
    if !options.force_cross_fs {
        ensure_disk_space(blobs_dir, 0, options.disk_space_floor_bytes)?;
        // With a second name instead of a rename, an import that is killed before the index
        // is saved leaves the user's file in place. Not every filesystem has hard links.
        let linked = fs::hard_link(source_path, blob_path).is_ok();
        let placed = if linked {
            Ok(())
        } else {
            fs::rename(source_path, blob_path)
        };
        match placed {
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
                    source_linked: linked,
                });
            }
            Err(err) if is_exdev_error(&err) => {}
            Err(err) => {
                return Err(CoreError::io("move apple artifact", blob_path, &err));
            }
        }
    }
    ensure_disk_space(blobs_dir, detected.bytes, options.disk_space_floor_bytes)?;
    stream_copy_verify_and_commit(
        source_path,
        blob_path,
        blobs_dir,
        detected,
        Some(source_id),
        on_progress,
    )?;
    Ok(PlacementResult {
        mode: ImportMode::CrossFsCopy,
        cross_fs_copied: true,
        source_linked: false,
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
    let existing_ok = match sha256_file_streaming_with_buffer(
        blob_path,
        APPLE_IMPORT_BUFFER_BYTES,
        APPLE_IMPORT_PROGRESS_STEP_BYTES,
        |_, _| {},
    ) {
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
    on_progress: &mut dyn FnMut(ImportProgressPhase, u64, u64),
) -> Result<(), CoreError> {
    let nonce = PART_NONCE.fetch_add(1, Ordering::Relaxed);
    let part_path = blobs_dir.join(format!(
        ".{}.{}.{nonce}.part",
        detected.sha256,
        std::process::id()
    ));
    let copied_sha = match copy_and_hash_stream(
        source_path,
        &part_path,
        detected.bytes,
        expected_source,
        on_progress,
    ) {
        Ok(sha) => sha,
        Err(err) => {
            remove_file_best_effort(&part_path);
            return Err(err);
        }
    };
    if copied_sha != detected.sha256 {
        remove_file_best_effort(&part_path);
        return Err(CoreError::ChecksumMismatch {
            expected: detected.sha256.clone(),
            actual: copied_sha,
        });
    }
    if let Err(err) = fs::rename(&part_path, blob_path) {
        remove_file_best_effort(&part_path);
        return Err(CoreError::io("commit apple artifact blob", blob_path, &err));
    }
    sync_dir_best_effort(blobs_dir);
    Ok(())
}

fn copy_and_hash_stream(
    source_path: &Path,
    part_path: &Path,
    expected_bytes: u64,
    expected_source: Option<SourceIdentity>,
    on_progress: &mut dyn FnMut(ImportProgressPhase, u64, u64),
) -> Result<String, CoreError> {
    let mut reader = File::open(source_path)
        .map_err(|err| CoreError::io("open artifact for copy", source_path, &err))?;
    if let Some(expected_id) = expected_source {
        verify_open_source_identity(&reader, source_path, expected_id, "before copy")?;
    }
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(part_path)
        .map_err(|err| CoreError::io("create staging blob", part_path, &err))?;

    let (copied_sha, total_bytes) = stream_copy_loop(
        &mut reader,
        &mut writer,
        source_path,
        part_path,
        expected_bytes,
        on_progress,
    )?;
    finalize_staged_copy(
        &reader,
        &mut writer,
        source_path,
        part_path,
        expected_bytes,
        total_bytes,
        expected_source,
    )?;
    assert!(is_valid_sha256_hex(&copied_sha));
    Ok(copied_sha)
}

fn verify_open_source_identity(
    reader: &File,
    source_path: &Path,
    expected_id: SourceIdentity,
    stage_note: &str,
) -> Result<(), CoreError> {
    let meta = reader
        .metadata()
        .map_err(|err| CoreError::io("stat open artifact", source_path, &err))?;
    if metadata_to_identity(source_path, &meta)? != expected_id {
        return Err(CoreError::ArtifactInvalid {
            path: source_path.to_path_buf(),
            message: format!("source artifact mutated or replaced {stage_note}"),
        });
    }
    Ok(())
}

fn stream_copy_loop(
    reader: &mut File,
    writer: &mut File,
    source_path: &Path,
    part_path: &Path,
    expected_bytes: u64,
    on_progress: &mut dyn FnMut(ImportProgressPhase, u64, u64),
) -> Result<(String, u64), CoreError> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; APPLE_IMPORT_BUFFER_BYTES];
    let mut total_bytes: u64 = 0;
    let mut last_reported: u64 = 0;
    on_progress(ImportProgressPhase::Copying, 0, expected_bytes);

    loop {
        let read_count = retry_interrupted(|| reader.read(&mut buffer))
            .map_err(|err| CoreError::io("read artifact chunk", source_path, &err))?;
        if read_count == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(read_count as u64);
        if total_bytes > expected_bytes {
            return Err(CoreError::ByteCountMismatch {
                expected: expected_bytes,
                actual: total_bytes,
            });
        }
        let slice = buffer.get(..read_count).unwrap_or(&[]);
        hasher.update(slice);
        write_all_bounded(writer, slice)
            .map_err(|err| CoreError::io("write staging blob", part_path, &err))?;
        if total_bytes.saturating_sub(last_reported) >= APPLE_IMPORT_PROGRESS_STEP_BYTES {
            last_reported = total_bytes;
            on_progress(ImportProgressPhase::Copying, total_bytes, expected_bytes);
        }
    }
    if total_bytes > 0 && last_reported != total_bytes {
        on_progress(ImportProgressPhase::Copying, total_bytes, expected_bytes);
    }
    Ok((encode_lower_hex(&hasher.finalize()), total_bytes))
}

fn finalize_staged_copy(
    reader: &File,
    writer: &mut File,
    source_path: &Path,
    part_path: &Path,
    expected_bytes: u64,
    total_bytes: u64,
    expected_source: Option<SourceIdentity>,
) -> Result<(), CoreError> {
    writer
        .flush()
        .map_err(|err| CoreError::io("flush staging blob", part_path, &err))?;
    writer
        .sync_all()
        .map_err(|err| CoreError::io("sync staging blob", part_path, &err))?;
    if total_bytes != expected_bytes {
        return Err(CoreError::ByteCountMismatch {
            expected: expected_bytes,
            actual: total_bytes,
        });
    }
    let staged_len = writer
        .metadata()
        .map_err(|err| CoreError::io("stat staging blob", part_path, &err))?
        .len();
    if staged_len != expected_bytes {
        return Err(CoreError::ByteCountMismatch {
            expected: expected_bytes,
            actual: staged_len,
        });
    }
    if let Some(expected_id) = expected_source {
        verify_open_source_identity(reader, source_path, expected_id, "during copy")?;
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
    if original_filename.to_ascii_lowercase().ends_with(".dmg")
        && detected.kind != AppleArtifactKind::SimulatorRuntimeDmg
    {
        return Err(CoreError::ArtifactInvalid {
            path: staged_part_path.to_path_buf(),
            message: String::from("expected a simulator runtime DMG"),
        });
    }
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
            stream_copy_verify_and_commit(
                staged_part_path,
                blob_path,
                blobs_dir,
                detected,
                None,
                &mut |_, _, _| {},
            )?;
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

const PENDING_REFS_SCAN_MAX: usize = 256;
const PENDING_META_BYTES_MAX: u64 = 1024;

/// Active OS-flock-backed lease for an in-flight Apple SDK reference (e.g. `xtool-sdk`).
///
/// Unlike committed entries in `DATA/apple/index.json`, a pending lease is automatically
/// invalidated if the owning process exits or is killed with Ctrl-C (`SIGINT`), and stale
/// markers are reconciled safely under [`AppleStoreLock`] without disturbing confirmed SDKs.
#[derive(Debug)]
pub struct PendingReferenceLease {
    file: File,
    path: PathBuf,
    sha256: String,
    tag: String,
}

impl Drop for PendingReferenceLease {
    fn drop(&mut self) {
        drop(fs::remove_file(&self.path));
        drop(self.file.set_len(0));
        if self.file.unlock().is_err() {}
    }
}

impl PendingReferenceLease {
    /// Returns the leased artifact SHA-256 hex digest.
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Returns the pending reference tag (for example `"xtool-sdk"`).
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Returns the underlying pending lease lock file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn pending_refs_dir(paths: &ToolboxPaths) -> PathBuf {
    paths.locks_dir().join("apple-pending")
}

fn validate_pending_tag(paths: &ToolboxPaths, tag: &str) -> Result<String, CoreError> {
    let clean = tag.trim();
    if clean.is_empty()
        || clean.len() > 64
        || !clean
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(CoreError::ArtifactInvalid {
            path: paths.apple_index_path(),
            message: String::from("pending artifact reference tag contains invalid characters"),
        });
    }
    Ok(clean.to_owned())
}

fn pending_ref_path(paths: &ToolboxPaths, sha256: &str, tag: &str) -> Result<PathBuf, CoreError> {
    let lower = sha256.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&lower) {
        return Err(CoreError::ArtifactNotFound {
            query: sha256.to_owned(),
        });
    }
    let clean_tag = validate_pending_tag(paths, tag)?;
    Ok(pending_refs_dir(paths).join(format!("{lower}-{clean_tag}.lock")))
}

fn parse_pending_filename(name: &str) -> Option<(String, String)> {
    let stem = name.strip_suffix(".lock")?;
    let (sha, tag) = stem.split_once('-')?;
    if !is_valid_sha256_hex(sha) || tag.is_empty() {
        return None;
    }
    Some((sha.to_ascii_lowercase(), tag.to_owned()))
}

fn read_pending_meta_file(path: &Path) -> Option<(String, String)> {
    use std::io::Read as _;

    let file = File::open(path).ok()?;
    let mut raw = Vec::new();
    file.take(PENDING_META_BYTES_MAX)
        .read_to_end(&mut raw)
        .ok()?;
    let text = String::from_utf8_lossy(&raw);
    let mut sha = None;
    let mut tag = None;
    for line in text.lines() {
        if let Some(val) = line.strip_prefix("sha256=") {
            sha = Some(val.trim().to_ascii_lowercase());
        } else if let Some(val) = line.strip_prefix("tag=") {
            tag = Some(val.trim().to_owned());
        }
    }
    match (sha, tag) {
        (Some(s), Some(t)) if is_valid_sha256_hex(&s) && !t.is_empty() => Some((s, t)),
        _ => None,
    }
}

fn reconcile_and_collect_pending_locked(
    paths: &ToolboxPaths,
) -> Result<(BTreeMap<String, Vec<String>>, usize), CoreError> {
    use std::fs::TryLockError;

    let mut active: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cleaned = 0usize;
    let dir = pending_refs_dir(paths);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((active, 0)),
        Err(err) => return Err(CoreError::io("scan pending apple references", &dir, &err)),
    };
    for entry in entries.take(PENDING_REFS_SCAN_MAX).flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let parsed = parse_pending_filename(&name).or_else(|| read_pending_meta_file(&path));
        let Ok(file) = OpenOptions::new()
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
        else {
            continue;
        };
        match file.try_lock() {
            Err(TryLockError::WouldBlock) => {
                if let Some((sha, tag)) = parsed {
                    active
                        .entry(sha)
                        .or_default()
                        .push(format!("pending:{tag}"));
                }
            }
            Ok(()) => {
                drop(file.set_len(0));
                if fs::remove_file(&path).is_ok() {
                    cleaned = cleaned.saturating_add(1);
                }
                drop(file.unlock());
            }
            Err(_) => {}
        }
    }
    Ok((active, cleaned))
}

/// Acquires an OS-flock-backed pending reference lease for `sha256` without writing an
/// unrevocable entry into `DATA/apple/index.json`.
///
/// # Errors
///
/// Returns an error if the store lock cannot be acquired, the blob/record is missing, or
/// another active process already holds the same pending reference lease.
pub fn acquire_pending_reference(
    paths: &ToolboxPaths,
    sha256: &str,
    tag: &str,
) -> Result<PendingReferenceLease, CoreError> {
    let _store_lock = AppleStoreLock::acquire(paths)?;
    let _ = reconcile_and_collect_pending_locked(paths)?;
    let mut index = load_index(paths)?;
    let clean_sha = sha256.trim().to_ascii_lowercase();
    let _record = reference_record_with_blob(paths, &mut index, &clean_sha)?;
    let clean_tag = validate_pending_tag(paths, tag)?;
    let path = pending_ref_path(paths, &clean_sha, &clean_tag)?;
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|err| CoreError::io("open pending reference lease", &path, &err))?;
    match file.try_lock() {
        Ok(()) => {
            use std::io::Seek as _;
            let payload = format!(
                "pid={}\nsha256={clean_sha}\ntag={clean_tag}\n",
                std::process::id()
            );
            drop(file.seek(SeekFrom::Start(0)));
            drop(file.set_len(0));
            drop(file.write_all(payload.as_bytes()));
            drop(file.flush());
            Ok(PendingReferenceLease {
                file,
                path,
                sha256: clean_sha,
                tag: clean_tag,
            })
        }
        Err(fs::TryLockError::WouldBlock) => Err(CoreError::ArtifactReferenced {
            sha256: clean_sha,
            references: vec![format!("pending:{clean_tag}")],
        }),
        Err(fs::TryLockError::Error(err)) => {
            Err(CoreError::io("lock pending reference lease", &path, &err))
        }
    }
}

/// Reconciles abandoned pending SDK reference leases under [`AppleStoreLock`], returning how
/// many stale leases were cleared without removing any confirmed active references.
///
/// # Errors
///
/// Returns [`CoreError::Io`] on lock or directory read failures.
pub fn reconcile_pending_references(paths: &ToolboxPaths) -> Result<usize, CoreError> {
    let _lock = AppleStoreLock::acquire(paths)?;
    let (_, cleaned) = reconcile_and_collect_pending_locked(paths)?;
    Ok(cleaned)
}

/// Lists active live pending references keyed by artifact SHA-256 hex digest.
///
/// # Errors
///
/// Returns [`CoreError::Io`] on lock or directory read failures.
pub fn active_pending_references(
    paths: &ToolboxPaths,
) -> Result<BTreeMap<String, Vec<String>>, CoreError> {
    let _lock = AppleStoreLock::acquire(paths)?;
    let (active, _) = reconcile_and_collect_pending_locked(paths)?;
    Ok(active)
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
    remove_artifact_with_wait(paths, hash_or_prefix, true)
}

/// Removes an unreferenced Apple Artifact blob with explicit store-lock blocking behavior.
///
/// # Errors
///
/// Refuses deletion with [`CoreError::ArtifactReferenced`] if any committed or live pending
/// reference exists, or returns lock/lookup/IO errors. The reference of a simulator runtime does
/// not protect its DMG any more once that runtime is fully prepared.
pub fn remove_artifact_with_wait(
    paths: &ToolboxPaths,
    hash_or_prefix: &str,
    wait: bool,
) -> Result<AppleArtifactRecord, CoreError> {
    let _lock = AppleStoreLock::acquire_with_wait(paths, wait, None)?;
    let (active_pending, _) = reconcile_and_collect_pending_locked(paths)?;
    let full_hash = resolve_artifact_hash(paths, hash_or_prefix)?;
    let mut index = load_index(paths)?;
    let Some(record) = index.artifacts.get(&full_hash).cloned() else {
        return Err(CoreError::ArtifactNotFound {
            query: hash_or_prefix.to_owned(),
        });
    };
    if !record.references.is_empty()
        && !is_unneeded_runtime_dmg(&record, &discover_ios_runtimes(paths)?)
    {
        return Err(CoreError::ArtifactReferenced {
            sha256: full_hash,
            references: record.references,
        });
    }
    if let Some(pending) = active_pending.get(&full_hash) {
        return Err(CoreError::ArtifactReferenced {
            sha256: full_hash,
            references: pending.clone(),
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

const FS_WALK_MAX_ENTRIES: usize = 65_536;
const MANAGED_COMPONENTS: [ComponentId; 5] = [
    ComponentId::Xtoolbox,
    ComponentId::Xtool,
    ComponentId::Swift,
    ComponentId::Xsim,
    ComponentId::Xdev,
];

/// Controls whether partial pruning or garbage collection previews changes or modifies disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupMode {
    /// Scan and report eligible cleanups without creating or deleting any files.
    DryRun,
    /// Execute eligible deletions on disk while respecting advisory locks.
    Apply,
}

/// Disk usage details for a single managed component under `DATA/tools` or `DATA/versions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentDiskUsage {
    /// Component identifier (`xtoolbox`, `xtool`, `swift`, `xsim`, `xdev`).
    pub component: ComponentId,
    /// Total non-symlink bytes stored for this component.
    pub bytes: u64,
    /// Human-readable size formatted with [`format_bytes_human`].
    pub human: String,
    /// Active installed version pointer, if set.
    pub active_version: Option<String>,
    /// Count of committed version directories on disk.
    pub version_count: usize,
}

/// Disk usage summary for `DATA/apple` content-addressed archives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleStoreDiskUsage {
    /// Total bytes occupied under `DATA/apple`.
    pub total_bytes: u64,
    /// Human-readable total size under `DATA/apple`.
    pub total_human: String,
    /// Cumulative bytes of referenced archives (`references` non-empty).
    pub referenced_bytes: u64,
    /// Human-readable size of referenced archives.
    pub referenced_human: String,
    /// Count of referenced archives.
    pub referenced_count: usize,
    /// Cumulative bytes of unreferenced archives (`references` empty).
    pub unreferenced_bytes: u64,
    /// Human-readable size of unreferenced archives.
    pub unreferenced_human: String,
    /// Count of unreferenced archives.
    pub unreferenced_count: usize,
}

/// Disk usage summary for `CACHE/downloads` staged and partial transfers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadsDiskUsage {
    /// Total bytes under `CACHE/downloads`.
    pub total_bytes: u64,
    /// Human-readable size under `CACHE/downloads`.
    pub total_human: String,
    /// Bytes attributed to interrupted/partial transfers (`.part`, `.chunks.json`, staging dirs).
    pub partial_bytes: u64,
    /// Human-readable size of interrupted/partial transfers.
    pub partial_human: String,
    /// Count of partial staging items found under `CACHE/downloads`.
    pub partial_count: usize,
}

/// Disk usage summary for `xsim` runtimes (`DATA/runtimes`) and state (`STATE/xsim`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XsimDiskUsage {
    /// Bytes used by prepared runtimes in `DATA/runtimes`.
    pub runtimes_bytes: u64,
    /// Human-readable size of `DATA/runtimes`.
    pub runtimes_human: String,
    /// Bytes used by `xsim` runtime state under `STATE/xsim`.
    pub state_bytes: u64,
    /// Human-readable size of `STATE/xsim`.
    pub state_human: String,
    /// Combined `runtimes_bytes + state_bytes`.
    pub total_bytes: u64,
    /// Human-readable combined `xsim` usage.
    pub total_human: String,
    /// Count of valid prepared iOS simulator runtimes discovered.
    pub prepared_runtime_count: usize,
}

/// Full read-only disk usage breakdown across `XTOOLBOX_HOME`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskUsageReport {
    /// Content-addressed Apple Artifact Store usage (`DATA/apple`).
    pub apple_store: AppleStoreDiskUsage,
    /// Sum of managed component sizes (`DATA/tools`, `DATA/versions`, `DATA/bin`).
    pub components_total_bytes: u64,
    /// Human-readable total size of managed components.
    pub components_total_human: String,
    /// Per-component storage breakdown.
    pub components: Vec<ComponentDiskUsage>,
    /// Resumable download staging usage (`CACHE/downloads`).
    pub downloads: DownloadsDiskUsage,
    /// Simulator runtimes and `xsim` state usage.
    pub xsim: XsimDiskUsage,
    /// Remaining logs and manifest caches (`STATE/logs`, `CACHE` outside downloads).
    pub logs_and_caches_bytes: u64,
    /// Human-readable size of remaining logs and caches.
    pub logs_and_caches_human: String,
    /// Sum of tracked `xtoolbox` storage categories in bytes.
    pub total_used_bytes: u64,
    /// Human-readable total `xtoolbox` disk consumption.
    pub total_used_human: String,
    /// Filesystem free bytes available at `DATA` (or nearest existing ancestor).
    pub fs_available_bytes: u64,
    /// Human-readable free space on the backing filesystem.
    pub fs_available_human: String,
    /// Total capacity of the backing filesystem in bytes.
    pub fs_total_bytes: u64,
    /// Human-readable capacity of the backing filesystem.
    pub fs_total_human: String,
}

/// Single file or staging directory matched for cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrunedEntry {
    /// Filesystem path of the cleaned or previewed item.
    pub path: PathBuf,
    /// Category label (`partial_download`, `component_staging`, `apple_temp`, `cache_temp`).
    pub category: String,
    /// Bytes on disk attributed to this item.
    pub bytes: u64,
    /// Human-readable byte size.
    pub human: String,
    /// Human explanation for why cleanup targeted this entry.
    pub reason: String,
}

/// Result of `xtoolbox apple prune --partials` (`--dry-run` or applied).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrunePartialsReport {
    /// `true` when run in preview mode without deleting files.
    pub dry_run: bool,
    /// Count of partial staging directories/files deleted (or eligible under dry-run).
    pub removed_count: usize,
    /// Total reclaimed (or reclaimable) bytes.
    pub reclaimed_bytes: u64,
    /// Human-readable reclaimed (or reclaimable) bytes.
    pub reclaimed_human: String,
    /// Count of active transfers skipped because another process held a download lock.
    pub skipped_active_count: usize,
    /// Detailed entries targeted by this run.
    pub entries: Vec<PrunedEntry>,
}

/// Result of `xtoolbox gc` (`--dry-run` or applied).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GarbageCollectReport {
    /// `true` when run in preview mode without deleting files.
    pub dry_run: bool,
    /// Total count of cleaned (or eligible under dry-run) artifacts/caches/partials.
    pub removed_count: usize,
    /// Total reclaimed (or reclaimable) bytes.
    pub reclaimed_bytes: u64,
    /// Human-readable reclaimed (or reclaimable) bytes.
    pub reclaimed_human: String,
    /// Count of stale unlocked pending SDK leases reconciled.
    pub reconciled_pending_refs: usize,
    /// Count of active operations skipped because an exclusive advisory lock was held.
    pub skipped_active_count: usize,
    /// Count of indexed unreferenced Apple Store archives preserved on disk.
    pub unreferenced_apple_count: usize,
    /// Cumulative bytes of preserved unreferenced Apple Store archives.
    pub unreferenced_apple_bytes: u64,
    /// Human-readable size of preserved unreferenced Apple Store archives.
    pub unreferenced_apple_human: String,
    /// Detailed cleanup entries targeted by this run.
    pub entries: Vec<PrunedEntry>,
}

/// Computes a bounded read-only [`DiskUsageReport`] across `paths`.
///
/// # Errors
///
/// Returns [`CoreError`] if an existing store index is corrupt or `statvfs` fails on the backing filesystem.
pub fn disk_usage_report(paths: &ToolboxPaths) -> Result<DiskUsageReport, CoreError> {
    let apple_store = measure_apple_store_usage(paths)?;
    let (components, components_total_bytes) = measure_components_usage(paths);
    let downloads = measure_downloads_usage(paths);
    let xsim = measure_xsim_usage(paths);
    let logs_bytes = dir_size_no_symlinks(&paths.logs_dir());
    let cache_total = dir_size_no_symlinks(paths.cache_dir());
    let cache_other = if paths.apple_downloads_dir().starts_with(paths.cache_dir()) {
        cache_total.saturating_sub(downloads.total_bytes)
    } else {
        cache_total
    };
    let logs_and_caches_bytes = logs_bytes.saturating_add(cache_other);
    let total_used_bytes = apple_store
        .total_bytes
        .saturating_add(components_total_bytes)
        .saturating_add(downloads.total_bytes)
        .saturating_add(xsim.total_bytes)
        .saturating_add(logs_and_caches_bytes);
    let fs_stats = disk_space_stats_bytes(&paths.apple_store_dir())?;
    Ok(DiskUsageReport {
        apple_store,
        components_total_bytes,
        components_total_human: format_bytes_human(components_total_bytes),
        components,
        downloads,
        xsim,
        logs_and_caches_bytes,
        logs_and_caches_human: format_bytes_human(logs_and_caches_bytes),
        total_used_bytes,
        total_used_human: format_bytes_human(total_used_bytes),
        fs_available_bytes: fs_stats.available_bytes,
        fs_available_human: format_bytes_human(fs_stats.available_bytes),
        fs_total_bytes: fs_stats.total_bytes,
        fs_total_human: format_bytes_human(fs_stats.total_bytes),
    })
}

/// Safely scans or removes uncontended partial transfers under `CACHE/downloads`.
///
/// Active transfers holding `STATE/locks/catalog/<fp>` or `<dir>/download.lock` are skipped.
///
/// # Errors
///
/// Returns [`CoreError::Io`] on unexpected filesystem deletion errors.
pub fn prune_apple_partials(
    paths: &ToolboxPaths,
    mode: CleanupMode,
) -> Result<PrunePartialsReport, CoreError> {
    let mut entries = Vec::new();
    let mut skipped_active_count = 0usize;
    let mut reclaimed_bytes = 0u64;
    collect_and_prune_downloads(
        paths,
        mode,
        &mut entries,
        &mut reclaimed_bytes,
        &mut skipped_active_count,
    )?;
    Ok(PrunePartialsReport {
        dry_run: mode == CleanupMode::DryRun,
        removed_count: entries.len(),
        reclaimed_bytes,
        reclaimed_human: format_bytes_human(reclaimed_bytes),
        skipped_active_count,
        entries,
    })
}

/// Safely reconciles abandoned pending refs and removes uncontended `.part` transfers and stale
/// staging/cache artifacts without deleting active versions, pins, or indexed Apple archives.
///
/// # Errors
///
/// Returns [`CoreError`] when `--no-wait` encounters a held store lock (`wait == false`), an index
/// is unreadable, or a filesystem deletion fails.
pub fn run_garbage_collect(
    paths: &ToolboxPaths,
    mode: CleanupMode,
    wait: bool,
    stderr: Option<&mut dyn Write>,
) -> Result<GarbageCollectReport, CoreError> {
    let apple_usage = measure_apple_store_usage(paths)?;
    let _store_guard = acquire_optional_store_guard(paths, mode, wait, stderr)?;
    let mut entries = Vec::new();
    let mut reclaimed_bytes = 0u64;
    let mut skipped_active_count = 0usize;

    let reconciled_pending_refs = reconcile_pending_for_gc(paths, mode)?;
    collect_and_prune_downloads(
        paths,
        mode,
        &mut entries,
        &mut reclaimed_bytes,
        &mut skipped_active_count,
    )?;
    collect_and_prune_apple_temps(paths, mode, &mut entries, &mut reclaimed_bytes)?;
    collect_and_prune_component_staging(
        paths,
        mode,
        &mut entries,
        &mut reclaimed_bytes,
        &mut skipped_active_count,
    )?;
    collect_and_prune_cache_temps(paths, mode, &mut entries, &mut reclaimed_bytes)?;

    Ok(GarbageCollectReport {
        dry_run: mode == CleanupMode::DryRun,
        removed_count: entries.len(),
        reclaimed_bytes,
        reclaimed_human: format_bytes_human(reclaimed_bytes),
        reconciled_pending_refs,
        skipped_active_count,
        unreferenced_apple_count: apple_usage.unreferenced_count,
        unreferenced_apple_bytes: apple_usage.unreferenced_bytes,
        unreferenced_apple_human: apple_usage.unreferenced_human,
        entries,
    })
}

fn dir_size_no_symlinks(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut seen_entries = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&current) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            total = total.saturating_add(meta.len());
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            if seen_entries >= FS_WALK_MAX_ENTRIES {
                return total;
            }
            seen_entries = seen_entries.saturating_add(1);
            stack.push(entry.path());
        }
    }
    total
}

fn load_index_optional(paths: &ToolboxPaths) -> Result<AppleArtifactIndex, CoreError> {
    if !paths.apple_index_path().exists() {
        return Ok(AppleArtifactIndex::default());
    }
    load_index(paths)
}

fn measure_apple_store_usage(paths: &ToolboxPaths) -> Result<AppleStoreDiskUsage, CoreError> {
    let index = load_index_optional(paths)?;
    let total_bytes = dir_size_no_symlinks(&paths.apple_store_dir());
    let mut referenced_bytes = 0u64;
    let mut referenced_count = 0usize;
    let mut unreferenced_bytes = 0u64;
    let mut unreferenced_count = 0usize;
    for rec in index.artifacts.values() {
        if rec.references.is_empty() {
            unreferenced_bytes = unreferenced_bytes.saturating_add(rec.bytes);
            unreferenced_count = unreferenced_count.saturating_add(1);
        } else {
            referenced_bytes = referenced_bytes.saturating_add(rec.bytes);
            referenced_count = referenced_count.saturating_add(1);
        }
    }
    Ok(AppleStoreDiskUsage {
        total_bytes,
        total_human: format_bytes_human(total_bytes),
        referenced_bytes,
        referenced_human: format_bytes_human(referenced_bytes),
        referenced_count,
        unreferenced_bytes,
        unreferenced_human: format_bytes_human(unreferenced_bytes),
        unreferenced_count,
    })
}

fn measure_components_usage(paths: &ToolboxPaths) -> (Vec<ComponentDiskUsage>, u64) {
    let store = ComponentStore::new(paths);
    let mut entries = Vec::with_capacity(MANAGED_COMPONENTS.len());
    let mut total = dir_size_no_symlinks(&paths.bin_dir());
    for component in MANAGED_COMPONENTS {
        let dir = paths.component_dir(component);
        let bytes = dir_size_no_symlinks(&dir);
        total = total.saturating_add(bytes);
        let active_version = store.active_version(component).ok().flatten();
        let version_count = count_component_version_dirs(&dir);
        entries.push(ComponentDiskUsage {
            component,
            bytes,
            human: format_bytes_human(bytes),
            active_version,
            version_count,
        });
    }
    (entries, total)
}

fn count_component_version_dirs(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .take(256)
        .flatten()
        .filter(|entry| {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return false;
            };
            if name.starts_with('.') || matches!(name.as_str(), "home" | "bin") {
                return false;
            }
            entry
                .path()
                .symlink_metadata()
                .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir())
        })
        .count()
}

fn measure_downloads_usage(paths: &ToolboxPaths) -> DownloadsDiskUsage {
    let dir = paths.apple_downloads_dir();
    let total_bytes = dir_size_no_symlinks(&dir);
    let mut partial_bytes = 0u64;
    let mut partial_count = 0usize;
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.take(512).flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() || is_stray_download_file(&entry.file_name()) {
                partial_count = partial_count.saturating_add(1);
                partial_bytes = partial_bytes.saturating_add(dir_size_no_symlinks(&path));
            }
        }
    }
    DownloadsDiskUsage {
        total_bytes,
        total_human: format_bytes_human(total_bytes),
        partial_bytes,
        partial_human: format_bytes_human(partial_bytes),
        partial_count,
    }
}

fn measure_xsim_usage(paths: &ToolboxPaths) -> XsimDiskUsage {
    let runtimes_bytes = dir_size_no_symlinks(&paths.runtimes_dir());
    let state_bytes = dir_size_no_symlinks(&paths.state_dir().join("xsim"));
    let total_bytes = runtimes_bytes.saturating_add(state_bytes);
    let prepared_runtime_count = discover_ios_runtimes(paths).map_or(0, |rts| rts.len());
    XsimDiskUsage {
        runtimes_bytes,
        runtimes_human: format_bytes_human(runtimes_bytes),
        state_bytes,
        state_human: format_bytes_human(state_bytes),
        total_bytes,
        total_human: format_bytes_human(total_bytes),
        prepared_runtime_count,
    }
}

fn is_stray_download_file(name: &std::ffi::OsStr) -> bool {
    let Some(text) = name.to_str() else {
        return false;
    };
    let is_part = Path::new(text)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("part"));
    is_part || text.ends_with(".chunks.json") || text.starts_with(".tmp")
}

enum LockProbe {
    Unlocked(Option<File>),
    Contended,
}

fn try_lock_existing_nonblocking(lock_path: &Path) -> Result<LockProbe, CoreError> {
    let Ok(meta) = fs::symlink_metadata(lock_path) else {
        return Ok(LockProbe::Unlocked(None));
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(LockProbe::Unlocked(None));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|err| CoreError::io("open download lock", lock_path, &err))?;
    match file.try_lock() {
        Ok(()) => Ok(LockProbe::Unlocked(Some(file))),
        Err(fs::TryLockError::WouldBlock) => Ok(LockProbe::Contended),
        Err(fs::TryLockError::Error(err)) => {
            Err(CoreError::io("try_lock download lock", lock_path, &err))
        }
    }
}

fn try_lock_create_nonblocking(lock_path: &Path) -> Result<Option<File>, CoreError> {
    if let Some(parent) = lock_path.parent() {
        ensure_dir(parent)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|err| CoreError::io("open lock file", lock_path, &err))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(err)) => {
            Err(CoreError::io("try_lock lock file", lock_path, &err))
        }
    }
}

fn acquire_optional_store_guard(
    paths: &ToolboxPaths,
    mode: CleanupMode,
    wait: bool,
    stderr: Option<&mut dyn Write>,
) -> Result<Option<AppleStoreLock>, CoreError> {
    if mode == CleanupMode::Apply {
        return Ok(Some(AppleStoreLock::acquire_with_wait(
            paths, wait, stderr,
        )?));
    }
    let lock_path = paths.locks_dir().join("apple-store.lock");
    if matches!(
        try_lock_existing_nonblocking(&lock_path)?,
        LockProbe::Contended
    ) && !wait
    {
        let holder = read_lock_holder(&lock_path);
        return Err(CoreError::Io {
            operation: "acquire apple store lock",
            message: format_lock_held_error(&lock_path, &holder),
            path: lock_path,
        });
    }
    Ok(None)
}

fn reconcile_pending_for_gc(paths: &ToolboxPaths, mode: CleanupMode) -> Result<usize, CoreError> {
    if mode == CleanupMode::Apply {
        let (_, cleaned) = reconcile_and_collect_pending_locked(paths)?;
        return Ok(cleaned);
    }
    let dir = pending_refs_dir(paths);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Ok(0);
    };
    let mut stale = 0usize;
    for entry in entries.take(512).flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("lock") {
            continue;
        }
        if let LockProbe::Unlocked(Some(file)) = try_lock_existing_nonblocking(&path)? {
            drop(file.unlock());
            stale = stale.saturating_add(1);
        }
    }
    Ok(stale)
}

fn collect_and_prune_downloads(
    paths: &ToolboxPaths,
    mode: CleanupMode,
    entries: &mut Vec<PrunedEntry>,
    reclaimed_bytes: &mut u64,
    skipped_active: &mut usize,
) -> Result<(), CoreError> {
    let dir = paths.apple_downloads_dir();
    let Ok(read_dir) = fs::read_dir(&dir) else {
        return Ok(());
    };
    for item in read_dir.take(512).flatten() {
        let path = item.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            prune_download_subdir(
                paths,
                &item.file_name(),
                &path,
                mode,
                entries,
                reclaimed_bytes,
                skipped_active,
            )?;
        } else if meta.is_file() && is_stray_download_file(&item.file_name()) {
            record_and_remove_file(
                &path,
                meta.len(),
                "partial_download",
                "stray partial transfer file",
                mode,
                entries,
                reclaimed_bytes,
            )?;
        }
    }
    Ok(())
}

fn prune_download_subdir(
    paths: &ToolboxPaths,
    dir_os: &std::ffi::OsStr,
    subdir: &Path,
    mode: CleanupMode,
    entries: &mut Vec<PrunedEntry>,
    reclaimed_bytes: &mut u64,
    skipped_active: &mut usize,
) -> Result<(), CoreError> {
    let Some(dir_name) = dir_os.to_str() else {
        return Ok(());
    };
    let catalog_lock_path = paths.locks_dir().join("catalog").join(dir_name);
    let inner_lock_path = subdir.join("download.lock");
    let _outer = match mode {
        CleanupMode::DryRun => match try_lock_existing_nonblocking(&catalog_lock_path)? {
            LockProbe::Unlocked(file) => file,
            LockProbe::Contended => {
                *skipped_active = skipped_active.saturating_add(1);
                return Ok(());
            }
        },
        CleanupMode::Apply => {
            if let Some(file) = try_lock_create_nonblocking(&catalog_lock_path)? {
                Some(file)
            } else {
                *skipped_active = skipped_active.saturating_add(1);
                return Ok(());
            }
        }
    };
    let inner = match try_lock_existing_nonblocking(&inner_lock_path)? {
        LockProbe::Unlocked(file) => file,
        LockProbe::Contended => {
            *skipped_active = skipped_active.saturating_add(1);
            return Ok(());
        }
    };
    drop(inner);
    let bytes = dir_size_no_symlinks(subdir);
    record_and_remove_dir(
        subdir,
        bytes,
        "partial_download",
        "abandoned partial download staging directory",
        mode,
        entries,
        reclaimed_bytes,
    )
}

fn collect_and_prune_apple_temps(
    paths: &ToolboxPaths,
    mode: CleanupMode,
    entries: &mut Vec<PrunedEntry>,
    reclaimed_bytes: &mut u64,
) -> Result<(), CoreError> {
    let blobs_dir = paths.apple_blobs_dir();
    let index = load_index_optional(paths)?;
    let indexed: BTreeSet<&str> = index.artifacts.keys().map(String::as_str).collect();
    if let Ok(read_dir) = fs::read_dir(&blobs_dir) {
        for item in read_dir.take(1024).flatten() {
            let path = item.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Some(name) = item.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with(".tmp") || !indexed.contains(name.as_str()) {
                let reason = if name.starts_with(".tmp") {
                    "abandoned temporary Apple Store file"
                } else {
                    "unindexed orphan blob not present in Apple Store index"
                };
                record_and_remove_file(
                    &path,
                    meta.len(),
                    "apple_temp",
                    reason,
                    mode,
                    entries,
                    reclaimed_bytes,
                )?;
            }
        }
    }
    collect_top_tmp_files(
        &paths.apple_store_dir(),
        "apple_temp",
        mode,
        entries,
        reclaimed_bytes,
    )
}

fn collect_and_prune_component_staging(
    paths: &ToolboxPaths,
    mode: CleanupMode,
    entries: &mut Vec<PrunedEntry>,
    reclaimed_bytes: &mut u64,
    skipped_active: &mut usize,
) -> Result<(), CoreError> {
    for component in MANAGED_COMPONENTS {
        let dir = paths.component_dir(component);
        if !dir.is_dir() {
            continue;
        }
        let lock_guard = match mode {
            CleanupMode::DryRun => {
                let path = paths
                    .locks_dir()
                    .join(format!("{}.lock", component.as_str()));
                if matches!(try_lock_existing_nonblocking(&path)?, LockProbe::Contended) {
                    *skipped_active = skipped_active.saturating_add(1);
                    continue;
                }
                None
            }
            CleanupMode::Apply => match ComponentLock::try_acquire(paths, component) {
                Ok(guard) => Some(guard),
                Err(CoreError::LockContended { .. }) => {
                    *skipped_active = skipped_active.saturating_add(1);
                    continue;
                }
                Err(err) => return Err(err),
            },
        };
        prune_component_dir_staging(&dir, mode, entries, reclaimed_bytes)?;
        drop(lock_guard);
    }
    Ok(())
}

fn prune_component_dir_staging(
    dir: &Path,
    mode: CleanupMode,
    entries: &mut Vec<PrunedEntry>,
    reclaimed_bytes: &mut u64,
) -> Result<(), CoreError> {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return Ok(());
    };
    for item in read_dir.take(512).flatten() {
        let path = item.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = item.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if meta.is_dir() && (name.starts_with(".staging-") || name.starts_with(".trash-")) {
            let bytes = dir_size_no_symlinks(&path);
            record_and_remove_dir(
                &path,
                bytes,
                "component_staging",
                "abandoned component staging directory",
                mode,
                entries,
                reclaimed_bytes,
            )?;
        } else if meta.is_file() && name.starts_with(".tmp") {
            record_and_remove_file(
                &path,
                meta.len(),
                "component_staging",
                "abandoned temporary component file",
                mode,
                entries,
                reclaimed_bytes,
            )?;
        }
    }
    Ok(())
}

fn collect_and_prune_cache_temps(
    paths: &ToolboxPaths,
    mode: CleanupMode,
    entries: &mut Vec<PrunedEntry>,
    reclaimed_bytes: &mut u64,
) -> Result<(), CoreError> {
    collect_top_tmp_files(
        paths.cache_dir(),
        "cache_temp",
        mode,
        entries,
        reclaimed_bytes,
    )
}

fn collect_top_tmp_files(
    dir: &Path,
    category: &str,
    mode: CleanupMode,
    entries: &mut Vec<PrunedEntry>,
    reclaimed_bytes: &mut u64,
) -> Result<(), CoreError> {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return Ok(());
    };
    for item in read_dir.take(512).flatten() {
        let path = item.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        if item
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(".tmp"))
        {
            record_and_remove_file(
                &path,
                meta.len(),
                category,
                "abandoned temporary file",
                mode,
                entries,
                reclaimed_bytes,
            )?;
        }
    }
    Ok(())
}

fn record_and_remove_file(
    path: &Path,
    bytes: u64,
    category: &str,
    reason: &str,
    mode: CleanupMode,
    entries: &mut Vec<PrunedEntry>,
    reclaimed_bytes: &mut u64,
) -> Result<(), CoreError> {
    if mode == CleanupMode::Apply {
        fs::remove_file(path).map_err(|err| CoreError::io("remove stale file", path, &err))?;
    }
    *reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
    entries.push(PrunedEntry {
        path: path.to_path_buf(),
        category: category.to_owned(),
        bytes,
        human: format_bytes_human(bytes),
        reason: reason.to_owned(),
    });
    Ok(())
}

fn record_and_remove_dir(
    path: &Path,
    bytes: u64,
    category: &str,
    reason: &str,
    mode: CleanupMode,
    entries: &mut Vec<PrunedEntry>,
    reclaimed_bytes: &mut u64,
) -> Result<(), CoreError> {
    if mode == CleanupMode::Apply {
        fs::remove_dir_all(path)
            .map_err(|err| CoreError::io("remove stale directory", path, &err))?;
    }
    *reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
    entries.push(PrunedEntry {
        path: path.to_path_buf(),
        category: category.to_owned(),
        bytes,
        human: format_bytes_human(bytes),
        reason: reason.to_owned(),
    });
    Ok(())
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
    fn import_removes_the_partial_copies_of_killed_imports() {
        let (dir, paths) = make_paths();
        let blobs_dir = paths.apple_blobs_dir();
        ensure_dir(&blobs_dir).unwrap();
        let sha = "a".repeat(64);
        let abandoned = [
            blobs_dir.join(".importing.1.0.part"),
            blobs_dir.join(format!(".{sha}.1.0.part")),
        ];
        for part in &abandoned {
            fs::write(part, b"partial").unwrap();
        }
        let blob = blobs_dir.join(&sha);
        fs::write(&blob, b"blob").unwrap();
        let source = dir.path().join("Xcode_16.1.xip");
        fs::write(&source, build_synthetic_xip("16.1", b"xip")).unwrap();
        let options = ImportOptions {
            copy: true,
            disk_space_floor_bytes: 1_024,
            ..ImportOptions::default()
        };
        import_artifact(&paths, &source, &options).unwrap();
        for part in &abandoned {
            assert!(!part.exists());
        }
        assert!(blob.exists());
    }

    #[test]
    fn move_import_keeps_the_source_until_the_index_is_saved() {
        let (dir, paths) = make_paths();
        let source = dir.path().join("iOS_18.0_Simulator_Runtime.dmg");
        let bytes = build_synthetic_dmg("18.0", b"move-crash");
        fs::write(&source, &bytes).unwrap();
        let options = ImportOptions {
            disk_space_floor_bytes: 1_024,
            ..ImportOptions::default()
        };
        let (source_id, _) = capture_source_identity(&source).unwrap();
        let blobs_dir = paths.apple_blobs_dir();
        ensure_dir(&blobs_dir).unwrap();
        let detected = DetectedArtifact {
            kind: AppleArtifactKind::SimulatorRuntimeDmg,
            version_hint: None,
            sha256: encode_lower_hex(&Sha256::digest(&bytes)),
            bytes: source_id.bytes,
        };
        let blob = blob_path_for(&paths, &detected.sha256);
        let spec = PlacementSpec {
            source_id,
            is_symlink: false,
            options: &options,
        };
        let placed = place_blob_for_import(
            &source,
            &blob,
            &blobs_dir,
            &detected,
            spec,
            &mut |_, _, _| {},
        )
        .unwrap();
        assert!(placed.source_linked);
        // Killed here: the file is still where the user left it, and a new import finishes.
        assert_eq!(fs::read(&source).unwrap(), bytes);
        let again = import_artifact(&paths, &source, &options).unwrap();
        assert!(again.deduplicated);
        assert_eq!(fs::read(&blob).unwrap(), bytes);
        assert_eq!(list_artifacts(&paths).unwrap().len(), 1);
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

    #[test]
    fn apple_store_lock_emits_pid_notice_on_contention_and_no_wait_fails() {
        let (_dir, paths) = make_paths();
        let lock = AppleStoreLock::acquire(&paths).unwrap();

        let busy = AppleStoreLock::acquire_with_wait(&paths, false, None).unwrap_err();
        assert!(busy.to_string().contains(&std::process::id().to_string()));

        let lock_path = lock.path().to_path_buf();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            drop(lock);
        });

        let mut stderr = Vec::new();
        let reacquired =
            AppleStoreLock::acquire_with_wait(&paths, true, Some(&mut stderr)).unwrap();
        handle.join().unwrap();
        let notice = String::from_utf8(stderr).unwrap();
        assert!(notice.contains("waiting for lock"));
        assert!(notice.contains(&lock_path.display().to_string()));
        assert!(notice.contains(&format!("(held by PID {})...", std::process::id())));
        drop(reacquired);
    }

    #[test]
    fn pending_sdk_reference_blocks_while_live_and_reconciles_after_crash_without_dropping_confirmed()
     {
        let (dir, paths) = make_paths();
        let confirmed_src = dir.path().join("Xcode_16.2.xip");
        let pending_src = dir.path().join("Xcode_16.3.xip");
        fs::write(&confirmed_src, build_synthetic_xip("16.2", b"confirmed")).unwrap();
        fs::write(&pending_src, build_synthetic_xip("16.3", b"pending")).unwrap();

        let opts = ImportOptions {
            copy: true,
            disk_space_floor_bytes: 1_024,
            ..ImportOptions::default()
        };
        let confirmed = import_artifact(&paths, &confirmed_src, &opts).unwrap();
        let interrupted = import_artifact(&paths, &pending_src, &opts).unwrap();
        add_reference(&paths, &confirmed.record.sha256, "xtool-sdk-16.2").unwrap();

        // Live pending lease blocks concurrent deletion.
        let lease =
            acquire_pending_reference(&paths, &interrupted.record.sha256, "xtool-sdk").unwrap();
        let active = active_pending_references(&paths).unwrap();
        assert_eq!(
            active.get(&interrupted.record.sha256),
            Some(&vec![String::from("pending:xtool-sdk")])
        );
        assert!(matches!(
            remove_artifact(&paths, &interrupted.record.sha256),
            Err(CoreError::ArtifactReferenced { .. })
        ));
        let lease_path = lease.path().to_path_buf();
        drop(lease);
        assert!(!lease_path.exists());

        // Simulate an interrupted Ctrl-C / SIGKILL that left an unlocked stale marker on disk.
        let stale_path =
            pending_refs_dir(&paths).join(format!("{}-xtool-sdk.lock", interrupted.record.sha256));
        ensure_dir(&pending_refs_dir(&paths)).unwrap();
        fs::write(
            &stale_path,
            format!(
                "pid=999999\nsha256={}\ntag=xtool-sdk\n",
                interrupted.record.sha256
            ),
        )
        .unwrap();

        assert_eq!(reconcile_pending_references(&paths).unwrap(), 1);
        assert!(!stale_path.exists());
        // Interrupted XIP can be removed safely, while confirmed active SDK stays protected.
        let removed = remove_artifact(&paths, &interrupted.record.sha256).unwrap();
        assert_eq!(removed.sha256, interrupted.record.sha256);
        assert!(matches!(
            remove_artifact(&paths, &confirmed.record.sha256),
            Err(CoreError::ArtifactReferenced { .. })
        ));
    }

    #[test]
    fn disk_report_prune_partials_and_gc_preserve_active_and_locked_state() {
        let (dir, paths) = make_paths();
        let locked_fp = "aaaa1111bbbb2222";
        let abandoned_fp = "cccc3333dddd4444";
        let locked_dir = paths.apple_downloads_dir().join(locked_fp);
        let abandoned_dir = paths.apple_downloads_dir().join(abandoned_fp);
        ensure_dir(&locked_dir).unwrap();
        ensure_dir(&abandoned_dir).unwrap();
        fs::write(locked_dir.join("Xcode.xip.part"), vec![1u8; 4_096]).unwrap();
        fs::write(abandoned_dir.join("Runtime.dmg.part"), vec![2u8; 8_192]).unwrap();

        let catalog_lock = paths.locks_dir().join("catalog").join(locked_fp);
        ensure_dir(catalog_lock.parent().unwrap()).unwrap();
        let _active_guard = try_lock_create_nonblocking(&catalog_lock).unwrap().unwrap();

        // Seed an indexed artifact and a stale staging directory in xtool component storage.
        let src_dmg = dir.path().join("iOS_26.5.dmg");
        fs::write(&src_dmg, build_synthetic_dmg("26.5", b"disk-dmg")).unwrap();
        let imported = import_artifact(
            &paths,
            &src_dmg,
            &ImportOptions {
                copy: true,
                disk_space_floor_bytes: 1_024,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        let staging = paths
            .component_staging_dir(ComponentId::Xtool, "1.0.0", 99, 1)
            .unwrap();
        ensure_dir(&staging).unwrap();
        fs::write(staging.join("partial-bin"), vec![3u8; 2_048]).unwrap();

        let usage = disk_usage_report(&paths).unwrap();
        assert_eq!(usage.downloads.partial_count, 2);
        assert!(usage.apple_store.unreferenced_bytes >= imported.record.bytes);

        let dry = prune_apple_partials(&paths, CleanupMode::DryRun).unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.removed_count, 1);
        assert_eq!(dry.skipped_active_count, 1);
        assert!(abandoned_dir.exists() && locked_dir.exists());

        let pruned = prune_apple_partials(&paths, CleanupMode::Apply).unwrap();
        assert_eq!(pruned.removed_count, 1);
        assert_eq!(pruned.skipped_active_count, 1);
        assert!(!abandoned_dir.exists());
        assert!(locked_dir.exists());

        let gc = run_garbage_collect(&paths, CleanupMode::Apply, true, None).unwrap();
        assert_eq!(gc.skipped_active_count, 1);
        assert!(!staging.exists());
        assert!(blob_path_for(&paths, &imported.record.sha256).is_file());
    }

    #[test]
    fn cross_fs_single_pass_copy_and_hash_skips_second_read_and_streams_large_buffers() {
        let (dir, paths) = make_paths();
        // Span multiple 4 MiB buffers without keeping a separate 9 MiB payload.
        let mut raw_xip = build_synthetic_xip("16.8", &[]);
        let header_len = raw_xip.len();
        let cycle: Vec<u8> = (0..251)
            .map(|idx| u8::try_from((idx * 17 + 3) % 251).unwrap())
            .collect();
        raw_xip.resize(header_len + 9 * 1024 * 1024, 0);
        for chunk in raw_xip[header_len..].chunks_mut(cycle.len()) {
            chunk.copy_from_slice(&cycle[..chunk.len()]);
        }
        let expected_sha = encode_lower_hex(&Sha256::digest(&raw_xip));
        let src_xip = dir.path().join("Xcode_16.8.xip");
        fs::write(&src_xip, &raw_xip).unwrap();

        let opts = ImportOptions {
            yes: true,
            disk_space_floor_bytes: 1_024,
            force_cross_fs: true,
            ..ImportOptions::default()
        };
        let mut phases = Vec::new();
        let mut progress_bytes = Vec::new();
        let outcome = import_artifact_with_wait_progress(
            &paths,
            &src_xip,
            &opts,
            true,
            |_| true,
            |phase, done, total| {
                phases.push(phase);
                progress_bytes.push((done, total));
            },
        )
        .unwrap();

        assert_eq!(outcome.mode, ImportMode::CrossFsCopy);
        assert!(outcome.source_deleted);
        assert_eq!(outcome.record.sha256, expected_sha);
        assert_eq!(outcome.record.bytes, raw_xip.len() as u64);
        assert!(!src_xip.exists());
        assert_eq!(fs::read(&outcome.blob_path).unwrap(), raw_xip);

        // Single-pass copy emits only Copying (no Hashing pre-pass, no VerifyingStagedBlob post-read).
        assert_ne!(phases, Vec::new());
        assert!(phases.iter().all(|p| *p == ImportProgressPhase::Copying));
        assert_eq!(
            progress_bytes.first().copied(),
            Some((0, raw_xip.len() as u64))
        );
        assert_eq!(
            progress_bytes.last().copied(),
            Some((raw_xip.len() as u64, raw_xip.len() as u64))
        );
        assert!(progress_bytes.windows(2).all(|w| w[0].0 <= w[1].0));
    }

    #[test]
    fn single_pass_copy_rejects_concurrent_truncation_and_cleans_staging_part() {
        let (dir, paths) = make_paths();
        let raw_xip = build_synthetic_xip("16.9", &vec![0x5Au8; 6 * 1024 * 1024]);
        let src_xip = dir.path().join("Xcode_16.9.xip");
        fs::write(&src_xip, &raw_xip).unwrap();
        let (source_id, _) = capture_source_identity(&src_xip).unwrap();

        let blobs_dir = paths.apple_blobs_dir();
        ensure_dir(&blobs_dir).unwrap();
        let part_path = blobs_dir.join(".importing.test.part");

        // Truncate source before copy begins -> must detect mutation and clean staging cleanly.
        let truncated = build_synthetic_xip("16.9", b"short");
        fs::write(&src_xip, &truncated).unwrap();
        let err = copy_and_hash_stream(
            &src_xip,
            &part_path,
            source_id.bytes,
            Some(source_id),
            &mut |_, _, _| {},
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::ArtifactInvalid { .. }));

        // Corrupt an existing blob in store -> single-pass copy deduplication check replaces it cleanly.
        fs::write(&src_xip, &raw_xip).unwrap();
        let expected_sha = encode_lower_hex(&Sha256::digest(&raw_xip));
        let blob_path = blob_path_for(&paths, &expected_sha);
        fs::write(&blob_path, b"corrupt-blob-bytes").unwrap();
        let opts = ImportOptions {
            copy: true,
            disk_space_floor_bytes: 1_024,
            ..ImportOptions::default()
        };
        let outcome = import_artifact(&paths, &src_xip, &opts).unwrap();
        assert_eq!(outcome.mode, ImportMode::Copy);
        assert_eq!(fs::read(&outcome.blob_path).unwrap(), raw_xip);
        let leftovers: Vec<_> = fs::read_dir(&blobs_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(leftovers.is_empty());
    }
}
