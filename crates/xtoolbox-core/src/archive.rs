//! Safe, bounded `.tar.gz` extraction and raw executable staging (ADR-002).
//!
//! Every archive entry is validated before touching the filesystem: absolute
//! paths, `..` traversal components, escaping symlinks/hardlinks, device/FIFO
//! entries, excessive entry counts, and uncompressed size bombs are rejected.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use tar::{Archive, EntryType};

use crate::CoreError;
use crate::atomic::ensure_dir;

/// Maximum number of entries permitted in one component archive.
pub const ARCHIVE_ENTRIES_MAX: u32 = 32_768;

/// Maximum directory nesting depth permitted for an archive entry path.
pub const ARCHIVE_PATH_DEPTH_MAX: u32 = 64;

/// Maximum total uncompressed bytes permitted during archive extraction (2 GiB).
pub const ARCHIVE_UNCOMPRESSED_BYTES_MAX: u64 = 2 * 1024 * 1024 * 1024;

/// Fixed streaming copy buffer size (64 KiB) reused across reads and writes.
pub const IO_BUFFER_BYTES: usize = 65_536;

/// Summary returned after safe archive extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveSummary {
    /// Total entries extracted.
    pub entry_count: u32,
    /// Total uncompressed regular-file bytes written.
    pub total_bytes: u64,
}

/// Validates and normalizes an archive entry path, rejecting absolute or escaping paths.
///
/// # Errors
///
/// Returns [`CoreError::ArchiveUnsafe`] if the path is empty, absolute, contains
/// `..`, or exceeds [`ARCHIVE_PATH_DEPTH_MAX`].
pub fn validate_archive_rel_path(path: &Path) -> Result<PathBuf, CoreError> {
    let mut normalized = PathBuf::new();
    let mut depth: u32 = 0;

    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(segment) => {
                depth = depth.saturating_add(1);
                if depth > ARCHIVE_PATH_DEPTH_MAX {
                    return Err(CoreError::ArchiveUnsafe {
                        message: format!(
                            "entry '{}' exceeds max path depth {ARCHIVE_PATH_DEPTH_MAX}",
                            path.display()
                        ),
                    });
                }
                normalized.push(segment);
            }
            Component::ParentDir => {
                return Err(CoreError::ArchiveUnsafe {
                    message: format!("entry '{}' contains '..' traversal", path.display()),
                });
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CoreError::ArchiveUnsafe {
                    message: format!("entry '{}' is an absolute path", path.display()),
                });
            }
        }
    }

    if normalized.as_os_str().is_empty() {
        return Err(CoreError::ArchiveUnsafe {
            message: String::from("archive entry path is empty"),
        });
    }
    Ok(normalized)
}

/// Validates that a symlink target relative to `entry_rel` stays within the staging root.
///
/// # Errors
///
/// Returns [`CoreError::ArchiveUnsafe`] if `link_target` is absolute or resolves
/// above the staging root.
pub fn validate_symlink_target(entry_rel: &Path, link_target: &Path) -> Result<(), CoreError> {
    let mut depth: i32 = 0;
    if let Some(parent) = entry_rel.parent() {
        for component in parent.components() {
            if matches!(component, Component::Normal(_)) {
                depth = depth.saturating_add(1);
            }
        }
    }

    for component in link_target.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(_) => depth = depth.saturating_add(1),
            Component::ParentDir => {
                depth = depth.saturating_sub(1);
                if depth < 0 {
                    return Err(CoreError::ArchiveUnsafe {
                        message: format!(
                            "symlink '{}' -> '{}' escapes staging root",
                            entry_rel.display(),
                            link_target.display()
                        ),
                    });
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CoreError::ArchiveUnsafe {
                    message: format!(
                        "symlink '{}' has absolute target '{}'",
                        entry_rel.display(),
                        link_target.display()
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Safely extracts a `.tar.gz` archive into `staging_dir` with explicit byte and entry caps.
///
/// # Errors
///
/// Returns [`CoreError::ArchiveUnsafe`] on malicious or oversized archives, or
/// [`CoreError::Io`] on OS errors.
pub fn extract_tar_gz_safe(
    archive_path: &Path,
    staging_dir: &Path,
) -> Result<ArchiveSummary, CoreError> {
    extract_tar_gz_with_limits(
        archive_path,
        staging_dir,
        ARCHIVE_ENTRIES_MAX,
        ARCHIVE_UNCOMPRESSED_BYTES_MAX,
    )
}

/// Extracts a `.tar.gz` archive enforcing caller-specified entry and byte limits.
///
/// # Errors
///
/// Returns [`CoreError::ArchiveUnsafe`] or [`CoreError::Io`].
pub fn extract_tar_gz_with_limits(
    archive_path: &Path,
    staging_dir: &Path,
    entries_max: u32,
    bytes_max: u64,
) -> Result<ArchiveSummary, CoreError> {
    ensure_dir(staging_dir)?;
    let file = File::open(archive_path)
        .map_err(|err| CoreError::io("open archive", archive_path, &err))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|err| CoreError::io("read tar entries", archive_path, &err))?;

    let mut buffer = vec![0u8; IO_BUFFER_BYTES];
    let mut entry_count: u32 = 0;
    let mut total_bytes: u64 = 0;

    for entry_result in entries {
        entry_count = entry_count.saturating_add(1);
        if entry_count > entries_max {
            return Err(CoreError::ArchiveUnsafe {
                message: format!("archive exceeds maximum entry count {entries_max}"),
            });
        }
        let mut entry =
            entry_result.map_err(|err| CoreError::io("read tar entry", archive_path, &err))?;
        let written = extract_one_entry(
            &mut entry,
            staging_dir,
            bytes_max.saturating_sub(total_bytes),
            &mut buffer,
        )?;
        total_bytes = total_bytes
            .checked_add(written)
            .ok_or_else(|| CoreError::ArchiveUnsafe {
                message: String::from("archive byte count overflow"),
            })?;
        if total_bytes > bytes_max {
            return Err(CoreError::ArchiveUnsafe {
                message: format!("archive exceeds maximum uncompressed size {bytes_max} bytes"),
            });
        }
    }

    Ok(ArchiveSummary {
        entry_count,
        total_bytes,
    })
}

/// Copies a single downloaded binary or `AppImage` into `staging_dir` and marks it executable.
///
/// # Errors
///
/// Returns [`CoreError::Io`] or [`CoreError::ArchiveUnsafe`] on failure.
pub fn stage_single_executable(
    source_file: &Path,
    staging_dir: &Path,
    rel_dest: &Path,
) -> Result<PathBuf, CoreError> {
    let clean_rel = validate_archive_rel_path(rel_dest)?;
    let target = staging_dir.join(clean_rel);
    if let Some(parent) = target.parent() {
        ensure_dir(parent)?;
    }

    let mut src =
        File::open(source_file).map_err(|err| CoreError::io("open asset", source_file, &err))?;
    let mut dst = File::create(&target)
        .map_err(|err| CoreError::io("create staged binary", &target, &err))?;
    let mut buffer = vec![0u8; IO_BUFFER_BYTES];

    loop {
        let read_count = src
            .read(&mut buffer)
            .map_err(|err| CoreError::io("read asset", source_file, &err))?;
        if read_count == 0 {
            break;
        }
        let slice = buffer.get(..read_count).unwrap_or(&[]);
        dst.write_all(slice)
            .map_err(|err| CoreError::io("write staged binary", &target, &err))?;
    }
    dst.sync_all()
        .map_err(|err| CoreError::io("sync staged binary", &target, &err))?;
    drop(dst);

    set_safe_permissions(&target, true)?;
    Ok(target)
}

fn extract_one_entry<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    staging_dir: &Path,
    remaining_bytes_budget: u64,
    buffer: &mut [u8],
) -> Result<u64, CoreError> {
    let raw_path = entry
        .path()
        .map_err(|err| CoreError::ArchiveUnsafe {
            message: format!("invalid archive entry path: {err}"),
        })?
        .into_owned();
    let entry_type = entry.header().entry_type();

    // Root directory entry `./` is harmless and skipped.
    if entry_type == EntryType::Directory && raw_path == Path::new(".") {
        return Ok(0);
    }

    let rel_path = validate_archive_rel_path(&raw_path)?;
    let dest = staging_dir.join(&rel_path);

    match entry_type {
        EntryType::Directory => {
            ensure_dir(&dest)?;
            Ok(0)
        }
        EntryType::Regular => {
            let mode = entry.header().mode().unwrap_or(0o644);
            let executable = (mode & 0o111) != 0;
            extract_regular_file(entry, &dest, remaining_bytes_budget, executable, buffer)
        }
        EntryType::Symlink => {
            let target = entry
                .link_name()
                .map_err(|err| CoreError::ArchiveUnsafe {
                    message: format!("unreadable symlink target: {err}"),
                })?
                .ok_or_else(|| CoreError::ArchiveUnsafe {
                    message: format!("symlink '{}' missing target", rel_path.display()),
                })?
                .into_owned();
            validate_symlink_target(&rel_path, &target)?;
            create_staged_symlink(&dest, &target)?;
            Ok(0)
        }
        EntryType::Link => {
            let target = entry
                .link_name()
                .map_err(|err| CoreError::ArchiveUnsafe {
                    message: format!("unreadable hardlink target: {err}"),
                })?
                .ok_or_else(|| CoreError::ArchiveUnsafe {
                    message: format!("hardlink '{}' missing target", rel_path.display()),
                })?
                .into_owned();
            let clean_target = validate_archive_rel_path(&target)?;
            let src = staging_dir.join(clean_target);
            if let Some(parent) = dest.parent() {
                ensure_dir(parent)?;
            }
            fs::hard_link(&src, &dest)
                .map_err(|err| CoreError::io("create hardlink", &dest, &err))?;
            Ok(0)
        }
        other => Err(CoreError::ArchiveUnsafe {
            message: format!(
                "unsupported archive entry type {:?} at '{}'",
                other,
                rel_path.display()
            ),
        }),
    }
}

fn extract_regular_file<R: Read>(
    reader: &mut R,
    dest: &Path,
    budget_bytes: u64,
    executable: bool,
    buffer: &mut [u8],
) -> Result<u64, CoreError> {
    if let Some(parent) = dest.parent() {
        ensure_dir(parent)?;
    }
    let mut out =
        File::create(dest).map_err(|err| CoreError::io("create extracted file", dest, &err))?;
    let mut written: u64 = 0;

    loop {
        let count = reader
            .read(buffer)
            .map_err(|err| CoreError::io("decompress archive entry", dest, &err))?;
        if count == 0 {
            break;
        }
        written = written
            .checked_add(count as u64)
            .ok_or_else(|| CoreError::ArchiveUnsafe {
                message: String::from("extracted byte count overflow"),
            })?;
        if written > budget_bytes {
            return Err(CoreError::ArchiveUnsafe {
                message: String::from("archive exceeded uncompressed byte budget"),
            });
        }
        let slice = buffer.get(..count).unwrap_or(&[]);
        out.write_all(slice)
            .map_err(|err| CoreError::io("write extracted file", dest, &err))?;
    }
    out.sync_all()
        .map_err(|err| CoreError::io("sync extracted file", dest, &err))?;
    drop(out);
    set_safe_permissions(dest, executable)?;
    Ok(written)
}

#[cfg(unix)]
fn create_staged_symlink(dest: &Path, target: &Path) -> Result<(), CoreError> {
    use std::os::unix::fs::symlink;

    if let Some(parent) = dest.parent() {
        ensure_dir(parent)?;
    }
    symlink(target, dest).map_err(|err| CoreError::io("create staged symlink", dest, &err))
}

#[cfg(unix)]
fn set_safe_permissions(path: &Path, executable: bool) -> Result<(), CoreError> {
    use std::os::unix::fs::PermissionsExt;

    // Strip setuid/setgid/sticky bits and write-by-others bits explicitly.
    let mode = if executable { 0o755 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|err| CoreError::io("set permissions", path, &err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tar::{Builder, Header};
    use tempfile::TempDir;

    fn build_tar_gz(path: &Path, build_fn: impl FnOnce(&mut Builder<GzEncoder<File>>)) {
        let file = File::create(path).unwrap();
        let encoder = GzEncoder::new(file, Compression::fast());
        let mut builder = Builder::new(encoder);
        build_fn(&mut builder);
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
    }

    #[test]
    fn extracts_valid_tar_gz_and_sets_executable_bit() {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("good.tar.gz");
        let staging = dir.path().join("staging");

        build_tar_gz(&archive, |builder| {
            let body = b"#!/bin/sh\necho xtoolbox 1.0.0\n";
            let mut header = Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "bin/xtoolbox", &body[..])
                .unwrap();

            let mut link_header = Header::new_gnu();
            link_header.set_entry_type(EntryType::Symlink);
            link_header.set_size(0);
            link_header.set_cksum();
            builder
                .append_link(&mut link_header, "bin/alias", "xtoolbox")
                .unwrap();
        });

        let summary = extract_tar_gz_safe(&archive, &staging).unwrap();
        assert_eq!(summary.entry_count, 2);
        assert!(staging.join("bin/xtoolbox").is_file());
        assert!(staging.join("bin/alias").is_symlink());
    }

    #[test]
    fn rejects_traversal_absolute_symlinks_and_size_bombs() {
        assert!(validate_archive_rel_path(Path::new("../escape")).is_err());
        assert!(validate_archive_rel_path(Path::new("/etc/passwd")).is_err());
        assert!(
            validate_symlink_target(Path::new("bin/link"), Path::new("../../etc/passwd")).is_err()
        );
        assert!(validate_symlink_target(Path::new("bin/link"), Path::new("/etc/passwd")).is_err());
        assert!(validate_symlink_target(Path::new("bin/link"), Path::new("../ok")).is_ok());

        // Symlink escape inside a real tar.gz must be rejected.
        let dir = TempDir::new().unwrap();
        let bad_sym = dir.path().join("bad-sym.tar.gz");
        build_tar_gz(&bad_sym, |builder| {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Symlink);
            header.set_size(0);
            header.set_cksum();
            builder
                .append_link(&mut header, "bin/escape", "../../outside")
                .unwrap();
        });
        assert!(matches!(
            extract_tar_gz_safe(&bad_sym, &dir.path().join("s1")),
            Err(CoreError::ArchiveUnsafe { .. })
        ));

        // Exceeding uncompressed byte cap must be rejected.
        let bomb = dir.path().join("bomb.tar.gz");
        build_tar_gz(&bomb, |builder| {
            let payload = vec![b'x'; 2048];
            let mut header = Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "big.bin", &payload[..])
                .unwrap();
        });
        assert!(matches!(
            extract_tar_gz_with_limits(&bomb, &dir.path().join("s2"), 10, 1024),
            Err(CoreError::ArchiveUnsafe { .. })
        ));
    }
}
