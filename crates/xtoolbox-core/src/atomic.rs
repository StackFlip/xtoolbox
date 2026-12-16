//! Crash-safe filesystem primitives: bounded reads, atomic file writes,
//! atomic symlink swaps, and per-component advisory file locks (ADR-002).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::CoreError;
use crate::manifest::ComponentId;
use crate::paths::ToolboxPaths;

static TEMP_NONCE: AtomicU64 = AtomicU64::new(0);

/// Best-effort file removal for cleanup paths where a primary error takes precedence.
pub fn remove_file_best_effort(path: &Path) {
    if fs::remove_file(path).is_err() {}
}

/// Best-effort recursive directory removal for staging cleanup paths.
pub fn remove_dir_best_effort(path: &Path) {
    if fs::remove_dir_all(path).is_err() {}
}

/// Creates a directory and all missing parents.
///
/// # Errors
///
/// Returns [`CoreError::Io`] if creation fails.
pub fn ensure_dir(path: &Path) -> Result<(), CoreError> {
    fs::create_dir_all(path).map_err(|err| CoreError::io("create directory", path, &err))
}

/// Reads a file into memory while strictly enforcing `limit_bytes`.
///
/// Uses [`Read::take`] on `limit_bytes + 1` so even a file growing concurrently
/// cannot cause unbounded allocation.
///
/// # Errors
///
/// Returns [`CoreError::Io`] on OS errors or [`CoreError::FileTooLarge`] when
/// the file exceeds `limit_bytes`.
///
/// # Panics
///
/// Panics only if an internal postcondition on the returned byte count fails.
pub fn read_bounded(path: &Path, limit_bytes: u64) -> Result<Vec<u8>, CoreError> {
    assert!(limit_bytes > 0);
    let file = File::open(path).map_err(|err| CoreError::io("open file", path, &err))?;
    let metadata = file
        .metadata()
        .map_err(|err| CoreError::io("stat file", path, &err))?;
    if metadata.len() > limit_bytes {
        return Err(CoreError::FileTooLarge {
            path: path.to_path_buf(),
            limit_bytes,
        });
    }

    let read_cap = limit_bytes.saturating_add(1);
    let mut buffer = Vec::new();
    file.take(read_cap)
        .read_to_end(&mut buffer)
        .map_err(|err| CoreError::io("read file", path, &err))?;

    if (buffer.len() as u64) > limit_bytes {
        return Err(CoreError::FileTooLarge {
            path: path.to_path_buf(),
            limit_bytes,
        });
    }
    assert!((buffer.len() as u64) <= limit_bytes);
    Ok(buffer)
}

/// Atomically writes `contents` to `path` via sibling temp file + `sync_all` + rename.
///
/// # Errors
///
/// Returns [`CoreError::Io`] if directory creation, write, sync, or rename fails.
///
/// # Panics
///
/// Panics only if `path` has no filename component.
pub fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), CoreError> {
    let parent = path.parent().ok_or_else(|| CoreError::Io {
        operation: "resolve parent",
        path: path.to_path_buf(),
        message: String::from("target path has no parent directory"),
    })?;
    ensure_dir(parent)?;

    let temp_path = sibling_temp_path(parent, path, "tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)
        .map_err(|err| CoreError::io("create temp file", &temp_path, &err))?;

    if let Err(err) = write_and_sync(&mut file, contents) {
        drop(file);
        remove_file_best_effort(&temp_path);
        return Err(CoreError::io("write temp file", &temp_path, &err));
    }
    drop(file);

    if let Err(err) = fs::rename(&temp_path, path) {
        remove_file_best_effort(&temp_path);
        return Err(CoreError::io("atomic rename", path, &err));
    }
    sync_parent_dir(parent);
    assert!(path.exists());
    Ok(())
}

/// Atomically creates or replaces a symlink at `link_path` pointing to `target`.
///
/// On Unix, creates a sibling symlink and atomically renames it over `link_path`
/// so readers never observe a missing symlink.
///
/// # Errors
///
/// Returns [`CoreError::Io`] if symlink creation or rename fails.
#[cfg(unix)]
pub fn swap_symlink_atomic(link_path: &Path, target: &Path) -> Result<(), CoreError> {
    use std::os::unix::fs::symlink;

    let parent = link_path.parent().ok_or_else(|| CoreError::Io {
        operation: "resolve parent",
        path: link_path.to_path_buf(),
        message: String::from("symlink path has no parent directory"),
    })?;
    ensure_dir(parent)?;

    let temp_link = sibling_temp_path(parent, link_path, "link");
    symlink(target, &temp_link).map_err(|err| CoreError::io("create symlink", &temp_link, &err))?;

    if let Err(err) = fs::rename(&temp_link, link_path) {
        remove_file_best_effort(&temp_link);
        return Err(CoreError::io("atomic symlink swap", link_path, &err));
    }
    sync_parent_dir(parent);
    Ok(())
}

/// Advisory exclusive per-component file lock under `STATE/locks/<component>.lock`.
///
/// The lock is held for the lifetime of this guard and automatically released on drop.
#[derive(Debug)]
pub struct ComponentLock {
    file: File,
    component: ComponentId,
    path: PathBuf,
}

impl Drop for ComponentLock {
    fn drop(&mut self) {
        if self.file.unlock().is_err() {}
    }
}

impl ComponentLock {
    /// Acquires an exclusive advisory lock for `component`, blocking if another
    /// `xtoolbox` process currently holds it.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] if the lock file cannot be opened or locked.
    pub fn acquire(paths: &ToolboxPaths, component: ComponentId) -> Result<Self, CoreError> {
        let (path, file) = open_lock_file(paths, component)?;
        file.lock()
            .map_err(|err| CoreError::io("acquire component lock", &path, &err))?;
        Ok(Self {
            file,
            component,
            path,
        })
    }

    /// Attempts to acquire an exclusive advisory lock without blocking.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::LockContended`] if another handle holds the lock, or
    /// [`CoreError::Io`] on OS errors.
    pub fn try_acquire(paths: &ToolboxPaths, component: ComponentId) -> Result<Self, CoreError> {
        use std::fs::TryLockError;

        let (path, file) = open_lock_file(paths, component)?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                file,
                component,
                path,
            }),
            Err(TryLockError::WouldBlock) => Err(CoreError::LockContended { component, path }),
            Err(TryLockError::Error(err)) => {
                Err(CoreError::io("try acquire component lock", &path, &err))
            }
        }
    }

    /// Returns the component guarded by this lock.
    #[must_use]
    pub const fn component(&self) -> ComponentId {
        self.component
    }

    /// Returns the lock file path on disk.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn open_lock_file(
    paths: &ToolboxPaths,
    component: ComponentId,
) -> Result<(PathBuf, File), CoreError> {
    let locks_dir = paths.locks_dir();
    ensure_dir(&locks_dir)?;
    let path = paths.component_lock_path(component);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|err| CoreError::io("open lock file", &path, &err))?;
    Ok((path, file))
}

fn write_and_sync(file: &mut File, contents: &[u8]) -> std::io::Result<()> {
    file.write_all(contents)?;
    file.sync_all()
}

fn sibling_temp_path(parent: &Path, target: &Path, kind: &str) -> PathBuf {
    let base = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let pid = std::process::id();
    let seq = TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{base}.{kind}.{pid}.{seq}"))
}

fn sync_parent_dir(parent: &Path) {
    if let Ok(dir) = File::open(parent)
        && dir.sync_all().is_err()
    {}
}

/// Sets `O_NONBLOCK` on a Unix file descriptor so reads and writes return
/// [`std::io::ErrorKind::WouldBlock`] instead of blocking indefinitely.
///
/// # Errors
///
/// Returns any OS error reported by `fcntl(F_GETFL)` or `fcntl(F_SETFL)`.
#[cfg(unix)]
pub fn set_fd_nonblocking(fd: impl std::os::fd::AsFd) -> std::io::Result<()> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

    let flags = fcntl_getfl(&fd)?;
    fcntl_setfl(fd, flags | OFlags::NONBLOCK)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::EnvSnapshot;
    use tempfile::TempDir;

    #[test]
    fn write_atomic_and_read_bounded_enforce_limits() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("nested").join("state.json");

        write_atomic(&target, b"{\"ok\":true}").unwrap();
        let bytes = read_bounded(&target, 11).unwrap();
        assert_eq!(bytes, b"{\"ok\":true}");

        // Overwrite atomically and confirm no stale temp files remain.
        write_atomic(&target, b"{\"ok\":false}").unwrap();
        assert_eq!(read_bounded(&target, 12).unwrap(), b"{\"ok\":false}");

        let err = read_bounded(&target, 11).unwrap_err();
        assert_eq!(
            err,
            CoreError::FileTooLarge {
                path: target,
                limit_bytes: 11,
            }
        );

        let entries: Vec<_> = fs::read_dir(dir.path().join("nested"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn swap_symlink_atomic_replaces_existing_symlink() {
        let dir = TempDir::new().unwrap();
        let link = dir.path().join("current");

        swap_symlink_atomic(&link, Path::new("versions/1.0.0")).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("versions/1.0.0"));

        swap_symlink_atomic(&link, Path::new("versions/1.1.0")).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("versions/1.1.0"));
    }

    #[test]
    fn component_lock_detects_contention_and_releases_on_drop() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();

        let lock = ComponentLock::try_acquire(&paths, ComponentId::Xtool).unwrap();
        assert_eq!(lock.component(), ComponentId::Xtool);

        let contended = ComponentLock::try_acquire(&paths, ComponentId::Xtool).unwrap_err();
        assert!(matches!(
            contended,
            CoreError::LockContended {
                component: ComponentId::Xtool,
                ..
            }
        ));

        // Different component locks stay independent.
        let other = ComponentLock::try_acquire(&paths, ComponentId::Swift).unwrap();
        assert_eq!(other.component(), ComponentId::Swift);

        drop(lock);
        let reacquired = ComponentLock::try_acquire(&paths, ComponentId::Xtool).unwrap();
        assert_eq!(reacquired.component(), ComponentId::Xtool);
    }
}
