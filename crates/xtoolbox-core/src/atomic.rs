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

/// Metadata recorded inside an advisory lock file while held.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LockHolderInfo {
    /// Owning process ID, if recorded in the lock file.
    pub pid: Option<u32>,
    /// Short sanitized command summary recorded by the lock holder.
    pub command: Option<String>,
}

const LOCK_META_BYTES_MAX: u64 = 1024;
const LOCK_CMD_CHARS_MAX: usize = 64;

/// Reads bounded lock-holder metadata (`pid=` / `cmd=`) from `path` without truncating it.
#[must_use]
pub fn read_lock_holder(path: &Path) -> LockHolderInfo {
    use std::io::Read as _;

    let Ok(meta) = fs::symlink_metadata(path) else {
        return LockHolderInfo::default();
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return LockHolderInfo::default();
    }
    let Ok(file) = File::open(path) else {
        return LockHolderInfo::default();
    };
    let mut bytes = Vec::new();
    if file
        .take(LOCK_META_BYTES_MAX)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return LockHolderInfo::default();
    }
    parse_lock_holder_bytes(&bytes)
}

fn parse_lock_holder_bytes(bytes: &[u8]) -> LockHolderInfo {
    let text = String::from_utf8_lossy(bytes);
    let mut info = LockHolderInfo::default();
    for line in text.lines() {
        if let Some(raw_pid) = line.strip_prefix("pid=") {
            info.pid = raw_pid.trim().parse::<u32>().ok();
        } else if let Some(raw_cmd) = line.strip_prefix("cmd=") {
            let clean = sanitize_lock_command(raw_cmd);
            if !clean.is_empty() {
                info.command = Some(clean);
            }
        }
    }
    info
}

fn sanitize_lock_command(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(LOCK_CMD_CHARS_MAX)
        .collect()
}

/// Returns a bounded, non-secret summary of the running process command for lock diagnostics.
#[must_use]
pub(crate) fn current_process_command_label() -> String {
    use std::io::Read as _;

    if let Ok(file) = File::open("/proc/self/cmdline") {
        let mut raw = Vec::new();
        if file.take(512).read_to_end(&mut raw).is_ok() && !raw.is_empty() {
            let summary = summarize_cmdline_bytes(&raw);
            if !summary.is_empty() {
                return summary;
            }
        }
    }
    let fallback = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| String::from("xtoolbox"));
    let clean = sanitize_lock_command(&fallback);
    if clean.is_empty() {
        String::from("xtoolbox")
    } else {
        clean
    }
}

fn summarize_cmdline_bytes(raw: &[u8]) -> String {
    let mut parts = Vec::new();
    for (idx, chunk) in raw.split(|b| *b == 0).enumerate() {
        if chunk.is_empty() || parts.len() >= 3 {
            break;
        }
        let token = String::from_utf8_lossy(chunk);
        if idx == 0 {
            let base = Path::new(token.as_ref())
                .file_name()
                .map_or_else(|| token.as_ref(), |n| n.to_str().unwrap_or("xtoolbox"));
            parts.push(base.to_owned());
        } else if !token.starts_with('-')
            && !token.contains('/')
            && !token.contains('@')
            && !token.contains(':')
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            parts.push(token.into_owned());
        } else {
            break;
        }
    }
    sanitize_lock_command(&parts.join(" "))
}

pub(crate) fn write_lock_metadata(file: &mut File) {
    use std::io::{Seek as _, SeekFrom, Write as _};

    let pid = std::process::id();
    let cmd = current_process_command_label();
    let payload = format!("pid={pid}\ncmd={cmd}\n");
    if file.seek(SeekFrom::Start(0)).is_ok() && file.set_len(0).is_ok() {
        drop(file.write_all(payload.as_bytes()));
        drop(file.flush());
    }
}

/// Formats the contention status line emitted on `stderr` before blocking on `path`.
#[must_use]
pub fn format_waiting_for_lock_message(path: &Path, holder: &LockHolderInfo) -> String {
    match holder.pid {
        Some(pid) => format!("waiting for lock {} (held by PID {pid})...", path.display()),
        None => format!(
            "waiting for lock {} (held by another process)...",
            path.display()
        ),
    }
}

/// Formats a fast-fail error message when lock acquisition fails under `--no-wait`.
#[must_use]
pub fn format_lock_held_error(path: &Path, holder: &LockHolderInfo) -> String {
    match (holder.pid, holder.command.as_deref()) {
        (Some(pid), Some(cmd)) => format!(
            "lock {} is held by PID {pid} ({cmd}); retry or omit --no-wait",
            path.display()
        ),
        (Some(pid), None) => format!(
            "lock {} is held by PID {pid}; retry or omit --no-wait",
            path.display()
        ),
        _ => format!(
            "lock {} is held by another process; retry or omit --no-wait",
            path.display()
        ),
    }
}

/// Acquires an exclusive advisory lock at `path`, recording PID metadata after acquisition.
///
/// When `wait` is `true` and another holder blocks acquisition, emits a diagnostic notice
/// identifying the holding PID (if available) to `notice_writer` (or `stderr`) before blocking.
///
/// # Errors
///
/// Returns [`CoreError::Io`] on parent creation, open, or OS locking failures.
pub(crate) fn acquire_lock_file_with_notice(
    path: &Path,
    wait: bool,
    notice_writer: Option<&mut dyn Write>,
) -> Result<Result<File, LockHolderInfo>, CoreError> {
    use std::fs::TryLockError;
    use std::io::Write as _;

    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|err| CoreError::io("open advisory lock", path, &err))?;
    match file.try_lock() {
        Ok(()) => {
            write_lock_metadata(&mut file);
            Ok(Ok(file))
        }
        Err(TryLockError::WouldBlock) => {
            let holder = read_lock_holder(path);
            if !wait {
                return Ok(Err(holder));
            }
            let notice = format_waiting_for_lock_message(path, &holder);
            if let Some(writer) = notice_writer {
                drop(writeln!(writer, "{notice}"));
                drop(writer.flush());
            } else {
                let mut stderr = std::io::stderr();
                drop(writeln!(stderr, "{notice}"));
                drop(stderr.flush());
            }
            file.lock()
                .map_err(|err| CoreError::io("acquire advisory lock", path, &err))?;
            write_lock_metadata(&mut file);
            Ok(Ok(file))
        }
        Err(TryLockError::Error(err)) => {
            Err(CoreError::io("try acquire advisory lock", path, &err))
        }
    }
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
        drop(self.file.set_len(0));
        if self.file.unlock().is_err() {}
    }
}

impl ComponentLock {
    /// Acquires an exclusive advisory lock for `component`, emitting contention info on `stderr`
    /// if another `xtoolbox` process currently holds it before blocking.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] if the lock file cannot be opened or locked.
    pub fn acquire(paths: &ToolboxPaths, component: ComponentId) -> Result<Self, CoreError> {
        Self::acquire_with_wait(paths, component, true, None)
    }

    /// Acquires an exclusive advisory lock for `component` with explicit blocking policy and
    /// optional contention writer.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::LockContended`] when `wait == false` and the lock is busy, or
    /// [`CoreError::Io`] on OS errors.
    pub fn acquire_with_wait(
        paths: &ToolboxPaths,
        component: ComponentId,
        wait: bool,
        stderr: Option<&mut dyn Write>,
    ) -> Result<Self, CoreError> {
        let path = paths.component_lock_path(component);
        match acquire_lock_file_with_notice(&path, wait, stderr)? {
            Ok(file) => Ok(Self {
                file,
                component,
                path,
            }),
            Err(_) => Err(CoreError::LockContended { component, path }),
        }
    }

    /// Attempts to acquire an exclusive advisory lock without blocking.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::LockContended`] if another handle holds the lock, or
    /// [`CoreError::Io`] on OS errors.
    pub fn try_acquire(paths: &ToolboxPaths, component: ComponentId) -> Result<Self, CoreError> {
        Self::acquire_with_wait(paths, component, false, None)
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

    #[test]
    fn blocking_acquire_emits_waiting_notice_with_holder_pid_and_no_wait_fails_fast() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();

        let lock = ComponentLock::acquire(&paths, ComponentId::Xtool).unwrap();
        let holder = read_lock_holder(lock.path());
        assert_eq!(holder.pid, Some(std::process::id()));
        assert!(holder.command.is_some());

        // Fast-fail under wait == false never blocks and preserves holder PID metadata.
        let busy =
            ComponentLock::acquire_with_wait(&paths, ComponentId::Xtool, false, None).unwrap_err();
        assert!(matches!(busy, CoreError::LockContended { .. }));
        assert_eq!(read_lock_holder(lock.path()).pid, Some(std::process::id()));

        let lock_path = lock.path().to_path_buf();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            drop(lock);
        });

        let mut notice_buf = Vec::new();
        let waited = ComponentLock::acquire_with_wait(
            &paths,
            ComponentId::Xtool,
            true,
            Some(&mut notice_buf),
        )
        .unwrap();
        handle.join().unwrap();
        let notice = String::from_utf8(notice_buf).unwrap();
        assert!(notice.contains("waiting for lock"));
        assert!(notice.contains(&lock_path.display().to_string()));
        assert!(notice.contains(&format!("(held by PID {})...", std::process::id())));
        drop(waited);
        assert_eq!(read_lock_holder(&lock_path).pid, None);
    }
}
