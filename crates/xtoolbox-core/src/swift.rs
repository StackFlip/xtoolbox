//! Internal Swift toolchain provider abstraction (ADR-002).
//!
//! In v1, `xtoolbox` always manages Swift via an isolated `swiftly` installation
//! under `DATA/tools/swift/{home,bin}` (`SWIFTLY_HOME_DIR` / `SWIFTLY_BIN_DIR`)
//! and never checks for or defers to a system Swift toolchain. Keeping this
//! behind [`SwiftProvider`] allows replacing `swiftly` with a native Rust
//! downloader later without altering any CLI surface.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::atomic::{ensure_dir, remove_file_best_effort};
use crate::paths::ToolboxPaths;
use crate::{CoreError, validate_version_str};

/// Environment variable isolating `swiftly`'s home directory inside `xtoolbox`.
pub const ENV_SWIFTLY_HOME_DIR: &str = "SWIFTLY_HOME_DIR";

/// Environment variable isolating `swiftly`'s shim/bin directory inside `xtoolbox`.
pub const ENV_SWIFTLY_BIN_DIR: &str = "SWIFTLY_BIN_DIR";

/// Timeout in seconds for `swiftly` bootstrap and `use` / smoke-check subprocesses.
pub const SUBPROCESS_TIMEOUT_SECS: u64 = 60;

/// Timeout in seconds for `swiftly install` toolchain downloads and unpacking (2 hours).
pub const SWIFT_INSTALL_TIMEOUT_SECS: u64 = 7_200;

/// Maximum bytes read from `/etc/os-release` or `/usr/lib/os-release`.
#[cfg(target_os = "linux")]
const OS_RELEASE_BYTES_MAX: u64 = 65_536;

/// Maximum binary size accepted when copying `swiftly` into `DATA/tools/swift/bin` (128 MiB).
pub const SWIFTLY_BINARY_BYTES_MAX: u64 = 128 * 1024 * 1024;

/// Timeout in seconds for non-fatal post-install `xtool sdk status` hooks.
pub const POST_INSTALL_HOOK_TIMEOUT_SECS: u64 = 15;

/// Maximum bytes captured per stream (`stdout` / `stderr`) from a bounded subprocess.
pub const SUBPROCESS_OUTPUT_BYTES_MAX: usize = 65_536;

const SUBPROCESS_POLL_INTERVAL_MS: u64 = 20;
const STREAM_DRAIN_JOIN_TIMEOUT_SECS: u64 = 2;
const SPAWN_ETXTBSY_RETRIES_MAX: usize = 5;
const COPY_BUFFER_BYTES: usize = 65_536;

static SWIFT_COPY_NONCE: AtomicU64 = AtomicU64::new(0);

/// Result of running a subprocess with bounded output capture and wall-clock timeout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedProcessOutput {
    /// `true` only when the process exited with code 0 and did not time out.
    pub success: bool,
    /// Exit status code when the process terminated normally.
    pub exit_code: Option<i32>,
    /// Bounded UTF-8 lossy `stdout` captured from the process.
    pub stdout: String,
    /// Bounded UTF-8 lossy `stderr` captured from the process.
    pub stderr: String,
    /// `true` when the process exceeded its wall-clock timeout and was killed.
    pub timed_out: bool,
}

/// Runs `command` with null `stdin`, piped `stdout`/`stderr`, a hard output cap,
/// and a bounded `try_wait()` timeout loop (killing the child on timeout).
///
/// # Errors
///
/// Returns [`CoreError::Io`] if spawning or waiting on the process fails.
///
/// # Panics
///
/// Panics if `timeout_secs == 0`.
pub fn run_command_bounded(
    command: &mut Command,
    timeout_secs: u64,
) -> Result<BoundedProcessOutput, CoreError> {
    assert!(timeout_secs >= 1);
    let program = command.get_program().to_string_lossy().into_owned();
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = spawn_with_etxtbsy_retry(command, &program)?;

    let stdout_pipe = child.stdout.take().map(spawn_stream_drainer);
    let stderr_pipe = child.stderr.take().map(spawn_stream_drainer);

    let (final_status, timed_out) = wait_child_bounded(&mut child, &program, timeout_secs)?;

    let drain_wait = Duration::from_secs(STREAM_DRAIN_JOIN_TIMEOUT_SECS);
    let stdout_bytes = collect_drained_stream(stdout_pipe, drain_wait);
    let stderr_bytes = collect_drained_stream(stderr_pipe, drain_wait);

    let exit_code = final_status.and_then(|status| status.code());
    let success = !timed_out && final_status.is_some_and(|status| status.success());

    Ok(BoundedProcessOutput {
        success,
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        timed_out,
    })
}

/// Prepends `prepend_dir` ahead of `existing_path` using platform `PATH` rules.
#[must_use]
pub fn build_isolated_path(prepend_dir: &Path, existing_path: Option<&OsStr>) -> OsString {
    let mut dirs = vec![prepend_dir.to_path_buf()];
    if let Some(existing) = existing_path {
        dirs.extend(std::env::split_paths(existing));
    }
    std::env::join_paths(dirs).unwrap_or_else(|_| prepend_dir.as_os_str().to_os_string())
}

/// Abstraction over how `xtoolbox` locates and configures its managed Swift toolchain.
pub trait SwiftProvider: std::fmt::Debug {
    /// Short identifier of this provider implementation (for diagnostics and `--json`).
    fn provider_name(&self) -> &'static str;

    /// Path to the managed `swift` executable inside `xtoolbox`'s store.
    fn swift_binary_path(&self, paths: &ToolboxPaths) -> PathBuf;

    /// Directory prepended to `PATH` when invoking `xtool` or `xtoolbox swift`.
    fn path_prepend_dir(&self, paths: &ToolboxPaths) -> PathBuf;

    /// Environment variables exported to isolate the provider from host state.
    fn env_pairs(&self, paths: &ToolboxPaths) -> Vec<(&'static str, PathBuf)>;
}

/// v1 Swift provider backed by an isolated `swiftly` installation under `DATA/tools/swift`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IsolatedSwiftlyProvider;

impl IsolatedSwiftlyProvider {
    /// Path where the isolated `swiftly` binary itself is installed.
    #[must_use]
    pub fn swiftly_binary_path(paths: &ToolboxPaths) -> PathBuf {
        paths.swiftly_bin_dir().join("swiftly")
    }

    /// Path to `swiftly`'s isolated configuration file under `SWIFTLY_HOME_DIR`.
    #[must_use]
    pub fn swiftly_config_path(paths: &ToolboxPaths) -> PathBuf {
        paths.swiftly_home_dir().join("config.json")
    }

    /// Copies a verified `swiftly` binary into `DATA/tools/swift/bin/swiftly` (mode `0o755`)
    /// and initializes `SWIFTLY_HOME_DIR` without touching user shell profiles.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::SwiftProvisionFailed`] or [`CoreError::Io`] on failure.
    pub fn bootstrap_swiftly(
        self,
        paths: &ToolboxPaths,
        staged_swiftly_binary: &Path,
    ) -> Result<PathBuf, CoreError> {
        if !staged_swiftly_binary.is_file() {
            return Err(CoreError::SwiftProvisionFailed {
                message: format!(
                    "staged swiftly binary '{}' does not exist",
                    staged_swiftly_binary.display()
                ),
            });
        }
        ensure_dir(&paths.swiftly_home_dir())?;
        ensure_dir(&paths.swiftly_bin_dir())?;

        let dest = Self::swiftly_binary_path(paths);
        copy_executable_atomic(staged_swiftly_binary, &dest)?;

        if !Self::swiftly_config_path(paths).is_file() {
            let fallback = detect_host_swiftly_platform_fallback();
            self.init_swiftly_with_fallback(paths, fallback)?;
        }
        Ok(dest)
    }

    fn init_swiftly_with_fallback(
        self,
        paths: &ToolboxPaths,
        fallback_platform: Option<&str>,
    ) -> Result<(), CoreError> {
        let Err(err) = self.run_swiftly(
            paths,
            &[
                "init",
                "--assume-yes",
                "--no-modify-profile",
                "--skip-install",
            ],
            SUBPROCESS_TIMEOUT_SECS,
        ) else {
            return Ok(());
        };
        if let Some(platform) = fallback_platform
            && let CoreError::SwiftProvisionFailed { ref message } = err
            && message
                .to_ascii_lowercase()
                .contains("unsupported linux platform")
        {
            let _ = self.run_swiftly(
                paths,
                &[
                    "init",
                    "--platform",
                    platform,
                    "--assume-yes",
                    "--no-modify-profile",
                    "--skip-install",
                ],
                SUBPROCESS_TIMEOUT_SECS,
            )?;
            return Ok(());
        }
        Err(err)
    }

    /// Runs isolated `swiftly install <version> --assume-yes` without altering the active toolchain.
    ///
    /// Returns the managed `swift` shim path under `SWIFTLY_BIN_DIR`; callers must
    /// activate `version` via [`Self::use_swift_toolchain`] before invoking `swift`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVersion`], [`CoreError::SwiftProvisionFailed`], or [`CoreError::Io`].
    pub fn install_swift_toolchain(
        self,
        paths: &ToolboxPaths,
        version: &str,
    ) -> Result<PathBuf, CoreError> {
        validate_version_str(version)?;
        ensure_swiftly_present(paths)?;

        self.run_swiftly(
            paths,
            &["install", version, "--assume-yes"],
            SWIFT_INSTALL_TIMEOUT_SECS,
        )?;
        Ok(self.swift_binary_path(paths))
    }

    /// Switches the active isolated Swift toolchain via `swiftly use --global-default <version>`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVersion`], [`CoreError::SwiftProvisionFailed`], or [`CoreError::Io`].
    pub fn use_swift_toolchain(self, paths: &ToolboxPaths, version: &str) -> Result<(), CoreError> {
        validate_version_str(version)?;
        ensure_swiftly_present(paths)?;
        self.run_swiftly(
            paths,
            &["use", "--global-default", version],
            SUBPROCESS_TIMEOUT_SECS,
        )?;
        let swift_bin = self.swift_binary_path(paths);
        if !swift_bin.is_file() {
            return Err(CoreError::SwiftProvisionFailed {
                message: format!(
                    "swiftly use '--global-default {version}' completed without creating '{}'",
                    swift_bin.display()
                ),
            });
        }
        Ok(())
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "subprocess seam: inherits host PATH while prepending isolated swiftly bin dir"
    )]
    fn run_swiftly(
        self,
        paths: &ToolboxPaths,
        args: &[&str],
        timeout_secs: u64,
    ) -> Result<BoundedProcessOutput, CoreError> {
        let swiftly_bin = Self::swiftly_binary_path(paths);
        let swiftly_home = paths.swiftly_home_dir();
        ensure_dir(&swiftly_home)?;

        let mut command = Command::new(&swiftly_bin);
        command.args(args);
        command.current_dir(&swiftly_home);
        command.env(
            "PATH",
            build_isolated_path(
                &self.path_prepend_dir(paths),
                std::env::var_os("PATH").as_deref(),
            ),
        );
        for (key, value) in self.env_pairs(paths) {
            command.env(key, value);
        }

        let result = run_command_bounded(&mut command, timeout_secs)?;
        if result.timed_out {
            return Err(CoreError::SwiftProvisionFailed {
                message: format!(
                    "'swiftly {}' timed out after {timeout_secs}s",
                    args.join(" ")
                ),
            });
        }
        if !result.success {
            let detail = summarize_failure_output(&result);
            return Err(CoreError::SwiftProvisionFailed {
                message: format!(
                    "'swiftly {}' failed (code {:?}): {detail}",
                    args.join(" "),
                    result.exit_code
                ),
            });
        }
        Ok(result)
    }
}

impl SwiftProvider for IsolatedSwiftlyProvider {
    fn provider_name(&self) -> &'static str {
        "isolated-swiftly"
    }

    fn swift_binary_path(&self, paths: &ToolboxPaths) -> PathBuf {
        paths.swiftly_bin_dir().join("swift")
    }

    fn path_prepend_dir(&self, paths: &ToolboxPaths) -> PathBuf {
        paths.swiftly_bin_dir()
    }

    fn env_pairs(&self, paths: &ToolboxPaths) -> Vec<(&'static str, PathBuf)> {
        let home_dir = paths.swiftly_home_dir();
        let bin_dir = paths.swiftly_bin_dir();
        assert!(home_dir.is_absolute());
        assert!(bin_dir.is_absolute());
        vec![
            (ENV_SWIFTLY_HOME_DIR, home_dir),
            (ENV_SWIFTLY_BIN_DIR, bin_dir),
        ]
    }
}

fn ensure_swiftly_present(paths: &ToolboxPaths) -> Result<(), CoreError> {
    let swiftly_bin = IsolatedSwiftlyProvider::swiftly_binary_path(paths);
    if !swiftly_bin.is_file() {
        return Err(CoreError::SwiftProvisionFailed {
            message: format!(
                "isolated swiftly binary not found at '{}'",
                swiftly_bin.display()
            ),
        });
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
#[derive(Default)]
struct OsReleaseFields {
    id_like: String,
    version_id: String,
    ubuntu_codename: String,
    debian_codename: String,
    version_codename: String,
}

fn detect_host_swiftly_platform_fallback() -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    {
        for path in ["/etc/os-release", "/usr/lib/os-release"] {
            if let Ok(file) = File::open(path) {
                let mut bytes = Vec::new();
                if file
                    .take(OS_RELEASE_BYTES_MAX)
                    .read_to_end(&mut bytes)
                    .is_ok()
                {
                    let text = String::from_utf8_lossy(&bytes);
                    return parse_swiftly_platform_fallback(&text);
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_swiftly_platform_fallback(os_release: &str) -> Option<&'static str> {
    let fields = extract_os_release_fields(os_release);
    if let Some(ubuntu) = map_ubuntu_codename(&fields.ubuntu_codename) {
        return Some(ubuntu);
    }
    if has_os_like_token(&fields.id_like, "ubuntu") {
        if let Some(ubuntu) = map_ubuntu_codename(&fields.version_codename) {
            return Some(ubuntu);
        }
        if let Some(ubuntu) = map_ubuntu_version(&fields.version_id) {
            return Some(ubuntu);
        }
    }
    if let Some(debian) = map_debian_codename(&fields.debian_codename) {
        return Some(debian);
    }
    if has_os_like_token(&fields.id_like, "debian")
        && let Some(debian) = map_debian_codename(&fields.version_codename)
    {
        return Some(debian);
    }
    if has_os_like_token(&fields.id_like, "rhel")
        && (fields.version_id == "9" || fields.version_id.starts_with("9."))
    {
        return Some("ubi9");
    }
    if has_os_like_token(&fields.id_like, "fedora") {
        return match fields.version_id.as_str() {
            "41" => Some("fedora41"),
            "39" => Some("fedora39"),
            _ => None,
        };
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn extract_os_release_fields(os_release: &str) -> OsReleaseFields {
    let mut fields = OsReleaseFields::default();
    for line in os_release.lines().take(256) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let value = strip_os_release_quotes(raw_val.trim())
            .trim()
            .to_ascii_lowercase();
        match raw_key.trim() {
            "ID_LIKE" => fields.id_like = value,
            "VERSION_ID" => fields.version_id = value,
            "UBUNTU_CODENAME" => fields.ubuntu_codename = value,
            "DEBIAN_CODENAME" => fields.debian_codename = value,
            "VERSION_CODENAME" => fields.version_codename = value,
            _ => {}
        }
    }
    fields
}

#[cfg(any(target_os = "linux", test))]
fn strip_os_release_quotes(raw: &str) -> &str {
    for quote in ['"', '\''] {
        if let Some(inner) = raw.strip_prefix(quote).and_then(|s| s.strip_suffix(quote)) {
            return inner;
        }
    }
    raw
}

#[cfg(any(target_os = "linux", test))]
fn has_os_like_token(id_like: &str, needle: &str) -> bool {
    id_like.split_whitespace().any(|tok| tok == needle)
}

#[cfg(any(target_os = "linux", test))]
fn map_ubuntu_codename(codename: &str) -> Option<&'static str> {
    match codename {
        "resolute" => Some("ubuntu26.04"),
        "noble" => Some("ubuntu24.04"),
        "jammy" => Some("ubuntu22.04"),
        "focal" => Some("ubuntu20.04"),
        "bionic" => Some("ubuntu18.04"),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", test))]
fn map_ubuntu_version(version_id: &str) -> Option<&'static str> {
    match version_id {
        "26.04" => Some("ubuntu26.04"),
        "24.04" => Some("ubuntu24.04"),
        "22.04" => Some("ubuntu22.04"),
        "20.04" => Some("ubuntu20.04"),
        "18.04" => Some("ubuntu18.04"),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", test))]
fn map_debian_codename(codename: &str) -> Option<&'static str> {
    match codename {
        "trixie" => Some("debian13"),
        "bookworm" => Some("debian12"),
        _ => None,
    }
}

fn spawn_with_etxtbsy_retry(command: &mut Command, program: &str) -> Result<Child, CoreError> {
    let mut backoff_ms: u64 = 10;
    for _ in 0..SPAWN_ETXTBSY_RETRIES_MAX {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = backoff_ms.saturating_mul(2);
            }
            Err(err) => return Err(CoreError::io("spawn subprocess", Path::new(program), &err)),
        }
    }
    command
        .spawn()
        .map_err(|err| CoreError::io("spawn subprocess", Path::new(program), &err))
}

type StreamDrainerHandle = (Arc<Mutex<Vec<u8>>>, mpsc::Receiver<()>);

fn spawn_stream_drainer<R: Read + Send + 'static>(pipe: R) -> StreamDrainerHandle {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let buf_bg = Arc::clone(&buf);
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        drain_stream_bounded(pipe, SUBPROCESS_OUTPUT_BYTES_MAX, &buf_bg);
        if let Err(_err) = tx.send(()) {}
    });
    (buf, rx)
}

fn collect_drained_stream(handle: Option<StreamDrainerHandle>, wait: Duration) -> Vec<u8> {
    let Some((buf, rx)) = handle else {
        return Vec::new();
    };
    if let Err(_err) = rx.recv_timeout(wait) {}
    buf.lock()
        .map_or_else(|_| Vec::new(), |guard| guard.clone())
}

fn drain_stream_bounded<R: Read>(mut reader: R, limit_bytes: usize, captured: &Mutex<Vec<u8>>) {
    let mut buf = [0u8; 4096];
    loop {
        let read_count = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(count) => count,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let Ok(mut guard) = captured.lock() else {
            continue;
        };
        let remaining = limit_bytes.saturating_sub(guard.len());
        let take = read_count.min(remaining);
        if take > 0
            && let Some(slice) = buf.get(..take)
        {
            guard.extend_from_slice(slice);
        }
    }
}

fn terminate_child_best_effort(child: &mut Child) {
    if let Err(_err) = child.kill() {}
    if let Err(_err) = child.wait() {}
}

fn wait_child_bounded(
    child: &mut Child,
    program: &str,
    timeout_secs: u64,
) -> Result<(Option<ExitStatus>, bool), CoreError> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let max_polls = timeout_secs
        .saturating_mul(1_000)
        .div_ceil(SUBPROCESS_POLL_INTERVAL_MS)
        .saturating_add(4);

    for _ in 0..max_polls {
        match child.try_wait() {
            Ok(Some(status)) => return Ok((Some(status), false)),
            Ok(None) => {
                if Instant::now() >= deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(SUBPROCESS_POLL_INTERVAL_MS));
            }
            Err(err) => {
                terminate_child_best_effort(child);
                return Err(CoreError::io("wait subprocess", Path::new(program), &err));
            }
        }
    }

    terminate_child_best_effort(child);
    Ok((None, true))
}

fn copy_executable_atomic(source: &Path, dest: &Path) -> Result<(), CoreError> {
    if let (Ok(left), Ok(right)) = (fs::canonicalize(source), fs::canonicalize(dest))
        && left == right
    {
        set_executable_mode(dest)?;
        return Ok(());
    }

    let parent = dest.parent().ok_or_else(|| CoreError::Io {
        operation: "resolve swiftly bin parent",
        path: dest.to_path_buf(),
        message: String::from("destination path has no parent directory"),
    })?;
    ensure_dir(parent)?;

    let seq = SWIFT_COPY_NONCE.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".swiftly.tmp.{}.{seq}", std::process::id()));
    if let Err(err) = stream_copy_sync(source, &temp) {
        remove_file_best_effort(&temp);
        return Err(err);
    }
    if let Err(err) = set_executable_mode(&temp) {
        remove_file_best_effort(&temp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&temp, dest) {
        remove_file_best_effort(&temp);
        return Err(CoreError::io("install swiftly binary", dest, &err));
    }
    Ok(())
}

fn stream_copy_sync(source: &Path, temp: &Path) -> Result<(), CoreError> {
    let src_meta =
        fs::metadata(source).map_err(|err| CoreError::io("stat swiftly", source, &err))?;
    if src_meta.len() > SWIFTLY_BINARY_BYTES_MAX {
        return Err(CoreError::FileTooLarge {
            path: source.to_path_buf(),
            limit_bytes: SWIFTLY_BINARY_BYTES_MAX,
        });
    }
    let mut src = File::open(source).map_err(|err| CoreError::io("open swiftly", source, &err))?;
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temp)
        .map_err(|err| CoreError::io("create temp swiftly", temp, &err))?;

    let mut copied: u64 = 0;
    let mut buffer = vec![0u8; COPY_BUFFER_BYTES];
    loop {
        let count = src
            .read(&mut buffer)
            .map_err(|err| CoreError::io("read swiftly", source, &err))?;
        if count == 0 {
            break;
        }
        copied = copied.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        if copied > SWIFTLY_BINARY_BYTES_MAX {
            return Err(CoreError::FileTooLarge {
                path: source.to_path_buf(),
                limit_bytes: SWIFTLY_BINARY_BYTES_MAX,
            });
        }
        let slice = buffer.get(..count).unwrap_or(&[]);
        dst.write_all(slice)
            .map_err(|err| CoreError::io("write temp swiftly", temp, &err))?;
    }
    dst.sync_all()
        .map_err(|err| CoreError::io("sync temp swiftly", temp, &err))
}

fn set_executable_mode(path: &Path) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|err| CoreError::io("chmod swiftly", path, &err))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn summarize_failure_output(output: &BoundedProcessOutput) -> String {
    let raw = if output.stderr.trim().is_empty() {
        output.stdout.trim()
    } else {
        output.stderr.trim()
    };
    if raw.is_empty() {
        return String::from("no diagnostic output");
    }
    raw.chars().take(240).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::EnvSnapshot;
    use tempfile::TempDir;

    fn write_fake_swiftly_script(path: &Path) {
        let script = r#"#!/bin/sh
set -eu
log="${SWIFTLY_HOME_DIR}/calls.log"
mkdir -p "${SWIFTLY_HOME_DIR}" "${SWIFTLY_BIN_DIR}"
printf '%s|%s|%s|%s\n' "${SWIFTLY_HOME_DIR}" "${SWIFTLY_BIN_DIR}" "$PWD" "$*" >> "$log"
case "${1:-}" in
  init)
    printf '{"initialized":true}\n' > "${SWIFTLY_HOME_DIR}/config.json"
    ;;
  install)
    ver="${2:-unknown}"
    if [ "$ver" = "broken" ]; then
      echo "download failed" >&2
      exit 1
    fi
    : > "${SWIFTLY_HOME_DIR}/installed-${ver}"
    ;;
  use)
    ver=""
    for arg in "$@"; do
      case "$arg" in
        -*) ;;
        use) ;;
        *) ver="$arg" ;;
      esac
    done
    cat > "${SWIFTLY_BIN_DIR}/swift" <<EOF
#!/bin/sh
echo "Swift version ${ver}"
EOF
    chmod 0755 "${SWIFTLY_BIN_DIR}/swift"
    ;;
  *)
    exit 1
    ;;
esac
"#;
        fs::write(path, script).unwrap();
    }

    #[test]
    fn isolated_swiftly_stays_inside_xtoolbox_data_dir() {
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(PathBuf::from("/tmp/xt-isolated")),
            ..EnvSnapshot::default()
        })
        .unwrap();

        let provider = IsolatedSwiftlyProvider;
        assert_eq!(provider.provider_name(), "isolated-swiftly");
        assert_eq!(
            provider.swift_binary_path(&paths),
            Path::new("/tmp/xt-isolated/data/tools/swift/bin/swift")
        );
        assert_eq!(
            IsolatedSwiftlyProvider::swiftly_binary_path(&paths),
            Path::new("/tmp/xt-isolated/data/tools/swift/bin/swiftly")
        );
        let envs = provider.env_pairs(&paths);
        assert_eq!(
            envs,
            vec![
                (
                    ENV_SWIFTLY_HOME_DIR,
                    PathBuf::from("/tmp/xt-isolated/data/tools/swift/home")
                ),
                (
                    ENV_SWIFTLY_BIN_DIR,
                    PathBuf::from("/tmp/xt-isolated/data/tools/swift/bin")
                ),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn bootstrap_install_and_use_isolate_swiftly_and_skip_reinit() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let staged = dir.path().join("staged-swiftly");
        write_fake_swiftly_script(&staged);

        let provider = IsolatedSwiftlyProvider;
        let installed_swiftly = provider.bootstrap_swiftly(&paths, &staged).unwrap();
        let mode = fs::metadata(&installed_swiftly)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
        assert!(IsolatedSwiftlyProvider::swiftly_config_path(&paths).is_file());

        // Second bootstrap skips init because config.json already exists.
        provider.bootstrap_swiftly(&paths, &staged).unwrap();

        let swift_bin = provider.install_swift_toolchain(&paths, "6.4.0").unwrap();
        assert!(!swift_bin.exists());
        provider.use_swift_toolchain(&paths, "6.3.0").unwrap();
        assert!(swift_bin.is_file());

        let log = fs::read_to_string(paths.swiftly_home_dir().join("calls.log")).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 3);
        let expected_pwd = fs::canonicalize(paths.swiftly_home_dir())
            .unwrap()
            .display()
            .to_string();
        assert!(
            lines
                .iter()
                .all(|l| l.contains(&format!("|{expected_pwd}|")))
        );
        assert!(lines[0].ends_with("|init --assume-yes --no-modify-profile --skip-install"));
        assert!(lines[1].ends_with("|install 6.4.0 --assume-yes"));
        assert!(!lines[1].contains("--use"));
        assert!(lines[2].ends_with("|use --global-default 6.3.0"));
    }

    #[cfg(unix)]
    #[test]
    fn drainer_handles_grandchild_inheriting_fd_without_hanging() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "(sleep 5) >/dev/null 2>&1 & echo fast"]);
        let out = run_command_bounded(&mut cmd, 2).unwrap();
        assert!(out.success);
        assert_eq!(out.stdout.trim(), "fast");

        let mut leak_fd = Command::new("/bin/sh");
        leak_fd.args(["-c", "sleep 5 & echo ok"]);
        let out_leak = run_command_bounded(&mut leak_fd, 2).unwrap();
        assert!(out_leak.success);
        assert_eq!(out_leak.stdout.trim(), "ok");
    }

    #[cfg(unix)]
    #[test]
    fn swiftly_errors_and_subprocess_timeout_are_bounded() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let provider = IsolatedSwiftlyProvider;

        assert!(matches!(
            provider.bootstrap_swiftly(&paths, &dir.path().join("missing")),
            Err(CoreError::SwiftProvisionFailed { .. })
        ));
        assert!(matches!(
            provider.use_swift_toolchain(&paths, "6.4.0"),
            Err(CoreError::SwiftProvisionFailed { .. })
        ));

        let staged = dir.path().join("staged-swiftly");
        write_fake_swiftly_script(&staged);
        provider.bootstrap_swiftly(&paths, &staged).unwrap();
        assert!(matches!(
            provider.install_swift_toolchain(&paths, "broken"),
            Err(CoreError::SwiftProvisionFailed { .. })
        ));

        let mut slow = Command::new("/bin/sh");
        slow.args(["-c", "sleep 5"]);
        let out = run_command_bounded(&mut slow, 1).unwrap();
        assert!(out.timed_out);
        assert!(!out.success);
    }

    #[test]
    fn parses_swiftly_platform_fallback_for_linux_derivatives() {
        let pop =
            "ID=pop\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"24.04\"\nUBUNTU_CODENAME=noble\n";
        assert_eq!(parse_swiftly_platform_fallback(pop), Some("ubuntu24.04"));

        let mint = "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\nVERSION_CODENAME=wilma\nUBUNTU_CODENAME=noble\n";
        assert_eq!(parse_swiftly_platform_fallback(mint), Some("ubuntu24.04"));

        let ubuntu_ver_only = "ID=elementary\nID_LIKE=ubuntu\nVERSION_ID=\"22.04\"\n";
        assert_eq!(
            parse_swiftly_platform_fallback(ubuntu_ver_only),
            Some("ubuntu22.04")
        );

        let debian12 = "ID=lmde\nID_LIKE=debian\nDEBIAN_CODENAME=bookworm\n";
        assert_eq!(parse_swiftly_platform_fallback(debian12), Some("debian12"));

        let debian13 = "ID=custom\nID_LIKE=\"debian\"\nVERSION_CODENAME=trixie\n";
        assert_eq!(parse_swiftly_platform_fallback(debian13), Some("debian13"));

        let rocky9 = "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n";
        assert_eq!(parse_swiftly_platform_fallback(rocky9), Some("ubi9"));

        let fedora_deriv = "ID=nobara\nID_LIKE=fedora\nVERSION_ID=41\n";
        assert_eq!(
            parse_swiftly_platform_fallback(fedora_deriv),
            Some("fedora41")
        );

        let arch = "ID=arch\nID_LIKE=arch\n";
        assert_eq!(parse_swiftly_platform_fallback(arch), None);
        assert_eq!(parse_swiftly_platform_fallback(""), None);
    }

    #[cfg(unix)]
    #[test]
    fn bootstrap_retries_init_with_platform_fallback_on_unsupported_linux_platform() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let script = r#"#!/bin/sh
set -eu
mkdir -p "${SWIFTLY_HOME_DIR}"
printf '%s\n' "$*" >> "${SWIFTLY_HOME_DIR}/calls.log"
if [ "${1:-}" = "init" ] && [ "${2:-}" = "--platform" ]; then
  printf '{"platform":"%s"}\n' "$3" > "${SWIFTLY_HOME_DIR}/config.json"
  exit 0
fi
if [ "${1:-}" = "init" ]; then
  echo "Error: Unsupported Linux platform" >&2
  exit 1
fi
exit 1
"#;
        let swiftly_bin = IsolatedSwiftlyProvider::swiftly_binary_path(&paths);
        fs::create_dir_all(swiftly_bin.parent().unwrap()).unwrap();
        fs::write(&swiftly_bin, script).unwrap();
        set_executable_mode(&swiftly_bin).unwrap();

        let provider = IsolatedSwiftlyProvider;
        provider
            .init_swiftly_with_fallback(&paths, Some("ubuntu24.04"))
            .unwrap();
        assert!(IsolatedSwiftlyProvider::swiftly_config_path(&paths).is_file());
        let log = fs::read_to_string(paths.swiftly_home_dir().join("calls.log")).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(
            lines,
            vec![
                "init --assume-yes --no-modify-profile --skip-install",
                "init --platform ubuntu24.04 --assume-yes --no-modify-profile --skip-install",
            ]
        );

        // Without fallback platform, unsupported OS fails without retrying.
        remove_file_best_effort(&paths.swiftly_home_dir().join("calls.log"));
        assert!(matches!(
            provider.init_swiftly_with_fallback(&paths, None),
            Err(CoreError::SwiftProvisionFailed { .. })
        ));
        let log_no_fallback =
            fs::read_to_string(paths.swiftly_home_dir().join("calls.log")).unwrap();
        assert_eq!(log_no_fallback.lines().count(), 1);

        // Unrelated failure must not trigger --platform retry even when fallback exists.
        let err_script = "#!/bin/sh\nmkdir -p \"$SWIFTLY_HOME_DIR\"\necho \"$*\" >> \"$SWIFTLY_HOME_DIR/calls.log\"\necho 'permission denied' >&2\nexit 1\n";
        fs::write(&swiftly_bin, err_script).unwrap();
        set_executable_mode(&swiftly_bin).unwrap();
        remove_file_best_effort(&paths.swiftly_home_dir().join("calls.log"));
        assert!(matches!(
            provider.init_swiftly_with_fallback(&paths, Some("ubuntu24.04")),
            Err(CoreError::SwiftProvisionFailed { .. })
        ));
        let log_other = fs::read_to_string(paths.swiftly_home_dir().join("calls.log")).unwrap();
        assert_eq!(log_other.lines().count(), 1);
    }
}
