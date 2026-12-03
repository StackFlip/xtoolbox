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
use std::thread;
use std::time::{Duration, Instant};

use crate::atomic::ensure_dir;
use crate::paths::ToolboxPaths;
use crate::{CoreError, validate_version_str};

/// Environment variable isolating `swiftly`'s home directory inside `xtoolbox`.
pub const ENV_SWIFTLY_HOME_DIR: &str = "SWIFTLY_HOME_DIR";

/// Environment variable isolating `swiftly`'s shim/bin directory inside `xtoolbox`.
pub const ENV_SWIFTLY_BIN_DIR: &str = "SWIFTLY_BIN_DIR";

/// Timeout in seconds for `swiftly` provisioning and smoke-check subprocesses.
pub const SUBPROCESS_TIMEOUT_SECS: u64 = 60;

/// Timeout in seconds for non-fatal post-install `xtool sdk status` hooks.
pub const POST_INSTALL_HOOK_TIMEOUT_SECS: u64 = 15;

/// Maximum bytes captured per stream (`stdout` / `stderr`) from a bounded subprocess.
pub const SUBPROCESS_OUTPUT_BYTES_MAX: usize = 65_536;

const SUBPROCESS_POLL_INTERVAL_MS: u64 = 20;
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

    let mut child = command
        .spawn()
        .map_err(|err| CoreError::io("spawn subprocess", Path::new(&program), &err))?;

    let stdout_handle = child.stdout.take().map(spawn_stream_drainer);
    let stderr_handle = child.stderr.take().map(spawn_stream_drainer);

    let (final_status, timed_out) = wait_child_bounded(&mut child, &program, timeout_secs)?;

    let stdout_bytes = stdout_handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();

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
        &self,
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
            self.run_swiftly(
                paths,
                &[
                    "init",
                    "--assume-yes",
                    "--no-modify-profile",
                    "--skip-install",
                ],
                SUBPROCESS_TIMEOUT_SECS,
            )?;
        }
        Ok(dest)
    }

    /// Runs isolated `swiftly install <version> --assume-yes --use` and verifies `swift` exists.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVersion`], [`CoreError::SwiftProvisionFailed`], or [`CoreError::Io`].
    pub fn install_swift_toolchain(
        &self,
        paths: &ToolboxPaths,
        version: &str,
    ) -> Result<PathBuf, CoreError> {
        validate_version_str(version)?;
        ensure_swiftly_present(paths)?;

        self.run_swiftly(
            paths,
            &["install", version, "--assume-yes", "--use"],
            SUBPROCESS_TIMEOUT_SECS,
        )?;

        let swift_bin = self.swift_binary_path(paths);
        if !swift_bin.is_file() {
            return Err(CoreError::SwiftProvisionFailed {
                message: format!(
                    "swiftly install '{version}' completed without creating '{}'",
                    swift_bin.display()
                ),
            });
        }
        Ok(swift_bin)
    }

    /// Switches the active isolated Swift toolchain via `swiftly use <version>`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVersion`], [`CoreError::SwiftProvisionFailed`], or [`CoreError::Io`].
    pub fn use_swift_toolchain(
        &self,
        paths: &ToolboxPaths,
        version: &str,
    ) -> Result<(), CoreError> {
        validate_version_str(version)?;
        ensure_swiftly_present(paths)?;
        self.run_swiftly(paths, &["use", version], SUBPROCESS_TIMEOUT_SECS)?;
        Ok(())
    }

    fn run_swiftly(
        self,
        paths: &ToolboxPaths,
        args: &[&str],
        timeout_secs: u64,
    ) -> Result<BoundedProcessOutput, CoreError> {
        let swiftly_bin = Self::swiftly_binary_path(paths);
        let mut command = Command::new(&swiftly_bin);
        command.args(args);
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

fn spawn_stream_drainer<R: Read + Send + 'static>(pipe: R) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || drain_stream_bounded(pipe, SUBPROCESS_OUTPUT_BYTES_MAX))
}

fn drain_stream_bounded<R: Read>(mut reader: R, limit_bytes: usize) -> Vec<u8> {
    let mut captured = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(read_count) = reader.read(&mut buf) {
        if read_count == 0 {
            break;
        }
        let remaining = limit_bytes.saturating_sub(captured.len());
        if remaining > 0 {
            let take = read_count.min(remaining);
            if let Some(slice) = buf.get(..take) {
                captured.extend_from_slice(slice);
            }
        }
    }
    captured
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
                let _ = child.kill();
                let _ = child.wait();
                return Err(CoreError::io("wait subprocess", Path::new(program), &err));
            }
        }
    }

    let _ = child.kill();
    let _ = child.wait();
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
        let _ = fs::remove_file(&temp);
        return Err(err);
    }
    if let Err(err) = set_executable_mode(&temp) {
        let _ = fs::remove_file(&temp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&temp, dest) {
        let _ = fs::remove_file(&temp);
        return Err(CoreError::io("install swiftly binary", dest, &err));
    }
    Ok(())
}

fn stream_copy_sync(source: &Path, temp: &Path) -> Result<(), CoreError> {
    let mut src = File::open(source).map_err(|err| CoreError::io("open swiftly", source, &err))?;
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temp)
        .map_err(|err| CoreError::io("create temp swiftly", temp, &err))?;

    let mut buffer = vec![0u8; COPY_BUFFER_BYTES];
    loop {
        let count = src
            .read(&mut buffer)
            .map_err(|err| CoreError::io("read swiftly", source, &err))?;
        if count == 0 {
            break;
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
    use std::path::Path;
    use tempfile::TempDir;

    fn write_fake_swiftly_script(path: &Path) {
        let script = r#"#!/bin/sh
set -eu
log="${SWIFTLY_HOME_DIR}/calls.log"
mkdir -p "${SWIFTLY_HOME_DIR}" "${SWIFTLY_BIN_DIR}"
printf '%s|%s|%s\n' "${SWIFTLY_HOME_DIR}" "${SWIFTLY_BIN_DIR}" "$*" >> "$log"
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
    cat > "${SWIFTLY_BIN_DIR}/swift" <<EOF
#!/bin/sh
echo "Swift version ${ver}"
EOF
    chmod 0755 "${SWIFTLY_BIN_DIR}/swift"
    ;;
  use)
    ver="${2:-unknown}"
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
        assert!(swift_bin.is_file());
        provider.use_swift_toolchain(&paths, "6.3.0").unwrap();

        let log = fs::read_to_string(paths.swiftly_home_dir().join("calls.log")).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].ends_with("|init --assume-yes --no-modify-profile --skip-install"));
        assert!(lines[1].ends_with("|install 6.4.0 --assume-yes --use"));
        assert!(lines[2].ends_with("|use 6.3.0"));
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
}
