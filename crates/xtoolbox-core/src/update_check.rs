//! Throttled 24-hour background update check and `TTY`-only `stderr` notice formatting (ADR-002).

use std::env;
use std::fs::{self, File, OpenOptions};
use std::path::Path;

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::atomic::{ensure_dir, read_bounded, write_atomic};
use crate::downloader::DownloadClient;
use crate::manifest::Channel;
use crate::paths::ToolboxPaths;
use crate::{CoreError, validate_version_str};

/// Minimum interval between automatic update checks and `TTY` notices (24 hours).
pub const UPDATE_CHECK_CADENCE_SECS: u64 = 86_400;

/// Maximum size accepted when reading `CACHE/update-check.json` (16 KiB).
pub const UPDATE_CHECK_BYTES_MAX: u64 = 16_384;

/// Environment variable explicitly disabling background update checks and notices.
pub const ENV_NO_UPDATE_CHECK: &str = "XTOOLBOX_NO_UPDATE_CHECK";

/// Standard CI environment variable disabling background update checks and notices.
pub const ENV_CI: &str = "CI";

/// Persisted state in `CACHE/update-check.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckRecord {
    /// UNIX epoch timestamp (seconds) of the last completed manifest check.
    pub checked_at_unix: u64,
    /// Latest `xtoolbox` version observed in the verified manifest.
    pub latest_version: String,
    /// Manifest release channel queried.
    pub channel: Channel,
    /// UNIX epoch timestamp (seconds) when a `TTY` notice was last displayed.
    #[serde(default)]
    pub prompted_at_unix: Option<u64>,
}

/// Pure snapshot of update-check suppression environment variables.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UpdateCheckEnv {
    /// Value of `XTOOLBOX_NO_UPDATE_CHECK`, if present.
    pub no_update_check: Option<String>,
    /// Value of `CI`, if present.
    pub ci: Option<String>,
}

impl UpdateCheckEnv {
    /// Captures update-check suppression variables from the current process environment.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "process-boundary snapshot of update-check suppression env vars"
    )]
    pub fn from_process() -> Self {
        Self {
            no_update_check: env::var(ENV_NO_UPDATE_CHECK).ok(),
            ci: env::var(ENV_CI).ok(),
        }
    }
}

/// Outcome status of a throttled background update check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundCheckStatus {
    /// Contacted the manifest server, verified the signature, and updated `CACHE/update-check.json`.
    Checked,
    /// Skipped due to `XTOOLBOX_NO_UPDATE_CHECK` or `CI`.
    Suppressed,
    /// Skipped because the previous check occurred within [`UPDATE_CHECK_CADENCE_SECS`].
    Throttled,
}

/// Structured result returned by [`run_background_update_check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundCheckOutcome {
    /// Action taken during this background check invocation.
    pub status: BackgroundCheckStatus,
    /// Current cached update-check record after the check, if any.
    pub record: Option<UpdateCheckRecord>,
}

/// Returns `true` when `XTOOLBOX_NO_UPDATE_CHECK` or `CI` disables update checks and notices.
#[must_use]
pub fn is_update_check_suppressed(env_vars: &UpdateCheckEnv) -> bool {
    if let Some(raw) = &env_vars.no_update_check {
        let trimmed = raw.trim();
        if trimmed == "1"
            || trimmed.eq_ignore_ascii_case("true")
            || trimmed.eq_ignore_ascii_case("yes")
        {
            return true;
        }
    }
    if let Some(raw) = &env_vars.ci {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && trimmed != "0"
            && !trimmed.eq_ignore_ascii_case("false")
            && !trimmed.eq_ignore_ascii_case("no")
        {
            return true;
        }
    }
    false
}

/// Returns `true` when no check has occurred or `now_unix` is at least 24 hours past `checked_at_unix`.
#[must_use]
pub fn is_check_due(record: Option<&UpdateCheckRecord>, now_unix: u64) -> bool {
    let Some(existing) = record else {
        return true;
    };
    now_unix.saturating_sub(existing.checked_at_unix) >= UPDATE_CHECK_CADENCE_SECS
}

/// Returns `true` when no check has occurred for `channel` or the cadence window elapsed.
#[must_use]
pub fn is_check_due_for_channel(
    record: Option<&UpdateCheckRecord>,
    channel: Channel,
    now_unix: u64,
) -> bool {
    let Some(existing) = record else {
        return true;
    };
    if existing.channel != channel {
        return true;
    }
    now_unix.saturating_sub(existing.checked_at_unix) >= UPDATE_CHECK_CADENCE_SECS
}

/// Returns `true` when both versions parse as `SemVer` and `latest > current`.
#[must_use]
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let (Ok(cur), Ok(lat)) = (
        Version::parse(current.trim()),
        Version::parse(latest.trim()),
    ) else {
        return false;
    };
    lat > cur
}

/// Formats an update notice strictly for interactive `TTY` `stderr`, honoring suppression
/// and 24-hour prompt throttling.
#[must_use]
pub fn format_tty_notice(
    record: &UpdateCheckRecord,
    current_version: &str,
    is_stderr_tty: bool,
    env_vars: &UpdateCheckEnv,
    now_unix: u64,
) -> Option<String> {
    if !is_stderr_tty || is_update_check_suppressed(env_vars) {
        return None;
    }
    if !is_newer_version(current_version, &record.latest_version) {
        return None;
    }
    if record
        .prompted_at_unix
        .is_some_and(|ts| now_unix.saturating_sub(ts) < UPDATE_CHECK_CADENCE_SECS)
    {
        return None;
    }
    Some(format!(
        "xtoolbox {} is available (current: {current_version}, channel: {}). \
         Run 'xtoolbox update' to upgrade.",
        record.latest_version,
        record.channel.as_str()
    ))
}

/// Loads `CACHE/update-check.json` if present.
///
/// # Errors
///
/// Returns [`CoreError::Io`], [`CoreError::FileTooLarge`], [`CoreError::Json`],
/// or [`CoreError::InvalidVersion`] if the file exists and is malformed.
pub fn load_update_check_record(
    paths: &ToolboxPaths,
) -> Result<Option<UpdateCheckRecord>, CoreError> {
    let path = paths.update_check_path();
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = read_bounded(&path, UPDATE_CHECK_BYTES_MAX)?;
    let record: UpdateCheckRecord =
        serde_json::from_slice(&bytes).map_err(|err| CoreError::Json {
            context: "read update-check.json",
            message: err.to_string(),
        })?;
    validate_version_str(&record.latest_version)?;
    Ok(Some(record))
}

/// Atomically writes `record` to `CACHE/update-check.json`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidVersion`], [`CoreError::Json`], or [`CoreError::Io`].
pub fn save_update_check_record(
    paths: &ToolboxPaths,
    record: &UpdateCheckRecord,
) -> Result<(), CoreError> {
    validate_version_str(&record.latest_version)?;
    let bytes = serde_json::to_vec_pretty(record).map_err(|err| CoreError::Json {
        context: "encode update-check.json",
        message: err.to_string(),
    })?;
    write_atomic(&paths.update_check_path(), &bytes)
}

/// Records `prompted_at_unix = Some(now_unix)` in `CACHE/update-check.json`.
///
/// # Errors
///
/// Propagates save errors from [`save_update_check_record`].
pub fn mark_notice_prompted(
    paths: &ToolboxPaths,
    record: &UpdateCheckRecord,
    now_unix: u64,
) -> Result<(), CoreError> {
    let mut updated = record.clone();
    updated.prompted_at_unix = Some(now_unix);
    save_update_check_record(paths, &updated)
}

/// Performs a throttled background manifest check and persists `CACHE/update-check.json`.
///
/// Skips network I/O when suppressed by environment variables, when another process
/// already holds the non-blocking `update-check.lock`, or when an earlier check for
/// `channel` completed within [`UPDATE_CHECK_CADENCE_SECS`].
///
/// # Errors
///
/// Returns [`CoreError`] when fetching, verifying, locking, or saving fails.
pub fn run_background_update_check(
    paths: &ToolboxPaths,
    client: &DownloadClient,
    channel: Channel,
    manifest_url: &str,
    public_key: &str,
    env_vars: &UpdateCheckEnv,
    now_unix: u64,
) -> Result<BackgroundCheckOutcome, CoreError> {
    if is_update_check_suppressed(env_vars) {
        let existing = load_update_check_record(paths).ok().flatten();
        return Ok(BackgroundCheckOutcome {
            status: BackgroundCheckStatus::Suppressed,
            record: existing,
        });
    }

    let Some(_lock_file) = try_acquire_update_check_lock(paths)? else {
        let existing = load_update_check_record(paths).ok().flatten();
        return Ok(BackgroundCheckOutcome {
            status: BackgroundCheckStatus::Throttled,
            record: existing,
        });
    };

    let existing = load_update_check_record(paths).ok().flatten();
    if !is_check_due_for_channel(existing.as_ref(), channel, now_unix) {
        return Ok(BackgroundCheckOutcome {
            status: BackgroundCheckStatus::Throttled,
            record: existing,
        });
    }

    let manifest = client.fetch_and_verify_manifest(paths, manifest_url, public_key)?;
    let prompted_at_unix = existing.and_then(|prev| {
        (prev.latest_version == manifest.xtoolbox.version && prev.channel == manifest.channel)
            .then_some(prev.prompted_at_unix)
            .flatten()
    });
    let record = UpdateCheckRecord {
        checked_at_unix: now_unix,
        latest_version: manifest.xtoolbox.version,
        channel: manifest.channel,
        prompted_at_unix,
    };
    save_update_check_record(paths, &record)?;

    Ok(BackgroundCheckOutcome {
        status: BackgroundCheckStatus::Checked,
        record: Some(record),
    })
}

fn update_check_lock_path(paths: &ToolboxPaths) -> std::path::PathBuf {
    paths.locks_dir().join("update-check.lock")
}

struct UpdateCheckLockGuard(File);

impl Drop for UpdateCheckLockGuard {
    fn drop(&mut self) {
        if self.0.unlock().is_err() {}
    }
}

fn try_acquire_update_check_lock(
    paths: &ToolboxPaths,
) -> Result<Option<UpdateCheckLockGuard>, CoreError> {
    let locks_dir = paths.locks_dir();
    ensure_dir(&locks_dir)?;
    let path = update_check_lock_path(paths);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|err| CoreError::io("open update-check lock", &path, &err))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(UpdateCheckLockGuard(file))),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(err)) => Err(CoreError::io(
            "try acquire update-check lock",
            Path::new(&path),
            &err,
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Cursor, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use tempfile::TempDir;

    use super::*;
    use crate::downloader::DownloadConfig;
    use crate::paths::EnvSnapshot;

    #[test]
    fn suppression_cadence_and_tty_notice_rules() {
        assert!(!is_update_check_suppressed(&UpdateCheckEnv::default()));
        assert!(is_update_check_suppressed(&UpdateCheckEnv {
            no_update_check: Some("1".to_owned()),
            ci: None,
        }));
        assert!(is_update_check_suppressed(&UpdateCheckEnv {
            no_update_check: None,
            ci: Some("true".to_owned()),
        }));
        assert!(!is_update_check_suppressed(&UpdateCheckEnv {
            no_update_check: Some("0".to_owned()),
            ci: Some("false".to_owned()),
        }));

        let record = UpdateCheckRecord {
            checked_at_unix: 1_000_000,
            latest_version: "1.2.0".to_owned(),
            channel: Channel::Stable,
            prompted_at_unix: None,
        };
        assert!(is_check_due(None, 1_000_000));
        assert!(!is_check_due(
            Some(&record),
            1_000_000 + UPDATE_CHECK_CADENCE_SECS - 1
        ));
        assert!(is_check_due(
            Some(&record),
            1_000_000 + UPDATE_CHECK_CADENCE_SECS
        ));

        let clean = UpdateCheckEnv::default();
        assert!(format_tty_notice(&record, "1.0.0", false, &clean, 1_000_005).is_none());
        assert!(format_tty_notice(&record, "1.2.0", true, &clean, 1_000_005).is_none());
        let notice = format_tty_notice(&record, "1.0.0", true, &clean, 1_000_005);
        assert!(notice.is_some_and(|s| s.contains("1.2.0")));

        let prompted = UpdateCheckRecord {
            prompted_at_unix: Some(1_000_005),
            ..record
        };
        assert!(format_tty_notice(&prompted, "1.0.0", true, &clean, 1_000_100).is_none());
        assert!(
            format_tty_notice(
                &prompted,
                "1.0.0",
                true,
                &clean,
                1_000_005 + UPDATE_CHECK_CADENCE_SECS
            )
            .is_some()
        );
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

    fn spawn_manifest_server(
        manifest_bytes: Vec<u8>,
        sig_bytes: Vec<u8>,
    ) -> (String, Arc<AtomicUsize>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);

        let handle = thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                drain_http_headers(&mut reader);
                let body = if path == "/manifest.json.minisig" {
                    &sig_bytes
                } else {
                    &manifest_bytes
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                if let Err(_err) = stream
                    .write_all(hdr.as_bytes())
                    .and_then(|()| stream.write_all(body))
                    .and_then(|()| stream.flush())
                {}
            }
        });
        (format!("http://{addr}/manifest.json"), hits, handle)
    }

    fn build_signed_manifest(channel: &str, version: &str) -> (Vec<u8>, Vec<u8>, String) {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "channel": channel,
            "published_at": "2026-12-03T00:00:00Z",
            "xtoolbox": { "version": version, "min_version_to_apply": "0.1.0-dev", "assets": {} },
            "components": {},
            "compat": []
        }))
        .unwrap();
        let sig_bytes = minisign::sign(
            Some(&kp.pk),
            &kp.sk,
            Cursor::new(&manifest_bytes),
            None,
            None,
        )
        .unwrap()
        .to_string()
        .into_bytes();
        (manifest_bytes, sig_bytes, pubkey)
    }

    fn test_paths(dir: &TempDir) -> ToolboxPaths {
        ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap()
    }

    fn test_client() -> DownloadClient {
        DownloadClient::new(DownloadConfig {
            allow_loopback_http: true,
            retries_max: 1,
            ..DownloadConfig::default()
        })
    }

    #[test]
    fn background_check_throttles_for_24h_and_respects_suppression() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let (manifest_bytes, sig_bytes, pubkey) = build_signed_manifest("stable", "1.5.0");
        let (url, hits, handle) = spawn_manifest_server(manifest_bytes, sig_bytes);
        let client = test_client();
        let clean = UpdateCheckEnv::default();

        let sup_env = UpdateCheckEnv {
            no_update_check: Some("1".to_owned()),
            ci: None,
        };
        let sup = run_background_update_check(
            &paths,
            &client,
            Channel::Stable,
            &url,
            &pubkey,
            &sup_env,
            100_000,
        )
        .unwrap();
        assert_eq!(sup.status, BackgroundCheckStatus::Suppressed);
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let first = run_background_update_check(
            &paths,
            &client,
            Channel::Stable,
            &url,
            &pubkey,
            &clean,
            100_000,
        )
        .unwrap();
        assert_eq!(first.status, BackgroundCheckStatus::Checked);
        let throttled = run_background_update_check(
            &paths,
            &client,
            Channel::Stable,
            &url,
            &pubkey,
            &clean,
            100_100,
        )
        .unwrap();
        assert_eq!(throttled.status, BackgroundCheckStatus::Throttled);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        let due = 100_000 + UPDATE_CHECK_CADENCE_SECS;
        let second = run_background_update_check(
            &paths,
            &client,
            Channel::Stable,
            &url,
            &pubkey,
            &clean,
            due,
        )
        .unwrap();
        assert_eq!(second.status, BackgroundCheckStatus::Checked);
        assert_eq!(hits.load(Ordering::SeqCst), 4);
        handle.join().unwrap();
    }

    #[test]
    fn channel_switch_marks_check_due_even_within_cadence() {
        let prev = UpdateCheckRecord {
            checked_at_unix: 100_000,
            latest_version: String::from("1.5.0"),
            channel: Channel::Stable,
            prompted_at_unix: Some(100_000),
        };
        assert!(is_check_due_for_channel(
            Some(&prev),
            Channel::Nightly,
            100_001
        ));
        assert!(!is_check_due_for_channel(
            Some(&prev),
            Channel::Stable,
            100_001
        ));
    }

    #[test]
    fn channel_switch_is_due_immediately_and_contended_lock_throttles() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let (manifest_bytes, sig_bytes, pubkey) =
            build_signed_manifest("nightly", "1.6.0-nightly.1");

        let prev = UpdateCheckRecord {
            checked_at_unix: 100_000,
            latest_version: String::from("1.5.0"),
            channel: Channel::Stable,
            prompted_at_unix: Some(100_000),
        };
        save_update_check_record(&paths, &prev).unwrap();

        let (url, hits, handle) = spawn_manifest_server(manifest_bytes, sig_bytes);
        let client = test_client();
        let clean = UpdateCheckEnv::default();

        ensure_dir(&paths.locks_dir()).unwrap();
        let held = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(update_check_lock_path(&paths))
            .unwrap();
        held.lock().unwrap();
        let contended = run_background_update_check(
            &paths,
            &client,
            Channel::Nightly,
            &url,
            &pubkey,
            &clean,
            100_001,
        )
        .unwrap();
        assert_eq!(contended.status, BackgroundCheckStatus::Throttled);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        held.unlock().unwrap();
        drop(held);

        let switched = run_background_update_check(
            &paths,
            &client,
            Channel::Nightly,
            &url,
            &pubkey,
            &clean,
            100_001,
        )
        .unwrap();
        assert_eq!(switched.status, BackgroundCheckStatus::Checked);
        assert_eq!(switched.record.as_ref().unwrap().channel, Channel::Nightly);
        assert_eq!(switched.record.as_ref().unwrap().prompted_at_unix, None);

        let due = 100_001 + UPDATE_CHECK_CADENCE_SECS;
        assert_eq!(
            run_background_update_check(
                &paths,
                &client,
                Channel::Nightly,
                &url,
                &pubkey,
                &clean,
                due
            )
            .unwrap()
            .status,
            BackgroundCheckStatus::Checked
        );
        assert_eq!(hits.load(Ordering::SeqCst), 4);
        handle.join().unwrap();
    }
}
