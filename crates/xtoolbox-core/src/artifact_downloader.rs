//! Parallel multi-connection Apple CDN artifact downloader (`aria2c` and
//! pure-Rust Range fallback) behind the internal [`ArtifactDownloader`] seam (ADR-002).
//!
//! Restricts all downloads to Apple's official CDN hosts over HTTPS (or
//! explicit loopback HTTP in tests), probes mirrors by latency, enforces
//! disk-space floors, passes cookies strictly via `0600` temp files removed on
//! drop (never CLI argv), and verifies streaming SHA-256 before completion.

use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::apple_auth::AppleSessionCookies;
use crate::apple_store::ensure_disk_space;
use crate::atomic::{ensure_dir, read_bounded, write_atomic};
use crate::doctor::find_executable_in_path;
use crate::downloader::{DOWNLOAD_BUFFER_BYTES, sha256_file_streaming};
use crate::manifest::is_valid_sha256_hex;
use crate::{CoreError, PRODUCT_NAME, TOOLBOX_VERSION};

/// Default parallel Range connection count for large Apple artifacts.
pub const PARALLEL_CONNECTIONS_DEFAULT: u32 = 8;

/// Hard upper bound on concurrent Range connections.
pub const PARALLEL_CONNECTIONS_MAX: u32 = 16;

/// Default minimum byte size per Range chunk (1 MiB).
pub const CHUNK_BYTES_MIN: u64 = 1024 * 1024;

/// Timeout in seconds for per-mirror latency probes.
pub const MIRROR_PROBE_TIMEOUT_SECS: u64 = 5;

/// Maximum candidate mirror URLs accepted in a single request.
pub const MIRROR_CANDIDATES_MAX: usize = 16;

/// Maximum resumable `.chunks.json` state file size (256 KiB).
pub const CHUNK_STATE_BYTES_MAX: u64 = 262_144;

/// Default retry attempts per chunk or stream.
pub const CHUNK_RETRIES_MAX: u32 = 3;

/// Official Apple CDN hostnames permitted for direct authenticated downloads (ADR-002).
pub const OFFICIAL_APPLE_CDN_HOSTS: [&str; 4] = [
    "download.developer.apple.com",
    "updates.cdn-apple.com",
    "swcdn.apple.com",
    "developer.apple.com",
];

static COOKIE_FILE_NONCE: AtomicU64 = AtomicU64::new(0);

/// Validates that `url` targets an official Apple CDN host over HTTPS (or loopback HTTP in tests).
#[must_use]
pub fn is_allowed_apple_cdn_url(url: &str, allow_loopback_http: bool) -> bool {
    if url
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    if let Some(rest) = url.strip_prefix("https://") {
        let Some(host) = extract_authority_host(rest) else {
            return false;
        };
        return OFFICIAL_APPLE_CDN_HOSTS
            .iter()
            .any(|allowed| host.eq_ignore_ascii_case(allowed));
    }
    if allow_loopback_http && let Some(rest) = url.strip_prefix("http://") {
        let Some(host) = extract_authority_host(rest) else {
            return false;
        };
        return matches!(host, "127.0.0.1" | "[::1]" | "localhost");
    }
    false
}

fn extract_authority_host(after_scheme: &str) -> Option<&str> {
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = after_scheme.get(..authority_end)?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(bracket_end) = authority.find(']') {
        if !authority.starts_with('[') {
            return None;
        }
        let host = authority.get(..=bracket_end)?;
        let trailing = authority.get(bracket_end.saturating_add(1)..)?;
        if trailing.is_empty() || is_valid_port_suffix(trailing) {
            return Some(host);
        }
        return None;
    }
    match authority.split_once(':') {
        Some((host, port)) if !host.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            Some(host)
        }
        Some(_) => None,
        None => Some(authority),
    }
}

fn is_valid_port_suffix(suffix: &str) -> bool {
    let Some(port) = suffix.strip_prefix(':') else {
        return false;
    };
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
}

/// Structured download lifecycle events shared by CLI and future GUI callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum DownloadEvent {
    /// Latency probing across candidate Apple CDN mirrors began.
    MirrorProbeStarted {
        /// Number of mirror URLs being probed.
        candidate_count: usize,
    },
    /// Fastest healthy Apple CDN mirror was chosen.
    MirrorSelected {
        /// Selected mirror URL.
        url: String,
        /// Measured round-trip probe latency in milliseconds.
        latency_ms: u64,
    },
    /// Artifact transfer started.
    DownloadStarted {
        /// Active mirror URL.
        url: String,
        /// Expected artifact byte size.
        expected_bytes: u64,
        /// Concurrent Range connection count.
        connections: u32,
    },
    /// Incremental byte progress update.
    Progress {
        /// Cumulative bytes written to disk.
        bytes_downloaded: u64,
        /// Expected total artifact size in bytes.
        total_bytes: u64,
    },
    /// Streaming SHA-256 verification began.
    VerifyingSha256 {
        /// Downloaded file path being hashed.
        path: PathBuf,
    },
    /// Download and SHA-256 verification succeeded.
    Completed {
        /// Verified downloaded `.part` path.
        path: PathBuf,
        /// Verified lowercase hex SHA-256 digest.
        sha256: String,
        /// Verified exact byte length.
        bytes: u64,
    },
}

/// Latency and HTTP Range capability result for the winning mirror.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorProbeResult {
    /// Winning mirror URL.
    pub url: String,
    /// Observed latency in milliseconds.
    pub latency_ms: u64,
    /// `true` when the mirror advertises `Accept-Ranges: bytes` or responds `206`.
    pub supports_ranges: bool,
    /// Optional content length reported by the server.
    pub content_length: Option<u64>,
}

/// Parameters describing an Apple Artifact download request.
#[derive(Clone)]
pub struct ArtifactDownloadRequest {
    /// Candidate Apple CDN mirror URLs (`1..=MIRROR_CANDIDATES_MAX`).
    pub mirror_urls: Vec<String>,
    /// Staging directory (for example `CACHE/downloads`).
    pub destination_dir: PathBuf,
    /// Target filename inside `destination_dir`.
    pub filename: String,
    /// Expected lowercase 64-character hex SHA-256 digest.
    pub expected_sha256: String,
    /// Expected exact artifact byte size.
    pub expected_bytes: u64,
    /// Desired parallel HTTP Range connection count (`1..=PARALLEL_CONNECTIONS_MAX`).
    pub connections: u32,
    /// Minimum bytes per chunk before parallel splitting activates.
    pub min_chunk_bytes: u64,
    /// Free disk-space floor in bytes kept above `expected_bytes`.
    pub disk_space_floor_bytes: u64,
    /// Maximum retry attempts per chunk or stream.
    pub retries_max: u32,
    /// Permit `http://127.0.0.1` / `localhost` URLs for offline tests.
    pub allow_loopback_http: bool,
    /// Optional authenticated session cookies (never logged or passed on argv).
    pub cookies: Option<AppleSessionCookies>,
}

impl fmt::Debug for ArtifactDownloadRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactDownloadRequest")
            .field("mirror_urls", &self.mirror_urls)
            .field("destination_dir", &self.destination_dir)
            .field("filename", &self.filename)
            .field("expected_sha256", &self.expected_sha256)
            .field("expected_bytes", &self.expected_bytes)
            .field("connections", &self.connections)
            .field(
                "has_cookies",
                &self.cookies.as_ref().is_some_and(|c| !c.is_empty()),
            )
            .finish_non_exhaustive()
    }
}

/// Result returned when an artifact finishes downloading and passes SHA-256 verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactDownloadResult {
    /// Verified `.part` file path on disk.
    pub part_path: PathBuf,
    /// Mirror URL used to transfer the artifact.
    pub selected_url: String,
    /// Verified lowercase hex SHA-256 digest.
    pub sha256: String,
    /// Exact byte size.
    pub bytes: u64,
    /// Downloader implementation identifier (`aria2c` or `native-range`).
    pub backend: &'static str,
}

/// Internal swappable Apple CDN downloader abstraction (ADR-002).
pub trait ArtifactDownloader: fmt::Debug + Send + Sync {
    /// Stable identifier of the downloader backend (`aria2c` or `native-range`).
    fn backend_name(&self) -> &'static str;

    /// Downloads, resumes, and SHA-256-verifies the requested Apple Artifact.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`], [`CoreError::InsufficientDiskSpace`],
    /// [`CoreError::ChecksumMismatch`], [`CoreError::ByteCountMismatch`], or [`CoreError::Io`].
    fn download_artifact(
        &self,
        request: &ArtifactDownloadRequest,
        on_event: &mut dyn FnMut(&DownloadEvent),
    ) -> Result<ArtifactDownloadResult, CoreError>;
}

/// Selects [`Aria2cDownloader`] when `aria2c` is present on `PATH`, else [`NativeRangeDownloader`].
#[must_use]
pub fn select_artifact_downloader(path_env: Option<&str>) -> Box<dyn ArtifactDownloader> {
    if let Some(aria2c_bin) = find_executable_in_path("aria2c", path_env) {
        return Box::new(Aria2cDownloader::new(aria2c_bin));
    }
    Box::new(NativeRangeDownloader::default())
}

/// Probes candidate Apple CDN mirrors with bounded timeouts and picks the fastest healthy edge.
///
/// # Errors
///
/// Returns [`CoreError::DownloadFailed`] if no candidate URL is provided, any URL
/// fails the official Apple CDN allowlist, or every mirror fails probing.
pub fn probe_fastest_mirror(
    candidates: &[String],
    cookies: Option<&AppleSessionCookies>,
    allow_loopback_http: bool,
    timeout_secs: u64,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Result<MirrorProbeResult, CoreError> {
    if candidates.is_empty() || candidates.len() > MIRROR_CANDIDATES_MAX {
        return Err(CoreError::DownloadFailed {
            url: String::new(),
            message: format!(
                "mirror candidate count {} must be in 1..={MIRROR_CANDIDATES_MAX}",
                candidates.len()
            ),
        });
    }
    for url in candidates {
        ensure_allowed_cdn_url(url, allow_loopback_http)?;
    }

    on_event(&DownloadEvent::MirrorProbeStarted {
        candidate_count: candidates.len(),
    });

    let agent = build_http_agent(timeout_secs.max(1));
    let mut best: Option<MirrorProbeResult> = None;
    let mut last_error = String::from("no healthy mirrors responded");

    for url in candidates {
        match probe_single_mirror(&agent, url, cookies) {
            Ok(result) => {
                let replace = best
                    .as_ref()
                    .is_none_or(|cur| result.latency_ms < cur.latency_ms);
                if replace {
                    best = Some(result);
                }
            }
            Err(err) => {
                last_error = err;
            }
        }
    }

    let winner = best.ok_or_else(|| CoreError::DownloadFailed {
        url: candidates.first().cloned().unwrap_or_default(),
        message: format!(
            "all {} mirror probes failed: {last_error}",
            candidates.len()
        ),
    })?;

    on_event(&DownloadEvent::MirrorSelected {
        url: winner.url.clone(),
        latency_ms: winner.latency_ms,
    });
    Ok(winner)
}

fn probe_single_mirror(
    agent: &ureq::Agent,
    url: &str,
    cookies: Option<&AppleSessionCookies>,
) -> Result<MirrorProbeResult, String> {
    let cookie_hdr = cookies.and_then(AppleSessionCookies::to_cookie_header);
    let started = Instant::now();
    let mut head_req = agent.head(url);
    if let Some(ref hdr) = cookie_hdr {
        head_req = head_req.header("Cookie", hdr.expose());
    }
    let response = head_req.call().map_err(|err| err.to_string())?;
    let status = response.status().as_u16();
    if status == 405 {
        return probe_via_range_zero(agent, url, cookie_hdr.as_ref());
    }
    if status != 200 && status != 206 {
        return Err(format!("HTTP {status}"));
    }
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let supports_ranges = response
        .headers()
        .get("accept-ranges")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("bytes"))
        || status == 206;
    let content_length = response
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    Ok(MirrorProbeResult {
        url: url.to_string(),
        latency_ms,
        supports_ranges,
        content_length,
    })
}

fn probe_via_range_zero(
    agent: &ureq::Agent,
    url: &str,
    cookie_hdr: Option<&crate::apple_auth::SecretString>,
) -> Result<MirrorProbeResult, String> {
    let started = Instant::now();
    let mut req = agent.get(url).header("Range", "bytes=0-0");
    if let Some(hdr) = cookie_hdr {
        req = req.header("Cookie", hdr.expose());
    }
    let response = req.call().map_err(|err| err.to_string())?;
    let status = response.status().as_u16();
    if status != 200 && status != 206 {
        return Err(format!("HTTP {status}"));
    }
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(MirrorProbeResult {
        url: url.to_string(),
        latency_ms,
        supports_ranges: status == 206,
        content_length: None,
    })
}

/// Pure-Rust parallel multi-connection HTTP Range downloader (`std::thread::scope`).
#[derive(Debug, Clone)]
pub struct NativeRangeDownloader {
    timeout_secs: u64,
}

impl Default for NativeRangeDownloader {
    fn default() -> Self {
        Self { timeout_secs: 30 }
    }
}

impl NativeRangeDownloader {
    /// Creates a [`NativeRangeDownloader`] with an explicit per-request timeout.
    #[must_use]
    pub const fn new(timeout_secs: u64) -> Self {
        Self {
            timeout_secs: if timeout_secs == 0 { 1 } else { timeout_secs },
        }
    }
}

impl ArtifactDownloader for NativeRangeDownloader {
    fn backend_name(&self) -> &'static str {
        "native-range"
    }

    fn download_artifact(
        &self,
        request: &ArtifactDownloadRequest,
        on_event: &mut dyn FnMut(&DownloadEvent),
    ) -> Result<ArtifactDownloadResult, CoreError> {
        let part_path = prepare_download_target(request)?;
        if let Some(reused) = try_reuse_verified_part(request, &part_path, "native-range", on_event)
        {
            return Ok(reused);
        }
        ensure_disk_space(
            &request.destination_dir,
            request.expected_bytes,
            request.disk_space_floor_bytes,
        )?;

        let mirror = probe_fastest_mirror(
            &request.mirror_urls,
            request.cookies.as_ref(),
            request.allow_loopback_http,
            MIRROR_PROBE_TIMEOUT_SECS,
            on_event,
        )?;

        let connections = clamped_connections(request.connections);
        let min_chunk = request.min_chunk_bytes.max(1);
        let use_parallel = mirror.supports_ranges
            && connections > 1
            && request.expected_bytes >= min_chunk.saturating_mul(2);

        on_event(&DownloadEvent::DownloadStarted {
            url: mirror.url.clone(),
            expected_bytes: request.expected_bytes,
            connections: if use_parallel { connections } else { 1 },
        });

        let state_path = chunks_state_path(&part_path);
        if use_parallel {
            self.download_parallel_chunks(request, &mirror.url, &part_path, &state_path, on_event)?;
        } else {
            self.download_single_stream(request, &mirror.url, &part_path, on_event)?;
        }

        let (sha256, bytes) =
            verify_downloaded_file(&part_path, Some(&state_path), request, on_event)?;
        let _ = fs::remove_file(&state_path);
        on_event(&DownloadEvent::Completed {
            path: part_path.clone(),
            sha256: sha256.clone(),
            bytes,
        });
        Ok(ArtifactDownloadResult {
            part_path,
            selected_url: mirror.url,
            sha256,
            bytes,
            backend: "native-range",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ChunkRecord {
    index: u32,
    start: u64,
    end_inclusive: u64,
    completed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ChunkPlan {
    url: String,
    expected_bytes: u64,
    expected_sha256: String,
    chunks: Vec<ChunkRecord>,
}

impl NativeRangeDownloader {
    fn download_parallel_chunks(
        &self,
        request: &ArtifactDownloadRequest,
        url: &str,
        part_path: &Path,
        state_path: &Path,
        on_event: &mut dyn FnMut(&DownloadEvent),
    ) -> Result<(), CoreError> {
        let mut plan = load_or_init_chunk_plan(request, url, part_path, state_path)?;
        let pending: VecDeque<ChunkRecord> = plan
            .chunks
            .iter()
            .filter(|chunk| !chunk.completed)
            .cloned()
            .collect();
        let completed_initial: u64 = plan
            .chunks
            .iter()
            .filter(|c| c.completed)
            .map(|c| c.end_inclusive.saturating_sub(c.start).saturating_add(1))
            .sum();
        if pending.is_empty() {
            return Ok(());
        }

        let worker_count = clamped_connections(request.connections)
            .min(u32::try_from(pending.len()).unwrap_or(PARALLEL_CONNECTIONS_MAX))
            .max(1);
        let queue = Mutex::new(pending);
        let agent = build_http_agent(self.timeout_secs);
        let (tx, rx) = mpsc::channel::<Result<u32, CoreError>>();

        thread::scope(|scope| {
            let queue_ref = &queue;
            let agent_ref = &agent;
            for _ in 0..worker_count {
                let worker_tx = tx.clone();
                scope.spawn(move || {
                    run_chunk_worker(agent_ref, url, part_path, request, queue_ref, &worker_tx);
                });
            }
            drop(tx);
            collect_chunk_progress(
                rx,
                &mut plan,
                state_path,
                completed_initial,
                request.expected_bytes,
                on_event,
            )
        })
    }

    fn download_single_stream(
        &self,
        request: &ArtifactDownloadRequest,
        url: &str,
        part_path: &Path,
        on_event: &mut dyn FnMut(&DownloadEvent),
    ) -> Result<(), CoreError> {
        let agent = build_http_agent(self.timeout_secs);
        let retries = request.retries_max.max(1);
        let mut last_err: Option<CoreError> = None;

        for _ in 0..retries {
            match stream_single_attempt(&agent, url, part_path, request, on_event) {
                Ok(()) => return Ok(()),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| CoreError::DownloadFailed {
            url: url.to_string(),
            message: String::from("single-stream download retries exhausted"),
        }))
    }
}

fn collect_chunk_progress(
    rx: mpsc::Receiver<Result<u32, CoreError>>,
    plan: &mut ChunkPlan,
    state_path: &Path,
    initial_bytes: u64,
    expected_bytes: u64,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Result<(), CoreError> {
    let mut downloaded = initial_bytes;
    let mut first_error: Option<CoreError> = None;

    for msg in rx {
        match msg {
            Ok(idx) => {
                if let Some(chunk) = plan.chunks.iter_mut().find(|c| c.index == idx) {
                    chunk.completed = true;
                    let len = chunk
                        .end_inclusive
                        .saturating_sub(chunk.start)
                        .saturating_add(1);
                    downloaded = downloaded.saturating_add(len);
                }
                save_chunk_plan(state_path, plan)?;
                on_event(&DownloadEvent::Progress {
                    bytes_downloaded: downloaded.min(expected_bytes),
                    total_bytes: expected_bytes,
                });
            }
            Err(err) if first_error.is_none() => first_error = Some(err),
            Err(_) => {}
        }
    }
    if let Some(err) = first_error {
        return Err(err);
    }
    Ok(())
}

fn run_chunk_worker(
    agent: &ureq::Agent,
    url: &str,
    part_path: &Path,
    request: &ArtifactDownloadRequest,
    queue: &Mutex<VecDeque<ChunkRecord>>,
    tx: &mpsc::Sender<Result<u32, CoreError>>,
) {
    let max_chunks = request.expected_bytes.max(1);
    for _ in 0..max_chunks {
        let next = queue.lock().ok().and_then(|mut q| q.pop_front());
        let Some(chunk) = next else {
            break;
        };
        let mut attempt_err: Option<CoreError> = None;
        let retries = request.retries_max.max(1);
        for _ in 0..retries {
            match fetch_and_write_chunk(agent, url, part_path, request, &chunk) {
                Ok(()) => {
                    attempt_err = None;
                    let _ = tx.send(Ok(chunk.index));
                    break;
                }
                Err(err) => attempt_err = Some(err),
            }
        }
        if let Some(err) = attempt_err {
            let _ = tx.send(Err(err));
            break;
        }
    }
}

fn fetch_and_write_chunk(
    agent: &ureq::Agent,
    url: &str,
    part_path: &Path,
    request: &ArtifactDownloadRequest,
    chunk: &ChunkRecord,
) -> Result<(), CoreError> {
    let expected_len = chunk
        .end_inclusive
        .saturating_sub(chunk.start)
        .saturating_add(1);
    let mut req = agent.get(url).header(
        "Range",
        &format!("bytes={}-{}", chunk.start, chunk.end_inclusive),
    );
    if let Some(hdr) = request
        .cookies
        .as_ref()
        .and_then(AppleSessionCookies::to_cookie_header)
    {
        req = req.header("Cookie", hdr.expose());
    }
    let response = req.call().map_err(|err| CoreError::DownloadFailed {
        url: url.to_string(),
        message: format!("chunk {} request failed: {err}", chunk.index),
    })?;
    let status = response.status().as_u16();
    if status != 206 {
        return Err(CoreError::DownloadFailed {
            url: url.to_string(),
            message: format!("chunk {} expected HTTP 206, got HTTP {status}", chunk.index),
        });
    }

    let mut file = OpenOptions::new()
        .write(true)
        .open(part_path)
        .map_err(|err| CoreError::io("open part file for chunk", part_path, &err))?;
    file.seek(SeekFrom::Start(chunk.start))
        .map_err(|err| CoreError::io("seek chunk offset", part_path, &err))?;

    let written = copy_bounded_chunk(
        response.into_body().into_reader(),
        &mut file,
        part_path,
        url,
        expected_len,
    )?;
    if written != expected_len {
        return Err(CoreError::DownloadFailed {
            url: url.to_string(),
            message: format!(
                "chunk {} truncated: expected {expected_len} bytes, got {written}",
                chunk.index
            ),
        });
    }
    file.flush()
        .map_err(|err| CoreError::io("flush chunk", part_path, &err))
}

fn copy_bounded_chunk<R: Read>(
    mut reader: R,
    file: &mut File,
    part_path: &Path,
    url: &str,
    expected_len: u64,
) -> Result<u64, CoreError> {
    let mut buffer = vec![0u8; DOWNLOAD_BUFFER_BYTES];
    let mut written: u64 = 0;
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|err| CoreError::DownloadFailed {
                url: url.to_string(),
                message: format!("chunk stream read error: {err}"),
            })?;
        if count == 0 {
            break;
        }
        let next_written = written.saturating_add(count as u64);
        if next_written > expected_len {
            return Err(CoreError::ByteCountMismatch {
                expected: expected_len,
                actual: next_written,
            });
        }
        let slice = buffer.get(..count).unwrap_or(&[]);
        file.write_all(slice)
            .map_err(|err| CoreError::io("write chunk", part_path, &err))?;
        written = next_written;
    }
    Ok(written)
}

fn stream_single_attempt(
    agent: &ureq::Agent,
    url: &str,
    part_path: &Path,
    request: &ArtifactDownloadRequest,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Result<(), CoreError> {
    let mut req = agent.get(url);
    if let Some(hdr) = request
        .cookies
        .as_ref()
        .and_then(AppleSessionCookies::to_cookie_header)
    {
        req = req.header("Cookie", hdr.expose());
    }
    let response = req.call().map_err(|err| CoreError::DownloadFailed {
        url: url.to_string(),
        message: err.to_string(),
    })?;
    let status = response.status().as_u16();
    if status != 200 && status != 206 {
        return Err(CoreError::DownloadFailed {
            url: url.to_string(),
            message: format!("HTTP {status}"),
        });
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(part_path)
        .map_err(|err| CoreError::io("open single-stream part", part_path, &err))?;
    let mut reader = response.into_body().into_reader();
    let mut buffer = vec![0u8; DOWNLOAD_BUFFER_BYTES];
    let mut total: u64 = 0;
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|err| CoreError::DownloadFailed {
                url: url.to_string(),
                message: format!("stream read failed: {err}"),
            })?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count as u64);
        if total > request.expected_bytes {
            return Err(CoreError::ByteCountMismatch {
                expected: request.expected_bytes,
                actual: total,
            });
        }
        let slice = buffer.get(..count).unwrap_or(&[]);
        file.write_all(slice)
            .map_err(|err| CoreError::io("write part file", part_path, &err))?;
        on_event(&DownloadEvent::Progress {
            bytes_downloaded: total,
            total_bytes: request.expected_bytes,
        });
    }
    file.sync_all()
        .map_err(|err| CoreError::io("sync part file", part_path, &err))
}

fn load_or_init_chunk_plan(
    request: &ArtifactDownloadRequest,
    url: &str,
    part_path: &Path,
    state_path: &Path,
) -> Result<ChunkPlan, CoreError> {
    if state_path.is_file()
        && part_path.is_file()
        && fs::metadata(part_path).is_ok_and(|meta| meta.len() == request.expected_bytes)
        && let Ok(bytes) = read_bounded(state_path, CHUNK_STATE_BYTES_MAX)
        && let Ok(mut existing) = serde_json::from_slice::<ChunkPlan>(&bytes)
        && existing.expected_bytes == request.expected_bytes
        && existing.expected_sha256 == request.expected_sha256
        && !existing.chunks.is_empty()
    {
        existing.url = url.to_string();
        return Ok(existing);
    }

    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(part_path)
        .map_err(|err| CoreError::io("create preallocated part file", part_path, &err))?;
    file.set_len(request.expected_bytes)
        .map_err(|err| CoreError::io("preallocate part file", part_path, &err))?;

    let chunks = build_chunks(
        request.expected_bytes,
        clamped_connections(request.connections),
        request.min_chunk_bytes.max(1),
    );
    let plan = ChunkPlan {
        url: url.to_string(),
        expected_bytes: request.expected_bytes,
        expected_sha256: request.expected_sha256.clone(),
        chunks,
    };
    save_chunk_plan(state_path, &plan)?;
    Ok(plan)
}

fn build_chunks(total_bytes: u64, connections: u32, min_chunk_bytes: u64) -> Vec<ChunkRecord> {
    let max_by_size = u32::try_from(total_bytes / min_chunk_bytes).unwrap_or(connections);
    let chunk_count = connections.min(max_by_size).max(1);
    let chunk_len = total_bytes.div_ceil(u64::from(chunk_count)).max(1);

    let mut chunks = Vec::with_capacity(usize::try_from(chunk_count).unwrap_or(1));
    let mut offset: u64 = 0;
    for idx in 0..chunk_count {
        if offset >= total_bytes {
            break;
        }
        let end_inclusive = if idx.saturating_add(1) == chunk_count {
            total_bytes.saturating_sub(1)
        } else {
            offset
                .saturating_add(chunk_len)
                .saturating_sub(1)
                .min(total_bytes.saturating_sub(1))
        };
        chunks.push(ChunkRecord {
            index: idx,
            start: offset,
            end_inclusive,
            completed: false,
        });
        offset = end_inclusive.saturating_add(1);
    }
    assert!(!chunks.is_empty());
    chunks
}

fn save_chunk_plan(state_path: &Path, plan: &ChunkPlan) -> Result<(), CoreError> {
    let bytes = serde_json::to_vec_pretty(plan).map_err(|err| CoreError::Json {
        context: "encode chunk state",
        message: err.to_string(),
    })?;
    write_atomic(state_path, &bytes)
}

fn chunks_state_path(part_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.chunks.json", part_path.display()))
}

/// Multi-connection `aria2c` downloader keeping cookies strictly in a `0600` temp file.
#[derive(Debug, Clone)]
pub struct Aria2cDownloader {
    binary_path: PathBuf,
}

impl Aria2cDownloader {
    /// Creates an [`Aria2cDownloader`] invoking `binary_path`.
    #[must_use]
    pub const fn new(binary_path: PathBuf) -> Self {
        Self { binary_path }
    }
}

impl ArtifactDownloader for Aria2cDownloader {
    fn backend_name(&self) -> &'static str {
        "aria2c"
    }

    fn download_artifact(
        &self,
        request: &ArtifactDownloadRequest,
        on_event: &mut dyn FnMut(&DownloadEvent),
    ) -> Result<ArtifactDownloadResult, CoreError> {
        let part_path = prepare_download_target(request)?;
        if let Some(reused) = try_reuse_verified_part(request, &part_path, "aria2c", on_event) {
            return Ok(reused);
        }
        ensure_disk_space(
            &request.destination_dir,
            request.expected_bytes,
            request.disk_space_floor_bytes,
        )?;

        let mirror = probe_fastest_mirror(
            &request.mirror_urls,
            request.cookies.as_ref(),
            request.allow_loopback_http,
            MIRROR_PROBE_TIMEOUT_SECS,
            on_event,
        )?;
        let connections = clamped_connections(request.connections);
        on_event(&DownloadEvent::DownloadStarted {
            url: mirror.url.clone(),
            expected_bytes: request.expected_bytes,
            connections,
        });

        let cookie_guard = create_cookie_jar_guard(request, &mirror.url)?;
        let output = run_aria2c_command(
            &self.binary_path,
            request,
            &mirror.url,
            connections,
            cookie_guard.as_ref().map(CookieFileGuard::path),
        )?;
        drop(cookie_guard);

        if !output.status.success() {
            let stderr_text = String::from_utf8_lossy(&output.stderr);
            return Err(CoreError::DownloadFailed {
                url: mirror.url,
                message: format!(
                    "aria2c exited with status {}: {}",
                    output.status,
                    stderr_text.trim()
                ),
            });
        }

        let (sha256, bytes) = verify_downloaded_file(&part_path, None, request, on_event)?;
        on_event(&DownloadEvent::Completed {
            path: part_path.clone(),
            sha256: sha256.clone(),
            bytes,
        });
        Ok(ArtifactDownloadResult {
            part_path,
            selected_url: mirror.url,
            sha256,
            bytes,
            backend: "aria2c",
        })
    }
}

fn run_aria2c_command(
    binary: &Path,
    request: &ArtifactDownloadRequest,
    url: &str,
    connections: u32,
    cookie_path: Option<&Path>,
) -> Result<std::process::Output, CoreError> {
    let mut cmd = Command::new(binary);
    cmd.arg("-x")
        .arg(connections.to_string())
        .arg("-s")
        .arg(connections.to_string())
        .arg("--continue=true")
        .arg("--auto-file-renaming=false")
        .arg("--allow-overwrite=true")
        .arg("--dir")
        .arg(&request.destination_dir)
        .arg("--out")
        .arg(&request.filename);
    if let Some(jar_path) = cookie_path {
        cmd.arg(format!("--load-cookies={}", jar_path.display()));
    }
    cmd.arg(url)
        .output()
        .map_err(|err| CoreError::io("spawn aria2c", binary, &err))
}

struct CookieFileGuard {
    path: PathBuf,
    byte_len: usize,
}

impl CookieFileGuard {
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for CookieFileGuard {
    fn drop(&mut self) {
        if let Ok(mut file) = OpenOptions::new().write(true).open(&self.path) {
            let mut zeros = vec![0u8; self.byte_len.min(65_536)];
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
            zeros.zeroize();
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn create_cookie_jar_guard(
    request: &ArtifactDownloadRequest,
    selected_url: &str,
) -> Result<Option<CookieFileGuard>, CoreError> {
    let Some(cookies) = &request.cookies else {
        return Ok(None);
    };
    if cookies.is_empty() {
        return Ok(None);
    }
    let domain = extract_url_host(selected_url).unwrap_or("developer.apple.com");
    let secure = selected_url.starts_with("https://");
    let jar_secret = cookies.to_netscape_cookie_jar(domain, secure);
    let nonce = COOKIE_FILE_NONCE.fetch_add(1, Ordering::Relaxed);
    let jar_path = request
        .destination_dir
        .join(format!(".aria2-cookies.{}.{nonce}", std::process::id()));

    let mut file = open_private_0600_file(&jar_path)?;
    let write_res = file.write_all(jar_secret.expose().as_bytes());
    let sync_res = file.sync_all();
    drop(file);
    let guard = CookieFileGuard {
        path: jar_path.clone(),
        byte_len: jar_secret.len(),
    };
    write_res.map_err(|err| CoreError::io("write aria2c cookie jar", &jar_path, &err))?;
    sync_res.map_err(|err| CoreError::io("sync aria2c cookie jar", &jar_path, &err))?;
    Ok(Some(guard))
}

#[cfg(unix)]
fn open_private_0600_file(path: &Path) -> Result<File, CoreError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| CoreError::io("create 0600 cookie file", path, &err))
}

#[cfg(not(unix))]
fn open_private_0600_file(path: &Path) -> Result<File, CoreError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| CoreError::io("create cookie file", path, &err))
}

fn extract_url_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    extract_authority_host(rest)
}

fn prepare_download_target(request: &ArtifactDownloadRequest) -> Result<PathBuf, CoreError> {
    if request.filename.is_empty()
        || request.filename.contains('/')
        || request.filename.contains('\\')
        || request.filename.contains("..")
        || request.filename == "."
    {
        return Err(CoreError::ArtifactInvalid {
            path: request.destination_dir.join(&request.filename),
            message: String::from("download filename is invalid or contains traversal"),
        });
    }
    if !is_valid_sha256_hex(&request.expected_sha256) {
        return Err(CoreError::ArtifactInvalid {
            path: request.destination_dir.join(&request.filename),
            message: String::from("expected_sha256 must be 64 lowercase hex characters"),
        });
    }
    if request.expected_bytes == 0 {
        return Err(CoreError::ArtifactInvalid {
            path: request.destination_dir.join(&request.filename),
            message: String::from("expected_bytes must be greater than zero"),
        });
    }
    for url in &request.mirror_urls {
        ensure_allowed_cdn_url(url, request.allow_loopback_http)?;
    }
    ensure_dir(&request.destination_dir)?;
    Ok(request.destination_dir.join(&request.filename))
}

fn try_reuse_verified_part(
    request: &ArtifactDownloadRequest,
    part_path: &Path,
    backend: &'static str,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Option<ArtifactDownloadResult> {
    let meta = fs::metadata(part_path).ok()?;
    if meta.len() != request.expected_bytes {
        return None;
    }
    let (sha, len) = sha256_file_streaming(part_path).ok()?;
    if sha == request.expected_sha256 && len == request.expected_bytes {
        let url = request.mirror_urls.first().cloned().unwrap_or_default();
        on_event(&DownloadEvent::Completed {
            path: part_path.to_path_buf(),
            sha256: sha.clone(),
            bytes: len,
        });
        return Some(ArtifactDownloadResult {
            part_path: part_path.to_path_buf(),
            selected_url: url,
            sha256: sha,
            bytes: len,
            backend,
        });
    }
    None
}

fn verify_downloaded_file(
    part_path: &Path,
    state_path: Option<&Path>,
    request: &ArtifactDownloadRequest,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Result<(String, u64), CoreError> {
    on_event(&DownloadEvent::VerifyingSha256 {
        path: part_path.to_path_buf(),
    });
    let (actual_sha, actual_bytes) = sha256_file_streaming(part_path)?;
    if actual_bytes != request.expected_bytes {
        let _ = fs::remove_file(part_path);
        if let Some(sp) = state_path {
            let _ = fs::remove_file(sp);
        }
        return Err(CoreError::ByteCountMismatch {
            expected: request.expected_bytes,
            actual: actual_bytes,
        });
    }
    if actual_sha != request.expected_sha256 {
        let _ = fs::remove_file(part_path);
        if let Some(sp) = state_path {
            let _ = fs::remove_file(sp);
        }
        return Err(CoreError::ChecksumMismatch {
            expected: request.expected_sha256.clone(),
            actual: actual_sha,
        });
    }
    Ok((actual_sha, actual_bytes))
}

fn ensure_allowed_cdn_url(url: &str, allow_loopback_http: bool) -> Result<(), CoreError> {
    if !is_allowed_apple_cdn_url(url, allow_loopback_http) {
        return Err(CoreError::DownloadFailed {
            url: url.to_string(),
            message: String::from("URL is not an allowed official Apple CDN HTTPS host"),
        });
    }
    Ok(())
}

fn clamped_connections(connections: u32) -> u32 {
    connections.clamp(1, PARALLEL_CONNECTIONS_MAX)
}

fn build_http_agent(timeout_secs: u64) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(timeout_secs)))
        .timeout_recv_response(Some(Duration::from_secs(timeout_secs)))
        .timeout_recv_body(Some(Duration::from_secs(timeout_secs)))
        .max_redirects(5)
        .http_status_as_error(false)
        .user_agent(format!("{PRODUCT_NAME}/{TOOLBOX_VERSION}"))
        .build();
    ureq::Agent::new_with_config(config)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write as _};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    use super::*;
    use crate::apple_auth::SecretString;

    fn sha256_hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;

        let mut out = String::new();
        for byte in Sha256::digest(bytes) {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    fn spawn_range_server(
        payload: Arc<Vec<u8>>,
        delay_ms: u64,
        support_ranges: bool,
        stop_flag: Arc<AtomicBool>,
    ) -> (String, Arc<AtomicUsize>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let req_count = Arc::new(AtomicUsize::new(0));
        let count_clone = Arc::clone(&req_count);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        count_clone.fetch_add(1, Ordering::SeqCst);
                        if delay_ms > 0 {
                            thread::sleep(Duration::from_millis(delay_ms));
                        }
                        serve_range_connection(&mut stream, &payload, support_ranges);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (format!("http://{addr}"), req_count, handle)
    }

    fn serve_range_connection(stream: &mut std::net::TcpStream, payload: &[u8], ranges: bool) {
        let _ = stream.set_nonblocking(false);
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).is_err() {
            return;
        }
        let method = req_line.split_whitespace().next().unwrap_or("GET");
        let mut range_hdr: Option<(usize, usize)> = None;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                break;
            }
            if let Some(rest) = line.to_ascii_lowercase().strip_prefix("range: bytes=")
                && let Some((s, e)) = rest.trim().split_once('-')
                && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
            {
                range_hdr = Some((start, end));
            }
        }
        if method == "HEAD" {
            let accept = if ranges {
                "Accept-Ranges: bytes\r\n"
            } else {
                ""
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\n{accept}Content-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            return;
        }
        if ranges && let Some((start, end)) = range_hdr {
            let clamped_end = end.min(payload.len().saturating_sub(1));
            let slice = &payload[start..=clamped_end];
            let hdr = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{clamped_end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len(),
                slice.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(slice);
            return;
        }
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        let _ = stream.write_all(hdr.as_bytes());
        let _ = stream.write_all(payload);
    }

    #[test]
    fn apple_cdn_allowlist_blocks_spoofing_and_untrusted_hosts() {
        assert!(is_allowed_apple_cdn_url(
            "https://download.developer.apple.com/Developer_Tools/Xcode.xip",
            false
        ));
        assert!(is_allowed_apple_cdn_url(
            "https://updates.cdn-apple.com/2025/ios/runtime.dmg",
            false
        ));
        assert!(!is_allowed_apple_cdn_url(
            "http://download.developer.apple.com/Xcode.xip",
            false
        ));
        assert!(!is_allowed_apple_cdn_url(
            "https://download.developer.apple.com@evil.example/Xcode.xip",
            false
        ));
        assert!(!is_allowed_apple_cdn_url(
            "https://evil-download.developer.apple.com/Xcode.xip",
            false
        ));
        assert!(is_allowed_apple_cdn_url(
            "http://127.0.0.1:8080/x.xip",
            true
        ));
        assert!(!is_allowed_apple_cdn_url(
            "http://127.0.0.1:8080/x.xip",
            false
        ));
    }

    #[test]
    fn native_range_downloader_probes_fastest_mirror_downloads_parallel_and_resumes() {
        let payload: Arc<Vec<u8>> = Arc::new((0..16_384u32).map(|i| (i % 251) as u8).collect());
        let sha = sha256_hex(&payload);
        let stop = Arc::new(AtomicBool::new(false));
        let (slow_url, _slow_hits, slow_h) =
            spawn_range_server(Arc::clone(&payload), 120, true, Arc::clone(&stop));
        let (fast_url, fast_hits, fast_h) =
            spawn_range_server(Arc::clone(&payload), 0, true, Arc::clone(&stop));

        let dir = TempDir::new().unwrap();
        let req = ArtifactDownloadRequest {
            mirror_urls: vec![format!("{slow_url}/art"), format!("{fast_url}/art")],
            destination_dir: dir.path().to_path_buf(),
            filename: String::from("Xcode_16.xip.part"),
            expected_sha256: sha.clone(),
            expected_bytes: payload.len() as u64,
            connections: 4,
            min_chunk_bytes: 2_048,
            disk_space_floor_bytes: 1_024,
            retries_max: 2,
            allow_loopback_http: true,
            cookies: None,
        };

        let mut events = Vec::new();
        let res = NativeRangeDownloader::new(5)
            .download_artifact(&req, &mut |ev| events.push(ev.clone()))
            .unwrap();
        stop.store(true, Ordering::SeqCst);
        slow_h.join().unwrap();
        fast_h.join().unwrap();

        assert_eq!(res.backend, "native-range");
        assert!(res.selected_url.starts_with(&fast_url));
        assert!(fast_hits.load(Ordering::SeqCst) >= 5);
        assert_eq!(fs::read(&res.part_path).unwrap(), *payload);
        assert!(!chunks_state_path(&res.part_path).exists());
        assert!(
            events
                .iter()
                .any(|e| matches!(e, DownloadEvent::MirrorSelected { .. }))
        );
    }

    #[test]
    fn single_stream_fallback_and_checksum_rejection() {
        let payload: Arc<Vec<u8>> = Arc::new(b"single-stream-apple-archive".to_vec());
        let stop = Arc::new(AtomicBool::new(false));
        let (url, _, handle) =
            spawn_range_server(Arc::clone(&payload), 0, false, Arc::clone(&stop));

        let dir = TempDir::new().unwrap();
        let bad_req = ArtifactDownloadRequest {
            mirror_urls: vec![format!("{url}/x.dmg")],
            destination_dir: dir.path().to_path_buf(),
            filename: String::from("bad.dmg.part"),
            expected_sha256: "0".repeat(64),
            expected_bytes: payload.len() as u64,
            connections: 4,
            min_chunk_bytes: 8,
            disk_space_floor_bytes: 1_024,
            retries_max: 1,
            allow_loopback_http: true,
            cookies: None,
        };
        let err = NativeRangeDownloader::new(5)
            .download_artifact(&bad_req, &mut |_| {})
            .unwrap_err();
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();

        assert!(matches!(err, CoreError::ChecksumMismatch { .. }));
        assert!(!dir.path().join("bad.dmg.part").exists());
    }

    #[cfg(unix)]
    #[test]
    fn aria2c_downloader_passes_cookies_via_0600_file_never_argv() {
        use std::os::unix::fs::PermissionsExt as _;

        let payload: Arc<Vec<u8>> = Arc::new(b"aria2c-downloaded-xcode".to_vec());
        let sha = sha256_hex(&payload);
        let stop = Arc::new(AtomicBool::new(false));
        let (url, _, handle) = spawn_range_server(Arc::clone(&payload), 0, true, Arc::clone(&stop));

        let dir = TempDir::new().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let argv_log = dir.path().join("aria2c-argv.log");
        let mode_log = dir.path().join("aria2c-mode.log");
        let mock_aria2c = bin_dir.join("aria2c");
        let script = format!(
            "#!/bin/sh\n\
             set -eu\n\
             printf '%s\\n' \"$*\" > \"{}\"\n\
             out_dir=\"\"\n\
             out_file=\"\"\n\
             cookie_file=\"\"\n\
             while [ \"$#\" -gt 0 ]; do\n\
               case \"$1\" in\n\
                 --dir) out_dir=\"$2\"; shift 2 ;;\n\
                 --out) out_file=\"$2\"; shift 2 ;;\n\
                 --load-cookies=*) cookie_file=\"${{1#--load-cookies=}}\"; shift ;;\n\
                 *) shift ;;\n\
               esac\n\
             done\n\
             stat -c '%a' \"$cookie_file\" > \"{}\"\n\
             grep -q 'SECRET_ADC_TOKEN' \"$cookie_file\"\n\
             printf '%s' 'aria2c-downloaded-xcode' > \"$out_dir/$out_file\"\n",
            argv_log.display(),
            mode_log.display()
        );
        fs::write(&mock_aria2c, script).unwrap();
        fs::set_permissions(&mock_aria2c, fs::Permissions::from_mode(0o755)).unwrap();

        let selected = select_artifact_downloader(Some(bin_dir.to_str().unwrap()));
        assert_eq!(selected.backend_name(), "aria2c");

        let cookies = AppleSessionCookies {
            adc_download_auth: Some(SecretString::new("SECRET_ADC_TOKEN")),
            ..AppleSessionCookies::default()
        };
        let req = ArtifactDownloadRequest {
            mirror_urls: vec![format!("{url}/Xcode.xip")],
            destination_dir: dir.path().join("dl"),
            filename: String::from("Xcode.xip.part"),
            expected_sha256: sha,
            expected_bytes: payload.len() as u64,
            connections: 4,
            min_chunk_bytes: 1_024,
            disk_space_floor_bytes: 1_024,
            retries_max: 1,
            allow_loopback_http: true,
            cookies: Some(cookies),
        };
        let result = selected.download_artifact(&req, &mut |_| {}).unwrap();
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();

        assert_eq!(result.backend, "aria2c");
        let recorded_argv = fs::read_to_string(&argv_log).unwrap();
        assert!(!recorded_argv.contains("SECRET_ADC_TOKEN"));
        assert!(recorded_argv.contains("--load-cookies="));
        assert_eq!(fs::read_to_string(&mode_log).unwrap().trim(), "600");

        let leftovers: Vec<_> = fs::read_dir(dir.path().join("dl"))
            .unwrap()
            .filter_map(std::result::Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains("cookies"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn resumes_incomplete_chunks_without_refetching_completed_ranges() {
        let payload: Arc<Vec<u8>> = Arc::new((0..8_192u32).map(|i| (i % 199) as u8).collect());
        let sha = sha256_hex(&payload);
        let stop = Arc::new(AtomicBool::new(false));
        let (url, hits, handle) =
            spawn_range_server(Arc::clone(&payload), 0, true, Arc::clone(&stop));

        let dir = TempDir::new().unwrap();
        let part_path = dir.path().join("resumable.xip.part");
        let state_path = chunks_state_path(&part_path);
        let mut partial = vec![0u8; payload.len()];
        partial[..4_096].copy_from_slice(&payload[..4_096]);
        fs::write(&part_path, partial).unwrap();

        let plan = ChunkPlan {
            url: format!("{url}/resumable.xip"),
            expected_bytes: payload.len() as u64,
            expected_sha256: sha.clone(),
            chunks: vec![
                ChunkRecord {
                    index: 0,
                    start: 0,
                    end_inclusive: 4_095,
                    completed: true,
                },
                ChunkRecord {
                    index: 1,
                    start: 4_096,
                    end_inclusive: 8_191,
                    completed: false,
                },
            ],
        };
        save_chunk_plan(&state_path, &plan).unwrap();

        let req = ArtifactDownloadRequest {
            mirror_urls: vec![format!("{url}/resumable.xip")],
            destination_dir: dir.path().to_path_buf(),
            filename: String::from("resumable.xip.part"),
            expected_sha256: sha,
            expected_bytes: payload.len() as u64,
            connections: 2,
            min_chunk_bytes: 2_048,
            disk_space_floor_bytes: 1_024,
            retries_max: 1,
            allow_loopback_http: true,
            cookies: None,
        };
        let res = NativeRangeDownloader::new(5)
            .download_artifact(&req, &mut |_| {})
            .unwrap();
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();

        // Only 1 HEAD probe + 1 GET for incomplete chunk 1 = 2 requests total.
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(fs::read(&res.part_path).unwrap(), *payload);
        assert!(!state_path.exists());
    }
}
