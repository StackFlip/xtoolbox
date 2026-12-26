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
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize;

use crate::apple_auth::AppleSessionCookies;
use crate::apple_store::ensure_disk_space;
use crate::atomic::{ensure_dir, read_bounded, remove_file_best_effort, write_atomic};
use crate::doctor::find_executable_in_path;
use crate::downloader::{
    DOWNLOAD_BUFFER_BYTES, retry_interrupted, sha256_file_streaming, write_all_bounded,
};
use crate::manifest::{is_allowed_download_url, is_valid_sha256_hex, parse_download_url};
use crate::swift::run_command_bounded;
use crate::zsync::ByteRange;
use crate::{CoreError, PRODUCT_NAME, TOOLBOX_VERSION};

/// Default parallel Range connection count for large Apple artifacts.
pub const PARALLEL_CONNECTIONS_DEFAULT: u32 = 8;

/// Hard upper bound on concurrent Range connections.
pub const PARALLEL_CONNECTIONS_MAX: u32 = 16;

/// Default minimum byte size per Range chunk (1 MiB).
pub const CHUNK_BYTES_MIN: u64 = 1024 * 1024;

/// Maximum byte size permitted for a single Range chunk (64 MiB).
pub const CHUNK_BYTES_MAX: u64 = 64 * 1024 * 1024;

/// Maximum HTTP redirects followed when all hops remain on allowlisted hosts.
pub const DOWNLOAD_REDIRECTS_MAX: usize = 5;

/// Wall-clock timeout in seconds for external `aria2c` artifact transfers (4 hours).
pub const ARIA2C_DOWNLOAD_TIMEOUT_SECS: u64 = 14_400;

/// Timeout in seconds for per-mirror latency probes.
pub const MIRROR_PROBE_TIMEOUT_SECS: u64 = 5;

/// Maximum candidate mirror URLs accepted in a single request.
pub const MIRROR_CANDIDATES_MAX: usize = 16;

/// Maximum resumable `.chunks.json` state file size (256 KiB).
pub const CHUNK_STATE_BYTES_MAX: u64 = 262_144;

/// Default retry attempts per chunk or stream.
pub const CHUNK_RETRIES_MAX: u32 = 3;

/// Maximum disjoint byte ranges batched into a single RFC 9110 multi-range HTTP request.
pub const MULTI_RANGE_BATCH_MAX: usize = 32;

/// Maximum `Range:` header byte length permitted for a single multi-range HTTP request.
const MULTI_RANGE_HEADER_BYTES_MAX: usize = 2_048;
const MULTIPART_LINE_BYTES_MAX: usize = 1_024;
const MULTIPART_HEADERS_MAX: usize = 16;
const MULTIPART_PREAMBLE_LINES_MAX: usize = 16;

/// Official Apple CDN hostnames permitted for direct authenticated downloads (ADR-002).
pub const OFFICIAL_APPLE_CDN_HOSTS: [&str; 5] = [
    "download.developer.apple.com",
    "updates.cdn-apple.com",
    "swcdn.apple.com",
    "devimages-cdn.apple.com",
    "developer.apple.com",
];

static COOKIE_FILE_NONCE: AtomicU64 = AtomicU64::new(0);

/// Validates that `url` targets an official Apple CDN host over HTTPS (or loopback HTTP in tests).
#[must_use]
pub fn is_allowed_apple_cdn_url(url: &str, allow_loopback_http: bool) -> bool {
    let Some(uri) = parse_download_url(url, allow_loopback_http) else {
        return false;
    };
    uri.scheme_str() == Some("http")
        || uri.host().is_some_and(|host| {
            OFFICIAL_APPLE_CDN_HOSTS
                .iter()
                .any(|allowed| host.eq_ignore_ascii_case(allowed))
        })
}

/// Strips userinfo, query parameters, and fragments before emitting URLs in diagnostics.
#[must_use]
pub fn redact_url_for_diagnostics(url: &str) -> String {
    let no_frag = url.split('#').next().unwrap_or(url);
    let base = no_frag.split('?').next().unwrap_or(no_frag);
    let Some(scheme_pos) = base.find("://") else {
        return base.to_owned();
    };
    let prefix = base.get(..scheme_pos.saturating_add(3)).unwrap_or("");
    let rest = base.get(scheme_pos.saturating_add(3)..).unwrap_or("");
    let (authority, tail) = match rest.find('/') {
        Some(idx) => (rest.get(..idx).unwrap_or(""), rest.get(idx..).unwrap_or("")),
        None => (rest, ""),
    };
    let clean_auth = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    format!("{prefix}{clean_auth}{tail}")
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
    /// Runtime DMG extraction from a verified archive.
    Extracting {
        /// Cumulative output bytes written.
        extracted_bytes: u64,
        /// DMG entry length, excluding metadata and other files.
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorProbeResult {
    /// Winning mirror URL, redacted in diagnostics and serialized output.
    #[serde(serialize_with = "serialize_public_url")]
    pub url: String,
    /// Observed latency in milliseconds.
    pub latency_ms: u64,
    /// `true` when the mirror advertises `Accept-Ranges: bytes` or responds `206`.
    pub supports_ranges: bool,
    /// Optional content length reported by the server.
    pub content_length: Option<u64>,
    /// Strong HTTP validator reported by the selected representation.
    #[serde(default, skip_serializing)]
    pub strong_etag: Option<String>,
    #[serde(skip)]
    representation_url: String,
}

impl fmt::Debug for MirrorProbeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MirrorProbeResult")
            .field("url", &redact_url_for_diagnostics(&self.url))
            .field("latency_ms", &self.latency_ms)
            .field("supports_ranges", &self.supports_ranges)
            .field("content_length", &self.content_length)
            .finish_non_exhaustive()
    }
}

pub(crate) fn serialize_public_url<S: serde::Serializer>(
    url: &str,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&redact_url_for_diagnostics(url))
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
    /// Published lowercase 64-character hex SHA-256 digest, when available.
    pub expected_sha256: Option<String>,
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
            .field(
                "mirror_urls",
                &self
                    .mirror_urls
                    .iter()
                    .map(|url| redact_url_for_diagnostics(url))
                    .collect::<Vec<_>>(),
            )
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

/// Selects [`Aria2cDownloader`] when `request.expected_sha256.is_some()` and `aria2c` is on
/// `path_env`, otherwise returns [`NativeRangeDownloader`].
#[must_use]
pub fn select_artifact_downloader_for_request(
    request: &ArtifactDownloadRequest,
    path_env: Option<&str>,
) -> Box<dyn ArtifactDownloader> {
    if request.expected_sha256.is_some() {
        return select_artifact_downloader(path_env);
    }
    Box::new(NativeRangeDownloader::default())
}

#[expect(
    clippy::disallowed_methods,
    reason = "subprocess seam: reads host PATH once to select optional aria2c downloader"
)]
pub(crate) fn select_host_artifact_downloader(
    request: &ArtifactDownloadRequest,
) -> Box<dyn ArtifactDownloader> {
    let path_env = std::env::var("PATH").ok();
    select_artifact_downloader_for_request(request, path_env.as_deref())
}

/// Deduplicates candidate mirror URLs while preserving first-seen order and enforcing
/// [`MIRROR_CANDIDATES_MAX`].
#[must_use]
pub fn deduplicate_mirror_urls(urls: &[String]) -> Vec<String> {
    let mut unique = Vec::with_capacity(urls.len().min(MIRROR_CANDIDATES_MAX));
    for raw in urls {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !unique.iter().any(|existing: &String| existing == trimmed) {
            unique.push(trimmed.to_owned());
            if unique.len() >= MIRROR_CANDIDATES_MAX {
                break;
            }
        }
    }
    unique
}

/// Probes candidate Apple CDN mirrors with bounded timeouts and picks the fastest healthy edge.
///
/// Deduplicates identical candidate URLs before probing and probes multiple distinct edges
/// concurrently with deterministic candidate-order tie-breaking.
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
    let unique = deduplicate_mirror_urls(candidates);
    if unique.is_empty() {
        return Err(CoreError::DownloadFailed {
            url: String::new(),
            message: String::from("mirror candidate list is empty after deduplication"),
        });
    }

    on_event(&DownloadEvent::MirrorProbeStarted {
        candidate_count: unique.len(),
    });

    let agent = build_probe_agent(timeout_secs.max(1));
    let outcomes = probe_mirrors_concurrently(&agent, &unique, cookies, allow_loopback_http);
    let mut best: Option<(usize, MirrorProbeResult)> = None;
    let mut last_error = String::from("no healthy mirrors responded");

    for (idx, outcome) in outcomes.into_iter().enumerate() {
        match outcome {
            Ok(result) => {
                let replace = best.as_ref().is_none_or(|(best_idx, cur)| {
                    result.latency_ms < cur.latency_ms
                        || (result.latency_ms == cur.latency_ms && idx < *best_idx)
                });
                if replace {
                    best = Some((idx, result));
                }
            }
            Err(err) => last_error = err,
        }
    }

    let (_, winner) = best.ok_or_else(|| CoreError::DownloadFailed {
        url: redact_url_for_diagnostics(unique.first().map_or("", String::as_str)),
        message: format!("all {} mirror probes failed: {last_error}", unique.len()),
    })?;

    on_event(&DownloadEvent::MirrorSelected {
        url: redact_url_for_diagnostics(&winner.url),
        latency_ms: winner.latency_ms,
    });
    Ok(winner)
}

fn probe_mirrors_concurrently(
    agent: &ureq::Agent,
    candidates: &[String],
    cookies: Option<&AppleSessionCookies>,
    allow_loopback_http: bool,
) -> Vec<Result<MirrorProbeResult, String>> {
    if let [single] = candidates {
        return vec![probe_single_mirror(
            agent,
            single,
            cookies,
            allow_loopback_http,
        )];
    }
    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(candidates.len());
        for url in candidates {
            handles.push(
                scope.spawn(move || probe_single_mirror(agent, url, cookies, allow_loopback_http)),
            );
        }
        let mut results = Vec::with_capacity(handles.len());
        for handle in handles {
            match handle.join() {
                Ok(res) => results.push(res),
                Err(_) => results.push(Err(String::from("mirror probe worker panicked"))),
            }
        }
        results
    })
}

fn probe_single_mirror(
    agent: &ureq::Agent,
    url: &str,
    cookies: Option<&AppleSessionCookies>,
    allow_loopback_http: bool,
) -> Result<MirrorProbeResult, String> {
    let cookie_hdr = cookies.and_then(AppleSessionCookies::to_cookie_header);
    let started = Instant::now();
    let (final_url, response) = execute_with_allowed_redirects(
        agent,
        RedirectMethod::Head,
        url,
        None,
        cookie_hdr.as_ref(),
        allow_loopback_http,
    )?;
    let status = response.status().as_u16();
    let selected_url = if cookie_hdr.is_some() {
        url.to_owned()
    } else {
        final_url.clone()
    };
    if status == 405 {
        return probe_via_range_zero(
            agent,
            &selected_url,
            cookie_hdr.as_ref(),
            allow_loopback_http,
        );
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
        url: selected_url,
        latency_ms,
        supports_ranges,
        content_length,
        strong_etag: strong_etag(response.headers()).map(str::to_owned),
        representation_url: final_url,
    })
}

fn probe_via_range_zero(
    agent: &ureq::Agent,
    url: &str,
    cookie_hdr: Option<&crate::apple_auth::SecretString>,
    allow_loopback_http: bool,
) -> Result<MirrorProbeResult, String> {
    let started = Instant::now();
    let (final_url, response) = execute_with_allowed_redirects(
        agent,
        RedirectMethod::Get,
        url,
        Some(("bytes=0-0", None)),
        cookie_hdr,
        allow_loopback_http,
    )?;
    let status = response.status().as_u16();
    if status != 200 && status != 206 {
        return Err(format!("HTTP {status}"));
    }
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(MirrorProbeResult {
        url: if cookie_hdr.is_some() {
            url.to_owned()
        } else {
            final_url.clone()
        },
        latency_ms,
        supports_ranges: status == 206,
        content_length: None,
        strong_etag: strong_etag(response.headers()).map(str::to_owned),
        representation_url: final_url,
    })
}

fn strong_etag(headers: &ureq::http::HeaderMap) -> Option<&str> {
    const ETAG_BYTES_MAX: usize = 256;
    let mut values = headers.get_all("etag").iter();
    let tag = values.next()?.to_str().ok()?;
    if tag.len() > ETAG_BYTES_MAX || values.next().is_some() {
        return None;
    }
    let opaque = tag.strip_prefix('"')?.strip_suffix('"')?;
    opaque
        .bytes()
        .all(|byte| matches!(byte, 0x21 | 0x23..=0x7e))
        .then_some(tag)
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

/// Configuration for [`NativeRangeDownloader::fetch_ranges_into_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeFetchOptions {
    /// Expected full target byte length used to validate `Content-Range: .../<total>`.
    pub expected_total_bytes: u64,
    /// Permit `http://127.0.0.1` / `localhost` URLs for loopback tests.
    pub allow_loopback_http: bool,
    /// Permit any valid HTTPS download URL (`false` restricts to official Apple CDNs).
    pub allow_non_apple_https: bool,
    /// Maximum retry attempts per span.
    pub retries_max: u32,
}

impl NativeRangeDownloader {
    /// Creates a [`NativeRangeDownloader`] with an explicit per-request timeout.
    #[must_use]
    pub const fn new(timeout_secs: u64) -> Self {
        Self {
            timeout_secs: if timeout_secs == 0 { 1 } else { timeout_secs },
        }
    }

    /// Downloads explicit [`ByteRange`] spans from `url` into `dest_path` at each span's offset.
    ///
    /// Used by `.zsync` delta transfers layered onto `NativeRangeDownloader`. Returns the exact
    /// HTTP Range payload bytes transferred across all spans, or fails if the server ignores
    /// `Range` (`200`), returns a mismatched `Content-Range`, or rotates a pinned strong `ETag`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`], [`CoreError::ByteCountMismatch`], or [`CoreError::Io`].
    pub fn fetch_ranges_into_file(
        &self,
        url: &str,
        dest_path: &Path,
        ranges: &[ByteRange],
        options: RangeFetchOptions,
    ) -> Result<u64, CoreError> {
        let allowlist = if options.allow_non_apple_https {
            RedirectAllowlist::GeneralHttps
        } else {
            RedirectAllowlist::AppleCdn
        };
        if !allowlist.allows(url, options.allow_loopback_http) {
            return Err(CoreError::DownloadFailed {
                url: redact_url_for_diagnostics(url),
                message: String::from("URL is not allowed for Range transfer"),
            });
        }
        if ranges.is_empty() {
            return Ok(0);
        }

        let merged = coalesce_adjacent_ranges(ranges, options.expected_total_bytes, url)?;
        let batches = batch_byte_ranges(&merged);
        let agent = build_stream_agent(self.timeout_secs);
        let attempts = options.retries_max.max(1);
        let mut pinned_etag: Option<String> = None;
        let mut multi_range_supported = true;
        let mut total_transferred: u64 = 0;

        for batch in batches {
            if batch.len() > 1 && multi_range_supported {
                match fetch_multi_byte_range_with_retry(
                    &agent,
                    url,
                    dest_path,
                    batch,
                    options,
                    allowlist,
                    attempts,
                    &mut pinned_etag,
                )? {
                    MultiRangeOutcome::Completed(written) => {
                        total_transferred = total_transferred.saturating_add(written);
                        continue;
                    }
                    MultiRangeOutcome::FallbackSingleRange => {
                        multi_range_supported = false;
                    }
                }
            }
            for range in batch {
                let written = fetch_single_byte_range_with_retry(
                    &agent,
                    url,
                    dest_path,
                    *range,
                    options,
                    allowlist,
                    attempts,
                    &mut pinned_etag,
                )?;
                total_transferred = total_transferred.saturating_add(written);
            }
        }

        OpenOptions::new()
            .write(true)
            .open(dest_path)
            .map_err(|err| CoreError::io("open range target for sync", dest_path, &err))?
            .sync_all()
            .map_err(|err| CoreError::io("sync range target", dest_path, &err))?;
        Ok(total_transferred)
    }
}

enum MultiRangeOutcome {
    Completed(u64),
    FallbackSingleRange,
}

fn coalesce_adjacent_ranges(
    ranges: &[ByteRange],
    expected_total_bytes: u64,
    url: &str,
) -> Result<Vec<ByteRange>, CoreError> {
    let mut sorted = Vec::with_capacity(ranges.len());
    for range in ranges {
        if range.start > range.end_inclusive {
            return Err(CoreError::DownloadFailed {
                url: redact_url_for_diagnostics(url),
                message: String::from("requested byte range start exceeds end"),
            });
        }
        if range.end_inclusive >= expected_total_bytes {
            return Err(CoreError::DownloadFailed {
                url: redact_url_for_diagnostics(url),
                message: String::from("requested byte range exceeds expected target size"),
            });
        }
        sorted.push(*range);
    }
    sorted.sort_unstable_by_key(|r| (r.start, r.end_inclusive));

    let mut merged: Vec<ByteRange> = Vec::with_capacity(sorted.len());
    for span in sorted {
        if let Some(last) = merged.last_mut()
            && span.start <= last.end_inclusive.saturating_add(1)
        {
            last.end_inclusive = last.end_inclusive.max(span.end_inclusive);
        } else {
            merged.push(span);
        }
    }
    Ok(merged)
}

fn batch_byte_ranges(ranges: &[ByteRange]) -> Vec<&[ByteRange]> {
    let mut batches = Vec::new();
    let mut start = 0usize;
    while start < ranges.len() {
        let mut end = start;
        let mut hdr_len = "bytes=".len();
        while end < ranges.len() && end.saturating_sub(start) < MULTI_RANGE_BATCH_MAX {
            let Some(span) = ranges.get(end) else {
                break;
            };
            let sep = usize::from(end > start);
            let piece_len = format!("{}-{}", span.start, span.end_inclusive).len();
            if end > start
                && hdr_len.saturating_add(sep).saturating_add(piece_len)
                    > MULTI_RANGE_HEADER_BYTES_MAX
            {
                break;
            }
            hdr_len = hdr_len.saturating_add(sep).saturating_add(piece_len);
            end = end.saturating_add(1);
        }
        if end == start {
            end = start.saturating_add(1);
        }
        if let Some(slice) = ranges.get(start..end) {
            batches.push(slice);
        }
        start = end;
    }
    batches
}

fn format_multi_range_header(batch: &[ByteRange]) -> String {
    let mut header = String::from("bytes=");
    for (idx, span) in batch.iter().enumerate() {
        if idx > 0 {
            header.push(',');
        }
        if fmt::Write::write_fmt(
            &mut header,
            format_args!("{}-{}", span.start, span.end_inclusive),
        )
        .is_err()
        {}
    }
    header
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper coordinating multi-range batch, allowlist, retries, and ETag pinning"
)]
fn fetch_multi_byte_range_with_retry(
    agent: &ureq::Agent,
    url: &str,
    dest_path: &Path,
    batch: &[ByteRange],
    options: RangeFetchOptions,
    allowlist: RedirectAllowlist,
    attempts: u32,
    pinned_etag: &mut Option<String>,
) -> Result<MultiRangeOutcome, CoreError> {
    let mut last_err: Option<CoreError> = None;
    for _ in 0..attempts {
        match fetch_multi_byte_range(
            agent,
            url,
            dest_path,
            batch,
            options,
            allowlist,
            pinned_etag,
        ) {
            Ok(outcome) => return Ok(outcome),
            Err(RangeSpanError::Fatal(err)) => return Err(err),
            Err(RangeSpanError::Retryable(err)) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| CoreError::DownloadFailed {
        url: redact_url_for_diagnostics(url),
        message: String::from("multi-range fetch retries exhausted"),
    }))
}

fn fetch_multi_byte_range(
    agent: &ureq::Agent,
    url: &str,
    dest_path: &Path,
    batch: &[ByteRange],
    options: RangeFetchOptions,
    allowlist: RedirectAllowlist,
    pinned_etag: &mut Option<String>,
) -> Result<MultiRangeOutcome, RangeSpanError> {
    let range_hdr = format_multi_range_header(batch);
    let (final_url, response) = execute_with_allowlist(
        agent,
        RedirectMethod::Get,
        url,
        Some((&range_hdr, pinned_etag.as_deref())),
        None,
        options.allow_loopback_http,
        allowlist,
    )
    .map_err(|detail| {
        RangeSpanError::Retryable(CoreError::DownloadFailed {
            url: redact_url_for_diagnostics(url),
            message: format!("multi-range request failed: {detail}"),
        })
    })?;

    let status = response.status().as_u16();
    let redacted = redact_url_for_diagnostics(&final_url);
    if status == 404 || (status == 412 && pinned_etag.is_some()) {
        return Err(RangeSpanError::Fatal(CoreError::DownloadFailed {
            url: redacted,
            message: format!("multi-range fetch returned HTTP {status}"),
        }));
    }
    if matches!(status, 200 | 400 | 416) {
        return Ok(MultiRangeOutcome::FallbackSingleRange);
    }
    if status != 206 {
        return Err(RangeSpanError::Retryable(CoreError::DownloadFailed {
            url: redacted,
            message: format!("multi-range fetch expected HTTP 206, got HTTP {status}"),
        }));
    }
    let Some(boundary) = parse_multipart_byteranges_boundary(response.headers()) else {
        return Ok(MultiRangeOutcome::FallbackSingleRange);
    };
    verify_or_pin_etag(response.headers(), &redacted, pinned_etag)?;
    let bytes = write_multipart_ranges_to_file(
        response.into_body().into_reader(),
        dest_path,
        &redacted,
        &boundary,
        batch,
        options.expected_total_bytes,
    )
    .map_err(RangeSpanError::Fatal)?;
    Ok(MultiRangeOutcome::Completed(bytes))
}

fn verify_or_pin_etag(
    headers: &ureq::http::HeaderMap,
    redacted_url: &str,
    pinned_etag: &mut Option<String>,
) -> Result<(), RangeSpanError> {
    if let Some(expected_tag) = pinned_etag.as_deref() {
        if strong_etag(headers) != Some(expected_tag) {
            return Err(RangeSpanError::Fatal(CoreError::DownloadFailed {
                url: redacted_url.to_owned(),
                message: String::from("server ETag rotated during delta range fetch"),
            }));
        }
    } else if let Some(tag) = strong_etag(headers) {
        *pinned_etag = Some(tag.to_owned());
    }
    Ok(())
}

fn parse_multipart_byteranges_boundary(headers: &ureq::http::HeaderMap) -> Option<String> {
    let raw = headers.get("content-type")?.to_str().ok()?;
    let mut parts = raw.split(';').map(str::trim);
    let media_type = parts.next()?;
    if !media_type.eq_ignore_ascii_case("multipart/byteranges") {
        return None;
    }
    for param in parts {
        let Some((key, val)) = param.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("boundary") {
            continue;
        }
        let cleaned = val
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or_else(|| val.trim());
        if !cleaned.is_empty()
            && cleaned.len() <= 128
            && !cleaned.bytes().any(|b| b.is_ascii_control())
        {
            return Some(cleaned.to_owned());
        }
    }
    None
}

fn write_multipart_ranges_to_file<R: Read>(
    reader: R,
    dest_path: &Path,
    redacted_url: &str,
    boundary: &str,
    batch: &[ByteRange],
    expected_total_bytes: u64,
) -> Result<u64, CoreError> {
    let mut buf_reader = BufReader::new(reader);
    let delim = format!("--{boundary}");
    let close_delim = format!("--{boundary}--");
    consume_multipart_preamble(&mut buf_reader, &delim, redacted_url)?;

    let mut file = OpenOptions::new()
        .write(true)
        .open(dest_path)
        .map_err(|err| CoreError::io("open dest file for multi-range", dest_path, &err))?;
    let mut received = vec![false; batch.len()];
    let mut total_written: u64 = 0;
    let mut copy_buf = vec![0u8; DOWNLOAD_BUFFER_BYTES];

    for _ in 0..batch.len() {
        let span = read_multipart_part_range(&mut buf_reader, expected_total_bytes, redacted_url)?;
        let slot_idx = batch
            .iter()
            .enumerate()
            .find(|(idx, candidate)| **candidate == span && received.get(*idx) == Some(&false))
            .map(|(idx, _)| idx)
            .ok_or_else(|| CoreError::DownloadFailed {
                url: redacted_url.to_owned(),
                message: String::from("multipart/byteranges returned unexpected or duplicate span"),
            })?;
        file.seek(SeekFrom::Start(span.start))
            .map_err(|err| CoreError::io("seek multi-range offset", dest_path, &err))?;
        let part_len = span.len_bytes();
        copy_exact_bytes(
            &mut buf_reader,
            &mut file,
            dest_path,
            redacted_url,
            part_len,
            &mut copy_buf,
        )?;
        if let Some(flag) = received.get_mut(slot_idx) {
            *flag = true;
        }
        total_written = total_written.saturating_add(part_len);

        let is_closed =
            consume_next_multipart_boundary(&mut buf_reader, &delim, &close_delim, redacted_url)?;
        if is_closed {
            break;
        }
    }

    if !received.iter().all(|flag| *flag) {
        return Err(CoreError::DownloadFailed {
            url: redacted_url.to_owned(),
            message: String::from("multipart/byteranges response omitted requested spans"),
        });
    }
    file.sync_data()
        .map_err(|err| CoreError::io("sync multi-range data", dest_path, &err))?;
    Ok(total_written)
}

fn consume_multipart_preamble<R: BufRead>(
    reader: &mut R,
    delim: &str,
    redacted_url: &str,
) -> Result<(), CoreError> {
    let mut line = String::new();
    for _ in 0..MULTIPART_PREAMBLE_LINES_MAX {
        if !read_line_bounded(reader, &mut line, redacted_url)? {
            break;
        }
        if line.trim_end_matches(['\r', '\n', ' ', '\t']) == delim {
            return Ok(());
        }
    }
    Err(CoreError::DownloadFailed {
        url: redacted_url.to_owned(),
        message: String::from("multipart/byteranges missing opening boundary"),
    })
}

fn read_multipart_part_range<R: BufRead>(
    reader: &mut R,
    expected_total_bytes: u64,
    redacted_url: &str,
) -> Result<ByteRange, CoreError> {
    let mut line = String::new();
    let mut found: Option<ByteRange> = None;
    for _ in 0..MULTIPART_HEADERS_MAX {
        if !read_line_bounded(reader, &mut line, redacted_url)? {
            return Err(CoreError::DownloadFailed {
                url: redacted_url.to_owned(),
                message: String::from("multipart/byteranges part truncated in headers"),
            });
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return found.ok_or_else(|| CoreError::DownloadFailed {
                url: redacted_url.to_owned(),
                message: String::from("multipart/byteranges part missing Content-Range"),
            });
        }
        if let Some((key, value)) = trimmed.split_once(':')
            && key.trim().eq_ignore_ascii_case("content-range")
        {
            found = parse_content_range_span(value, expected_total_bytes);
        }
    }
    Err(CoreError::DownloadFailed {
        url: redacted_url.to_owned(),
        message: String::from("multipart/byteranges part headers exceeded line cap"),
    })
}

fn consume_next_multipart_boundary<R: BufRead>(
    reader: &mut R,
    delim: &str,
    close_delim: &str,
    redacted_url: &str,
) -> Result<bool, CoreError> {
    let mut line = String::new();
    for _ in 0..4 {
        if !read_line_bounded(reader, &mut line, redacted_url)? {
            return Err(CoreError::DownloadFailed {
                url: redacted_url.to_owned(),
                message: String::from("multipart/byteranges missing closing boundary"),
            });
        }
        let trimmed = line.trim_end_matches(['\r', '\n', ' ', '\t']);
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == close_delim {
            return Ok(true);
        }
        if trimmed == delim {
            return Ok(false);
        }
        return Err(CoreError::DownloadFailed {
            url: redacted_url.to_owned(),
            message: String::from("multipart/byteranges unexpected delimiter"),
        });
    }
    Err(CoreError::DownloadFailed {
        url: redacted_url.to_owned(),
        message: String::from("multipart/byteranges excessive blank lines before boundary"),
    })
}

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    redacted_url: &str,
) -> Result<bool, CoreError> {
    out.clear();
    let mut raw = Vec::new();
    let mut limited = reader.take((MULTIPART_LINE_BYTES_MAX as u64).saturating_add(1));
    let got = retry_interrupted(|| limited.read_until(b'\n', &mut raw)).map_err(|_| {
        CoreError::DownloadFailed {
            url: redacted_url.to_owned(),
            message: String::from("failed reading multipart header line"),
        }
    })?;
    if got == 0 {
        return Ok(false);
    }
    if raw.len() > MULTIPART_LINE_BYTES_MAX {
        return Err(CoreError::DownloadFailed {
            url: redacted_url.to_owned(),
            message: String::from("multipart header line exceeded length cap"),
        });
    }
    let text = std::str::from_utf8(&raw).map_err(|_| CoreError::DownloadFailed {
        url: redacted_url.to_owned(),
        message: String::from("multipart header line is not valid UTF-8"),
    })?;
    out.push_str(text);
    Ok(true)
}

fn copy_exact_bytes<R: Read>(
    reader: &mut R,
    file: &mut File,
    dest_path: &Path,
    redacted_url: &str,
    expected_len: u64,
    buffer: &mut [u8],
) -> Result<(), CoreError> {
    let mut remaining = expected_len;
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let slice = buffer.get_mut(..want).unwrap_or(&mut []);
        let read_count =
            retry_interrupted(|| reader.read(slice)).map_err(|_| CoreError::DownloadFailed {
                url: redacted_url.to_owned(),
                message: String::from("multipart range body read failed"),
            })?;
        if read_count == 0 {
            return Err(CoreError::DownloadFailed {
                url: redacted_url.to_owned(),
                message: String::from("multipart range body truncated before Content-Range length"),
            });
        }
        let valid = buffer.get(..read_count).unwrap_or(&[]);
        write_all_bounded(file, valid)
            .map_err(|err| CoreError::io("write multipart range body", dest_path, &err))?;
        remaining = remaining.saturating_sub(read_count as u64);
    }
    Ok(())
}

fn parse_content_range_span(header: &str, expected_total: u64) -> Option<ByteRange> {
    let rest = header.trim().strip_prefix("bytes ")?;
    let (range_part, total_part) = rest.trim().split_once('/')?;
    let parsed_total = total_part.trim().parse::<u64>().ok()?;
    if parsed_total != expected_total {
        return None;
    }
    let (s, e) = range_part.trim().split_once('-')?;
    let start = s.trim().parse::<u64>().ok()?;
    let end_inclusive = e.trim().parse::<u64>().ok()?;
    (start <= end_inclusive && end_inclusive < expected_total).then_some(ByteRange {
        start,
        end_inclusive,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper coordinating explicit range bounds, allowlist, retries, and ETag pinning"
)]
fn fetch_single_byte_range_with_retry(
    agent: &ureq::Agent,
    url: &str,
    dest_path: &Path,
    range: ByteRange,
    options: RangeFetchOptions,
    allowlist: RedirectAllowlist,
    attempts: u32,
    pinned_etag: &mut Option<String>,
) -> Result<u64, CoreError> {
    let mut last_err: Option<CoreError> = None;
    for _ in 0..attempts {
        match fetch_single_byte_range(
            agent,
            url,
            dest_path,
            range,
            options,
            allowlist,
            pinned_etag,
        ) {
            Ok(bytes) => return Ok(bytes),
            Err(RangeSpanError::Fatal(err)) => return Err(err),
            Err(RangeSpanError::Retryable(err)) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| CoreError::DownloadFailed {
        url: redact_url_for_diagnostics(url),
        message: String::from("range fetch retries exhausted"),
    }))
}

enum RangeSpanError {
    Fatal(CoreError),
    Retryable(CoreError),
}

fn validate_range_response_headers(
    response: &ureq::http::Response<ureq::Body>,
    final_url: &str,
    range: ByteRange,
    expected_total_bytes: u64,
    pinned_etag: &mut Option<String>,
) -> Result<(), RangeSpanError> {
    let status = response.status().as_u16();
    let redacted = redact_url_for_diagnostics(final_url);
    if status == 200 || status == 404 || (status == 412 && pinned_etag.is_some()) {
        return Err(RangeSpanError::Fatal(CoreError::DownloadFailed {
            url: redacted,
            message: format!("range fetch returned HTTP {status}"),
        }));
    }
    if status != 206 {
        return Err(RangeSpanError::Retryable(CoreError::DownloadFailed {
            url: redacted,
            message: format!("range fetch expected HTTP 206, got HTTP {status}"),
        }));
    }
    if let Some(expected_tag) = pinned_etag.as_deref() {
        if strong_etag(response.headers()) != Some(expected_tag) {
            return Err(RangeSpanError::Fatal(CoreError::DownloadFailed {
                url: redacted,
                message: String::from("server ETag rotated during delta range fetch"),
            }));
        }
    } else if let Some(tag) = strong_etag(response.headers()) {
        *pinned_etag = Some(tag.to_owned());
    }
    let valid_range = response
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|hdr| {
            parse_and_verify_content_range(
                hdr,
                range.start,
                range.end_inclusive,
                expected_total_bytes,
            )
        });
    if !valid_range {
        return Err(RangeSpanError::Fatal(CoreError::DownloadFailed {
            url: redacted,
            message: String::from("range fetch returned missing or mismatched Content-Range"),
        }));
    }
    Ok(())
}

fn fetch_single_byte_range(
    agent: &ureq::Agent,
    url: &str,
    dest_path: &Path,
    range: ByteRange,
    options: RangeFetchOptions,
    allowlist: RedirectAllowlist,
    pinned_etag: &mut Option<String>,
) -> Result<u64, RangeSpanError> {
    let range_hdr = format!("bytes={}-{}", range.start, range.end_inclusive);
    let (final_url, response) = execute_with_allowlist(
        agent,
        RedirectMethod::Get,
        url,
        Some((&range_hdr, pinned_etag.as_deref())),
        None,
        options.allow_loopback_http,
        allowlist,
    )
    .map_err(|detail| {
        RangeSpanError::Retryable(CoreError::DownloadFailed {
            url: redact_url_for_diagnostics(url),
            message: format!("range request failed: {detail}"),
        })
    })?;

    validate_range_response_headers(
        &response,
        &final_url,
        range,
        options.expected_total_bytes,
        pinned_etag,
    )?;

    let expected_len = range.len_bytes();
    let chunk = ChunkRecord {
        index: 0,
        start: range.start,
        end_inclusive: range.end_inclusive,
        completed: false,
    };
    let abort = AtomicBool::new(false);
    write_chunk_body(
        response,
        dest_path,
        &final_url,
        &chunk,
        expected_len,
        &abort,
    )
    .map_err(RangeSpanError::Fatal)?;
    Ok(expected_len)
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
        ensure_disk_space_for_resume(
            &request.destination_dir,
            &part_path,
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
        self.download_with_probed_mirror(request, &mirror, &part_path, on_event)
    }
}

impl NativeRangeDownloader {
    fn download_with_probed_mirror(
        &self,
        request: &ArtifactDownloadRequest,
        mirror: &MirrorProbeResult,
        part_path: &Path,
        on_event: &mut dyn FnMut(&DownloadEvent),
    ) -> Result<ArtifactDownloadResult, CoreError> {
        let connections = clamped_connections(request.connections);
        let min_chunk = request.min_chunk_bytes.max(1);
        let use_parallel = mirror.supports_ranges
            && (request.expected_sha256.is_some() || mirror.strong_etag.is_some())
            && connections > 1
            && request.expected_bytes >= min_chunk.saturating_mul(2);

        on_event(&DownloadEvent::DownloadStarted {
            url: redact_url_for_diagnostics(&mirror.url),
            expected_bytes: request.expected_bytes,
            connections: if use_parallel { connections } else { 1 },
        });

        let state_path = chunks_state_path(part_path);
        if !use_parallel
            || self.download_parallel_chunks(request, mirror, part_path, &state_path, on_event)?
                == ParallelOutcome::FallbackSingleStream
        {
            remove_chunk_plan(&state_path)?;
            self.download_single_stream(request, &mirror.url, part_path, on_event)?;
        }

        let (sha256, bytes) =
            verify_downloaded_file(part_path, Some(&state_path), request, on_event)?;
        remove_file_best_effort(&state_path);
        on_event(&DownloadEvent::Completed {
            path: part_path.to_path_buf(),
            sha256: sha256.clone(),
            bytes,
        });
        Ok(ArtifactDownloadResult {
            part_path: part_path.to_path_buf(),
            selected_url: redact_url_for_diagnostics(&mirror.url),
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
    expected_sha256: Option<String>,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    representation_url_sha256: Option<String>,
    chunks: Vec<ChunkRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParallelOutcome {
    Completed,
    FallbackSingleStream,
}

enum WorkerEvent {
    CompletedChunk(u32),
    FallbackSingleStream,
    Failed(CoreError),
}

impl NativeRangeDownloader {
    fn download_parallel_chunks(
        &self,
        request: &ArtifactDownloadRequest,
        mirror: &MirrorProbeResult,
        part_path: &Path,
        state_path: &Path,
        on_event: &mut dyn FnMut(&DownloadEvent),
    ) -> Result<ParallelOutcome, CoreError> {
        let mut plan = load_or_init_chunk_plan(request, mirror, part_path, state_path)?;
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
            return Ok(ParallelOutcome::Completed);
        }

        let worker_count = clamped_connections(request.connections)
            .min(u32::try_from(pending.len()).unwrap_or(PARALLEL_CONNECTIONS_MAX))
            .max(1);
        let queue = Mutex::new(pending);
        let abort = AtomicBool::new(false);
        let agent = build_stream_agent(self.timeout_secs);
        let (tx, rx) = mpsc::channel::<WorkerEvent>();

        let outcome = thread::scope(|scope| {
            let queue_ref = &queue;
            let abort_ref = &abort;
            let agent_ref = &agent;
            for _ in 0..worker_count {
                let worker_tx = tx.clone();
                scope.spawn(move || {
                    run_chunk_worker(
                        agent_ref, mirror, part_path, request, queue_ref, abort_ref, &worker_tx,
                    );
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
        })?;
        if outcome == ParallelOutcome::Completed {
            OpenOptions::new()
                .write(true)
                .open(part_path)
                .map_err(|err| CoreError::io("open part file for final sync", part_path, &err))?
                .sync_all()
                .map_err(|err| CoreError::io("sync part file", part_path, &err))?;
        }
        Ok(outcome)
    }

    fn download_single_stream(
        &self,
        request: &ArtifactDownloadRequest,
        url: &str,
        part_path: &Path,
        on_event: &mut dyn FnMut(&DownloadEvent),
    ) -> Result<(), CoreError> {
        let agent = build_stream_agent(self.timeout_secs);
        let retries = request.retries_max.max(1);
        let mut last_err: Option<CoreError> = None;

        for _ in 0..retries {
            match stream_single_attempt(&agent, url, part_path, request, on_event) {
                Ok(()) => return Ok(()),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| CoreError::DownloadFailed {
            url: redact_url_for_diagnostics(url),
            message: String::from("single-stream download retries exhausted"),
        }))
    }
}

fn collect_chunk_progress(
    rx: mpsc::Receiver<WorkerEvent>,
    plan: &mut ChunkPlan,
    state_path: &Path,
    initial_bytes: u64,
    expected_bytes: u64,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Result<ParallelOutcome, CoreError> {
    let mut downloaded = initial_bytes;
    let mut first_error: Option<CoreError> = None;
    let mut fallback = false;

    for msg in rx {
        match msg {
            WorkerEvent::CompletedChunk(idx) => {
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
            WorkerEvent::FallbackSingleStream => fallback = true,
            WorkerEvent::Failed(err) if first_error.is_none() => first_error = Some(err),
            WorkerEvent::Failed(_) => {}
        }
    }
    if fallback {
        return Ok(ParallelOutcome::FallbackSingleStream);
    }
    if let Some(err) = first_error {
        return Err(err);
    }
    Ok(ParallelOutcome::Completed)
}

fn run_chunk_worker(
    agent: &ureq::Agent,
    mirror: &MirrorProbeResult,
    part_path: &Path,
    request: &ArtifactDownloadRequest,
    queue: &Mutex<VecDeque<ChunkRecord>>,
    abort: &AtomicBool,
    tx: &mpsc::Sender<WorkerEvent>,
) {
    let max_chunks = request.expected_bytes.max(1);
    for _ in 0..max_chunks {
        if abort.load(Ordering::Acquire) {
            break;
        }
        let next = queue.lock().ok().and_then(|mut q| q.pop_front());
        let Some(chunk) = next else {
            break;
        };
        let mut attempt_err: Option<CoreError> = None;
        let retries = request.retries_max.max(1);
        for _ in 0..retries {
            if abort.load(Ordering::Acquire) {
                return;
            }
            match fetch_and_write_chunk(agent, mirror, part_path, request, &chunk, abort) {
                Ok(ParallelOutcome::Completed) => {
                    attempt_err = None;
                    if let Err(_err) = tx.send(WorkerEvent::CompletedChunk(chunk.index)) {}
                    break;
                }
                Ok(ParallelOutcome::FallbackSingleStream) => {
                    abort.store(true, Ordering::Release);
                    if let Err(_err) = tx.send(WorkerEvent::FallbackSingleStream) {}
                    return;
                }
                Err(err) => attempt_err = Some(err),
            }
        }
        if let Some(err) = attempt_err {
            abort.store(true, Ordering::Release);
            if let Err(_err) = tx.send(WorkerEvent::Failed(err)) {}
            break;
        }
    }
}

fn fetch_and_write_chunk(
    agent: &ureq::Agent,
    mirror: &MirrorProbeResult,
    part_path: &Path,
    request: &ArtifactDownloadRequest,
    chunk: &ChunkRecord,
    abort: &AtomicBool,
) -> Result<ParallelOutcome, CoreError> {
    let url = &mirror.url;
    let etag = mirror.strong_etag.as_deref();
    let range_val = format!("bytes={}-{}", chunk.start, chunk.end_inclusive);
    let cookie_hdr = request
        .cookies
        .as_ref()
        .and_then(AppleSessionCookies::to_cookie_header);
    let (final_url, response) = execute_with_allowed_redirects(
        agent,
        RedirectMethod::Get,
        url,
        Some((&range_val, etag)),
        cookie_hdr.as_ref(),
        request.allow_loopback_http,
    )
    .map_err(|detail| CoreError::DownloadFailed {
        url: redact_url_for_diagnostics(url),
        message: format!("chunk {} request failed: {detail}", chunk.index),
    })?;
    let status = response.status().as_u16();
    if status == 200 || status == 412 && etag.is_some() {
        return Ok(ParallelOutcome::FallbackSingleStream);
    }
    if status != 206 {
        return Err(CoreError::DownloadFailed {
            url: redact_url_for_diagnostics(&final_url),
            message: format!("chunk {} expected HTTP 206, got HTTP {status}", chunk.index),
        });
    }
    if let Some(tag) = etag
        && (strong_etag(response.headers()) != Some(tag) || final_url != mirror.representation_url)
    {
        return Ok(ParallelOutcome::FallbackSingleStream);
    }
    let valid_range = response
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|hdr| {
            parse_and_verify_content_range(
                hdr,
                chunk.start,
                chunk.end_inclusive,
                request.expected_bytes,
            )
        });
    if !valid_range {
        return Err(CoreError::DownloadFailed {
            url: redact_url_for_diagnostics(&final_url),
            message: format!(
                "chunk {} returned missing or mismatched Content-Range",
                chunk.index
            ),
        });
    }

    let expected_len = chunk
        .end_inclusive
        .saturating_sub(chunk.start)
        .saturating_add(1);
    write_chunk_body(response, part_path, &final_url, chunk, expected_len, abort)
}

fn write_chunk_body(
    response: ureq::http::Response<ureq::Body>,
    part_path: &Path,
    final_url: &str,
    chunk: &ChunkRecord,
    expected_len: u64,
    abort: &AtomicBool,
) -> Result<ParallelOutcome, CoreError> {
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
        final_url,
        expected_len,
        abort,
    )?;
    if written != expected_len {
        return Err(CoreError::DownloadFailed {
            url: redact_url_for_diagnostics(final_url),
            message: format!(
                "chunk {} truncated: expected {expected_len} bytes, got {written}",
                chunk.index
            ),
        });
    }
    file.sync_data()
        .map_err(|err| CoreError::io("sync chunk data", part_path, &err))?;
    Ok(ParallelOutcome::Completed)
}

fn copy_bounded_chunk<R: Read>(
    mut reader: R,
    file: &mut File,
    part_path: &Path,
    url: &str,
    expected_len: u64,
    abort: &AtomicBool,
) -> Result<u64, CoreError> {
    let mut buffer = vec![0u8; DOWNLOAD_BUFFER_BYTES];
    let mut written: u64 = 0;
    loop {
        if abort.load(Ordering::Acquire) {
            return Err(CoreError::DownloadFailed {
                url: redact_url_for_diagnostics(url),
                message: String::from("chunk aborted due to sibling worker error"),
            });
        }
        let count = retry_interrupted(|| reader.read(&mut buffer)).map_err(|_| {
            CoreError::DownloadFailed {
                url: redact_url_for_diagnostics(url),
                message: String::from("chunk stream read failed"),
            }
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
        write_all_bounded(file, slice)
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
    let cookie_hdr = request
        .cookies
        .as_ref()
        .and_then(AppleSessionCookies::to_cookie_header);
    let (final_url, response) = execute_with_allowed_redirects(
        agent,
        RedirectMethod::Get,
        url,
        None,
        cookie_hdr.as_ref(),
        request.allow_loopback_http,
    )
    .map_err(|detail| CoreError::DownloadFailed {
        url: redact_url_for_diagnostics(url),
        message: detail,
    })?;
    let status = response.status().as_u16();
    if status != 200 && status != 206 {
        return Err(CoreError::DownloadFailed {
            url: redact_url_for_diagnostics(&final_url),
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
        let count = retry_interrupted(|| reader.read(&mut buffer)).map_err(|_| {
            CoreError::DownloadFailed {
                url: redact_url_for_diagnostics(&final_url),
                message: "stream read failed".into(),
            }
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
        write_all_bounded(&mut file, slice)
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
    mirror: &MirrorProbeResult,
    part_path: &Path,
    state_path: &Path,
) -> Result<ChunkPlan, CoreError> {
    let url = redact_url_for_diagnostics(&mirror.url);
    // ETags are scoped to a resource. Bind redirects and query parameters without
    // writing the transport URL to disk.
    let representation_url_sha256 = mirror
        .strong_etag
        .as_ref()
        .map(|_| format!("{:x}", Sha256::digest(mirror.representation_url.as_bytes())));
    if state_path.is_file()
        && part_path.is_file()
        && fs::metadata(part_path).is_ok_and(|meta| meta.len() == request.expected_bytes)
        && let Ok(bytes) = read_bounded(state_path, CHUNK_STATE_BYTES_MAX)
        && let Ok(mut existing) = serde_json::from_slice::<ChunkPlan>(&bytes)
        && validate_chunk_plan(
            &existing,
            request.expected_bytes,
            request.expected_sha256.as_deref(),
        )
        && (request.expected_sha256.is_some() || existing.url == url)
        && existing.etag == mirror.strong_etag
        && existing.representation_url_sha256 == representation_url_sha256
    {
        existing.url = url;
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
        url,
        expected_bytes: request.expected_bytes,
        expected_sha256: request.expected_sha256.clone(),
        etag: mirror.strong_etag.clone(),
        representation_url_sha256,
        chunks,
    };
    save_chunk_plan(state_path, &plan)?;
    Ok(plan)
}

fn validate_chunk_plan(
    plan: &ChunkPlan,
    expected_bytes: u64,
    expected_sha256: Option<&str>,
) -> bool {
    if plan.expected_bytes != expected_bytes
        || expected_bytes == 0
        || plan.expected_sha256.as_deref() != expected_sha256
        || plan.chunks.is_empty()
    {
        return false;
    }
    let mut cursor: u64 = 0;
    for (pos, chunk) in plan.chunks.iter().enumerate() {
        let Ok(expected_idx) = u32::try_from(pos) else {
            return false;
        };
        if chunk.index != expected_idx
            || chunk.start != cursor
            || chunk.end_inclusive < chunk.start
            || chunk.end_inclusive >= expected_bytes
        {
            return false;
        }
        let len = chunk
            .end_inclusive
            .saturating_sub(chunk.start)
            .saturating_add(1);
        if len > CHUNK_BYTES_MAX {
            return false;
        }
        cursor = chunk.end_inclusive.saturating_add(1);
    }
    cursor == expected_bytes
}

fn build_chunks(total_bytes: u64, connections: u32, min_chunk_bytes: u64) -> Vec<ChunkRecord> {
    let cap_chunks = total_bytes.div_ceil(CHUNK_BYTES_MAX).max(1);
    let max_by_min = (total_bytes / min_chunk_bytes.max(1)).max(cap_chunks);
    let desired = u64::from(connections).max(cap_chunks);
    let chunk_count_u64 = desired.min(max_by_min).clamp(1, u64::from(u32::MAX));
    let chunk_count = u32::try_from(chunk_count_u64).unwrap_or(u32::MAX);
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
    assert_ne!(chunks.len(), 0);
    chunks
}

fn save_chunk_plan(state_path: &Path, plan: &ChunkPlan) -> Result<(), CoreError> {
    let bytes = serde_json::to_vec_pretty(plan).map_err(|err| CoreError::Json {
        context: "encode chunk state",
        message: err.to_string(),
    })?;
    write_atomic(state_path, &bytes)
}

fn remove_chunk_plan(path: &Path) -> Result<(), CoreError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::io("remove stale chunk plan", path, &err)),
    }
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
        if request.expected_sha256.is_none()
            || chunks_state_path(&part_path).exists()
            || request
                .mirror_urls
                .iter()
                .any(|url| url.contains(['?', '#']))
        {
            return NativeRangeDownloader::default().download_artifact(request, on_event);
        }
        if let Some(reused) = try_reuse_verified_part(request, &part_path, "aria2c", on_event) {
            return Ok(reused);
        }
        ensure_disk_space_for_resume(
            &request.destination_dir,
            &part_path,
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
        if mirror.url.contains(['?', '#']) {
            return NativeRangeDownloader::default()
                .download_with_probed_mirror(request, &mirror, &part_path, on_event);
        }
        let connections = clamped_connections(request.connections);
        on_event(&DownloadEvent::DownloadStarted {
            url: redact_url_for_diagnostics(&mirror.url),
            expected_bytes: request.expected_bytes,
            connections,
        });

        let cookie_guard = create_cookie_jar_guard(request, &mirror.url)?;
        let aria2_control = aria2_control_path(&part_path);
        let run_res = run_aria2c_command(
            &self.binary_path,
            request,
            &mirror.url,
            connections,
            cookie_guard.as_ref().map(CookieFileGuard::path),
        );
        drop(cookie_guard);

        let aria2_ok = matches!(
            run_res,
            Ok(ref out) if !out.timed_out && out.success
        );
        if !aria2_ok {
            remove_file_best_effort(&aria2_control);
            remove_file_best_effort(&part_path);
            return NativeRangeDownloader::default()
                .download_with_probed_mirror(request, &mirror, &part_path, on_event);
        }

        remove_file_best_effort(&aria2_control);
        let (sha256, bytes) = verify_downloaded_file(&part_path, None, request, on_event)?;
        on_event(&DownloadEvent::Completed {
            path: part_path.clone(),
            sha256: sha256.clone(),
            bytes,
        });
        Ok(ArtifactDownloadResult {
            part_path,
            selected_url: redact_url_for_diagnostics(&mirror.url),
            sha256,
            bytes,
            backend: "aria2c",
        })
    }
}

fn aria2_control_path(part_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.aria2", part_path.display()))
}

fn run_aria2c_command(
    binary: &Path,
    request: &ArtifactDownloadRequest,
    url: &str,
    connections: u32,
    cookie_path: Option<&Path>,
) -> Result<crate::swift::BoundedProcessOutput, CoreError> {
    let mut cmd = Command::new(binary);
    cmd.arg("--no-conf=true")
        .arg("--connect-timeout=30")
        .arg("--timeout=60")
        .arg(format!("--max-tries={}", request.retries_max.max(1)))
        .arg("--max-file-not-found=3")
        .arg("-x")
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
    cmd.arg(url);
    run_command_bounded(&mut cmd, ARIA2C_DOWNLOAD_TIMEOUT_SECS)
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
            if let Err(_err) = write_all_bounded(&mut file, &zeros) {}
            if let Err(_err) = file.sync_all() {}
            zeros.zeroize();
        }
        remove_file_best_effort(&self.path);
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
    let domain = extract_url_host(selected_url).unwrap_or_else(|| "developer.apple.com".into());
    let secure = selected_url.starts_with("https://");
    let jar_secret = cookies.to_netscape_cookie_jar(&domain, secure);
    let nonce = COOKIE_FILE_NONCE.fetch_add(1, Ordering::Relaxed);
    let jar_path = request
        .destination_dir
        .join(format!(".aria2-cookies.{}.{nonce}", std::process::id()));

    let mut file = open_private_0600_file(&jar_path)?;
    let write_res = write_all_bounded(&mut file, jar_secret.expose().as_bytes());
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

fn extract_url_host(url: &str) -> Option<String> {
    parse_download_url(url, true)?.host().map(str::to_owned)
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
    if request
        .expected_sha256
        .as_deref()
        .is_some_and(|sha| !is_valid_sha256_hex(sha))
    {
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
    let expected = request.expected_sha256.as_deref()?;
    let meta = fs::metadata(part_path).ok()?;
    if meta.len() != request.expected_bytes {
        return None;
    }
    let (sha, len) = sha256_file_streaming(part_path).ok()?;
    if sha == expected && len == request.expected_bytes {
        let url = request.mirror_urls.first().cloned().unwrap_or_default();
        on_event(&DownloadEvent::Completed {
            path: part_path.to_path_buf(),
            sha256: sha.clone(),
            bytes: len,
        });
        return Some(ArtifactDownloadResult {
            part_path: part_path.to_path_buf(),
            selected_url: redact_url_for_diagnostics(&url),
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
        remove_file_best_effort(part_path);
        if let Some(sp) = state_path {
            remove_file_best_effort(sp);
        }
        return Err(CoreError::ByteCountMismatch {
            expected: request.expected_bytes,
            actual: actual_bytes,
        });
    }
    if let Some(expected) = &request.expected_sha256
        && actual_sha != *expected
    {
        remove_file_best_effort(part_path);
        if let Some(sp) = state_path {
            remove_file_best_effort(sp);
        }
        return Err(CoreError::ChecksumMismatch {
            expected: expected.clone(),
            actual: actual_sha,
        });
    }
    Ok((actual_sha, actual_bytes))
}

fn ensure_disk_space_for_resume(
    dest_dir: &Path,
    part_path: &Path,
    expected_bytes: u64,
    floor_bytes: u64,
) -> Result<(), CoreError> {
    let already_on_disk = fs::metadata(part_path).map_or(0, |meta| meta.len().min(expected_bytes));
    let needed = expected_bytes.saturating_sub(already_on_disk);
    let _ = ensure_disk_space(dest_dir, needed, floor_bytes)?;
    Ok(())
}

fn ensure_allowed_cdn_url(url: &str, allow_loopback_http: bool) -> Result<(), CoreError> {
    if !is_allowed_apple_cdn_url(url, allow_loopback_http) {
        return Err(CoreError::DownloadFailed {
            url: redact_url_for_diagnostics(url),
            message: String::from("URL is not an allowed official Apple CDN HTTPS host"),
        });
    }
    Ok(())
}

fn clamped_connections(connections: u32) -> u32 {
    connections.clamp(1, PARALLEL_CONNECTIONS_MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedirectMethod {
    Head,
    Get,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedirectAllowlist {
    AppleCdn,
    GeneralHttps,
}

impl RedirectAllowlist {
    fn allows(self, url: &str, allow_loopback_http: bool) -> bool {
        match self {
            Self::AppleCdn => is_allowed_apple_cdn_url(url, allow_loopback_http),
            Self::GeneralHttps => is_allowed_download_url(url, allow_loopback_http),
        }
    }
}

fn build_probe_agent(timeout_secs: u64) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(timeout_secs)))
        .timeout_recv_response(Some(Duration::from_secs(timeout_secs)))
        .timeout_recv_body(Some(Duration::from_secs(timeout_secs)))
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent(format!("{PRODUCT_NAME}/{TOOLBOX_VERSION}"))
        .build();
    ureq::Agent::new_with_config(config)
}

fn build_stream_agent(timeout_secs: u64) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(timeout_secs)))
        .timeout_send_request(Some(Duration::from_secs(timeout_secs)))
        .timeout_recv_response(None)
        .timeout_recv_body(Some(Duration::from_secs(timeout_secs)))
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent(format!("{PRODUCT_NAME}/{TOOLBOX_VERSION}"))
        .build();
    ureq::Agent::new_with_config(config)
}

fn execute_with_allowed_redirects(
    agent: &ureq::Agent,
    method: RedirectMethod,
    start_url: &str,
    range_headers: Option<(&str, Option<&str>)>,
    cookie_header: Option<&crate::apple_auth::SecretString>,
    allow_loopback_http: bool,
) -> Result<(String, ureq::http::Response<ureq::Body>), String> {
    execute_with_allowlist(
        agent,
        method,
        start_url,
        range_headers,
        cookie_header,
        allow_loopback_http,
        RedirectAllowlist::AppleCdn,
    )
}

fn execute_with_allowlist(
    agent: &ureq::Agent,
    method: RedirectMethod,
    start_url: &str,
    range_headers: Option<(&str, Option<&str>)>,
    cookie_header: Option<&crate::apple_auth::SecretString>,
    allow_loopback_http: bool,
    allowlist: RedirectAllowlist,
) -> Result<(String, ureq::http::Response<ureq::Body>), String> {
    let mut current_url = start_url.to_owned();
    let auth_origin = url_origin(start_url);
    for hop in 0..=DOWNLOAD_REDIRECTS_MAX {
        if !allowlist.allows(&current_url, allow_loopback_http) {
            return Err(format!(
                "disallowed redirect or target host '{}'",
                redact_url_for_diagnostics(&current_url)
            ));
        }
        let same_origin = url_origin(&current_url)
            .zip(auth_origin)
            .is_some_and(|(left, right)| left.eq_ignore_ascii_case(right));
        let header = if same_origin { cookie_header } else { None };
        let response =
            send_single_http_request(agent, method, &current_url, range_headers, header)?;
        let status = response.status().as_u16();
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            return Ok((current_url, response));
        }
        if hop == DOWNLOAD_REDIRECTS_MAX {
            return Err(format!("exceeded {DOWNLOAD_REDIRECTS_MAX} redirects"));
        }
        let loc = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| format!("redirect HTTP {status} missing Location header"))?;
        let next_url = resolve_redirect_location(&current_url, loc)
            .ok_or_else(|| String::from("invalid redirect Location header"))?;
        if !allowlist.allows(&next_url, allow_loopback_http) {
            return Err(format!(
                "redirect to untrusted host '{}' refused",
                redact_url_for_diagnostics(&next_url)
            ));
        }
        current_url = next_url;
    }
    Err(format!("exceeded {DOWNLOAD_REDIRECTS_MAX} redirects"))
}

fn url_origin(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    url.get(
        ..scheme
            .len()
            .saturating_add(3)
            .saturating_add(authority.len()),
    )
}

fn send_single_http_request(
    agent: &ureq::Agent,
    method: RedirectMethod,
    url: &str,
    range_headers: Option<(&str, Option<&str>)>,
    cookie_header: Option<&crate::apple_auth::SecretString>,
) -> Result<ureq::http::Response<ureq::Body>, String> {
    let mut req = match method {
        RedirectMethod::Head => agent.head(url),
        RedirectMethod::Get => agent.get(url),
    };
    if let Some((range, etag)) = range_headers {
        req = req.header("Range", range);
        if let Some(tag) = etag {
            req = req.header("If-Match", tag);
        }
    }
    if let Some(hdr) = cookie_header {
        req = req.header("Cookie", hdr.expose());
    }
    req.call().map_err(|err| match err {
        ureq::Error::StatusCode(status) => format!("HTTP {status}"),
        _ => String::from("Apple CDN request failed"),
    })
}

fn resolve_redirect_location(current_url: &str, location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty()
        || loc
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    if loc.starts_with("https://") || loc.starts_with("http://") {
        return Some(loc.to_owned());
    }
    let scheme_pos = current_url.find("://")?;
    let scheme = current_url.get(..scheme_pos)?;
    if loc.starts_with("//") {
        return Some(format!("{scheme}:{loc}"));
    }
    if loc.starts_with('/') {
        let rest = current_url.get(scheme_pos.saturating_add(3)..)?;
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = rest.get(..authority_end)?;
        return Some(format!("{scheme}://{authority}{loc}"));
    }
    None
}

fn parse_and_verify_content_range(
    header: &str,
    start: u64,
    end_inclusive: u64,
    expected_total: u64,
) -> bool {
    let Some(rest) = header.trim().strip_prefix("bytes ") else {
        return false;
    };
    let Some((range_part, total_part)) = rest.trim().split_once('/') else {
        return false;
    };
    let Ok(parsed_total) = total_part.trim().parse::<u64>() else {
        return false;
    };
    if parsed_total != expected_total {
        return false;
    }
    let Some((s, e)) = range_part.trim().split_once('-') else {
        return false;
    };
    let (Ok(ps), Ok(pe)) = (s.trim().parse::<u64>(), e.trim().parse::<u64>()) else {
        return false;
    };
    ps == start && pe == end_inclusive
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    use tempfile::TempDir;

    use super::*;
    use crate::apple_auth::SecretString;
    use crate::downloader::{EINTR_RETRIES_MAX, InterruptedReader};

    #[test]
    fn interrupted_chunk_reads_preserve_offset_and_length() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("asset.part");
        let mut file = File::create(&path).unwrap();
        file.write_all(b"ab").unwrap();
        let reader = InterruptedReader::new(b"cd", EINTR_RETRIES_MAX);
        let abort = AtomicBool::new(false);
        assert_eq!(
            copy_bounded_chunk(reader, &mut file, &path, "test", 2, &abort).unwrap(),
            2
        );
        assert_eq!(fs::read(path).unwrap(), b"abcd");
    }

    #[test]
    fn interrupted_chunk_reads_stop_at_limit_without_writing() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("asset.part");
        let mut file = File::create(&path).unwrap();
        let mut reader = InterruptedReader::new(b"ab", EINTR_RETRIES_MAX + 1);
        let abort = AtomicBool::new(false);
        let result = copy_bounded_chunk(&mut reader, &mut file, &path, "test", 2, &abort);
        assert!(matches!(result, Err(CoreError::DownloadFailed { .. })));
        assert_eq!(reader.calls, EINTR_RETRIES_MAX + 1);
        assert_eq!(file.metadata().unwrap().len(), 0);
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    fn drain_http_headers(reader: &mut BufReader<std::net::TcpStream>) {
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).is_err() || h.trim().is_empty() {
                break;
            }
        }
    }

    fn spawn_range_server(
        payload: Arc<[u8]>,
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
                let (mut stream, _) = match listener.accept() {
                    Ok(conn) => conn,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                count_clone.fetch_add(1, Ordering::SeqCst);
                if delay_ms > 0 {
                    thread::sleep(Duration::from_millis(delay_ms));
                }
                serve_range_connection(&mut stream, &payload, support_ranges);
            }
        });
        (format!("http://{addr}"), req_count, handle)
    }

    fn serve_range_connection(stream: &mut std::net::TcpStream, payload: &[u8], ranges: bool) {
        if let Err(_err) = stream.set_nonblocking(false) {}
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
            if let Err(_err) = stream.write_all(hdr.as_bytes()) {}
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
            if let Err(_err) = stream
                .write_all(hdr.as_bytes())
                .and_then(|()| stream.write_all(slice))
            {}
            return;
        }
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        if let Err(_err) = stream
            .write_all(hdr.as_bytes())
            .and_then(|()| stream.write_all(payload))
        {}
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
        let payload: Arc<[u8]> =
            Arc::from((0..16_384u32).map(|i| (i % 251) as u8).collect::<Vec<_>>());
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
            expected_sha256: Some(sha),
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
        let payload: Arc<[u8]> = Arc::from(b"single-stream-apple-archive".as_slice());
        let stop = Arc::new(AtomicBool::new(false));
        let (url, _, handle) =
            spawn_range_server(Arc::clone(&payload), 0, false, Arc::clone(&stop));

        let dir = TempDir::new().unwrap();
        let bad_req = ArtifactDownloadRequest {
            mirror_urls: vec![format!("{url}/x.dmg")],
            destination_dir: dir.path().to_path_buf(),
            filename: String::from("bad.dmg.part"),
            expected_sha256: Some("0".repeat(64)),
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

        let payload: Arc<[u8]> = Arc::from(b"aria2c-downloaded-xcode".as_slice());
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
             (stat -c '%a' \"$cookie_file\" 2>/dev/null || stat -f '%Lp' \"$cookie_file\") > \"{}\"\n\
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
            expected_sha256: Some(sha),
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
        assert!(recorded_argv.contains("--no-conf=true"));
        assert!(recorded_argv.contains("--timeout=60"));
        assert_eq!(fs::read_to_string(&mode_log).unwrap().trim(), "600");

        let leftovers: Vec<_> = fs::read_dir(dir.path().join("dl"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains("cookies"))
            .collect();
        assert_eq!(leftovers.len(), 0);
    }

    #[test]
    fn resumes_incomplete_chunks_without_refetching_completed_ranges() {
        let payload: Arc<[u8]> =
            Arc::from((0..8_192u32).map(|i| (i % 199) as u8).collect::<Vec<_>>());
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
            expected_sha256: Some(sha.clone()),
            etag: None,
            representation_url_sha256: None,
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
            expected_sha256: Some(sha),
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

    #[test]
    fn redacts_urls_and_enforces_allowlisted_redirects() {
        assert_eq!(
            redact_url_for_diagnostics(
                "https://user:secret@updates.cdn-apple.com/a/Xcode.xip?token=tok#sec"
            ),
            "https://updates.cdn-apple.com/a/Xcode.xip"
        );

        let payload = b"redirected-payload";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for idx in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if let Err(_err) = reader.read_line(&mut line) {}
                let resp = match idx {
                    0 => String::from(
                        "HTTP/1.1 302 Found\r\nLocation: https://evil.example/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    ),
                    1 => String::from(
                        "HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    ),
                    _ => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    ),
                };
                if let Err(_err) = stream.write_all(resp.as_bytes()) {}
                if idx == 2
                    && let Err(_err) = stream.write_all(payload)
                {}
            }
        });
        let agent = build_probe_agent(5);
        let base = format!("http://{addr}");
        let err = execute_with_allowed_redirects(
            &agent,
            RedirectMethod::Get,
            &format!("{base}/bad"),
            None,
            None,
            true,
        )
        .unwrap_err();
        assert!(err.contains("untrusted host"));
        let (final_url, resp) = execute_with_allowed_redirects(
            &agent,
            RedirectMethod::Get,
            &format!("{base}/start"),
            None,
            None,
            true,
        )
        .unwrap();
        assert_eq!(final_url, format!("{base}/ok"));
        assert_eq!(resp.status().as_u16(), 200);
        handle.join().unwrap();
    }

    #[test]
    fn validates_chunk_plans_and_content_range() {
        let sha = "a".repeat(64);
        assert!(parse_and_verify_content_range("bytes 0-9/20", 0, 9, 20));
        assert!(!parse_and_verify_content_range("bytes 0-8/20", 0, 9, 20));
        assert!(!parse_and_verify_content_range("bytes 0-9/*", 0, 9, 20));
        assert!(!validate_chunk_plan(
            &ChunkPlan {
                url: String::from("https://updates.cdn-apple.com/x"),
                expected_bytes: 20,
                expected_sha256: Some(sha.clone()),
                etag: None,
                representation_url_sha256: None,
                chunks: vec![
                    ChunkRecord {
                        index: 0,
                        start: 0,
                        end_inclusive: 9,
                        completed: false
                    },
                    ChunkRecord {
                        index: 1,
                        start: 11,
                        end_inclusive: 19,
                        completed: false
                    },
                ],
            },
            20,
            Some(&sha),
        ));
    }

    #[test]
    fn digestless_transfers_pin_strong_etags_and_restart_on_representation_changes() {
        for (probe_tag, reply, starts_parallel) in [
            ("ETag: \"current\"\r\n", "match", true),
            ("ETag: \"current\"\r\n", "range-probe", true),
            ("ETag: \"current\"\r\n", "oversized", true),
            ("ETag: \"current\"\r\n", "mismatch", true),
            ("ETag: \"current\"\r\n", "precondition-failed", true),
            ("ETag: W/\"current\"\r\n", "no-range", false),
            ("", "no-range", false),
        ] {
            assert_digestless_transfer(probe_tag, reply, starts_parallel);
        }
    }

    fn assert_digestless_transfer(probe_tag: &str, reply: &str, starts_parallel: bool) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/runtime.dmg", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let background_stop = Arc::clone(&stop);
        let probe_tag = probe_tag.to_owned();
        let fixture_reply = reply.to_owned();
        let worker = thread::spawn(move || {
            digestless_server(&listener, &background_stop, &probe_tag, &fixture_reply);
        });
        let dir = TempDir::new().unwrap();
        let part = dir.path().join("runtime.dmg.part");
        let state = chunks_state_path(&part);
        fs::write(&part, b"old!").unwrap();
        let representation_url_sha256 = sha256_hex(url.as_bytes());
        fs::write(
            &state,
            format!(
                r#"{{"url":"{url}","expected_bytes":4,"expected_sha256":null,"etag":"\"stale\"",
                "representation_url_sha256":"{representation_url_sha256}",
                "chunks":[{{"index":0,"start":0,"end_inclusive":1,"completed":true}},
                          {{"index":1,"start":2,"end_inclusive":3,"completed":true}}]}}"#
            ),
        )
        .unwrap();
        let request = ArtifactDownloadRequest {
            mirror_urls: vec![url],
            destination_dir: dir.path().to_path_buf(),
            filename: "runtime.dmg.part".into(),
            expected_sha256: None,
            expected_bytes: 4,
            connections: 2,
            min_chunk_bytes: 2,
            disk_space_floor_bytes: 0,
            retries_max: 1,
            allow_loopback_http: true,
            cookies: None,
        };
        let mut parallel = false;
        let outcome = Aria2cDownloader::new(dir.path().join("nonexistent-aria2c"))
            .download_artifact(&request, &mut |event| {
                if let DownloadEvent::DownloadStarted { connections, .. } = event {
                    parallel = *connections > 1;
                }
            });
        stop.store(true, Ordering::Release);
        worker.join().unwrap();
        assert_eq!(parallel, starts_parallel);
        if reply == "oversized" {
            assert!(matches!(
                outcome,
                Err(CoreError::ByteCountMismatch {
                    expected: 2,
                    actual: 3
                })
            ));
            assert_eq!(fs::read(&part).unwrap(), [0; 4]);
        } else {
            assert_eq!(fs::read(outcome.unwrap().part_path).unwrap(), b"abcd");
            assert!(!state.exists(), "stale plan survived {reply}");
        }
    }

    fn digestless_server(listener: &TcpListener, stop: &AtomicBool, probe_tag: &str, reply: &str) {
        for _ in 0..2_000 {
            if stop.load(Ordering::Acquire) {
                return;
            }
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let headers = digestless_request_headers(&mut stream);
            if headers.starts_with("head ") {
                if reply == "range-probe" {
                    stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                    continue;
                }
                write!(stream, "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\n{probe_tag}Content-Length: 4\r\nConnection: close\r\n\r\n").unwrap();
            } else if let Some(range) = headers
                .lines()
                .find_map(|line| line.strip_prefix("range: bytes="))
            {
                if reply == "range-probe" && range == "0-0" {
                    assert!(!headers.contains("if-match:"));
                    write!(stream, "HTTP/1.1 206 Partial Content\r\n{probe_tag}Content-Range: bytes 0-0/4\r\nContent-Length: 1\r\nConnection: close\r\n\r\na").unwrap();
                    continue;
                }
                assert_ne!(reply, "no-range");
                assert!(headers.contains("if-match: \"current\""));
                if reply == "precondition-failed" {
                    stream.write_all(b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                } else {
                    let (etag, body) = match (reply, range) {
                        ("match" | "range-probe", "0-1") => ("current", "ab"),
                        ("match" | "range-probe", "2-3") => ("current", "cd"),
                        ("oversized", _) => ("current", "abc"),
                        _ => ("changed", "xx"),
                    };
                    write!(stream, "HTTP/1.1 206 Partial Content\r\nETag: \"{etag}\"\r\nContent-Range: bytes {range}/4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                }
            } else {
                assert!(
                    !matches!(reply, "match" | "range-probe" | "oversized"),
                    "unexpected single-stream fallback for {reply}"
                );
                assert!(!headers.contains("if-match:"));
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd",
                    )
                    .unwrap();
            }
        }
        panic!("digest-less transfer fixture timed out");
    }

    fn digestless_request_headers(stream: &mut std::net::TcpStream) -> String {
        // macOS can inherit the listener's nonblocking mode. Use the stream's read timeout.
        stream.set_nonblocking(false).unwrap();
        let mut reader = BufReader::new(stream);
        let mut headers = String::new();
        for _ in 0..64 {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            headers.push_str(&line.to_ascii_lowercase());
        }
        headers
    }

    #[test]
    fn falls_back_to_single_stream_when_range_returns_200() {
        let payload: Arc<Vec<u8>> = Arc::new((0..2_048u32).map(|i| (i % 251) as u8).collect());
        let sha = sha256_hex(&payload);
        let stop = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop_bg = Arc::clone(&stop);
        let body_srv = Arc::clone(&payload);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                if let Err(_err) = stream.set_nonblocking(false) {}
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).is_err() {
                    continue;
                }
                drain_http_headers(&mut reader);
                let is_head = req_line.starts_with("HEAD ");
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    if is_head {
                        "Accept-Ranges: bytes\r\n"
                    } else {
                        ""
                    },
                    body_srv.len()
                );
                if let Err(_err) = stream.write_all(hdr.as_bytes()) {}
                if !is_head && let Err(_err) = stream.write_all(&body_srv) {}
            }
        });
        let dir = TempDir::new().unwrap();
        let req = ArtifactDownloadRequest {
            mirror_urls: vec![format!("http://{addr}/fallback.xip?token=secret")],
            destination_dir: dir.path().to_path_buf(),
            filename: String::from("fallback.xip.part"),
            expected_sha256: Some(sha),
            expected_bytes: payload.len() as u64,
            connections: 2,
            min_chunk_bytes: 512,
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
        assert!(!res.selected_url.contains("token=secret"));
        assert_eq!(fs::read(&res.part_path).unwrap(), *payload);
    }

    fn spawn_multi_range_server(
        payload: Arc<[u8]>,
        support_multipart: bool,
        stop_flag: Arc<AtomicBool>,
    ) -> (String, Arc<AtomicUsize>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let req_count = Arc::new(AtomicUsize::new(0));
        let count_clone = Arc::clone(&req_count);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(conn) => conn,
                    Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                count_clone.fetch_add(1, Ordering::SeqCst);
                serve_multi_range_connection(&mut stream, &payload, support_multipart);
            }
        });
        (format!("http://{addr}"), req_count, handle)
    }

    fn parse_multi_range_specs(rest: &str, max_idx: usize) -> Vec<(usize, usize)> {
        rest.trim()
            .split(',')
            .filter_map(|spec| {
                let (s, e) = spec.trim().split_once('-')?;
                let start = s.parse::<usize>().ok()?;
                let end = e.parse::<usize>().ok()?;
                Some((start, end.min(max_idx)))
            })
            .collect()
    }

    fn serve_multi_range_connection(
        stream: &mut std::net::TcpStream,
        payload: &[u8],
        support_multipart: bool,
    ) {
        if let Err(_err) = stream.set_nonblocking(false) {}
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).is_err() {
            return;
        }
        let mut spans: Vec<(usize, usize)> = Vec::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                break;
            }
            if let Some(rest) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                spans.extend(parse_multi_range_specs(
                    rest,
                    payload.len().saturating_sub(1),
                ));
            }
        }
        if spans.len() == 1 {
            let (start, end) = spans[0];
            let slice = &payload[start..=end];
            let hdr = format!(
                "HTTP/1.1 206 Partial Content\r\nETag: \"mr-v1\"\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len(),
                slice.len()
            );
            if let Err(_err) = stream
                .write_all(hdr.as_bytes())
                .and_then(|()| stream.write_all(slice))
            {}
            return;
        }
        if spans.len() > 1 && support_multipart {
            let boundary = "XTOOLBOX_MR_BOUNDARY";
            let mut body = Vec::new();
            for (start, end) in spans {
                let part_hdr = format!(
                    "--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {start}-{end}/{}\r\n\r\n",
                    payload.len()
                );
                body.extend_from_slice(part_hdr.as_bytes());
                body.extend_from_slice(&payload[start..=end]);
                body.extend_from_slice(b"\r\n");
            }
            body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
            let hdr = format!(
                "HTTP/1.1 206 Partial Content\r\nETag: \"mr-v1\"\r\nContent-Type: multipart/byteranges; boundary=\"{boundary}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            if let Err(_err) = stream
                .write_all(hdr.as_bytes())
                .and_then(|()| stream.write_all(&body))
            {}
            return;
        }
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        if let Err(_err) = stream
            .write_all(hdr.as_bytes())
            .and_then(|()| stream.write_all(payload))
        {}
    }

    fn run_range_batch_case(
        payload: &Arc<[u8]>,
        ranges: &[ByteRange],
        support_multipart: bool,
        dest: &Path,
    ) -> (u64, usize, Vec<u8>) {
        let stop = Arc::new(AtomicBool::new(false));
        let (url, hits, handle) =
            spawn_multi_range_server(Arc::clone(payload), support_multipart, Arc::clone(&stop));
        fs::write(dest, vec![0u8; payload.len()]).unwrap();
        let bytes = NativeRangeDownloader::new(5)
            .fetch_ranges_into_file(
                &format!("{url}/asset.tar.gz"),
                dest,
                ranges,
                RangeFetchOptions {
                    expected_total_bytes: payload.len() as u64,
                    allow_loopback_http: true,
                    allow_non_apple_https: true,
                    retries_max: 2,
                },
            )
            .unwrap();
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
        (bytes, hits.load(Ordering::SeqCst), fs::read(dest).unwrap())
    }

    #[test]
    fn fetch_ranges_coalesces_adjacent_batches_multipart_and_falls_back_cleanly() {
        let payload: Arc<[u8]> = Arc::from(
            (0..8_192u32)
                .map(|i| u8::try_from((i * 13 + 7) % 251).unwrap())
                .collect::<Vec<_>>(),
        );
        let dir = TempDir::new().unwrap();
        let ranges = vec![
            ByteRange {
                start: 512,
                end_inclusive: 1_023,
            },
            ByteRange {
                start: 0,
                end_inclusive: 511,
            },
            ByteRange {
                start: 3_072,
                end_inclusive: 3_583,
            },
            ByteRange {
                start: 7_168,
                end_inclusive: 8_191,
            },
        ];

        let (bytes_mp, hits_mp, written_mp) =
            run_range_batch_case(&payload, &ranges, true, &dir.path().join("multi.part"));
        assert_eq!(bytes_mp, 1_024 + 512 + 1_024);
        assert_eq!(hits_mp, 1);
        assert_eq!(&written_mp[0..1_024], &payload[0..1_024]);
        assert_eq!(&written_mp[3_072..3_584], &payload[3_072..3_584]);
        assert_eq!(&written_mp[7_168..8_192], &payload[7_168..8_192]);

        let (bytes_sr, hits_sr, written_sr) =
            run_range_batch_case(&payload, &ranges, false, &dir.path().join("single.part"));
        assert_eq!(bytes_sr, 1_024 + 512 + 1_024);
        // 1 multi-range probe + 3 coalesced single-range requests = 4 total.
        assert_eq!(hits_sr, 4);
        assert_eq!(written_sr, written_mp);
    }

    #[test]
    fn probe_fastest_mirror_deduplicates_candidates_and_selects_fastest() {
        let payload: Arc<[u8]> = Arc::from(b"mirror-dedup-fixture".as_slice());
        let stop = Arc::new(AtomicBool::new(false));
        let (slow_url, slow_hits, slow_h) =
            spawn_range_server(Arc::clone(&payload), 100, true, Arc::clone(&stop));
        let (fast_url, fast_hits, fast_h) =
            spawn_range_server(Arc::clone(&payload), 0, true, Arc::clone(&stop));

        let candidates = vec![
            format!("{slow_url}/a.dmg"),
            format!("{fast_url}/a.dmg"),
            format!("{slow_url}/a.dmg"),
            format!("{fast_url}/a.dmg"),
        ];
        let mut started_count = 0usize;
        let winner = probe_fastest_mirror(&candidates, None, true, 5, &mut |ev| {
            if let DownloadEvent::MirrorProbeStarted { candidate_count } = ev {
                started_count = *candidate_count;
            }
        })
        .unwrap();
        stop.store(true, Ordering::SeqCst);
        slow_h.join().unwrap();
        fast_h.join().unwrap();

        assert_eq!(started_count, 2);
        assert_eq!(slow_hits.load(Ordering::SeqCst), 1);
        assert_eq!(fast_hits.load(Ordering::SeqCst), 1);
        assert!(winner.url.starts_with(&fast_url));
    }

    #[cfg(unix)]
    #[test]
    fn aria2c_selection_requires_sha256_and_falls_back_cleanly_on_aria2c_failure() {
        use std::os::unix::fs::PermissionsExt as _;

        let payload: Arc<[u8]> = Arc::from(b"aria2c-fallback-verified-payload".as_slice());
        let sha = sha256_hex(&payload);
        let stop = Arc::new(AtomicBool::new(false));
        let (url, hits, handle) =
            spawn_range_server(Arc::clone(&payload), 0, true, Arc::clone(&stop));

        let dir = TempDir::new().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let failing_aria2c = bin_dir.join("aria2c");
        fs::write(&failing_aria2c, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&failing_aria2c, fs::Permissions::from_mode(0o755)).unwrap();

        let mut req = ArtifactDownloadRequest {
            mirror_urls: vec![format!("{url}/Xcode.xip")],
            destination_dir: dir.path().join("dl"),
            filename: String::from("Xcode.xip.part"),
            expected_sha256: None,
            expected_bytes: payload.len() as u64,
            connections: 2,
            min_chunk_bytes: 1_024,
            disk_space_floor_bytes: 1_024,
            retries_max: 1,
            allow_loopback_http: true,
            cookies: None,
        };
        let without_sha = select_artifact_downloader_for_request(&req, bin_dir.to_str());
        assert_eq!(without_sha.backend_name(), "native-range");

        req.expected_sha256 = Some(sha);
        let with_sha = select_artifact_downloader_for_request(&req, bin_dir.to_str());
        assert_eq!(with_sha.backend_name(), "aria2c");

        let result = with_sha.download_artifact(&req, &mut |_| {}).unwrap();
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();

        assert_eq!(result.backend, "native-range");
        assert_eq!(fs::read(&result.part_path).unwrap(), *payload);
        // 1 HEAD probe (no double-probe!) + 1 GET fallback = 2 requests total.
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }
}
