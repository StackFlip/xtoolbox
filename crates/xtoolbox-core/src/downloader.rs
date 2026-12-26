//! Streaming SHA-256 verification and resumable HTTP Range downloads (ADR-002).
//!
//! Downloads stream directly through a reusable 64 KiB buffer into
//! `CACHE/downloads/<component>-<version>.part`, enforcing exact byte caps and
//! verifying SHA-256 digests against the minisign-verified manifest.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::atomic::{ensure_dir, remove_file_best_effort, write_atomic};
use crate::manifest::{
    ASSET_BYTES_MAX, AssetSpec, Channel, ComponentId, MANIFEST_BYTES_MAX, MINISIG_BYTES_MAX,
    SignedManifest, is_allowed_download_url, is_valid_sha256_hex, verify_and_parse_manifest,
};
use crate::paths::ToolboxPaths;
use crate::{CoreError, PRODUCT_NAME, TOOLBOX_VERSION, validate_version_str};

/// Default TCP/TLS connect timeout in seconds.
pub const HTTP_CONNECT_TIMEOUT_SECS: u64 = 15;

/// Default response/body read timeout in seconds.
pub const HTTP_RECV_TIMEOUT_SECS: u64 = 60;

/// Maximum HTTP redirects followed per request.
pub const HTTP_REDIRECTS_MAX: u32 = 5;

/// Default retry attempts for transient download failures or hash mismatches.
pub const DOWNLOAD_RETRIES_MAX: u32 = 3;

/// Fixed 64 KiB streaming I/O buffer size.
pub const DOWNLOAD_BUFFER_BYTES: usize = 65_536;

/// Tolerate bursts of signals while bounding retries without I/O progress.
pub(crate) const EINTR_RETRIES_MAX: usize = 64;

const MANIFEST_GENERATION_HEADER: &str = "x-manifest-generation";
const MANIFEST_GENERATION_RETRIES_MAX: u32 = 2;
const DOWNLOAD_PROGRESS_EMIT_INTERVAL_MS: u64 = 150;
const DOWNLOAD_PROGRESS_EMIT_BYTES: u64 = 512 * 1024;
const HASH_PROGRESS_EMIT_BYTES: u64 = 1024 * 1024;

/// Formats a byte count into human-readable binary units (`B`, `KiB`, `MiB`, `GiB`)
/// using deterministic integer arithmetic.
#[must_use]
pub fn format_bytes_human(bytes: u64) -> String {
    const KIB: u128 = 1024;
    const MIB: u128 = 1024 * 1024;
    const GIB: u128 = 1024 * 1024 * 1024;

    let value = u128::from(bytes);
    if value >= GIB {
        let hundredths = value.saturating_mul(100).saturating_add(GIB / 2) / GIB;
        format!("{}.{:02} GiB", hundredths / 100, hundredths % 100)
    } else if value >= MIB {
        let tenths = value.saturating_mul(10).saturating_add(MIB / 2) / MIB;
        format!("{}.{} MiB", tenths / 10, tenths % 10)
    } else if value >= KIB {
        let tenths = value.saturating_mul(10).saturating_add(KIB / 2) / KIB;
        format!("{}.{} KiB", tenths / 10, tenths % 10)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a transfer throughput rate into human-readable decimal units (`MB/s`, `KB/s`, `B/s`).
#[must_use]
pub fn format_speed_human(bytes_per_sec: u64) -> String {
    const KB: u128 = 1_000;
    const MB: u128 = 1_000_000;

    let rate = u128::from(bytes_per_sec);
    if rate >= MB {
        let tenths = rate.saturating_mul(10).saturating_add(MB / 2) / MB;
        format!("{}.{} MB/s", tenths / 10, tenths % 10)
    } else if rate >= KB {
        let whole = rate.saturating_add(KB / 2) / KB;
        format!("{whole} KB/s")
    } else {
        format!("{bytes_per_sec} B/s")
    }
}

/// Formats remaining transfer time cleanly (`Xh Ym`, `Ym Zs`, `Zs`).
#[must_use]
pub fn format_eta_secs(secs: u64) -> String {
    if secs >= 3_600 {
        let hours = secs / 3_600;
        let mins = (secs % 3_600) / 60;
        format!("{hours}h {mins:02}m")
    } else if secs >= 60 {
        let mins = secs / 60;
        let rem = secs % 60;
        format!("{mins}m {rem:02}s")
    } else {
        format!("{secs}s")
    }
}

/// Formats an elapsed duration cleanly (`42ms`, `1.25s`, `2m 05s`, `1h 04m`).
#[must_use]
pub fn format_elapsed_human(elapsed: Duration) -> String {
    let millis = elapsed.as_millis();
    if millis < 1_000 {
        return format!("{millis}ms");
    }
    let secs = elapsed.as_secs();
    if secs >= 3_600 {
        let hours = secs / 3_600;
        let mins = (secs % 3_600) / 60;
        return format!("{hours}h {mins:02}m");
    }
    if secs >= 60 {
        let mins = secs / 60;
        let rem = secs % 60;
        return format!("{mins}m {rem:02}s");
    }
    let hundredths = (millis % 1_000) / 10;
    format!("{secs}.{hundredths:02}s")
}

/// Formats average transfer throughput in binary `MiB/s` using deterministic integer arithmetic.
#[must_use]
pub fn format_mib_per_sec(bytes: u64, elapsed: Duration) -> String {
    const MIB: u128 = 1024 * 1024;
    let micros = elapsed.as_micros().max(1);
    let bytes_per_sec = u128::from(bytes).saturating_mul(1_000_000) / micros;
    if bytes_per_sec >= 10 * MIB {
        let tenths = bytes_per_sec.saturating_mul(10).saturating_add(MIB / 2) / MIB;
        format!("{}.{} MiB/s", tenths / 10, tenths % 10)
    } else {
        let hundredths = bytes_per_sec.saturating_mul(100).saturating_add(MIB / 2) / MIB;
        format!("{}.{:02} MiB/s", hundredths / 100, hundredths % 100)
    }
}

/// Retry a single I/O operation. A successful short transfer resets the budget.
pub(crate) fn retry_interrupted<T>(mut operation: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..EINTR_RETRIES_MAX {
        match operation() {
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            result => return result,
        }
    }
    operation()
}

/// Bound interruptions per write and advance only past bytes already written.
pub(crate) fn write_all_bounded(writer: &mut impl Write, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let count = retry_interrupted(|| writer.write(bytes))?;
        if count == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        bytes = bytes.get(count..).ok_or(ErrorKind::InvalidData)?;
    }
    Ok(())
}

/// Configuration for [`DownloadClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadConfig {
    /// Permit plain `http://127.0.0.1` / `localhost` URLs (for local tests/mirrors only).
    pub allow_loopback_http: bool,
    /// Maximum retry attempts on transient errors or hash mismatches.
    pub retries_max: u32,
    /// Base retry backoff in milliseconds (multiplied by attempt index).
    pub retry_backoff_ms: u64,
    /// Connect timeout in seconds.
    pub connect_timeout_secs: u64,
    /// Receive timeout in seconds.
    pub recv_timeout_secs: u64,
}

impl Default for DownloadConfig {
    fn default() -> Self {
        Self {
            allow_loopback_http: false,
            retries_max: DOWNLOAD_RETRIES_MAX,
            retry_backoff_ms: 500,
            connect_timeout_secs: HTTP_CONNECT_TIMEOUT_SECS,
            recv_timeout_secs: HTTP_RECV_TIMEOUT_SECS,
        }
    }
}

#[derive(Clone)]
struct ProgressHook(Arc<dyn Fn(u64, u64) + Send + Sync>);

impl fmt::Debug for ProgressHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProgressHook(..)")
    }
}

/// Blocking pure-Rust HTTP client for manifests and resumable Range downloads.
#[derive(Debug, Clone)]
pub struct DownloadClient {
    agent: ureq::Agent,
    stream_agent: ureq::Agent,
    config: DownloadConfig,
    manifest_channel: Option<Channel>,
    progress: Option<ProgressHook>,
}

fn build_http_agent(connect: Duration, recv: Duration, streaming: bool) -> ureq::Agent {
    let mut builder = ureq::Agent::config_builder()
        .timeout_connect(Some(connect))
        .max_redirects(HTTP_REDIRECTS_MAX)
        .http_status_as_error(false)
        .user_agent(format!("{PRODUCT_NAME}/{TOOLBOX_VERSION}"));
    builder = if streaming {
        // ureq's `RecvBody` inherits `RecvResponse` from header completion, so
        // cap header wait via `SendRequest` and keep `recv_body` as per-read idle.
        builder
            .timeout_send_request(Some(recv))
            .timeout_recv_response(None)
            .timeout_recv_body(Some(recv))
    } else {
        builder
            .timeout_recv_response(Some(recv))
            .timeout_recv_body(Some(recv))
    };
    ureq::Agent::new_with_config(builder.build())
}

impl DownloadClient {
    /// Builds a new [`DownloadClient`] with explicit timeouts and redirect bounds.
    ///
    /// # Panics
    ///
    /// Panics only if `config.retries_max == 0`.
    #[must_use]
    pub fn new(config: DownloadConfig) -> Self {
        let recv = Duration::from_secs(config.recv_timeout_secs);
        Self::with_recv_timeout(config, recv)
    }

    fn with_recv_timeout(config: DownloadConfig, recv: Duration) -> Self {
        assert!(config.retries_max >= 1);
        let connect = Duration::from_secs(config.connect_timeout_secs);
        let agent = build_http_agent(connect, recv, false);
        let stream_agent = build_http_agent(connect, recv, true);
        Self {
            agent,
            stream_agent,
            config,
            manifest_channel: None,
            progress: None,
        }
    }

    /// Attaches a cumulative byte progress callback `(bytes_downloaded, total_bytes)`.
    #[must_use]
    pub fn with_progress<F>(mut self, callback: F) -> Self
    where
        F: Fn(u64, u64) + Send + Sync + 'static,
    {
        self.progress = Some(ProgressHook(Arc::new(callback)));
        self
    }

    /// Binds both network and offline Manifest verification to the requested Channel.
    #[must_use]
    pub const fn with_manifest_channel(mut self, channel: Channel) -> Self {
        self.manifest_channel = Some(channel);
        self
    }

    fn check_manifest_channel(&self, manifest: &SignedManifest) -> Result<(), CoreError> {
        if let Some(expected) = self.manifest_channel
            && manifest.channel != expected
        {
            return Err(CoreError::ManifestInvalid {
                message: format!(
                    "manifest channel '{}' does not match requested channel '{}'",
                    manifest.channel.as_str(),
                    expected.as_str()
                ),
            });
        }
        Ok(())
    }

    /// Reads both signed files under the same lock used to publish the pair.
    ///
    /// # Errors
    ///
    /// Returns an error on lock, signature, schema or Channel validation failure.
    pub fn cached_manifest(
        &self,
        paths: &ToolboxPaths,
        public_key: &str,
    ) -> Result<Option<SignedManifest>, CoreError> {
        if !paths
            .cache_dir()
            .try_exists()
            .map_err(|err| CoreError::io("inspect cache", paths.cache_dir(), &err))?
        {
            return Ok(None);
        }
        let _lock = lock_manifest_cache(paths)?;
        let cached = crate::manifest::load_cached_manifest(
            paths,
            public_key,
            self.config.allow_loopback_http,
        )?;
        if let Some(manifest) = &cached {
            self.check_manifest_channel(manifest)?;
        }
        Ok(cached)
    }

    /// Returns whether loopback plain HTTP URLs are permitted by this client.
    #[must_use]
    pub const fn allow_loopback_http(&self) -> bool {
        self.config.allow_loopback_http
    }

    /// Fetches a small payload (such as a manifest or `.minisig`) bounded by `max_bytes`.
    ///
    /// Fails immediately on HTTP 404 or other non-retryable 4xx responses.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`] on disallowed URLs, HTTP errors, or oversized payloads.
    pub fn fetch_bytes_bounded(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, CoreError> {
        self.fetch_bytes_inner(url, max_bytes, &[])
            .map(|(bytes, _generation_id)| bytes)
    }

    /// Fetches a small payload bounded by `max_bytes` with extra HTTP request headers.
    ///
    /// Fails immediately on HTTP 404 or other non-retryable 4xx responses.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`] on disallowed URLs, HTTP errors, or oversized payloads.
    pub fn fetch_bytes_bounded_with_headers(
        &self,
        url: &str,
        max_bytes: u64,
        headers: &[(&str, &str)],
    ) -> Result<Vec<u8>, CoreError> {
        self.fetch_bytes_inner(url, max_bytes, headers)
            .map(|(bytes, _generation_id)| bytes)
    }

    fn fetch_bytes_with_generation(
        &self,
        url: &str,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, Option<String>), CoreError> {
        self.fetch_bytes_inner(url, max_bytes, &[])
    }

    fn fetch_bytes_inner(
        &self,
        url: &str,
        max_bytes: u64,
        headers: &[(&str, &str)],
    ) -> Result<(Vec<u8>, Option<String>), CoreError> {
        ensure_allowed_url(url, self.config.allow_loopback_http)?;

        let mut last_error = String::from("no attempts executed");
        for attempt in 1..=self.config.retries_max {
            let mut req = self.agent.get(url);
            for &(name, value) in headers {
                req = req.header(name, value);
            }
            match req.call() {
                Ok(response) => {
                    let status = response.status().as_u16();
                    if status == 200 {
                        let generation_id = extract_manifest_generation(response.headers());
                        let bytes =
                            read_body_bounded(url, response.into_body().into_reader(), max_bytes)?;
                        return Ok((bytes, generation_id));
                    }
                    if is_fatal_client_status(status) {
                        return Err(CoreError::DownloadFailed {
                            url: url.to_owned(),
                            message: format!("HTTP {status}"),
                        });
                    }
                    last_error = format!("HTTP {status}");
                }
                Err(err) => {
                    last_error = err.to_string();
                }
            }
            sleep_backoff(
                self.config.retry_backoff_ms,
                attempt,
                self.config.retries_max,
            );
        }

        Err(CoreError::DownloadFailed {
            url: url.to_owned(),
            message: format!(
                "failed after {} attempts: {last_error}",
                self.config.retries_max
            ),
        })
    }

    /// Fetches `manifest_url` and `<manifest_url>.minisig`, pinning `.minisig` to the
    /// server's `X-Manifest-Generation` header (or explicit `?generation=` query pin)
    /// when present, verifies the Ed25519 signature and schema v1, and atomically
    /// updates `CACHE/manifest.json*`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`], [`CoreError::ManifestSignatureInvalid`],
    /// [`CoreError::ManifestInvalid`], or [`CoreError::Io`].
    pub fn fetch_and_verify_manifest(
        &self,
        paths: &ToolboxPaths,
        manifest_url: &str,
        public_key: &str,
    ) -> Result<SignedManifest, CoreError> {
        let explicit_gen = parse_explicit_manifest_generation(manifest_url)?;
        let has_explicit_pin = explicit_gen.is_some();
        let mut last_sig_err: Option<CoreError> = None;
        for attempt in 1..=MANIFEST_GENERATION_RETRIES_MAX {
            let (manifest_bytes, manifest_gen) =
                self.fetch_bytes_with_generation(manifest_url, MANIFEST_BYTES_MAX)?;
            let sig_pin = explicit_gen.as_deref().or(manifest_gen.as_deref());
            let sig_url = manifest_signature_url(manifest_url, sig_pin);
            let (sig_bytes, sig_gen) =
                self.fetch_bytes_with_generation(&sig_url, MINISIG_BYTES_MAX)?;
            if let Err((err, retryable)) = validate_response_generations(
                explicit_gen.as_deref(),
                manifest_gen.as_deref(),
                sig_gen.as_deref(),
            ) {
                if retryable && attempt < MANIFEST_GENERATION_RETRIES_MAX {
                    last_sig_err = Some(err);
                    continue;
                }
                return Err(err);
            }
            let sig_text = String::from_utf8(sig_bytes).map_err(|err| {
                CoreError::ManifestSignatureInvalid {
                    message: format!("downloaded signature is not UTF-8: {err}"),
                }
            })?;
            match verify_and_parse_manifest(
                &manifest_bytes,
                &sig_text,
                public_key,
                self.config.allow_loopback_http,
            ) {
                Ok(verified) => {
                    self.check_manifest_channel(&verified)?;
                    cache_manifest_pair(paths, &manifest_bytes, sig_text.as_bytes())?;
                    return Ok(verified);
                }
                Err(err @ CoreError::ManifestSignatureInvalid { .. })
                    if !has_explicit_pin
                        && manifest_gen.is_some()
                        && attempt < MANIFEST_GENERATION_RETRIES_MAX =>
                {
                    last_sig_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        Err(
            last_sig_err.unwrap_or_else(|| CoreError::ManifestSignatureInvalid {
                message: String::from("manifest signature verification failed across retries"),
            }),
        )
    }

    /// Downloads `asset` into `CACHE/downloads/<component>-<version>.part` with
    /// HTTP Range resume, streaming byte-cap enforcement, and SHA-256 verification.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`], [`CoreError::ChecksumMismatch`],
    /// [`CoreError::ByteCountMismatch`], [`CoreError::InvalidVersion`], or [`CoreError::Io`].
    pub fn download_asset_resumable(
        &self,
        paths: &ToolboxPaths,
        component: ComponentId,
        version: &str,
        asset: &AssetSpec,
    ) -> Result<PathBuf, CoreError> {
        self.download_asset_resumable_with_progress(paths, component, version, asset, |_, _| {})
    }

    /// Downloads an asset to `CACHE/downloads/<component>-<version>.part` with
    /// HTTP Range resume, streaming byte-cap enforcement, SHA-256 verification,
    /// and incremental `(bytes_downloaded, total_bytes)` callbacks.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`], [`CoreError::ChecksumMismatch`],
    /// [`CoreError::ByteCountMismatch`], [`CoreError::InvalidVersion`], or [`CoreError::Io`].
    pub fn download_asset_resumable_with_progress<F>(
        &self,
        paths: &ToolboxPaths,
        component: ComponentId,
        version: &str,
        asset: &AssetSpec,
        mut on_progress: F,
    ) -> Result<PathBuf, CoreError>
    where
        F: FnMut(u64, u64),
    {
        validate_version_str(version)?;
        ensure_allowed_url(&asset.url, self.config.allow_loopback_http)?;
        let downloads_dir = paths.downloads_dir();
        ensure_dir(&downloads_dir)?;

        let part_path = downloads_dir.join(format!("{}-{version}.part", component.as_str()));

        // Fast path: if an existing .part already matches exact bytes and SHA-256, reuse it.
        if let Ok(meta) = fs::metadata(&part_path)
            && meta.len() == asset.bytes
            && verify_file_digest(&part_path, asset).is_ok()
        {
            self.emit_progress(asset.bytes, asset.bytes, &mut on_progress);
            return Ok(part_path);
        }

        let mut last_err: Option<CoreError> = None;
        for attempt in 1..=self.config.retries_max {
            let progress_hook = self.progress.as_ref();
            let mut dispatch = |done: u64, total: u64| {
                if let Some(hook) = progress_hook {
                    (hook.0)(done, total);
                }
                on_progress(done, total);
            };
            match self.download_once_with_progress(&part_path, asset, &mut dispatch) {
                Ok(()) => match verify_file_digest(&part_path, asset) {
                    Ok(()) => return Ok(part_path),
                    Err(err) => {
                        remove_file_best_effort(&part_path);
                        last_err = Some(err);
                    }
                },
                Err(DownloadAttemptError::Fatal(err)) => return Err(err),
                Err(DownloadAttemptError::Retryable { error, reset_part }) => {
                    if reset_part {
                        remove_file_best_effort(&part_path);
                    }
                    last_err = Some(error);
                }
            }
            sleep_backoff(
                self.config.retry_backoff_ms,
                attempt,
                self.config.retries_max,
            );
        }

        Err(last_err.unwrap_or_else(|| CoreError::DownloadFailed {
            url: asset.url.clone(),
            message: String::from("download retries exhausted"),
        }))
    }

    /// Downloads an upstream asset when expected size or SHA-256 digest may be absent.
    ///
    /// Uses [`Self::download_asset_resumable`] when both `expected_bytes` and `expected_sha256`
    /// are supplied; otherwise streams directly into `CACHE/downloads/<component>-<version>.part`
    /// up to `expected_bytes.unwrap_or(ASSET_BYTES_MAX)` and computes the SHA-256 digest locally.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVersion`], [`CoreError::DownloadFailed`],
    /// [`CoreError::ByteCountMismatch`], [`CoreError::ChecksumMismatch`], or [`CoreError::Io`].
    pub fn download_upstream_asset(
        &self,
        paths: &ToolboxPaths,
        component: ComponentId,
        version: &str,
        url: &str,
        expected_bytes: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> Result<(PathBuf, String, u64), CoreError> {
        validate_upstream_expectations(
            url,
            expected_bytes,
            expected_sha256,
            self.config.allow_loopback_http,
        )?;
        validate_version_str(version)?;
        if let (Some(bytes), Some(sha256)) = (expected_bytes, expected_sha256) {
            let asset = AssetSpec {
                url: url.to_owned(),
                sha256: sha256.to_owned(),
                bytes,
                zsync: None,
                sig: None,
            };
            let part_path = self.download_asset_resumable(paths, component, version, &asset)?;
            return Ok((part_path, sha256.to_owned(), bytes));
        }

        let downloads_dir = paths.downloads_dir();
        ensure_dir(&downloads_dir)?;
        let part_path = downloads_dir.join(format!("{}-{version}.part", component.as_str()));
        let byte_cap = expected_bytes.unwrap_or(ASSET_BYTES_MAX);
        let mut last_err: Option<CoreError> = None;
        for attempt in 1..=self.config.retries_max {
            match self.download_upstream_once(&part_path, url, byte_cap) {
                Ok(()) => match verify_upstream_part(&part_path, expected_bytes, expected_sha256) {
                    Ok((sha, len)) => return Ok((part_path, sha, len)),
                    Err(err) => {
                        remove_file_best_effort(&part_path);
                        last_err = Some(err);
                    }
                },
                Err(DownloadAttemptError::Fatal(err)) => {
                    remove_file_best_effort(&part_path);
                    return Err(err);
                }
                Err(DownloadAttemptError::Retryable { error, .. }) => {
                    remove_file_best_effort(&part_path);
                    last_err = Some(error);
                }
            }
            sleep_backoff(
                self.config.retry_backoff_ms,
                attempt,
                self.config.retries_max,
            );
        }
        Err(last_err.unwrap_or_else(|| CoreError::DownloadFailed {
            url: url.to_owned(),
            message: String::from("download retries exhausted"),
        }))
    }

    fn download_upstream_once(
        &self,
        part_path: &Path,
        url: &str,
        byte_cap: u64,
    ) -> Result<(), DownloadAttemptError> {
        let response =
            self.stream_agent
                .get(url)
                .call()
                .map_err(|err| DownloadAttemptError::Retryable {
                    error: CoreError::DownloadFailed {
                        url: url.to_owned(),
                        message: err.to_string(),
                    },
                    reset_part: true,
                })?;
        let status = response.status().as_u16();
        if status != 200 {
            let err = CoreError::DownloadFailed {
                url: url.to_owned(),
                message: format!("HTTP {status}"),
            };
            return if is_fatal_client_status(status) {
                Err(DownloadAttemptError::Fatal(err))
            } else {
                Err(DownloadAttemptError::Retryable {
                    error: err,
                    reset_part: true,
                })
            };
        }
        let progress_hook = self.progress.as_ref();
        let dispatch = |done: u64, total: u64| {
            if let Some(hook) = progress_hook {
                (hook.0)(done, total);
            }
        };
        let advertised_total = response
            .headers()
            .get("content-length")
            .and_then(|val| val.to_str().ok())
            .and_then(|text| text.trim().parse::<u64>().ok())
            .filter(|&len| len > 0 && len <= byte_cap)
            .unwrap_or(byte_cap);
        let mut capped_dispatch = |done: u64, _cap: u64| {
            dispatch(done, advertised_total.max(done));
        };
        stream_to_part(
            part_path,
            response.into_body().into_reader(),
            0,
            byte_cap,
            url,
            &mut capped_dispatch,
        )
    }

    fn emit_progress(&self, done: u64, total: u64, on_progress: &mut dyn FnMut(u64, u64)) {
        if let Some(hook) = &self.progress {
            (hook.0)(done, total);
        }
        on_progress(done, total);
    }

    fn download_once_with_progress(
        &self,
        part_path: &Path,
        asset: &AssetSpec,
        on_progress: &mut dyn FnMut(u64, u64),
    ) -> Result<(), DownloadAttemptError> {
        let mut existing_bytes = fs::metadata(part_path).map_or(0, |meta| meta.len());
        if existing_bytes > asset.bytes {
            remove_file_best_effort(part_path);
            existing_bytes = 0;
        }

        let mut request = self.stream_agent.get(&asset.url);
        if existing_bytes > 0 {
            request = request.header("Range", &format!("bytes={existing_bytes}-"));
        }

        let response = request
            .call()
            .map_err(|err| DownloadAttemptError::Retryable {
                error: CoreError::DownloadFailed {
                    url: asset.url.clone(),
                    message: err.to_string(),
                },
                reset_part: false,
            })?;

        handle_download_response(response, part_path, existing_bytes, asset, on_progress)
    }
}

fn lock_manifest_cache(paths: &ToolboxPaths) -> Result<File, CoreError> {
    let dir = paths.cache_dir();
    let lock = File::open(dir).map_err(|err| CoreError::io("open manifest cache", dir, &err))?;
    lock.lock()
        .map_err(|err| CoreError::io("lock manifest cache", dir, &err))?;
    Ok(lock)
}

// Keep the existing public cache paths. During migration each link resolves to
// exactly the bytes it replaces, even if the process exits between the two links.
fn link_cached_file(cache: &Path, name: &str, limit: u64) -> Result<(), CoreError> {
    let path = cache.join(name);
    let relative = Path::new("downloads/manifest").join(name);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_symlink() && fs::read_link(&path).as_ref().ok() == Some(&relative) => {
            return Ok(());
        }
        Ok(meta) if meta.is_file() => {
            let old = crate::atomic::read_bounded(&path, limit)?;
            write_atomic(&cache.join(&relative), &old)?;
        }
        Ok(_) => {
            return Err(CoreError::ManifestInvalid {
                message: format!("unexpected cache entry '{}'", path.display()),
            });
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(CoreError::io("inspect cached manifest", &path, &err)),
    }
    crate::atomic::swap_symlink_atomic(&path, &relative)
}

fn cache_manifest_pair(paths: &ToolboxPaths, manifest: &[u8], sig: &[u8]) -> Result<(), CoreError> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};

    let downloads = paths.downloads_dir();
    ensure_dir(&downloads)?;
    let _lock = lock_manifest_cache(paths)?;
    let current = downloads.join("manifest");
    ensure_dir(&current)?;
    if !fs::symlink_metadata(&current)
        .map_err(|err| CoreError::io("inspect manifest directory", &current, &err))?
        .is_dir()
    {
        return Err(CoreError::ManifestInvalid {
            message: String::from("unsafe manifest directory"),
        });
    }
    link_cached_file(
        paths.cache_dir(),
        "manifest.json.minisig",
        MINISIG_BYTES_MAX,
    )?;
    link_cached_file(paths.cache_dir(), "manifest.json", MANIFEST_BYTES_MAX)?;

    // Readers of the public links see only complete generations. The lock also
    // prevents a CLI read from straddling the exchange on two separate opens.
    remove_abandoned_manifest_stages(&downloads);
    let stage = downloads.join(format!("{MANIFEST_STAGE_PREFIX}{}", std::process::id()));
    fs::create_dir(&stage).map_err(|err| CoreError::io("stage manifest pair", &stage, &err))?;
    let result = (|| {
        write_atomic(&stage.join("manifest.json"), manifest)?;
        write_atomic(&stage.join("manifest.json.minisig"), sig)?;
        renameat_with(CWD, &stage, CWD, &current, RenameFlags::EXCHANGE)
            .map_err(|err| CoreError::io("publish manifest pair", &current, &err.into()))?;
        if let Ok(dir) = File::open(&downloads)
            && dir.sync_all().is_err()
        {}
        Ok(())
    })();
    remove_manifest_stage(&stage);
    result
}

const MANIFEST_STAGE_PREFIX: &str = ".manifest-";

/// Removes stages that a killed process left. Call this only with the manifest lock held. A later
/// process can get the same ID, common in containers, and could then not create its own stage.
fn remove_abandoned_manifest_stages(downloads: &Path) {
    let Ok(entries) = fs::read_dir(downloads) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name
            .as_encoded_bytes()
            .starts_with(MANIFEST_STAGE_PREFIX.as_bytes())
            && entry.file_type().is_ok_and(|kind| kind.is_dir())
        {
            remove_manifest_stage(&entry.path());
        }
    }
}

fn remove_manifest_stage(stage: &Path) {
    remove_file_best_effort(&stage.join("manifest.json"));
    remove_file_best_effort(&stage.join("manifest.json.minisig"));
    let _cleanup = fs::remove_dir(stage);
}

fn handle_download_response(
    response: ureq::http::Response<ureq::Body>,
    part_path: &Path,
    existing_bytes: u64,
    asset: &AssetSpec,
    on_progress: &mut dyn FnMut(u64, u64),
) -> Result<(), DownloadAttemptError> {
    let status = response.status().as_u16();
    let content_range = response
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    match status {
        200 => stream_to_part(
            part_path,
            response.into_body().into_reader(),
            0,
            asset.bytes,
            &asset.url,
            on_progress,
        ),
        206 if existing_bytes > 0
            && content_range_matches(content_range.as_deref(), existing_bytes) =>
        {
            stream_to_part(
                part_path,
                response.into_body().into_reader(),
                existing_bytes,
                asset.bytes,
                &asset.url,
                on_progress,
            )
        }
        206 | 416 => Err(DownloadAttemptError::Retryable {
            error: CoreError::DownloadFailed {
                url: asset.url.clone(),
                message: format!("HTTP {status} range reset required"),
            },
            reset_part: true,
        }),
        code if is_fatal_client_status(code) => {
            Err(DownloadAttemptError::Fatal(CoreError::DownloadFailed {
                url: asset.url.clone(),
                message: format!("HTTP {code}"),
            }))
        }
        code => Err(DownloadAttemptError::Retryable {
            error: CoreError::DownloadFailed {
                url: asset.url.clone(),
                message: format!("HTTP {code}"),
            },
            reset_part: false,
        }),
    }
}

enum DownloadAttemptError {
    Fatal(CoreError),
    Retryable { error: CoreError, reset_part: bool },
}

/// Computes lowercase hex SHA-256 and exact byte length by streaming through a 64 KiB buffer.
///
/// # Errors
///
/// Returns [`CoreError::Io`] on read failure.
///
/// # Panics
///
/// Panics only if an internal SHA-256 hex length invariant is violated.
pub fn sha256_file_streaming(path: &Path) -> Result<(String, u64), CoreError> {
    sha256_file_streaming_with_progress(path, |_, _| {})
}

/// Computes lowercase hex SHA-256 and exact byte length by streaming through a 64 KiB buffer,
/// reporting throttled `(bytes_hashed, total_bytes)` progress.
///
/// # Errors
///
/// Returns [`CoreError::Io`] on open, stat, or read failure.
///
/// # Panics
///
/// Panics only if an internal SHA-256 hex length invariant is violated.
pub fn sha256_file_streaming_with_progress<F>(
    path: &Path,
    on_progress: F,
) -> Result<(String, u64), CoreError>
where
    F: FnMut(u64, u64),
{
    sha256_file_streaming_with_buffer(
        path,
        DOWNLOAD_BUFFER_BYTES,
        HASH_PROGRESS_EMIT_BYTES,
        on_progress,
    )
}

/// Computes lowercase hex SHA-256 and exact byte length using an explicit heap buffer size
/// and progress callback interval.
///
/// # Errors
///
/// Returns [`CoreError::Io`] on open, stat, or read failure.
///
/// # Panics
///
/// Panics if `buffer_bytes == 0` or if an internal SHA-256 hex length invariant is violated.
pub fn sha256_file_streaming_with_buffer<F>(
    path: &Path,
    buffer_bytes: usize,
    progress_step_bytes: u64,
    mut on_progress: F,
) -> Result<(String, u64), CoreError>
where
    F: FnMut(u64, u64),
{
    assert!(buffer_bytes > 0);
    let mut file =
        File::open(path).map_err(|err| CoreError::io("open file for sha256", path, &err))?;
    let expected_total = file.metadata().map_or(0, |meta| meta.len());
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; buffer_bytes];
    let mut total_bytes: u64 = 0;
    let mut last_reported: u64 = 0;
    let step = progress_step_bytes.max(1);

    loop {
        let read_count = retry_interrupted(|| file.read(&mut buffer))
            .map_err(|err| CoreError::io("read file for sha256", path, &err))?;
        if read_count == 0 {
            break;
        }
        let slice = buffer.get(..read_count).unwrap_or(&[]);
        hasher.update(slice);
        total_bytes = total_bytes.saturating_add(read_count as u64);
        if total_bytes.saturating_sub(last_reported) >= step {
            last_reported = total_bytes;
            on_progress(total_bytes, expected_total.max(total_bytes));
        }
    }
    if total_bytes > 0 && last_reported != total_bytes {
        on_progress(total_bytes, expected_total.max(total_bytes));
    }

    let digest = encode_lower_hex(&hasher.finalize());
    assert_eq!(digest.len(), 64);
    Ok((digest, total_bytes))
}

fn verify_file_digest(path: &Path, asset: &AssetSpec) -> Result<(), CoreError> {
    let (actual_sha256, actual_bytes) = sha256_file_streaming(path)?;
    if actual_bytes != asset.bytes {
        return Err(CoreError::ByteCountMismatch {
            expected: asset.bytes,
            actual: actual_bytes,
        });
    }
    if actual_sha256 != asset.sha256 {
        return Err(CoreError::ChecksumMismatch {
            expected: asset.sha256.clone(),
            actual: actual_sha256,
        });
    }
    Ok(())
}

fn stream_to_part<R: Read>(
    part_path: &Path,
    mut reader: R,
    start_offset: u64,
    expected_total_bytes: u64,
    url: &str,
    on_progress: &mut dyn FnMut(u64, u64),
) -> Result<(), DownloadAttemptError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(start_offset == 0)
        .open(part_path)
        .map_err(|err| {
            DownloadAttemptError::Fatal(CoreError::io("open part file", part_path, &err))
        })?;

    if start_offset > 0 {
        file.seek(SeekFrom::Start(start_offset)).map_err(|err| {
            DownloadAttemptError::Fatal(CoreError::io("seek part file", part_path, &err))
        })?;
    }

    let mut buffer = vec![0u8; DOWNLOAD_BUFFER_BYTES];
    let mut total = start_offset;
    let mut last_reported = start_offset;
    let mut last_emit = Instant::now();
    let emit_window = Duration::from_millis(DOWNLOAD_PROGRESS_EMIT_INTERVAL_MS);
    on_progress(total, expected_total_bytes);
    loop {
        let count = retry_interrupted(|| reader.read(&mut buffer)).map_err(|err| {
            if let Err(_err) = file.sync_all() {}
            DownloadAttemptError::Retryable {
                error: CoreError::DownloadFailed {
                    url: url.to_owned(),
                    message: format!("stream read error: {err}"),
                },
                reset_part: false,
            }
        })?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count as u64);
        if total > expected_total_bytes {
            return Err(DownloadAttemptError::Fatal(CoreError::ByteCountMismatch {
                expected: expected_total_bytes,
                actual: total,
            }));
        }
        let slice = buffer.get(..count).unwrap_or(&[]);
        write_all_bounded(&mut file, slice).map_err(|err| {
            DownloadAttemptError::Fatal(CoreError::io("write part file", part_path, &err))
        })?;
        if total >= expected_total_bytes
            || total.saturating_sub(last_reported) >= DOWNLOAD_PROGRESS_EMIT_BYTES
            || last_emit.elapsed() >= emit_window
        {
            last_reported = total;
            last_emit = Instant::now();
            on_progress(total, expected_total_bytes);
        }
    }
    if last_reported != total {
        on_progress(total, expected_total_bytes);
    }
    file.sync_all().map_err(|err| {
        DownloadAttemptError::Fatal(CoreError::io("sync part file", part_path, &err))
    })?;
    Ok(())
}

fn read_body_bounded<R: Read>(url: &str, reader: R, max_bytes: u64) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    let mut reader = reader.take(max_bytes.saturating_add(1));
    let mut buffer = vec![0u8; DOWNLOAD_BUFFER_BYTES];
    while reader.limit() > 0 {
        let count = retry_interrupted(|| reader.read(&mut buffer)).map_err(|err| {
            CoreError::DownloadFailed {
                url: url.to_owned(),
                message: err.to_string(),
            }
        })?;
        if count == 0 {
            break;
        }
        out.extend_from_slice(buffer.get(..count).unwrap_or(&[]));
    }
    if (out.len() as u64) > max_bytes {
        return Err(CoreError::DownloadFailed {
            url: url.to_owned(),
            message: format!("response exceeds {max_bytes}-byte cap"),
        });
    }
    Ok(out)
}

fn ensure_allowed_url(url: &str, allow_loopback_http: bool) -> Result<(), CoreError> {
    if !is_allowed_download_url(url, allow_loopback_http) {
        return Err(CoreError::DownloadFailed {
            url: url.to_owned(),
            message: String::from("URL must use https://"),
        });
    }
    Ok(())
}

fn extract_manifest_generation(headers: &ureq::http::HeaderMap) -> Option<String> {
    let raw = headers
        .get(MANIFEST_GENERATION_HEADER)?
        .to_str()
        .ok()?
        .trim();
    is_valid_sha256_hex(raw).then(|| raw.to_owned())
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_form_urlencoded(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;
    while let Some(&byte) = bytes.get(idx) {
        match byte {
            b'+' => {
                out.push(b' ');
                idx = idx.saturating_add(1);
            }
            b'%' => {
                if let (Some(&hi_byte), Some(&lo_byte)) = (
                    bytes.get(idx.saturating_add(1)),
                    bytes.get(idx.saturating_add(2)),
                ) && let (Some(hi), Some(lo)) = (hex_nibble(hi_byte), hex_nibble(lo_byte))
                {
                    out.push((hi << 4) | lo);
                    idx = idx.saturating_add(3);
                } else {
                    out.push(b'%');
                    idx = idx.saturating_add(1);
                }
            }
            other => {
                out.push(other);
                idx = idx.saturating_add(1);
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_explicit_manifest_generation(manifest_url: &str) -> Result<Option<String>, CoreError> {
    let without_fragment = manifest_url
        .split_once('#')
        .map_or(manifest_url, |(prefix, _)| prefix);
    let Some((_, query)) = without_fragment.split_once('?') else {
        return Ok(None);
    };
    let mut found = Vec::new();
    for pair in query.split('&').filter(|part| !part.is_empty()) {
        let (raw_name, raw_val) = pair.split_once('=').unwrap_or((pair, ""));
        if decode_form_urlencoded(raw_name) == "generation" {
            found.push(decode_form_urlencoded(raw_val));
        }
    }
    if found.len() > 1 {
        return Err(CoreError::DownloadFailed {
            url: manifest_url.to_owned(),
            message: String::from("duplicate manifest generation query parameter"),
        });
    }
    let Some(value) = found.into_iter().next() else {
        return Ok(None);
    };
    if !is_valid_sha256_hex(&value) {
        return Err(CoreError::DownloadFailed {
            url: manifest_url.to_owned(),
            message: String::from("invalid manifest generation query parameter"),
        });
    }
    Ok(Some(value))
}

fn validate_response_generations(
    explicit_gen: Option<&str>,
    manifest_gen: Option<&str>,
    sig_gen: Option<&str>,
) -> Result<(), (CoreError, bool)> {
    if let Some(expected) = explicit_gen {
        if manifest_gen != Some(expected) {
            return Err((
                CoreError::ManifestSignatureInvalid {
                    message: format!(
                        "requested manifest generation '{expected}' did not match manifest response generation '{}'",
                        manifest_gen.unwrap_or("missing")
                    ),
                },
                false,
            ));
        }
        if sig_gen != Some(expected) {
            return Err((
                CoreError::ManifestSignatureInvalid {
                    message: format!(
                        "requested manifest generation '{expected}' did not match signature response generation '{}'",
                        sig_gen.unwrap_or("missing")
                    ),
                },
                false,
            ));
        }
        return Ok(());
    }

    match (manifest_gen, sig_gen) {
        (None, None) => Ok(()),
        (Some(m_gen), Some(s_gen)) if m_gen == s_gen => Ok(()),
        _ => Err((
            CoreError::ManifestSignatureInvalid {
                message: format!(
                    "manifest generation '{}' did not match signature generation '{}'",
                    manifest_gen.unwrap_or("missing"),
                    sig_gen.unwrap_or("missing")
                ),
            },
            true,
        )),
    }
}

fn manifest_signature_url(manifest_url: &str, generation: Option<&str>) -> String {
    let without_fragment = manifest_url
        .split_once('#')
        .map_or(manifest_url, |(prefix, _)| prefix);
    let (base_path, existing_query) = without_fragment
        .split_once('?')
        .map_or((without_fragment, None), |(path, query)| {
            (path, (!query.is_empty()).then_some(query))
        });
    if let Some(query) = existing_query {
        let has_generation_pin = query.split('&').any(|pair| {
            if pair.is_empty() {
                return false;
            }
            let raw_name = pair.split_once('=').map_or(pair, |(name, _)| name);
            decode_form_urlencoded(raw_name) == "generation"
        });
        if has_generation_pin {
            return format!("{base_path}.minisig?{query}");
        }
        return match generation {
            Some(generation_id) => {
                format!("{base_path}.minisig?{query}&generation={generation_id}")
            }
            None => format!("{base_path}.minisig?{query}"),
        };
    }
    match generation {
        Some(generation_id) => format!("{base_path}.minisig?generation={generation_id}"),
        None => format!("{base_path}.minisig"),
    }
}

const fn is_fatal_client_status(status: u16) -> bool {
    status >= 400 && status < 500 && status != 416 && status != 429
}

fn content_range_matches(header: Option<&str>, expected_start: u64) -> bool {
    let Some(raw) = header else {
        return false;
    };
    let prefix = format!("bytes {expected_start}-");
    raw.trim().starts_with(&prefix)
}

fn sleep_backoff(base_ms: u64, attempt: u32, max_attempts: u32) {
    if attempt < max_attempts && base_ms > 0 {
        let delay_ms = base_ms.saturating_mul(u64::from(attempt));
        thread::sleep(Duration::from_millis(delay_ms));
    }
}

fn validate_upstream_expectations(
    url: &str,
    expected_bytes: Option<u64>,
    expected_sha256: Option<&str>,
    allow_loopback_http: bool,
) -> Result<(), CoreError> {
    ensure_allowed_url(url, allow_loopback_http)?;
    if let Some(bytes) = expected_bytes
        && (bytes == 0 || bytes > ASSET_BYTES_MAX)
    {
        return Err(CoreError::DownloadFailed {
            url: url.to_owned(),
            message: format!("expected byte count ({bytes}) must be in 1..={ASSET_BYTES_MAX}"),
        });
    }
    if let Some(sha) = expected_sha256
        && !is_valid_sha256_hex(sha)
    {
        return Err(CoreError::DownloadFailed {
            url: url.to_owned(),
            message: String::from("expected SHA-256 digest is not 64 lowercase hex characters"),
        });
    }
    Ok(())
}

fn verify_upstream_part(
    part_path: &Path,
    expected_bytes: Option<u64>,
    expected_sha256: Option<&str>,
) -> Result<(String, u64), CoreError> {
    let (actual_sha, actual_bytes) = sha256_file_streaming(part_path)?;
    if actual_bytes == 0 {
        return Err(CoreError::ByteCountMismatch {
            expected: expected_bytes.unwrap_or(1),
            actual: 0,
        });
    }
    if let Some(expected) = expected_bytes
        && actual_bytes != expected
    {
        return Err(CoreError::ByteCountMismatch {
            expected,
            actual: actual_bytes,
        });
    }
    if let Some(expected) = expected_sha256
        && actual_sha != expected
    {
        return Err(CoreError::ChecksumMismatch {
            expected: expected.to_owned(),
            actual: actual_sha,
        });
    }
    Ok((actual_sha, actual_bytes))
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

/// Interrupt each one-byte read, including the final EOF probe.
#[cfg(test)]
pub(crate) struct InterruptedReader<'a> {
    data: &'a [u8],
    interruptions: usize,
    pub(crate) calls: usize,
}

#[cfg(test)]
impl<'a> InterruptedReader<'a> {
    pub(crate) fn new(data: &'a [u8], interruptions: usize) -> Self {
        Self {
            data,
            interruptions,
            calls: 0,
        }
    }
}

#[cfg(test)]
impl Read for InterruptedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if !self.calls.is_multiple_of(self.interruptions + 1) {
            return Err(ErrorKind::Interrupted.into());
        }
        let len = buf.len().min(1);
        self.data.read(buf.get_mut(..len).unwrap_or(&mut []))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Cursor};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::manifest::load_cached_manifest;
    use crate::paths::EnvSnapshot;
    use tempfile::TempDir;

    #[derive(Default)]
    struct ShortWriter {
        bytes: Vec<u8>,
        interruptions: usize,
    }

    impl Write for ShortWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.bytes.len() == 1 && self.interruptions > 0 {
                self.interruptions -= 1;
                return Err(ErrorKind::Interrupted.into());
            }
            self.bytes.write(buf.first_chunk::<1>().unwrap())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn interrupted_writes_retry_only_remaining_bytes_and_stop_at_limit() {
        let mut writer = ShortWriter {
            interruptions: EINTR_RETRIES_MAX,
            ..Default::default()
        };
        write_all_bounded(&mut writer, b"abc").unwrap();
        assert_eq!(writer.bytes, b"abc");
        let mut writer = ShortWriter {
            interruptions: EINTR_RETRIES_MAX + 1,
            ..Default::default()
        };
        let err = write_all_bounded(&mut writer, b"abc").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Interrupted);
        assert_eq!(writer.interruptions, 0);
        assert_eq!(writer.bytes, b"a");
        let mut full: &mut [u8] = &mut [];
        let err = write_all_bounded(&mut full, b"a").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WriteZero);
    }

    #[test]
    fn interrupted_retry_does_not_mask_other_errors() {
        let mut calls = 0;
        let result: io::Result<usize> = retry_interrupted(|| {
            calls += 1;
            Err(ErrorKind::TimedOut.into())
        });
        assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
        assert_eq!(calls, 1);
    }

    #[test]
    fn interrupted_part_reads_resume_after_each_short_read() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("asset.part");
        fs::write(&path, b"ab").unwrap();
        let reader = InterruptedReader::new(b"cd", EINTR_RETRIES_MAX);
        assert!(stream_to_part(&path, reader, 2, 4, "test", &mut |_, _| {}).is_ok());
        assert_eq!(fs::read(path).unwrap(), b"abcd");
    }

    #[test]
    fn interrupted_part_reads_stop_at_limit_and_keep_partial_data() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("asset.part");
        let mut reader = InterruptedReader::new(b"cd", EINTR_RETRIES_MAX + 1);
        let result = stream_to_part(
            &path,
            b"ab".chain(&mut reader),
            0,
            4,
            "test",
            &mut |_, _| {},
        );
        assert!(matches!(
            result,
            Err(DownloadAttemptError::Retryable {
                reset_part: false,
                ..
            })
        ));
        assert_eq!(reader.calls, EINTR_RETRIES_MAX + 1);
        assert_eq!(fs::read(path).unwrap(), b"ab");
    }

    #[test]
    fn interrupted_metadata_reads_respect_both_limits() {
        let reader = InterruptedReader::new(b"ab", EINTR_RETRIES_MAX);
        assert_eq!(read_body_bounded("test", reader, 2).unwrap(), b"ab");
        let reader = InterruptedReader::new(b"abc", 1);
        assert!(read_body_bounded("test", reader, 2).is_err());
        let mut reader = InterruptedReader::new(b"ab", EINTR_RETRIES_MAX + 1);
        assert!(read_body_bounded("test", &mut reader, 2).is_err());
        assert_eq!(reader.calls, EINTR_RETRIES_MAX + 1);
    }

    fn test_client() -> DownloadClient {
        DownloadClient::new(DownloadConfig {
            allow_loopback_http: true,
            retries_max: 3,
            retry_backoff_ms: 1,
            connect_timeout_secs: 5,
            recv_timeout_secs: 5,
        })
    }

    fn sha256_bytes(bytes: &[u8]) -> String {
        encode_lower_hex(&Sha256::digest(bytes))
    }

    type ResponseHandler = Box<dyn Fn(&str, Option<u64>) -> Vec<u8> + Send + Sync>;

    fn read_request_range_header(reader: &mut BufReader<std::net::TcpStream>) -> Option<u64> {
        let mut range_start = None;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
            if let Some(rest) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                let start_str = rest.split('-').next().unwrap_or("");
                range_start = start_str.trim().parse::<u64>().ok();
            }
        }
        range_start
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

    fn accept_with_deadline(
        listener: &TcpListener,
        deadline: Instant,
    ) -> Option<std::net::TcpStream> {
        loop {
            match listener.accept() {
                Ok((stream, _)) => return Some(stream),
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return None,
            }
        }
    }

    fn spawn_scripted_http(
        responses: Vec<ResponseHandler>,
    ) -> (String, Arc<AtomicUsize>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&counter);

        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            for handler in responses {
                let Some(mut stream) = accept_with_deadline(&listener, deadline) else {
                    return;
                };
                drop(stream.set_nonblocking(false));
                drop(stream.set_read_timeout(Some(Duration::from_secs(5))));
                drop(stream.set_write_timeout(Some(Duration::from_secs(5))));
                counter_clone.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_owned();

                let range_start = read_request_range_header(&mut reader);
                let raw_response = handler(&path, range_start);
                if let Err(_err) = stream
                    .write_all(&raw_response)
                    .and_then(|()| stream.flush())
                {}
            }
        });

        (format!("http://{addr}"), counter, handle)
    }

    #[test]
    fn resumes_partial_download_via_http_range_and_verifies_sha256() {
        let payload: Vec<u8> = (0..12_000u32).map(|i| (i % 251) as u8).collect();
        let split_at = 5_000usize;
        let full_hash = sha256_bytes(&payload);
        let p1 = payload.clone();
        let p2 = payload.clone();

        // Request 1 declares full Content-Length but drops the socket after 5000 bytes.
        // Request 2 receives Range: bytes=5000- and returns 206 Partial Content.
        let (base_url, hits, handle) = spawn_scripted_http(vec![
            Box::new(move |_path, range| {
                assert_eq!(range, None);
                let mut resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    p1.len()
                )
                .into_bytes();
                resp.extend_from_slice(&p1[..split_at]);
                resp
            }),
            Box::new(move |_path, range| {
                assert_eq!(range, Some(split_at as u64));
                let tail = &p2[split_at..];
                let mut resp = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {split_at}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    p2.len() - 1,
                    p2.len(),
                    tail.len()
                )
                .into_bytes();
                resp.extend_from_slice(tail);
                resp
            }),
        ]);

        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let asset = AssetSpec {
            url: format!("{base_url}/xtool.AppImage"),
            sha256: full_hash,
            bytes: payload.len() as u64,
            zsync: None,
            sig: None,
        };

        let part = test_client()
            .download_asset_resumable(&paths, ComponentId::Xtool, "1.22.2", &asset)
            .unwrap();
        handle.join().unwrap();

        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(fs::read(&part).unwrap(), payload);
    }

    #[test]
    fn fails_immediately_on_404_without_retrying() {
        let (base_url, hits, handle) = spawn_scripted_http(vec![Box::new(|_path, _range| {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        })]);

        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let asset = AssetSpec {
            url: format!("{base_url}/missing.tar.gz"),
            sha256: "a".repeat(64),
            bytes: 128,
            zsync: None,
            sig: None,
        };

        let err = test_client()
            .download_asset_resumable(&paths, ComponentId::Xtool, "1.0.0", &asset)
            .unwrap_err();
        handle.join().unwrap();

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(matches!(err, CoreError::DownloadFailed { .. }));
    }

    #[test]
    fn rejects_checksum_mismatch_and_oversized_stream() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();

        let (bad_hash_url, _hits, h1) = spawn_scripted_http(vec![
            Box::new(|_, _| {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbad!".to_vec()
            }),
            Box::new(|_, _| {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbad!".to_vec()
            }),
        ]);
        let client = DownloadClient::new(DownloadConfig {
            allow_loopback_http: true,
            retries_max: 2,
            retry_backoff_ms: 1,
            ..DownloadConfig::default()
        });
        let wrong_asset = AssetSpec {
            url: format!("{bad_hash_url}/corrupt.bin"),
            sha256: sha256_bytes(b"good"),
            bytes: 4,
            zsync: None,
            sig: None,
        };
        let err = client
            .download_asset_resumable(&paths, ComponentId::Xtool, "1.0.0", &wrong_asset)
            .unwrap_err();
        h1.join().unwrap();
        assert!(matches!(err, CoreError::ChecksumMismatch { .. }));
        assert!(!paths.downloads_dir().join("xtool-1.0.0.part").exists());

        let (big_url, _hits2, h2) = spawn_scripted_http(vec![Box::new(|_, _| {
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789".to_vec()
        })]);
        let small_asset = AssetSpec {
            url: format!("{big_url}/oversized.bin"),
            sha256: sha256_bytes(b"0123"),
            bytes: 4,
            zsync: None,
            sig: None,
        };
        let err2 = client
            .download_asset_resumable(&paths, ComponentId::Xtool, "1.0.1", &small_asset)
            .unwrap_err();
        h2.join().unwrap();
        assert!(matches!(err2, CoreError::ByteCountMismatch { .. }));
    }

    fn build_signed_manifest_pair(
        kp: &minisign::KeyPair,
        channel: Channel,
        version: &str,
    ) -> (Vec<u8>, Vec<u8>) {
        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "channel": channel,
            "published_at": "2026-12-03T00:00:00Z",
            "xtoolbox": {
                "version": version,
                "min_version_to_apply": "0.1.0-dev",
                "assets": {}
            },
            "components": {},
            "compat": []
        }))
        .unwrap();
        let sig = minisign::sign(
            Some(&kp.pk),
            &kp.sk,
            Cursor::new(&manifest_bytes),
            Some("loopback-test"),
            None,
        )
        .unwrap()
        .to_string()
        .into_bytes();
        (manifest_bytes, sig)
    }

    fn http_ok_with_generation(body: &[u8], generation_id: Option<&str>) -> Vec<u8> {
        let gen_line =
            generation_id.map_or_default(|id| format!("X-Manifest-Generation: {id}\r\n"));
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{gen_line}Connection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    fn serve_manifest(
        kp: &minisign::KeyPair,
        channel: Channel,
    ) -> (String, thread::JoinHandle<()>) {
        let (m_body, s_body) = build_signed_manifest_pair(kp, channel, "1.0.0");
        let (base_url, _hits, handle) = spawn_scripted_http(vec![
            Box::new(move |path, _| {
                assert_eq!(path, "/manifest.json");
                http_ok_with_generation(&m_body, None)
            }),
            Box::new(move |path, _| {
                assert_eq!(path, "/manifest.json.minisig");
                http_ok_with_generation(&s_body, None)
            }),
        ]);

        (format!("{base_url}/manifest.json"), handle)
    }

    #[test]
    fn manifest_fetch_pins_signature_to_generation_and_recovers_on_mismatch() {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let gen_a = "a".repeat(64);
        let gen_b = "b".repeat(64);
        let (m1, s1) = build_signed_manifest_pair(&kp, Channel::Stable, "1.0.0");
        let (m2, s2) = build_signed_manifest_pair(&kp, Channel::Stable, "2.0.0");

        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let client = test_client().with_manifest_channel(Channel::Stable);

        let (first_manifest, first_sig) = (m1.clone(), s1);
        let (pin_manifest_gen, pin_sig_gen) = (gen_a.clone(), gen_a.clone());
        let expected_pinned = format!("/manifest.json.minisig?generation={gen_a}");
        let (base_ok, _hits_ok, h_ok) = spawn_scripted_http(vec![
            Box::new(move |path, _| {
                assert_eq!(path, "/manifest.json");
                http_ok_with_generation(&first_manifest, Some(&pin_manifest_gen))
            }),
            Box::new(move |path, _| {
                assert_eq!(path, expected_pinned);
                http_ok_with_generation(&first_sig, Some(&pin_sig_gen))
            }),
        ]);
        let pinned = client
            .fetch_and_verify_manifest(&paths, &format!("{base_ok}/manifest.json"), &pubkey)
            .unwrap();
        h_ok.join().unwrap();
        assert_eq!(pinned.xtoolbox.version, "1.0.0");

        let expected_stale_sig = format!("/manifest.json.minisig?generation={gen_a}");
        let (stale_manifest_gen, next_sig_stale, retry_manifest_gen, retry_sig_gen) =
            (gen_a, gen_b.clone(), gen_b.clone(), gen_b);
        let (retry_manifest_body, stale_flip_sig, final_flip_sig) = (m2, s2.clone(), s2);
        let (base_flip, hits_flip, h_flip) = spawn_scripted_http(vec![
            Box::new(move |path, _| {
                assert_eq!(path, "/manifest.json");
                http_ok_with_generation(&m1, Some(&stale_manifest_gen))
            }),
            Box::new(move |path, _| {
                assert_eq!(path, expected_stale_sig);
                http_ok_with_generation(&stale_flip_sig, Some(&next_sig_stale))
            }),
            Box::new(move |path, _| {
                assert_eq!(path, "/manifest.json");
                http_ok_with_generation(&retry_manifest_body, Some(&retry_manifest_gen))
            }),
            Box::new(move |path, _| {
                assert_eq!(
                    path,
                    format!("/manifest.json.minisig?generation={retry_sig_gen}")
                );
                http_ok_with_generation(&final_flip_sig, Some(&retry_sig_gen))
            }),
        ]);
        let recovered = client
            .fetch_and_verify_manifest(&paths, &format!("{base_flip}/manifest.json"), &pubkey)
            .unwrap();
        h_flip.join().unwrap();
        assert_eq!(hits_flip.load(Ordering::SeqCst), 4);
        assert_eq!(recovered.xtoolbox.version, "2.0.0");
    }

    #[test]
    fn manifest_fetch_rejects_persistent_generation_mismatch_without_overwriting_cache() {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let gen_first = "a".repeat(64);
        let gen_second = "b".repeat(64);
        let (manifest_old, sig_old) = build_signed_manifest_pair(&kp, Channel::Stable, "1.0.0");
        let (manifest_new, sig_new) = build_signed_manifest_pair(&kp, Channel::Stable, "2.0.0");

        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        cache_manifest_pair(&paths, &manifest_old, &sig_old).unwrap();

        let (manifest_one, manifest_two) = (manifest_new.clone(), manifest_new);
        let (sig_one, sig_two) = (sig_new.clone(), sig_new);
        let (manifest_gen_one, manifest_gen_two) = (gen_first.clone(), gen_first);
        let (sig_gen_one, sig_gen_two) = (gen_second.clone(), gen_second);
        let (base_url, hits, handle) = spawn_scripted_http(vec![
            Box::new(move |_, _| http_ok_with_generation(&manifest_one, Some(&manifest_gen_one))),
            Box::new(move |_, _| http_ok_with_generation(&sig_one, Some(&sig_gen_one))),
            Box::new(move |_, _| http_ok_with_generation(&manifest_two, Some(&manifest_gen_two))),
            Box::new(move |_, _| http_ok_with_generation(&sig_two, Some(&sig_gen_two))),
        ]);

        let err = test_client()
            .with_manifest_channel(Channel::Stable)
            .fetch_and_verify_manifest(&paths, &format!("{base_url}/manifest.json"), &pubkey)
            .unwrap_err();
        handle.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 4);
        assert!(matches!(
            err,
            CoreError::ManifestSignatureInvalid { ref message }
                if message.contains("did not match signature generation")
        ));
        let cached = load_cached_manifest(&paths, &pubkey, true)
            .unwrap()
            .unwrap();
        assert_eq!(cached.xtoolbox.version, "1.0.0");
    }

    #[test]
    fn manifest_fetch_preserves_explicit_pinned_generation_query_on_signature_url() {
        let gen_pin = "c".repeat(64);
        assert_eq!(
            manifest_signature_url(
                &format!(
                    "https://xtoolbox.dev/manifests/stable/manifest.json?generation={gen_pin}#frag"
                ),
                Some(&"d".repeat(64)),
            ),
            format!(
                "https://xtoolbox.dev/manifests/stable/manifest.json.minisig?generation={gen_pin}"
            )
        );
        assert_eq!(
            manifest_signature_url(
                "https://xtoolbox.dev/manifests/stable/manifest.json?foo=1",
                Some(&gen_pin),
            ),
            format!(
                "https://xtoolbox.dev/manifests/stable/manifest.json.minisig?foo=1&generation={gen_pin}"
            )
        );

        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let (manifest_body, sig_body) = build_signed_manifest_pair(&kp, Channel::Stable, "1.0.0");
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();

        let req_manifest = format!("/manifest.json?generation={gen_pin}");
        let req_sig = format!("/manifest.json.minisig?generation={gen_pin}");
        let (hdr_manifest, hdr_sig) = (gen_pin.clone(), gen_pin.clone());
        let (base_url, hits, handle) = spawn_scripted_http(vec![
            Box::new(move |path, _| {
                assert_eq!(path, req_manifest);
                http_ok_with_generation(&manifest_body, Some(&hdr_manifest))
            }),
            Box::new(move |path, _| {
                assert_eq!(path, req_sig);
                http_ok_with_generation(&sig_body, Some(&hdr_sig))
            }),
        ]);
        let verified = test_client()
            .with_manifest_channel(Channel::Stable)
            .fetch_and_verify_manifest(
                &paths,
                &format!("{base_url}/manifest.json?generation={gen_pin}"),
                &pubkey,
            )
            .unwrap();
        handle.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(verified.xtoolbox.version, "1.0.0");
    }

    #[test]
    fn manifest_fetch_rejects_explicit_pin_when_server_returns_other_generation() {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let gen_requested = "a".repeat(64);
        let gen_returned = "b".repeat(64);
        let (manifest_old, sig_old) = build_signed_manifest_pair(&kp, Channel::Stable, "1.0.0");
        let (manifest_other, sig_other) = build_signed_manifest_pair(&kp, Channel::Stable, "2.0.0");

        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        cache_manifest_pair(&paths, &manifest_old, &sig_old).unwrap();

        let (m_wrong, s_wrong) = (manifest_other.clone(), sig_other.clone());
        let (hdr_manifest, hdr_sig) = (gen_returned.clone(), gen_returned);
        let (base_wrong, hits_wrong, h_wrong) = spawn_scripted_http(vec![
            Box::new(move |_, _| http_ok_with_generation(&m_wrong, Some(&hdr_manifest))),
            Box::new(move |_, _| http_ok_with_generation(&s_wrong, Some(&hdr_sig))),
        ]);
        let err = test_client()
            .with_manifest_channel(Channel::Stable)
            .fetch_and_verify_manifest(
                &paths,
                &format!("{base_wrong}/manifest.json?generation={gen_requested}"),
                &pubkey,
            )
            .unwrap_err();
        h_wrong.join().unwrap();
        assert_eq!(hits_wrong.load(Ordering::SeqCst), 2);
        assert!(matches!(err, CoreError::ManifestSignatureInvalid { .. }));
        assert_eq!(
            load_cached_manifest(&paths, &pubkey, true)
                .unwrap()
                .unwrap()
                .xtoolbox
                .version,
            "1.0.0"
        );

        let (base_missing, hits_missing, h_missing) = spawn_scripted_http(vec![
            Box::new(move |_, _| http_ok_with_generation(&manifest_other, None)),
            Box::new(move |_, _| http_ok_with_generation(&sig_other, None)),
        ]);
        let missing_err = test_client()
            .with_manifest_channel(Channel::Stable)
            .fetch_and_verify_manifest(
                &paths,
                &format!("{base_missing}/manifest.json?generation={gen_requested}"),
                &pubkey,
            )
            .unwrap_err();
        h_missing.join().unwrap();
        assert_eq!(hits_missing.load(Ordering::SeqCst), 2);
        assert!(matches!(
            missing_err,
            CoreError::ManifestSignatureInvalid { .. }
        ));
        assert_eq!(
            load_cached_manifest(&paths, &pubkey, true)
                .unwrap()
                .unwrap()
                .xtoolbox
                .version,
            "1.0.0"
        );
    }

    #[test]
    fn manifest_generation_query_parsing_matches_url_search_params() {
        let gen_pin = "a".repeat(64);
        assert_eq!(
            manifest_signature_url(
                &format!(
                    "https://xtoolbox.dev/manifests/stable/manifest.json?%67eneration={gen_pin}"
                ),
                Some(&"b".repeat(64)),
            ),
            format!(
                "https://xtoolbox.dev/manifests/stable/manifest.json.minisig?%67eneration={gen_pin}"
            )
        );
        assert_eq!(
            manifest_signature_url(
                "https://xtoolbox.dev/manifests/stable/manifest.json?generation",
                Some(&gen_pin),
            ),
            "https://xtoolbox.dev/manifests/stable/manifest.json.minisig?generation"
        );
        let pct_value = "%61".repeat(64);
        assert_eq!(
            parse_explicit_manifest_generation(&format!(
                "https://xtoolbox.dev/manifests/stable/manifest.json?%67eneration={pct_value}#frag"
            ))
            .unwrap()
            .as_deref(),
            Some(gen_pin.as_str())
        );
        for bad_query in [
            format!("?generation={gen_pin}&%67eneration={}", "b".repeat(64)),
            String::from("?generation"),
            String::from("?generation=not-hex"),
        ] {
            assert!(matches!(
                parse_explicit_manifest_generation(&format!(
                    "https://xtoolbox.dev/manifests/stable/manifest.json{bad_query}"
                )),
                Err(CoreError::DownloadFailed { .. })
            ));
        }
    }

    #[test]
    fn manifest_fetch_accepts_percent_encoded_pin_and_rejects_duplicate_before_http() {
        let gen_pin = "a".repeat(64);
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let (manifest_body, sig_body) = build_signed_manifest_pair(&kp, Channel::Stable, "1.0.0");
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let expected_sig_path = format!("/manifest.json.minisig?%67eneration={gen_pin}");
        let (hdr_manifest, hdr_sig) = (gen_pin.clone(), gen_pin.clone());
        let (base_url, hits, handle) = spawn_scripted_http(vec![
            Box::new(move |_, _| http_ok_with_generation(&manifest_body, Some(&hdr_manifest))),
            Box::new(move |path, _| {
                assert_eq!(path, expected_sig_path);
                http_ok_with_generation(&sig_body, Some(&hdr_sig))
            }),
        ]);
        let verified = test_client()
            .with_manifest_channel(Channel::Stable)
            .fetch_and_verify_manifest(
                &paths,
                &format!("{base_url}/manifest.json?%67eneration={gen_pin}"),
                &pubkey,
            )
            .unwrap();
        handle.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(verified.xtoolbox.version, "1.0.0");

        let unused_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let unused_addr = unused_listener.local_addr().unwrap();
        unused_listener.set_nonblocking(true).unwrap();
        assert!(matches!(
            test_client()
                .with_manifest_channel(Channel::Stable)
                .fetch_and_verify_manifest(
                    &paths,
                    &format!("http://{unused_addr}/manifest.json?generation={gen_pin}&%67eneration={gen_pin}"),
                    &pubkey,
                ),
            Err(CoreError::DownloadFailed { .. })
        ));
        assert!(matches!(
            unused_listener.accept(),
            Err(err) if err.kind() == ErrorKind::WouldBlock
        ));
    }

    #[test]
    fn manifest_fetch_rejects_unpinned_one_sided_generation_header() {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let gen_only_manifest = "a".repeat(64);
        let (manifest_old, sig_old) = build_signed_manifest_pair(&kp, Channel::Stable, "1.0.0");
        let (manifest_new, sig_new) = build_signed_manifest_pair(&kp, Channel::Stable, "2.0.0");

        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        cache_manifest_pair(&paths, &manifest_old, &sig_old).unwrap();

        let (m1, m2) = (manifest_new.clone(), manifest_new);
        let (s1, s2) = (sig_new.clone(), sig_new);
        let (g1, g2) = (gen_only_manifest.clone(), gen_only_manifest);
        let (base_url, hits, handle) = spawn_scripted_http(vec![
            Box::new(move |_, _| http_ok_with_generation(&m1, Some(&g1))),
            Box::new(move |_, _| http_ok_with_generation(&s1, None)),
            Box::new(move |_, _| http_ok_with_generation(&m2, Some(&g2))),
            Box::new(move |_, _| http_ok_with_generation(&s2, None)),
        ]);

        let err = test_client()
            .with_manifest_channel(Channel::Stable)
            .fetch_and_verify_manifest(&paths, &format!("{base_url}/manifest.json"), &pubkey)
            .unwrap_err();
        handle.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 4);
        assert!(matches!(
            err,
            CoreError::ManifestSignatureInvalid { ref message }
                if message.contains("did not match signature generation")
        ));
        assert_eq!(
            load_cached_manifest(&paths, &pubkey, true)
                .unwrap()
                .unwrap()
                .xtoolbox
                .version,
            "1.0.0"
        );
    }

    #[test]
    fn fetches_verifies_and_caches_signed_manifest_over_loopback() {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let stable = test_client().with_manifest_channel(Channel::Stable);
        let nightly = test_client().with_manifest_channel(Channel::Nightly);
        let (url, handle) = serve_manifest(&kp, Channel::Stable);
        let fetched = stable
            .fetch_and_verify_manifest(&paths, &url, &pubkey)
            .unwrap();
        handle.join().unwrap();
        assert_eq!(fetched.xtoolbox.version, "1.0.0");
        assert!(matches!(
            nightly.cached_manifest(&paths, &pubkey),
            Err(CoreError::ManifestInvalid { .. })
        ));

        let (url, handle) = serve_manifest(&kp, Channel::Nightly);
        assert!(matches!(
            stable.fetch_and_verify_manifest(&paths, &url, &pubkey),
            Err(CoreError::ManifestInvalid { .. })
        ));
        handle.join().unwrap();
        assert_eq!(
            load_cached_manifest(&paths, &pubkey, true).unwrap(),
            Some(fetched)
        );

        let (url, handle) = serve_manifest(&kp, Channel::Nightly);
        let updated = nightly
            .fetch_and_verify_manifest(&paths, &url, &pubkey)
            .unwrap();
        handle.join().unwrap();
        assert_eq!(
            nightly.cached_manifest(&paths, &pubkey).unwrap(),
            Some(updated)
        );
    }

    #[test]
    fn failed_signature_publication_keeps_previous_manifest() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        fs::create_dir_all(paths.manifest_sig_cache_path()).unwrap();
        fs::write(paths.manifest_cache_path(), b"original").unwrap();
        assert!(cache_manifest_pair(&paths, b"new", b"signature").is_err());
        assert_eq!(fs::read(paths.manifest_cache_path()).unwrap(), b"original");
    }

    #[test]
    fn interrupted_legacy_migration_and_concurrent_writers_keep_pairs_together() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let collision = paths
            .downloads_dir()
            .join(format!(".manifest-{}", std::process::id()));
        fs::create_dir_all(&collision).unwrap();
        fs::write(collision.join("not ours"), b"").unwrap();
        fs::write(paths.manifest_cache_path(), b"legacy").unwrap();
        fs::write(paths.manifest_sig_cache_path(), b"old signature").unwrap();
        assert!(cache_manifest_pair(&paths, b"new", b"new signature").is_err());
        assert_eq!(fs::read(paths.manifest_cache_path()).unwrap(), b"legacy");
        assert_eq!(
            fs::read(paths.manifest_sig_cache_path()).unwrap(),
            b"old signature"
        );
        // A stage of a killed process with this ID does not block the next update.
        fs::remove_file(collision.join("not ours")).unwrap();
        fs::write(collision.join("manifest.json"), b"partial").unwrap();
        cache_manifest_pair(&paths, b"newer", b"newer signature").unwrap();
        assert!(!collision.exists());
        assert_eq!(fs::read(paths.manifest_cache_path()).unwrap(), b"newer");

        let start = std::sync::Barrier::new(2);
        thread::scope(|scope| {
            let write = |id: u8| {
                start.wait();
                cache_manifest_pair(&paths, &[id], &[id, id]).unwrap();
            };
            scope.spawn(move || write(1));
            write(2);
        });
        let manifest = fs::read(paths.manifest_cache_path()).unwrap();
        assert!(manifest == [1] || manifest == [2]);
        assert_eq!(
            fs::read(paths.manifest_sig_cache_path()).unwrap(),
            manifest.repeat(2)
        );
    }

    fn write_slow_chunks(
        stream: &mut std::net::TcpStream,
        total_len: usize,
        chunks: &[&[u8]],
        pause: Duration,
    ) {
        let header =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n");
        if stream.write_all(header.as_bytes()).is_err() || stream.flush().is_err() {
            return;
        }
        for chunk in chunks {
            thread::sleep(pause);
            if stream.write_all(chunk).is_err() || stream.flush().is_err() {
                break;
            }
        }
    }

    #[test]
    fn streaming_download_allows_body_longer_than_recv_timeout_while_metadata_enforces_it() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            // Straddle the 90 ms metadata deadline between writes at 72 and 108 ms.
            // Each 36 ms gap is short enough for a streaming read to make progress.
            let slow_chunks = [&b"aaa"[..], b"bbb", b"ccc", b"ddd"];
            let stall_chunks = [&b"aaabbb"[..]];
            let cases: [(&[&[u8]], usize, u64); 3] = [
                (&slow_chunks, 12, 36),
                (&stall_chunks, 6, 120),
                (&slow_chunks, 12, 36),
            ];
            for (chunks, total_len, pause_ms) in cases {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                drain_http_headers(&mut reader);
                write_slow_chunks(
                    &mut stream,
                    total_len,
                    chunks,
                    Duration::from_millis(pause_ms),
                );
            }
        });

        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let config = DownloadConfig {
            allow_loopback_http: true,
            retries_max: 1,
            ..DownloadConfig::default()
        };
        let client = DownloadClient::with_recv_timeout(config, Duration::from_millis(90));
        let url = format!("http://{addr}/slow.bin");
        let slow_asset = AssetSpec {
            url: url.clone(),
            sha256: sha256_bytes(b"aaabbbcccddd"),
            bytes: 12,
            zsync: None,
            sig: None,
        };
        let part = client
            .download_asset_resumable(&paths, ComponentId::Xtool, "1.24.0", &slow_asset)
            .unwrap();
        assert_eq!(fs::read(&part).unwrap(), b"aaabbbcccddd");

        let stall_asset = AssetSpec {
            url: url.clone(),
            sha256: sha256_bytes(b"aaabbb"),
            bytes: 6,
            zsync: None,
            sig: None,
        };
        let stall_err = client
            .download_asset_resumable(&paths, ComponentId::Xtool, "1.24.1", &stall_asset)
            .unwrap_err();
        assert!(matches!(stall_err, CoreError::DownloadFailed { .. }));

        let meta_err = client.fetch_bytes_bounded(&url, 1024).unwrap_err();
        assert!(matches!(meta_err, CoreError::DownloadFailed { .. }));
        handle.join().unwrap();
    }

    #[test]
    fn upstream_download_supports_verified_fast_path_and_digest_free_fallback() {
        let payload = b"upstream-xtool-appimage-bytes";
        let payload_sha = sha256_bytes(payload);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                drain_http_headers(&mut reader);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                if let Err(_err) = stream
                    .write_all(hdr.as_bytes())
                    .and_then(|()| stream.write_all(payload))
                    .and_then(|()| stream.flush())
                {}
            }
        });

        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let client = DownloadClient::new(DownloadConfig {
            allow_loopback_http: true,
            retries_max: 1,
            retry_backoff_ms: 1,
            ..DownloadConfig::default()
        });
        let url = format!("http://{addr}/xtool.AppImage");

        let (fast_path, fast_sha, fast_len) = client
            .download_upstream_asset(
                &paths,
                ComponentId::Xtool,
                "1.26.0",
                &url,
                Some(payload.len() as u64),
                Some(&payload_sha),
            )
            .unwrap();
        assert_eq!(fast_sha, payload_sha);
        assert_eq!(fast_len, payload.len() as u64);
        assert_eq!(fs::read(fast_path).unwrap(), payload);

        let (fallback_path, fallback_sha, fallback_len) = client
            .download_upstream_asset(&paths, ComponentId::Xtool, "1.26.1", &url, None, None)
            .unwrap();
        assert_eq!(fallback_sha, payload_sha);
        assert_eq!(fallback_len, payload.len() as u64);
        assert_eq!(fs::read(fallback_path).unwrap(), payload);

        let bad_len = client
            .download_upstream_asset(&paths, ComponentId::Xtool, "1.26.2", &url, Some(9), None)
            .unwrap_err();
        assert!(matches!(bad_len, CoreError::ByteCountMismatch { .. }));

        let bad_sha = client
            .download_upstream_asset(
                &paths,
                ComponentId::Xtool,
                "1.26.3",
                &url,
                None,
                Some(&"0".repeat(64)),
            )
            .unwrap_err();
        assert!(matches!(bad_sha, CoreError::ChecksumMismatch { .. }));

        handle.join().unwrap();
    }
}
