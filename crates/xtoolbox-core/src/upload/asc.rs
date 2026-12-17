//! App Store Connect Build Uploads API client (`v1`, `iris`, and `asp`).
//!
//! Executes the Build Uploads workflow (`GET /apps`, optional existing container
//! and file reservation reuse, `POST /buildUploads`, `POST /buildUploadFiles`,
//! chunked presigned `PUT`s with throttled progress, `PATCH /buildUploadFiles/{id}`,
//! and optional `GET /buildUploads/{id}` polling) with strict secret redaction,
//! transparent gzip response decompression, and separate `ureq::Agent` configurations
//! for JSON API calls vs raw-byte presigned PUTs.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use ureq::SendBody;
use ureq::config::AutoHeaderValue;

use super::auth::{ApiMode, AuthError, AuthMode, RedactedAuthSummary, SecretString};
use super::ipa::{
    AssetDescriptionMetadata, FileChecksums, FileIdentity, IpaMetadata, STREAM_BUFFER_BYTES,
    capture_metadata_identity, metadata_matches_identity,
};
use super::itms::read_and_decode_http_body;
use crate::downloader::{format_bytes_human, format_elapsed_human, format_mib_per_sec};

/// Default parallel worker count for presigned chunk `PUT` uploads.
pub const DEFAULT_CONCURRENCY: usize = 4;

/// Hard upper bound on parallel presigned chunk `PUT` workers.
pub const MAX_CONCURRENCY: usize = 8;

/// Maximum attempts per presigned chunk `PUT` on transient 5xx/timeout errors.
pub const CHUNK_RETRIES_MAX: u32 = 3;

/// Maximum attempts for idempotent JSON API calls (`GET` / `PATCH`) on transient errors.
pub const API_RETRIES_MAX: u32 = 3;

/// Maximum `uploadOperations` entries accepted for one `.ipa` file.
pub const UPLOAD_OPERATIONS_MAX: usize = 10_000;

/// Maximum JSON API response payload accepted (4 MiB).
pub const API_RESPONSE_BYTES_MAX: u64 = 4_194_304;

/// Default TCP/TLS connect timeout in seconds.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 15;

/// Default API response receive timeout in seconds.
pub const DEFAULT_RECV_TIMEOUT_SECS: u64 = 60;

/// Default presigned chunk upload body send timeout in seconds.
pub const DEFAULT_CHUNK_SEND_TIMEOUT_SECS: u64 = 300;

/// Default base backoff in milliseconds between retries.
pub const DEFAULT_RETRY_BACKOFF_MS: u64 = 500;

/// Default maximum poll iterations when `--wait` is enabled.
pub const DEFAULT_POLL_MAX: u32 = 60;

/// Hard upper bound on `--poll-max` iterations.
pub const MAX_POLL_ITERATIONS: u32 = 1_000;

/// Default interval in seconds between `GET /buildUploads/{id}` polls.
pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 5;

/// Hard upper bound on `--poll-interval-secs`.
pub const MAX_POLL_INTERVAL_SECS: u64 = 300;

const PROGRESS_THROTTLE_MS: u64 = 250;
const PROGRESS_POLL_MS: u64 = 100;

/// Checksum algorithm submitted in `sourceFileChecksums`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ChecksumAlgorithm {
    /// SHA-256 (`SHA_256`).
    #[serde(rename = "SHA_256")]
    Sha256,
    /// MD5 (`MD5`).
    #[serde(rename = "MD5")]
    Md5,
}

impl ChecksumAlgorithm {
    /// Parses CLI algorithm values (`sha256`, `sha_256`, `md5`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sha256" | "sha_256" => Some(Self::Sha256),
            "md5" => Some(Self::Md5),
            _ => None,
        }
    }

    /// Returns the App Store Connect API checksum algorithm enum string.
    #[must_use]
    pub const fn as_api_str(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA_256",
            Self::Md5 => "MD5",
        }
    }

    /// Selects the corresponding precomputed hex digest from [`FileChecksums`].
    #[must_use]
    pub fn select_hash(self, checksums: &FileChecksums) -> &str {
        match self {
            Self::Sha256 => &checksums.sha256_hex,
            Self::Md5 => &checksums.md5_hex,
        }
    }
}

/// Controls whether the uploader performs live network requests or an offline dry run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionMode {
    /// Execute live HTTP requests against the configured endpoint.
    Live,
    /// Validate `.ipa` + auth, compute hashes, and emit planned requests without network I/O.
    DryRun,
}

/// Controls post-commit `GET /buildUploads/{id}` status polling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollMode {
    /// Exit immediately after committing `buildUploadFiles`.
    Disabled,
    /// Poll `GET /buildUploads/{id}` up to `max_attempts` every `interval_secs`.
    Enabled {
        /// Maximum poll requests to send.
        max_attempts: u32,
        /// Delay between non-terminal poll attempts.
        interval_secs: u64,
    },
}

/// Configuration for [`AscClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AscClientConfig {
    /// Base URL (`https://api.appstoreconnect.apple.com/v1`, `.../iris/v1`, or loopback `http://`).
    pub base_url: String,
    /// Presigned chunk `PUT` concurrency (`1..=MAX_CONCURRENCY`).
    pub concurrency: usize,
    /// Maximum attempts per presigned chunk `PUT`.
    pub chunk_retries_max: u32,
    /// Linear retry backoff multiplier in milliseconds.
    pub retry_backoff_ms: u64,
    /// Connect timeout in seconds.
    pub connect_timeout_secs: u64,
    /// Response receive timeout in seconds.
    pub recv_timeout_secs: u64,
    /// Chunk body send timeout in seconds.
    pub chunk_send_timeout_secs: u64,
}

impl Default for AscClientConfig {
    fn default() -> Self {
        Self {
            base_url: String::from(ApiMode::V1.default_base_url()),
            concurrency: DEFAULT_CONCURRENCY,
            chunk_retries_max: CHUNK_RETRIES_MAX,
            retry_backoff_ms: DEFAULT_RETRY_BACKOFF_MS,
            connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
            recv_timeout_secs: DEFAULT_RECV_TIMEOUT_SECS,
            chunk_send_timeout_secs: DEFAULT_CHUNK_SEND_TIMEOUT_SECS,
        }
    }
}

/// Optional `--asset-description` plist upload descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetDescriptionUpload {
    /// Local path to the validated plist file (any filename accepted).
    pub path: PathBuf,
    /// Extracted plist metadata and streaming checksums.
    pub metadata: AssetDescriptionMetadata,
}

/// Per-invocation options for [`AscClient::upload_ipa`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadOptions {
    /// Optional explicit App Store Connect app ID skipping `GET /apps?filter[bundleId]=...`.
    pub app_id_override: Option<String>,
    /// Checksum algorithm submitted in `sourceFileChecksums`.
    pub checksum_algo: ChecksumAlgorithm,
    /// Whether to poll `GET /buildUploads/{id}` after committing the file.
    pub poll: PollMode,
    /// Live network upload vs zero-network dry run.
    pub execution: ExecutionMode,
    /// Optional `--asset-description` plist uploaded as `ASSET_DESCRIPTION`.
    pub asset_description: Option<AssetDescriptionUpload>,
    /// Emit structured NDJSON events on `stderr` instead of human-readable lines.
    pub emit_json_events: bool,
    /// Format `\r` live status updates when writing human progress to a terminal.
    pub is_stderr_tty: bool,
}

impl Default for UploadOptions {
    fn default() -> Self {
        Self {
            app_id_override: None,
            checksum_algo: ChecksumAlgorithm::Sha256,
            poll: PollMode::Disabled,
            execution: ExecutionMode::Live,
            asset_description: None,
            emit_json_events: false,
            is_stderr_tty: false,
        }
    }
}

/// Diagnostic item returned inside `BuildUpload` status (`infos`, `warnings`, `errors`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDetail {
    /// Machine-readable Apple validation code, if provided.
    pub code: Option<String>,
    /// Human-readable diagnostic description, if provided.
    pub description: Option<String>,
}

/// Snapshot returned by polling `GET /buildUploads/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BuildUploadStatus {
    /// App Store Connect `buildUploads` resource ID.
    pub build_upload_id: String,
    /// Current state (e.g. `AWAITING_UPLOAD`, `PROCESSING`, `COMPLETE`, `FAILED`).
    pub state: String,
    /// Informational diagnostics reported by Apple.
    pub infos: Vec<StateDetail>,
    /// Non-fatal warnings reported by Apple.
    pub warnings: Vec<StateDetail>,
    /// Fatal validation errors reported by Apple.
    pub errors: Vec<StateDetail>,
    /// Number of poll requests executed.
    pub polls_executed: u32,
}

impl BuildUploadStatus {
    /// Returns true when processing failed or the server still needs the upload.
    #[must_use]
    pub fn failed(&self) -> bool {
        matches!(
            self.state.as_str(),
            "FAILED" | "INVALID" | "AWAITING_UPLOAD"
        )
    }
}

/// Redacted HTTP header displayed in [`PlannedRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedHeader {
    /// HTTP header name.
    pub name: String,
    /// Redacted or non-secret header value.
    pub value: String,
}

/// Redacted planned request emitted for `--dry-run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedRequest {
    /// Short workflow step name.
    pub step: &'static str,
    /// HTTP method.
    pub method: &'static str,
    /// Target endpoint URL (presigned chunk URLs remain symbolic).
    pub url: String,
    /// Redacted headers.
    pub headers: Vec<RedactedHeader>,
    /// JSON request body when applicable.
    pub body: Option<serde_json::Value>,
    /// Optional clarifying note.
    pub note: Option<String>,
}

/// Per-chunk upload receipt recorded in deterministic `uploadOperations` index order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChunkUploadReceipt {
    /// Zero-based `uploadOperations` index.
    pub chunk_index: usize,
    /// Byte offset within the uploaded file.
    pub offset: u64,
    /// Exact byte length of this chunk.
    pub length: u64,
    /// Sanitized `ETag` response header returned by the presigned `PUT`, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

/// Machine-readable upload summary (strictly free of credentials and presigned URLs).
#[derive(Debug, Clone, Serialize)]
pub struct UploadReport {
    /// Whether execution ran in `--dry-run` mode with zero network requests.
    pub dry_run: bool,
    /// Selected App Store Connect API mode (`v1` or `iris`).
    pub mode: ApiMode,
    /// Normalized base URL targeted by API calls.
    pub base_url: String,
    /// Redacted authentication summary.
    pub auth: RedactedAuthSummary,
    /// Inspected `.ipa` metadata and streaming checksums.
    pub ipa: IpaMetadata,
    /// Checksum algorithm chosen for `sourceFileChecksums`.
    pub checksum_algo: ChecksumAlgorithm,
    /// Matched or supplied App Store Connect app ID (`None` in dry-run without `--app-id`).
    pub app_id: Option<String>,
    /// Created or reused `buildUploads` resource ID.
    pub build_upload_id: Option<String>,
    /// Created or reused `buildUploadFiles` resource ID for the `.ipa` `ASSET`.
    pub build_upload_file_id: Option<String>,
    /// Created or reused `buildUploadFiles` resource ID for `--asset-description`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_description_file_id: Option<String>,
    /// Metadata for the optional `--asset-description` plist when supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_description: Option<AssetDescriptionMetadata>,
    /// Total presigned chunk `PUT` operations completed.
    pub chunks_uploaded: u64,
    /// Total bytes uploaded across all presigned chunks.
    pub bytes_uploaded: u64,
    /// Ordered per-chunk receipts (with response `ETag`s) for the asset file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunk_receipts: Vec<ChunkUploadReceipt>,
    /// Final polled status when `--wait` was enabled.
    pub final_status: Option<BuildUploadStatus>,
    /// Planned requests populated during `--dry-run`.
    pub planned_requests: Vec<PlannedRequest>,
}

/// Errors produced by the App Store Connect upload client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AscError {
    /// Invalid client configuration or bounds.
    InvalidConfig {
        /// Explanation.
        message: String,
    },
    /// Attempted to target a non-loopback plain `http://` URL.
    InsecureUrl {
        /// Rejected non-secret label or base URL.
        message: String,
    },
    /// Authentication or signing error.
    Auth(AuthError),
    /// Network or HTTP transport error.
    HttpTransport {
        /// Operation label.
        operation: &'static str,
        /// Redacted error detail.
        message: String,
    },
    /// App Store Connect API returned a non-2xx JSON:API response.
    ApiRejected {
        /// Operation label.
        operation: &'static str,
        /// HTTP status code.
        status: u16,
        /// Parsed JSON:API error summary.
        detail: String,
    },
    /// API returned malformed or unexpected JSON.
    InvalidResponse {
        /// Operation label.
        operation: &'static str,
        /// Explanation.
        message: String,
    },
    /// No App Store Connect app matched `CFBundleIdentifier`.
    AppNotFound {
        /// Bundle identifier searched.
        bundle_id: String,
    },
    /// Multiple App Store Connect apps matched `CFBundleIdentifier`.
    AmbiguousAppLookup {
        /// Bundle identifier searched.
        bundle_id: String,
        /// Count returned.
        count: usize,
    },
    /// Apple returned malformed or out-of-bounds `uploadOperations`.
    InvalidUploadOperation {
        /// Explanation.
        message: String,
    },
    /// Local `.ipa` I/O failure during chunked reading.
    Io {
        /// Context label.
        operation: &'static str,
        /// OS error detail.
        message: String,
    },
}

impl From<AuthError> for AscError {
    fn from(err: AuthError) -> Self {
        Self::Auth(err)
    }
}

impl fmt::Display for AscError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { message }
            | Self::InsecureUrl { message }
            | Self::InvalidUploadOperation { message } => write!(f, "{message}"),
            Self::Auth(err) => write!(f, "{err}"),
            Self::HttpTransport { operation, message } => {
                write!(f, "{operation} transport error: {message}")
            }
            Self::ApiRejected {
                operation,
                status,
                detail,
            } => write!(f, "{operation} failed with HTTP {status}: {detail}"),
            Self::InvalidResponse { operation, message } => {
                write!(f, "unexpected {operation} response: {message}")
            }
            Self::AppNotFound { bundle_id } => {
                write!(
                    f,
                    "no App Store Connect app found for bundle identifier '{bundle_id}'; \
                     pass --app-id <id> to override"
                )
            }
            Self::AmbiguousAppLookup { bundle_id, count } => {
                write!(
                    f,
                    "lookup for '{bundle_id}' returned {count} apps; pass --app-id <id> to disambiguate"
                )
            }
            Self::Io { operation, message } => write!(f, "{operation}: {message}"),
        }
    }
}

impl std::error::Error for AscError {}

fn deserialize_secret_string<'de, D>(deserializer: D) -> Result<SecretString, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    Ok(SecretString::new(raw))
}

#[derive(Deserialize)]
struct UploadHeader {
    name: String,
    #[serde(deserialize_with = "deserialize_secret_string")]
    value: SecretString,
}

impl fmt::Debug for UploadHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadHeader")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadOperation {
    method: String,
    #[serde(deserialize_with = "deserialize_secret_string")]
    url: SecretString,
    offset: u64,
    length: u64,
    #[serde(default)]
    request_headers: Vec<UploadHeader>,
}

impl fmt::Debug for UploadOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadOperation")
            .field("method", &self.method)
            .field("url", &"[REDACTED]")
            .field("offset", &self.offset)
            .field("length", &self.length)
            .field("request_headers", &self.request_headers)
            .finish()
    }
}

/// Blocking App Store Connect `ASSET`-only uploader using isolated API and PUT agents.
#[derive(Debug, Clone)]
pub struct AscClient {
    config: AscClientConfig,
    allow_loopback_http: bool,
    api_agent: ureq::Agent,
    put_agent: ureq::Agent,
}

type IncludedFilesMap = BTreeMap<String, serde_json::Value>;

struct ChunkRetryCtx<'a> {
    chunk_index: usize,
    total_chunks: usize,
    abort_flag: &'a AtomicBool,
    in_flight: &'a AtomicU64,
    log_tx: &'a mpsc::Sender<String>,
}

impl AscClient {
    /// Builds a validated [`AscClient`] with dedicated JSON API and raw-byte PUT transports.
    ///
    /// # Errors
    ///
    /// Returns [`AscError::InvalidConfig`] or [`AscError::InsecureUrl`] when bounds or
    /// URL security checks fail.
    pub fn new(mut config: AscClientConfig) -> Result<Self, AscError> {
        if config.concurrency == 0 || config.concurrency > MAX_CONCURRENCY {
            return Err(AscError::InvalidConfig {
                message: format!(
                    "concurrency must be between 1 and {MAX_CONCURRENCY}, got {}",
                    config.concurrency
                ),
            });
        }
        if config.chunk_retries_max == 0 {
            return Err(AscError::InvalidConfig {
                message: String::from("chunk_retries_max must be at least 1"),
            });
        }
        let (normalized_base, allow_loopback_http) = normalize_base_url(&config.base_url)?;
        config.base_url = normalized_base;

        let api_agent = build_api_agent(&config, allow_loopback_http);
        let put_agent = build_put_agent(&config, allow_loopback_http);
        Ok(Self {
            config,
            allow_loopback_http,
            api_agent,
            put_agent,
        })
    }

    /// Executes either a zero-network `--dry-run` plan or the full `ASSET`-only upload flow.
    ///
    /// Diagnostics and progress lines write exclusively to `stderr`.
    ///
    /// # Errors
    ///
    /// Returns [`AscError`] on credential errors, invalid URLs, HTTP failures, malformed
    /// responses, or failed polling checks.
    pub fn upload_ipa(
        &self,
        ipa_path: &Path,
        ipa: &IpaMetadata,
        auth: &mut AuthMode,
        options: &UploadOptions,
        stderr: &mut dyn Write,
    ) -> Result<UploadReport, AscError> {
        validate_poll_mode(options.poll)?;
        if options.execution == ExecutionMode::DryRun {
            auth.validate_ready()?;
            return Ok(self.build_dry_run_report(ipa, auth, options));
        }
        self.run_live_upload(ipa_path, ipa, auth, options, stderr)
    }

    fn run_live_upload(
        &self,
        ipa_path: &Path,
        ipa: &IpaMetadata,
        auth: &mut AuthMode,
        options: &UploadOptions,
        stderr: &mut dyn Write,
    ) -> Result<UploadReport, AscError> {
        let file_identity = resolve_live_file_identity(ipa_path, ipa)?;
        let app_id = self.resolve_app_id(auth, &ipa.bundle_id, options, stderr)?;
        let provider_workflow = uses_provider_workflow(auth, &self.config.base_url);
        let use_composite = provider_workflow || options.checksum_algo == ChecksumAlgorithm::Md5;

        let (build_upload_id, included_files) = self.prepare_build_upload_container(
            auth,
            &app_id,
            ipa,
            provider_workflow,
            options,
            stderr,
        )?;
        let existing_files = if provider_workflow {
            self.list_build_upload_files(auth, &build_upload_id)?
        } else {
            Vec::new()
        };

        let (file_id, asset_chunks, asset_bytes, asset_receipts) = self.upload_asset_file(
            auth,
            &build_upload_id,
            ipa_path,
            ipa,
            file_identity,
            &existing_files,
            &included_files,
            provider_workflow,
            use_composite,
            options,
            stderr,
        )?;

        let (desc_file_id, desc_meta, desc_chunks, desc_bytes) = self
            .maybe_upload_asset_description(
                auth,
                &build_upload_id,
                &existing_files,
                &included_files,
                provider_workflow,
                use_composite,
                options,
                stderr,
            )?;

        let final_status = self.maybe_poll_build_upload(
            auth,
            &build_upload_id,
            provider_workflow,
            options,
            stderr,
        )?;

        Ok(UploadReport {
            dry_run: false,
            mode: auth.api_mode(),
            base_url: self.config.base_url.clone(),
            auth: auth.redacted_summary(),
            ipa: ipa.clone(),
            checksum_algo: options.checksum_algo,
            app_id: Some(app_id),
            build_upload_id: Some(build_upload_id),
            build_upload_file_id: Some(file_id),
            asset_description_file_id: desc_file_id,
            asset_description: desc_meta,
            chunks_uploaded: asset_chunks.saturating_add(desc_chunks),
            bytes_uploaded: asset_bytes.saturating_add(desc_bytes),
            chunk_receipts: asset_receipts,
            final_status,
            planned_requests: Vec::new(),
        })
    }

    fn maybe_poll_build_upload(
        &self,
        auth: &mut AuthMode,
        build_upload_id: &str,
        provider_workflow: bool,
        options: &UploadOptions,
        stderr: &mut dyn Write,
    ) -> Result<Option<BuildUploadStatus>, AscError> {
        match options.poll {
            PollMode::Disabled => Ok(None),
            PollMode::Enabled {
                max_attempts,
                interval_secs,
            } => self
                .poll_build_upload(
                    auth,
                    build_upload_id,
                    max_attempts,
                    interval_secs,
                    provider_workflow,
                    options.emit_json_events,
                    stderr,
                )
                .map(Some),
        }
    }

    fn resolve_app_id(
        &self,
        auth: &mut AuthMode,
        bundle_id: &str,
        options: &UploadOptions,
        stderr: &mut dyn Write,
    ) -> Result<String, AscError> {
        if let Some(id) = options.app_id_override.as_deref() {
            Ok(id.trim().to_owned())
        } else {
            emit_step(
                stderr,
                options.emit_json_events,
                "lookup_app",
                format_args!("Looking up App Store Connect app for '{bundle_id}'..."),
            );
            self.lookup_app_id(auth, bundle_id)
        }
    }

    fn build_dry_run_report(
        &self,
        ipa: &IpaMetadata,
        auth: &AuthMode,
        options: &UploadOptions,
    ) -> UploadReport {
        let auth_summary = auth.redacted_summary();
        let planned = self.build_planned_requests(ipa, auth, &auth_summary, options);
        UploadReport {
            dry_run: true,
            mode: auth.api_mode(),
            base_url: self.config.base_url.clone(),
            auth: auth_summary,
            ipa: ipa.clone(),
            checksum_algo: options.checksum_algo,
            app_id: options.app_id_override.clone(),
            build_upload_id: None,
            build_upload_file_id: None,
            asset_description_file_id: None,
            asset_description: options
                .asset_description
                .as_ref()
                .map(|desc| desc.metadata.clone()),
            chunks_uploaded: 0,
            bytes_uploaded: 0,
            chunk_receipts: Vec::new(),
            final_status: None,
            planned_requests: planned,
        }
    }

    fn build_planned_requests(
        &self,
        ipa: &IpaMetadata,
        auth: &AuthMode,
        auth_summary: &RedactedAuthSummary,
        options: &UploadOptions,
    ) -> Vec<PlannedRequest> {
        let headers = build_api_plan_headers(auth_summary);
        let app_id = options
            .app_id_override
            .as_deref()
            .map_or("<APP_ID>", str::trim);
        let base = &self.config.base_url;
        let provider_workflow = uses_provider_workflow(auth, base);
        let use_composite = provider_workflow || options.checksum_algo == ChecksumAlgorithm::Md5;
        let mut planned = Vec::new();
        if options.app_id_override.is_none() {
            let url = format!(
                "{base}/apps?filter[bundleId]={}",
                percent_encode_component(&ipa.bundle_id)
            );
            planned.push(planned_req("lookup_app", "GET", url, &headers, None, None));
        }
        append_container_plan(&mut planned, base, app_id, ipa, &headers, provider_workflow);
        append_asset_plan(
            &mut planned,
            base,
            ipa,
            &headers,
            options.checksum_algo,
            use_composite,
        );
        if let Some(desc) = options.asset_description.as_ref() {
            append_asset_desc_plan(
                &mut planned,
                base,
                &headers,
                desc,
                options.checksum_algo,
                use_composite,
            );
        }
        if !matches!(options.poll, PollMode::Disabled) {
            let poll_url = build_poll_url(base, "<BUILD_UPLOAD_ID>", provider_workflow);
            planned.push(planned_req(
                "poll_build_upload",
                "GET",
                poll_url,
                &headers,
                None,
                None,
            ));
        }
        planned
    }

    fn lookup_app_id(&self, auth: &mut AuthMode, bundle_id: &str) -> Result<String, AscError> {
        let url = format!(
            "{}/apps?filter[bundleId]={}",
            self.config.base_url,
            percent_encode_component(bundle_id)
        );
        let value = self.send_api_json(auth, ApiMethod::Get, &url, None, "lookup app")?;
        let items = value
            .get("data")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| AscError::InvalidResponse {
                operation: "lookup app",
                message: String::from("missing 'data' array"),
            })?;

        if items.is_empty() {
            return Err(AscError::AppNotFound {
                bundle_id: bundle_id.to_owned(),
            });
        }
        let secrets = auth.secret_fragments();
        let mut exact_ids = Vec::new();
        for item in items {
            let id = item
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| valid_response_token(id, &secrets))
                .ok_or_else(|| AscError::InvalidResponse {
                    operation: "lookup app",
                    message: String::from("missing or invalid app ID"),
                })?;
            let item_bundle = item
                .get("attributes")
                .and_then(|attrs| attrs.get("bundleId"))
                .and_then(serde_json::Value::as_str);
            if item_bundle.is_none_or(|found| found == bundle_id) {
                exact_ids.push(id.to_owned());
            }
        }
        if exact_ids.len() == 1 {
            return Ok(exact_ids.swap_remove(0));
        }
        if exact_ids.is_empty() {
            return Err(AscError::AppNotFound {
                bundle_id: bundle_id.to_owned(),
            });
        }
        Err(AscError::AmbiguousAppLookup {
            bundle_id: bundle_id.to_owned(),
            count: exact_ids.len(),
        })
    }

    fn prepare_build_upload_container(
        &self,
        auth: &mut AuthMode,
        app_id: &str,
        ipa: &IpaMetadata,
        provider_workflow: bool,
        options: &UploadOptions,
        stderr: &mut dyn Write,
    ) -> Result<(String, IncludedFilesMap), AscError> {
        if provider_workflow
            && let Some((existing_id, included)) =
                self.find_existing_build_upload(auth, app_id, ipa)?
        {
            emit_step(
                stderr,
                options.emit_json_events,
                "reuse_build_upload",
                format_args!("Reusing existing open buildUpload {existing_id}..."),
            );
            return Ok((existing_id, included));
        }
        emit_step(
            stderr,
            options.emit_json_events,
            "create_build_upload",
            format_args!("Creating buildUpload for app {app_id}..."),
        );
        match self.create_build_upload(auth, app_id, ipa) {
            Ok(id) => Ok((id, BTreeMap::new())),
            Err(AscError::ApiRejected { status: 409, .. }) => {
                if let Some((existing_id, included)) =
                    self.find_existing_build_upload(auth, app_id, ipa)?
                {
                    emit_step(
                        stderr,
                        options.emit_json_events,
                        "reuse_build_upload",
                        format_args!("Reusing existing open buildUpload {existing_id}..."),
                    );
                    Ok((existing_id, included))
                } else {
                    self.create_build_upload(auth, app_id, ipa)
                        .map(|id| (id, BTreeMap::new()))
                }
            }
            Err(err) => Err(err),
        }
    }

    fn find_existing_build_upload(
        &self,
        auth: &mut AuthMode,
        app_id: &str,
        ipa: &IpaMetadata,
    ) -> Result<Option<(String, IncludedFilesMap)>, AscError> {
        let url = build_uploads_lookup_url(&self.config.base_url, app_id, ipa);
        let value = self.send_api_json(auth, ApiMethod::Get, &url, None, "lookup buildUploads")?;
        let secrets = auth.secret_fragments();
        let included = index_included_files(&value, &secrets);
        let Some(items) = value.get("data").and_then(serde_json::Value::as_array) else {
            return Ok(None);
        };
        for item in items {
            if let Some(id) = match_open_build_upload(item, ipa, &secrets) {
                return Ok(Some((id, included)));
            }
        }
        Ok(None)
    }

    fn list_build_upload_files(
        &self,
        auth: &mut AuthMode,
        build_upload_id: &str,
    ) -> Result<Vec<serde_json::Value>, AscError> {
        let url = format!(
            "{}/buildUploads/{build_upload_id}/buildUploadFiles",
            self.config.base_url
        );
        let value =
            self.send_api_json(auth, ApiMethod::Get, &url, None, "lookup buildUploadFiles")?;
        Ok(value
            .get("data")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "coordinates asset reservation reuse, chunk upload, and commit for a single buildUploadFile"
    )]
    fn upload_asset_file(
        &self,
        auth: &mut AuthMode,
        build_upload_id: &str,
        ipa_path: &Path,
        ipa: &IpaMetadata,
        file_identity: FileIdentity,
        existing_files: &[serde_json::Value],
        included_files: &BTreeMap<String, serde_json::Value>,
        provider_workflow: bool,
        use_composite: bool,
        options: &UploadOptions,
        stderr: &mut dyn Write,
    ) -> Result<(String, u64, u64, Vec<ChunkUploadReceipt>), AscError> {
        let spec = FileSpec {
            asset_type: "ASSET",
            file_name: &ipa.file_name,
            file_size: ipa.file_size,
            uti: "com.apple.ipa",
            checksums: &ipa.checksums,
        };
        self.upload_single_build_file(
            auth,
            build_upload_id,
            ipa_path,
            file_identity,
            &spec,
            existing_files,
            included_files,
            provider_workflow,
            use_composite,
            options,
            stderr,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "handles optional ASSET_DESCRIPTION upload using the shared single-file upload pipeline"
    )]
    fn maybe_upload_asset_description(
        &self,
        auth: &mut AuthMode,
        build_upload_id: &str,
        existing_files: &[serde_json::Value],
        included_files: &BTreeMap<String, serde_json::Value>,
        provider_workflow: bool,
        use_composite: bool,
        options: &UploadOptions,
        stderr: &mut dyn Write,
    ) -> Result<(Option<String>, Option<AssetDescriptionMetadata>, u64, u64), AscError> {
        let Some(desc) = options.asset_description.as_ref() else {
            return Ok((None, None, 0, 0));
        };
        let identity = resolve_path_identity(
            &desc.path,
            desc.metadata.file_size,
            desc.metadata.file_identity,
        )?;
        let spec = FileSpec {
            asset_type: "ASSET_DESCRIPTION",
            file_name: &desc.metadata.file_name,
            file_size: desc.metadata.file_size,
            uti: &desc.metadata.uti,
            checksums: &desc.metadata.checksums,
        };
        let (file_id, chunks, bytes, _receipts) = self.upload_single_build_file(
            auth,
            build_upload_id,
            &desc.path,
            identity,
            &spec,
            existing_files,
            included_files,
            provider_workflow,
            use_composite,
            options,
            stderr,
        )?;
        Ok((Some(file_id), Some(desc.metadata.clone()), chunks, bytes))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared single-file reuse/reserve/PUT/PATCH helper avoids duplicating ASSET and ASSET_DESCRIPTION flows"
    )]
    fn upload_single_build_file(
        &self,
        auth: &mut AuthMode,
        build_upload_id: &str,
        file_path: &Path,
        file_identity: FileIdentity,
        spec: &FileSpec<'_>,
        existing_files: &[serde_json::Value],
        included_files: &BTreeMap<String, serde_json::Value>,
        provider_workflow: bool,
        use_composite: bool,
        options: &UploadOptions,
        stderr: &mut dyn Write,
    ) -> Result<(String, u64, u64, Vec<ChunkUploadReceipt>), AscError> {
        let secrets = auth.secret_fragments();
        let existing = match_existing_file(existing_files, included_files, spec, &secrets)?;
        let (file_id, ops, already_uploaded) = match existing {
            Some(ExistingFileMatch::AlreadyUploaded(id)) => {
                emit_step(
                    stderr,
                    options.emit_json_events,
                    "reuse_build_upload_file",
                    format_args!(
                        "Reusing uploaded buildUploadFile {id} ({})...",
                        spec.asset_type
                    ),
                );
                return Ok((id, 0, 0, Vec::new()));
            }
            Some(ExistingFileMatch::Pending { id, ops }) => {
                emit_step(
                    stderr,
                    options.emit_json_events,
                    "reuse_build_upload_file",
                    format_args!(
                        "Reusing existing buildUploadFile reservation {id} ({})...",
                        spec.asset_type
                    ),
                );
                (id, ops, false)
            }
            None => {
                emit_step(
                    stderr,
                    options.emit_json_events,
                    "reserve_build_upload_file",
                    format_args!(
                        "Reserving buildUploadFile ({}, {}, {} bytes)...",
                        spec.asset_type, spec.uti, spec.file_size
                    ),
                );
                self.reserve_or_reuse_file(auth, build_upload_id, spec, provider_workflow)?
            }
        };
        if already_uploaded {
            return Ok((file_id, 0, 0, Vec::new()));
        }
        self.validate_upload_operations(&ops, spec.file_size)?;
        let (chunks, bytes, receipts) = self.execute_upload_operations(
            file_path,
            file_identity,
            spec.file_name,
            &ops,
            options,
            stderr,
        )?;
        emit_step(
            stderr,
            options.emit_json_events,
            "commit_build_upload_file",
            format_args!(
                "Committing buildUploadFile {file_id} ({})...",
                options.checksum_algo.as_api_str()
            ),
        );
        self.commit_upload_file(
            auth,
            &file_id,
            options.checksum_algo,
            spec.checksums,
            use_composite,
        )?;
        Ok((file_id, chunks, bytes, receipts))
    }

    fn reserve_or_reuse_file(
        &self,
        auth: &mut AuthMode,
        build_upload_id: &str,
        spec: &FileSpec<'_>,
        _provider_workflow: bool,
    ) -> Result<(String, Vec<UploadOperation>, bool), AscError> {
        let url = format!("{}/buildUploadFiles", self.config.base_url);
        let payload = build_upload_file_spec_json(build_upload_id, spec);
        match self.send_api_json(
            auth,
            ApiMethod::Post,
            &url,
            Some(&payload),
            "reserve buildUploadFile",
        ) {
            Ok(mut value) => {
                let secrets = auth.secret_fragments();
                let file_id = extract_json_api_id(&value, "reserve buildUploadFile", &secrets)?;
                let ops = extract_upload_operations(&mut value)?;
                Ok((file_id, ops, false))
            }
            Err(AscError::ApiRejected { status: 409, .. }) => {
                let files = self.list_build_upload_files(auth, build_upload_id)?;
                let secrets = auth.secret_fragments();
                let empty = BTreeMap::new();
                match match_existing_file(&files, &empty, spec, &secrets)? {
                    Some(ExistingFileMatch::AlreadyUploaded(id)) => Ok((id, Vec::new(), true)),
                    Some(ExistingFileMatch::Pending { id, ops }) => Ok((id, ops, false)),
                    None => Err(AscError::InvalidResponse {
                        operation: "reserve buildUploadFile",
                        message: String::from(
                            "buildUploadFile already exists but could not be matched",
                        ),
                    }),
                }
            }
            Err(err) => Err(err),
        }
    }

    fn create_build_upload(
        &self,
        auth: &mut AuthMode,
        app_id: &str,
        ipa: &IpaMetadata,
    ) -> Result<String, AscError> {
        let url = format!("{}/buildUploads", self.config.base_url);
        let payload = build_upload_request_json(app_id, ipa);
        let value = self.send_api_json(
            auth,
            ApiMethod::Post,
            &url,
            Some(&payload),
            "create buildUpload",
        )?;
        extract_json_api_id(&value, "create buildUpload", &auth.secret_fragments())
    }

    fn validate_upload_operations(
        &self,
        ops: &[UploadOperation],
        file_size: u64,
    ) -> Result<(), AscError> {
        if ops.is_empty() {
            return Err(AscError::InvalidUploadOperation {
                message: String::from("Apple returned zero uploadOperations"),
            });
        }
        if ops.len() > UPLOAD_OPERATIONS_MAX {
            return Err(AscError::InvalidUploadOperation {
                message: format!(
                    "uploadOperations count {} exceeds cap {UPLOAD_OPERATIONS_MAX}",
                    ops.len()
                ),
            });
        }
        let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(ops.len());
        for (idx, op) in ops.iter().enumerate() {
            ranges.push(self.validate_single_upload_op(idx, op, file_size)?);
        }
        verify_contiguous_coverage(&mut ranges, file_size)
    }

    fn validate_single_upload_op(
        &self,
        idx: usize,
        op: &UploadOperation,
        file_size: u64,
    ) -> Result<(u64, u64), AscError> {
        if !op.method.eq_ignore_ascii_case("PUT") {
            return Err(AscError::InvalidUploadOperation {
                message: format!("uploadOperation #{idx} uses unsupported method"),
            });
        }
        if op.length == 0 {
            return Err(AscError::InvalidUploadOperation {
                message: format!("uploadOperation #{idx} has zero length"),
            });
        }
        let end =
            op.offset
                .checked_add(op.length)
                .ok_or_else(|| AscError::InvalidUploadOperation {
                    message: format!("uploadOperation #{idx} offset + length overflows u64"),
                })?;
        if end > file_size {
            return Err(AscError::InvalidUploadOperation {
                message: format!(
                    "uploadOperation #{idx} range [{}..{end}) exceeds file size {file_size}",
                    op.offset
                ),
            });
        }
        validate_presigned_url(op.url.expose(), self.allow_loopback_http)?;
        Ok((op.offset, end))
    }

    fn execute_upload_operations(
        &self,
        file_path: &Path,
        file_identity: FileIdentity,
        file_label: &str,
        ops: &[UploadOperation],
        options: &UploadOptions,
        stderr: &mut dyn Write,
    ) -> Result<(u64, u64, Vec<ChunkUploadReceipt>), AscError> {
        let workers = self
            .config
            .concurrency
            .clamp(1, MAX_CONCURRENCY)
            .min(ops.len());
        let next_idx = AtomicUsize::new(0);
        let abort_flag = AtomicBool::new(false);
        let chunks_uploaded = AtomicU64::new(0);
        let bytes_uploaded = AtomicU64::new(0);
        let in_flight: [AtomicU64; MAX_CONCURRENCY] =
            [const { AtomicU64::new(0) }; MAX_CONCURRENCY];
        let total_bytes: u64 = ops
            .iter()
            .fold(0u64, |acc, op| acc.saturating_add(op.length));
        let first_error: Mutex<Option<AscError>> = Mutex::new(None);
        let receipts: Vec<Mutex<Option<ChunkUploadReceipt>>> =
            (0..ops.len()).map(|_| Mutex::new(None)).collect();
        let (log_tx, log_rx) = mpsc::channel::<String>();
        let started = Instant::now();
        let max_ticks = compute_progress_max_ticks(
            ops.len(),
            self.config.chunk_retries_max,
            self.config.chunk_send_timeout_secs,
        );
        let progress = ProgressView {
            file_label,
            total_chunks: ops.len(),
            total_bytes,
            chunks_uploaded: &chunks_uploaded,
            bytes_uploaded: &bytes_uploaded,
            in_flight: in_flight.get(..workers).unwrap_or(&in_flight),
            emit_json: options.emit_json_events,
            is_tty: options.is_stderr_tty,
        };

        thread::scope(|scope| {
            for worker_in_flight in in_flight.iter().take(workers) {
                let ctx = ChunkWorkerCtx {
                    client: self,
                    ipa_path: file_path,
                    file_identity,
                    ops,
                    next_idx: &next_idx,
                    abort_flag: &abort_flag,
                    chunks_uploaded: &chunks_uploaded,
                    bytes_uploaded: &bytes_uploaded,
                    in_flight: worker_in_flight,
                    first_error: &first_error,
                    receipts: &receipts,
                    log_tx: log_tx.clone(),
                };
                scope.spawn(move || run_chunk_worker(&ctx));
            }
            drop(log_tx);
            drain_progress_until_done(&log_rx, &progress, started, max_ticks, stderr);
        });

        finalize_upload_operations(
            file_label,
            ops.len(),
            &chunks_uploaded,
            &bytes_uploaded,
            first_error,
            receipts,
            started,
            options.emit_json_events,
            stderr,
        )
    }

    fn upload_single_chunk_with_retries(
        &self,
        ipa_path: &Path,
        file_identity: FileIdentity,
        op: &UploadOperation,
        retry: &ChunkRetryCtx<'_>,
    ) -> Result<Option<String>, AscError> {
        let mut last_err: Option<AscError> = None;
        for attempt in 1..=self.config.chunk_retries_max {
            if retry.abort_flag.load(Ordering::Acquire) {
                return Err(AscError::HttpTransport {
                    operation: "chunk PUT",
                    message: String::from("aborted after sibling chunk failure"),
                });
            }
            retry.in_flight.store(0, Ordering::Relaxed);
            match self.send_single_chunk_put(ipa_path, file_identity, op, retry.in_flight) {
                Ok(etag) => {
                    retry.in_flight.store(0, Ordering::Relaxed);
                    return Ok(etag);
                }
                Err(ChunkAttemptError::Fatal(err)) => {
                    retry.in_flight.store(0, Ordering::Relaxed);
                    return Err(err);
                }
                Err(ChunkAttemptError::Retryable(err)) => {
                    retry.in_flight.store(0, Ordering::Relaxed);
                    if let Err(_err) = retry.log_tx.send(format!(
                        "Chunk {}/{} attempt {attempt}/{} failed: {err}",
                        retry.chunk_index.saturating_add(1),
                        retry.total_chunks,
                        self.config.chunk_retries_max
                    )) {}
                    last_err = Some(err);
                    sleep_retry_backoff_abortable(
                        self.config.retry_backoff_ms,
                        attempt,
                        self.config.chunk_retries_max,
                        retry.abort_flag,
                    );
                }
            }
        }
        Err(last_err.unwrap_or_else(|| AscError::HttpTransport {
            operation: "chunk PUT",
            message: String::from("chunk upload retries exhausted"),
        }))
    }

    fn send_single_chunk_put(
        &self,
        ipa_path: &Path,
        file_identity: FileIdentity,
        op: &UploadOperation,
        in_flight: &AtomicU64,
    ) -> Result<Option<String>, ChunkAttemptError> {
        let mut file = File::open(ipa_path).map_err(|err| {
            ChunkAttemptError::Fatal(AscError::Io {
                operation: "open .ipa for chunk PUT",
                message: err.to_string(),
            })
        })?;
        let meta = file.metadata().map_err(|err| {
            ChunkAttemptError::Fatal(AscError::Io {
                operation: "stat .ipa for chunk PUT",
                message: err.to_string(),
            })
        })?;
        if !metadata_matches_identity(&meta, file_identity) {
            return Err(ChunkAttemptError::Fatal(AscError::Io {
                operation: "verify .ipa identity",
                message: String::from(".ipa file changed or was replaced during upload"),
            }));
        }
        file.seek(SeekFrom::Start(op.offset)).map_err(|err| {
            ChunkAttemptError::Fatal(AscError::Io {
                operation: "seek .ipa for chunk PUT",
                message: err.to_string(),
            })
        })?;

        let req = apply_presigned_headers(self.put_agent.put(op.url.expose()), op)?;
        let mut reader = FixedChunkReader {
            file,
            remaining: op.length,
            in_flight,
        };
        let response = req
            .send(SendBody::from_reader(&mut reader))
            .map_err(|err| map_chunk_transport_error(&err))?;

        let status = response.status().as_u16();
        let etag = extract_chunk_etag(response.headers());
        if let Err(_err) = super::itms::read_bounded_bytes(
            response.into_body().into_reader(),
            API_RESPONSE_BYTES_MAX,
        ) {}
        if (200..300).contains(&status) {
            if reader.remaining != 0 {
                return Err(ChunkAttemptError::Retryable(AscError::HttpTransport {
                    operation: "chunk PUT",
                    message: format!(
                        "short chunk body read ({} bytes remaining)",
                        reader.remaining
                    ),
                }));
            }
            return Ok(etag);
        }
        let err = AscError::ApiRejected {
            operation: "chunk PUT",
            status,
            detail: format!("presigned upload returned HTTP {status}"),
        };
        if is_retryable_status(status) {
            Err(ChunkAttemptError::Retryable(err))
        } else {
            Err(ChunkAttemptError::Fatal(err))
        }
    }

    fn commit_upload_file(
        &self,
        auth: &mut AuthMode,
        file_id: &str,
        algo: ChecksumAlgorithm,
        checksums: &FileChecksums,
        use_composite: bool,
    ) -> Result<(), AscError> {
        let url = format!("{}/buildUploadFiles/{file_id}", self.config.base_url);
        let payload = commit_upload_file_request_json(file_id, algo, checksums, use_composite);
        let _ = self.send_api_json(
            auth,
            ApiMethod::Patch,
            &url,
            Some(&payload),
            "commit buildUploadFile",
        )?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "bounded poll cycle requires auth, target upload ID, limits, mode flags, and stderr sink"
    )]
    fn poll_build_upload(
        &self,
        auth: &mut AuthMode,
        build_upload_id: &str,
        max_attempts: u32,
        interval_secs: u64,
        provider_workflow: bool,
        emit_json: bool,
        stderr: &mut dyn Write,
    ) -> Result<BuildUploadStatus, AscError> {
        let url = build_poll_url(&self.config.base_url, build_upload_id, provider_workflow);
        let mut last_status: Option<BuildUploadStatus> = None;
        for attempt in 1..=max_attempts {
            let value = self.send_api_json(auth, ApiMethod::Get, &url, None, "poll buildUpload")?;
            let secrets = auth.secret_fragments();
            let status = parse_build_upload_status(build_upload_id, &value, attempt, &secrets)?;
            emit_poll_status(stderr, emit_json, &status, attempt, max_attempts);
            if status.state == "COMPLETE" || status.state == "FAILED" || status.state == "INVALID" {
                return Ok(status);
            }
            last_status = Some(status);
            if attempt < max_attempts && interval_secs > 0 {
                thread::sleep(Duration::from_secs(interval_secs));
            }
        }
        last_status.ok_or_else(|| AscError::InvalidResponse {
            operation: "poll buildUpload",
            message: String::from("poll loop completed with no status response"),
        })
    }

    fn send_api_json(
        &self,
        auth: &mut AuthMode,
        method: ApiMethod,
        url: &str,
        body: Option<&serde_json::Value>,
        operation: &'static str,
    ) -> Result<serde_json::Value, AscError> {
        let body_bytes = match body {
            Some(val) => Some(
                serde_json::to_vec(val).map_err(|err| AscError::InvalidConfig {
                    message: format!("failed to encode JSON payload for {operation}: {err}"),
                })?,
            ),
            None => None,
        };
        let max_attempts = if method.is_idempotent() {
            API_RETRIES_MAX
        } else {
            1
        };

        let mut last_err: Option<AscError> = None;
        for attempt in 1..=max_attempts {
            match self.send_api_once(auth, method, url, body_bytes.as_deref(), operation) {
                Ok(val) => return Ok(val),
                Err(ApiAttemptError::Fatal(err)) => return Err(err),
                Err(ApiAttemptError::Retryable(err)) => {
                    last_err = Some(err);
                    sleep_retry_backoff(self.config.retry_backoff_ms, attempt, max_attempts);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| AscError::HttpTransport {
            operation,
            message: String::from("API retries exhausted"),
        }))
    }

    fn send_api_once(
        &self,
        auth: &mut AuthMode,
        method: ApiMethod,
        url: &str,
        body_bytes: Option<&[u8]>,
        operation: &'static str,
    ) -> Result<serde_json::Value, ApiAttemptError> {
        let (auth_name, auth_value) = auth
            .authorization_header()
            .map_err(|err| ApiAttemptError::Fatal(AscError::Auth(err)))?;
        let resp_res = match method {
            ApiMethod::Get => self
                .api_agent
                .get(url)
                .header(auth_name, auth_value.expose())
                .call(),
            ApiMethod::Post => self
                .api_agent
                .post(url)
                .header(auth_name, auth_value.expose())
                .header("Content-Type", "application/json")
                .send(body_bytes.unwrap_or(&[])),
            ApiMethod::Patch => self
                .api_agent
                .patch(url)
                .header(auth_name, auth_value.expose())
                .header("Content-Type", "application/json")
                .send(body_bytes.unwrap_or(&[])),
        };
        drop(auth_value);

        let response = resp_res.map_err(|err| map_api_transport_error(&err, operation))?;
        let status = response.status().as_u16();
        let bytes = read_and_decode_http_body(response, API_RESPONSE_BYTES_MAX).map_err(|msg| {
            ApiAttemptError::Fatal(AscError::InvalidResponse {
                operation,
                message: msg,
            })
        })?;

        parse_api_response(
            auth,
            &self.config.base_url,
            method,
            operation,
            status,
            &bytes,
        )
    }
}

fn parse_api_response(
    auth: &AuthMode,
    base_url: &str,
    method: ApiMethod,
    operation: &'static str,
    status: u16,
    bytes: &[u8],
) -> Result<serde_json::Value, ApiAttemptError> {
    if (200..300).contains(&status) {
        if bytes.is_empty() {
            return Ok(serde_json::Value::Null);
        }
        let parsed = serde_json::from_slice(bytes).map_err(|err| {
            ApiAttemptError::Fatal(AscError::InvalidResponse {
                operation,
                message: format!("invalid JSON body: {err}"),
            })
        })?;
        return Ok(parsed);
    }

    if (300..400).contains(&status) {
        let detail = match auth {
            AuthMode::Iris(session) => iris_expired_redirect_detail(session.account_name()),
            AuthMode::Asp(session) => format!(
                "unexpected HTTP redirect (ephemeral DSToken for '{}' expired; retry upload)",
                session.apple_id()
            ),
            AuthMode::PublicV1(_) | AuthMode::AspDryRun(_) => String::from(
                "unexpected HTTP redirect (check endpoint URL or expired iris session)",
            ),
        };
        return Err(ApiAttemptError::Fatal(AscError::ApiRejected {
            operation,
            status,
            detail,
        }));
    }

    let secrets = auth.secret_fragments();
    let mut detail = format_api_error(bytes, &secrets);
    if matches!(status, 401 | 403) {
        append_auth_rejected_hint(&mut detail, auth, base_url, status);
    }
    let err = AscError::ApiRejected {
        operation,
        status,
        detail,
    };
    if method.is_idempotent() && is_retryable_status(status) {
        Err(ApiAttemptError::Retryable(err))
    } else {
        Err(ApiAttemptError::Fatal(err))
    }
}

fn append_auth_rejected_hint(detail: &mut String, auth: &AuthMode, base_url: &str, status: u16) {
    match auth {
        AuthMode::Iris(session) => {
            detail.push_str(&iris_expired_auth_hint(session.account_name()));
            if status == 403
                && (!base_url.contains("/iris/provider/") || detail.contains("FORBIDDEN_ERROR"))
            {
                detail.push_str(
                    "; Apple's /iris/v1/buildUploads endpoint requires a provider-prefixed session — \
                     use --mode asp --apple-id <email> with an App-Specific Password or pass \
                     --mode iris --provider <provider-uuid>",
                );
            }
        }
        AuthMode::Asp(session) => {
            if let Err(_err) = fmt::Write::write_fmt(
                detail,
                format_args!(
                    " (ephemeral DSToken for '{}' was rejected; verify App-Specific Password or provider permissions)",
                    session.apple_id()
                ),
            ) {}
        }
        AuthMode::PublicV1(_) | AuthMode::AspDryRun(_) => {}
    }
}

fn iris_expired_redirect_detail(account_name: Option<&str>) -> String {
    match account_name {
        Some(account) => format!(
            "unexpected HTTP redirect (iris session for '{account}' may be expired; \
             re-run 'xtoolbox apple login --account {account}' or check endpoint URL)"
        ),
        None => {
            String::from("unexpected HTTP redirect (check endpoint URL or expired iris session)")
        }
    }
}

fn iris_expired_auth_hint(account_name: Option<&str>) -> String {
    match account_name {
        Some(account) => format!(
            " (iris session for '{account}' may be expired or missing itctx; \
             re-run 'xtoolbox apple login --account {account}' or supply fresh cookies)"
        ),
        None => String::from(
            " (iris session may be expired or missing itctx; \
             re-run 'xtoolbox apple login' or supply fresh cookies)",
        ),
    }
}

#[derive(Clone, Copy)]
enum ApiMethod {
    Get,
    Post,
    Patch,
}

impl ApiMethod {
    const fn is_idempotent(self) -> bool {
        matches!(self, Self::Get | Self::Patch)
    }
}

enum ChunkAttemptError {
    Fatal(AscError),
    Retryable(AscError),
}

enum ApiAttemptError {
    Fatal(AscError),
    Retryable(AscError),
}

struct ChunkWorkerCtx<'a> {
    client: &'a AscClient,
    ipa_path: &'a Path,
    file_identity: FileIdentity,
    ops: &'a [UploadOperation],
    next_idx: &'a AtomicUsize,
    abort_flag: &'a AtomicBool,
    chunks_uploaded: &'a AtomicU64,
    bytes_uploaded: &'a AtomicU64,
    in_flight: &'a AtomicU64,
    first_error: &'a Mutex<Option<AscError>>,
    receipts: &'a [Mutex<Option<ChunkUploadReceipt>>],
    log_tx: mpsc::Sender<String>,
}

fn run_chunk_worker(ctx: &ChunkWorkerCtx<'_>) {
    for _ in 0..ctx.ops.len() {
        if ctx.abort_flag.load(Ordering::Acquire) {
            break;
        }
        let idx = ctx.next_idx.fetch_add(1, Ordering::Relaxed);
        let Some(op) = ctx.ops.get(idx) else {
            break;
        };
        let retry = ChunkRetryCtx {
            chunk_index: idx,
            total_chunks: ctx.ops.len(),
            abort_flag: ctx.abort_flag,
            in_flight: ctx.in_flight,
            log_tx: &ctx.log_tx,
        };
        match ctx.client.upload_single_chunk_with_retries(
            ctx.ipa_path,
            ctx.file_identity,
            op,
            &retry,
        ) {
            Ok(etag) => {
                if let Some(slot) = ctx.receipts.get(idx) {
                    let mut guard = match slot.lock() {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    *guard = Some(ChunkUploadReceipt {
                        chunk_index: idx,
                        offset: op.offset,
                        length: op.length,
                        etag,
                    });
                }
                ctx.chunks_uploaded.fetch_add(1, Ordering::Relaxed);
                ctx.bytes_uploaded.fetch_add(op.length, Ordering::Relaxed);
            }
            Err(err) => {
                ctx.abort_flag.store(true, Ordering::Release);
                let mut guard = match ctx.first_error.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                if guard.is_none() {
                    *guard = Some(err);
                }
                break;
            }
        }
    }
}

fn compute_progress_max_ticks(
    op_count: usize,
    chunk_retries_max: u32,
    chunk_send_timeout_secs: u64,
) -> u64 {
    (op_count as u64)
        .saturating_mul(u64::from(chunk_retries_max))
        .saturating_mul(chunk_send_timeout_secs.saturating_add(60))
        .saturating_mul(1_000)
        .div_ceil(PROGRESS_POLL_MS)
        .max(1)
}

#[expect(
    clippy::too_many_arguments,
    reason = "Combines parallel chunk worker outcomes and emits final summary"
)]
fn finalize_upload_operations(
    file_label: &str,
    expected_chunks: usize,
    chunks_uploaded: &AtomicU64,
    bytes_uploaded: &AtomicU64,
    first_error: Mutex<Option<AscError>>,
    receipts: Vec<Mutex<Option<ChunkUploadReceipt>>>,
    started: Instant,
    emit_json: bool,
    stderr: &mut dyn Write,
) -> Result<(u64, u64, Vec<ChunkUploadReceipt>), AscError> {
    let error_opt = match first_error.into_inner() {
        Ok(opt) => opt,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(err) = error_opt {
        return Err(err);
    }
    let ordered_receipts = collect_ordered_receipts(receipts, expected_chunks)?;
    let chunks_done = chunks_uploaded.load(Ordering::SeqCst);
    let bytes_done = bytes_uploaded.load(Ordering::SeqCst);
    emit_upload_transfer_summary(
        file_label,
        chunks_done,
        bytes_done,
        started.elapsed(),
        emit_json,
        stderr,
    );
    Ok((chunks_done, bytes_done, ordered_receipts))
}

fn collect_ordered_receipts(
    receipts: Vec<Mutex<Option<ChunkUploadReceipt>>>,
    expected_len: usize,
) -> Result<Vec<ChunkUploadReceipt>, AscError> {
    let mut ordered = Vec::with_capacity(expected_len);
    for (idx, slot) in receipts.into_iter().enumerate() {
        let receipt_opt = match slot.into_inner() {
            Ok(opt) => opt,
            Err(poisoned) => poisoned.into_inner(),
        };
        let receipt = receipt_opt.ok_or_else(|| AscError::HttpTransport {
            operation: "chunk PUT",
            message: format!("missing completion receipt for chunk #{idx}"),
        })?;
        ordered.push(receipt);
    }
    Ok(ordered)
}

fn extract_chunk_etag(headers: &ureq::http::HeaderMap) -> Option<String> {
    const ETAG_BYTES_MAX: usize = 256;
    let raw = headers.get("etag")?.to_str().ok()?.trim();
    if raw.is_empty() || raw.len() > ETAG_BYTES_MAX {
        return None;
    }
    let clean = sanitize_diagnostic_text(raw, &[]);
    if clean == "[REDACTED]" {
        return None;
    }
    Some(clean)
}

fn emit_upload_transfer_summary(
    file_label: &str,
    chunks_done: u64,
    bytes_done: u64,
    elapsed: Duration,
    emit_json: bool,
    stderr: &mut dyn Write,
) {
    let throughput = format_mib_per_sec(bytes_done, elapsed);
    if emit_json {
        let ev = serde_json::json!({
            "event": "upload_completed",
            "file": file_label,
            "chunks_uploaded": chunks_done,
            "bytes_uploaded": bytes_done,
            "elapsed_ms": u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            "throughput": throughput,
        });
        if let Err(_err) = writeln!(stderr, "{ev}") {}
    } else {
        write_line(
            stderr,
            format_args!(
                "Uploaded {file_label} ({}, {chunks_done} chunk(s)) in {} ({throughput})",
                format_bytes_human(bytes_done),
                format_elapsed_human(elapsed),
            ),
        );
    }
}

fn sleep_retry_backoff_abortable(
    base_ms: u64,
    attempt: u32,
    max_attempts: u32,
    abort_flag: &AtomicBool,
) {
    const SLICE_MS: u64 = 25;
    if attempt >= max_attempts || base_ms == 0 {
        return;
    }
    let total_ms = base_ms.saturating_mul(u64::from(attempt));
    let slices = total_ms.div_ceil(SLICE_MS).max(1);
    let mut remaining = total_ms;
    for _ in 0..slices {
        if abort_flag.load(Ordering::Acquire) || remaining == 0 {
            break;
        }
        let step = remaining.min(SLICE_MS);
        thread::sleep(Duration::from_millis(step));
        remaining = remaining.saturating_sub(step);
    }
}

struct FixedChunkReader<'a> {
    file: File,
    remaining: u64,
    in_flight: &'a AtomicU64,
}

impl Read for FixedChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let cap_u64 = self.remaining.min(STREAM_BUFFER_BYTES as u64);
        let cap = usize::try_from(cap_u64).unwrap_or(STREAM_BUFFER_BYTES);
        let max_len = buf.len().min(cap);
        let Some(slice) = buf.get_mut(..max_len) else {
            return Ok(0);
        };
        let n = self.file.read(slice)?;
        let read_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        self.remaining = self.remaining.saturating_sub(read_u64);
        self.in_flight.fetch_add(read_u64, Ordering::Relaxed);
        Ok(n)
    }
}

fn resolve_live_file_identity(
    ipa_path: &Path,
    ipa: &IpaMetadata,
) -> Result<FileIdentity, AscError> {
    resolve_path_identity(ipa_path, ipa.file_size, ipa.file_identity)
}

fn resolve_path_identity(
    path: &Path,
    expected_size: u64,
    recorded: Option<FileIdentity>,
) -> Result<FileIdentity, AscError> {
    let file = File::open(path).map_err(|err| AscError::Io {
        operation: "open upload file",
        message: err.to_string(),
    })?;
    let meta = file.metadata().map_err(|err| AscError::Io {
        operation: "stat upload file",
        message: err.to_string(),
    })?;
    if let Some(expected) = recorded {
        if !metadata_matches_identity(&meta, expected) {
            return Err(AscError::Io {
                operation: "verify upload file identity",
                message: String::from("upload file changed or was replaced after preflight"),
            });
        }
        return Ok(expected);
    }
    if !meta.is_file() || meta.len() != expected_size {
        return Err(AscError::Io {
            operation: "verify upload file size",
            message: String::from("upload file size changed or path is not a regular file"),
        });
    }
    Ok(capture_metadata_identity(&meta))
}

struct ProgressView<'a> {
    file_label: &'a str,
    total_chunks: usize,
    total_bytes: u64,
    chunks_uploaded: &'a AtomicU64,
    bytes_uploaded: &'a AtomicU64,
    in_flight: &'a [AtomicU64],
    emit_json: bool,
    is_tty: bool,
}

fn drain_progress_until_done(
    log_rx: &mpsc::Receiver<String>,
    view: &ProgressView<'_>,
    started: Instant,
    max_ticks: u64,
    stderr: &mut dyn Write,
) {
    let mut last_emit: Option<Instant> = None;
    let mut tty_active = false;
    let mut peak_bytes = 0u64;
    for _ in 0..max_ticks {
        match log_rx.recv_timeout(Duration::from_millis(PROGRESS_POLL_MS)) {
            Ok(msg) => {
                clear_tty_line(&mut tty_active, view.emit_json, view.is_tty, stderr);
                emit_step(stderr, view.emit_json, "chunk_retry", format_args!("{msg}"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        maybe_emit_progress(
            view,
            started,
            &mut last_emit,
            &mut peak_bytes,
            &mut tty_active,
            false,
            stderr,
        );
    }
    let completed_chunks = view.chunks_uploaded.load(Ordering::Acquire);
    if completed_chunks == u64::try_from(view.total_chunks).unwrap_or(u64::MAX) {
        maybe_emit_progress(
            view,
            started,
            &mut last_emit,
            &mut peak_bytes,
            &mut tty_active,
            true,
            stderr,
        );
        if tty_active
            && !view.emit_json
            && let Err(_err) = writeln!(stderr)
        {}
    } else {
        clear_tty_line(&mut tty_active, view.emit_json, view.is_tty, stderr);
    }
}

fn clear_tty_line(tty_active: &mut bool, emit_json: bool, is_tty: bool, stderr: &mut dyn Write) {
    if *tty_active && is_tty && !emit_json {
        if let Err(_err) = write!(stderr, "\r\x1b[2K") {}
        if let Err(_err) = stderr.flush() {}
        *tty_active = false;
    }
}

fn maybe_emit_progress(
    view: &ProgressView<'_>,
    started: Instant,
    last_emit: &mut Option<Instant>,
    peak_bytes: &mut u64,
    tty_active: &mut bool,
    force: bool,
    stderr: &mut dyn Write,
) {
    if !force
        && last_emit
            .is_some_and(|prev| prev.elapsed() < Duration::from_millis(PROGRESS_THROTTLE_MS))
    {
        return;
    }
    let done_bytes = view.bytes_uploaded.load(Ordering::Relaxed);
    let inflight_bytes: u64 = view
        .in_flight
        .iter()
        .fold(0u64, |acc, v| acc.saturating_add(v.load(Ordering::Relaxed)));
    let raw_current = done_bytes
        .saturating_add(inflight_bytes)
        .min(view.total_bytes);
    *peak_bytes = (*peak_bytes).max(raw_current);
    let current = *peak_bytes;
    let chunks_done = view.chunks_uploaded.load(Ordering::Relaxed);
    let elapsed = started.elapsed();
    let elapsed_ms = elapsed.as_millis().max(1);
    let bytes_per_sec =
        u64::try_from(u128::from(current).saturating_mul(1000) / elapsed_ms).unwrap_or(u64::MAX);
    let eta_secs = view
        .total_bytes
        .saturating_sub(current)
        .checked_div(bytes_per_sec)
        .unwrap_or(0);
    let pct_tenths = u128::from(current).saturating_mul(1000) / u128::from(view.total_bytes.max(1));
    *last_emit = Some(Instant::now());

    if view.emit_json {
        let event = serde_json::json!({
            "event": "upload_progress",
            "file": view.file_label,
            "chunks_done": chunks_done,
            "total_chunks": view.total_chunks,
            "bytes_uploaded": current,
            "total_bytes": view.total_bytes,
            "percent": format!("{}.{}", pct_tenths / 10, pct_tenths % 10),
            "bytes_per_sec": bytes_per_sec,
            "eta_secs": eta_secs,
        });
        if let Err(_err) = writeln!(stderr, "{event}") {}
        return;
    }
    let line = format_progress_line(
        view.file_label,
        current,
        view.total_bytes,
        pct_tenths,
        elapsed,
        eta_secs,
    );
    if view.is_tty {
        if let Err(_err) = write!(stderr, "\r\x1b[2K{line}") {}
        if let Err(_err) = stderr.flush() {}
        *tty_active = true;
    } else if let Err(_err) = writeln!(stderr, "{line}") {
    }
}

fn format_progress_line(
    file_label: &str,
    current: u64,
    total: u64,
    pct_tenths: u128,
    elapsed: Duration,
    eta_secs: u64,
) -> String {
    const MIB: u128 = 1024 * 1024;
    let cur_mib = u128::from(current).saturating_mul(10) / MIB;
    let tot_mib = u128::from(total).saturating_mul(10) / MIB;
    let speed = format_mib_per_sec(current, elapsed);
    let eta = format_eta(eta_secs);
    format!(
        "Uploading {file_label}: {}.{} MiB / {}.{} MiB ({}.{}%, {speed}, ETA {eta})",
        cur_mib / 10,
        cur_mib % 10,
        tot_mib / 10,
        tot_mib % 10,
        pct_tenths / 10,
        pct_tenths % 10,
    )
}

fn format_eta(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

fn verify_contiguous_coverage(ranges: &mut [(u64, u64)], file_size: u64) -> Result<(), AscError> {
    ranges.sort_unstable();
    let Some(&(first_start, mut cursor)) = ranges.first() else {
        return Err(AscError::InvalidUploadOperation {
            message: String::from("Apple returned zero uploadOperations"),
        });
    };
    if first_start != 0 {
        return Err(AscError::InvalidUploadOperation {
            message: format!("uploadOperations leave leading gap [0..{first_start})"),
        });
    }
    for &(start, end) in ranges.iter().skip(1) {
        if start < cursor {
            return Err(AscError::InvalidUploadOperation {
                message: format!(
                    "uploadOperations overlap at byte offset {start} (previous end {cursor})"
                ),
            });
        }
        if start > cursor {
            return Err(AscError::InvalidUploadOperation {
                message: format!("uploadOperations leave byte gap [{cursor}..{start})"),
            });
        }
        cursor = end;
    }
    if cursor != file_size {
        return Err(AscError::InvalidUploadOperation {
            message: format!(
                "uploadOperations cover [0..{cursor}), leaving missing tail [{cursor}..{file_size})"
            ),
        });
    }
    Ok(())
}

fn build_api_agent(config: &AscClientConfig, allow_loopback_http: bool) -> ureq::Agent {
    let agent_config = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(config.connect_timeout_secs)))
        .timeout_recv_response(Some(Duration::from_secs(config.recv_timeout_secs)))
        .timeout_recv_body(Some(Duration::from_secs(config.recv_timeout_secs)))
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .https_only(!allow_loopback_http)
        .user_agent(format!("xtoolbox/{}", env!("CARGO_PKG_VERSION")))
        .accept("application/json")
        .accept_encoding("gzip")
        .build();
    ureq::Agent::new_with_config(agent_config)
}

fn build_put_agent(config: &AscClientConfig, allow_loopback_http: bool) -> ureq::Agent {
    let agent_config = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(config.connect_timeout_secs)))
        .timeout_send_body(Some(Duration::from_secs(config.chunk_send_timeout_secs)))
        .timeout_recv_response(Some(Duration::from_secs(config.recv_timeout_secs)))
        .timeout_recv_body(Some(Duration::from_secs(config.recv_timeout_secs)))
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .https_only(!allow_loopback_http)
        .output_buffer_size(STREAM_BUFFER_BYTES)
        .user_agent(AutoHeaderValue::None)
        .accept(AutoHeaderValue::None)
        .accept_encoding(AutoHeaderValue::None)
        .build();
    ureq::Agent::new_with_config(agent_config)
}

/// Returns `true` only when `url` is a valid `http://` loopback authority without userinfo.
#[must_use]
pub fn is_loopback_http_url(url: &str) -> bool {
    if url
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let Some(rest) = strip_prefix_ascii_ci(url, "http://") else {
        return false;
    };
    let Some(host) = extract_authority_host(rest) else {
        return false;
    };
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

fn strip_prefix_ascii_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let head = input.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        input.get(prefix.len()..)
    } else {
        None
    }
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
        Some((host, port))
            if !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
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

fn normalize_base_url(raw: &str) -> Result<(String, bool), AscError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.contains(['?', '#']) {
        return Err(AscError::InvalidConfig {
            message: String::from("base URL must not include a query or fragment"),
        });
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(AscError::InvalidConfig {
            message: String::from("base URL contains whitespace or control characters"),
        });
    }
    if let Some(rest) = strip_prefix_ascii_ci(trimmed, "https://") {
        if extract_authority_host(rest).is_none() {
            return Err(AscError::InvalidConfig {
                message: String::from("base URL host is empty or invalid"),
            });
        }
        return Ok((trimmed.to_owned(), false));
    }
    if is_loopback_http_url(trimmed) {
        return Ok((trimmed.to_owned(), true));
    }
    Err(AscError::InsecureUrl {
        message: String::from("base URL must use https:// (or loopback http:// for tests)"),
    })
}

fn validate_presigned_url(url: &str, allow_loopback_http: bool) -> Result<(), AscError> {
    if url
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(AscError::InsecureUrl {
            message: String::from(
                "presigned upload URL contains disallowed whitespace/control chars",
            ),
        });
    }
    if let Some(rest) = strip_prefix_ascii_ci(url, "https://")
        && extract_authority_host(rest).is_some()
    {
        return Ok(());
    }
    if allow_loopback_http && is_loopback_http_url(url) {
        return Ok(());
    }
    Err(AscError::InsecureUrl {
        message: String::from("presigned upload URL must use https://"),
    })
}

fn validate_poll_mode(poll: PollMode) -> Result<(), AscError> {
    if let PollMode::Enabled {
        max_attempts,
        interval_secs,
    } = poll
    {
        if max_attempts == 0 || max_attempts > MAX_POLL_ITERATIONS {
            return Err(AscError::InvalidConfig {
                message: format!(
                    "poll_max must be between 1 and {MAX_POLL_ITERATIONS}, got {max_attempts}"
                ),
            });
        }
        if interval_secs > MAX_POLL_INTERVAL_SECS {
            return Err(AscError::InvalidConfig {
                message: format!(
                    "poll_interval_secs must be <= {MAX_POLL_INTERVAL_SECS}, got {interval_secs}"
                ),
            });
        }
    }
    Ok(())
}

fn apply_presigned_headers(
    mut req: ureq::RequestBuilder<ureq::typestate::WithBody>,
    op: &UploadOperation,
) -> Result<ureq::RequestBuilder<ureq::typestate::WithBody>, ChunkAttemptError> {
    let mut has_content_length = false;
    for header in &op.request_headers {
        let name = header.name.trim();
        let lower = name.to_ascii_lowercase();
        if lower == "transfer-encoding" {
            return Err(ChunkAttemptError::Fatal(AscError::InvalidUploadOperation {
                message: String::from(
                    "presigned uploadOperation contains unsupported Transfer-Encoding header",
                ),
            }));
        }
        if lower == "content-length" {
            let declared = header.value.expose().trim().parse::<u64>().map_err(|_| {
                ChunkAttemptError::Fatal(AscError::InvalidUploadOperation {
                    message: String::from("presigned Content-Length header is invalid"),
                })
            })?;
            if declared != op.length {
                return Err(ChunkAttemptError::Fatal(AscError::InvalidUploadOperation {
                    message: format!(
                        "presigned Content-Length {declared} != operation length {}",
                        op.length
                    ),
                }));
            }
            has_content_length = true;
        }
        req = req.header(name, header.value.expose());
    }
    if !has_content_length {
        req = req.header("Content-Length", op.length.to_string());
    }
    Ok(req)
}

fn build_api_plan_headers(auth_summary: &RedactedAuthSummary) -> Vec<RedactedHeader> {
    vec![
        RedactedHeader {
            name: auth_summary.header_name.to_owned(),
            value: auth_summary.header_preview.clone(),
        },
        RedactedHeader {
            name: String::from("Accept-Encoding"),
            value: String::from("gzip"),
        },
    ]
}

fn build_put_plan_step() -> PlannedRequest {
    let put_note = "Raw file bytes streamed per uploadOperations with zero injected Content-Encoding or Accept-Encoding";
    planned_req(
        "upload_chunks",
        "PUT",
        String::from("<PRESIGNED_UPLOAD_OPERATION_URL_REDACTED>"),
        &[RedactedHeader {
            name: String::from("Content-Length"),
            value: String::from("<CHUNK_LENGTH>"),
        }],
        None,
        Some(String::from(put_note)),
    )
}

fn planned_req(
    step: &'static str,
    method: &'static str,
    url: String,
    headers: &[RedactedHeader],
    body: Option<serde_json::Value>,
    note: Option<String>,
) -> PlannedRequest {
    PlannedRequest {
        step,
        method,
        url,
        headers: headers.to_vec(),
        body,
        note,
    }
}

fn build_upload_request_json(app_id: &str, ipa: &IpaMetadata) -> serde_json::Value {
    serde_json::json!({
        "data": {
            "type": "buildUploads",
            "attributes": {
                "cfBundleShortVersionString": ipa.short_version,
                "cfBundleVersion": ipa.bundle_version,
                "platform": ipa.platform.as_api_str(),
            },
            "relationships": {
                "app": {
                    "data": {
                        "type": "apps",
                        "id": app_id,
                    }
                }
            }
        }
    })
}

struct FileSpec<'a> {
    asset_type: &'static str,
    file_name: &'a str,
    file_size: u64,
    uti: &'a str,
    checksums: &'a FileChecksums,
}

enum ExistingFileMatch {
    AlreadyUploaded(String),
    Pending {
        id: String,
        ops: Vec<UploadOperation>,
    },
}

fn uses_provider_workflow(auth: &AuthMode, base_url: &str) -> bool {
    matches!(auth, AuthMode::Asp(_) | AuthMode::AspDryRun(_))
        || base_url.contains("/iris/provider/")
}

fn build_uploads_lookup_url(base_url: &str, app_id: &str, ipa: &IpaMetadata) -> String {
    format!(
        "{base_url}/apps/{app_id}/buildUploads?include=assetFile,assetDescriptionFile&\
         filter[cfBundleVersion]={}&filter[cfBundleShortVersionString]={}&filter[platform]={}",
        percent_encode_component(&ipa.bundle_version),
        percent_encode_component(&ipa.short_version),
        ipa.platform.as_api_str(),
    )
}

fn build_poll_url(base_url: &str, build_upload_id: &str, provider_workflow: bool) -> String {
    if provider_workflow {
        format!("{base_url}/buildUploads/{build_upload_id}?include=assetFile,assetDescriptionFile")
    } else {
        format!("{base_url}/buildUploads/{build_upload_id}")
    }
}

fn index_included_files(
    value: &serde_json::Value,
    secrets: &[&str],
) -> BTreeMap<String, serde_json::Value> {
    let mut out = BTreeMap::new();
    let Some(items) = value.get("included").and_then(serde_json::Value::as_array) else {
        return out;
    };
    for item in items {
        let is_file = item
            .get("type")
            .and_then(serde_json::Value::as_str)
            .is_none_or(|t| t == "buildUploadFiles");
        if is_file
            && let Some(id) = item.get("id").and_then(serde_json::Value::as_str)
            && valid_response_token(id, secrets)
        {
            out.insert(id.to_owned(), item.clone());
        }
    }
    out
}

fn match_open_build_upload(
    item: &serde_json::Value,
    ipa: &IpaMetadata,
    secrets: &[&str],
) -> Option<String> {
    let id = item
        .get("id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| valid_response_token(id, secrets))?;
    let attrs = item.get("attributes")?;
    if let Some(ver) = attrs
        .get("cfBundleVersion")
        .and_then(serde_json::Value::as_str)
        && ver != ipa.bundle_version
    {
        return None;
    }
    if let Some(short) = attrs
        .get("cfBundleShortVersionString")
        .and_then(serde_json::Value::as_str)
        && short != ipa.short_version
    {
        return None;
    }
    if let Some(plat) = attrs.get("platform").and_then(serde_json::Value::as_str)
        && plat != ipa.platform.as_api_str()
    {
        return None;
    }
    let state = extract_item_state(attrs);
    if matches!(
        state.as_deref(),
        Some("COMPLETE" | "PROCESSING" | "FAILED" | "INVALID")
    ) {
        return None;
    }
    Some(id.to_owned())
}

fn extract_item_state(attrs: &serde_json::Value) -> Option<String> {
    match attrs.get("state") {
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(serde_json::Value::Object(map)) => map
            .get("state")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        _ => None,
    }
}

fn match_existing_file(
    files: &[serde_json::Value],
    included: &BTreeMap<String, serde_json::Value>,
    spec: &FileSpec<'_>,
    secrets: &[&str],
) -> Result<Option<ExistingFileMatch>, AscError> {
    for item in files {
        let Some(attrs) = item.get("attributes") else {
            continue;
        };
        let matches_type = attrs
            .get("assetType")
            .and_then(serde_json::Value::as_str)
            .map_or_else(
                || {
                    attrs
                        .get("uti")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|u| u == spec.uti)
                },
                |t| t == spec.asset_type,
            );
        if !matches_type {
            continue;
        }
        let id = item
            .get("id")
            .and_then(serde_json::Value::as_str)
            .filter(|id| valid_response_token(id, secrets))
            .ok_or_else(|| AscError::InvalidResponse {
                operation: "lookup buildUploadFiles",
                message: String::from("existing buildUploadFile missing valid id"),
            })?
            .to_owned();
        if let Some(size) = attrs.get("fileSize").and_then(serde_json::Value::as_u64)
            && size != spec.file_size
        {
            return Err(AscError::InvalidUploadOperation {
                message: format!(
                    "existing {} reservation '{id}' has fileSize {size} != local file size {}; \
                     increment CFBundleVersion for a new buildUpload",
                    spec.asset_type, spec.file_size
                ),
            });
        }
        let delivery_state = attrs
            .get("assetDeliveryState")
            .and_then(|s| s.get("state"))
            .and_then(serde_json::Value::as_str);
        if attrs.get("uploaded").and_then(serde_json::Value::as_bool) == Some(true)
            || matches!(delivery_state, Some("UPLOAD_COMPLETE" | "COMPLETE"))
        {
            return Ok(Some(ExistingFileMatch::AlreadyUploaded(id)));
        }
        let ops_val = attrs.get("uploadOperations").or_else(|| {
            included
                .get(&id)
                .and_then(|inc| inc.pointer("/attributes/uploadOperations"))
        });
        if let Some(raw_ops) = ops_val {
            let ops: Vec<UploadOperation> =
                serde_json::from_value(raw_ops.clone()).map_err(|_| AscError::InvalidResponse {
                    operation: "lookup buildUploadFiles",
                    message: String::from("malformed existing uploadOperations structure"),
                })?;
            if !ops.is_empty() {
                return Ok(Some(ExistingFileMatch::Pending { id, ops }));
            }
        }
    }
    Ok(None)
}

fn extract_upload_operations(
    value: &mut serde_json::Value,
) -> Result<Vec<UploadOperation>, AscError> {
    let ops_val = value
        .pointer_mut("/data/attributes/uploadOperations")
        .map(serde_json::Value::take)
        .ok_or_else(|| AscError::InvalidResponse {
            operation: "reserve buildUploadFile",
            message: String::from("missing data.attributes.uploadOperations"),
        })?;
    serde_json::from_value(ops_val).map_err(|_| AscError::InvalidResponse {
        operation: "reserve buildUploadFile",
        message: String::from("malformed uploadOperations entry structure"),
    })
}

fn append_container_plan(
    planned: &mut Vec<PlannedRequest>,
    base: &str,
    app_id: &str,
    ipa: &IpaMetadata,
    headers: &[RedactedHeader],
    provider_workflow: bool,
) {
    if provider_workflow {
        planned.push(planned_req(
            "lookup_existing_build_upload",
            "GET",
            build_uploads_lookup_url(base, app_id, ipa),
            headers,
            None,
            None,
        ));
    }
    planned.push(planned_req(
        "create_build_upload",
        "POST",
        format!("{base}/buildUploads"),
        headers,
        Some(build_upload_request_json(app_id, ipa)),
        None,
    ));
    if provider_workflow {
        planned.push(planned_req(
            "lookup_build_upload_files",
            "GET",
            format!("{base}/buildUploads/<BUILD_UPLOAD_ID>/buildUploadFiles"),
            headers,
            None,
            None,
        ));
    }
}

fn append_asset_plan(
    planned: &mut Vec<PlannedRequest>,
    base: &str,
    ipa: &IpaMetadata,
    headers: &[RedactedHeader],
    checksum_algo: ChecksumAlgorithm,
    use_composite: bool,
) {
    planned.push(planned_req(
        "reserve_build_upload_file",
        "POST",
        format!("{base}/buildUploadFiles"),
        headers,
        Some(build_upload_file_request_json("<BUILD_UPLOAD_ID>", ipa)),
        None,
    ));
    planned.push(build_put_plan_step());
    let commit_body = commit_upload_file_request_json(
        "<BUILD_UPLOAD_FILE_ID>",
        checksum_algo,
        &ipa.checksums,
        use_composite,
    );
    planned.push(planned_req(
        "commit_build_upload_file",
        "PATCH",
        format!("{base}/buildUploadFiles/<BUILD_UPLOAD_FILE_ID>"),
        headers,
        Some(commit_body),
        None,
    ));
}

fn append_asset_desc_plan(
    planned: &mut Vec<PlannedRequest>,
    base: &str,
    headers: &[RedactedHeader],
    desc: &AssetDescriptionUpload,
    checksum_algo: ChecksumAlgorithm,
    use_composite: bool,
) {
    let spec = FileSpec {
        asset_type: "ASSET_DESCRIPTION",
        file_name: &desc.metadata.file_name,
        file_size: desc.metadata.file_size,
        uti: &desc.metadata.uti,
        checksums: &desc.metadata.checksums,
    };
    planned.push(planned_req(
        "reserve_asset_description_file",
        "POST",
        format!("{base}/buildUploadFiles"),
        headers,
        Some(build_upload_file_spec_json("<BUILD_UPLOAD_ID>", &spec)),
        None,
    ));
    planned.push(build_put_plan_step());
    planned.push(planned_req(
        "commit_asset_description_file",
        "PATCH",
        format!("{base}/buildUploadFiles/<ASSET_DESCRIPTION_FILE_ID>"),
        headers,
        Some(commit_upload_file_request_json(
            "<ASSET_DESCRIPTION_FILE_ID>",
            checksum_algo,
            &desc.metadata.checksums,
            use_composite,
        )),
        None,
    ));
}

fn build_upload_file_request_json(build_upload_id: &str, ipa: &IpaMetadata) -> serde_json::Value {
    let spec = FileSpec {
        asset_type: "ASSET",
        file_name: &ipa.file_name,
        file_size: ipa.file_size,
        uti: "com.apple.ipa",
        checksums: &ipa.checksums,
    };
    build_upload_file_spec_json(build_upload_id, &spec)
}

fn build_upload_file_spec_json(build_upload_id: &str, spec: &FileSpec<'_>) -> serde_json::Value {
    serde_json::json!({
        "data": {
            "type": "buildUploadFiles",
            "attributes": {
                "assetType": spec.asset_type,
                "fileName": spec.file_name,
                "fileSize": spec.file_size,
                "uti": spec.uti,
            },
            "relationships": {
                "buildUpload": {
                    "data": {
                        "type": "buildUploads",
                        "id": build_upload_id,
                    }
                }
            }
        }
    })
}

fn commit_upload_file_request_json(
    file_id: &str,
    algo: ChecksumAlgorithm,
    checksums: &FileChecksums,
    use_composite: bool,
) -> serde_json::Value {
    let mut source_checksums = serde_json::json!({
        "file": {
            "algorithm": algo.as_api_str(),
            "hash": algo.select_hash(checksums),
        }
    });
    if use_composite && let Some(obj) = source_checksums.as_object_mut() {
        obj.insert(
            String::from("composite"),
            serde_json::json!({
                "algorithm": "MD5",
                "hash": checksums.composite_md5,
            }),
        );
    }
    serde_json::json!({
        "data": {
            "type": "buildUploadFiles",
            "id": file_id,
            "attributes": {
                "uploaded": true,
                "sourceFileChecksums": source_checksums,
            }
        }
    })
}

fn emit_step(stderr: &mut dyn Write, emit_json: bool, step: &str, args: fmt::Arguments<'_>) {
    if emit_json {
        let ev = serde_json::json!({
            "event": step,
            "message": format!("xtoolbox upload: {args}"),
        });
        if let Err(_err) = writeln!(stderr, "{ev}") {}
    } else {
        write_line(stderr, args);
    }
}

fn emit_poll_status(
    stderr: &mut dyn Write,
    emit_json: bool,
    status: &BuildUploadStatus,
    attempt: u32,
    max_attempts: u32,
) {
    if emit_json {
        let ev = serde_json::json!({
            "event": "poll_status",
            "build_upload_id": status.build_upload_id,
            "attempt": attempt,
            "max_attempts": max_attempts,
            "state": status.state,
            "infos": status.infos.len(),
            "warnings": status.warnings.len(),
            "errors": status.errors.len(),
        });
        if let Err(_err) = writeln!(stderr, "{ev}") {}
    } else {
        write_line(
            stderr,
            format_args!(
                "Poll {attempt}/{max_attempts}: state={} (infos={}, warnings={}, errors={})",
                status.state,
                status.infos.len(),
                status.warnings.len(),
                status.errors.len()
            ),
        );
    }
}

// Resource IDs become path segments and progress messages. Reject reflected
// credentials and URL syntax before using them in either place.
fn valid_response_token(value: &str, secrets: &[&str]) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && !secrets.iter().any(|secret| value.contains(secret))
}

fn extract_json_api_id(
    value: &serde_json::Value,
    operation: &'static str,
    secrets: &[&str],
) -> Result<String, AscError> {
    value
        .get("data")
        .and_then(|d| d.get("id"))
        .and_then(serde_json::Value::as_str)
        .filter(|id| valid_response_token(id, secrets))
        .map(str::to_owned)
        .ok_or_else(|| AscError::InvalidResponse {
            operation,
            message: String::from("missing or invalid data.id"),
        })
}

fn parse_build_upload_status(
    build_upload_id: &str,
    value: &serde_json::Value,
    polls_executed: u32,
    secrets: &[&str],
) -> Result<BuildUploadStatus, AscError> {
    let attrs = value
        .get("data")
        .and_then(|d| d.get("attributes"))
        .ok_or_else(|| AscError::InvalidResponse {
            operation: "poll buildUpload",
            message: String::from("missing data.attributes"),
        })?;
    let state_field = attrs
        .get("state")
        .ok_or_else(|| AscError::InvalidResponse {
            operation: "poll buildUpload",
            message: String::from("missing data.attributes.state"),
        })?;

    let (state, detail_container) = match state_field {
        serde_json::Value::String(s) => (s.clone(), attrs),
        serde_json::Value::Object(map) => {
            let state_str = map
                .get("state")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| AscError::InvalidResponse {
                    operation: "poll buildUpload",
                    message: String::from("missing data.attributes.state.state"),
                })?;
            (state_str.to_owned(), state_field)
        }
        _ => {
            return Err(AscError::InvalidResponse {
                operation: "poll buildUpload",
                message: String::from("data.attributes.state must be string or object"),
            });
        }
    };

    if !valid_response_token(&state, secrets) {
        return Err(AscError::InvalidResponse {
            operation: "poll buildUpload",
            message: String::from("invalid build upload state"),
        });
    }
    Ok(BuildUploadStatus {
        build_upload_id: build_upload_id.to_owned(),
        state,
        infos: parse_state_details(
            detail_container.get("infos").or_else(|| attrs.get("infos")),
            secrets,
        ),
        warnings: parse_state_details(
            detail_container
                .get("warnings")
                .or_else(|| attrs.get("warnings")),
            secrets,
        ),
        errors: parse_state_details(
            detail_container
                .get("errors")
                .or_else(|| attrs.get("errors")),
            secrets,
        ),
        polls_executed,
    })
}

fn parse_state_details(raw: Option<&serde_json::Value>, secrets: &[&str]) -> Vec<StateDetail> {
    let Some(items) = raw.and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let code = item
            .get("code")
            .and_then(serde_json::Value::as_str)
            .map(|s| sanitize_diagnostic_text(s, secrets));
        let description = item
            .get("description")
            .or_else(|| item.get("detail"))
            .or_else(|| item.get("title"))
            .and_then(serde_json::Value::as_str)
            .map(|s| sanitize_diagnostic_text(s, secrets));
        out.push(StateDetail { code, description });
    }
    out
}

fn format_api_error(bytes: &[u8], secrets: &[&str]) -> String {
    if bytes.is_empty() {
        return String::from("empty error response");
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes)
        && let Some(errors) = val.get("errors").and_then(serde_json::Value::as_array)
        && !errors.is_empty()
    {
        let mut parts = Vec::with_capacity(errors.len().min(5));
        for err in errors.iter().take(5) {
            let code = err
                .get("code")
                .and_then(serde_json::Value::as_str)
                .map_or_else(
                    || String::from("UNKNOWN"),
                    |s| sanitize_diagnostic_text(s, secrets),
                );
            let title = err
                .get("title")
                .and_then(serde_json::Value::as_str)
                .map_or_else(String::new, |s| sanitize_diagnostic_text(s, secrets));
            let detail = err
                .get("detail")
                .and_then(serde_json::Value::as_str)
                .map_or_else(String::new, |s| sanitize_diagnostic_text(s, secrets));
            parts.push(format!("[{code}] {title}: {detail}"));
        }
        return parts.join("; ");
    }
    String::from("non-JSON API error response")
}

fn sanitize_diagnostic_text(raw: &str, secrets: &[&str]) -> String {
    // Discard the entire field before truncation, including repeated credentials
    // and signed URLs that can otherwise leave a partial token in diagnostics.
    let sensitive = [
        "bearer ",
        "myacinfo=",
        "itctx=",
        "authorization:",
        "cookie:",
        "://",
        "private key",
        "x-apple-upload-token",
        "adcdownloadauth=",
    ];
    let lowercase = zeroize::Zeroizing::new(raw.to_ascii_lowercase());
    if secrets.iter().any(|secret| raw.contains(secret))
        || raw.contains("eyJ")
        || sensitive.iter().any(|marker| lowercase.contains(marker))
    {
        return "[REDACTED]".into();
    }
    raw.chars()
        .take(240)
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn map_chunk_transport_error(err: &ureq::Error) -> ChunkAttemptError {
    let (retryable, message) = classify_ureq_error(err);
    let asc = AscError::HttpTransport {
        operation: "chunk PUT",
        message,
    };
    if retryable {
        ChunkAttemptError::Retryable(asc)
    } else {
        ChunkAttemptError::Fatal(asc)
    }
}

fn map_api_transport_error(err: &ureq::Error, operation: &'static str) -> ApiAttemptError {
    let (retryable, message) = classify_ureq_error(err);
    let asc = AscError::HttpTransport { operation, message };
    if retryable {
        ApiAttemptError::Retryable(asc)
    } else {
        ApiAttemptError::Fatal(asc)
    }
}

fn classify_ureq_error(err: &ureq::Error) -> (bool, String) {
    // Transport errors can include the full request URI or headers.
    let (retry, message) = match err {
        ureq::Error::Timeout(_) => (true, "request timed out"),
        ureq::Error::Io(_) => (true, "I/O error"),
        ureq::Error::ConnectionFailed => (true, "connection failed"),
        ureq::Error::HostNotFound => (false, "host not found"),
        ureq::Error::Protocol(_) => (true, "HTTP protocol error"),
        ureq::Error::BadUri(_) => (false, "invalid URI"),
        ureq::Error::Tls(_) => (false, "TLS error"),
        _ => (false, "HTTP transport error"),
    };
    (retry, message.to_owned())
}

const fn is_retryable_status(status: u16) -> bool {
    status == 408 || status == 429 || (status >= 500 && status < 600)
}

fn sleep_retry_backoff(base_ms: u64, attempt: u32, max_attempts: u32) {
    if attempt < max_attempts && base_ms > 0 {
        let delay_ms = base_ms.saturating_mul(u64::from(attempt));
        thread::sleep(Duration::from_millis(delay_ms));
    }
}

fn write_line(writer: &mut dyn Write, args: fmt::Arguments<'_>) {
    if let Err(_err) = writeln!(writer, "xtoolbox upload: {args}") {}
}

fn percent_encode_component(raw: &str) -> String {
    const HEX_UPPER: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
    ];
    let mut out = String::with_capacity(raw.len());
    for &byte in raw.as_bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            if let Some(&hi) = HEX_UPPER.get(usize::from(byte >> 4)) {
                out.push(hi);
            }
            if let Some(&lo) = HEX_UPPER.get(usize::from(byte & 0x0f)) {
                out.push(lo);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p256::SecretKey;
    use p256::ecdsa::signature::Verifier as _;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    use tempfile::TempDir;
    use zip::CompressionMethod;
    use zip::write::{SimpleFileOptions, ZipWriter};

    use super::*;
    use crate::upload::auth::{AscJwtGenerator, AscKey, IrisSession};
    use crate::upload::ipa::{SignaturePolicy, inspect_ipa};

    #[derive(Clone)]
    struct RecordedRequest {
        method: String,
        target: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    struct MockResponse {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockResponse {
        fn json(status: u16, val: &serde_json::Value) -> Self {
            Self {
                status,
                headers: vec![(
                    String::from("Content-Type"),
                    String::from("application/json"),
                )],
                body: serde_json::to_vec(val).unwrap(),
            }
        }
    }

    fn read_http_request(stream: &mut TcpStream) -> RecordedRequest {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        reader.read_line(&mut req_line).unwrap();
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap().to_owned();
        let target = parts.next().unwrap().to_owned();

        let mut headers = BTreeMap::new();
        let mut content_length: usize = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
            if let Some((name, val)) = line.split_once(':') {
                let lower = name.trim().to_ascii_lowercase();
                let trimmed_val = val.trim().to_owned();
                if lower == "content-length" {
                    content_length = trimmed_val.parse().unwrap();
                }
                headers.insert(lower, trimmed_val);
            }
        }
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body).unwrap();
        RecordedRequest {
            method,
            target,
            headers,
            body,
        }
    }

    fn write_http_response(stream: &mut TcpStream, resp: MockResponse) {
        let reason = match resp.status {
            200 => "OK",
            201 => "Created",
            422 => "Unprocessable Entity",
            503 => "Service Unavailable",
            _ => "Status",
        };
        let mut raw = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
            resp.status,
            resp.body.len()
        );
        for (name, val) in resp.headers {
            raw.push_str(&name);
            raw.push_str(": ");
            raw.push_str(&val);
            raw.push_str("\r\n");
        }
        raw.push_str("\r\n");
        if let Err(_err) = stream
            .write_all(raw.as_bytes())
            .and_then(|()| stream.write_all(&resp.body))
            .and_then(|()| stream.flush())
        {}
    }

    fn spawn_loopback_server<F>(
        expected_requests: usize,
        handler: F,
    ) -> (
        String,
        Arc<Mutex<Vec<RecordedRequest>>>,
        thread::JoinHandle<()>,
    )
    where
        F: Fn(&RecordedRequest) -> MockResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_bg = Arc::clone(&recorded);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            let mut workers = Vec::with_capacity(expected_requests);
            for _ in 0..expected_requests {
                let (mut stream, _) = listener.accept().unwrap();
                let rec = Arc::clone(&recorded_bg);
                let h = Arc::clone(&handler);
                workers.push(thread::spawn(move || {
                    let req = read_http_request(&mut stream);
                    let resp = h(&req);
                    rec.lock().unwrap().push(req);
                    write_http_response(&mut stream, resp);
                }));
            }
            for w in workers {
                w.join().unwrap();
            }
        });
        (format!("http://{addr}"), recorded, handle)
    }

    fn build_large_test_ipa(dir: &TempDir) -> PathBuf {
        let path = dir.path().join("Throwaway.ipa");
        let file = File::create(&path).unwrap();
        let mut writer = ZipWriter::new(file);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        let mut dict = plist::Dictionary::new();
        dict.insert(
            String::from("CFBundleIdentifier"),
            plist::Value::String(String::from("dev.stackflip.Throwaway")),
        );
        dict.insert(
            String::from("CFBundleShortVersionString"),
            plist::Value::String(String::from("1.0.0")),
        );
        dict.insert(
            String::from("CFBundleVersion"),
            plist::Value::String(String::from("99")),
        );
        dict.insert(
            String::from("DTPlatformName"),
            plist::Value::String(String::from("iphoneos")),
        );
        let mut plist_bytes = Vec::new();
        plist::to_writer_xml(&mut plist_bytes, &dict).unwrap();

        writer
            .start_file("Payload/Throwaway.app/Info.plist", options)
            .unwrap();
        writer.write_all(&plist_bytes).unwrap();
        writer
            .start_file(
                "Payload/Throwaway.app/_CodeSignature/CodeResources",
                options,
            )
            .unwrap();
        writer.write_all(b"<plist/>").unwrap();
        writer
            .start_file("Payload/Throwaway.app/embedded.mobileprovision", options)
            .unwrap();
        writer.write_all(b"prov").unwrap();

        let payload: Vec<u8> = (0..180_000u32)
            .map(|i| ((i * 31 + 7) % 251) as u8)
            .collect();
        writer
            .start_file(
                "Payload/Throwaway.app/Throwaway",
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .unwrap();
        writer.write_all(&payload).unwrap();
        writer.finish().unwrap();
        path
    }

    fn test_v1_auth() -> (String, AscJwtGenerator, VerifyingKey) {
        test_key(Some("11111111-2222-3333-4444-555555555555"))
    }

    fn test_key(issuer: Option<&str>) -> (String, AscJwtGenerator, VerifyingKey) {
        let scalar = [0x33u8; 32];
        let secret = SecretKey::from_slice(&scalar).unwrap();
        let pem = secret.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let key = AscKey::new("KEY1234567", issuer, SecretString::new(pem.clone())).unwrap();
        let jwt_gen = AscJwtGenerator::new(&key).unwrap();
        let vk = jwt_gen.verifying_key();
        (pem, jwt_gen, vk)
    }

    fn verify_bearer_jwt(auth_header: &str, vk: &VerifyingKey, individual: bool) {
        let jwt = auth_header.strip_prefix("Bearer ").unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        vk.verify(signing_input.as_bytes(), &sig).unwrap();
        let payload = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        if individual {
            assert_eq!(claims["sub"], "user");
            assert!(claims.get("iss").is_none());
        } else {
            assert!(claims.get("sub").is_none());
            assert_eq!(claims["iss"], "11111111-2222-3333-4444-555555555555");
        }
    }

    fn v1_upload_ops_json(base: &str, file_len: u64) -> serde_json::Value {
        let c0 = 70_000u64;
        let c1 = 70_000u64;
        let c2 = file_len - c0 - c1;
        let hdrs = serde_json::json!([
            {"name": "Content-Type", "value": "application/octet-stream"},
            {"name": "X-Apple-Upload-Token", "value": "secret-upload-header-val"}
        ]);
        serde_json::json!([
            {"method":"PUT","url":format!("{base}/upload/chunk/0?sig=secret-presigned-url-token"),"offset":0,"length":c0,"requestHeaders":hdrs},
            {"method":"PUT","url":format!("{base}/upload/chunk/1?sig=secret-presigned-url-token"),"offset":c0,"length":c1,"requestHeaders":hdrs},
            {"method":"PUT","url":format!("{base}/upload/chunk/2?sig=secret-presigned-url-token"),"offset":c0+c1,"length":c2,"requestHeaders":hdrs}
        ])
    }

    fn v1_mock_handler(
        base: &str,
        file_len: u64,
        chunk1_hits: &Arc<AtomicUsize>,
        poll_hits: &Arc<AtomicUsize>,
        req: &RecordedRequest,
    ) -> MockResponse {
        if req.method == "PUT" {
            let status = if req.target.starts_with("/upload/chunk/0")
                && chunk1_hits.fetch_add(1, Ordering::SeqCst) == 0
            {
                503
            } else {
                200
            };
            return MockResponse {
                status,
                headers: Vec::new(),
                body: Vec::new(),
            };
        }
        assert_eq!(
            req.headers.get("accept-encoding").map(String::as_str),
            Some("gzip")
        );
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", t) if t.starts_with("/v1/apps?") => MockResponse::json(
                200,
                &serde_json::json!({"data": [{"type": "apps", "id": "app-42", "attributes": {"bundleId": "dev.stackflip.Throwaway"}}]}),
            ),
            ("POST", "/v1/buildUploads") => MockResponse::json(
                201,
                &serde_json::json!({"data": {"type": "buildUploads", "id": "bu-100"}}),
            ),
            ("POST", "/v1/buildUploadFiles") => MockResponse::json(
                201,
                &serde_json::json!({"data": {"type": "buildUploadFiles", "id": "buf-200", "attributes": {"uploadOperations": v1_upload_ops_json(base, file_len)}}}),
            ),
            ("PATCH", "/v1/buildUploadFiles/buf-200") => MockResponse::json(
                200,
                &serde_json::json!({"data": {"type": "buildUploadFiles", "id": "buf-200"}}),
            ),
            ("GET", "/v1/buildUploads/bu-100") => {
                let state = if poll_hits.fetch_add(1, Ordering::SeqCst) == 0 {
                    "PROCESSING"
                } else {
                    "COMPLETE"
                };
                MockResponse::json(
                    200,
                    &serde_json::json!({"data": {"type": "buildUploads", "id": "bu-100", "attributes": {"state": {"state": state, "infos": [{"code": "INFO_OK", "description": "accepted"}], "warnings": [], "errors": []}}}}),
                )
            }
            _ => MockResponse::json(404, &serde_json::json!({})),
        }
    }

    #[test]
    fn public_v1_chunked_upload_with_retries_and_redaction() {
        run_v1_upload(test_v1_auth());
    }

    #[test]
    fn individual_upload_sends_verified_user_subject_without_issuer() {
        run_v1_upload(test_key(None));
    }

    fn run_v1_upload((pem, jwt_gen, vk): (String, AscJwtGenerator, VerifyingKey)) {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa_bytes = std::fs::read(&ipa_path).unwrap();
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let individual = jwt_gen.issuer_id().is_none();

        let chunk_hits = Arc::new(AtomicUsize::new(0));
        let poll_hits = Arc::new(AtomicUsize::new(0));
        let (server_url, recorded, handle) = spawn_loopback_server(10, {
            let c = Arc::clone(&chunk_hits);
            let p = Arc::clone(&poll_hits);
            let len = ipa.file_size;
            move |req| {
                let b = format!("http://{}", req.headers.get("host").unwrap());
                if req.method != "PUT" {
                    verify_bearer_jwt(&req.headers["authorization"], &vk, individual);
                }
                v1_mock_handler(&b, len, &c, &p, req)
            }
        });

        let client = AscClient::new(AscClientConfig {
            base_url: format!("{server_url}/v1"),
            concurrency: 2,
            chunk_retries_max: 3,
            retry_backoff_ms: 1,
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth = AuthMode::PublicV1(jwt_gen);
        let options = UploadOptions {
            app_id_override: None,
            checksum_algo: ChecksumAlgorithm::Sha256,
            poll: PollMode::Enabled {
                max_attempts: 4,
                interval_secs: 0,
            },
            execution: ExecutionMode::Live,
            ..UploadOptions::default()
        };
        let mut stderr_buf = Vec::new();
        let report = client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &options, &mut stderr_buf)
            .unwrap();
        handle.join().unwrap();

        assert_eq!(report.chunks_uploaded, 3);
        assert_eq!(report.bytes_uploaded, ipa.file_size);
        assert_eq!(report.final_status.as_ref().unwrap().state, "COMPLETE");
        assert_eq!(report.final_status.as_ref().unwrap().polls_executed, 2);
        verify_v1_recorded_requests(
            &recorded.lock().unwrap(),
            &ipa_bytes,
            &ipa.checksums.sha256_hex,
        );

        verify_redaction(&report, &pem, stderr_buf);
    }

    fn verify_redaction(report: &UploadReport, pem: &str, stderr_buf: Vec<u8>) {
        let report_json = serde_json::to_string(report).unwrap();
        let stderr_str = String::from_utf8(stderr_buf).unwrap();
        for forbidden in [
            pem,
            "eyJ",
            "secret-presigned-url-token",
            "secret-upload-header-val",
        ] {
            assert!(!report_json.contains(forbidden));
            assert!(!stderr_str.contains(forbidden));
        }
    }

    fn verify_v1_recorded_requests(
        reqs: &[RecordedRequest],
        ipa_bytes: &[u8],
        expected_sha256: &str,
    ) {
        let mut reconstructed = vec![0u8; ipa_bytes.len()];
        let mut seen_patch = false;
        for req in reqs {
            if req.method == "PUT" {
                assert!(!req.headers.contains_key("content-encoding"));
                assert!(!req.headers.contains_key("accept-encoding"));
                assert!(!req.headers.contains_key("transfer-encoding"));
                assert!(!req.headers.contains_key("authorization"));
                assert!(!req.headers.contains_key("cookie"));
                assert_eq!(
                    req.headers.get("x-apple-upload-token").map(String::as_str),
                    Some("secret-upload-header-val")
                );
                let offset = if req.target.starts_with("/upload/chunk/0") {
                    0
                } else if req.target.starts_with("/upload/chunk/1") {
                    70_000
                } else {
                    140_000
                };
                reconstructed[offset..offset + req.body.len()].copy_from_slice(&req.body);
            } else if req.method == "POST" && req.target == "/v1/buildUploadFiles" {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["data"]["attributes"]["assetType"], "ASSET");
                assert_eq!(body["data"]["attributes"]["uti"], "com.apple.ipa");
            } else if req.method == "PATCH" {
                seen_patch = true;
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["data"]["attributes"]["uploaded"], true);
                assert_eq!(
                    body["data"]["attributes"]["sourceFileChecksums"]["file"]["algorithm"],
                    "SHA_256"
                );
                assert_eq!(
                    body["data"]["attributes"]["sourceFileChecksums"]["file"]["hash"],
                    expected_sha256
                );
            }
        }
        assert!(seen_patch);
        assert_eq!(reconstructed, ipa_bytes);
    }

    fn iris_mock_handler(file_size: u64, req: &RecordedRequest) -> MockResponse {
        if req.method == "PUT" {
            return MockResponse {
                status: 200,
                headers: Vec::new(),
                body: Vec::new(),
            };
        }
        assert!(!req.headers.contains_key("authorization"));
        assert_eq!(
            req.headers.get("cookie").map(String::as_str),
            Some("myacinfo=secret_cookie_tok; itctx=secret_itctx_tok")
        );
        match (req.method.as_str(), req.target.as_str()) {
            ("POST", "/iris/v1/buildUploads") => MockResponse::json(
                201,
                &serde_json::json!({"data": {"type": "buildUploads", "id": "iris-bu-1"}}),
            ),
            ("POST", "/iris/v1/buildUploadFiles") => {
                let b = format!("http://{}", req.headers.get("host").unwrap());
                MockResponse::json(
                    201,
                    &serde_json::json!({"data": {"type": "buildUploadFiles", "id": "iris-f-1", "attributes": {"uploadOperations": [{"method":"PUT","url":format!("{b}/iris-put?tok=iris-secret-url"),"offset":0,"length":file_size,"requestHeaders":[]}]}}}),
                )
            }
            ("PATCH", "/iris/v1/buildUploadFiles/iris-f-1") => MockResponse::json(
                200,
                &serde_json::json!({"data": {"type": "buildUploadFiles", "id": "iris-f-1"}}),
            ),
            _ => MockResponse::json(404, &serde_json::json!({})),
        }
    }

    #[test]
    fn iris_upload_skips_app_lookup_and_uses_cookie_and_md5() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let file_size = ipa.file_size;

        let (server_url, recorded, handle) =
            spawn_loopback_server(4, move |req| iris_mock_handler(file_size, req));

        let client = AscClient::new(AscClientConfig {
            base_url: format!("{server_url}/iris/v1"),
            retry_backoff_ms: 1,
            ..AscClientConfig::default()
        })
        .unwrap();
        let cookie = SecretString::new(String::from("secret_cookie_tok"));
        let itctx = SecretString::new(String::from("secret_itctx_tok"));
        let iris = IrisSession::new(&cookie, Some(&itctx)).unwrap();
        let mut auth = AuthMode::Iris(iris);
        let options = UploadOptions {
            app_id_override: Some(String::from("999888")),
            checksum_algo: ChecksumAlgorithm::Md5,
            poll: PollMode::Disabled,
            execution: ExecutionMode::Live,
            ..UploadOptions::default()
        };
        let mut stderr_buf = Vec::new();
        let report = client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &options, &mut stderr_buf)
            .unwrap();
        handle.join().unwrap();

        let reqs = recorded.lock().unwrap();
        assert!(!reqs.iter().any(|r| r.target.contains("/apps")));
        let patch = reqs.iter().find(|r| r.method == "PATCH").unwrap();
        let patch_json: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
        assert_eq!(
            patch_json["data"]["attributes"]["sourceFileChecksums"]["file"]["algorithm"],
            "MD5"
        );
        assert_eq!(
            patch_json["data"]["attributes"]["sourceFileChecksums"]["file"]["hash"],
            ipa.checksums.md5_hex
        );

        let out_json = serde_json::to_string(&report).unwrap();
        let stderr_str = String::from_utf8(stderr_buf).unwrap();
        for secret in ["secret_cookie_tok", "secret_itctx_tok", "iris-secret-url"] {
            assert!(!out_json.contains(secret));
            assert!(!stderr_str.contains(secret));
        }
    }

    #[test]
    fn dry_run_makes_zero_network_calls_and_redacts_secrets() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();

        let (pem, jwt_gen, _) = test_v1_auth();
        let client = AscClient::new(AscClientConfig {
            base_url: format!("http://{addr}/v1"),
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth = AuthMode::PublicV1(jwt_gen);
        let options = UploadOptions {
            app_id_override: None,
            checksum_algo: ChecksumAlgorithm::Sha256,
            poll: PollMode::Enabled {
                max_attempts: 5,
                interval_secs: 1,
            },
            execution: ExecutionMode::DryRun,
            ..UploadOptions::default()
        };
        let mut stderr_buf = Vec::new();
        let report = client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &options, &mut stderr_buf)
            .unwrap();

        assert!(report.dry_run);
        assert_eq!(report.planned_requests.len(), 6);
        assert!(listener.accept().is_err());

        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains(&pem));
        assert!(!json.contains("eyJ"));
        assert!(json.contains(&ipa.checksums.sha256_hex));
        assert!(json.contains(&ipa.checksums.md5_hex));
    }

    #[test]
    fn rejects_insecure_url_and_oob_upload_op() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();

        let insecure = AscClient::new(AscClientConfig {
            base_url: String::from("http://api.example.com/v1"),
            ..AscClientConfig::default()
        })
        .unwrap_err();
        assert!(matches!(insecure, AscError::InsecureUrl { .. }));

        let (_pem, jwt_gen, _) = test_v1_auth();
        let (oob_url, _rec, handle) = spawn_loopback_server(2, move |req| {
            match req.target.as_str() {
                "/v1/buildUploads" => MockResponse::json(
                    201,
                    &serde_json::json!({"data": {"type": "buildUploads", "id": "bu-1"}}),
                ),
                "/v1/buildUploadFiles" => MockResponse::json(
                    201,
                    &serde_json::json!({"data": {"type": "buildUploadFiles", "id": "f-1", "attributes": {"uploadOperations": [{"method":"PUT","url":"https://upload.example.com/p","offset":ipa.file_size,"length":10,"requestHeaders":[]}]}}}),
                ),
                _ => MockResponse::json(404, &serde_json::json!({})),
            }
        });
        let client = AscClient::new(AscClientConfig {
            base_url: format!("{oob_url}/v1"),
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth = AuthMode::PublicV1(jwt_gen);
        let opts = UploadOptions {
            app_id_override: Some(String::from("123")),
            checksum_algo: ChecksumAlgorithm::Sha256,
            poll: PollMode::Disabled,
            execution: ExecutionMode::Live,
            ..UploadOptions::default()
        };
        let oob_err = client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &opts, &mut Vec::new())
            .unwrap_err();
        handle.join().unwrap();
        assert!(matches!(oob_err, AscError::InvalidUploadOperation { .. }));
    }

    #[test]
    fn surfaces_api_422_error_without_secret_leaks() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let (pem, jwt_gen, _) = test_v1_auth();

        let (err_url, _rec, handle) = spawn_loopback_server(1, |_| {
            MockResponse::json(
                422,
                &serde_json::json!({"errors": [{"code": "ENTITY_ERROR", "title": "Invalid Version", "detail": "bad build"}]}),
            )
        });
        let client = AscClient::new(AscClientConfig {
            base_url: format!("{err_url}/v1"),
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth = AuthMode::PublicV1(jwt_gen);
        let opts = UploadOptions {
            app_id_override: Some(String::from("123")),
            checksum_algo: ChecksumAlgorithm::Sha256,
            poll: PollMode::Disabled,
            execution: ExecutionMode::Live,
            ..UploadOptions::default()
        };
        let err = client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &opts, &mut Vec::new())
            .unwrap_err();
        handle.join().unwrap();
        assert!(matches!(err, AscError::ApiRejected { status: 422, .. }));
        let msg = err.to_string();
        assert!(msg.contains("ENTITY_ERROR"));
        assert!(!msg.contains(&pem));
        assert!(!msg.contains("eyJ"));
    }

    #[test]
    fn rejects_gapped_and_overlapping_upload_operations() {
        let client = AscClient::new(AscClientConfig::default()).unwrap();
        let mk_op = |offset: u64, length: u64| UploadOperation {
            method: String::from("PUT"),
            url: SecretString::new(String::from("https://upload.example.com/part")),
            offset,
            length,
            request_headers: Vec::new(),
        };
        let gapped = vec![mk_op(0, 50), mk_op(60, 40)];
        assert!(matches!(
            client.validate_upload_operations(&gapped, 100),
            Err(AscError::InvalidUploadOperation { .. })
        ));

        let overlapping = vec![mk_op(0, 60), mk_op(50, 50)];
        assert!(matches!(
            client.validate_upload_operations(&overlapping, 100),
            Err(AscError::InvalidUploadOperation { .. })
        ));

        let truncated = vec![mk_op(0, 50), mk_op(50, 40)];
        assert!(matches!(
            client.validate_upload_operations(&truncated, 100),
            Err(AscError::InvalidUploadOperation { .. })
        ));

        let exact = vec![mk_op(50, 50), mk_op(0, 50)];
        assert!(client.validate_upload_operations(&exact, 100).is_ok());
    }

    #[test]
    fn rejects_userinfo_at_sign_in_loopback_and_base_urls() {
        assert!(!is_loopback_http_url("http://127.0.0.1@evil.com/v1"));
        assert!(!is_loopback_http_url("http://user@127.0.0.1:8080/v1"));
        assert!(is_loopback_http_url("http://127.0.0.1:8080/v1"));

        let spoofed = AscClient::new(AscClientConfig {
            base_url: String::from("http://127.0.0.1@evil.com/v1"),
            ..AscClientConfig::default()
        })
        .unwrap_err();
        assert!(matches!(spoofed, AscError::InsecureUrl { .. }));
    }

    #[test]
    fn redacts_echoed_myacinfo_and_invalid_json_body() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let cookie_val = "secret_myacinfo_token_value";
        let iris = IrisSession::new(
            &SecretString::new(String::from(cookie_val)),
            Some(&SecretString::new(String::from("csrf-tok"))),
        )
        .unwrap();
        let (srv_url, _rec, handle) = spawn_loopback_server(2, move |req| {
            if req.target == "/iris/v1/buildUploads" {
                MockResponse::json(
                    201,
                    &serde_json::json!({"data": {"type": "buildUploads", "id": "bu-iris"}}),
                )
            } else {
                MockResponse {
                    status: 201,
                    headers: vec![(
                        String::from("Content-Type"),
                        String::from("application/json"),
                    )],
                    body: format!("not json {cookie_val}").into_bytes(),
                }
            }
        });
        let client = AscClient::new(AscClientConfig {
            base_url: format!("{srv_url}/iris/v1"),
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth = AuthMode::Iris(iris);
        let opts = UploadOptions {
            app_id_override: Some(String::from("123")),
            checksum_algo: ChecksumAlgorithm::Sha256,
            poll: PollMode::Disabled,
            execution: ExecutionMode::Live,
            ..UploadOptions::default()
        };
        let err = client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &opts, &mut Vec::new())
            .unwrap_err();
        handle.join().unwrap();
        let msg = err.to_string();
        assert!(!msg.contains(cookie_val));
        assert!(!msg.contains("not json"));
    }

    #[test]
    fn rejects_transfer_encoding_header_on_put_op() {
        let te_op = UploadOperation {
            method: String::from("PUT"),
            url: SecretString::new(String::from("https://upload.example.com/part")),
            offset: 0,
            length: 10,
            request_headers: vec![UploadHeader {
                name: String::from("Transfer-Encoding"),
                value: SecretString::new(String::from("chunked")),
            }],
        };
        let req = ureq::put("https://upload.example.com/part");
        assert!(matches!(
            apply_presigned_headers(req, &te_op),
            Err(ChunkAttemptError::Fatal(
                AscError::InvalidUploadOperation { .. }
            ))
        ));
    }

    #[test]
    fn preserves_content_and_accept_encoding_headers_on_put() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let (_pem, jwt_gen, _) = test_v1_auth();
        let (base, rec, handle) = spawn_loopback_server(4, move |req| {
            if req.method == "PUT" {
                return MockResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: Vec::new(),
                };
            }
            match req.target.as_str() {
                "/v1/buildUploads" => MockResponse::json(
                    201,
                    &serde_json::json!({"data": {"type": "buildUploads", "id": "bu-enc"}}),
                ),
                "/v1/buildUploadFiles" => MockResponse::json(
                    201,
                    &serde_json::json!({
                        "data": {"type": "buildUploadFiles", "id": "buf-enc", "attributes": {"uploadOperations": [{
                            "method": "PUT",
                            "url": format!("http://{}/put/0", req.headers.get("host").unwrap()),
                            "offset": 0,
                            "length": ipa.file_size,
                            "requestHeaders": [
                                {"name": "Content-Encoding", "value": "identity"},
                                {"name": "Accept-Encoding", "value": "identity"}
                            ]
                        }]}}
                    }),
                ),
                "/v1/buildUploadFiles/buf-enc" => {
                    MockResponse::json(200, &serde_json::json!({"data": {"id": "buf-enc"}}))
                }
                _ => MockResponse::json(404, &serde_json::json!({})),
            }
        });
        let client = AscClient::new(AscClientConfig {
            base_url: format!("{base}/v1"),
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth = AuthMode::PublicV1(jwt_gen);
        let opts = UploadOptions {
            app_id_override: Some(String::from("123")),
            checksum_algo: ChecksumAlgorithm::Sha256,
            poll: PollMode::Disabled,
            execution: ExecutionMode::Live,
            ..UploadOptions::default()
        };
        client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &opts, &mut Vec::new())
            .unwrap();
        handle.join().unwrap();
        let reqs = rec.lock().unwrap();
        let put_req = reqs.iter().find(|r| r.method == "PUT").unwrap();
        assert_eq!(
            put_req.headers.get("content-encoding").map(String::as_str),
            Some("identity")
        );
        assert_eq!(
            put_req.headers.get("accept-encoding").map(String::as_str),
            Some("identity")
        );
    }

    #[test]
    fn poll_max_one_performs_single_get_without_extra_poll() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let (_pem, jwt_gen, _) = test_v1_auth();
        let poll_hits = Arc::new(AtomicUsize::new(0));
        let poll_hits_srv = Arc::clone(&poll_hits);
        let (base, _rec, handle) = spawn_loopback_server(5, move |req| {
            if req.method == "PUT" {
                return MockResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: Vec::new(),
                };
            }
            match (req.method.as_str(), req.target.as_str()) {
                ("POST", "/v1/buildUploads") => MockResponse::json(
                    201,
                    &serde_json::json!({"data": {"type": "buildUploads", "id": "bu-p1"}}),
                ),
                ("POST", "/v1/buildUploadFiles") => MockResponse::json(
                    201,
                    &serde_json::json!({
                        "data": {"type": "buildUploadFiles", "id": "buf-p1", "attributes": {"uploadOperations": [{
                            "method": "PUT",
                            "url": format!("http://{}/put/0", req.headers.get("host").unwrap()),
                            "offset": 0,
                            "length": ipa.file_size,
                            "requestHeaders": []
                        }]}}
                    }),
                ),
                ("PATCH", "/v1/buildUploadFiles/buf-p1") => {
                    MockResponse::json(200, &serde_json::json!({"data": {"id": "buf-p1"}}))
                }
                ("GET", "/v1/buildUploads/bu-p1") => {
                    poll_hits_srv.fetch_add(1, Ordering::SeqCst);
                    MockResponse::json(
                        200,
                        &serde_json::json!({"data": {"id": "bu-p1", "attributes": {"state": {"state": "AWAITING_UPLOAD", "infos": [], "warnings": [], "errors": []}}}}),
                    )
                }
                _ => MockResponse::json(404, &serde_json::json!({})),
            }
        });
        let client = AscClient::new(AscClientConfig {
            base_url: format!("{base}/v1"),
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth = AuthMode::PublicV1(jwt_gen);
        let opts = UploadOptions {
            app_id_override: Some(String::from("123")),
            checksum_algo: ChecksumAlgorithm::Sha256,
            poll: PollMode::Enabled {
                max_attempts: 1,
                interval_secs: 1,
            },
            execution: ExecutionMode::Live,
            ..UploadOptions::default()
        };
        let report = client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &opts, &mut Vec::new())
            .unwrap();
        handle.join().unwrap();
        assert_eq!(poll_hits.load(Ordering::SeqCst), 1);
        let status = report.final_status.as_ref().unwrap();
        assert_eq!(status.polls_executed, 1);
        assert_eq!(status.state, "AWAITING_UPLOAD");
    }

    #[test]
    fn rejects_302_redirect_without_following() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let (_pem, jwt_gen, _) = test_v1_auth();
        let (redir_base, redir_rec, redir_handle) = spawn_loopback_server(1, |_| MockResponse {
            status: 302,
            headers: vec![(
                String::from("Location"),
                String::from("http://127.0.0.1:9/stolen"),
            )],
            body: Vec::new(),
        });
        let client = AscClient::new(AscClientConfig {
            base_url: format!("{redir_base}/v1"),
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth = AuthMode::PublicV1(jwt_gen);
        let opts = UploadOptions {
            app_id_override: Some(String::from("123")),
            checksum_algo: ChecksumAlgorithm::Sha256,
            poll: PollMode::Disabled,
            execution: ExecutionMode::Live,
            ..UploadOptions::default()
        };
        assert!(
            client
                .upload_ipa(&ipa_path, &ipa, &mut auth, &opts, &mut Vec::new())
                .is_err()
        );
        redir_handle.join().unwrap();
        assert_eq!(redir_rec.lock().unwrap().len(), 1);
    }

    #[test]
    fn rejects_invalid_worker_count_before_connecting() {
        for concurrency in [0, MAX_CONCURRENCY + 1] {
            let result = AscClient::new(AscClientConfig {
                concurrency,
                ..AscClientConfig::default()
            });
            assert!(matches!(result, Err(AscError::InvalidConfig { .. })));
        }
    }

    #[test]
    fn dry_run_json_redacts_iris_session_and_context() {
        let dir = TempDir::new().unwrap();
        let path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&path, SignaturePolicy::RequireSigned).unwrap();
        let session = IrisSession::new(
            &SecretString::new("test-cookie"),
            Some(&SecretString::new("test-context")),
        )
        .unwrap();
        let mut auth = AuthMode::Iris(session);
        let client = AscClient::new(AscClientConfig {
            base_url: ApiMode::Iris.default_base_url().into(),
            ..AscClientConfig::default()
        })
        .unwrap();
        let opts = UploadOptions {
            app_id_override: None,
            checksum_algo: ChecksumAlgorithm::Md5,
            poll: PollMode::Disabled,
            execution: ExecutionMode::DryRun,
            ..UploadOptions::default()
        };
        let report = client
            .upload_ipa(&path, &ipa, &mut auth, &opts, &mut Vec::new())
            .unwrap();
        assert!(report.dry_run);
        assert_eq!(report.auth.key_kind, None);
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("test-cookie"));
        assert!(!json.contains("test-context"));
    }

    #[test]
    fn failed_build_reports_failure_and_error_details() {
        let data = serde_json::json!({"data":{"attributes":{"state":"FAILED","errors":[{"code":"BAD_SIG","description":"invalid signature"}]}}});
        let status = parse_build_upload_status("bu-fail", &data, 1, &[]).unwrap();
        assert!(status.failed());
        assert_eq!(status.errors[0].code.as_deref(), Some("BAD_SIG"));
    }

    #[test]
    fn awaiting_upload_after_wait_reports_failure() {
        let data = serde_json::json!({"data":{"attributes":{"state":"AWAITING_UPLOAD"}}});
        let status = parse_build_upload_status("bu-wait", &data, 1, &[]).unwrap();
        assert!(status.failed());
    }

    #[test]
    fn rejects_secrets_in_resource_ids_and_redacts_echoed_diagnostics() {
        let secrets = ["private-session", "private-context"];
        let response = serde_json::json!({"data":{"id":"private-session","attributes":{
            "state":"private-context",
            "errors":[{"code":"BAD","detail":"see https://uploads.test/chunk?sig=private-token"}]
        }}});
        assert!(extract_json_api_id(&response, "reserve", &secrets).is_err());
        assert!(parse_build_upload_status("build", &response, 1, &secrets).is_err());
        let errors = serde_json::json!({"errors":[
            {"code":"BAD","title":"private-session","detail":"private-context"},
            {"code":"BAD","title":"Cookie: myacinfo=unknown","detail":"https://uploads.test/chunk?sig=private-token"}
        ]});
        let message = format_api_error(&serde_json::to_vec(&errors).unwrap(), &secrets);
        assert!(message.contains("BAD"));
        assert!(!message.contains("private-"));
        assert!(!message.contains("unknown"));
    }

    #[test]
    fn expired_keyring_iris_session_surfaces_relogin_hint_without_leaking_cookies() {
        use crate::apple_auth::AppleSessionCookies;

        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let cookies = AppleSessionCookies {
            myacinfo: Some(SecretString::new("expired_myac_secret_99")),
            itctx: Some(SecretString::new("expired_itctx_secret_99")),
            adc_download_auth: None,
        };

        let json_err = |code: &str, title: &str, detail: &str| {
            serde_json::json!({"errors": [{"code": code, "title": title, "detail": detail}]})
                .to_string()
                .into_bytes()
        };
        for (status, body) in [
            (
                401,
                json_err(
                    "NOT_AUTHORIZED",
                    "Session expired for expired_myac_secret_99",
                    "Token expired_itctx_secret_99 invalid",
                ),
            ),
            (403, json_err("FORBIDDEN", "Forbidden", "Missing context")),
            (302, Vec::new()),
        ] {
            let (base_url, rec, handle) = spawn_loopback_server(1, move |_| MockResponse {
                status,
                headers: vec![(
                    String::from("Location"),
                    String::from("https://idmsa.apple.com/auth"),
                )],
                body: body.clone(),
            });
            let client = AscClient::new(AscClientConfig {
                base_url: format!("{base_url}/iris/v1"),
                ..AscClientConfig::default()
            })
            .unwrap();
            let session =
                IrisSession::from_apple_session("dev@example.test", &cookies, None).unwrap();
            let mut auth = AuthMode::Iris(session);
            let opts = UploadOptions {
                app_id_override: Some(String::from("123")),
                checksum_algo: ChecksumAlgorithm::Sha256,
                poll: PollMode::Disabled,
                execution: ExecutionMode::Live,
                ..UploadOptions::default()
            };
            let err = client
                .upload_ipa(&ipa_path, &ipa, &mut auth, &opts, &mut Vec::new())
                .unwrap_err();
            handle.join().unwrap();
            assert_eq!(rec.lock().unwrap().len(), 1);
            let msg = err.to_string();
            assert!(
                msg.contains("xtoolbox apple login --account dev@example.test"),
                "status {status}: {msg}"
            );
            assert!(!msg.contains("expired_myac_secret_99"));
            assert!(!msg.contains("expired_itctx_secret_99"));
        }
    }

    fn gzip_response_body(val: &serde_json::Value) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let raw = serde_json::to_vec(val).unwrap();
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).unwrap();
        enc.finish().unwrap()
    }

    fn test_asp_auth_mode() -> AuthMode {
        use crate::upload::auth::{AspCredentialSource, AspSession};
        use crate::upload::itms::{AppleConnectToken, SelectedProvider};

        let tok = AppleConnectToken {
            ds_token: SecretString::new("asp-secret-ds-token"),
            cookie_name: String::from("myacinfo"),
            provider: SelectedProvider {
                shortname: String::from("StackFlip"),
                public_id: String::from("prov-uuid-123"),
            },
        };
        AuthMode::Asp(
            AspSession::from_token(
                "dev@stackflip.dev",
                &tok,
                None,
                AspCredentialSource::Keyring,
            )
            .unwrap(),
        )
    }

    fn asp_reuse_lookup_response(ipa_size: u64, host: &str, target: &str) -> Option<MockResponse> {
        let pfx = "/iris/provider/prov-uuid-123/v1";
        if target.starts_with(&format!("{pfx}/apps?")) {
            let gz = gzip_response_body(&serde_json::json!({
                "data": [{"type": "apps", "id": "app-99", "attributes": {"bundleId": "dev.stackflip.Throwaway"}}]
            }));
            return Some(MockResponse {
                status: 200,
                headers: vec![(
                    String::from("Content-Type"),
                    String::from("application/json"),
                )],
                body: gz,
            });
        }
        if target.starts_with(&format!("{pfx}/apps/app-99/buildUploads?")) {
            return Some(MockResponse::json(
                200,
                &serde_json::json!({
                    "data": [
                        {"type": "buildUploads", "id": "bu-old", "attributes": {"cfBundleVersion": "99", "cfBundleShortVersionString": "1.0.0", "platform": "IOS", "state": "FAILED"}},
                        {"type": "buildUploads", "id": "bu-open", "attributes": {"cfBundleVersion": "99", "cfBundleShortVersionString": "1.0.0", "platform": "IOS", "state": {"state": "AWAITING_UPLOAD"}}}
                    ]
                }),
            ));
        }
        if target == format!("{pfx}/buildUploads/bu-open/buildUploadFiles") {
            return Some(MockResponse::json(
                200,
                &serde_json::json!({
                    "data": [{
                        "type": "buildUploadFiles", "id": "buf-reused",
                        "attributes": {
                            "assetType": "ASSET", "fileSize": ipa_size, "uploaded": false,
                            "uploadOperations": [{"method": "PUT", "url": format!("http://{host}/put/asset?tok=sec-tok"), "offset": 0, "length": ipa_size, "requestHeaders": []}]
                        }
                    }]
                }),
            ));
        }
        None
    }

    fn asp_reuse_mock_handler(
        ipa_size: u64,
        desc_size: u64,
        req: &RecordedRequest,
    ) -> MockResponse {
        if req.method == "PUT" {
            return MockResponse {
                status: 200,
                headers: Vec::new(),
                body: Vec::new(),
            };
        }
        assert_eq!(
            req.headers.get("cookie").map(String::as_str),
            Some("myacinfo=asp-secret-ds-token")
        );
        let host = req.headers.get("host").unwrap();
        if req.method == "GET"
            && let Some(resp) = asp_reuse_lookup_response(ipa_size, host, &req.target)
        {
            return resp;
        }
        match (req.method.as_str(), req.target.as_str()) {
            ("POST", "/iris/provider/prov-uuid-123/v1/buildUploadFiles") => {
                // Raw gzip 0x1f 0x8b without Content-Encoding header on POST.
                let gz = gzip_response_body(&serde_json::json!({
                    "data": {
                        "type": "buildUploadFiles", "id": "buf-desc",
                        "attributes": {
                            "uploadOperations": [{"method": "PUT", "url": format!("http://{host}/put/desc?tok=sec-desc"), "offset": 0, "length": desc_size, "requestHeaders": []}]
                        }
                    }
                }));
                MockResponse {
                    status: 201,
                    headers: vec![(
                        String::from("Content-Type"),
                        String::from("application/json"),
                    )],
                    body: gz,
                }
            }
            ("PATCH", "/iris/provider/prov-uuid-123/v1/buildUploadFiles/buf-reused") => {
                MockResponse::json(200, &serde_json::json!({"data": {"id": "buf-reused"}}))
            }
            ("PATCH", "/iris/provider/prov-uuid-123/v1/buildUploadFiles/buf-desc") => {
                MockResponse::json(200, &serde_json::json!({"data": {"id": "buf-desc"}}))
            }
            (
                "GET",
                "/iris/provider/prov-uuid-123/v1/buildUploads/bu-open?include=assetFile,assetDescriptionFile",
            ) => MockResponse::json(
                200,
                &serde_json::json!({
                    "data": {"id": "bu-open", "attributes": {"state": {"state": "COMPLETE", "infos": [], "warnings": [], "errors": []}}}
                }),
            ),
            _ => MockResponse::json(404, &serde_json::json!({})),
        }
    }

    fn assert_asp_reuse_outputs(
        report: &UploadReport,
        reqs: &[RecordedRequest],
        ipa: &IpaMetadata,
        stderr: &[u8],
    ) {
        assert_eq!(report.build_upload_id.as_deref(), Some("bu-open"));
        assert_eq!(report.build_upload_file_id.as_deref(), Some("buf-reused"));
        assert_eq!(
            report.asset_description_file_id.as_deref(),
            Some("buf-desc")
        );
        assert_eq!(report.final_status.as_ref().unwrap().state, "COMPLETE");
        assert!(
            !reqs
                .iter()
                .any(|r| r.method == "POST" && r.target.ends_with("/buildUploads"))
        );
        let patch = reqs
            .iter()
            .find(|r| r.method == "PATCH" && r.target.ends_with("buf-reused"))
            .unwrap();
        let patch_json: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
        assert_eq!(
            patch_json["data"]["attributes"]["sourceFileChecksums"]["composite"]["hash"],
            ipa.checksums.composite_md5
        );
        let stderr_str = std::str::from_utf8(stderr).unwrap();
        assert!(
            stderr_str
                .lines()
                .all(|l| serde_json::from_str::<serde_json::Value>(l).is_ok())
        );
        assert!(stderr_str.contains("\"event\":\"upload_progress\""));
        assert!(!stderr_str.contains("asp-secret-ds-token") && !stderr_str.contains("sec-tok"));
    }

    #[test]
    fn provider_prefixed_asp_reuses_container_and_file_handles_gzip_and_composite_md5() {
        use crate::upload::ipa::inspect_asset_description;

        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let desc_path = dir.path().join("arbitrary-meta.plist");
        std::fs::write(
            &desc_path,
            b"<plist version=\"1.0\"><dict><key>Note</key><string>ok</string></dict></plist>",
        )
        .unwrap();
        let desc = inspect_asset_description(&desc_path).unwrap();
        let (srv_url, recorded, handle) = spawn_loopback_server(9, {
            let (ipa_len, desc_len) = (ipa.file_size, desc.file_size);
            move |req| asp_reuse_mock_handler(ipa_len, desc_len, req)
        });
        let client = AscClient::new(AscClientConfig {
            base_url: format!("{srv_url}/iris/provider/prov-uuid-123/v1"),
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth = test_asp_auth_mode();
        let opts = UploadOptions {
            checksum_algo: ChecksumAlgorithm::Md5,
            poll: PollMode::Enabled {
                max_attempts: 2,
                interval_secs: 0,
            },
            asset_description: Some(AssetDescriptionUpload {
                path: desc_path,
                metadata: desc,
            }),
            emit_json_events: true,
            ..UploadOptions::default()
        };
        let mut stderr = Vec::new();
        let report = client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &opts, &mut stderr)
            .unwrap();
        handle.join().unwrap();
        assert_asp_reuse_outputs(&report, &recorded.lock().unwrap(), &ipa, &stderr);
    }

    #[test]
    fn iris_403_forbidden_error_suggests_asp_mode_and_provider_flag() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let (base_url, _rec, handle) = spawn_loopback_server(1, |_| {
            MockResponse::json(
                403,
                &serde_json::json!({
                    "errors": [{
                        "code": "FORBIDDEN_ERROR",
                        "title": "Not allowed",
                        "detail": "Provider path required"
                    }]
                }),
            )
        });
        let client = AscClient::new(AscClientConfig {
            base_url: format!("{base_url}/iris/v1"),
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth =
            AuthMode::Iris(IrisSession::new(&SecretString::new("cookie-tok"), None).unwrap());
        let opts = UploadOptions {
            app_id_override: Some(String::from("123")),
            ..UploadOptions::default()
        };
        let err = client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &opts, &mut Vec::new())
            .unwrap_err()
            .to_string();
        handle.join().unwrap();
        assert!(err.contains("--mode asp"));
        assert!(err.contains("--provider"));
    }

    fn build_chunk_specs(file_len: u64, chunk_count: usize) -> Vec<(u64, u64)> {
        let base_len = file_len / u64::try_from(chunk_count).unwrap();
        let mut specs = Vec::with_capacity(chunk_count);
        let mut offset = 0u64;
        for idx in 0..chunk_count {
            let len = if idx + 1 == chunk_count {
                file_len - offset
            } else {
                base_len
            };
            specs.push((offset, len));
            offset += len;
        }
        specs
    }

    fn v1_ops_from_specs(base: &str, specs: &[(u64, u64)]) -> serde_json::Value {
        let hdrs = serde_json::json!([
            {"name": "Content-Type", "value": "application/octet-stream"},
            {"name": "X-Apple-Upload-Token", "value": "secret-upload-header-val"}
        ]);
        let ops: Vec<serde_json::Value> = specs
            .iter()
            .enumerate()
            .map(|(idx, (offset, len))| {
                serde_json::json!({
                    "method": "PUT",
                    "url": format!("{base}/upload/chunk/{idx}?sig=secret-presigned-url-token"),
                    "offset": offset,
                    "length": len,
                    "requestHeaders": hdrs
                })
            })
            .collect();
        serde_json::Value::Array(ops)
    }

    fn parse_chunk_index(target: &str) -> Option<usize> {
        let rest = target.strip_prefix("/upload/chunk/")?;
        let idx_str = rest.split('?').next()?;
        idx_str.parse::<usize>().ok()
    }

    fn v1_static_control_response(
        base: &str,
        specs: &[(u64, u64)],
        req: &RecordedRequest,
    ) -> MockResponse {
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", t) if t.starts_with("/v1/apps?") => MockResponse::json(
                200,
                &serde_json::json!({"data": [{"type": "apps", "id": "app-42", "attributes": {"bundleId": "dev.stackflip.Throwaway"}}]}),
            ),
            ("POST", "/v1/buildUploads") => MockResponse::json(
                201,
                &serde_json::json!({"data": {"type": "buildUploads", "id": "bu-100"}}),
            ),
            ("POST", "/v1/buildUploadFiles") => MockResponse::json(
                201,
                &serde_json::json!({"data": {"type": "buildUploadFiles", "id": "buf-200", "attributes": {"uploadOperations": v1_ops_from_specs(base, specs)}}}),
            ),
            ("PATCH", "/v1/buildUploadFiles/buf-200") => MockResponse::json(
                200,
                &serde_json::json!({"data": {"type": "buildUploadFiles", "id": "buf-200"}}),
            ),
            ("GET", "/v1/buildUploads/bu-100") => MockResponse::json(
                200,
                &serde_json::json!({"data": {"type": "buildUploads", "id": "bu-100", "attributes": {"state": {"state": "COMPLETE", "infos": [], "warnings": [], "errors": []}}}}),
            ),
            _ => MockResponse::json(404, &serde_json::json!({})),
        }
    }

    fn handle_parallel_chunk_request(
        req: &RecordedRequest,
        specs: &[(u64, u64)],
        active: &AtomicUsize,
        peak: &AtomicUsize,
    ) -> MockResponse {
        if req.method != "PUT" {
            let b = format!("http://{}", req.headers.get("host").unwrap());
            return v1_static_control_response(&b, specs, req);
        }
        let now_active = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(now_active, Ordering::SeqCst);
        let idx = parse_chunk_index(&req.target).unwrap();
        let delay_ms = if idx < 2 { 80 } else { 20 };
        thread::sleep(Duration::from_millis(delay_ms));
        active.fetch_sub(1, Ordering::SeqCst);
        MockResponse {
            status: 200,
            headers: vec![(String::from("ETag"), format!("\"etag-chunk-{idx}\""))],
            body: Vec::new(),
        }
    }

    #[test]
    fn parallel_chunks_track_concurrency_eta_etags_in_order_and_reassemble() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa_bytes = std::fs::read(&ipa_path).unwrap();
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let (pem, jwt_gen, _) = test_v1_auth();
        let specs = build_chunk_specs(ipa.file_size, 4);
        let active_puts = Arc::new(AtomicUsize::new(0));
        let peak_puts = Arc::new(AtomicUsize::new(0));
        let (server_url, recorded, handle) = spawn_loopback_server(9, {
            let active = Arc::clone(&active_puts);
            let peak = Arc::clone(&peak_puts);
            let specs_cloned = specs.clone();
            move |req| handle_parallel_chunk_request(req, &specs_cloned, &active, &peak)
        });
        let client = AscClient::new(AscClientConfig {
            base_url: format!("{server_url}/v1"),
            concurrency: 4,
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth = AuthMode::PublicV1(jwt_gen);
        let options = UploadOptions {
            poll: PollMode::Enabled {
                max_attempts: 2,
                interval_secs: 0,
            },
            execution: ExecutionMode::Live,
            is_stderr_tty: true,
            ..UploadOptions::default()
        };
        let mut stderr_buf = Vec::new();
        let report = client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &options, &mut stderr_buf)
            .unwrap();
        handle.join().unwrap();

        assert!(peak_puts.load(Ordering::SeqCst) >= 2 && peak_puts.load(Ordering::SeqCst) <= 4);
        assert_eq!(report.chunks_uploaded, 4);
        assert_eq!(report.bytes_uploaded, ipa.file_size);
        assert_eq!(report.chunk_receipts.len(), 4);
        for (idx, (offset, len)) in specs.iter().enumerate() {
            assert_eq!(report.chunk_receipts[idx].chunk_index, idx);
            assert_eq!(report.chunk_receipts[idx].offset, *offset);
            assert_eq!(report.chunk_receipts[idx].length, *len);
            assert_eq!(
                report.chunk_receipts[idx].etag.as_deref(),
                Some(format!("\"etag-chunk-{idx}\"").as_str())
            );
        }
        verify_parallel_put_reassembly(&recorded.lock().unwrap(), &specs, &ipa_bytes);
        let stderr_str = String::from_utf8(stderr_buf.clone()).unwrap();
        assert!(stderr_str.contains("MiB/s"));
        assert!(stderr_str.contains("4 chunk(s)"));
        verify_redaction(&report, &pem, stderr_buf);
    }

    fn verify_parallel_put_reassembly(
        reqs: &[RecordedRequest],
        specs: &[(u64, u64)],
        ipa_bytes: &[u8],
    ) {
        let mut out = vec![0u8; ipa_bytes.len()];
        let mut put_count = 0usize;
        for req in reqs {
            if req.method == "PUT" {
                put_count += 1;
                let idx = parse_chunk_index(&req.target).unwrap();
                let offset = usize::try_from(specs[idx].0).unwrap();
                out[offset..offset + req.body.len()].copy_from_slice(&req.body);
            }
        }
        assert_eq!(put_count, specs.len());
        assert_eq!(out, ipa_bytes);
    }

    fn handle_abort_request(
        req: &RecordedRequest,
        specs: &[(u64, u64)],
        hits: &AtomicUsize,
    ) -> MockResponse {
        if req.method != "PUT" {
            let b = format!("http://{}", req.headers.get("host").unwrap());
            return v1_static_control_response(&b, specs, req);
        }
        if hits.fetch_add(1, Ordering::SeqCst) == 0 {
            return MockResponse {
                status: 503,
                headers: Vec::new(),
                body: Vec::new(),
            };
        }
        thread::sleep(Duration::from_millis(40));
        MockResponse {
            status: 422,
            headers: Vec::new(),
            body: b"fatal chunk failure secret-presigned-url-token".to_vec(),
        }
    }

    #[test]
    fn parallel_upload_aborts_pending_retries_cleanly_on_sibling_fatal_error() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let (pem, jwt_gen, _) = test_v1_auth();
        let specs = build_chunk_specs(ipa.file_size, 6);
        let put_hits = Arc::new(AtomicUsize::new(0));
        let (server_url, _recorded, handle) = spawn_loopback_server(5, {
            let hits = Arc::clone(&put_hits);
            move |req| handle_abort_request(req, &specs, &hits)
        });
        let client = AscClient::new(AscClientConfig {
            base_url: format!("{server_url}/v1"),
            concurrency: 2,
            chunk_retries_max: 3,
            retry_backoff_ms: 4_000,
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth = AuthMode::PublicV1(jwt_gen);
        let opts = UploadOptions {
            poll: PollMode::Disabled,
            execution: ExecutionMode::Live,
            ..UploadOptions::default()
        };
        let started = Instant::now();
        let mut stderr_buf = Vec::new();
        let err = client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &opts, &mut stderr_buf)
            .unwrap_err()
            .to_string();
        let elapsed = started.elapsed();
        handle.join().unwrap();

        assert_eq!(put_hits.load(Ordering::SeqCst), 2);
        assert!(elapsed < Duration::from_secs(2));
        assert!(err.contains("422"));
        assert!(!err.contains("secret-presigned-url-token"));
        assert!(!err.contains(&pem));
    }

    #[test]
    fn single_chunk_upload_falls_back_with_concurrency_four() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_large_test_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let (pem, jwt_gen, _) = test_v1_auth();
        let specs = build_chunk_specs(ipa.file_size, 1);
        let put_hits = Arc::new(AtomicUsize::new(0));
        let (server_url, _, handle) = spawn_loopback_server(6, {
            let hits = Arc::clone(&put_hits);
            move |req| {
                if req.method == "PUT" {
                    hits.fetch_add(1, Ordering::SeqCst);
                    return MockResponse {
                        status: 200,
                        headers: vec![(String::from("ETag"), String::from("\"single-etag\""))],
                        body: Vec::new(),
                    };
                }
                let b = format!("http://{}", req.headers.get("host").unwrap());
                v1_static_control_response(&b, &specs, req)
            }
        });
        let client = AscClient::new(AscClientConfig {
            base_url: format!("{server_url}/v1"),
            concurrency: 4,
            ..AscClientConfig::default()
        })
        .unwrap();
        let mut auth = AuthMode::PublicV1(jwt_gen);
        let opts = UploadOptions {
            poll: PollMode::Enabled {
                max_attempts: 2,
                interval_secs: 0,
            },
            execution: ExecutionMode::Live,
            ..UploadOptions::default()
        };
        let mut stderr_buf = Vec::new();
        let report = client
            .upload_ipa(&ipa_path, &ipa, &mut auth, &opts, &mut stderr_buf)
            .unwrap();
        handle.join().unwrap();

        assert_eq!(put_hits.load(Ordering::SeqCst), 1);
        assert_eq!(report.chunks_uploaded, 1);
        assert_eq!(report.chunk_receipts.len(), 1);
        assert_eq!(report.chunk_receipts[0].chunk_index, 0);
        assert_eq!(report.chunk_receipts[0].offset, 0);
        assert_eq!(report.chunk_receipts[0].length, ipa.file_size);
        assert_eq!(
            report.chunk_receipts[0].etag.as_deref(),
            Some("\"single-etag\"")
        );
        let stderr_str = String::from_utf8(stderr_buf.clone()).unwrap();
        assert!(stderr_str.contains("Uploaded Throwaway.ipa ("));
        assert!(stderr_str.contains("1 chunk(s)) in "));
        assert!(stderr_str.contains("MiB/s"));
        verify_redaction(&report, &pem, stderr_buf);
    }
}
