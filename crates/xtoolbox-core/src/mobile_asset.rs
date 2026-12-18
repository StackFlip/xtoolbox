//! Unauthenticated Apple `MobileAsset` v2 / Pallas resolver and fail-closed
//! simulator runtime downloader (Stage 4.2, ADR-002).
//!
//! Queries Apple's public Pallas endpoint (`https://gdmf.apple.com/v2/assets`),
//! decodes both JWS-wrapped (`header.payload.signature` base64url JSON) and
//! plain JSON responses under strict byte caps, validates `updates.cdn-apple.com`
//! CDN targets, enforces a 20 GiB free disk-space floor, and requires a valid
//! 64-hex cryptographic SHA-256 digest before committing any DMG into
//! `DATA/apple/blobs/sha256/<sha256>`.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sha2::{Digest as _, Sha256};
use ureq::Agent;
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use zeroize::{Zeroize as _, Zeroizing};

use crate::CoreError;
use crate::apple_catalog::{
    ArchFilter, CATALOG_RESPONSE_BYTES_MAX, CatalogArtifactKind, CatalogDownloadMethod,
    CatalogEntry, catalog_error, default_mobile_asset_type_for_platform, lock_catalog_download,
    matches_architectures, normalize_architectures, normalize_catalog_platform, safe_filename,
    serialize_public_url_list, version_key,
};
use crate::apple_store::{self, available_disk_space_bytes};
use crate::artifact_downloader::{
    ArtifactDownloadRequest, CHUNK_BYTES_MIN, CHUNK_RETRIES_MAX, DownloadEvent,
    PARALLEL_CONNECTIONS_DEFAULT, deduplicate_mirror_urls, redact_url_for_diagnostics,
    select_host_artifact_downloader, serialize_public_url,
};
use crate::atomic::{ensure_dir, remove_dir_best_effort, remove_file_best_effort};
use crate::downloader::sha256_file_streaming;
use crate::manifest::{is_valid_sha256_hex, parse_download_url};
use crate::paths::ToolboxPaths;

/// Official Apple Pallas `MobileAsset` v2 endpoint.
pub const DEFAULT_PALLAS_ASSETS_URL: &str = "https://gdmf.apple.com/v2/assets";

/// Default `CertIssuanceDay` value sent in Pallas v2 queries.
pub const DEFAULT_PALLAS_CERT_ISSUANCE_DAY: &str = "2020-09-29";

/// Default public `MobileAsset` audience GUID for Xcode simulator runtimes.
pub const DEFAULT_SIMULATOR_ASSET_AUDIENCE: &str = "02d8e57e-dd1c-4090-aa50-b4ed2aef0062";

/// Minimum free disk-space floor enforced before `MobileAsset` runtime downloads (20 GiB).
pub const MOBILE_ASSET_DISK_FLOOR_BYTES: u64 = 20 * 1024 * 1024 * 1024;

/// Maximum asset records inspected from a single Pallas response.
pub const PALLAS_ASSETS_MAX: usize = 512;

const PALLAS_HOST: &str = "gdmf.apple.com";
const MOBILE_ASSET_CDN_HOST: &str = "updates.cdn-apple.com";
const PALLAS_TIMEOUT_SECS: u64 = 30;
const SHA256_RAW_BYTES_LEN: usize = 32;

/// Request payload sent to Apple's `MobileAsset` v2 Pallas endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PallasQuery {
    /// Pallas protocol version (must be `2`).
    #[serde(rename = "ClientVersion")]
    pub client_version: u32,
    /// `AssetAudience` GUID selecting the catalog stream.
    #[serde(rename = "AssetAudience")]
    pub asset_audience: String,
    /// `AssetType` identifier (for example `com.apple.MobileAsset.iOSSimulatorRuntime`).
    #[serde(rename = "AssetType")]
    pub asset_type: String,
    /// Certificate issuance day marker (`YYYY-MM-DD`).
    #[serde(rename = "CertIssuanceDay")]
    pub cert_issuance_day: String,
    /// Optional platform hint (`iOS`, `iPadOS`, `tvOS`, `watchOS`, `visionOS`).
    #[serde(rename = "Platform", skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Optional Apple build identifier filter (for example `24A434`).
    #[serde(rename = "RequestedBuild", skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    /// Optional simulator runtime version filter (for example `27.0`).
    #[serde(rename = "SimulatorVersion", skip_serializing_if = "Option::is_none")]
    pub simulator_version: Option<String>,
    /// Optional OS product version filter.
    #[serde(rename = "ProductVersion", skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    /// Optional CPU architecture filter (`arm64` or `x86_64`).
    #[serde(rename = "Architecture", skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
}

impl PallasQuery {
    /// Builds a Pallas v2 query from a simulator [`CatalogEntry`] and [`ArchFilter`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`] if no `MobileAsset` type can be derived
    /// for the entry's platform.
    pub fn for_catalog_entry(
        entry: &CatalogEntry,
        arch_filter: ArchFilter,
    ) -> Result<Self, CoreError> {
        let asset_type = entry
            .asset_type
            .clone()
            .or_else(|| default_mobile_asset_type_for_platform(&entry.platform).map(str::to_owned))
            .ok_or_else(|| {
                catalog_error(format!(
                    "cannot determine MobileAsset AssetType for platform '{}'",
                    entry.platform
                ))
            })?;
        let asset_audience = entry
            .asset_audience
            .clone()
            .unwrap_or_else(|| String::from(DEFAULT_SIMULATOR_ASSET_AUDIENCE));
        let architecture = match arch_filter {
            ArchFilter::Arm64 => Some(String::from("arm64")),
            ArchFilter::X86_64 => Some(String::from("x86_64")),
            ArchFilter::All | ArchFilter::Universal => None,
        };
        Ok(Self {
            client_version: 2,
            asset_audience,
            asset_type,
            cert_issuance_day: String::from(DEFAULT_PALLAS_CERT_ISSUANCE_DAY),
            platform: Some(entry.platform.clone()),
            build_version: entry.build_version.clone(),
            simulator_version: (!entry.version.trim().is_empty()).then(|| entry.version.clone()),
            product_version: (!entry.version.trim().is_empty()).then(|| entry.version.clone()),
            architecture,
        })
    }

    /// Builds a Pallas v2 query directly for a simulator platform and optional version/build.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`] if `platform` has no simulator `AssetType`.
    pub fn for_simulator_runtime(
        platform: &str,
        version: Option<&str>,
        build: Option<&str>,
        arch_filter: ArchFilter,
    ) -> Result<Self, CoreError> {
        let norm_platform = normalize_catalog_platform(platform).unwrap_or(platform);
        let asset_type =
            default_mobile_asset_type_for_platform(norm_platform).ok_or_else(|| {
                catalog_error(format!(
                    "unsupported simulator platform '{platform}' for MobileAsset lookup"
                ))
            })?;
        let architecture = match arch_filter {
            ArchFilter::Arm64 => Some(String::from("arm64")),
            ArchFilter::X86_64 => Some(String::from("x86_64")),
            ArchFilter::All | ArchFilter::Universal => None,
        };
        let clean_ver = version.map(str::trim).filter(|s| !s.is_empty());
        let clean_build = build.map(str::trim).filter(|s| !s.is_empty());
        Ok(Self {
            client_version: 2,
            asset_audience: String::from(DEFAULT_SIMULATOR_ASSET_AUDIENCE),
            asset_type: asset_type.to_owned(),
            cert_issuance_day: String::from(DEFAULT_PALLAS_CERT_ISSUANCE_DAY),
            platform: Some(norm_platform.to_owned()),
            build_version: clean_build.map(str::to_owned),
            simulator_version: clean_ver.map(str::to_owned),
            product_version: clean_ver.map(str::to_owned),
            architecture,
        })
    }
}

/// Verified `MobileAsset` descriptor resolved from Pallas before downloading.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedMobileAsset {
    #[serde(skip)]
    archive_key: Option<Zeroizing<[u8; 32]>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unpacked_bytes: Option<u64>,
    /// `MobileAsset` type identifier.
    pub asset_type: String,
    /// Target Apple platform (`iOS`, `iPadOS`, `tvOS`, `watchOS`, `visionOS`).
    pub platform: String,
    /// Simulator runtime version string.
    pub version: String,
    /// Optional Apple build identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// Normalized supported CPU architectures (`["arm64", "x86_64"]` or `["arm64"]`).
    pub architectures: Vec<String>,
    /// Official Apple CDN URL (or loopback HTTP in tests), redacted when serialized.
    #[serde(serialize_with = "serialize_public_url")]
    pub download_url: String,
    /// Optional additional verified Apple CDN mirror URLs for latency probing.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "serialize_public_url_list"
    )]
    pub mirror_urls: Vec<String>,
    /// Safe `.dmg` filename derived from the CDN path or asset metadata.
    pub filename: String,
    /// Exact byte size declared by Pallas.
    pub bytes: u64,
    /// Cryptographic lowercase 64-hex SHA-256 digest required before commit.
    pub sha256: String,
}

impl fmt::Debug for ResolvedMobileAsset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedMobileAsset")
            .field("asset_type", &self.asset_type)
            .field("platform", &self.platform)
            .field("version", &self.version)
            .field("architectures", &self.architectures)
            .field(
                "download_url",
                &redact_url_for_diagnostics(&self.download_url),
            )
            .field("bytes", &self.bytes)
            .field("sha256", &self.sha256)
            .finish_non_exhaustive()
    }
}

/// Options controlling `MobileAsset` Pallas resolution and download verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileAssetDownloadOptions {
    /// Pallas endpoint URL (defaults to [`DEFAULT_PALLAS_ASSETS_URL`]).
    pub pallas_url: String,
    /// Optional HTTP Range connection count override.
    pub connections: Option<u32>,
    /// Minimum free disk space required above the incoming DMG (defaults to 20 GiB).
    pub disk_space_floor_bytes: u64,
    /// Permit loopback HTTP URLs (`127.0.0.1` / `localhost`) for offline tests.
    pub allow_loopback_http: bool,
}

impl Default for MobileAssetDownloadOptions {
    fn default() -> Self {
        Self {
            pallas_url: String::from(DEFAULT_PALLAS_ASSETS_URL),
            connections: None,
            disk_space_floor_bytes: MOBILE_ASSET_DISK_FLOOR_BYTES,
            allow_loopback_http: false,
        }
    }
}

/// Validates that `url` targets Apple's official Pallas host (`https://gdmf.apple.com/...`),
/// or loopback HTTP when `allow_loopback_http` is `true`.
#[must_use]
pub fn is_allowed_pallas_url(url: &str, allow_loopback_http: bool) -> bool {
    let Some(uri) = parse_download_url(url, allow_loopback_http) else {
        return false;
    };
    uri.scheme_str() == Some("http")
        || uri
            .host()
            .is_some_and(|host| host.eq_ignore_ascii_case(PALLAS_HOST))
}

/// Validates that `url` targets Apple's `MobileAsset` CDN (`https://updates.cdn-apple.com/...`),
/// or loopback HTTP when `allow_loopback_http` is `true`.
#[must_use]
pub fn is_allowed_mobile_asset_cdn_url(url: &str, allow_loopback_http: bool) -> bool {
    let Some(uri) = parse_download_url(url, allow_loopback_http) else {
        return false;
    };
    uri.scheme_str() == Some("http")
        || uri
            .host()
            .is_some_and(|host| host.eq_ignore_ascii_case(MOBILE_ASSET_CDN_HOST))
}

/// Decodes URL-safe base64 (`A-Z`, `a-z`, `0-9`, `-`, `_`, optional `=` padding)
/// without external dependencies while enforcing `max_decoded_bytes`.
///
/// # Errors
///
/// Returns [`CoreError::DownloadFailed`] on invalid characters, invalid padding,
/// invalid length (`len % 4 == 1`), or when output exceeds `max_decoded_bytes`.
pub fn decode_base64url(input: &str, max_decoded_bytes: usize) -> Result<Vec<u8>, CoreError> {
    decode_base64_inner(input, max_decoded_bytes, false)
}

fn decode_base64_any(input: &str, max_decoded_bytes: usize) -> Result<Vec<u8>, CoreError> {
    decode_base64_inner(input, max_decoded_bytes, true)
}

fn decode_base64_inner(
    input: &str,
    max_decoded_bytes: usize,
    allow_standard_alphabet: bool,
) -> Result<Vec<u8>, CoreError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(catalog_error("base64 input must not be empty"));
    }
    let without_pad = trimmed.trim_end_matches('=');
    let pad_count = trimmed.len().saturating_sub(without_pad.len());
    if pad_count > 2
        || (pad_count > 0 && !trimmed.len().is_multiple_of(4))
        || without_pad.len() % 4 == 1
    {
        return Err(catalog_error("malformed base64 padding or length"));
    }
    let estimated = without_pad.len().saturating_mul(3) / 4;
    if estimated > max_decoded_bytes {
        return Err(catalog_error("decoded base64 payload exceeds byte cap"));
    }
    let mut out = Vec::with_capacity(estimated);
    let bytes = without_pad.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let b0 = decode_b64_byte(bytes.get(idx).copied(), allow_standard_alphabet)?;
        let b1 = decode_b64_byte(bytes.get(idx + 1).copied(), allow_standard_alphabet)?;
        out.push((b0 << 2) | (b1 >> 4));
        if let Some(raw2) = bytes.get(idx + 2).copied() {
            let b2 = decode_b64_byte(Some(raw2), allow_standard_alphabet)?;
            out.push((b1 << 4) | (b2 >> 2));
            if let Some(raw3) = bytes.get(idx + 3).copied() {
                let b3 = decode_b64_byte(Some(raw3), allow_standard_alphabet)?;
                out.push((b2 << 6) | b3);
            }
        }
        if out.len() > max_decoded_bytes {
            return Err(catalog_error("decoded base64 payload exceeds byte cap"));
        }
        idx = idx.saturating_add(4);
    }
    Ok(out)
}

fn decode_b64_byte(byte: Option<u8>, allow_standard: bool) -> Result<u8, CoreError> {
    let Some(b) = byte else {
        return Err(catalog_error("unexpected end of base64 input"));
    };
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        b'+' if allow_standard => Ok(62),
        b'/' if allow_standard => Ok(63),
        _ => Err(catalog_error("invalid base64 character in Pallas payload")),
    }
}

/// Decodes either a JWS-wrapped Pallas response (`header.payload.signature`) or
/// a plain JSON Pallas object under `CATALOG_RESPONSE_BYTES_MAX`.
///
/// # Errors
///
/// Returns [`CoreError::DownloadFailed`] if the payload is empty, exceeds
/// `CATALOG_RESPONSE_BYTES_MAX`, or is neither valid JWS nor a valid JSON object.
pub fn decode_pallas_response(bytes: &[u8]) -> Result<Json, CoreError> {
    if bytes.is_empty() {
        return Err(catalog_error("Pallas response body is empty"));
    }
    if (bytes.len() as u64) > CATALOG_RESPONSE_BYTES_MAX {
        return Err(catalog_error("Pallas response exceeds 8 MiB"));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| catalog_error("Pallas response is not valid UTF-8"))?
        .trim();
    if text.starts_with('{') {
        let parsed: Json = serde_json::from_str(text)
            .map_err(|err| catalog_error(format!("invalid Pallas JSON: {err}")))?;
        if !parsed.is_object() {
            return Err(catalog_error("Pallas JSON root must be an object"));
        }
        return Ok(parsed);
    }
    let jws_token = if text.starts_with('"') {
        serde_json::from_str::<String>(text)
            .map_err(|err| catalog_error(format!("invalid Pallas JWS string: {err}")))?
    } else {
        text.to_owned()
    };
    decode_jws_payload(&Zeroizing::new(jws_token))
}

fn decode_jws_payload(token: &str) -> Result<Json, CoreError> {
    let mut parts = token.trim().split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(catalog_error(
            "invalid Pallas JWS envelope (expected header.payload.signature)",
        ));
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(catalog_error("empty segment in Pallas JWS envelope"));
    }
    let max_bytes = usize::try_from(CATALOG_RESPONSE_BYTES_MAX).unwrap_or(usize::MAX);
    let header_bytes = decode_base64url(header_b64, max_bytes)?;
    let header_json: Json = serde_json::from_slice(&header_bytes)
        .map_err(|err| catalog_error(format!("invalid Pallas JWS header JSON: {err}")))?;
    if !header_json.is_object() {
        return Err(catalog_error("Pallas JWS header must be a JSON object"));
    }
    let _sig_bytes = decode_base64url(sig_b64, max_bytes)?;
    let payload_bytes = Zeroizing::new(decode_base64url(payload_b64, max_bytes)?);
    let payload_json: Json = serde_json::from_slice(&payload_bytes)
        .map_err(|err| catalog_error(format!("invalid Pallas JWS payload JSON: {err}")))?;
    if !payload_json.is_object() {
        return Err(catalog_error("Pallas JWS payload must be a JSON object"));
    }
    Ok(payload_json)
}

/// Queries Pallas (`https://gdmf.apple.com/v2/assets` or loopback test server)
/// with `query` and returns the decoded JSON payload.
///
/// # Errors
///
/// Returns [`CoreError::DownloadFailed`] for untrusted URLs, non-2xx HTTP status,
/// oversized bodies, or malformed JWS/JSON payloads.
pub fn query_pallas_assets(
    pallas_url: &str,
    query: &PallasQuery,
    allow_loopback_http: bool,
) -> Result<Json, CoreError> {
    if !is_allowed_pallas_url(pallas_url, allow_loopback_http) {
        return Err(catalog_error(
            "Pallas endpoint must use https://gdmf.apple.com",
        ));
    }
    if query.client_version != 2 {
        return Err(catalog_error("Pallas query requires ClientVersion == 2"));
    }
    let body = serde_json::to_vec(query).map_err(|err| CoreError::Json {
        context: "encode Pallas query",
        message: err.to_string(),
    })?;
    let send = |agent: &Agent| {
        agent
            .post(pallas_url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .send(body.as_slice())
    };
    // An unknown issuer fails the handshake before any request body is sent.
    let response = match send(&pallas_agent(RootCerts::WebPki)) {
        Err(err) if pallas_unknown_issuer(&err) && is_allowed_pallas_url(pallas_url, false) => {
            send(&pallas_agent(apple_root_certs()?))
        }
        result => result,
    }
    .map_err(|err| pallas_transport_error(&err))?;
    if response.status().as_u16() == 400 && query.build_version.is_none() {
        return Err(catalog_error(
            "Pallas HTTP 400: missing catalog build. Choose an exact version from 'xtoolbox apple catalog --kind simulator --platform ios'.",
        ));
    }
    if !response.status().is_success() {
        return Err(catalog_error(format!(
            "Pallas request returned HTTP {}",
            response.status().as_u16()
        )));
    }
    let raw = Zeroizing::new(read_pallas_body_bounded(response)?);
    decode_pallas_response(&raw)
}

fn pallas_agent(roots: RootCerts) -> Agent {
    Agent::new_with_config(
        Agent::config_builder()
            .tls_config(TlsConfig::builder().root_certs(roots).build())
            .timeout_global(Some(Duration::from_secs(PALLAS_TIMEOUT_SECS)))
            .max_redirects(0)
            .http_status_as_error(false)
            .build(),
    )
}

fn pallas_tls_error(err: &ureq::Error) -> Option<&rustls::Error> {
    match err {
        ureq::Error::Rustls(tls) => Some(tls),
        ureq::Error::Io(io) => io.get_ref()?.downcast_ref(),
        _ => None,
    }
}

fn pallas_unknown_issuer(err: &ureq::Error) -> bool {
    matches!(
        pallas_tls_error(err),
        Some(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    )
}

// Never interpolate arbitrary transport messages, URLs or proxy credentials.
fn pallas_transport_error(err: &ureq::Error) -> CoreError {
    use rustls::CertificateError as Cert;
    let cause = match pallas_tls_error(err) {
        Some(rustls::Error::InvalidCertificate(cert)) => match cert {
            Cert::UnknownIssuer => "TLS unknown issuer. Check for HTTPS interception",
            Cert::Expired | Cert::ExpiredContext { .. } => {
                "TLS certificate expired. Check the system clock"
            }
            Cert::NotValidYet | Cert::NotValidYetContext { .. } => {
                "TLS certificate not valid yet. Check the system clock"
            }
            Cert::NotValidForName | Cert::NotValidForNameContext { .. } => {
                "TLS hostname mismatch. Check DNS and proxy settings"
            }
            _ => "TLS certificate verification failed. Check the certificate chain",
        },
        Some(_) => "TLS handshake failed. Check proxy settings",
        None => match err {
            ureq::Error::Timeout(_) => "request timed out",
            ureq::Error::HostNotFound => "DNS lookup failed",
            ureq::Error::Tls(_) => "TLS negotiation failed",
            ureq::Error::Io(io) => {
                return catalog_error(format!("Pallas network error: {}", io.kind()));
            }
            _ => "connection failed. Check network and proxy settings",
        },
    };
    catalog_error(format!("Pallas MobileAsset request failed: {cause}"))
}

// Fetch Apple's public trust anchor via standard WebPKI without redistributing it.
// Only cache a verified root in memory, and never extend trust for other services.
fn apple_root_certs() -> Result<RootCerts, CoreError> {
    use std::io::Read as _;
    static ROOT: std::sync::OnceLock<RootCerts> = std::sync::OnceLock::new();
    const URL: &str = "https://www.apple.com/appleca/AppleIncRootCertificate.cer";
    // The DER certificate is under 2 KiB. Bound even chunked responses.
    const ROOT_BYTES_MAX: u64 = 4096;
    if let Some(roots) = ROOT.get() {
        return Ok(roots.clone());
    }
    let response = pallas_agent(RootCerts::WebPki)
        .get(URL)
        .call()
        .map_err(|err| {
            catalog_error(format!(
                "Cannot fetch Apple Root CA: {}",
                pallas_transport_error(&err)
            ))
        })?;
    if !response.status().is_success() {
        return Err(catalog_error(format!(
            "Apple Root CA returned HTTP {}",
            response.status().as_u16()
        )));
    }
    let mut der = Vec::new();
    response
        .into_body()
        .into_reader()
        .take(ROOT_BYTES_MAX.saturating_add(1))
        .read_to_end(&mut der)
        .map_err(|_| catalog_error("Cannot read Apple Root CA"))?;
    let roots = verified_apple_root(&der)?;
    Ok(ROOT.get_or_init(|| roots).clone())
}

fn verified_apple_root(der: &[u8]) -> Result<RootCerts, CoreError> {
    const SHA256: &str = "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024";
    if format!("{:x}", Sha256::digest(der)) != SHA256 {
        return Err(catalog_error(
            "Apple Root CA fingerprint mismatch. Check for HTTPS interception",
        ));
    }
    Ok(RootCerts::from([Certificate::from_der(der).to_owned()]))
}

fn read_pallas_body_bounded(
    response: ureq::http::Response<ureq::Body>,
) -> Result<Vec<u8>, CoreError> {
    use std::io::Read as _;

    let mut bytes = Vec::new();
    response
        .into_body()
        .into_reader()
        .take(CATALOG_RESPONSE_BYTES_MAX.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| catalog_error("could not read Pallas response body"))?;
    if (bytes.len() as u64) > CATALOG_RESPONSE_BYTES_MAX {
        return Err(catalog_error("Pallas response exceeds 8 MiB"));
    }
    Ok(bytes)
}

/// Parses and fail-closed validates `Assets` from a decoded Pallas JSON payload.
///
/// Rejects missing or malformed SHA-256 digests, untrusted CDN hosts, unsafe
/// filenames, or missing byte sizes rather than silently trusting unverified URLs.
///
/// # Errors
///
/// Returns [`CoreError::DownloadFailed`] when `Assets` is missing, exceeds
/// [`PALLAS_ASSETS_MAX`], or contains an asset failing digest/URL/size validation.
pub fn parse_pallas_assets(
    payload: &Json,
    default_asset_type: &str,
    default_platform: &str,
    allow_loopback_http: bool,
) -> Result<Vec<ResolvedMobileAsset>, CoreError> {
    let assets = payload
        .get("Assets")
        .and_then(Json::as_array)
        .ok_or_else(|| catalog_error("Pallas payload missing 'Assets' array"))?;
    if assets.len() > PALLAS_ASSETS_MAX {
        return Err(catalog_error(format!(
            "Pallas payload exceeds {PALLAS_ASSETS_MAX} assets"
        )));
    }
    let mut resolved = Vec::with_capacity(assets.len());
    for item in assets {
        resolved.push(parse_single_pallas_asset(
            item,
            default_asset_type,
            default_platform,
            allow_loopback_http,
        )?);
    }
    if resolved.is_empty() {
        return Err(catalog_error(
            "Pallas returned zero matching MobileAsset entries",
        ));
    }
    merge_same_digest_mirrors(&mut resolved);
    resolved.sort_by(|left, right| {
        version_key(&right.version)
            .cmp(&version_key(&left.version))
            .then_with(|| right.version.cmp(&left.version))
            .then_with(|| right.architectures.len().cmp(&left.architectures.len()))
            .then_with(|| left.sha256.cmp(&right.sha256))
    });
    Ok(resolved)
}

fn merge_same_digest_mirrors(assets: &mut [ResolvedMobileAsset]) {
    let snapshot: Vec<(String, u64, String, Vec<String>)> = assets
        .iter()
        .map(|a| {
            (
                a.sha256.clone(),
                a.bytes,
                a.download_url.clone(),
                a.mirror_urls.clone(),
            )
        })
        .collect();
    for asset in assets.iter_mut() {
        let mut combined = asset.mirror_urls.clone();
        for (sha, bytes, url, mirrors) in &snapshot {
            if *sha != asset.sha256 || *bytes != asset.bytes {
                continue;
            }
            if *url != asset.download_url {
                combined.push(url.clone());
            }
            combined.extend(
                mirrors
                    .iter()
                    .filter(|mirror| **mirror != asset.download_url)
                    .cloned(),
            );
        }
        asset.mirror_urls = deduplicate_mirror_urls(&combined);
    }
}

fn parse_single_pallas_asset(
    item: &Json,
    default_asset_type: &str,
    default_platform: &str,
    allow_loopback_http: bool,
) -> Result<ResolvedMobileAsset, CoreError> {
    let download_url = extract_pallas_asset_url(item, allow_loopback_http)?;
    let archive_key = archive_key(item, &download_url)?;
    let mirror_urls = extract_pallas_mirror_urls(item, &download_url, allow_loopback_http);
    let bytes = extract_pallas_asset_bytes(item)?;
    let unpacked_bytes = if archive_key.is_some() {
        let unpacked = item
            .get("_UnarchivedSize")
            .map_or(Some(bytes), Json::as_u64)
            .filter(|n| (1..=crate::apple_archive::MAX_BYTES).contains(n))
            .ok_or_else(|| catalog_error("invalid AppleArchive unpacked size"))?;
        if bytes > crate::apple_archive::MAX_BYTES {
            return Err(catalog_error("AppleArchive exceeds size limit"));
        }
        Some(unpacked)
    } else {
        None
    };
    let sha256 = extract_pallas_sha256(item)?;
    let platform = extract_pallas_platform(item, default_platform);
    let version = extract_pallas_version(item)?;
    let build = extract_str_any(item, &["Build", "BuildVersion", "BuildUpdate"]);
    let asset_type = extract_str_any(item, &["AssetType", "__AssetType"])
        .unwrap_or_else(|| default_asset_type.to_owned());
    let architectures = extract_pallas_architectures(item);
    let mut filename =
        derive_pallas_filename(&download_url, &platform, &version, build.as_deref())?;
    if archive_key.is_some() {
        // Desktop resume and saved-runtime matching both read the architecture
        // from the filename, since Pallas transport URLs only carry opaque IDs.
        let arch = match architectures.as_slice() {
            [only] if matches!(only.as_str(), "arm64" | "x86_64") => only.as_str(),
            _ if matches_architectures(&architectures, ArchFilter::Universal) => "universal",
            _ => "any",
        };
        filename = format!("{}_{arch}.dmg", filename.trim_end_matches(".dmg"));
        safe_filename(&filename, ".dmg")
            .ok_or_else(|| catalog_error("invalid architecture-qualified runtime filename"))?;
    }

    Ok(ResolvedMobileAsset {
        archive_key,
        unpacked_bytes,
        asset_type,
        platform,
        version,
        build,
        architectures,
        download_url,
        mirror_urls,
        filename,
        bytes,
        sha256,
    })
}

fn archive_key(item: &Json, url: &str) -> Result<Option<Zeroizing<[u8; 32]>>, CoreError> {
    let archive = item.get("AssetFormat").and_then(Json::as_str) == Some("AppleArchive")
        || url
            .split(['?', '#'])
            .next()
            .is_some_and(|path| path.to_ascii_lowercase().ends_with(".aar"));
    if !archive {
        return Ok(None);
    }
    let invalid = || catalog_error("AppleArchive requires a valid 32-byte base64 decryption key");
    let encoded = item
        .get("ArchiveDecryptionKey")
        .and_then(Json::as_str)
        .filter(|s| s.len() == 44)
        .ok_or_else(invalid)?;
    let mut key = Zeroizing::new([0; 32]);
    let len = base64::engine::general_purpose::STANDARD
        .decode_slice(encoded, key.as_mut())
        .map_err(|_| invalid())?;
    if len != 32 {
        return Err(invalid());
    }
    Ok(Some(key))
}

impl ResolvedMobileAsset {
    fn staging_name(&self) -> String {
        if self.archive_key.is_some() {
            format!("{}.aar", self.filename.trim_end_matches(".dmg"))
        } else {
            self.filename.clone()
        }
    }
}

fn extract_pallas_mirror_urls(
    item: &Json,
    primary_url: &str,
    allow_loopback_http: bool,
) -> Vec<String> {
    let mut candidates = Vec::new();
    collect_alternate_base_urls(item, primary_url, allow_loopback_http, &mut candidates);
    for key in ["AlternateURLs", "mirror_urls"] {
        let Some(urls) = item.get(key).and_then(Json::as_array) else {
            continue;
        };
        for raw in urls.iter().filter_map(Json::as_str).map(str::trim) {
            if raw != primary_url && is_allowed_mobile_asset_cdn_url(raw, allow_loopback_http) {
                candidates.push(raw.to_owned());
            }
        }
    }
    deduplicate_mirror_urls(&candidates)
}

fn collect_alternate_base_urls(
    item: &Json,
    primary_url: &str,
    allow_loopback_http: bool,
    out: &mut Vec<String>,
) {
    let (Some(alt_bases), Some(rel)) = (
        item.get("__AlternateBaseURLs").and_then(Json::as_array),
        item.get("__RelativePath").and_then(Json::as_str),
    ) else {
        return;
    };
    let rel_trimmed = rel.trim().trim_start_matches('/');
    if rel_trimmed.is_empty() {
        return;
    }
    for base in alt_bases.iter().filter_map(Json::as_str) {
        let base_trimmed = base.trim().trim_end_matches('/');
        if base_trimmed.is_empty() {
            continue;
        }
        let candidate = format!("{base_trimmed}/{rel_trimmed}");
        if candidate != primary_url
            && is_allowed_mobile_asset_cdn_url(&candidate, allow_loopback_http)
        {
            out.push(candidate);
        }
    }
}

fn extract_pallas_asset_url(item: &Json, allow_loopback_http: bool) -> Result<String, CoreError> {
    let raw_url = if let (Some(base), Some(rel)) = (
        item.get("__BaseURL").and_then(Json::as_str),
        item.get("__RelativePath").and_then(Json::as_str),
    ) {
        let base_trimmed = base.trim().trim_end_matches('/');
        let rel_trimmed = rel.trim().trim_start_matches('/');
        if base_trimmed.is_empty() || rel_trimmed.is_empty() {
            return Err(catalog_error(
                "Pallas asset has empty __BaseURL or __RelativePath",
            ));
        }
        format!("{base_trimmed}/{rel_trimmed}")
    } else if let Some(direct) = extract_str_any(item, &["url", "DownloadUrl"]) {
        direct
    } else {
        return Err(catalog_error(
            "Pallas asset missing __BaseURL/__RelativePath",
        ));
    };
    if !is_allowed_mobile_asset_cdn_url(&raw_url, allow_loopback_http) {
        return Err(catalog_error(format!(
            "refusing untrusted MobileAsset download host: {}",
            redact_url_for_diagnostics(&raw_url)
        )));
    }
    Ok(raw_url)
}

fn extract_pallas_asset_bytes(item: &Json) -> Result<u64, CoreError> {
    for key in ["_DownloadSize", "fileSize", "bytes"] {
        if let Some(val) = item.get(key) {
            let parsed = val
                .as_u64()
                .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()));
            if let Some(size) = parsed
                && size > 0
            {
                return Ok(size);
            }
        }
    }
    Err(catalog_error(
        "Pallas asset missing positive _DownloadSize byte count",
    ))
}

fn extract_pallas_sha256(item: &Json) -> Result<String, CoreError> {
    if let Some(value) = item.get("_Measurement-SHA256") {
        return measurement_sha256(
            value
                .as_str()
                .ok_or_else(|| catalog_error("invalid Pallas SHA-256 measurement"))?,
        );
    }
    for key in ["sha256", "SHA256", "_SHA256"] {
        if let Some(raw) = item.get(key).and_then(Json::as_str) {
            return parse_hex_sha256(raw);
        }
    }
    if let Some(alg) = item.get("_MeasurementAlgorithm").and_then(Json::as_str)
        && !alg.trim().eq_ignore_ascii_case("SHA-256")
        && !alg.trim().eq_ignore_ascii_case("SHA256")
    {
        return Err(catalog_error(format!(
            "refusing MobileAsset with non-SHA-256 algorithm '{alg}'"
        )));
    }
    let Some(measurement) = item.get("_Measurement").and_then(Json::as_str) else {
        return Err(catalog_error(
            "refusing MobileAsset without cryptographic SHA-256 digest",
        ));
    };
    measurement_sha256(measurement)
}

fn measurement_sha256(measurement: &str) -> Result<String, CoreError> {
    let trimmed = measurement.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return parse_hex_sha256(trimmed);
    }
    let decoded = decode_base64_any(trimmed, 128)
        .map_err(|_| catalog_error("refusing MobileAsset with malformed SHA-256 _Measurement"))?;
    if decoded.len() != SHA256_RAW_BYTES_LEN {
        return Err(catalog_error(format!(
            "refusing MobileAsset with invalid SHA-256 digest length ({} bytes)",
            decoded.len()
        )));
    }
    Ok(encode_lower_hex(&decoded))
}

fn parse_hex_sha256(raw: &str) -> Result<String, CoreError> {
    let lower = raw.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&lower) {
        return Err(catalog_error(format!(
            "refusing MobileAsset with invalid 64-hex SHA-256 digest (len={})",
            lower.len()
        )));
    }
    Ok(lower)
}

fn extract_pallas_platform(item: &Json, default_platform: &str) -> String {
    extract_str_any(item, &["Platform", "platform", "SupportedPlatform"])
        .and_then(|raw| normalize_catalog_platform(&raw).map(str::to_owned))
        .unwrap_or_else(|| {
            normalize_catalog_platform(default_platform)
                .unwrap_or(default_platform)
                .to_owned()
        })
}

fn extract_pallas_version(item: &Json) -> Result<String, CoreError> {
    extract_str_any(
        item,
        &[
            "SimulatorVersion",
            "OSVersion",
            "ProductVersion",
            "__AssetVersion",
            "version",
        ],
    )
    .ok_or_else(|| catalog_error("Pallas asset missing runtime version"))
}

fn extract_pallas_architectures(item: &Json) -> Vec<String> {
    for key in [
        "SupportedArchitectures",
        "Architectures",
        "architectures",
        "SupportedArchitecture",
        "Architecture",
    ] {
        if let Some(arr) = item.get(key).and_then(Json::as_array) {
            let collected: Vec<String> = arr
                .iter()
                .filter_map(Json::as_str)
                .map(str::to_owned)
                .collect();
            let normalized = normalize_architectures(&collected);
            if !normalized.is_empty() {
                return normalized;
            }
        }
        if let Some(single) = item.get(key).and_then(Json::as_str) {
            let normalized = normalize_architectures(&[single.to_owned()]);
            if !normalized.is_empty() {
                return normalized;
            }
        }
    }
    Vec::new()
}

fn extract_str_any(item: &Json, keys: &[&str]) -> Option<String> {
    keys.iter()
        .filter_map(|key| item.get(*key).and_then(Json::as_str))
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(str::to_owned)
}

fn derive_pallas_filename(
    url: &str,
    platform: &str,
    version: &str,
    build: Option<&str>,
) -> Result<String, CoreError> {
    if let Some(uri_path) = url.split(['?', '#']).next()
        && let Some(candidate) = uri_path.rsplit('/').next()
        && let Some(safe) = safe_filename(candidate, ".dmg")
    {
        return Ok(safe.to_owned());
    }
    let clean_platform: String = platform
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let clean_version: String = version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
        .collect();
    let fallback = match build {
        Some(b) if !b.trim().is_empty() => {
            let clean_build: String = b.chars().filter(char::is_ascii_alphanumeric).collect();
            format!("{clean_platform}_{clean_version}_{clean_build}.dmg")
        }
        _ => format!("{clean_platform}_{clean_version}.dmg"),
    };
    safe_filename(&fallback, ".dmg")
        .map(str::to_owned)
        .ok_or_else(|| catalog_error("cannot derive safe .dmg filename for MobileAsset"))
}

/// Queries Pallas and returns all validated [`ResolvedMobileAsset`] records.
///
/// # Errors
///
/// Propagates Pallas transport, decoding, and fail-closed validation errors.
pub fn resolve_mobile_assets_from_pallas(
    pallas_url: &str,
    query: &PallasQuery,
    allow_loopback_http: bool,
) -> Result<Vec<ResolvedMobileAsset>, CoreError> {
    let mut payload = query_pallas_assets(pallas_url, query, allow_loopback_http)?;
    let default_platform = query.platform.as_deref().unwrap_or("iOS");
    let result = parse_pallas_assets(
        &payload,
        &query.asset_type,
        default_platform,
        allow_loopback_http,
    );
    if let Some(assets) = payload.get_mut("Assets").and_then(Json::as_array_mut) {
        for item in assets {
            if let Some(Json::String(encoded)) = item.get_mut("ArchiveDecryptionKey") {
                encoded.zeroize();
            }
        }
    }
    result
}

/// Selects the best matching [`ResolvedMobileAsset`] for optional version/build and [`ArchFilter`].
///
/// # Errors
///
/// Returns [`CoreError::DownloadFailed`] when no asset satisfies the filters.
pub fn select_resolved_mobile_asset<'a>(
    assets: &'a [ResolvedMobileAsset],
    version_hint: Option<&str>,
    build_hint: Option<&str>,
    arch_filter: ArchFilter,
) -> Result<&'a ResolvedMobileAsset, CoreError> {
    let ver = version_hint.map(str::trim).filter(|s| !s.is_empty());
    let build = build_hint.map(str::trim).filter(|s| !s.is_empty());

    let matched = assets
        .iter()
        .filter(|asset| matches_architectures(&asset.architectures, arch_filter))
        .filter(|asset| ver.is_none_or(|v| version_matches(&asset.version, v)))
        .filter(|asset| build.is_none_or(|b| asset.build.as_deref() == Some(b)))
        .max_by(|left, right| {
            let exact_ver = |v: &str| ver.is_some_and(|want| v == want);
            exact_ver(&left.version)
                .cmp(&exact_ver(&right.version))
                .then_with(|| version_key(&left.version).cmp(&version_key(&right.version)))
                .then_with(|| left.architectures.len().cmp(&right.architectures.len()))
                .then_with(|| left.version.cmp(&right.version))
        });

    matched.ok_or_else(|| {
        catalog_error(format!(
            "no MobileAsset runtime matched version={} arch={}",
            ver.unwrap_or("any"),
            arch_filter.as_str()
        ))
    })
}

fn version_matches(actual: &str, query: &str) -> bool {
    actual == query
        || actual
            .strip_prefix(query)
            .is_some_and(|rest| rest.starts_with(['.', '-', ' ', '_']))
}

/// Enforces `available_bytes >= incoming_bytes + floor_bytes` using a caller-supplied
/// free-space probe so tests run deterministically on any host disk.
///
/// # Errors
///
/// Returns [`CoreError::InsufficientDiskSpace`] when free space is below the floor
/// or byte addition overflows, or propagates probe I/O errors.
///
/// # Panics
///
/// Panics only if an internal postcondition invariant on available bytes fails.
pub fn ensure_mobile_asset_disk_space<F>(
    target_dir: &Path,
    incoming_bytes: u64,
    floor_bytes: u64,
    available_probe: F,
) -> Result<u64, CoreError>
where
    F: FnOnce(&Path) -> Result<u64, CoreError>,
{
    let available_bytes = available_probe(target_dir)?;
    let Some(required_bytes) = incoming_bytes.checked_add(floor_bytes) else {
        return Err(CoreError::InsufficientDiskSpace {
            path: target_dir.to_path_buf(),
            available_bytes,
            required_bytes: u64::MAX,
        });
    };
    if available_bytes < required_bytes {
        return Err(CoreError::InsufficientDiskSpace {
            path: target_dir.to_path_buf(),
            available_bytes,
            required_bytes,
        });
    }
    assert!(available_bytes >= required_bytes);
    Ok(available_bytes)
}

/// Resolves a `CatalogDownloadMethod::MobileAsset` entry through Pallas, enforces the
/// 20 GiB disk floor, downloads, verifies SHA-256 fail-closed, and commits into
/// `DATA/apple/blobs/sha256/<sha256>`.
///
/// # Errors
///
/// Returns Pallas, digest, disk-space, download, or store errors without mutating
/// the Apple Artifact Store on any failure.
pub fn download_and_import_mobile_asset(
    paths: &ToolboxPaths,
    entry: &CatalogEntry,
    arch_filter: ArchFilter,
    options: &MobileAssetDownloadOptions,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Result<crate::apple_catalog::CatalogDownloadOutcome, CoreError> {
    download_and_import_mobile_asset_with_probe(
        paths,
        entry,
        arch_filter,
        options,
        available_disk_space_bytes,
        true,
        on_event,
    )
}

/// Variant of [`download_and_import_mobile_asset`] accepting a custom disk-space probe
/// for offline tests that verify `< 20 GiB` refusal on any host disk.
///
/// # Errors
///
/// Returns the same errors as [`download_and_import_mobile_asset`].
pub fn download_and_import_mobile_asset_with_probe<F>(
    paths: &ToolboxPaths,
    entry: &CatalogEntry,
    arch_filter: ArchFilter,
    options: &MobileAssetDownloadOptions,
    available_probe: F,
    enforce_inner_statvfs_floor: bool,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Result<crate::apple_catalog::CatalogDownloadOutcome, CoreError>
where
    F: FnOnce(&Path) -> Result<u64, CoreError>,
{
    let query = PallasQuery::for_catalog_entry(entry, arch_filter)?;
    let assets = resolve_mobile_assets_from_pallas(
        &options.pallas_url,
        &query,
        options.allow_loopback_http,
    )?;
    let version_hint = (!entry.version.trim().is_empty()).then_some(entry.version.as_str());
    let resolved = select_resolved_mobile_asset(
        &assets,
        version_hint,
        entry.build_version.as_deref(),
        arch_filter,
    )?;
    download_and_import_resolved_asset_internal(
        paths,
        resolved,
        Some(entry),
        options,
        available_probe,
        enforce_inner_statvfs_floor,
        on_event,
    )
}

/// Downloads and commits a pre-resolved [`ResolvedMobileAsset`] with fail-closed
/// cryptographic SHA-256 enforcement and disk-space floor validation.
///
/// # Errors
///
/// Rejects missing/invalid SHA-256 digests, insufficient disk space, mismatched
/// downloaded hashes, or corrupt DMG trailers without mutating the store.
pub fn download_and_import_resolved_asset_with_probe<F>(
    paths: &ToolboxPaths,
    resolved: &ResolvedMobileAsset,
    options: &MobileAssetDownloadOptions,
    available_probe: F,
    enforce_inner_statvfs_floor: bool,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Result<crate::apple_catalog::CatalogDownloadOutcome, CoreError>
where
    F: FnOnce(&Path) -> Result<u64, CoreError>,
{
    download_and_import_resolved_asset_internal(
        paths,
        resolved,
        None,
        options,
        available_probe,
        enforce_inner_statvfs_floor,
        on_event,
    )
}

fn download_and_import_resolved_asset_internal<F>(
    paths: &ToolboxPaths,
    resolved: &ResolvedMobileAsset,
    entry_template: Option<&CatalogEntry>,
    options: &MobileAssetDownloadOptions,
    available_probe: F,
    enforce_inner_statvfs_floor: bool,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Result<crate::apple_catalog::CatalogDownloadOutcome, CoreError>
where
    F: FnOnce(&Path) -> Result<u64, CoreError>,
{
    validate_resolved_asset_preconditions(resolved, options.allow_loopback_http)?;
    let fingerprint = format!(
        "{:x}",
        Sha256::digest(redact_url_for_diagnostics(&resolved.download_url).as_bytes())
    );
    let destination_dir = paths.apple_downloads_dir().join(&fingerprint);
    let part_path = destination_dir.join(resolved.staging_name());
    let already_on_disk = fs::metadata(&part_path).map_or(0, |meta| meta.len().min(resolved.bytes));
    let blobs_dir = paths.apple_blobs_dir();
    ensure_mobile_asset_disk_space(
        &blobs_dir,
        resolved.bytes.saturating_sub(already_on_disk),
        options
            .disk_space_floor_bytes
            .saturating_add(resolved.unpacked_bytes.unwrap_or(0)),
        available_probe,
    )?;

    let locks_dir = paths.locks_dir().join("catalog");
    ensure_dir(&locks_dir)?;
    let _cleanup_lock = lock_catalog_download(&locks_dir.join(fingerprint))?;
    ensure_dir(&destination_dir)?;
    let lock = lock_catalog_download(&destination_dir.join("download.lock"))?;

    let inner_floor = if enforce_inner_statvfs_floor {
        options.disk_space_floor_bytes
    } else {
        0
    };
    let outcome = execute_verified_mobile_asset_transfer(
        paths,
        resolved,
        entry_template,
        &destination_dir,
        options,
        inner_floor,
        on_event,
    );
    drop(lock);
    if outcome.is_ok() {
        remove_dir_best_effort(&destination_dir);
    }
    outcome
}

fn execute_verified_mobile_asset_transfer(
    paths: &ToolboxPaths,
    resolved: &ResolvedMobileAsset,
    entry_template: Option<&CatalogEntry>,
    destination_dir: &Path,
    options: &MobileAssetDownloadOptions,
    inner_floor: u64,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Result<crate::apple_catalog::CatalogDownloadOutcome, CoreError> {
    let mut raw_mirrors = Vec::with_capacity(resolved.mirror_urls.len().saturating_add(1));
    raw_mirrors.push(resolved.download_url.clone());
    raw_mirrors.extend(resolved.mirror_urls.iter().cloned());
    let mirror_urls = deduplicate_mirror_urls(&raw_mirrors);

    let request = ArtifactDownloadRequest {
        mirror_urls,
        destination_dir: destination_dir.to_path_buf(),
        filename: resolved.staging_name(),
        expected_sha256: Some(resolved.sha256.clone()),
        expected_bytes: resolved.bytes,
        connections: options.connections.unwrap_or(PARALLEL_CONNECTIONS_DEFAULT),
        min_chunk_bytes: CHUNK_BYTES_MIN,
        disk_space_floor_bytes: if inner_floor == 0 {
            0
        } else {
            inner_floor.saturating_add(resolved.unpacked_bytes.unwrap_or(0))
        },
        retries_max: CHUNK_RETRIES_MAX,
        allow_loopback_http: options.allow_loopback_http,
        cookies: None,
    };
    let downloader = select_host_artifact_downloader(&request);
    let download = downloader.download_artifact(&request, on_event)?;
    if let Err(err) = verify_part_fail_closed(&download.part_path, resolved) {
        remove_file_best_effort(&download.part_path);
        remove_file_best_effort(&PathBuf::from(format!(
            "{}.chunks.json",
            download.part_path.display()
        )));
        return Err(err);
    }
    let import = if let Some(key) = &resolved.archive_key {
        import_archive(
            paths,
            resolved,
            &download.part_path,
            key,
            inner_floor,
            on_event,
        )?
    } else {
        apple_store::commit_downloaded_artifact(
            paths,
            &download.part_path,
            &resolved.filename,
            inner_floor,
        )?
    };
    if resolved.archive_key.is_none() && import.record.sha256 != resolved.sha256 {
        return Err(CoreError::ChecksumMismatch {
            expected: resolved.sha256.clone(),
            actual: import.record.sha256,
        });
    }
    let mut updated_entry = build_resolved_catalog_entry(resolved, entry_template);
    if resolved.archive_key.is_some() {
        updated_entry.bytes = import.record.bytes;
        updated_entry.sha256 = Some(import.record.sha256.clone());
        updated_entry.download_url = None;
        updated_entry.mirror_urls.clear();
    }
    Ok(crate::apple_catalog::CatalogDownloadOutcome {
        entry: updated_entry,
        import,
    })
}

fn import_archive(
    paths: &ToolboxPaths,
    resolved: &ResolvedMobileAsset,
    archive: &Path,
    key: &[u8; 32],
    floor: u64,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Result<apple_store::ImportOutcome, CoreError> {
    let staged = archive.with_file_name(&resolved.filename);
    let available = available_disk_space_bytes(
        archive
            .parent()
            .ok_or_else(|| catalog_error("missing archive directory"))?,
    )?;
    let limit = available
        .saturating_sub(floor)
        .min(crate::apple_archive::MAX_BYTES);
    let input =
        fs::File::open(archive).map_err(|e| CoreError::io("open AppleArchive", archive, &e))?;
    // The per-download lock excludes other writers. Discard incomplete output
    // after a crash, but preserve the verified transport for a retry.
    remove_file_best_effort(&staged);
    let mut output = fs::File::create_new(&staged)
        .map_err(|e| CoreError::io("stage runtime DMG", &staged, &e))?;
    let result = crate::apple_archive::extract(
        input,
        resolved.bytes,
        key,
        limit,
        &mut output,
        &mut |extracted_bytes, total_bytes| {
            on_event(&DownloadEvent::Extracting {
                extracted_bytes,
                total_bytes,
            });
        },
    )
    .and_then(|()| output.sync_all())
    .map_err(|e| catalog_error(format!("AppleArchive extraction failed: {e}")));
    drop(output);
    let import = result.and_then(|()| {
        apple_store::commit_downloaded_artifact(paths, &staged, &resolved.filename, floor)
    });
    if import.is_err() {
        remove_file_best_effort(&staged);
    }
    import
}

fn validate_resolved_asset_preconditions(
    resolved: &ResolvedMobileAsset,
    allow_loopback_http: bool,
) -> Result<(), CoreError> {
    if resolved.unpacked_bytes.is_some() != resolved.archive_key.is_some() {
        return Err(catalog_error(
            "AppleArchive must be resolved again to obtain its key",
        ));
    }
    if !is_valid_sha256_hex(&resolved.sha256) {
        return Err(catalog_error(format!(
            "refusing MobileAsset without valid 64-hex SHA-256 digest (got len={})",
            resolved.sha256.len()
        )));
    }
    if resolved.bytes == 0 {
        return Err(catalog_error(
            "refusing MobileAsset with zero expected byte length",
        ));
    }
    if !is_allowed_mobile_asset_cdn_url(&resolved.download_url, allow_loopback_http) {
        return Err(catalog_error(format!(
            "refusing untrusted MobileAsset CDN URL: {}",
            redact_url_for_diagnostics(&resolved.download_url)
        )));
    }
    for mirror in &resolved.mirror_urls {
        if !is_allowed_mobile_asset_cdn_url(mirror, allow_loopback_http) {
            return Err(catalog_error(format!(
                "refusing untrusted MobileAsset mirror URL: {}",
                redact_url_for_diagnostics(mirror)
            )));
        }
    }
    if safe_filename(&resolved.filename, ".dmg").is_none() {
        return Err(catalog_error(
            "refusing MobileAsset with unsafe .dmg filename",
        ));
    }
    Ok(())
}

fn verify_part_fail_closed(
    part_path: &Path,
    resolved: &ResolvedMobileAsset,
) -> Result<(), CoreError> {
    let (actual_sha256, actual_bytes) = sha256_file_streaming(part_path)?;
    if actual_bytes != resolved.bytes {
        return Err(CoreError::ByteCountMismatch {
            expected: resolved.bytes,
            actual: actual_bytes,
        });
    }
    if actual_sha256 != resolved.sha256 {
        return Err(CoreError::ChecksumMismatch {
            expected: resolved.sha256.clone(),
            actual: actual_sha256,
        });
    }
    Ok(())
}

fn build_resolved_catalog_entry(
    resolved: &ResolvedMobileAsset,
    template: Option<&CatalogEntry>,
) -> CatalogEntry {
    let id = template.map_or_else(
        || {
            format!(
                "mobile-asset-{}-{}",
                resolved.platform.to_ascii_lowercase(),
                resolved.version
            )
        },
        |entry| entry.id.clone(),
    );
    let name = template.map_or_else(
        || {
            format!(
                "{} {} Simulator Runtime",
                resolved.platform, resolved.version
            )
        },
        |entry| entry.name.clone(),
    );
    let is_prerelease = template.is_some_and(|entry| entry.is_prerelease);
    CatalogEntry {
        id,
        kind: CatalogArtifactKind::SimulatorRuntimeDmg,
        platform: resolved.platform.clone(),
        architectures: resolved.architectures.clone(),
        name,
        version: resolved.version.clone(),
        build_version: resolved.build.clone(),
        asset_type: Some(resolved.asset_type.clone()),
        asset_audience: template.and_then(|entry| entry.asset_audience.clone()),
        is_prerelease,
        filename: resolved.filename.clone(),
        download_method: CatalogDownloadMethod::MobileAsset,
        download_url: Some(resolved.download_url.clone()),
        mirror_urls: resolved.mirror_urls.clone(),
        bytes: resolved.bytes,
        sha256: Some(resolved.sha256.clone()),
        requires_auth: false,
        host_min_macos: template.and_then(|entry| entry.host_min_macos.clone()),
        host_min_xcode: template.and_then(|entry| entry.host_min_xcode.clone()),
    }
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

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::TcpListener;
    use std::thread;

    use tempfile::TempDir;

    use super::*;
    use crate::apple_store::list_artifacts;
    use crate::paths::EnvSnapshot;

    fn encode_b64url(bytes: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut i = 0usize;
        while i < bytes.len() {
            let b0 = bytes[i];
            let b1 = bytes.get(i + 1).copied().unwrap_or(0);
            let b2 = bytes.get(i + 2).copied().unwrap_or(0);
            out.push(TBL[usize::from(b0 >> 2)] as char);
            out.push(TBL[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
            if i + 1 < bytes.len() {
                out.push(TBL[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char);
            }
            if i + 2 < bytes.len() {
                out.push(TBL[usize::from(b2 & 0x3f)] as char);
            }
            i += 3;
        }
        out
    }

    fn fixture_dmg(version: &str, body: &[u8]) -> Vec<u8> {
        let plist = format!(
            "<plist><dict><key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>"
        );
        let mut trailer = [0u8; 512];
        trailer[0..4].copy_from_slice(b"koly");
        trailer[4..8].copy_from_slice(&4u32.to_be_bytes());
        trailer[8..12].copy_from_slice(&512u32.to_be_bytes());
        trailer[216..224].copy_from_slice(&(body.len() as u64).to_be_bytes());
        trailer[224..232].copy_from_slice(&(plist.len() as u64).to_be_bytes());

        let mut out = Vec::with_capacity(body.len() + plist.len() + 512);
        out.extend_from_slice(body);
        out.extend_from_slice(plist.as_bytes());
        out.extend_from_slice(&trailer);
        out
    }

    fn fixture_paths(dir: &TempDir) -> ToolboxPaths {
        ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap()
    }

    fn mobile_entry(version: &str) -> CatalogEntry {
        CatalogEntry {
            id: format!("ios-{version}"),
            kind: CatalogArtifactKind::SimulatorRuntimeDmg,
            platform: String::from("iOS"),
            architectures: Vec::new(),
            name: format!("iOS {version} Simulator Runtime"),
            version: version.to_owned(),
            build_version: Some(String::from("24A434")),
            asset_type: Some(String::from("com.apple.MobileAsset.iOSSimulatorRuntime")),
            asset_audience: Some(String::from(DEFAULT_SIMULATOR_ASSET_AUDIENCE)),
            is_prerelease: false,
            filename: String::new(),
            download_method: CatalogDownloadMethod::MobileAsset,
            download_url: None,
            mirror_urls: Vec::new(),
            bytes: 0,
            sha256: None,
            requires_auth: false,
            host_min_macos: None,
            host_min_xcode: None,
        }
    }

    fn read_http_req(stream: &mut std::net::TcpStream) -> String {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        reader.read_line(&mut req_line).unwrap();
        let mut len = 0usize;
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                len = v.trim().parse().unwrap_or(0);
            }
            line.clear();
        }
        if len > 0 {
            let mut body_buf = vec![0u8; len];
            std::io::Read::read_exact(&mut reader, &mut body_buf).unwrap();
        }
        req_line
    }

    fn spawn_pallas_and_cdn_server(
        requests: usize,
        pallas_body: Vec<u8>,
        dmg_bytes: Vec<u8>,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for _ in 0..requests {
                let (mut stream, _) = listener.accept().unwrap();
                let req_line = read_http_req(&mut stream);
                let body: &[u8] = if req_line.contains("/v2/assets") {
                    &pallas_body
                } else {
                    &dmg_bytes
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(hdr.as_bytes()).unwrap();
                if !req_line.starts_with("HEAD ") {
                    stream.write_all(body).unwrap();
                }
            }
        });
        (format!("http://{addr}"), handle)
    }

    fn spawn_jws_pallas_and_cdn_server(
        dmg_bytes: Vec<u8>,
        sha256: String,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_url = base_url.clone();
        let handle = thread::spawn(move || {
            for idx in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let req_line = read_http_req(&mut stream);
                let payload = if idx == 0 {
                    build_jws_fixture_payload(&srv_url, dmg_bytes.len(), &sha256)
                } else {
                    dmg_bytes.clone()
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                stream.write_all(hdr.as_bytes()).unwrap();
                if !req_line.starts_with("HEAD ") {
                    stream.write_all(&payload).unwrap();
                }
            }
        });
        (base_url, handle)
    }

    fn build_jws_fixture_payload(base_url: &str, dmg_len: usize, sha256: &str) -> Vec<u8> {
        let json = serde_json::json!({
            "Assets": [{
                "__BaseURL": format!("{base_url}/cdn/"),
                "__RelativePath": "iOS_27.0_arm64.dmg",
                "_DownloadSize": dmg_len,
                "sha256": sha256,
                "SupportedArchitectures": ["arm64"],
                "SimulatorVersion": "27.0",
                "Build": "24A434"
            }]
        });
        format!(
            "{}.{}.{}",
            encode_b64url(br#"{"alg":"ES256"}"#),
            encode_b64url(json.to_string().as_bytes()),
            encode_b64url(b"sig")
        )
        .into_bytes()
    }

    #[test]
    fn validates_pallas_and_cdn_urls_and_decodes_jws_and_plain_json() {
        assert!(is_allowed_pallas_url(DEFAULT_PALLAS_ASSETS_URL, false));
        assert!(!is_allowed_pallas_url(
            "https://evil.example/v2/assets",
            false
        ));
        assert!(!is_allowed_pallas_url(
            "http://gdmf.apple.com/v2/assets",
            false
        ));
        assert!(is_allowed_pallas_url(
            "http://127.0.0.1:8080/v2/assets",
            true
        ));

        assert!(is_allowed_mobile_asset_cdn_url(
            "https://updates.cdn-apple.com/path/runtime.dmg",
            false
        ));
        assert!(!is_allowed_mobile_asset_cdn_url(
            "https://evil.example/runtime.dmg",
            false
        ));

        let payload_json = serde_json::json!({ "Assets": [{ "SimulatorVersion": "27.0" }] });
        let jws = format!(
            "{}.{}.{}",
            encode_b64url(br#"{"alg":"ES256"}"#),
            encode_b64url(payload_json.to_string().as_bytes()),
            encode_b64url(b"signature")
        );
        assert_eq!(
            decode_pallas_response(jws.as_bytes()).unwrap(),
            payload_json
        );
        assert_eq!(
            decode_pallas_response(payload_json.to_string().as_bytes()).unwrap(),
            payload_json
        );
        assert!(decode_pallas_response(b"not-jws-or-json").is_err());
        assert!(decode_pallas_response(b"").is_err());
        assert!(decode_base64url("abc+", 64).is_err());
    }

    #[test]
    fn pallas_requests_catalog_build_and_rejects_invalid_archive_key() {
        let query = PallasQuery::for_simulator_runtime(
            "iOS",
            Some("26.5"),
            Some("23F77"),
            ArchFilter::X86_64,
        )
        .unwrap();
        let body = serde_json::to_value(query).unwrap();
        assert_eq!(body["RequestedBuild"], "23F77");
        assert!(body.get("BuildVersion").is_none());
        let archive = serde_json::json!({"Assets":[{"AssetFormat":"AppleArchive",
            "__BaseURL":"https://updates.cdn-apple.com/", "__RelativePath":"runtime.aar",
            "ArchiveDecryptionKey":"never-print-this"}]});
        let err = parse_pallas_assets(&archive, "test", "iOS", false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("AppleArchive"));
        assert!(!err.contains("never-print-this"));
    }

    #[test]
    fn archive_filename_checks_the_final_architecture_suffix() {
        let mut item = serde_json::json!({
            "SimulatorVersion":"26.5", "url":"https://updates.cdn-apple.com/runtime.aar",
            "ArchiveDecryptionKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "_DownloadSize":100, "Architectures":["arm64"],
            "_Measurement-SHA256":"ERERERERERERERERERERERERERERERERERERERERERE="
        });
        let build_len = 240 - "iOS_26.5__arm64.dmg".len();
        item["Build"] = Json::String("A".repeat(build_len));
        let asset = parse_single_pallas_asset(&item, "test", "iOS", false).unwrap();
        assert_eq!(asset.filename.len(), 240);
        assert!(asset.filename.ends_with("_arm64.dmg"));
        item["Build"] = Json::String("A".repeat(build_len + 1));
        assert!(parse_single_pallas_asset(&item, "test", "iOS", false).is_err());
    }

    #[test]
    fn archive_credentials_are_private_and_headroom_includes_both_files() {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let mut payload = serde_json::json!({"Assets":[{
            "AssetFormat":"AppleArchive","SimulatorVersion":"26.5",
            "url":"https://updates.cdn-apple.com/runtime.aar",
            "ArchiveDecryptionKey":key,"_DownloadSize":100,"_UnarchivedSize":105,
            "Architectures":["arm64"],"_MeasurementAlgorithm":"SHA-1",
            "_Measurement-SHA256":"ERERERERERERERERERERERERERERERERERERERERERE="
        }]});
        let asset = parse_pallas_assets(&payload, "test", "iOS", false)
            .unwrap()
            .remove(0);
        assert_eq!(asset.sha256, "11".repeat(32));
        assert_eq!(asset.filename, "iOS_26.5_arm64.dmg");
        assert_eq!(asset.staging_name(), "iOS_26.5_arm64.aar");
        assert!(!format!("{asset:?}").contains(key));
        let public = serde_json::to_string(&asset).unwrap();
        assert!(!public.contains(key));
        assert!(!public.contains("ArchiveDecryptionKey"));
        let dir = TempDir::new().unwrap();
        let paths = fixture_paths(&dir);
        let options = MobileAssetDownloadOptions {
            disk_space_floor_bytes: 10,
            ..Default::default()
        };
        let err = download_and_import_resolved_asset_with_probe(
            &paths,
            &asset,
            &options,
            |_| Ok(214),
            false,
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(
            err,
            CoreError::InsufficientDiskSpace {
                required_bytes: 215,
                ..
            }
        ));
        for value in [
            serde_json::Value::Null,
            serde_json::json!("AQID"),
            serde_json::json!("!".repeat(44)),
        ] {
            payload["Assets"][0]["ArchiveDecryptionKey"] = value;
            assert!(parse_pallas_assets(&payload, "test", "iOS", false).is_err());
        }
    }

    #[test]
    fn pallas_trust_fallback_is_narrow_and_errors_are_redacted() {
        let issuer = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
        let wrapped = ureq::Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, issuer));
        assert!(pallas_unknown_issuer(&wrapped));
        assert!(
            pallas_transport_error(&wrapped)
                .to_string()
                .contains("unknown issuer")
        );
        let expired = ureq::Error::Rustls(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Expired,
        ));
        assert!(!pallas_unknown_issuer(&expired));
        assert!(
            pallas_transport_error(&expired)
                .to_string()
                .contains("expired")
        );
        let secret = ureq::Error::BadUri(String::from("https://example.invalid/?token=secret"));
        assert!(!pallas_unknown_issuer(&secret));
        assert!(
            !pallas_transport_error(&secret)
                .to_string()
                .contains("secret")
        );
        assert!(verified_apple_root(b"untrusted").is_err());
    }

    #[test]
    fn parses_pallas_sha256_formats_and_rejects_missing_or_bad_digests() {
        let raw_hash: [u8; 32] = Sha256::digest(b"sample").into();
        let b64_hash = encode_b64url(&raw_hash);
        let hex_hash = encode_lower_hex(&raw_hash);
        let valid_payload = serde_json::json!({
            "Assets": [{
                "__BaseURL": "https://updates.cdn-apple.com/ios/",
                "__RelativePath": "iOS_27.0_arm64.dmg",
                "_DownloadSize": 1024,
                "_MeasurementAlgorithm": "SHA-256",
                "_Measurement": b64_hash,
                "SupportedArchitectures": ["arm64"],
                "SimulatorVersion": "27.0",
                "Build": "24A434"
            }]
        });
        let parsed = parse_pallas_assets(
            &valid_payload,
            "com.apple.MobileAsset.iOSSimulatorRuntime",
            "iOS",
            false,
        )
        .unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].sha256, hex_hash);
        assert_eq!(parsed[0].architectures, vec!["arm64"]);

        let bad_cases = [
            serde_json::json!({"Assets":[{"__BaseURL":"https://updates.cdn-apple.com/","__RelativePath":"a.dmg","_DownloadSize":10,"SimulatorVersion":"27.0"}]}),
            serde_json::json!({"Assets":[{"__BaseURL":"https://updates.cdn-apple.com/","__RelativePath":"a.dmg","_DownloadSize":10,"sha256":"deadbeef","SimulatorVersion":"27.0"}]}),
            serde_json::json!({"Assets":[{"__BaseURL":"https://updates.cdn-apple.com/","__RelativePath":"a.dmg","_DownloadSize":10,"_MeasurementAlgorithm":"SHA-1","_Measurement":"aaaaaaaaaaaaaaaaaaaaaaaaaaa=","SimulatorVersion":"27.0"}]}),
        ];
        for case in bad_cases {
            assert!(parse_pallas_assets(&case, "t", "iOS", false).is_err());
        }
    }

    #[test]
    fn enforces_20_gib_disk_floor_and_commits_jws_verified_dmg() {
        let dir = TempDir::new().unwrap();
        let paths = fixture_paths(&dir);
        assert_eq!(MOBILE_ASSET_DISK_FLOOR_BYTES, 20 * 1024 * 1024 * 1024);

        let dmg = fixture_dmg("27.0", b"mobile-asset-27-arm64");
        let sha = format!("{:x}", Sha256::digest(&dmg));
        let under_floor = 19 * 1024 * 1024 * 1024;
        let err = ensure_mobile_asset_disk_space(
            &paths.apple_blobs_dir(),
            dmg.len() as u64,
            MOBILE_ASSET_DISK_FLOOR_BYTES,
            |_| Ok(under_floor),
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::InsufficientDiskSpace { .. }));

        let (base_url, srv) = spawn_jws_pallas_and_cdn_server(dmg, sha.clone());
        let entry = mobile_entry("27.0");
        let opts = MobileAssetDownloadOptions {
            pallas_url: format!("{base_url}/v2/assets"),
            connections: Some(1),
            disk_space_floor_bytes: MOBILE_ASSET_DISK_FLOOR_BYTES,
            allow_loopback_http: true,
        };
        let outcome = download_and_import_mobile_asset_with_probe(
            &paths,
            &entry,
            ArchFilter::Arm64,
            &opts,
            |_| Ok(25 * 1024 * 1024 * 1024),
            false,
            &mut |_| {},
        )
        .unwrap();
        srv.join().unwrap();
        assert_eq!(outcome.import.record.sha256, sha);
        assert_eq!(outcome.entry.architectures, vec!["arm64"]);
        assert!(!outcome.entry.requires_auth);
        assert_eq!(list_artifacts(&paths).unwrap().len(), 1);
    }

    #[test]
    fn rejects_tampered_digest_without_mutating_store() {
        let dir = TempDir::new().unwrap();
        let paths = fixture_paths(&dir);
        let (bad_url, bad_srv) =
            spawn_pallas_and_cdn_server(2, Vec::new(), b"tampered-bytes".to_vec());
        let bad_resolved = ResolvedMobileAsset {
            archive_key: None,
            unpacked_bytes: None,
            asset_type: String::from("com.apple.MobileAsset.iOSSimulatorRuntime"),
            platform: String::from("iOS"),
            version: String::from("27.1"),
            build: None,
            architectures: vec![String::from("arm64")],
            download_url: format!("{bad_url}/cdn/iOS_27.1.dmg"),
            mirror_urls: Vec::new(),
            filename: String::from("iOS_27.1.dmg"),
            bytes: 14,
            sha256: "f".repeat(64),
        };
        let bad_opts = MobileAssetDownloadOptions {
            connections: Some(1),
            allow_loopback_http: true,
            ..MobileAssetDownloadOptions::default()
        };
        let bad_err = download_and_import_resolved_asset_with_probe(
            &paths,
            &bad_resolved,
            &bad_opts,
            |_| Ok(25 * 1024 * 1024 * 1024),
            false,
            &mut |_| {},
        )
        .unwrap_err();
        bad_srv.join().unwrap();
        assert!(matches!(bad_err, CoreError::ChecksumMismatch { .. }));
        assert_eq!(list_artifacts(&paths).unwrap().len(), 0);
    }

    fn spawn_failing_cdn_server() -> (
        String,
        std::net::SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = std::sync::Arc::clone(&stop);
        let handle = thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                if stop_flag.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let req = read_http_req(&mut stream);
                let reply = if req.starts_with("HEAD ") {
                    b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 2097152\r\nConnection: close\r\n\r\n".as_slice()
                } else {
                    b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".as_slice()
                };
                drop(stream.write_all(reply));
            }
        });
        (
            format!("http://{addr}/cdn/iOS_26.5.dmg"),
            addr,
            stop,
            handle,
        )
    }

    #[test]
    fn preserves_partial_staging_on_interruption_and_credits_on_disk_bytes() {
        let dir = TempDir::new().unwrap();
        let paths = fixture_paths(&dir);
        let (download_url, addr, stop, handle) = spawn_failing_cdn_server();
        let resolved = ResolvedMobileAsset {
            archive_key: None,
            unpacked_bytes: None,
            asset_type: String::from("com.apple.MobileAsset.iOSSimulatorRuntime"),
            platform: String::from("iOS"),
            version: String::from("26.5"),
            build: None,
            architectures: vec![String::from("x86_64")],
            download_url,
            mirror_urls: Vec::new(),
            filename: String::from("iOS_26.5.dmg"),
            bytes: 2 * 1024 * 1024,
            sha256: "a".repeat(64),
        };
        let opts = MobileAssetDownloadOptions {
            connections: Some(2),
            disk_space_floor_bytes: MOBILE_ASSET_DISK_FLOOR_BYTES,
            allow_loopback_http: true,
            ..MobileAssetDownloadOptions::default()
        };
        let err = download_and_import_resolved_asset_with_probe(
            &paths,
            &resolved,
            &opts,
            |_| Ok(25 * 1024 * 1024 * 1024),
            false,
            &mut |_| {},
        )
        .unwrap_err();
        stop.store(true, std::sync::atomic::Ordering::Release);
        drop(std::net::TcpStream::connect(addr));
        handle.join().unwrap();
        assert!(!matches!(err, CoreError::InsufficientDiskSpace { .. }));

        let fp = format!(
            "{:x}",
            Sha256::digest(redact_url_for_diagnostics(&resolved.download_url).as_bytes())
        );
        let staged_dir = paths.apple_downloads_dir().join(fp);
        let part_path = staged_dir.join("iOS_26.5.dmg");
        let chunks_path = staged_dir.join("iOS_26.5.dmg.chunks.json");
        assert!(staged_dir.is_dir());
        assert!(chunks_path.is_file());
        assert_eq!(fs::metadata(&part_path).unwrap().len(), 2 * 1024 * 1024);

        // Resuming an already-preallocated .part checks only the floor (20 GiB).
        let floor_err = download_and_import_resolved_asset_with_probe(
            &paths,
            &resolved,
            &opts,
            |_| Ok(MOBILE_ASSET_DISK_FLOOR_BYTES - 1),
            false,
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(
            floor_err,
            CoreError::InsufficientDiskSpace { required_bytes, .. }
                if required_bytes == MOBILE_ASSET_DISK_FLOOR_BYTES
        ));
    }

    fn spawn_mobile_asset_edge(
        delay_ms: u64,
        body: Vec<u8>,
        stop_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> (String, thread::JoinHandle<()>) {
        use std::sync::atomic::Ordering;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                drop(stream.set_nonblocking(false));
                if delay_ms > 0 {
                    thread::sleep(Duration::from_millis(delay_ms));
                }
                let req = read_http_req(&mut stream);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                drop(stream.write_all(hdr.as_bytes()));
                if !req.starts_with("HEAD ") {
                    drop(stream.write_all(&body));
                }
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn merges_same_digest_pallas_mirrors_and_downloads_from_fastest_edge() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dmg = fixture_dmg("27.2", b"multi-mirror-mobile-asset-dmg");
        let sha = format!("{:x}", Sha256::digest(&dmg));
        let stop = Arc::new(AtomicBool::new(false));
        let (slow_base, slow_h) = spawn_mobile_asset_edge(120, dmg.clone(), Arc::clone(&stop));
        let (fast_base, fast_h) = spawn_mobile_asset_edge(0, dmg.clone(), Arc::clone(&stop));
        let payload = serde_json::json!({
            "Assets": [
                {
                    "__BaseURL": format!("{slow_base}/cdn/"),
                    "__RelativePath": "iOS_27.2_arm64.dmg",
                    "__AlternateBaseURLs": [format!("{slow_base}/cdn/"), "https://evil.example/cdn/"],
                    "_DownloadSize": dmg.len(),
                    "sha256": sha,
                    "SupportedArchitectures": ["arm64"],
                    "SimulatorVersion": "27.2"
                },
                {
                    "__BaseURL": format!("{fast_base}/cdn/"),
                    "__RelativePath": "iOS_27.2_arm64.dmg",
                    "_DownloadSize": dmg.len(),
                    "sha256": sha,
                    "SupportedArchitectures": ["arm64"],
                    "SimulatorVersion": "27.2"
                }
            ]
        });
        let assets = parse_pallas_assets(
            &payload,
            "com.apple.MobileAsset.iOSSimulatorRuntime",
            "iOS",
            true,
        )
        .unwrap();
        assert_eq!(assets.len(), 2);
        let slow_entry = assets
            .iter()
            .find(|a| a.download_url.starts_with(&slow_base))
            .unwrap();
        let fast_url = format!("{fast_base}/cdn/iOS_27.2_arm64.dmg");
        assert_eq!(slow_entry.mirror_urls, vec![fast_url.clone()]);

        let dir = TempDir::new().unwrap();
        let paths = fixture_paths(&dir);
        let opts = MobileAssetDownloadOptions {
            connections: Some(1),
            allow_loopback_http: true,
            ..MobileAssetDownloadOptions::default()
        };
        let mut probed = 0usize;
        let mut selected = String::new();
        let outcome = download_and_import_resolved_asset_with_probe(
            &paths,
            slow_entry,
            &opts,
            |_| Ok(25 * 1024 * 1024 * 1024),
            false,
            &mut |ev| match ev {
                DownloadEvent::MirrorProbeStarted { candidate_count } => probed = *candidate_count,
                DownloadEvent::MirrorSelected { url, .. } => selected.clone_from(url),
                _ => {}
            },
        )
        .unwrap();
        stop.store(true, Ordering::Release);
        slow_h.join().unwrap();
        fast_h.join().unwrap();

        assert_eq!(probed, 2);
        assert_eq!(selected, fast_url);
        assert_eq!(outcome.import.record.sha256, sha);
    }
}
