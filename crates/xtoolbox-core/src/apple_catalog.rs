//! Apple Developer download catalogs and Apple Artifact Store handoff (ADR-002).

use std::fs::File;
use std::io::{Cursor, Read as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use plist::Value;
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sha2::{Digest as _, Sha256};
use ureq::{
    Agent, Body,
    http::{Response, Uri},
};

use crate::CoreError;
use crate::apple_auth::AppleSessionCookies;
use crate::apple_store::{
    self, AppleArtifactKind, AppleArtifactRecord, DEFAULT_DISK_SPACE_FLOOR_BYTES, ImportOutcome,
};
use crate::artifact_downloader::{
    ArtifactDownloadRequest, CHUNK_BYTES_MIN, CHUNK_RETRIES_MAX, DownloadEvent,
    PARALLEL_CONNECTIONS_DEFAULT, deduplicate_mirror_urls, is_allowed_apple_cdn_url,
    redact_url_for_diagnostics, select_host_artifact_downloader,
};
use crate::atomic::{ComponentLock, ensure_dir, remove_dir_best_effort};
use crate::manifest::{ComponentId, is_valid_sha256_hex};
use crate::paths::ToolboxPaths;
use crate::store::ComponentStore;
use crate::swift::{
    IsolatedSwiftlyProvider, SWIFT_INSTALL_TIMEOUT_SECS, SwiftProvider as _, build_isolated_path,
    run_command_bounded_streaming, tail_snippet_bytes, write_subprocess_log,
};

/// Apple's public simulator download index.
pub const DEFAULT_SIMULATOR_INDEX_URL: &str =
    "https://devimages-cdn.apple.com/downloads/xcode/simulators/index2.dvtdownloadableindex";
/// Apple's authenticated Developer downloads endpoint.
pub const DEFAULT_APPLE_DOWNLOADS_URL: &str =
    "https://developer.apple.com/services-account/QH65B2/downloadws/listDownloads.action";
/// Largest catalog response accepted in memory.
pub const CATALOG_RESPONSE_BYTES_MAX: u64 = 8 * 1024 * 1024;

const SIMULATOR_PLIST_OBJECTS_MAX: u64 = 65_536;
const SIMULATOR_DOWNLOADABLES_MAX: usize = 4096;
const SDK_STDERR_SNIPPET_BYTES_MAX: usize = 256;
const CATALOG_TIMEOUT_SECS: u64 = 30;
const XCODE_CDN_ORIGIN: &str = "https://download.developer.apple.com";
const XTOOL_SDK_REFERENCE: &str = "xtool-sdk";

/// Apple Artifact type advertised in a download catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogArtifactKind {
    /// Xcode archive.
    XcodeXip,
    /// iOS simulator runtime disk image.
    SimulatorRuntimeDmg,
}

/// Delivery method advertised by the Apple catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogDownloadMethod {
    /// Download directly from the Apple CDN.
    DirectUrl,
    /// Delivered through Apple's `MobileAsset` service.
    MobileAsset,
}

/// Architecture filter for Apple simulator catalogs and `MobileAsset` resolution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchFilter {
    /// Include all architectures.
    #[default]
    All,
    /// Require both `arm64` and `x86_64` (`universal`).
    Universal,
    /// Require `arm64` support (`arm64`-only or universal).
    Arm64,
    /// Require `x86_64` support (`x86_64`-only or universal).
    X86_64,
}

impl ArchFilter {
    /// Parses a CLI `--arch` filter (`universal`, `arm64`, `x86_64`, or `all`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "universal" => Some(Self::Universal),
            "arm64" => Some(Self::Arm64),
            "x86_64" => Some(Self::X86_64),
            _ => None,
        }
    }

    /// Returns the canonical lowercase CLI identifier for this filter.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Universal => "universal",
            Self::Arm64 => "arm64",
            Self::X86_64 => "x86_64",
        }
    }
}

/// Normalizes architecture names (`aarch64` -> `arm64`, lowercase, deduplicated).
#[must_use]
pub fn normalize_architectures(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        let norm = match item.trim().to_ascii_lowercase().as_str() {
            "" => continue,
            "aarch64" => String::from("arm64"),
            other => other.to_owned(),
        };
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

/// Returns `true` when `architectures` satisfies `filter`.
#[must_use]
pub fn matches_architectures(architectures: &[String], filter: ArchFilter) -> bool {
    let has = |target: &str| {
        architectures
            .iter()
            .any(|arch| arch.eq_ignore_ascii_case(target))
    };
    match filter {
        ArchFilter::All => true,
        ArchFilter::Universal => has("arm64") && has("x86_64"),
        ArchFilter::Arm64 => has("arm64"),
        ArchFilter::X86_64 => has("x86_64"),
    }
}

/// Normalizes an Apple catalog platform identifier (`iOS`, `iPadOS`, `tvOS`, `watchOS`, `visionOS`).
#[must_use]
pub fn normalize_catalog_platform(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "com.apple.platform.iphoneos"
        | "com.apple.platform.iphonesimulator"
        | "ios"
        | "ios simulator" => Some("iOS"),
        "com.apple.platform.ipados"
        | "com.apple.platform.ipadsimulator"
        | "ipados"
        | "ipados simulator" => Some("iPadOS"),
        "com.apple.platform.appletvos"
        | "com.apple.platform.appletvsimulator"
        | "tvos"
        | "tvos simulator" => Some("tvOS"),
        "com.apple.platform.watchos"
        | "com.apple.platform.watchsimulator"
        | "watchos"
        | "watchos simulator" => Some("watchOS"),
        "com.apple.platform.xros"
        | "com.apple.platform.xrsimulator"
        | "visionos"
        | "visionos simulator"
        | "xros"
        | "xros simulator" => Some("visionOS"),
        _ => None,
    }
}

/// Returns the default Apple `MobileAsset` runtime `AssetType` for a normalized platform.
#[must_use]
pub fn default_mobile_asset_type_for_platform(platform: &str) -> Option<&'static str> {
    match platform.trim().to_ascii_lowercase().as_str() {
        "ios" | "ipados" => Some("com.apple.MobileAsset.iOSSimulatorRuntime"),
        "tvos" => Some("com.apple.MobileAsset.appleTVOSSimulatorRuntime"),
        "watchos" => Some("com.apple.MobileAsset.watchOSSimulatorRuntime"),
        "visionos" | "xros" => Some("com.apple.MobileAsset.xrOSSimulatorRuntime"),
        _ => None,
    }
}

/// A catalog record. The transport URL is redacted in diagnostics and JSON.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct CatalogEntry {
    /// Stable catalog identifier.
    pub id: String,
    /// Advertised archive kind.
    pub kind: CatalogArtifactKind,
    /// Target Apple platform (`iOS`, `iPadOS`, `tvOS`, `watchOS`, `visionOS`, or `macOS`).
    pub platform: String,
    /// Target CPU architectures (`["arm64", "x86_64"]` universal, `["arm64"]`, etc.).
    #[serde(default)]
    pub architectures: Vec<String>,
    /// Name advertised by Apple.
    pub name: String,
    /// Advertised version or build identifier.
    pub version: String,
    /// Optional build identifier (for example `23F77` or `24A434`) for Pallas resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    /// Optional `MobileAsset` type identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_type: Option<String>,
    /// Optional `MobileAsset` audience GUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_audience: Option<String>,
    /// Whether Apple labels this version as a prerelease.
    pub is_prerelease: bool,
    /// Basename used for staging and import, empty for `MobileAsset` entries.
    pub filename: String,
    /// Delivery method advertised by Apple.
    pub download_method: CatalogDownloadMethod,
    /// Direct transport URL, including any query parameters needed by the CDN.
    #[serde(serialize_with = "serialize_optional_public_url")]
    pub download_url: Option<String>,
    /// Optional additional verified Apple CDN mirror URLs for latency probing.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "serialize_public_url_list"
    )]
    pub mirror_urls: Vec<String>,
    /// Advertised byte size, zero when unavailable for a `MobileAsset` entry.
    pub bytes: u64,
    /// Published SHA-256 digest, if present.
    pub sha256: Option<String>,
    /// Whether this entry requires an Apple Account session.
    pub requires_auth: bool,
    /// Optional minimum `macOS` host version parsed from Apple's `hostRequirements`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_min_macos: Option<String>,
    /// Optional minimum Xcode version parsed from Apple's `hostRequirements`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_min_xcode: Option<String>,
}

/// Mapping between an Xcode SDK build and its companion Simulator runtime build
/// from Apple's `index2.dvtdownloadableindex` (`sdkToSimulatorMappings`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkToSimulatorMapping {
    /// Xcode SDK build identifier (`sdkBuildUpdate`).
    pub sdk_build_update: String,
    /// Companion Simulator runtime build identifier (`simulatorBuildUpdate`).
    pub simulator_build_update: String,
    /// Optional SDK identifier (`sdkIdentifier`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_identifier: Option<String>,
    /// Optional downloadable Simulator runtime identifier (`simulatorIdentifier`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulator_identifier: Option<String>,
    /// Whether Apple marks this runtime as the default downloadable for the SDK.
    #[serde(default)]
    pub is_default: bool,
}

impl CatalogEntry {
    /// Returns `true` when this catalog entry satisfies `filter`.
    #[must_use]
    pub fn matches_arch(&self, filter: ArchFilter) -> bool {
        matches_architectures(&self.architectures, filter)
    }

    /// Returns `true` when this catalog entry matches `platform_filter` (`"all"` matches all).
    #[must_use]
    pub fn matches_platform(&self, platform_filter: &str) -> bool {
        let trimmed = platform_filter.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
            return true;
        }
        self.platform.eq_ignore_ascii_case(trimmed)
            || normalize_catalog_platform(trimmed)
                .is_some_and(|norm| self.platform.eq_ignore_ascii_case(norm))
    }
}

impl std::fmt::Debug for CatalogEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CatalogEntry")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("version", &self.version)
            .field(
                "download_url",
                &self.download_url.as_deref().map(redact_url_for_diagnostics),
            )
            .finish_non_exhaustive()
    }
}

fn serialize_optional_public_url<'a, S: serde::Serializer>(
    url: impl Into<Option<&'a String>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    url.into()
        .map(|url| redact_url_for_diagnostics(url))
        .serialize(serializer)
}

pub(crate) fn serialize_public_url_list<S: serde::Serializer>(
    urls: &[String],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let redacted: Vec<String> = urls
        .iter()
        .map(|url| redact_url_for_diagnostics(url))
        .collect();
    redacted.serialize(serializer)
}

/// Successful catalog download and Apple Artifact Store commit.
#[derive(Debug, Serialize)]
pub struct CatalogDownloadOutcome {
    /// Catalog record selected for download.
    pub entry: CatalogEntry,
    /// Committed artifact record and blob path.
    pub import: ImportOutcome,
}

/// Successful SDK installation from a stored Xcode archive.
#[derive(Debug, Serialize)]
pub struct SdkInstallOutcome {
    /// SHA-256 of the archive passed to xtool.
    pub blob_sha256: String,
    /// Stored archive path passed to xtool.
    pub blob_path: PathBuf,
    /// Active xtool version used for installation.
    pub xtool_version_note: String,
    /// Status of the completed command.
    pub output_summary: String,
}

/// Fetches the iOS simulator catalog without an Apple Account session.
///
/// # Errors
///
/// Returns an error for an untrusted endpoint, failed fetch, or malformed index.
pub fn fetch_simulator_catalog(
    index_url: &str,
    allow_loopback_http: bool,
) -> Result<Vec<CatalogEntry>, CoreError> {
    catalog_uri(index_url, allow_loopback_http)?;
    let response = catalog_agent()
        .get(index_url)
        .call()
        .map_err(|_| catalog_error("simulator catalog request failed"))?;
    parse_simulator_catalog(&read_catalog(response)?, allow_loopback_http)
}

/// Fetches Xcode archives listed for the authenticated Apple Account.
///
/// # Errors
///
/// Returns an error if the session is missing, the endpoint refuses the request,
/// or the catalog is malformed.
pub fn fetch_xcode_catalog(
    downloads_url: &str,
    cookies: &AppleSessionCookies,
    allow_loopback_http: bool,
) -> Result<Vec<CatalogEntry>, CoreError> {
    fetch_xcode_catalog_with_session(downloads_url, &mut cookies.clone(), allow_loopback_http)
}

/// Fetches the Xcode catalog and keeps any CDN authorization cookies issued in its response.
///
/// # Errors
///
/// Returns the same errors as [`fetch_xcode_catalog`].
pub fn fetch_xcode_catalog_with_session(
    downloads_url: &str,
    cookies: &mut AppleSessionCookies,
    allow_loopback_http: bool,
) -> Result<Vec<CatalogEntry>, CoreError> {
    let uri = catalog_uri(downloads_url, allow_loopback_http)?;
    let origin = if uri.scheme_str() == Some("http") {
        let authority = uri
            .authority()
            .ok_or_else(|| catalog_error("invalid loopback catalog endpoint"))?;
        format!("http://{authority}")
    } else {
        if !uri
            .host()
            .is_some_and(|host| host.eq_ignore_ascii_case("developer.apple.com"))
        {
            return Err(catalog_error("Xcode catalog requires developer.apple.com"));
        }
        XCODE_CDN_ORIGIN.to_owned()
    };
    let header = cookies
        .to_cookie_header()
        .ok_or_else(|| catalog_error("run 'xtoolbox apple login' to load the Xcode catalog"))?;
    let agent = catalog_agent();
    let mut response = agent
        .post(downloads_url)
        .header("Cookie", header.expose())
        .header("X-Requested-With", "XMLHttpRequest")
        .header("Accept", "application/json")
        .send_empty()
        .map_err(|_| catalog_error("Xcode catalog request failed"))?;
    if matches!(response.status().as_u16(), 405 | 501) {
        response = agent
            .get(downloads_url)
            .header("Cookie", header.expose())
            .call()
            .map_err(|_| catalog_error("Xcode catalog request failed"))?;
    }
    let mut updated = cookies.clone();
    updated.merge_from_set_cookie_headers(
        response
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok()),
    );
    let entries = parse_xcode_catalog(&read_catalog(response)?, &origin, allow_loopback_http)?;
    *cookies = updated;
    Ok(entries)
}

fn catalog_uri(url: &str, allow_loopback_http: bool) -> Result<Uri, CoreError> {
    if !is_allowed_apple_cdn_url(url, allow_loopback_http) {
        return Err(catalog_error(
            "catalog endpoint must use an official Apple HTTPS host",
        ));
    }
    url.parse()
        .map_err(|_| catalog_error("invalid catalog endpoint"))
}

fn catalog_agent() -> Agent {
    Agent::new_with_config(
        Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(CATALOG_TIMEOUT_SECS)))
            .max_redirects(0)
            .http_status_as_error(false)
            .build(),
    )
}

fn read_catalog(response: Response<Body>) -> Result<Vec<u8>, CoreError> {
    if !response.status().is_success() {
        return Err(catalog_error(format!(
            "catalog request returned HTTP {}",
            response.status().as_u16()
        )));
    }
    let mut bytes = Vec::new();
    response
        .into_body()
        .into_reader()
        .take(CATALOG_RESPONSE_BYTES_MAX.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| catalog_error("could not read catalog response"))?;
    if bytes.len() as u64 > CATALOG_RESPONSE_BYTES_MAX {
        return Err(catalog_error("catalog response exceeds 8 MiB"));
    }
    Ok(bytes)
}

pub(crate) fn catalog_error(message: impl Into<String>) -> CoreError {
    CoreError::DownloadFailed {
        url: "Apple download catalog".into(),
        message: message.into(),
    }
}

/// Extracts `sdkToSimulatorMappings` records from an `index2.dvtdownloadableindex` plist payload.
///
/// Returns an empty vector when the plist omits `sdkToSimulatorMappings`.
///
/// # Errors
///
/// Returns [`CoreError::DownloadFailed`] when plist bounds, UTF-8/plist syntax,
/// or mapping array bounds are invalid.
pub fn parse_sdk_to_simulator_mappings(
    bytes: &[u8],
) -> Result<Vec<SdkToSimulatorMapping>, CoreError> {
    validate_simulator_plist_bounds(bytes)?;
    let root = Value::from_reader(Cursor::new(bytes))
        .map_err(|_| catalog_error("invalid simulator index plist"))?;
    let root_dict = root
        .as_dictionary()
        .ok_or_else(|| catalog_error("simulator index root must be a dictionary"))?;
    let Some(raw_mappings) = root_dict.get("sdkToSimulatorMappings") else {
        return Ok(Vec::new());
    };
    let entries = raw_mappings
        .as_array()
        .ok_or_else(|| catalog_error("simulator index sdkToSimulatorMappings must be an array"))?;
    if entries.len() > SIMULATOR_DOWNLOADABLES_MAX {
        return Err(catalog_error(format!(
            "simulator index exceeds {SIMULATOR_DOWNLOADABLES_MAX} SDK mappings"
        )));
    }
    Ok(entries.iter().filter_map(parse_sdk_mapping_entry).collect())
}

fn parse_sdk_mapping_entry(item: &Value) -> Option<SdkToSimulatorMapping> {
    let dict = item.as_dictionary()?;
    let trimmed = |key: &str| {
        dict.get(key)
            .and_then(Value::as_string)
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .map(str::to_owned)
    };
    Some(SdkToSimulatorMapping {
        sdk_build_update: trimmed("sdkBuildUpdate")?,
        simulator_build_update: trimmed("simulatorBuildUpdate")?,
        sdk_identifier: trimmed("sdkIdentifier"),
        simulator_identifier: trimmed("simulatorIdentifier"),
        is_default: dict
            .get("isDefaultDownloadableForSdk")
            .and_then(Value::as_boolean)
            .unwrap_or(false),
    })
}

fn parse_simulator_catalog(
    bytes: &[u8],
    allow_loopback_http: bool,
) -> Result<Vec<CatalogEntry>, CoreError> {
    validate_simulator_plist_bounds(bytes)?;
    let root = Value::from_reader(Cursor::new(bytes))
        .map_err(|_| catalog_error("invalid simulator index plist"))?;
    let entries = root
        .as_dictionary()
        .and_then(|root| root.get("downloadables"))
        .and_then(Value::as_array)
        .ok_or_else(|| catalog_error("simulator index lacks downloadables"))?;
    if entries.len() > SIMULATOR_DOWNLOADABLES_MAX {
        return Err(catalog_error(format!(
            "simulator index exceeds {SIMULATOR_DOWNLOADABLES_MAX} downloadables"
        )));
    }
    let mut parsed = entries
        .iter()
        .filter_map(|item| parse_simulator_entry(item, allow_loopback_http))
        .collect::<Vec<_>>();
    sort_catalog(&mut parsed);
    Ok(parsed)
}

fn validate_simulator_plist_bounds(bytes: &[u8]) -> Result<(), CoreError> {
    if bytes.len() as u64 > CATALOG_RESPONSE_BYTES_MAX {
        return Err(catalog_error("simulator index exceeds 8 MiB"));
    }
    if bytes.starts_with(b"bplist00") {
        let body = bytes
            .get(8..)
            .ok_or_else(|| catalog_error("invalid binary plist header"))?;
        let count = body
            .len()
            .checked_sub(32)
            .and_then(|start| body.get(start..))
            .and_then(|trailer| trailer.get(8..16))
            .and_then(|value| <[u8; 8]>::try_from(value).ok())
            .map(u64::from_be_bytes)
            .ok_or_else(|| catalog_error("invalid binary plist trailer"))?;
        if !(1..=SIMULATOR_PLIST_OBJECTS_MAX).contains(&count) {
            return Err(catalog_error("binary plist object count is out of bounds"));
        }
    }
    Ok(())
}

fn parse_simulator_entry(item: &Value, allow_loopback_http: bool) -> Option<CatalogEntry> {
    let dict = item.as_dictionary()?;
    let text = |key| dict.get(key).and_then(Value::as_string);
    let platform = normalize_catalog_platform(text("platform")?)?;
    let bytes = dict
        .get("fileSize")
        .and_then(Value::as_unsigned_integer)
        .unwrap_or(0);
    let (method, url, mirror_urls, filename) =
        resolve_simulator_source(dict, bytes, allow_loopback_http)?;
    let version = extract_simulator_version(dict)?;
    let name = text("name")?;
    let architectures = extract_simulator_architectures(dict);
    let build_version = extract_simulator_build(dict);
    let asset_type = extract_userinfo_str(dict, "AssetType")
        .or_else(|| text("assetType"))
        .map(str::to_owned)
        .or_else(|| default_mobile_asset_type_for_platform(platform).map(str::to_owned));
    let asset_audience = extract_userinfo_str(dict, "AssetAudience")
        .or_else(|| text("assetAudience"))
        .map(str::to_owned);
    let (host_min_macos, host_min_xcode) = extract_host_requirements(dict);
    let is_prerelease = [name, version, filename.as_str()]
        .into_iter()
        .any(is_prerelease_label);
    Some(CatalogEntry {
        id: text("identifier")?.into(),
        kind: CatalogArtifactKind::SimulatorRuntimeDmg,
        platform: platform.into(),
        architectures,
        name: name.into(),
        version: version.into(),
        build_version,
        asset_type,
        asset_audience,
        is_prerelease,
        filename,
        download_method: method,
        download_url: url,
        mirror_urls,
        bytes,
        sha256: parse_digest(text("sha256")).ok()?,
        requires_auth: text("authentication")
            .is_some_and(|value| !value.eq_ignore_ascii_case("none")),
        host_min_macos,
        host_min_xcode,
    })
}

fn resolve_simulator_source(
    dict: &plist::Dictionary,
    bytes: u64,
    allow_loopback_http: bool,
) -> Option<(CatalogDownloadMethod, Option<String>, Vec<String>, String)> {
    let text = |key| dict.get(key).and_then(Value::as_string);
    if text("downloadMethod") == Some("mobileAsset") {
        return Some((
            CatalogDownloadMethod::MobileAsset,
            None,
            Vec::new(),
            String::new(),
        ));
    }
    let url = text("source")?;
    let uri = catalog_uri(url, allow_loopback_http).ok()?;
    let filename = safe_filename(uri.path().rsplit('/').next()?, ".dmg")?;
    if bytes == 0 {
        return None;
    }
    let mut alternates = Vec::new();
    for key in ["alternateSources", "mirrorURLs"] {
        if let Some(items) = dict.get(key).and_then(Value::as_array) {
            for item in items.iter().filter_map(Value::as_string) {
                if item != url && catalog_uri(item, allow_loopback_http).is_ok() {
                    alternates.push(item.to_owned());
                }
            }
        }
    }
    let mirror_urls = deduplicate_mirror_urls(&alternates);
    Some((
        CatalogDownloadMethod::DirectUrl,
        Some(url.to_owned()),
        mirror_urls,
        filename.to_owned(),
    ))
}

fn extract_simulator_version(dict: &plist::Dictionary) -> Option<&str> {
    dict.get("simulatorVersion")
        .and_then(Value::as_dictionary)
        .and_then(|d| d.get("version"))
        .and_then(Value::as_string)
        .or_else(|| extract_userinfo_str(dict, "SimulatorVersion"))
        .or_else(|| extract_userinfo_str(dict, "BuildUpdate"))
        .or_else(|| dict.get("version").and_then(Value::as_string))
}

fn extract_simulator_build(dict: &plist::Dictionary) -> Option<String> {
    dict.get("simulatorVersion")
        .and_then(Value::as_dictionary)
        .and_then(|d| d.get("buildUpdate"))
        .and_then(Value::as_string)
        .or_else(|| extract_userinfo_str(dict, "BuildUpdate"))
        .or_else(|| dict.get("build").and_then(Value::as_string))
        .or_else(|| dict.get("Build").and_then(Value::as_string))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_userinfo_str<'a>(dict: &'a plist::Dictionary, key: &str) -> Option<&'a str> {
    dict.get("userInfo")
        .and_then(Value::as_dictionary)
        .and_then(|d| d.get(key))
        .and_then(Value::as_string)
}

fn extract_host_requirements(dict: &plist::Dictionary) -> (Option<String>, Option<String>) {
    let Some(req) = dict.get("hostRequirements").and_then(Value::as_dictionary) else {
        return (None, None);
    };
    let first_non_empty = |keys: &[&str]| {
        keys.iter().find_map(|key| {
            req.get(key)
                .and_then(Value::as_string)
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .map(str::to_owned)
        })
    };
    let min_macos = first_non_empty(&["minHostVersion", "minMacOSVersion", "minOSVersion"]);
    let min_xcode = first_non_empty(&["minXcodeVersion", "minXCodeVersion"]);
    (min_macos, min_xcode)
}

fn extract_simulator_architectures(dict: &plist::Dictionary) -> Vec<String> {
    let raw_array = ["architectures", "Architectures", "supportedArchitectures"]
        .into_iter()
        .find_map(|key| dict.get(key).and_then(Value::as_array))
        .or_else(|| {
            dict.get("userInfo")
                .and_then(Value::as_dictionary)
                .and_then(|ui| {
                    ui.get("Architectures")
                        .or_else(|| ui.get("architectures"))
                        .and_then(Value::as_array)
                })
        });
    let Some(items) = raw_array else {
        return Vec::new();
    };
    let collected: Vec<String> = items
        .iter()
        .filter_map(Value::as_string)
        .map(str::to_owned)
        .collect();
    normalize_architectures(&collected)
}

fn parse_xcode_catalog(
    bytes: &[u8],
    origin: &str,
    allow_loopback_http: bool,
) -> Result<Vec<CatalogEntry>, CoreError> {
    let root: Json = serde_json::from_slice(bytes)
        .map_err(|_| catalog_error("invalid Apple Developer catalog JSON"))?;
    let downloads = root
        .get("downloads")
        .and_then(Json::as_array)
        .ok_or_else(|| {
            catalog_error("Xcode catalog lacks downloads; sign in again if your session expired")
        })?;
    let mut entries = Vec::new();
    for download in downloads {
        let Some(name) = download.get("name").and_then(Json::as_str) else {
            continue;
        };
        let Some(files) = download.get("files").and_then(Json::as_array) else {
            continue;
        };
        entries.extend(
            files
                .iter()
                .filter_map(|file| parse_xcode_entry(file, name, origin, allow_loopback_http)),
        );
    }
    sort_catalog(&mut entries);
    Ok(entries)
}

fn parse_xcode_entry(
    file: &Json,
    name: &str,
    origin: &str,
    allow_loopback_http: bool,
) -> Option<CatalogEntry> {
    let remote = file.get("remotePath")?.as_str()?;
    if !remote.starts_with('/') || remote.starts_with("//") || remote.contains('\\') {
        return None;
    }
    let url = format!("{origin}{remote}");
    let uri = catalog_uri(&url, allow_loopback_http).ok()?;
    let basename = uri.path().rsplit('/').next()?;
    if !basename.starts_with("Xcode") {
        return None;
    }
    let filename = file
        .get("filename")
        .and_then(Json::as_str)
        .unwrap_or(basename);
    let filename = safe_filename(filename, ".xip")?;
    let size = file.get("fileSize")?;
    let bytes = size
        .as_u64()
        .or_else(|| size.as_str()?.parse().ok())
        .filter(|size| *size > 0)?;
    let filename_version = basename
        .strip_prefix("Xcode_")
        .and_then(|value| value.strip_suffix(".xip"));
    let version = name
        .strip_prefix("Xcode ")
        .filter(|version| base_version_key(version).is_some())
        .or(filename_version)?;
    let architectures = extract_xcode_architectures(file, name, filename);
    Some(CatalogEntry {
        id: filename.strip_suffix(".xip").unwrap_or(filename).into(),
        kind: CatalogArtifactKind::XcodeXip,
        platform: String::from("macOS"),
        architectures,
        name: name.into(),
        version: version.into(),
        build_version: None,
        asset_type: None,
        asset_audience: None,
        is_prerelease: [name, version, filename]
            .into_iter()
            .any(is_prerelease_label),
        filename: filename.into(),
        download_method: CatalogDownloadMethod::DirectUrl,
        download_url: Some(url),
        mirror_urls: Vec::new(),
        bytes,
        sha256: parse_digest(file.get("sha256").and_then(Json::as_str)).ok()?,
        requires_auth: true,
        host_min_macos: None,
        host_min_xcode: None,
    })
}

fn extract_xcode_architectures(file: &Json, name: &str, filename: &str) -> Vec<String> {
    file.get("architectures")
        .and_then(Json::as_array)
        .map(|arr| {
            let collected: Vec<String> = arr
                .iter()
                .filter_map(Json::as_str)
                .map(str::to_owned)
                .collect();
            normalize_architectures(&collected)
        })
        .filter(|list| !list.is_empty())
        .unwrap_or_else(|| infer_xcode_architectures(name, filename))
}

fn infer_xcode_architectures(name: &str, filename: &str) -> Vec<String> {
    let name_lower = name.to_ascii_lowercase();
    let file_lower = filename.to_ascii_lowercase();
    let has = |needle: &str| name_lower.contains(needle) || file_lower.contains(needle);
    if !has("universal")
        && (has("apple_silicon")
            || has("apple-silicon")
            || has("apple silicon")
            || has("arm64")
            || has("aarch64"))
    {
        return vec![String::from("arm64")];
    }
    if !has("universal") && !has("arm64") && (has("intel") || has("x86_64")) {
        return vec![String::from("x86_64")];
    }
    vec![String::from("arm64"), String::from("x86_64")]
}

pub(crate) fn safe_filename<'a>(name: &'a str, extension: &str) -> Option<&'a str> {
    (name.len() <= 240
        && name.len() > extension.len()
        && !name.starts_with('.')
        && name.ends_with(extension)
        && !name.contains(['/', '\\', '?', '#'])
        && !name.contains("..")
        && !name.chars().any(char::is_control))
    .then_some(name)
}

fn parse_digest(raw: Option<&str>) -> Result<Option<String>, ()> {
    match raw {
        None => Ok(None),
        Some(raw) => {
            let sha = raw.to_ascii_lowercase();
            is_valid_sha256_hex(&sha).then_some(Some(sha)).ok_or(())
        }
    }
}

fn version_parts(raw: &str) -> (&str, &str) {
    raw.split_at(
        raw.find(|ch: char| !ch.is_ascii_digit() && ch != '.')
            .unwrap_or(raw.len()),
    )
}

fn base_version_key(raw: &str) -> Option<Version> {
    let (numbers, _) = version_parts(raw);
    let padding = match numbers.bytes().filter(|byte| *byte == b'.').count() {
        0 => ".0.0",
        1 => ".0",
        _ => "",
    };
    Version::parse(&format!("{numbers}{padding}")).ok()
}

pub(crate) fn version_key(raw: &str) -> Option<Version> {
    let mut version = base_version_key(raw)?;
    let (_, suffix) = version_parts(raw);
    let suffix = suffix
        .trim_matches(['-', '_', ' '])
        .to_ascii_lowercase()
        .replace([' ', '_'], ".");
    version.pre = semver::Prerelease::new(&suffix).ok()?;
    Some(version)
}

fn is_prerelease_word(word: &str) -> bool {
    let word = word.to_ascii_lowercase();
    ["beta", "rc", "seed"].iter().any(|prefix| {
        word.strip_prefix(prefix)
            .is_some_and(|suffix| suffix.bytes().all(|byte| byte.is_ascii_digit()))
    }) || word.strip_prefix('b').is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn is_candidate_token(word: &str) -> bool {
    let len = "candidate".len();
    word.get(..len)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("candidate"))
        && word
            .get(len..)
            .is_some_and(|suffix| suffix.bytes().all(|byte| byte.is_ascii_digit()))
}

fn is_prerelease_label(raw: &str) -> bool {
    let (_, label) = version_parts(raw);
    let mut prev_is_release = false;
    for word in label
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
    {
        if is_prerelease_word(word) || (prev_is_release && is_candidate_token(word)) {
            return true;
        }
        prev_is_release = word.eq_ignore_ascii_case("release");
    }
    false
}

fn compare_entries(left: &CatalogEntry, right: &CatalogEntry) -> std::cmp::Ordering {
    base_version_key(&left.version)
        .cmp(&base_version_key(&right.version))
        .then_with(|| (!left.is_prerelease).cmp(&(!right.is_prerelease)))
        .then_with(|| version_key(&left.version).cmp(&version_key(&right.version)))
        .then_with(|| left.version.cmp(&right.version))
        .then_with(|| left.id.cmp(&right.id))
        .then_with(|| left.filename.cmp(&right.filename))
        .then_with(|| left.download_url.cmp(&right.download_url))
}

fn sort_catalog(entries: &mut [CatalogEntry]) {
    entries.sort_by(|left, right| compare_entries(right, left));
}

/// Selects an exact ID, an exact or component-prefix version, or the highest version.
///
/// # Errors
///
/// Returns an error if the query matches no entry.
pub fn select_catalog_entry<'a>(
    entries: &'a [CatalogEntry],
    query: &str,
) -> Result<&'a CatalogEntry, CoreError> {
    select_catalog_entry_internal(entries, query, ArchFilter::All, false)
}

/// Selects a catalog entry matching `query` and `arch_filter`, allowing `MobileAsset`
/// fallback for `latest` when no direct URL matches.
///
/// # Errors
///
/// Returns an error if no matching entry exists.
pub fn select_catalog_entry_for_arch<'a>(
    entries: &'a [CatalogEntry],
    query: &str,
    arch_filter: ArchFilter,
) -> Result<&'a CatalogEntry, CoreError> {
    select_catalog_entry_internal(entries, query, arch_filter, true)
}

fn entry_candidate_for_arch(entry: &CatalogEntry, arch_filter: ArchFilter) -> bool {
    if arch_filter == ArchFilter::All {
        return true;
    }
    entry.matches_arch(arch_filter)
        || (entry.download_method == CatalogDownloadMethod::MobileAsset
            && entry.architectures.is_empty())
}

fn select_catalog_entry_internal<'a>(
    entries: &'a [CatalogEntry],
    query: &str,
    arch_filter: ArchFilter,
    allow_mobile_asset_latest: bool,
) -> Result<&'a CatalogEntry, CoreError> {
    let query = query.trim();
    let candidates: Vec<&CatalogEntry> = entries
        .iter()
        .filter(|entry| entry_candidate_for_arch(entry, arch_filter))
        .collect();
    if query == "latest" {
        if let Some(direct) = candidates
            .iter()
            .copied()
            .filter(|entry| entry.download_method == CatalogDownloadMethod::DirectUrl)
            .max_by(|left, right| compare_entries(left, right))
        {
            return Ok(direct);
        }
        if allow_mobile_asset_latest
            && let Some(mobile) = candidates
                .iter()
                .copied()
                .filter(|entry| entry.download_method == CatalogDownloadMethod::MobileAsset)
                .max_by(|left, right| compare_entries(left, right))
        {
            return Ok(mobile);
        }
        return Err(catalog_error(
            "no direct Apple Artifact downloads available; use 'xtoolbox apple import <path>'",
        ));
    }
    if !query.is_empty() {
        if let Some(entry) = candidates.iter().copied().find(|entry| entry.id == query) {
            return Ok(entry);
        }
        if let Some(entry) = select_matching_version_entry(&candidates, query) {
            return Ok(entry);
        }
    }
    Err(catalog_error(
        "no Apple Artifact matches the requested ID or version",
    ))
}

fn select_matching_version_entry<'a>(
    candidates: &[&'a CatalogEntry],
    query: &str,
) -> Option<&'a CatalogEntry> {
    candidates
        .iter()
        .copied()
        .filter(|entry| {
            entry.version == query
                || entry
                    .version
                    .strip_prefix(query)
                    .is_some_and(|rest| rest.starts_with(['.', '-', ' ', '_']))
        })
        .max_by(|left, right| {
            (left.version == query)
                .cmp(&(right.version == query))
                .then_with(|| {
                    (!left.architectures.is_empty()).cmp(&(!right.architectures.is_empty()))
                })
                .then_with(|| compare_entries(left, right))
        })
}

/// Downloads a catalog entry and commits the verified bytes to the Apple Artifact Store.
///
/// # Errors
///
/// Returns validation, authentication, download, or store errors.
pub fn download_and_import_catalog_entry(
    paths: &ToolboxPaths,
    entry: &CatalogEntry,
    cookies: Option<&AppleSessionCookies>,
    request_connections: Option<u32>,
    allow_loopback_http: bool,
    on_event: &mut dyn FnMut(&DownloadEvent),
) -> Result<CatalogDownloadOutcome, CoreError> {
    let download_url = entry.download_url.as_deref()
        .filter(|_| entry.download_method == CatalogDownloadMethod::DirectUrl)
        .ok_or_else(|| catalog_error(
            "this runtime uses MobileAsset delivery; obtain the runtime DMG from Apple and run 'xtoolbox apple import <path>'"
        ))?;
    let mut raw_mirrors = Vec::with_capacity(entry.mirror_urls.len().saturating_add(1));
    raw_mirrors.push(download_url.to_owned());
    raw_mirrors.extend(entry.mirror_urls.iter().cloned());
    let mirror_urls = deduplicate_mirror_urls(&raw_mirrors);

    let mut resolved_cookies = None;
    for candidate in &mirror_urls {
        resolved_cookies =
            catalog_download_cookies(entry, cookies, candidate, allow_loopback_http)?;
    }

    let fingerprint = format!(
        "{:x}",
        Sha256::digest(redact_url_for_diagnostics(download_url).as_bytes())
    );
    let destination_dir = paths.apple_downloads_dir().join(&fingerprint);

    // Keep the outer lock outside staging so a waiter cannot lock an unlinked file.
    let locks_dir = paths.locks_dir().join("catalog");
    ensure_dir(&locks_dir)?;
    let _cleanup_lock = lock_catalog_download(&locks_dir.join(fingerprint))?;
    ensure_dir(&destination_dir)?;
    let lock = lock_catalog_download(&destination_dir.join("download.lock"))?;
    let request = ArtifactDownloadRequest {
        mirror_urls,
        destination_dir,
        filename: entry.filename.clone(),
        expected_sha256: entry.sha256.clone(),
        expected_bytes: entry.bytes,
        connections: request_connections.unwrap_or(PARALLEL_CONNECTIONS_DEFAULT),
        min_chunk_bytes: CHUNK_BYTES_MIN,
        disk_space_floor_bytes: DEFAULT_DISK_SPACE_FLOOR_BYTES,
        retries_max: CHUNK_RETRIES_MAX,
        allow_loopback_http,
        cookies: resolved_cookies,
    };
    let downloader = select_host_artifact_downloader(&request);
    let download = downloader.download_artifact(&request, on_event)?;
    let import = apple_store::commit_downloaded_artifact(
        paths,
        &download.part_path,
        &entry.filename,
        DEFAULT_DISK_SPACE_FLOOR_BYTES,
    )?;
    drop(lock);
    remove_dir_best_effort(&request.destination_dir);
    Ok(CatalogDownloadOutcome {
        entry: entry.clone(),
        import,
    })
}

pub(crate) struct CatalogDownloadLock(File);

impl Drop for CatalogDownloadLock {
    fn drop(&mut self) {
        drop(self.0.set_len(0));
        if self.0.unlock().is_err() {}
    }
}

pub(crate) fn lock_catalog_download(path: &Path) -> Result<CatalogDownloadLock, CoreError> {
    lock_catalog_download_with_wait(path, true, None)
}

pub(crate) fn lock_catalog_download_with_wait(
    path: &Path,
    wait: bool,
    stderr: Option<&mut dyn std::io::Write>,
) -> Result<CatalogDownloadLock, CoreError> {
    match crate::atomic::acquire_lock_file_with_notice(path, wait, stderr)? {
        Ok(lock) => Ok(CatalogDownloadLock(lock)),
        Err(holder) => Err(CoreError::DownloadFailed {
            url: path.display().to_string(),
            message: crate::atomic::format_lock_held_error(path, &holder),
        }),
    }
}

/// Checks whether a catalog download lock is currently uncontended (`--no-wait` preflight).
///
/// # Errors
///
/// Returns [`CoreError::DownloadFailed`] when another process holds the download lock,
/// or [`CoreError::Io`] on filesystem failure.
pub fn ensure_catalog_download_uncontended(
    paths: &ToolboxPaths,
    fingerprint: &str,
) -> Result<(), CoreError> {
    let locks_dir = paths.locks_dir().join("catalog");
    ensure_dir(&locks_dir)?;
    let _cleanup_guard =
        lock_catalog_download_with_wait(&locks_dir.join(fingerprint), false, None)?;
    let destination_dir = paths.apple_downloads_dir().join(fingerprint);
    if destination_dir.is_dir() {
        let _dl_guard =
            lock_catalog_download_with_wait(&destination_dir.join("download.lock"), false, None)?;
    }
    Ok(())
}

fn catalog_download_cookies(
    entry: &CatalogEntry,
    cookies: Option<&AppleSessionCookies>,
    download_url: &str,
    allow_loopback_http: bool,
) -> Result<Option<AppleSessionCookies>, CoreError> {
    let uri = catalog_uri(download_url, allow_loopback_http)?;
    if entry.requires_auth
        && uri.scheme_str() == Some("https")
        && !uri
            .host()
            .is_some_and(|host| host.eq_ignore_ascii_case("download.developer.apple.com"))
    {
        return Err(catalog_error(
            "authenticated downloads require download.developer.apple.com",
        ));
    }
    if !entry.requires_auth {
        return Ok(None);
    }
    cookies
        .filter(|cookies| cookies.has_download_auth())
        .cloned()
        .map(Some)
        .ok_or_else(|| catalog_error("run 'xtoolbox apple login' before downloading this artifact"))
}

/// Invokes the active xtool's SDK installer with a stored Xcode archive.
///
/// # Errors
///
/// Returns an error when no matching archive or active xtool exists, the install
/// fails, or its Apple Artifact Store reference cannot be recorded.
pub fn install_xtool_sdk_from_store(
    paths: &ToolboxPaths,
    hash_or_prefix: Option<&str>,
) -> Result<SdkInstallOutcome, CoreError> {
    let mut stderr = std::io::stderr();
    install_xtool_sdk_from_store_with_options(paths, hash_or_prefix, true, true, &mut stderr)
}

/// Invokes the active xtool's SDK installer with explicit lock wait behavior, live `[xtool]`
/// stderr streaming/heartbeat, and failure log saving under `STATE/logs/install-sdk-<ts>.log`.
///
/// # Errors
///
/// Returns an error when locked (`wait == false`), no matching archive or active xtool exists,
/// the install fails, or its Apple Artifact Store reference cannot be recorded.
pub fn install_xtool_sdk_from_store_with_options(
    paths: &ToolboxPaths,
    hash_or_prefix: Option<&str>,
    wait: bool,
    emit_live: bool,
    stderr: &mut dyn std::io::Write,
) -> Result<SdkInstallOutcome, CoreError> {
    let store = ComponentStore::new(paths);
    let _lock = ComponentLock::acquire_with_wait(
        paths,
        ComponentId::Xtool,
        wait,
        emit_live.then_some(&mut *stderr),
    )?;
    let provider = IsolatedSwiftlyProvider;
    let xtool = store
        .active_executable_path(ComponentId::Xtool, &provider)?
        .ok_or_else(|| {
            sdk_error("no active xtool executable; install the xtool Component first")
        })?;
    let version = store
        .active_version(ComponentId::Xtool)?
        .unwrap_or_default();
    let record = select_stored_xcode(paths, hash_or_prefix)?;
    let blob_path = apple_store::blob_path_for(paths, &record.sha256);
    let _ = apple_store::reconcile_pending_references(paths)?;
    let pending_lease =
        apple_store::acquire_pending_reference(paths, &record.sha256, XTOOL_SDK_REFERENCE)?;
    if let Err(error) = run_sdk_install(
        paths,
        &xtool,
        &blob_path,
        provider,
        emit_live.then_some(stderr),
    ) {
        drop(pending_lease);
        return Err(error);
    }
    apple_store::replace_exclusive_reference(paths, &record.sha256, XTOOL_SDK_REFERENCE)?;
    drop(pending_lease);
    Ok(SdkInstallOutcome {
        blob_sha256: record.sha256,
        blob_path,
        xtool_version_note: format!("xtool {version}"),
        output_summary: "xtool sdk install succeeded".into(),
    })
}

fn select_stored_xcode(
    paths: &ToolboxPaths,
    query: Option<&str>,
) -> Result<AppleArtifactRecord, CoreError> {
    let hash = query
        .map(|query| apple_store::resolve_artifact_hash(paths, query))
        .transpose()?;
    apple_store::list_artifacts(paths)?
        .into_iter()
        .filter(|record| record.kind == AppleArtifactKind::XcodeXip)
        .filter(|record| hash.as_ref().is_none_or(|hash| record.sha256 == *hash))
        .max_by_key(|record| {
            (
                record.version.as_deref().and_then(version_key),
                record.imported_at_unix,
            )
        })
        .ok_or_else(|| {
            let suffix = "download one with 'xtoolbox apple download --kind xcode' or import an archive with 'xtoolbox apple import <path/to/Xcode.xip>'";
            match query {
                Some(q) => sdk_error(format!(
                    "no matching Xcode.xip ({q}) in the Apple Artifact Store; {suffix}"
                )),
                None => sdk_error(format!(
                    "no matching Xcode.xip in the Apple Artifact Store; {suffix}"
                )),
            }
        })
}

#[expect(
    clippy::disallowed_methods,
    reason = "subprocess seam: inherits host PATH while prepending isolated swiftly bin dir"
)]
fn run_sdk_install(
    paths: &ToolboxPaths,
    xtool: &Path,
    blob: &Path,
    provider: IsolatedSwiftlyProvider,
    stderr_sink: Option<&mut dyn std::io::Write>,
) -> Result<(), CoreError> {
    let mut command = Command::new(xtool);
    command.args(["sdk", "install"]).arg(blob);
    command.env(
        "PATH",
        build_isolated_path(
            &provider.path_prepend_dir(paths),
            std::env::var_os("PATH").as_deref(),
        ),
    );
    command.envs(provider.env_pairs(paths));
    #[cfg(target_os = "linux")]
    if !Path::new("/dev/fuse").exists() {
        command.env("APPIMAGE_EXTRACT_AND_RUN", "1");
    }
    let output = run_command_bounded_streaming(
        &mut command,
        SWIFT_INSTALL_TIMEOUT_SECS,
        "xtool",
        stderr_sink,
    )
    .map_err(|err| sdk_error(err.to_string()))?;
    if output.success {
        return Ok(());
    }
    let log_note = write_subprocess_log(paths, "install-sdk", &output.stdout, &output.stderr)
        .map_or_else(String::new, |p| format!(" (see log: {})", p.display()));
    let mut message = if output.timed_out {
        "xtool sdk install timed out".into()
    } else {
        format!(
            "xtool sdk install exited with status {:?}",
            output.exit_code
        )
    };
    let snippet = sdk_stderr_snippet(&output.stderr);
    if !snippet.is_empty() {
        message.push_str(": ");
        message.push_str(&snippet);
    }
    message.push_str(&log_note);
    Err(sdk_error(message))
}

fn sdk_stderr_snippet(stderr: &str) -> String {
    tail_snippet_bytes(stderr, SDK_STDERR_SNIPPET_BYTES_MAX)
}

fn sdk_error(message: impl Into<String>) -> CoreError {
    CoreError::SdkInstallFailed {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulator_catalog_lists_mobile_assets_and_prefers_stable_direct_downloads() {
        let runtime = |id: &str, version: &str, name: &str, method: &str| {
            format!(
                "<dict><key>identifier</key><string>{id}</string><key>name</key><string>{name}</string>                <key>platform</key><string>iOS</string><key>version</key><string>{version}</string>                {method}</dict>"
            )
        };
        let direct = "<key>source</key><string>https://updates.cdn-apple.com/ios.dmg</string>            <key>fileSize</key><integer>500</integer>";
        let mobile = "<key>downloadMethod</key><string>mobileAsset</string>";
        let xml = format!(
            "<plist version=\"1.0\"><dict><key>downloadables</key><array>{}{}{}{}            </array></dict></plist>",
            runtime("beta", "18.2", "iOS 18.2 BETA 1", direct),
            runtime("stable", "18.2", "iOS 18.2", direct),
            runtime("older", "18.1", "iOS 18.1", direct),
            runtime("mobile", "18.3", "iOS 18.3", mobile)
        );
        let entries = parse_simulator_catalog(xml.as_bytes(), false).unwrap();
        let ids: Vec<_> = entries.iter().map(|entry| entry.id.as_str()).collect();
        assert_eq!(ids, ["mobile", "stable", "beta", "older"]);
        assert_eq!(
            select_catalog_entry(&entries, "latest").unwrap().id,
            "stable"
        );
        let entry = select_catalog_entry(&entries, "mobile").unwrap();
        assert_eq!(entry.download_method, CatalogDownloadMethod::MobileAsset);
        assert!(entry.download_url.is_none());
        let json = serde_json::to_value(entry).unwrap();
        assert!(json["download_url"].is_null());
        assert_eq!(json["download_method"], "mobile_asset");
        let temp = tempfile::TempDir::new().unwrap();
        let paths = fixture_paths(temp.path());
        let error =
            download_and_import_catalog_entry(&paths, entry, None, None, false, &mut |_| {})
                .unwrap_err();
        assert!(error.to_string().contains("xtoolbox apple import <path>"));
        assert!(!paths.apple_downloads_dir().exists());
    }

    #[test]
    fn simulator_catalog_bounds_plists_before_constructing_catalog_entries() {
        let mut binary = b"bplist00".to_vec();
        binary.extend([0u8; 8]);
        binary.extend(65_537u64.to_be_bytes());
        binary.extend([0u8; 16]);
        assert!(
            parse_simulator_catalog(&binary, false)
                .unwrap_err()
                .to_string()
                .contains("object count")
        );
        let oversized = vec![b' '; usize::try_from(CATALOG_RESPONSE_BYTES_MAX).unwrap() + 1];
        assert!(
            parse_simulator_catalog(&oversized, false)
                .unwrap_err()
                .to_string()
                .contains("8 MiB")
        );
        let xml = format!(
            "<plist><dict><key>downloadables</key><array>{}</array></dict></plist>",
            "<dict/>".repeat(4097)
        );
        assert!(
            parse_simulator_catalog(xml.as_bytes(), false)
                .unwrap_err()
                .to_string()
                .contains("4096")
        );
        for name in [".xip", ".Xcode.xip", "../Xcode.xip", "Xcode..xip"] {
            assert!(safe_filename(name, ".xip").is_none());
        }
        assert_eq!(
            safe_filename("Xcode_16.4.xip", ".xip"),
            Some("Xcode_16.4.xip")
        );
        for label in ["16.2-B2", "16.2_b2", "16.2 RC2", "16.2 seed 1", "16.2 beta"] {
            assert!(is_prerelease_label(label), "{label}");
        }
        assert!(!is_prerelease_label("iOS 16.2 Birch"));
    }

    #[test]
    fn release_candidate_labels_sort_behind_stable_entries() {
        for label in [
            "iOS 27.2 Release Candidate Simulator Runtime",
            "16.2 Release Candidate 2",
            "Xcode 16.2 Release Candidate.xip",
        ] {
            assert!(is_prerelease_label(label), "{label}");
        }
        for label in [
            "iOS 27.2 Simulator Runtime",
            "iOS 27.2 Release",
            "iOS 27.2 Release Notes",
            "iOS 27.2 Candidate",
        ] {
            assert!(!is_prerelease_label(label), "{label}");
        }
        let xml_rc = "<plist version=\"1.0\"><dict><key>downloadables</key><array>\
            <dict><key>identifier</key><string>rc</string>\
            <key>name</key><string>iOS 27.2 Release Candidate Simulator Runtime</string>\
            <key>platform</key><string>iOS</string><key>version</key><string>27.2</string>\
            <key>source</key><string>https://updates.cdn-apple.com/rc.dmg</string>\
            <key>fileSize</key><integer>500</integer></dict>\
            <dict><key>identifier</key><string>stable</string>\
            <key>name</key><string>iOS 27.2 Simulator Runtime</string>\
            <key>platform</key><string>iOS</string><key>version</key><string>27.2</string>\
            <key>source</key><string>https://updates.cdn-apple.com/stable.dmg</string>\
            <key>fileSize</key><integer>500</integer></dict>\
            </array></dict></plist>";
        let rc_entries = parse_simulator_catalog(xml_rc.as_bytes(), false).unwrap();
        assert_eq!(rc_entries[0].id, "stable");
        assert!(!rc_entries[0].is_prerelease);
        assert_eq!(rc_entries[1].id, "rc");
        assert!(rc_entries[1].is_prerelease);
    }

    #[test]
    fn simulator_catalog_parses_xml_and_binary_and_filters_invalid_entries() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>downloadables</key><array>
<dict><key>identifier</key><string>ios-18.2</string>
<key>name</key><string>iOS 18.2 Simulator Runtime</string>
<key>platform</key><string>com.apple.platform.iphonesimulator</string>
<key>source</key><string>https://updates.cdn-apple.com/runtime.dmg?ticket=private</string>
<key>fileSize</key><integer>700</integer>
<key>simulatorVersion</key><dict><key>version</key><string>18.2</string></dict></dict>
<dict><key>identifier</key><string>invalid</string>
<key>platform</key><string>com.apple.platform.iphonesimulator</string>
<key>source</key><string>https://example.test/runtime.dmg</string>
<key>fileSize</key><integer>700</integer></dict>
</array></dict></plist>"#;
        let mut binary = Vec::new();
        Value::from_reader(Cursor::new(xml))
            .unwrap()
            .to_writer_binary(&mut binary)
            .unwrap();
        let text = parse_simulator_catalog(xml, false).unwrap();
        assert_eq!(parse_simulator_catalog(&binary, false).unwrap(), text);
        assert_eq!(text.len(), 1);
        let entry = select_catalog_entry(&text, "18").unwrap();
        assert_eq!(entry.id, "ios-18.2");
        assert_eq!(entry.bytes, 700);
        assert!(!entry.requires_auth);
        assert!(!format!("{entry:?}").contains("ticket"));
        assert!(!serde_json::to_string(entry).unwrap().contains("ticket"));
    }

    #[test]
    fn xcode_catalog_parses_developer_downloads_and_selects_highest_version() {
        let json = br#"{"downloads":[
            {"name":"Xcode 16.9","files":[{"filename":"Xcode_16.9.xip",
              "remotePath":"/Developer_Tools/Xcode_16.9.xip","fileSize":"712"}]},
            {"name":"Xcode 16.10","files":[{"filename":"Xcode_16.10.xip",
              "remotePath":"/Developer_Tools/Xcode_16.10.xip","fileSize":812}]},
            {"name":"Xcode 16.11","files":[{"filename":"Xcode_16.11.xip",
              "remotePath":"//example.test/Xcode_16.11.xip","fileSize":900}]}
        ]}"#;
        let entries =
            parse_xcode_catalog(json, "https://download.developer.apple.com", false).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            select_catalog_entry(&entries, "latest").unwrap().version,
            "16.10"
        );
        let entry = select_catalog_entry(&entries, "16.9").unwrap();
        assert_eq!(entry.bytes, 712);
        assert!(entry.requires_auth);
    }

    #[test]
    fn simulator_catalog_fetch_and_download_commits_exact_bytes() {
        use std::fs;
        use std::net::TcpListener;
        let temp = tempfile::TempDir::new().unwrap();
        let paths = fixture_paths(temp.path());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let dmg = fixture_dmg();
        let sha = format!("{:x}", Sha256::digest(&dmg));
        let index = format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>downloadables</key><array><dict>\
            <key>identifier</key><string>sim-18.2</string><key>name</key><string>iOS 18.2 Simulator</string>\
            <key>platform</key><string>com.apple.platform.iphoneos</string><key>version</key><string>18.2</string>\
            <key>source</key><string>http://{address}/iOS_18.2.dmg?auth=fixture</string>\
            <key>fileSize</key><integer>{}</integer></dict></array></dict></plist>",
            dmg.len()
        );
        let server = spawn_simulator_server(listener, index, dmg);
        let entries = fetch_simulator_catalog(&format!("http://{address}/index"), true).unwrap();
        let entry = select_catalog_entry(&entries, "18.2").unwrap();
        let fingerprint = format!(
            "{:x}",
            Sha256::digest(format!("http://{address}/iOS_18.2.dmg"))
        );
        let staging = paths.apple_downloads_dir().join(fingerprint);
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("stale.part"), b"fixture").unwrap();
        let result =
            download_and_import_catalog_entry(&paths, entry, None, Some(1), true, &mut |_| {})
                .unwrap();
        assert_eq!(result.import.record.sha256, sha);
        assert!(!staging.exists());
        assert_eq!(
            apple_store::list_artifacts(&paths).unwrap(),
            vec![result.import.record]
        );
        server.join().unwrap();
    }

    fn accept_with_deadline(
        listener: &std::net::TcpListener,
        deadline: std::time::Instant,
    ) -> std::net::TcpStream {
        loop {
            match listener.accept() {
                Ok((stream, _)) => return stream,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("{err}"),
            }
        }
    }

    fn drain_simulator_headers(reader: &mut std::io::BufReader<&std::net::TcpStream>) {
        use std::io::BufRead as _;
        for _ in 0..32 {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
    }

    fn spawn_simulator_server(
        listener: std::net::TcpListener,
        index: String,
        dmg: Vec<u8>,
    ) -> std::thread::JoinHandle<()> {
        use std::io::{BufRead as _, BufReader, Write as _};
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            for _ in 0..3 {
                let mut stream = accept_with_deadline(&listener, deadline);
                // Only accept should be nonblocking, even when the socket inherits that mode.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&stream);
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                drain_simulator_headers(&mut reader);
                let body = if request.starts_with("GET /index ") {
                    index.as_bytes()
                } else {
                    &dmg
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                if !request.starts_with("HEAD ") {
                    stream.write_all(body).unwrap();
                }
            }
        })
    }

    fn fixture_dmg() -> Vec<u8> {
        let mut dmg = vec![0u8; 520];
        dmg[8..12].copy_from_slice(b"koly");
        dmg[12..16].copy_from_slice(&4u32.to_be_bytes());
        dmg[16..20].copy_from_slice(&512u32.to_be_bytes());
        dmg
    }

    fn fixture_paths(home: &Path) -> ToolboxPaths {
        ToolboxPaths::resolve(&crate::paths::EnvSnapshot {
            xtoolbox_home: Some(home.to_path_buf()),
            ..crate::paths::EnvSnapshot::default()
        })
        .unwrap()
    }

    fn write_test_xip_and_xtool(
        dir: &Path,
        paths: &ToolboxPaths,
        script: &str,
    ) -> (String, PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;
        let xip = dir.join("Xcode_16.2.xip");
        let mut archive = b"xar!\0\x1c\0\x01".to_vec();
        let toc = b"<xar><toc><version>16.2</version></toc></xar>";
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut enc, toc).unwrap();
        let comp = enc.finish().unwrap();
        archive.extend_from_slice(&(comp.len() as u64).to_be_bytes());
        archive.extend_from_slice(&(toc.len() as u64).to_be_bytes());
        archive.extend_from_slice(&1u32.to_be_bytes());
        archive.extend(comp);
        std::fs::write(&xip, archive).unwrap();
        let hash =
            apple_store::import_artifact(paths, &xip, &apple_store::ImportOptions::default())
                .unwrap()
                .record
                .sha256;
        let xtool_dir = paths
            .component_version_dir(ComponentId::Xtool, "1.2.3")
            .unwrap();
        std::fs::create_dir_all(&xtool_dir).unwrap();
        std::fs::write(
            paths.component_active_path(ComponentId::Xtool),
            r#"{"version":"1.2.3"}"#,
        )
        .unwrap();
        let xtool = xtool_dir.join("xtool");
        std::fs::write(&xtool, script).unwrap();
        std::fs::set_permissions(&xtool, std::fs::Permissions::from_mode(0o700)).unwrap();
        (hash, xtool)
    }

    #[cfg(unix)]
    #[test]
    fn sdk_install_keeps_reference_only_after_success() {
        use std::fs;
        let temp = tempfile::TempDir::new().unwrap();
        let paths = fixture_paths(temp.path());
        let fail_script = format!(
            "#!/bin/sh\nprintf 'early-prefix-marker\\n{}\\n\\033[31mfixture detail {}\\033[0m\\n' >&2\nexit 1\n",
            "middle-noise ".repeat(30),
            "é".repeat(20)
        );
        let (hash, xtool) = write_test_xip_and_xtool(temp.path(), &paths, &fail_script);
        let mut live_stderr = Vec::new();
        let err =
            install_xtool_sdk_from_store_with_options(&paths, None, true, true, &mut live_stderr)
                .unwrap_err();
        assert!(
            err.to_string().contains("fixture detail")
                && !err.to_string().contains("early-prefix-marker")
        );
        assert!(
            err.to_string().contains("Some(1)") && !err.to_string().chars().any(char::is_control)
        );
        let live_text = String::from_utf8(live_stderr).unwrap();
        assert!(live_text.contains("[xtool]") && live_text.contains("fixture detail"));
        assert!(err.to_string().contains("install-sdk-"));
        let logs: Vec<_> = fs::read_dir(paths.logs_dir())
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(logs.len(), 1);
        assert!(
            fs::read_to_string(logs[0].path())
                .unwrap()
                .contains("early-prefix-marker")
        );
        assert_eq!(
            apple_store::list_artifacts(&paths).unwrap()[0].references,
            Vec::<String>::new()
        );

        fs::write(
            &xtool,
            "#!/bin/sh\ntest \"$1:$2\" = sdk:install && test -f \"$3\"\n",
        )
        .unwrap();
        let result = install_xtool_sdk_from_store(&paths, hash.get(..8)).unwrap();
        assert_eq!(result.blob_sha256, hash);
        assert!(matches!(
            apple_store::remove_artifact(&paths, &hash),
            Err(CoreError::ArtifactReferenced { .. })
        ));
    }

    #[test]
    fn missing_xip_error_names_download_and_import_commands() {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::TempDir::new().unwrap();
        let paths = fixture_paths(temp.path());
        let dir = paths
            .component_version_dir(ComponentId::Xtool, "1.2.3")
            .unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            paths.component_active_path(ComponentId::Xtool),
            r#"{"version":"1.2.3"}"#,
        )
        .unwrap();
        let xtool = dir.join("xtool");
        std::fs::write(&xtool, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&xtool, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = install_xtool_sdk_from_store(&paths, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("xtoolbox apple download"));
        assert!(err.contains("xtoolbox apple import"));
    }

    #[test]
    fn simulator_catalog_supports_multi_os_and_architecture_filtering() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>downloadables</key><array>
<dict><key>identifier</key><string>ios-26.5</string><key>name</key><string>iOS 26.5 Simulator Runtime</string>
<key>platform</key><string>com.apple.platform.iphonesimulator</string><key>version</key><string>26.5</string>
<key>downloadMethod</key><string>mobileAsset</string>
<key>architectures</key><array><string>arm64</string><string>x86_64</string></array></dict>
<dict><key>identifier</key><string>ios-27.0</string><key>name</key><string>iOS 27.0 Simulator Runtime</string>
<key>platform</key><string>iOS</string><key>version</key><string>27.0</string>
<key>downloadMethod</key><string>mobileAsset</string>
<key>architectures</key><array><string>arm64</string></array></dict>
<dict><key>identifier</key><string>ipados-27.0</string><key>name</key><string>iPadOS 27.0 Simulator Runtime</string>
<key>platform</key><string>iPadOS</string><key>version</key><string>27.0</string>
<key>downloadMethod</key><string>mobileAsset</string></dict>
<dict><key>identifier</key><string>tvos-27.0</string><key>name</key><string>tvOS 27.0 Simulator Runtime</string>
<key>platform</key><string>com.apple.platform.appletvsimulator</string><key>version</key><string>27.0</string>
<key>downloadMethod</key><string>mobileAsset</string></dict>
<dict><key>identifier</key><string>watchos-27.0</string><key>name</key><string>watchOS 27.0 Simulator Runtime</string>
<key>platform</key><string>com.apple.platform.watchsimulator</string><key>version</key><string>27.0</string>
<key>downloadMethod</key><string>mobileAsset</string></dict>
<dict><key>identifier</key><string>visionos-27.0</string><key>name</key><string>visionOS 27.0 Simulator Runtime</string>
<key>platform</key><string>com.apple.platform.xrsimulator</string><key>version</key><string>27.0</string>
<key>downloadMethod</key><string>mobileAsset</string></dict>
<dict><key>identifier</key><string>unknown-os</string><key>name</key><string>MysteryOS</string>
<key>platform</key><string>MysteryOS</string><key>version</key><string>1.0</string>
<key>downloadMethod</key><string>mobileAsset</string></dict>
</array></dict></plist>"#;
        let entries = parse_simulator_catalog(xml, false).unwrap();
        assert_eq!(entries.len(), 6);
        let platforms: Vec<_> = entries.iter().map(|e| e.platform.as_str()).collect();
        for expected in ["iOS", "iPadOS", "tvOS", "watchOS", "visionOS"] {
            assert!(platforms.contains(&expected), "missing {expected}");
        }
        assert_eq!(
            select_catalog_entry_for_arch(&entries, "26.5", ArchFilter::Universal)
                .unwrap()
                .id,
            "ios-26.5"
        );
        assert!(
            select_catalog_entry_for_arch(&entries, "ios-27.0", ArchFilter::Universal).is_err()
        );
        assert_eq!(
            select_catalog_entry_for_arch(&entries, "ios-27.0", ArchFilter::Arm64)
                .unwrap()
                .id,
            "ios-27.0"
        );
        assert!(select_catalog_entry_for_arch(&entries, "ios-27.0", ArchFilter::X86_64).is_err());
    }

    #[test]
    fn simulator_catalog_parses_host_requirements_and_sdk_mappings() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>downloadables</key><array><dict>
    <key>identifier</key><string>ios-26.5</string>
    <key>name</key><string>iOS 26.5 Simulator Runtime</string>
    <key>platform</key><string>com.apple.platform.iphonesimulator</string>
    <key>version</key><string>26.5</string>
    <key>downloadMethod</key><string>mobileAsset</string>
    <key>hostRequirements</key><dict>
      <key>minHostVersion</key><string>15.5</string>
      <key>minXcodeVersion</key><string>26.0</string>
    </dict>
  </dict></array>
  <key>sdkToSimulatorMappings</key><array>
    <dict>
      <key>sdkBuildUpdate</key><string>23F76</string>
      <key>simulatorBuildUpdate</key><string>23F77</string>
      <key>sdkIdentifier</key><string>com.apple.platform.iphoneos</string>
      <key>simulatorIdentifier</key><string>com.apple.dmg.iPhoneSimulatorSDK26_5</string>
      <key>isDefaultDownloadableForSdk</key><true/>
    </dict>
    <dict>
      <key>sdkBuildUpdate</key><string>invalid-missing-sim</string>
    </dict>
  </array>
</dict></plist>"#;
        let entries = parse_simulator_catalog(xml, false).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].host_min_macos.as_deref(), Some("15.5"));
        assert_eq!(entries[0].host_min_xcode.as_deref(), Some("26.0"));

        let mappings = parse_sdk_to_simulator_mappings(xml).unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].sdk_build_update, "23F76");
        assert_eq!(mappings[0].simulator_build_update, "23F77");
        assert_eq!(
            mappings[0].simulator_identifier.as_deref(),
            Some("com.apple.dmg.iPhoneSimulatorSDK26_5")
        );
        assert!(mappings[0].is_default);

        let no_mappings = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>downloadables</key><array/></dict></plist>"#;
        assert_eq!(
            parse_sdk_to_simulator_mappings(no_mappings).unwrap(),
            Vec::<SdkToSimulatorMapping>::new()
        );
        assert!(parse_sdk_to_simulator_mappings(b"not-a-plist").is_err());
        assert!(parse_sdk_to_simulator_mappings(b"{{{invalid").is_err());
    }

    #[test]
    fn xcode_catalog_infers_apple_silicon_vs_universal_architectures() {
        let json = br#"{
          "downloads": [
            {
              "name": "Xcode 26.6",
              "files": [
                {"filename": "Xcode_26.6_Apple_silicon.xip", "remotePath": "/Dev/Xcode_26.6_Apple_silicon.xip", "fileSize": 100},
                {"filename": "Xcode_26.6_Universal.xip", "remotePath": "/Dev/Xcode_26.6_Universal.xip", "fileSize": 200}
              ]
            },
            {
              "name": "Xcode 16.4",
              "files": [
                {"filename": "Xcode_16.4.xip", "remotePath": "/Dev/Xcode_16.4.xip", "fileSize": 300},
                {"filename": "Xcode_16.4.xip", "remotePath": "/Dev/Xcode_16.4_arm.xip", "fileSize": 400, "architectures": ["aarch64"]}
              ]
            }
          ]
        }"#;
        let entries =
            parse_xcode_catalog(json, "https://download.developer.apple.com", false).unwrap();
        let find = |id: &str| entries.iter().find(|e| e.id == id).unwrap();
        assert_eq!(find("Xcode_26.6_Apple_silicon").architectures, ["arm64"]);
        assert_eq!(
            find("Xcode_26.6_Universal").architectures,
            ["arm64", "x86_64"]
        );
        let untagged: Vec<_> = entries.iter().filter(|e| e.id == "Xcode_16.4").collect();
        assert_eq!(untagged.len(), 2);
        assert!(untagged.iter().any(|e| e.architectures == ["arm64"]));
        assert!(
            untagged
                .iter()
                .any(|e| e.architectures == ["arm64", "x86_64"])
        );
    }

    fn spawn_catalog_edge(
        delay_ms: u64,
        body: Vec<u8>,
        stop_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::net::TcpListener;
        use std::sync::atomic::Ordering;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                drop(stream.set_nonblocking(false));
                if delay_ms > 0 {
                    std::thread::sleep(Duration::from_millis(delay_ms));
                }
                let mut reader = BufReader::new(&stream);
                let mut req = String::new();
                if reader.read_line(&mut req).is_err() {
                    continue;
                }
                drain_simulator_headers(&mut reader);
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
        (format!("http://{addr}/iOS_18.3.dmg"), handle)
    }

    #[test]
    fn simulator_catalog_parses_alternate_sources_and_probes_fastest_mirror() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dmg = fixture_dmg();
        let sha = format!("{:x}", Sha256::digest(&dmg));
        let stop = Arc::new(AtomicBool::new(false));
        let (slow_url, slow_h) = spawn_catalog_edge(120, dmg.clone(), Arc::clone(&stop));
        let (fast_url, fast_h) = spawn_catalog_edge(0, dmg.clone(), Arc::clone(&stop));
        let xml = format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>downloadables</key><array><dict>\
            <key>identifier</key><string>sim-18.3</string><key>name</key><string>iOS 18.3 Simulator</string>\
            <key>platform</key><string>com.apple.platform.iphonesimulator</string><key>version</key><string>18.3</string>\
            <key>source</key><string>{slow_url}</string>\
            <key>alternateSources</key><array><string>{slow_url}</string><string>{fast_url}</string><string>https://evil.example/a.dmg</string></array>\
            <key>fileSize</key><integer>{}</integer><key>sha256</key><string>{sha}</string>\
            </dict></array></dict></plist>",
            dmg.len()
        );
        let entries = parse_simulator_catalog(xml.as_bytes(), true).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].mirror_urls, vec![fast_url.clone()]);

        let temp = tempfile::TempDir::new().unwrap();
        let paths = fixture_paths(temp.path());
        let mut selected = String::new();
        let mut probed = 0usize;
        let outcome = download_and_import_catalog_entry(
            &paths,
            &entries[0],
            None,
            Some(1),
            true,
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
