//! Apple Developer download catalogs and Apple Artifact Store handoff (ADR-002).

use std::fs::OpenOptions;
use std::io::{Cursor, Read as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use plist::Value;
use semver::Version;
use serde::Serialize;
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
    PARALLEL_CONNECTIONS_DEFAULT, is_allowed_apple_cdn_url, redact_url_for_diagnostics,
    select_artifact_downloader, serialize_public_url,
};
use crate::atomic::ensure_dir;
use crate::manifest::{ComponentId, is_valid_sha256_hex};
use crate::paths::ToolboxPaths;
use crate::store::ComponentStore;
use crate::swift::{
    IsolatedSwiftlyProvider, SWIFT_INSTALL_TIMEOUT_SECS, SwiftProvider as _, build_isolated_path,
    run_command_bounded,
};

/// Apple's public simulator download index.
pub const DEFAULT_SIMULATOR_INDEX_URL: &str =
    "https://devimages-cdn.apple.com/downloads/xcode/simulators/index2.dvtdownloadableindex";
/// Apple's authenticated Developer downloads endpoint.
pub const DEFAULT_APPLE_DOWNLOADS_URL: &str =
    "https://developer.apple.com/services-account/QH65B2/downloadws/listDownloads.action";
/// Largest catalog response accepted in memory.
pub const CATALOG_RESPONSE_BYTES_MAX: u64 = 8 * 1024 * 1024;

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

/// A catalog record. The transport URL is redacted in diagnostics and JSON.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct CatalogEntry {
    /// Stable catalog identifier.
    pub id: String,
    /// Advertised archive kind.
    pub kind: CatalogArtifactKind,
    /// Name advertised by Apple.
    pub name: String,
    /// Advertised version or build identifier.
    pub version: String,
    /// Basename used for staging and import.
    pub filename: String,
    /// Transport URL, including any query parameters needed by the CDN.
    #[serde(serialize_with = "serialize_public_url")]
    pub download_url: String,
    /// Exact byte size.
    pub bytes: u64,
    /// Published SHA-256 digest, if present.
    pub sha256: Option<String>,
    /// Whether this entry requires an Apple Account session.
    pub requires_auth: bool,
}

impl std::fmt::Debug for CatalogEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CatalogEntry")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("version", &self.version)
            .field(
                "download_url",
                &redact_url_for_diagnostics(&self.download_url),
            )
            .finish_non_exhaustive()
    }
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
        XCODE_CDN_ORIGIN.to_string()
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

fn catalog_error(message: impl Into<String>) -> CoreError {
    CoreError::DownloadFailed {
        url: "Apple download catalog".into(),
        message: message.into(),
    }
}

fn parse_simulator_catalog(
    bytes: &[u8],
    allow_loopback_http: bool,
) -> Result<Vec<CatalogEntry>, CoreError> {
    let root = Value::from_reader(Cursor::new(bytes))
        .map_err(|_| catalog_error("invalid simulator index plist"))?;
    let entries = root
        .as_dictionary()
        .and_then(|root| root.get("downloadables"))
        .and_then(Value::as_array)
        .ok_or_else(|| catalog_error("simulator index lacks downloadables"))?;
    let mut parsed = entries
        .iter()
        .filter_map(|item| parse_simulator_entry(item, allow_loopback_http))
        .collect::<Vec<_>>();
    sort_catalog(&mut parsed);
    Ok(parsed)
}

fn parse_simulator_entry(item: &Value, allow_loopback_http: bool) -> Option<CatalogEntry> {
    let dict = item.as_dictionary()?;
    let text = |key| dict.get(key).and_then(Value::as_string);
    let platform = text("platform")?;
    if !matches!(
        platform,
        "com.apple.platform.iphoneos"
            | "com.apple.platform.iphonesimulator"
            | "iOS"
            | "iOS Simulator"
    ) {
        return None;
    }
    let url = text("source")?;
    let uri = catalog_uri(url, allow_loopback_http).ok()?;
    let filename = safe_filename(uri.path().rsplit('/').next()?, ".dmg")?;
    let bytes = dict
        .get("fileSize")?
        .as_unsigned_integer()
        .filter(|size| *size > 0)?;
    let version = dict
        .get("simulatorVersion")
        .and_then(Value::as_dictionary)
        .and_then(|d| d.get("version"))
        .and_then(Value::as_string)
        .or_else(|| {
            dict.get("userInfo")
                .and_then(Value::as_dictionary)
                .and_then(|d| d.get("BuildUpdate"))
                .and_then(Value::as_string)
        })
        .or_else(|| text("version"))?;
    Some(CatalogEntry {
        id: text("identifier")?.into(),
        kind: CatalogArtifactKind::SimulatorRuntimeDmg,
        name: text("name")?.into(),
        version: version.into(),
        filename: filename.into(),
        download_url: url.into(),
        bytes,
        sha256: parse_digest(text("sha256")).ok()?,
        requires_auth: text("authentication")
            .is_some_and(|value| !value.eq_ignore_ascii_case("none")),
    })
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
        .filter(|version| version_key(version).is_some())
        .or(filename_version)?;
    Some(CatalogEntry {
        id: filename.trim_end_matches(".xip").into(),
        kind: CatalogArtifactKind::XcodeXip,
        name: name.into(),
        version: version.into(),
        filename: filename.into(),
        download_url: url,
        bytes,
        sha256: parse_digest(file.get("sha256").and_then(Json::as_str)).ok()?,
        requires_auth: true,
    })
}

fn safe_filename<'a>(name: &'a str, extension: &str) -> Option<&'a str> {
    (name.len() <= 240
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

fn version_key(raw: &str) -> Option<Version> {
    let (numbers, suffix) = raw.split_at(
        raw.find(|ch: char| !ch.is_ascii_digit() && ch != '.')
            .unwrap_or(raw.len()),
    );
    let padding = match numbers.bytes().filter(|byte| *byte == b'.').count() {
        0 => ".0.0",
        1 => ".0",
        _ => "",
    };
    let suffix = suffix
        .trim_matches(['-', '_', ' '])
        .to_ascii_lowercase()
        .replace([' ', '_'], ".");
    let version = if suffix.is_empty() {
        format!("{numbers}{padding}")
    } else {
        format!("{numbers}{padding}-{suffix}")
    };
    Version::parse(&version).ok()
}

fn compare_entries(left: &CatalogEntry, right: &CatalogEntry) -> std::cmp::Ordering {
    version_key(&left.version)
        .cmp(&version_key(&right.version))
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
    let query = query.trim();
    if !query.is_empty() {
        if let Some(entry) = entries.iter().find(|entry| entry.id == query) {
            return Ok(entry);
        }
        if let Some(entry) = entries
            .iter()
            .filter(|entry| {
                query == "latest"
                    || entry.version == query
                    || entry
                        .version
                        .strip_prefix(query)
                        .is_some_and(|rest| rest.starts_with(['.', '-', ' ', '_']))
            })
            .max_by(|left, right| {
                (left.version == query)
                    .cmp(&(right.version == query))
                    .then_with(|| compare_entries(left, right))
            })
        {
            return Ok(entry);
        }
    }
    Err(catalog_error(
        "no Apple Artifact matches the requested ID or version",
    ))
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
    let cookies = if entry.requires_auth {
        Some(
            cookies
                .filter(|cookies| cookies.has_download_auth())
                .ok_or_else(|| {
                    catalog_error("run 'xtoolbox apple login' before downloading this artifact")
                })?,
        )
    } else {
        None
    };
    let uri = catalog_uri(&entry.download_url, allow_loopback_http)?;
    if cookies.is_some()
        && uri.scheme_str() == Some("https")
        && !uri
            .host()
            .is_some_and(|host| host.eq_ignore_ascii_case("download.developer.apple.com"))
    {
        return Err(catalog_error(
            "authenticated downloads require download.developer.apple.com",
        ));
    }
    let fingerprint = format!("{:x}", Sha256::digest(entry.download_url.as_bytes()));
    let destination_dir = paths.downloads_dir().join(fingerprint);
    ensure_dir(&destination_dir)?;
    let lock_path = destination_dir.join("download.lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|err| CoreError::io("open catalog download lock", &lock_path, &err))?;
    lock.lock()
        .map_err(|err| CoreError::io("lock catalog download", &lock_path, &err))?;
    let request = ArtifactDownloadRequest {
        mirror_urls: vec![entry.download_url.clone()],
        destination_dir,
        filename: entry.filename.clone(),
        expected_sha256: entry.sha256.clone(),
        expected_bytes: entry.bytes,
        connections: request_connections.unwrap_or(PARALLEL_CONNECTIONS_DEFAULT),
        min_chunk_bytes: CHUNK_BYTES_MIN,
        disk_space_floor_bytes: DEFAULT_DISK_SPACE_FLOOR_BYTES,
        retries_max: CHUNK_RETRIES_MAX,
        allow_loopback_http,
        cookies: cookies.cloned(),
    };
    let downloader = select_artifact_downloader(std::env::var("PATH").ok().as_deref());
    let download = downloader.download_artifact(&request, on_event)?;
    let import = apple_store::commit_downloaded_artifact(
        paths,
        &download.part_path,
        &entry.filename,
        DEFAULT_DISK_SPACE_FLOOR_BYTES,
    )?;
    Ok(CatalogDownloadOutcome {
        entry: entry.clone(),
        import,
    })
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
    let store = ComponentStore::new(paths);
    let _lock = store.acquire_lock(ComponentId::Xtool)?;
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
    if !blob_path.is_file() {
        return Err(sdk_error("stored Xcode archive is missing"));
    }

    // Reserve the blob before handing its path to xtool so concurrent removal cannot unlink it.
    let already_referenced = record
        .references
        .iter()
        .any(|tag| tag == XTOOL_SDK_REFERENCE);
    apple_store::add_reference(paths, &record.sha256, XTOOL_SDK_REFERENCE)?;
    if let Err(error) = run_sdk_install(paths, &xtool, &blob_path, provider) {
        if !already_referenced {
            apple_store::remove_reference(paths, &record.sha256, XTOOL_SDK_REFERENCE)?;
        }
        return Err(error);
    }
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
        .ok_or_else(|| sdk_error("no matching Xcode.xip in the Apple Artifact Store"))
}

fn run_sdk_install(
    paths: &ToolboxPaths,
    xtool: &Path,
    blob: &Path,
    provider: IsolatedSwiftlyProvider,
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
    let output = run_command_bounded(&mut command, SWIFT_INSTALL_TIMEOUT_SECS)?;
    if output.timed_out {
        return Err(sdk_error("xtool sdk install timed out"));
    }
    if !output.success {
        return Err(sdk_error(format!(
            "xtool sdk install exited with status {:?}",
            output.exit_code
        )));
    }
    Ok(())
}

fn sdk_error(message: impl Into<String>) -> CoreError {
    CoreError::SwiftProvisionFailed {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        plist::Value::from_reader(std::io::Cursor::new(xml))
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
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::net::TcpListener;
        use std::thread;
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
        let server = thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            for _ in 0..3 {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(std::time::Instant::now() < deadline);
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(err) => panic!("{err}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&stream);
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                for _ in 0..32 {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                }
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
        });
        let entries = fetch_simulator_catalog(&format!("http://{address}/index"), true).unwrap();
        let entry = select_catalog_entry(&entries, "18.2").unwrap();
        let result =
            download_and_import_catalog_entry(&paths, entry, None, Some(1), true, &mut |_| {})
                .unwrap();
        assert_eq!(result.import.record.sha256, sha);
        assert_eq!(
            apple_store::list_artifacts(&paths).unwrap(),
            vec![result.import.record]
        );
        server.join().unwrap();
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

    #[cfg(unix)]
    #[test]
    fn sdk_install_keeps_reference_only_after_success() {
        use std::fs;
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::TempDir::new().unwrap();
        let paths = fixture_paths(temp.path());
        let xip = temp.path().join("Xcode_16.2.xip");
        let toc = b"<xar><toc><version>16.2</version></toc></xar>";
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(toc).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut archive = b"xar!\0\x1c\0\x01".to_vec();
        archive.extend_from_slice(&(compressed.len() as u64).to_be_bytes());
        archive.extend_from_slice(&(toc.len() as u64).to_be_bytes());
        archive.extend_from_slice(&1u32.to_be_bytes());
        archive.extend(compressed);
        fs::write(&xip, archive).unwrap();
        let imported =
            apple_store::import_artifact(&paths, &xip, &apple_store::ImportOptions::default())
                .unwrap();
        let hash = imported.record.sha256;
        let dir = paths
            .component_version_dir(ComponentId::Xtool, "1.2.3")
            .unwrap();
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            paths.component_active_path(ComponentId::Xtool),
            r#"{"version":"1.2.3"}"#,
        )
        .unwrap();
        let xtool = dir.join("xtool");
        fs::write(&xtool, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&xtool, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(install_xtool_sdk_from_store(&paths, None).is_err());
        let records = apple_store::list_artifacts(&paths).unwrap();
        assert!(records[0].references.is_empty());

        fs::write(
            &xtool,
            "#!/bin/sh\ntest \"$1:$2\" = sdk:install && test -f \"$3\"\n",
        )
        .unwrap();
        let result = install_xtool_sdk_from_store(&paths, Some(&hash[..8])).unwrap();
        assert_eq!(result.blob_sha256, hash);
        assert!(matches!(
            apple_store::remove_artifact(&paths, &hash),
            Err(CoreError::ArtifactReferenced { .. })
        ));
    }
}
