//! Upstream GitHub Releases resolution for opt-in unverified `xtool` installs (`--upstream`).
//!
//! Keeps `StackFlip`'s signed manifest as the default trust root while allowing users to
//! install or update compatible `xtool` 1.x releases directly from `xtool-org/xtool` when
//! a manifest refresh has not landed yet.

use semver::Version;
use serde::Deserialize;

use crate::downloader::DownloadClient;
use crate::manifest::{ASSET_BYTES_MAX, ComponentId, is_allowed_download_url, is_valid_sha256_hex};
use crate::{CoreError, validate_version_str};

/// Default GitHub Releases API endpoint for upstream `xtool` releases.
pub const DEFAULT_XTOOL_RELEASES_API_URL: &str =
    "https://api.github.com/repos/xtool-org/xtool/releases?per_page=30";

/// Minimum supported upstream `xtool` version (fixes Apple GSA 503 sign-in regressions).
pub const XTOOL_UPSTREAM_MIN_VERSION: (u64, u64, u64) = (1, 24, 0);

/// Exclusive upper major version bound (`xtool` 2.x renames `sdk` to `xcode`).
pub const XTOOL_UPSTREAM_MAX_EXCLUSIVE_MAJOR: u64 = 2;

/// Maximum accepted GitHub Releases API JSON payload size (2 MiB).
pub const UPSTREAM_API_BYTES_MAX: u64 = 2 * 1024 * 1024;

/// Maximum number of GitHub release entries inspected from one API response.
pub const UPSTREAM_RELEASES_MAX: usize = 100;

/// Policy governing which upstream `xtool` versions may be selected.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UpstreamPolicy {
    /// Allow prerelease tags (such as `2.0.0-beta.5`).
    pub allow_prerelease: bool,
    /// Allow major versions `>= 2` whose CLI surface diverges from `xtoolbox`'s 1.x contract.
    pub allow_major_upgrade: bool,
}

/// Concrete upstream release asset resolved from GitHub Releases JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUpstreamRelease {
    /// Component resolved (`ComponentId::Xtool`).
    pub component: ComponentId,
    /// Normalized version string (leading `v` stripped if present).
    pub version: String,
    /// Host platform key (for example `linux-x86_64`).
    pub asset_key: String,
    /// HTTPS (or loopback HTTP in tests) asset download URL.
    pub url: String,
    /// Expected asset byte count reported by GitHub, if valid.
    pub expected_bytes: Option<u64>,
    /// Expected lowercase hex SHA-256 digest reported by GitHub, if present and valid.
    pub expected_sha256: Option<String>,
    /// Whether the upstream release is marked prerelease or has a SemVer prerelease suffix.
    pub prerelease: bool,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

/// Maps a platform `asset_key` to the canonical upstream `xtool` `AppImage` filename.
#[must_use]
pub fn xtool_asset_filename(asset_key: &str) -> Option<&'static str> {
    match asset_key {
        "linux-x86_64" => Some("xtool-x86_64.AppImage"),
        "linux-aarch64" => Some("xtool-aarch64.AppImage"),
        _ => None,
    }
}

/// Parses a GitHub API asset digest (`"sha256:<64 hex>"`) into a validated lowercase hex digest.
#[must_use]
pub fn parse_github_sha256_digest(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    let hex = trimmed.strip_prefix("sha256:")?.to_ascii_lowercase();
    is_valid_sha256_hex(&hex).then_some(hex)
}

/// Validates an upstream `xtool` tag/version against the `>= 1.24.0`, `< 2.0`, and prerelease rules.
///
/// # Errors
///
/// Returns [`CoreError::InvalidVersion`] or [`CoreError::ConfigInvalid`] when the version is
/// malformed, below `1.24.0`, major `>= 2` without `allow_major_upgrade`, or a prerelease
/// without `allow_prerelease`.
pub fn validate_xtool_upstream_version(
    raw_version: &str,
    release_prerelease: bool,
    policy: UpstreamPolicy,
) -> Result<Version, CoreError> {
    let normalized = strip_leading_v(raw_version);
    validate_version_str(normalized)?;
    let ver = Version::parse(normalized).map_err(|err| CoreError::ConfigInvalid {
        message: format!("upstream xtool version '{normalized}' is not valid SemVer: {err}"),
    })?;
    let floor = Version::new(
        XTOOL_UPSTREAM_MIN_VERSION.0,
        XTOOL_UPSTREAM_MIN_VERSION.1,
        XTOOL_UPSTREAM_MIN_VERSION.2,
    );
    if ver < floor {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "refusing upstream xtool version '{ver}' below minimum supported floor {floor}"
            ),
        });
    }
    if ver.major >= XTOOL_UPSTREAM_MAX_EXCLUSIVE_MAJOR && !policy.allow_major_upgrade {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "refusing xtool 2.x upstream release '{ver}' because 2.0 changes CLI commands \
                 (sdk -> xcode); pass --allow-major to override"
            ),
        });
    }
    if (!ver.pre.is_empty() || release_prerelease) && !policy.allow_prerelease {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "refusing prerelease xtool version '{ver}'; pass --allow-prerelease to override"
            ),
        });
    }
    Ok(ver)
}

/// Queries `api_url` and resolves either an explicit `requested_version` or the highest
/// policy-compatible non-draft upstream `xtool` release carrying the host `AppImage` asset.
///
/// # Errors
///
/// Returns [`CoreError::UnsupportedHostPlatform`], [`CoreError::DownloadFailed`],
/// [`CoreError::ConfigInvalid`], or [`CoreError::InvalidVersion`].
pub fn resolve_xtool_upstream_release(
    client: &DownloadClient,
    api_url: &str,
    requested_version: Option<&str>,
    asset_key: &str,
    policy: UpstreamPolicy,
) -> Result<ResolvedUpstreamRelease, CoreError> {
    let expected_filename =
        xtool_asset_filename(asset_key).ok_or_else(|| CoreError::UnsupportedHostPlatform {
            asset_key: asset_key.to_owned(),
            component: ComponentId::Xtool,
        })?;
    let raw_json = client.fetch_bytes_bounded_with_headers(
        api_url,
        UPSTREAM_API_BYTES_MAX,
        &[("Accept", "application/vnd.github+json")],
    )?;
    let releases: Vec<GitHubRelease> =
        serde_json::from_slice(&raw_json).map_err(|err| CoreError::DownloadFailed {
            url: api_url.to_owned(),
            message: format!("invalid GitHub releases JSON: {err}"),
        })?;
    if releases.is_empty() {
        return Err(CoreError::DownloadFailed {
            url: api_url.to_owned(),
            message: String::from("upstream GitHub releases list is empty"),
        });
    }
    let bounded = releases
        .get(..releases.len().min(UPSTREAM_RELEASES_MAX))
        .unwrap_or(&[]);

    let target_version = requested_version
        .map(str::trim)
        .filter(|val| !val.is_empty() && !val.eq_ignore_ascii_case("latest"));

    if let Some(raw_req) = target_version {
        let req_norm = strip_leading_v(raw_req);
        validate_version_str(req_norm)?;
        select_explicit_release(
            bounded,
            api_url,
            req_norm,
            asset_key,
            expected_filename,
            policy,
            client.allow_loopback_http(),
        )
    } else {
        select_latest_release(
            bounded,
            api_url,
            asset_key,
            expected_filename,
            policy,
            client.allow_loopback_http(),
        )
    }
}

fn strip_leading_v(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.strip_prefix('v').unwrap_or(trimmed)
}

fn select_explicit_release(
    releases: &[GitHubRelease],
    api_url: &str,
    requested_version: &str,
    asset_key: &str,
    expected_filename: &str,
    policy: UpstreamPolicy,
    allow_loopback_http: bool,
) -> Result<ResolvedUpstreamRelease, CoreError> {
    let Some(release) = releases
        .iter()
        .find(|rel| !rel.draft && strip_leading_v(&rel.tag_name) == requested_version)
    else {
        return Err(CoreError::DownloadFailed {
            url: api_url.to_owned(),
            message: format!("upstream xtool release '{requested_version}' was not found"),
        });
    };
    let parsed = validate_xtool_upstream_version(&release.tag_name, release.prerelease, policy)?;
    build_resolved_release(
        release,
        &parsed,
        asset_key,
        expected_filename,
        allow_loopback_http,
    )
}

fn select_latest_release(
    releases: &[GitHubRelease],
    api_url: &str,
    asset_key: &str,
    expected_filename: &str,
    policy: UpstreamPolicy,
    allow_loopback_http: bool,
) -> Result<ResolvedUpstreamRelease, CoreError> {
    let mut best: Option<(Version, ResolvedUpstreamRelease)> = None;
    for release in releases {
        if release.draft {
            continue;
        }
        let Ok(parsed) =
            validate_xtool_upstream_version(&release.tag_name, release.prerelease, policy)
        else {
            continue;
        };
        let Ok(candidate) = build_resolved_release(
            release,
            &parsed,
            asset_key,
            expected_filename,
            allow_loopback_http,
        ) else {
            continue;
        };
        let is_newer = best
            .as_ref()
            .is_none_or(|(current_ver, _)| parsed > *current_ver);
        if is_newer {
            best = Some((parsed, candidate));
        }
    }
    best.map(|(_, resolved)| resolved)
        .ok_or_else(|| CoreError::DownloadFailed {
            url: api_url.to_owned(),
            message: format!("no compatible upstream xtool release found for '{asset_key}'"),
        })
}

fn build_resolved_release(
    release: &GitHubRelease,
    parsed_version: &Version,
    asset_key: &str,
    expected_filename: &str,
    allow_loopback_http: bool,
) -> Result<ResolvedUpstreamRelease, CoreError> {
    let Some(asset) = release
        .assets
        .iter()
        .find(|item| item.name == expected_filename)
    else {
        return Err(CoreError::DownloadFailed {
            url: String::from("github-releases"),
            message: format!(
                "upstream xtool release '{parsed_version}' is missing asset '{expected_filename}'"
            ),
        });
    };
    if !is_allowed_download_url(&asset.browser_download_url, allow_loopback_http) {
        return Err(CoreError::DownloadFailed {
            url: asset.browser_download_url.clone(),
            message: String::from("upstream asset URL must use https://"),
        });
    }
    let expected_bytes = if asset.size > 0 && asset.size <= ASSET_BYTES_MAX {
        Some(asset.size)
    } else if asset.size > ASSET_BYTES_MAX {
        return Err(CoreError::DownloadFailed {
            url: asset.browser_download_url.clone(),
            message: format!(
                "upstream asset size ({}) exceeds limit {ASSET_BYTES_MAX}",
                asset.size
            ),
        });
    } else {
        None
    };
    Ok(ResolvedUpstreamRelease {
        component: ComponentId::Xtool,
        version: parsed_version.to_string(),
        asset_key: asset_key.to_owned(),
        url: asset.browser_download_url.clone(),
        expected_bytes,
        expected_sha256: parse_github_sha256_digest(asset.digest.as_deref()),
        prerelease: release.prerelease || !parsed_version.pre.is_empty(),
    })
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;
    use crate::downloader::DownloadConfig;

    fn serve_json(body: String) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            if let Err(_err) = stream
                .write_all(header.as_bytes())
                .and_then(|()| stream.write_all(body.as_bytes()))
                .and_then(|()| stream.flush())
            {}
        });
        (format!("http://{addr}/releases"), handle)
    }

    fn loopback_client() -> DownloadClient {
        DownloadClient::new(DownloadConfig {
            allow_loopback_http: true,
            retries_max: 1,
            retry_backoff_ms: 1,
            ..DownloadConfig::default()
        })
    }

    fn sample_releases_json(base_url: &str) -> String {
        let sha_126 = format!("sha256:{}", "1".repeat(64));
        serde_json::json!([
            {
                "tag_name": "1.27.0",
                "draft": true,
                "prerelease": false,
                "assets": [{
                    "name": "xtool-x86_64.AppImage",
                    "browser_download_url": format!("{base_url}/1.27.0/xtool-x86_64.AppImage"),
                    "size": 100
                }]
            },
            {
                "tag_name": "2.0.0",
                "draft": false,
                "prerelease": false,
                "assets": [{
                    "name": "xtool-x86_64.AppImage",
                    "browser_download_url": format!("{base_url}/2.0.0/xtool-x86_64.AppImage"),
                    "size": 200
                }]
            },
            {
                "tag_name": "2.0.0-beta.5",
                "draft": false,
                "prerelease": true,
                "assets": [{
                    "name": "xtool-x86_64.AppImage",
                    "browser_download_url": format!("{base_url}/2.0.0-beta.5/xtool-x86_64.AppImage"),
                    "size": 300
                }]
            },
            {
                "tag_name": "1.26.0",
                "draft": false,
                "prerelease": false,
                "assets": [{
                    "name": "xtool-x86_64.AppImage",
                    "browser_download_url": format!("{base_url}/1.26.0/xtool-x86_64.AppImage"),
                    "size": 57_289_208_u64,
                    "digest": sha_126
                }]
            },
            {
                "tag_name": "1.25.1",
                "draft": false,
                "prerelease": false,
                "assets": [{
                    "name": "xtool-x86_64.AppImage",
                    "browser_download_url": format!("{base_url}/1.25.1/xtool-x86_64.AppImage"),
                    "size": 57_293_304_u64
                }]
            },
            {
                "tag_name": "1.23.0",
                "draft": false,
                "prerelease": false,
                "assets": [{
                    "name": "xtool-x86_64.AppImage",
                    "browser_download_url": format!("{base_url}/1.23.0/xtool-x86_64.AppImage"),
                    "size": 50_000_000_u64
                }]
            }
        ])
        .to_string()
    }

    #[test]
    fn latest_selects_highest_stable_1x_release_and_parses_digest() {
        let json = sample_releases_json("https://github.com/xtool-org/xtool/releases/download");
        let (url, handle) = serve_json(json);
        let client = loopback_client();
        let resolved = resolve_xtool_upstream_release(
            &client,
            &url,
            None,
            "linux-x86_64",
            UpstreamPolicy::default(),
        )
        .unwrap();
        assert_eq!(resolved.version, "1.26.0");
        assert_eq!(resolved.expected_bytes, Some(57_289_208));
        assert_eq!(resolved.expected_sha256, Some("1".repeat(64)));
        assert!(!resolved.prerelease);
        handle.join().unwrap();

        let (url2, handle2) = serve_json(sample_releases_json(
            "https://github.com/xtool-org/xtool/releases/download",
        ));
        let explicit_latest = resolve_xtool_upstream_release(
            &client,
            &url2,
            Some("latest"),
            "linux-x86_64",
            UpstreamPolicy::default(),
        )
        .unwrap();
        assert_eq!(explicit_latest.version, "1.26.0");
        handle2.join().unwrap();
    }

    fn resolve_explicit_with_policy(
        version: &str,
        policy: UpstreamPolicy,
    ) -> Result<ResolvedUpstreamRelease, CoreError> {
        let base = "https://github.com/xtool-org/xtool/releases/download";
        let (url, handle) = serve_json(sample_releases_json(base));
        let res = resolve_xtool_upstream_release(
            &loopback_client(),
            &url,
            Some(version),
            "linux-x86_64",
            policy,
        );
        handle.join().unwrap();
        res
    }

    #[test]
    fn explicit_version_enforces_floor_major_ceiling_and_prerelease_gates() {
        let err_floor =
            resolve_explicit_with_policy("1.23.0", UpstreamPolicy::default()).unwrap_err();
        assert!(err_floor.to_string().contains("1.24.0"));

        let err_beta_default =
            resolve_explicit_with_policy("2.0.0-beta.5", UpstreamPolicy::default()).unwrap_err();
        assert!(err_beta_default.to_string().contains("--allow-major"));

        let err_beta_pre_only = resolve_explicit_with_policy(
            "2.0.0-beta.5",
            UpstreamPolicy {
                allow_prerelease: true,
                allow_major_upgrade: false,
            },
        )
        .unwrap_err();
        assert!(err_beta_pre_only.to_string().contains("--allow-major"));

        let err_beta_major_only = resolve_explicit_with_policy(
            "2.0.0-beta.5",
            UpstreamPolicy {
                allow_prerelease: false,
                allow_major_upgrade: true,
            },
        )
        .unwrap_err();
        assert!(
            err_beta_major_only
                .to_string()
                .contains("--allow-prerelease")
        );

        let beta_ok = resolve_explicit_with_policy(
            "2.0.0-beta.5",
            UpstreamPolicy {
                allow_prerelease: true,
                allow_major_upgrade: true,
            },
        )
        .unwrap();
        assert_eq!(beta_ok.version, "2.0.0-beta.5");
        assert!(beta_ok.prerelease);
    }

    #[test]
    fn rejects_unsupported_host_and_insecure_asset_url() {
        let client = loopback_client();
        let err = resolve_xtool_upstream_release(
            &client,
            "http://127.0.0.1:1/never",
            None,
            "macos-aarch64",
            UpstreamPolicy::default(),
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::UnsupportedHostPlatform { .. }));

        let bad_json = serde_json::json!([{
            "tag_name": "1.26.0",
            "draft": false,
            "prerelease": false,
            "assets": [{
                "name": "xtool-x86_64.AppImage",
                "browser_download_url": "http://example.invalid/xtool-x86_64.AppImage",
                "size": 1024
            }]
        }])
        .to_string();
        let (url, handle) = serve_json(bad_json);
        let url_err = resolve_xtool_upstream_release(
            &client,
            &url,
            Some("1.26.0"),
            "linux-x86_64",
            UpstreamPolicy::default(),
        )
        .unwrap_err();
        assert!(matches!(url_err, CoreError::DownloadFailed { .. }));
        handle.join().unwrap();
    }
}
