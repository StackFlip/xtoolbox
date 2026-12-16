#![forbid(unsafe_code)]
//! Isolated native Apple Account `WebView` sign-in helper for `xtoolbox`.
//!
//! Runs out-of-process with an isolated native browser session (`WebKitGTK` on
//! Linux with a private `0700` `tmpfs` profile wiped on exit, Safari `WKWebView`
//! on macOS), captures official `myacinfo`, `itctx`, and `ADCDownloadAuth`
//! cookies into the OS keyring via [`OsKeyring`], and prints only non-secret
//! status JSON on stdout.

use std::collections::BTreeMap;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use xtoolbox_core::apple_auth::{
    AppleSessionCookies, CookiePresence, KeyringBackend as _, OsKeyring, SecretString,
    persist_session_if_supported,
};
use xtoolbox_core::apple_catalog::{DEFAULT_APPLE_DOWNLOADS_URL, fetch_xcode_catalog_with_session};

#[cfg(target_os = "linux")]
pub mod linux_webview;
#[cfg(target_os = "macos")]
pub mod macos_webview;

/// Official Apple Developer Downloads landing URL opened inside the sign-in `WebView`.
pub const APPLE_SIGN_IN_URL: &str = "https://developer.apple.com/download/all/";

/// Default OS keyring account label used when `--account` is omitted or left blank.
pub const DEFAULT_APPLE_ACCOUNT_LABEL: &str = "apple-developer";

/// Apple domains queried inside the `WebKitGTK` cookie manager once sign-in finishes.
pub const COOKIE_PROBE_URLS: [&str; 3] = [
    "https://developer.apple.com/download/all/",
    "https://download.developer.apple.com/",
    "https://idmsa.apple.com/",
];

const MAX_ACCOUNT_LABEL_BYTES: usize = 256;
static TEMP_PROFILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Private `0700` temporary directory tree holding transient `WebKit` session
/// storage for the duration of one sign-in window, removed on drop.
#[derive(Debug)]
pub struct TempWebKitProfile {
    root: PathBuf,
    data_dir: PathBuf,
    cache_dir: PathBuf,
    cookies_file: PathBuf,
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(path)
}

impl TempWebKitProfile {
    /// Creates an isolated `0700` temporary `WebKit` profile under `base_dir`.
    ///
    /// # Errors
    ///
    /// Returns a redacted non-secret error if the directory cannot be created safely.
    pub fn create_in(base_dir: &Path) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let seq = TEMP_PROFILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = base_dir.join(format!("xtoolbox-apple-auth-{pid}-{nanos}-{seq}"));
        create_private_dir(&root)
            .map_err(|err| format!("Failed to create temporary WebKit profile directory: {err}"))?;
        let data_dir = root.join("data");
        let cache_dir = root.join("cache");
        if let Err(err) =
            create_private_dir(&data_dir).and_then(|()| create_private_dir(&cache_dir))
        {
            drop(std::fs::remove_dir_all(&root));
            return Err(format!(
                "Failed to prepare temporary WebKit storage directory: {err}"
            ));
        }
        let cookies_file = data_dir.join("cookies.sqlite");
        Ok(Self {
            root,
            data_dir,
            cache_dir,
            cookies_file,
        })
    }

    /// Creates an isolated `0700` temporary `WebKit` profile under
    /// `XDG_RUNTIME_DIR` (RAM-backed `tmpfs` when available) or the OS temp dir.
    ///
    /// # Errors
    ///
    /// Returns a non-secret error if the temporary profile cannot be created.
    #[expect(
        clippy::disallowed_methods,
        reason = "process-boundary runtime/temp directory lookup for temporary WebKit profile"
    )]
    pub fn create_for_process() -> Result<Self, String> {
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|path| path.is_dir());
        let base_dir = runtime_dir.unwrap_or_else(std::env::temp_dir);
        Self::create_in(&base_dir)
    }

    /// Returns the root temporary profile directory deleted on drop.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the `WebKit` persistent data directory path.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns the `WebKit` cache directory path.
    #[must_use]
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Returns the transient `SQLite` cookie jar file path inside [`Self::data_dir`].
    #[must_use]
    pub fn cookies_file(&self) -> &Path {
        &self.cookies_file
    }
}

impl Drop for TempWebKitProfile {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.root));
    }
}

/// Parsed CLI execution mode for `xtoolbox-apple-auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliMode {
    /// Open the interactive `WebView` window and wait for session capture or cancellation.
    Interactive,
    /// Probe `WebView` backend & OS keyring availability without opening a window.
    DryRun,
    /// Print short CLI usage help and exit zero.
    Help,
    /// Print crate name/version and exit zero.
    Version,
}

/// Validated CLI options for `xtoolbox-apple-auth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliArgs {
    /// OS keyring account key under `xtoolbox-apple-account`.
    pub account: String,
    /// Requested execution mode.
    pub mode: CliMode,
    /// Exit cleanly when stdin reaches EOF (for example when parent cancels sign-in).
    pub cancel_on_stdin_eof: bool,
}

/// Non-secret machine-readable output emitted on stdout when sign-in finishes,
/// cancels, or fails. Cookie values never appear in this struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebViewAuthResult {
    /// `true` when session cookies were captured and saved in the OS keyring.
    pub ok: bool,
    /// `true` when the user closed the window before authentication completed.
    pub cancelled: bool,
    /// Non-secret Apple Account label stored in `<CONFIG>/desktop.toml` & keyring.
    pub account: Option<String>,
    /// Safe boolean presence summary (`myacinfo`, `itctx`, `ADCDownloadAuth`).
    pub cookies: Option<CookiePresence>,
    /// Redacted non-secret error message, if sign-in or keyring persistence failed.
    pub error: Option<String>,
}

impl WebViewAuthResult {
    /// Builds a successful non-secret sign-in result.
    #[must_use]
    pub const fn success(account: String, cookies: CookiePresence) -> Self {
        Self {
            ok: true,
            cancelled: false,
            account: Some(account),
            cookies: Some(cookies),
            error: None,
        }
    }

    /// Builds a user-cancelled result (exit code `2`).
    #[must_use]
    pub const fn cancelled() -> Self {
        Self {
            ok: false,
            cancelled: true,
            account: None,
            cookies: None,
            error: None,
        }
    }

    /// Builds a failure result with a redacted non-secret reason (exit code `1`).
    #[must_use]
    pub const fn failure(error: String) -> Self {
        Self {
            ok: false,
            cancelled: false,
            account: None,
            cookies: None,
            error: Some(error),
        }
    }
}

/// Dry-run JSON probe payload emitted by `--dry-run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunProbe {
    /// Account label that interactive sign-in would target.
    pub account: String,
    /// Active native `WebView` backend identifier for this OS.
    pub webview_backend: &'static str,
    /// Whether the host OS keyring is ready to store cookies.
    pub keyring_available: bool,
    /// Non-secret readiness explanation when `keyring_available` is `false`.
    pub keyring_reason: Option<String>,
}

/// Validates an Apple Account identifier/label passed via `--account`.
///
/// # Errors
///
/// Returns an explanatory error when the trimmed label is empty, exceeds
/// 256 bytes, or contains whitespace, quotes, or backslashes.
pub fn validate_account_label(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ACCOUNT_LABEL_BYTES
        || trimmed.contains(['"', '\\'])
        || trimmed.contains(char::is_whitespace)
    {
        return Err(String::from("invalid Apple Account label"));
    }
    Ok(trimmed.to_owned())
}

/// Parses CLI arguments after argv\[0\].
///
/// # Errors
///
/// Returns an error on unknown flags, duplicate `--account` values with
/// missing operands, or invalid account labels.
pub fn parse_args<I, S>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut mode = CliMode::Interactive;
    let mut account = String::from(DEFAULT_APPLE_ACCOUNT_LABEL);
    let mut cancel_on_stdin_eof = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_ref() {
            "-h" | "--help" => mode = CliMode::Help,
            "-V" | "--version" => mode = CliMode::Version,
            "--dry-run" => mode = CliMode::DryRun,
            "--cancel-on-stdin-eof" => cancel_on_stdin_eof = true,
            "--account" => {
                let value = iter
                    .next()
                    .ok_or_else(|| String::from("--account requires a value"))?;
                account = validate_account_label(value.as_ref())?;
            }
            unknown => return Err(format!("unknown option '{unknown}'")),
        }
    }
    Ok(CliArgs {
        account,
        mode,
        cancel_on_stdin_eof,
    })
}

/// Spawns a detached watcher thread that sets the returned flag to `true`
/// when stdin reaches EOF or errors (for example, when the parent closes
/// its stdin pipe on cancel or exit).
#[must_use]
pub fn spawn_stdin_eof_watcher() -> Arc<AtomicBool> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&cancelled);
    drop(std::thread::Builder::new().spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 64];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => {
                    flag.store(true, Ordering::Release);
                    break;
                }
                Ok(_) => {}
            }
        }
    }));
    cancelled
}

/// Returns the allowed host in lowercase when `url` is a valid HTTPS URL
/// without userinfo (`@`).
fn extract_https_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = authority.split(':').next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn is_apple_owned_host(host: &str) -> bool {
    const ALLOWED: [&str; 5] = [
        "apple.com",
        "icloud.com",
        "cdn-apple.com",
        "aaplimg.com",
        "mzstatic.com",
    ];
    ALLOWED.iter().any(|domain| {
        host == *domain
            || (host.ends_with(domain)
                && host
                    .get(..host.len().saturating_sub(domain.len()))
                    .is_some_and(|prefix| prefix.ends_with('.')))
    })
}

/// Restricts `WebView` navigation to `about:blank`, `about:srcdoc`, and HTTPS
/// (or `blob:https://`) Apple-owned domains.
#[must_use]
pub fn is_allowed_apple_webview_url(url: &str) -> bool {
    if matches!(url, "about:blank" | "about:srcdoc") {
        return true;
    }
    let candidate = url.strip_prefix("blob:").unwrap_or(url);
    extract_https_host(candidate).is_some_and(|host| is_apple_owned_host(&host))
}

/// Returns `true` when the `WebView` has landed back on Apple Developer
/// Downloads after completing login, 2FA, and any agreement prompt.
#[must_use]
pub fn is_post_login_download_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let (authority, path_start) = match rest.find('/') {
        Some(idx) => {
            let Some(host_part) = rest.get(..idx) else {
                return false;
            };
            let Some(path_part) = rest.get(idx..) else {
                return false;
            };
            (host_part, path_part)
        }
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return false;
    }
    let host = authority.split(':').next().unwrap_or_default();
    host.eq_ignore_ascii_case("developer.apple.com") && path_start.starts_with("/download")
}

/// Filters raw cookie `(name, value)` pairs down to the three Apple session
/// cookies (`myacinfo`, `itctx`, `ADCDownloadAuth`) wrapped in [`SecretString`].
#[must_use]
pub fn extract_apple_cookies<'a, I>(pairs: I) -> AppleSessionCookies
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut cookies = AppleSessionCookies::default();
    for (name, value) in pairs {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            continue;
        }
        match name.trim() {
            "myacinfo" => cookies.myacinfo = Some(SecretString::new(trimmed)),
            "itctx" => cookies.itctx = Some(SecretString::new(trimmed)),
            "ADCDownloadAuth" => cookies.adc_download_auth = Some(SecretString::new(trimmed)),
            _ => {}
        }
    }
    cookies
}

/// Overlays non-empty cookies from `incoming` onto `target`.
pub fn merge_apple_cookies(target: &mut AppleSessionCookies, incoming: AppleSessionCookies) {
    if incoming.myacinfo.is_some() {
        target.myacinfo = incoming.myacinfo;
    }
    if incoming.itctx.is_some() {
        target.itctx = incoming.itctx;
    }
    if incoming.adc_download_auth.is_some() {
        target.adc_download_auth = incoming.adc_download_auth;
    }
}

/// Exchanges/validates `myacinfo` for `ADCDownloadAuth` when absent and persists
/// captured session cookies exclusively in [`OsKeyring`].
///
/// # Errors
///
/// Returns a redacted non-secret error if no download-capable cookie is held
/// or if the host OS keyring refuses persistence.
pub fn persist_captured_cookies(
    account: &str,
    cookies: &mut AppleSessionCookies,
) -> Result<CookiePresence, String> {
    if !cookies.has_download_auth() {
        return Err(String::from(
            "No Apple Developer session cookie was issued by sign-in.",
        ));
    }
    if cookies.adc_download_auth.is_none() {
        // Best-effort catalog fetch lets developer.apple.com mint ADCDownloadAuth
        // via Set-Cookie when the WebView session holds myacinfo.
        drop(fetch_xcode_catalog_with_session(
            DEFAULT_APPLE_DOWNLOADS_URL,
            cookies,
            false,
        ));
    }
    let keyring = OsKeyring::from_process();
    persist_session_if_supported(&keyring, account, cookies).map_err(|err| err.to_string())?;
    Ok(cookies.presence())
}

#[derive(Deserialize)]
struct MacOsHelperPipeOutput {
    #[serde(default)]
    cancelled: bool,
    #[serde(default)]
    cookies: BTreeMap<String, String>,
}

/// Parses the private stdout JSON emitted by the macOS `WKWebView` helper into
/// `Ok(None)` when cancelled or `Ok(Some(cookies))` without echoing secrets
/// on error.
///
/// # Errors
///
/// Returns a redacted non-secret error if output is missing or malformed.
pub fn parse_macos_helper_output(stdout: &[u8]) -> Result<Option<AppleSessionCookies>, String> {
    let text = std::str::from_utf8(stdout)
        .map_err(|_| String::from("macOS WKWebView helper returned non-UTF-8 output"))?;
    let last_line = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| String::from("macOS WKWebView helper exited without output"))?;
    let parsed: MacOsHelperPipeOutput = serde_json::from_str(last_line)
        .map_err(|_| String::from("macOS WKWebView helper returned malformed output"))?;
    if parsed.cancelled {
        return Ok(None);
    }
    let extracted = extract_apple_cookies(
        parsed
            .cookies
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    );
    if !extracted.has_download_auth() {
        return Err(String::from(
            "No Apple Developer session cookie was captured by WKWebView.",
        ));
    }
    Ok(Some(extracted))
}

/// Builds a non-destructive `--dry-run` readiness probe for the active platform.
#[must_use]
pub fn probe_dry_run(account: String) -> DryRunProbe {
    let availability = OsKeyring::from_process().availability();
    let webview_backend = if cfg!(target_os = "linux") {
        "webkit2gtk-4.0"
    } else if cfg!(target_os = "macos") {
        "wkwebview"
    } else {
        "unsupported-platform"
    };
    DryRunProbe {
        account,
        webview_backend,
        keyring_available: availability.available,
        keyring_reason: (!availability.available).then_some(availability.reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_handles_account_modes_and_invalid_inputs() {
        assert_eq!(
            parse_args([] as [&str; 0]),
            Ok(CliArgs {
                account: String::from(DEFAULT_APPLE_ACCOUNT_LABEL),
                mode: CliMode::Interactive,
                cancel_on_stdin_eof: false,
            })
        );
        assert_eq!(
            parse_args([
                "--account",
                "dev@example.com",
                "--dry-run",
                "--cancel-on-stdin-eof"
            ]),
            Ok(CliArgs {
                account: String::from("dev@example.com"),
                mode: CliMode::DryRun,
                cancel_on_stdin_eof: true,
            })
        );
        assert_eq!(parse_args(["--help"]).map(|a| a.mode), Ok(CliMode::Help));
        assert_eq!(parse_args(["-V"]).map(|a| a.mode), Ok(CliMode::Version));
        assert!(parse_args(["--account"]).is_err());
        assert!(parse_args(["--account", "bad user"]).is_err());
        assert!(parse_args(["--unknown"]).is_err());
    }

    #[test]
    fn webview_url_guard_allows_only_https_apple_domains_and_about_blank() {
        for allowed in [
            "about:blank",
            "about:srcdoc",
            APPLE_SIGN_IN_URL,
            "https://idmsa.apple.com/appleauth/auth/authorize/signin",
            "https://appleid.cdn-apple.com/auth/assets/app.js",
            "https://setup.icloud.com/session",
            "https://static.aaplimg.com/auth/widget.js",
            "https://is1-ssl.mzstatic.com/image/thumb/logo.png",
            "blob:https://idmsa.apple.com/550e8400-e29b-41d4-a716-446655440000",
        ] {
            assert!(
                is_allowed_apple_webview_url(allowed),
                "url should be allowed: {allowed}"
            );
        }

        for blocked in [
            "http://developer.apple.com/download/all/",
            "https://evil-apple.com/login",
            "https://apple.com.evil.example/signin",
            "https://user@idmsa.apple.com/",
            "blob:https://evil.example/550e8400-e29b-41d4-a716-446655440000",
            "blob:http://apple.com/550e8400-e29b-41d4-a716-446655440000",
            "blob:about:blank",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "",
        ] {
            assert!(
                !is_allowed_apple_webview_url(blocked),
                "url should be blocked: {blocked}"
            );
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "unit test creates isolated parent directory under OS temp dir"
    )]
    fn temp_webkit_profile_creates_0700_dirs_and_wipes_on_drop() {
        let base =
            std::env::temp_dir().join(format!("xtoolbox-apple-auth-test-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let profile = TempWebKitProfile::create_in(&base).unwrap();
        let root = profile.root().to_path_buf();
        assert!(profile.data_dir().is_dir());
        assert!(profile.cache_dir().is_dir());
        assert_eq!(
            profile.cookies_file(),
            profile.data_dir().join("cookies.sqlite")
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for dir in [&root, profile.data_dir(), profile.cache_dir()] {
                let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700, "{dir:?} must have 0700 permissions");
            }
        }

        std::fs::write(profile.cookies_file(), b"transient-cookie-test").unwrap();
        assert!(profile.cookies_file().is_file());
        drop(profile);
        assert!(
            !root.exists(),
            "TempWebKitProfile must wipe directory on drop"
        );
        drop(std::fs::remove_dir_all(&base));
    }

    #[test]
    fn post_login_download_url_matches_only_developer_apple_download_paths() {
        assert!(is_post_login_download_url(
            "https://developer.apple.com/download/all/"
        ));
        assert!(is_post_login_download_url(
            "https://DEVELOPER.APPLE.COM/download/release/"
        ));
        assert!(!is_post_login_download_url(
            "https://idmsa.apple.com/appleauth/auth/signin"
        ));
        assert!(!is_post_login_download_url(
            "https://developer.apple.com/account/"
        ));
        assert!(!is_post_login_download_url(
            "http://developer.apple.com/download/all/"
        ));
    }

    #[test]
    fn cookie_extraction_merge_and_result_json_never_expose_secret_values() {
        let mut cookies = extract_apple_cookies([
            ("session_noise", "ignore-me"),
            ("myacinfo", "secret-myac-value"),
            ("ADCDownloadAuth", "  "),
        ]);
        assert!(cookies.myacinfo.is_some());
        assert!(!cookies.presence().adc_download_auth);

        let extra = extract_apple_cookies([
            ("itctx", "secret-itctx-value"),
            ("ADCDownloadAuth", "secret-adc-value"),
        ]);
        merge_apple_cookies(&mut cookies, extra);
        assert_eq!(
            cookies.presence(),
            CookiePresence {
                myacinfo: true,
                itctx: true,
                adc_download_auth: true,
            }
        );

        let encoded = serde_json::to_string(&WebViewAuthResult::success(
            String::from("dev@example.com"),
            cookies.presence(),
        ))
        .unwrap();
        assert!(!encoded.contains("secret-"));
        let decoded: WebViewAuthResult = serde_json::from_str(&encoded).unwrap();
        assert!(decoded.ok);
        assert_eq!(decoded.cookies, Some(cookies.presence()));
    }

    #[test]
    fn macos_helper_pipe_parser_extracts_cookies_handles_cancel_and_redacts_errors() {
        let ok_json = br#"{"cancelled":false,"cookies":{"myacinfo":"secret-mac-myac","ADCDownloadAuth":"secret-mac-adc"}}"#;
        let captured = parse_macos_helper_output(ok_json)
            .expect("valid json should parse")
            .expect("non-cancelled should contain cookies");
        assert_eq!(
            captured.presence(),
            CookiePresence {
                myacinfo: true,
                itctx: false,
                adc_download_auth: true,
            }
        );

        let cancel_json = br#"{"cancelled":true}"#;
        assert!(parse_macos_helper_output(cancel_json).unwrap().is_none());

        let bad_payload = b"not json secret-token-value";
        let err = parse_macos_helper_output(bad_payload).unwrap_err();
        assert!(!err.contains("secret-token-value"));
    }
}
