//! Shared Apple Account web IDMSA authentication state machine and strict
//! secret/keyring guards (ADR-002 & ADR-003).
//!
//! Uses standard web IDMSA endpoints without Anisette hardware-spoofing
//! headers, zeroizes secrets (`SecretString`) in memory on drop, never logs or
//! serializes secret fields, and refuses cookie persistence on headless hosts
//! without an active Secret Service / Keychain backend.

use std::env;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::manifest::is_allowed_download_url;
use crate::{CoreError, PRODUCT_NAME, TOOLBOX_VERSION};

/// Official Apple IDMSA web authentication base URL (`xcodes` / browser model).
pub const DEFAULT_IDMSA_BASE_URL: &str = "https://idmsa.apple.com/appleauth/auth";

/// Default public Apple Developer web sign-in widget key.
pub const DEFAULT_APPLE_WIDGET_KEY: &str =
    "e0b80c3bf78523bfe80974d320935bfa30add02e1bff88ec2166c6bd5a706c42";

/// Maximum bounded IDMSA JSON response size (256 KiB).
pub const IDMSA_RESPONSE_BYTES_MAX: u64 = 262_144;

/// Default HTTP timeout in seconds for IDMSA authentication calls.
pub const IDMSA_TIMEOUT_SECS: u64 = 15;

/// Default two-factor security code length expected by Apple IDMSA.
pub const TWO_FACTOR_CODE_LEN_DEFAULT: u32 = 6;

const REDACTED_LITERAL: &str = "[REDACTED]";

/// Zeroized-on-drop secret string that never implements `Display` or `Serialize`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a sensitive value so it is zeroized on drop and redacted in `Debug`.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the underlying secret slice solely for outbound transport or file writing.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the secret string is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the byte length of the secret string.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Explicitly overwrites the underlying secret bytes immediately.
    pub fn zeroize_now(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_LITERAL)
    }
}

/// Apple Account sign-in credentials with redacted `Debug` and zeroized password.
#[derive(Clone)]
pub struct AppleCredentials {
    /// Apple Account email address or username.
    pub account_name: String,
    /// Apple Account password wrapped in [`SecretString`].
    pub password: SecretString,
}

impl fmt::Debug for AppleCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleCredentials")
            .field("account_name", &self.account_name)
            .field("password", &REDACTED_LITERAL)
            .finish()
    }
}

/// Safe boolean summary of which session cookies are present (never reveals values).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookiePresence {
    /// Whether `myacinfo` is present.
    pub myacinfo: bool,
    /// Whether `itctx` is present.
    pub itctx: bool,
    /// Whether `ADCDownloadAuth` is present.
    pub adc_download_auth: bool,
}

/// Captured Apple Account session cookies (`myacinfo`, `itctx`, `ADCDownloadAuth`).
///
/// Never implements `Serialize` or `Display`; `Debug` outputs presence flags only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AppleSessionCookies {
    /// Apple Account web session cookie (`myacinfo`).
    pub myacinfo: Option<SecretString>,
    /// App Store Connect / iTunes web context cookie (`itctx`).
    pub itctx: Option<SecretString>,
    /// Apple Developer CDN download cookie (`ADCDownloadAuth`).
    pub adc_download_auth: Option<SecretString>,
}

impl AppleSessionCookies {
    /// Returns `true` when no session cookie has been captured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.myacinfo.is_none() && self.itctx.is_none() && self.adc_download_auth.is_none()
    }

    /// Returns `true` when an Apple Developer download session cookie is held.
    #[must_use]
    pub const fn has_download_auth(&self) -> bool {
        self.adc_download_auth.is_some() || self.myacinfo.is_some()
    }

    /// Returns safe non-secret cookie presence flags.
    #[must_use]
    pub const fn presence(&self) -> CookiePresence {
        CookiePresence {
            myacinfo: self.myacinfo.is_some(),
            itctx: self.itctx.is_some(),
            adc_download_auth: self.adc_download_auth.is_some(),
        }
    }

    /// Formats non-empty cookies into an HTTP `Cookie` header wrapped in [`SecretString`].
    #[must_use]
    pub fn to_cookie_header(&self) -> Option<SecretString> {
        let mut parts = Vec::with_capacity(3);
        if let Some(val) = &self.myacinfo {
            parts.push(format!("myacinfo={}", val.expose()));
        }
        if let Some(val) = &self.itctx {
            parts.push(format!("itctx={}", val.expose()));
        }
        if let Some(val) = &self.adc_download_auth {
            parts.push(format!("ADCDownloadAuth={}", val.expose()));
        }
        if parts.is_empty() {
            return None;
        }
        let joined = parts.join("; ");
        for mut part in parts {
            part.zeroize();
        }
        Some(SecretString::new(joined))
    }

    /// Encodes cookies into a Netscape HTTP cookie jar for `aria2c --load-cookies`.
    #[must_use]
    pub fn to_netscape_cookie_jar(&self, domain: &str, secure: bool) -> SecretString {
        use std::fmt::Write as _;

        let secure_flag = if secure { "TRUE" } else { "FALSE" };
        let mut jar = String::from("# Netscape HTTP Cookie File\n");
        for (name, opt) in [
            ("myacinfo", &self.myacinfo),
            ("itctx", &self.itctx),
            ("ADCDownloadAuth", &self.adc_download_auth),
        ] {
            if let Some(secret) = opt {
                let _ = writeln!(
                    jar,
                    "{domain}\tFALSE\t/\t{secure_flag}\t0\t{name}\t{}",
                    secret.expose()
                );
            }
        }
        SecretString::new(jar)
    }

    /// Extracts known Apple session cookies from raw `Set-Cookie` header strings.
    pub fn merge_from_set_cookie_headers<'a, I>(&mut self, headers: I)
    where
        I: IntoIterator<Item = &'a str>,
    {
        for raw in headers {
            let pair = raw.split(';').next().unwrap_or("").trim();
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            let key = name.trim();
            let val = value.trim();
            if val.is_empty() || val.eq_ignore_ascii_case("deleted") {
                continue;
            }
            match key {
                "myacinfo" => self.myacinfo = Some(SecretString::new(val)),
                "itctx" => self.itctx = Some(SecretString::new(val)),
                "ADCDownloadAuth" => self.adc_download_auth = Some(SecretString::new(val)),
                _ => {}
            }
        }
    }
}

impl fmt::Debug for AppleSessionCookies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleSessionCookies")
            .field("presence", &self.presence())
            .finish()
    }
}

/// Safe public authentication state enum suitable for `--json` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdmsaAuthStateKind {
    /// No sign-in initiated yet.
    Unauthenticated,
    /// Password accepted; waiting for two-factor security code.
    AwaitingTwoFactor,
    /// Authenticated with captured session cookies.
    Authenticated,
    /// Authentication attempt failed.
    Failed,
}

/// Non-secret summary of an authentication session safe to log or emit with `--json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSessionSummary {
    /// Apple Account identifier (empty when unauthenticated).
    pub account_name: String,
    /// Current IDMSA authentication state.
    pub state: IdmsaAuthStateKind,
    /// Presence flags for captured session cookies (values never included).
    pub cookies: CookiePresence,
    /// `true` when persisted in an OS Secret Service / Keychain backend.
    pub persisted_in_keyring: bool,
}

/// Ephemeral IDMSA 2FA challenge metadata received on HTTP 409.
#[derive(Clone, PartialEq, Eq)]
pub struct TwoFactorChallenge {
    /// `X-Apple-ID-Session-Id` header value.
    pub session_id: SecretString,
    /// `scnt` token header value.
    pub scnt: SecretString,
    /// Expected numeric code length (typically 6).
    pub code_length: u32,
    /// Cookies received with the HTTP 409 challenge response.
    pub initial_cookies: AppleSessionCookies,
}

impl fmt::Debug for TwoFactorChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwoFactorChallenge")
            .field("session_id", &REDACTED_LITERAL)
            .field("scnt", &REDACTED_LITERAL)
            .field("code_length", &self.code_length)
            .field("initial_cookies", &self.initial_cookies.presence())
            .finish()
    }
}

/// Full IDMSA authentication state machine value (cookies stay redacted in `Debug`).
#[derive(Clone)]
pub enum IdmsaAuthState {
    /// Initial unauthenticated state.
    Unauthenticated,
    /// Waiting for trusted-device 2FA code submission.
    AwaitingTwoFactor {
        /// Apple Account identifier.
        account_name: String,
        /// Server challenge tokens.
        challenge: TwoFactorChallenge,
    },
    /// Authenticated session holding zeroized cookies.
    Authenticated {
        /// Apple Account identifier.
        account_name: String,
        /// Session cookies captured from IDMSA responses.
        cookies: AppleSessionCookies,
    },
    /// Sign-in or 2FA attempt failed.
    Failed {
        /// Apple Account identifier.
        account_name: String,
        /// Stage at which failure occurred.
        stage: &'static str,
        /// Redacted diagnostic failure reason.
        message: String,
    },
}

impl IdmsaAuthState {
    /// Returns the public [`IdmsaAuthStateKind`] discriminant.
    #[must_use]
    pub const fn kind(&self) -> IdmsaAuthStateKind {
        match self {
            Self::Unauthenticated => IdmsaAuthStateKind::Unauthenticated,
            Self::AwaitingTwoFactor { .. } => IdmsaAuthStateKind::AwaitingTwoFactor,
            Self::Authenticated { .. } => IdmsaAuthStateKind::Authenticated,
            Self::Failed { .. } => IdmsaAuthStateKind::Failed,
        }
    }

    /// Produces a safe, serializable [`AuthSessionSummary`] containing zero secrets.
    #[must_use]
    pub fn summary(&self, persisted_in_keyring: bool) -> AuthSessionSummary {
        match self {
            Self::Unauthenticated => AuthSessionSummary {
                account_name: String::new(),
                state: IdmsaAuthStateKind::Unauthenticated,
                cookies: CookiePresence::default(),
                persisted_in_keyring: false,
            },
            Self::AwaitingTwoFactor { account_name, .. } => AuthSessionSummary {
                account_name: account_name.clone(),
                state: IdmsaAuthStateKind::AwaitingTwoFactor,
                cookies: CookiePresence::default(),
                persisted_in_keyring: false,
            },
            Self::Authenticated {
                account_name,
                cookies,
            } => AuthSessionSummary {
                account_name: account_name.clone(),
                state: IdmsaAuthStateKind::Authenticated,
                cookies: cookies.presence(),
                persisted_in_keyring,
            },
            Self::Failed { account_name, .. } => AuthSessionSummary {
                account_name: account_name.clone(),
                state: IdmsaAuthStateKind::Failed,
                cookies: CookiePresence::default(),
                persisted_in_keyring: false,
            },
        }
    }
}

impl fmt::Debug for IdmsaAuthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthenticated => f.write_str("Unauthenticated"),
            Self::AwaitingTwoFactor {
                account_name,
                challenge,
            } => f
                .debug_struct("AwaitingTwoFactor")
                .field("account_name", account_name)
                .field("challenge", challenge)
                .finish(),
            Self::Authenticated {
                account_name,
                cookies,
            } => f
                .debug_struct("Authenticated")
                .field("account_name", account_name)
                .field("cookies", cookies)
                .finish(),
            Self::Failed {
                account_name,
                stage,
                message,
            } => f
                .debug_struct("Failed")
                .field("account_name", account_name)
                .field("stage", stage)
                .field("message", message)
                .finish(),
        }
    }
}

/// Configuration for [`IdmsaClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdmsaConfig {
    /// Base IDMSA authentication endpoint URL (HTTPS in production).
    pub base_url: String,
    /// Apple web sign-in widget key header (`X-Apple-Widget-Key`).
    pub widget_key: String,
    /// Permit loopback HTTP URLs for offline `TcpListener` tests.
    pub allow_loopback_http: bool,
    /// HTTP timeout in seconds.
    pub timeout_secs: u64,
}

impl Default for IdmsaConfig {
    fn default() -> Self {
        Self {
            base_url: String::from(DEFAULT_IDMSA_BASE_URL),
            widget_key: String::from(DEFAULT_APPLE_WIDGET_KEY),
            allow_loopback_http: false,
            timeout_secs: IDMSA_TIMEOUT_SECS,
        }
    }
}

/// Pure-Rust Apple Account web IDMSA authentication client (zero Anisette spoofing).
#[derive(Debug, Clone)]
pub struct IdmsaClient {
    agent: ureq::Agent,
    config: IdmsaConfig,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignInPayload<'a> {
    account_name: &'a str,
    password: &'a str,
    remember_me: bool,
}

#[derive(Serialize)]
struct SecurityCodeInner<'a> {
    code: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecurityCodePayload<'a> {
    security_code: SecurityCodeInner<'a>,
}

impl IdmsaClient {
    /// Constructs a new [`IdmsaClient`] after validating `config.base_url`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::AppleAuthFailed`] if `config.base_url` is not HTTPS
    /// (unless `allow_loopback_http` is set for loopback test servers).
    pub fn new(config: IdmsaConfig) -> Result<Self, CoreError> {
        if !is_allowed_download_url(&config.base_url, config.allow_loopback_http) {
            return Err(CoreError::AppleAuthFailed {
                stage: "config",
                message: String::from("IDMSA base URL must use https://"),
            });
        }
        let agent_cfg = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(config.timeout_secs)))
            .timeout_recv_response(Some(Duration::from_secs(config.timeout_secs)))
            .timeout_recv_body(Some(Duration::from_secs(config.timeout_secs)))
            .max_redirects(0)
            .http_status_as_error(false)
            .user_agent(format!("{PRODUCT_NAME}/{TOOLBOX_VERSION}"))
            .build();
        Ok(Self {
            agent: ureq::Agent::new_with_config(agent_cfg),
            config,
        })
    }

    /// Initiates IDMSA web sign-in (`POST /signin`), returning either `Authenticated`
    /// (HTTP 200) or `AwaitingTwoFactor` (HTTP 409).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::AppleAuthFailed`] on empty credentials, transport errors,
    /// invalid credentials (401/403), or malformed server responses. Never echoes passwords.
    pub fn sign_in(&self, credentials: &AppleCredentials) -> Result<IdmsaAuthState, CoreError> {
        let account = credentials.account_name.trim();
        if account.is_empty() || credentials.password.is_empty() {
            return Err(CoreError::AppleAuthFailed {
                stage: "signin",
                message: String::from("account name and password must not be empty"),
            });
        }
        let url = format!("{}/signin", self.config.base_url.trim_end_matches('/'));
        let body = SignInPayload {
            account_name: account,
            password: credentials.password.expose(),
            remember_me: false,
        };
        let mut payload = serde_json::to_vec(&body).map_err(|err| CoreError::AppleAuthFailed {
            stage: "signin",
            message: format!("encode signin JSON: {err}"),
        })?;

        let response = self
            .agent
            .post(&url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("X-Apple-Widget-Key", &self.config.widget_key)
            .header("X-Requested-With", "XMLHttpRequest")
            .send(payload.as_slice());
        payload.zeroize();

        let response = response.map_err(|err| CoreError::AppleAuthFailed {
            stage: "signin",
            message: format!("IDMSA sign-in request failed: {err}"),
        })?;
        parse_signin_response(account, response)
    }

    /// Submits a 2FA security code and completes `/2sv/trust` to capture session cookies.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::AppleAuthFailed`] when `state` is not `AwaitingTwoFactor`,
    /// `code` fails digit/length validation, or Apple rejects the code. Never echoes codes.
    pub fn submit_two_factor_code(
        &self,
        state: &IdmsaAuthState,
        code: &SecretString,
    ) -> Result<IdmsaAuthState, CoreError> {
        let IdmsaAuthState::AwaitingTwoFactor {
            account_name,
            challenge,
        } = state
        else {
            return Err(CoreError::AppleAuthFailed {
                stage: "2fa",
                message: String::from(
                    "cannot submit 2FA code when not awaiting two-factor challenge",
                ),
            });
        };
        let trimmed_code = validate_two_factor_code(code, challenge.code_length)?;

        let mut cookies = challenge.initial_cookies.clone();
        self.post_security_code(challenge, trimmed_code, &mut cookies)?;
        self.fetch_trust_cookies(challenge, &mut cookies)?;
        Ok(IdmsaAuthState::Authenticated {
            account_name: account_name.clone(),
            cookies,
        })
    }

    fn post_security_code(
        &self,
        challenge: &TwoFactorChallenge,
        trimmed_code: &str,
        cookies: &mut AppleSessionCookies,
    ) -> Result<(), CoreError> {
        let url = format!(
            "{}/verify/trusteddevice/securitycode",
            self.config.base_url.trim_end_matches('/')
        );
        let body = SecurityCodePayload {
            security_code: SecurityCodeInner { code: trimmed_code },
        };
        let mut payload = serde_json::to_vec(&body).map_err(|err| CoreError::AppleAuthFailed {
            stage: "2fa",
            message: format!("encode 2FA JSON: {err}"),
        })?;

        let mut req = self
            .agent
            .post(&url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("X-Apple-Widget-Key", &self.config.widget_key)
            .header("X-Requested-With", "XMLHttpRequest")
            .header("X-Apple-ID-Session-Id", challenge.session_id.expose())
            .header("scnt", challenge.scnt.expose());
        if let Some(cookie_hdr) = cookies.to_cookie_header() {
            req = req.header("Cookie", cookie_hdr.expose());
        }
        let response = req.send(payload.as_slice());
        payload.zeroize();

        let response = response.map_err(|err| CoreError::AppleAuthFailed {
            stage: "2fa",
            message: format!("2FA verification request failed: {err}"),
        })?;
        let status = response.status().as_u16();
        if status != 200 && status != 204 {
            return Err(CoreError::AppleAuthFailed {
                stage: "2fa",
                message: format!("security code verification rejected (HTTP {status})"),
            });
        }
        collect_response_cookies(&response, cookies);
        Ok(())
    }

    fn fetch_trust_cookies(
        &self,
        challenge: &TwoFactorChallenge,
        cookies: &mut AppleSessionCookies,
    ) -> Result<(), CoreError> {
        let url = format!("{}/2sv/trust", self.config.base_url.trim_end_matches('/'));
        let mut req = self
            .agent
            .get(&url)
            .header("Accept", "application/json")
            .header("X-Apple-Widget-Key", &self.config.widget_key)
            .header("X-Requested-With", "XMLHttpRequest")
            .header("X-Apple-ID-Session-Id", challenge.session_id.expose())
            .header("scnt", challenge.scnt.expose());
        if let Some(cookie_hdr) = cookies.to_cookie_header() {
            req = req.header("Cookie", cookie_hdr.expose());
        }
        let response = req.call().map_err(|err| CoreError::AppleAuthFailed {
            stage: "trust",
            message: format!("2FA trust exchange failed: {err}"),
        })?;
        let status = response.status().as_u16();
        if status != 200 && status != 204 {
            return Err(CoreError::AppleAuthFailed {
                stage: "trust",
                message: format!("2FA trust exchange returned HTTP {status}"),
            });
        }
        collect_response_cookies(&response, cookies);
        if cookies.is_empty() {
            return Err(CoreError::AppleAuthFailed {
                stage: "trust",
                message: String::from("IDMSA trust response did not include session cookies"),
            });
        }
        Ok(())
    }
}

fn parse_signin_response(
    account: &str,
    response: ureq::http::Response<ureq::Body>,
) -> Result<IdmsaAuthState, CoreError> {
    let status = response.status().as_u16();
    let mut cookies = AppleSessionCookies::default();
    collect_response_cookies(&response, &mut cookies);

    match status {
        200 => {
            if cookies.is_empty() {
                return Err(CoreError::AppleAuthFailed {
                    stage: "signin",
                    message: String::from(
                        "IDMSA sign-in returned HTTP 200 without session cookies",
                    ),
                });
            }
            Ok(IdmsaAuthState::Authenticated {
                account_name: account.to_string(),
                cookies,
            })
        }
        409 => {
            let session_id = header_secret(&response, "x-apple-id-session-id")?;
            let scnt = header_secret(&response, "scnt")?;
            let code_length = parse_2fa_code_length(response.into_body().into_reader());
            Ok(IdmsaAuthState::AwaitingTwoFactor {
                account_name: account.to_string(),
                challenge: TwoFactorChallenge {
                    session_id,
                    scnt,
                    code_length,
                    initial_cookies: cookies,
                },
            })
        }
        401 | 403 => Err(CoreError::AppleAuthFailed {
            stage: "signin",
            message: format!("Apple Account credentials rejected (HTTP {status})"),
        }),
        other => Err(CoreError::AppleAuthFailed {
            stage: "signin",
            message: format!("IDMSA sign-in returned unexpected HTTP {other}"),
        }),
    }
}

fn header_secret(
    response: &ureq::http::Response<ureq::Body>,
    name: &'static str,
) -> Result<SecretString, CoreError> {
    response
        .headers()
        .get(name)
        .and_then(|val| val.to_str().ok())
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(|val| SecretString::new(val.to_string()))
        .ok_or_else(|| CoreError::AppleAuthFailed {
            stage: "signin",
            message: format!("IDMSA 409 challenge missing required '{name}' header"),
        })
}

fn parse_2fa_code_length<R: Read>(reader: R) -> u32 {
    let mut buf = Vec::new();
    if reader
        .take(IDMSA_RESPONSE_BYTES_MAX.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        return TWO_FACTOR_CODE_LEN_DEFAULT;
    }
    if (buf.len() as u64) > IDMSA_RESPONSE_BYTES_MAX {
        return TWO_FACTOR_CODE_LEN_DEFAULT;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&buf) else {
        return TWO_FACTOR_CODE_LEN_DEFAULT;
    };
    val.pointer("/authOptions/securityCode/length")
        .or_else(|| val.pointer("/securityCode/length"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|len| u32::try_from(len).ok())
        .filter(|&len| (4..=12).contains(&len))
        .unwrap_or(TWO_FACTOR_CODE_LEN_DEFAULT)
}

fn collect_response_cookies(
    response: &ureq::http::Response<ureq::Body>,
    cookies: &mut AppleSessionCookies,
) {
    let raw_headers = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|val| val.to_str().ok());
    cookies.merge_from_set_cookie_headers(raw_headers);
}

fn validate_two_factor_code(code: &SecretString, expected_len: u32) -> Result<&str, CoreError> {
    let raw = code.expose().trim();
    if raw.len() != usize::try_from(expected_len).unwrap_or(6)
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(CoreError::AppleAuthFailed {
            stage: "2fa",
            message: format!("2FA security code must be {expected_len} ASCII digits"),
        });
    }
    Ok(raw)
}

/// Availability status of an OS keyring / Secret Service daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyringAvailability {
    /// `true` when interactive cookie persistence is permitted.
    pub available: bool,
    /// Backend name (`dbus-secret-service`, `macos-keychain`, or `none`).
    pub backend: &'static str,
    /// Explanation of availability or headless refusal reason.
    pub reason: String,
}

/// Pure environment snapshot used by [`probe_keyring_availability`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyringProbeEnv {
    /// Host OS name (`linux`, `macos`, etc.).
    pub os: String,
    /// `DBUS_SESSION_BUS_ADDRESS` environment variable.
    pub dbus_session_bus_address: Option<String>,
    /// `XDG_RUNTIME_DIR` environment variable.
    pub xdg_runtime_dir: Option<PathBuf>,
}

impl KeyringProbeEnv {
    /// Captures keyring-related environment state from the running process.
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            os: env::consts::OS.to_string(),
            dbus_session_bus_address: env::var("DBUS_SESSION_BUS_ADDRESS").ok(),
            xdg_runtime_dir: env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        }
    }
}

/// Probes whether OS keyring persistence is available without contacting external services.
#[must_use]
pub fn probe_keyring_availability(env: &KeyringProbeEnv) -> KeyringAvailability {
    if env.os == "macos" {
        return KeyringAvailability {
            available: true,
            backend: "macos-keychain",
            reason: String::from("macOS Keychain available"),
        };
    }
    if env.os != "linux" {
        return KeyringAvailability {
            available: false,
            backend: "none",
            reason: format!("no OS keyring backend configured for '{}'", env.os),
        };
    }
    if let Some(addr) = &env.dbus_session_bus_address
        && is_usable_dbus_address(addr)
    {
        return KeyringAvailability {
            available: true,
            backend: "dbus-secret-service",
            reason: String::from("DBUS_SESSION_BUS_ADDRESS socket verified"),
        };
    }
    if let Some(runtime_dir) = &env.xdg_runtime_dir
        && is_unix_socket(&runtime_dir.join("bus"))
    {
        return KeyringAvailability {
            available: true,
            backend: "dbus-secret-service",
            reason: String::from("user D-Bus session bus socket present"),
        };
    }
    KeyringAvailability {
        available: false,
        backend: "none",
        reason: String::from(
            "headless Linux without D-Bus Secret Service (DBUS_SESSION_BUS_ADDRESS unset); \
             refusing to persist interactive Apple cookies",
        ),
    }
}

fn is_usable_dbus_address(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    for segment in trimmed.split(';') {
        if let Some(rest) = segment.strip_prefix("unix:path=") {
            let sock_path = rest.split(',').next().unwrap_or("");
            if !sock_path.is_empty() && is_unix_socket(Path::new(sock_path)) {
                return true;
            }
        } else if segment.starts_with("unix:abstract=") {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn is_unix_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt as _;

    fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
}

#[cfg(not(unix))]
fn is_unix_socket(path: &Path) -> bool {
    path.exists()
}

/// Isolated OS keyring storage abstraction for Apple session cookies (ADR-002 & ADR-003).
pub trait KeyringBackend: fmt::Debug {
    /// Reports whether this backend can safely persist secrets on the host.
    fn availability(&self) -> KeyringAvailability;

    /// Persists `cookies` for `account` in an isolated `xtoolbox` keyring entry.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::KeyringUnavailable`] if unavailable or storage fails.
    fn store_session(&self, account: &str, cookies: &AppleSessionCookies) -> Result<(), CoreError>;

    /// Loads previously persisted cookies for `account`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::KeyringUnavailable`] on backend failure.
    fn load_session(&self, account: &str) -> Result<Option<AppleSessionCookies>, CoreError>;

    /// Removes persisted cookies for `account`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::KeyringUnavailable`] on backend failure.
    fn clear_session(&self, account: &str) -> Result<(), CoreError>;
}

/// Persists session cookies only when [`KeyringBackend::availability`] reports `available`.
///
/// # Errors
///
/// Enforces the strict headless no-persistence contract by returning
/// [`CoreError::KeyringUnavailable`] whenever no Secret Service / Keychain is active.
pub fn persist_session_if_supported(
    backend: &dyn KeyringBackend,
    account: &str,
    cookies: &AppleSessionCookies,
) -> Result<(), CoreError> {
    let availability = backend.availability();
    if !availability.available {
        return Err(CoreError::KeyringUnavailable {
            reason: availability.reason,
        });
    }
    backend.store_session(account, cookies)
}

/// Default non-persisting host keyring probe used in headless/Stage 2.1 checks.
#[derive(Debug, Clone)]
pub struct SystemKeyringProbe {
    env: KeyringProbeEnv,
}

impl SystemKeyringProbe {
    /// Constructs a probe over an explicit [`KeyringProbeEnv`].
    #[must_use]
    pub const fn new(env: KeyringProbeEnv) -> Self {
        Self { env }
    }
}

impl KeyringBackend for SystemKeyringProbe {
    fn availability(&self) -> KeyringAvailability {
        let probed = probe_keyring_availability(&self.env);
        if !probed.available {
            return probed;
        }
        KeyringAvailability {
            available: false,
            backend: probed.backend,
            reason: format!(
                "{} detected, but OS keyring persistence is not implemented yet; \
                 keep interactive Apple sessions ephemeral",
                probed.reason
            ),
        }
    }

    fn store_session(
        &self,
        _account: &str,
        _cookies: &AppleSessionCookies,
    ) -> Result<(), CoreError> {
        let avail = self.availability();
        if !avail.available {
            return Err(CoreError::KeyringUnavailable {
                reason: avail.reason,
            });
        }
        Err(CoreError::KeyringUnavailable {
            reason: String::from(
                "direct OS Secret Service writer is disabled in offline core probe",
            ),
        })
    }

    fn load_session(&self, _account: &str) -> Result<Option<AppleSessionCookies>, CoreError> {
        let avail = self.availability();
        if !avail.available {
            return Err(CoreError::KeyringUnavailable {
                reason: avail.reason,
            });
        }
        Ok(None)
    }

    fn clear_session(&self, _account: &str) -> Result<(), CoreError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use super::*;

    #[derive(Debug, Default)]
    struct MockKeyring {
        available: bool,
        entries: Mutex<HashMap<String, AppleSessionCookies>>,
    }

    impl KeyringBackend for MockKeyring {
        fn availability(&self) -> KeyringAvailability {
            KeyringAvailability {
                available: self.available,
                backend: if self.available { "mock" } else { "none" },
                reason: if self.available {
                    String::from("mock keyring enabled")
                } else {
                    String::from("no D-Bus Secret Service daemon")
                },
            }
        }

        fn store_session(
            &self,
            account: &str,
            cookies: &AppleSessionCookies,
        ) -> Result<(), CoreError> {
            let mut guard = self.entries.lock().unwrap();
            guard.insert(account.to_string(), cookies.clone());
            Ok(())
        }

        fn load_session(&self, account: &str) -> Result<Option<AppleSessionCookies>, CoreError> {
            let guard = self.entries.lock().unwrap();
            Ok(guard.get(account).cloned())
        }

        fn clear_session(&self, account: &str) -> Result<(), CoreError> {
            let mut guard = self.entries.lock().unwrap();
            guard.remove(account);
            Ok(())
        }
    }

    type CapturedRequests = Arc<Mutex<Vec<(String, Vec<String>, String)>>>;

    fn spawn_idmsa_server(
        responses: Vec<Vec<u8>>,
    ) -> (String, CapturedRequests, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        let handle = thread::spawn(move || {
            for body in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut headers = Vec::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                    headers.push(line.trim().to_string());
                }
                let mut req_body = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut req_body).unwrap();
                }
                let req_body_str = String::from_utf8_lossy(&req_body).into_owned();
                captured_clone
                    .lock()
                    .unwrap()
                    .push((req_line, headers, req_body_str));
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        (format!("http://{addr}"), captured, handle)
    }

    #[test]
    fn idmsa_409_two_factor_flow_captures_cookies_without_anisette() {
        let resp_409 = b"HTTP/1.1 409 Conflict\r\n\
            X-Apple-ID-Session-Id: sess-123\r\n\
            scnt: scnt-456\r\n\
            Content-Type: application/json\r\n\
            Content-Length: 42\r\n\
            Connection: close\r\n\r\n\
            {\"authOptions\":{\"securityCode\":{\"length\":6}}}"
            .to_vec();
        let resp_2fa =
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let resp_trust = b"HTTP/1.1 200 OK\r\n\
            Set-Cookie: myacinfo=SECRET_MYAC; Path=/; HttpOnly\r\n\
            Set-Cookie: itctx=SECRET_ITCTX; Path=/\r\n\
            Set-Cookie: ADCDownloadAuth=SECRET_ADC; Path=/\r\n\
            Content-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec();

        let (base_url, captured, handle) = spawn_idmsa_server(vec![resp_409, resp_2fa, resp_trust]);
        let client = IdmsaClient::new(IdmsaConfig {
            base_url,
            allow_loopback_http: true,
            ..IdmsaConfig::default()
        })
        .unwrap();

        let creds = AppleCredentials {
            account_name: String::from("dev@stackflip.dev"),
            password: SecretString::new("super-secret-password-999"),
        };
        let state = client.sign_in(&creds).unwrap();
        assert_eq!(state.kind(), IdmsaAuthStateKind::AwaitingTwoFactor);

        let authed = client
            .submit_two_factor_code(&state, &SecretString::new("123456"))
            .unwrap();
        handle.join().unwrap();

        assert_eq!(authed.kind(), IdmsaAuthStateKind::Authenticated);
        let summary_json = serde_json::to_string(&authed.summary(false)).unwrap();
        assert!(!summary_json.contains("SECRET_MYAC"));
        assert!(!summary_json.contains("SECRET_ADC"));
        assert!(!summary_json.contains("super-secret"));

        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 3);
        for (_, hdrs, _) in reqs.iter() {
            for hdr in hdrs {
                let lower = hdr.to_ascii_lowercase();
                assert!(!lower.starts_with("x-apple-i-md"));
                assert!(!lower.starts_with("x-mme-"));
            }
        }
    }

    #[test]
    fn rejects_empty_cookie_200_and_carries_409_cookies_with_trimmed_2fa() {
        let empty_200 =
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let (u1, _, h1) = spawn_idmsa_server(vec![empty_200]);
        let client1 = IdmsaClient::new(IdmsaConfig {
            base_url: u1,
            allow_loopback_http: true,
            ..IdmsaConfig::default()
        })
        .unwrap();
        let creds = AppleCredentials {
            account_name: String::from("dev@stackflip.dev"),
            password: SecretString::new("pw"),
        };
        assert!(matches!(
            client1.sign_in(&creds),
            Err(CoreError::AppleAuthFailed {
                stage: "signin",
                ..
            })
        ));
        h1.join().unwrap();

        let resp_409 = b"HTTP/1.1 409 Conflict\r\nX-Apple-ID-Session-Id: s1\r\nscnt: sc1\r\nSet-Cookie: myacinfo=FROM409; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec();
        let resp_2fa = b"HTTP/1.1 200 OK\r\nSet-Cookie: itctx=FROM2FA; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let resp_trust =
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let (u2, cap2, h2) = spawn_idmsa_server(vec![resp_409, resp_2fa, resp_trust]);
        let client2 = IdmsaClient::new(IdmsaConfig {
            base_url: u2,
            allow_loopback_http: true,
            ..IdmsaConfig::default()
        })
        .unwrap();
        let st = client2.sign_in(&creds).unwrap();
        let authed = client2
            .submit_two_factor_code(&st, &SecretString::new(" 654321\n"))
            .unwrap();
        h2.join().unwrap();
        assert_eq!(authed.kind(), IdmsaAuthStateKind::Authenticated);
        let reqs = cap2.lock().unwrap();
        assert!(reqs[1].2.contains("\"654321\""));
        assert!(!reqs[1].2.contains(" 654321"));
        assert!(
            reqs[2]
                .1
                .iter()
                .any(|h| h.to_ascii_lowercase().contains("myacinfo=from409")
                    && h.to_ascii_lowercase().contains("itctx=from2fa"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn keyring_probe_requires_real_socket_and_reports_unimplemented_writer() {
        let dir = tempfile::TempDir::new().unwrap();
        let fake_file = dir.path().join("bus");
        std::fs::write(&fake_file, b"").unwrap();
        let bad_env = KeyringProbeEnv {
            os: String::from("linux"),
            dbus_session_bus_address: Some(format!("unix:path={}", fake_file.display())),
            xdg_runtime_dir: Some(dir.path().to_path_buf()),
        };
        assert!(!probe_keyring_availability(&bad_env).available);

        let sock = dir.path().join("real-bus");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let sock_env = KeyringProbeEnv {
            os: String::from("linux"),
            dbus_session_bus_address: Some(format!("unix:path={}", sock.display())),
            xdg_runtime_dir: None,
        };
        assert!(probe_keyring_availability(&sock_env).available);
        assert!(!SystemKeyringProbe::new(sock_env).availability().available);
    }

    #[test]
    fn secrets_never_leak_in_debug_or_401_errors() {
        let resp_401 =
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let (base_url, _, handle) = spawn_idmsa_server(vec![resp_401]);
        let client = IdmsaClient::new(IdmsaConfig {
            base_url,
            allow_loopback_http: true,
            ..IdmsaConfig::default()
        })
        .unwrap();

        let creds = AppleCredentials {
            account_name: String::from("dev@stackflip.dev"),
            password: SecretString::new("very-sensitive-pw"),
        };
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("very-sensitive-pw"));
        assert!(dbg.contains("[REDACTED]"));

        let err = client.sign_in(&creds).unwrap_err();
        handle.join().unwrap();
        assert!(!err.to_string().contains("very-sensitive-pw"));

        let mut cookies = AppleSessionCookies::default();
        cookies.merge_from_set_cookie_headers([
            "myacinfo=secret_cookie_1; HttpOnly",
            "ADCDownloadAuth=secret_cookie_2; Secure",
        ]);
        let cookie_dbg = format!("{cookies:?}");
        assert!(!cookie_dbg.contains("secret_cookie_1"));
        assert!(!cookie_dbg.contains("secret_cookie_2"));
    }

    #[test]
    fn headless_keyring_refuses_persistence_without_secret_service() {
        let headless_env = KeyringProbeEnv {
            os: String::from("linux"),
            dbus_session_bus_address: None,
            xdg_runtime_dir: None,
        };
        assert!(!probe_keyring_availability(&headless_env).available);

        let headless_backend = MockKeyring {
            available: false,
            ..MockKeyring::default()
        };
        let cookies = AppleSessionCookies {
            myacinfo: Some(SecretString::new("tok")),
            ..AppleSessionCookies::default()
        };
        let err = persist_session_if_supported(&headless_backend, "dev@stackflip.dev", &cookies)
            .unwrap_err();
        assert!(matches!(err, CoreError::KeyringUnavailable { .. }));

        let enabled_backend = MockKeyring {
            available: true,
            ..MockKeyring::default()
        };
        persist_session_if_supported(&enabled_backend, "dev@stackflip.dev", &cookies).unwrap();
        assert!(
            enabled_backend
                .load_session("dev@stackflip.dev")
                .unwrap()
                .is_some()
        );
    }
}
