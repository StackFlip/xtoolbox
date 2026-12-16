//! Shared Apple Account web IDMSA authentication state machine and strict
//! secret/keyring guards (ADR-002 & ADR-003).
//!
//! Uses standard web IDMSA endpoints without Anisette hardware-spoofing
//! headers, zeroizes secrets (`SecretString`) in memory on drop, never logs or
//! serializes secret fields, and refuses cookie persistence on headless hosts
//! without an active Secret Service / Keychain backend.
//!
//! # Current Protocol Status and Verification Boundary
//!
//! - [`IdmsaClient`] currently implements legacy plaintext `POST /signin`
//!   (`accountName`/`password`), trusted-device 2FA only
//!   (`POST /verify/trusteddevice/securitycode`), and `GET /2sv/trust` cookie
//!   capture.
//! - It does **not** yet implement SRP-6a password authentication, Hashcash
//!   challenges, SMS/phone 2FA, or the App Store Connect Olympus `/v1/session`
//!   exchange that mints `itctx` cookies.
//! - Verified offline: request/response framing, cookie parsing, redaction and
//!   zeroization, headless keyring refusal, and [`OsKeyring`] session storage
//!   and reuse against local loopback fixtures and mock keyring CLIs.
//! - Requires SRP-6a and live Apple verification: live Apple Account IDMSA
//!   sign-in and live App Store Connect `iris` uploads.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
#[cfg(unix)]
use std::{
    process::{Child, Stdio},
    thread,
    time::Instant,
};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::doctor::find_executable_in_os_path;
use crate::swift::SUBPROCESS_OUTPUT_BYTES_MAX;

use crate::manifest::parse_download_url;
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

    /// Returns `true` when the `myacinfo` cookie required for App Store Connect
    /// `iris` uploads is held.
    #[must_use]
    pub const fn has_iris_auth(&self) -> bool {
        self.myacinfo.is_some()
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
            if let Some(secret) = opt
                && writeln!(
                    jar,
                    "{domain}\tFALSE\t/\t{secure_flag}\t0\t{name}\t{}",
                    secret.expose()
                )
                .is_err()
            {}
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
            let val = val
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .unwrap_or(val);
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
///
/// Currently implements legacy plaintext `POST /signin` with trusted-device 2FA only
/// (no SRP-6a, no Hashcash, and no Olympus `/v1/session` exchange for `itctx`).
/// Offline tests verify HTTP framing, cookie capture, and redaction against loopback
/// fixtures; live Apple IDMSA authentication still requires SRP-6a and live verification.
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

/// Accepts the pinned Apple IDMSA origin or an explicitly enabled loopback test origin.
#[must_use]
pub fn is_allowed_idmsa_url(url: &str, allow_loopback_http: bool) -> bool {
    if url.contains(['?', '#']) {
        return false;
    }
    let Some(uri) = parse_download_url(url, allow_loopback_http) else {
        return false;
    };
    uri.scheme_str() == Some("http")
        || (uri
            .host()
            .is_some_and(|host| host.eq_ignore_ascii_case("idmsa.apple.com"))
            && uri.port_u16().is_none_or(|port| port == 443))
}

impl IdmsaClient {
    /// Constructs a new [`IdmsaClient`] after validating `config.base_url`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::AppleAuthFailed`] if `config.base_url` is outside the pinned IDMSA origin
    /// (unless `allow_loopback_http` is set for loopback test servers).
    pub fn new(config: IdmsaConfig) -> Result<Self, CoreError> {
        if !is_allowed_idmsa_url(&config.base_url, config.allow_loopback_http) {
            return Err(CoreError::AppleAuthFailed {
                stage: "config",
                message: String::from("IDMSA base URL must use https://idmsa.apple.com"),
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

    /// Initiates legacy plaintext IDMSA web sign-in (`POST /signin`), returning either
    /// `Authenticated` (HTTP 200) or `AwaitingTwoFactor` (HTTP 409).
    ///
    /// Does not yet implement SRP-6a or Hashcash challenges; verified offline against
    /// loopback HTTP fixtures and still requires SRP-6a and live Apple verification.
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

        let response = response.map_err(|_| CoreError::AppleAuthFailed {
            stage: "signin",
            message: "IDMSA sign-in request failed".into(),
        })?;
        parse_signin_response(account, response)
    }

    /// Submits a trusted-device 2FA security code and completes `/2sv/trust` to capture
    /// session cookies.
    ///
    /// Supports trusted-device codes only (no SMS/phone fallback) and does not call
    /// Olympus `/v1/session` to mint `itctx` unless returned in `Set-Cookie`. Verified
    /// offline against loopback fixtures; live Apple 2FA requires SRP-6a and live verification.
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

        let response = response.map_err(|_| CoreError::AppleAuthFailed {
            stage: "2fa",
            message: "2FA verification request failed".into(),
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
        let response = req.call().map_err(|_| CoreError::AppleAuthFailed {
            stage: "trust",
            message: "2FA trust exchange failed".into(),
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
                account_name: account.to_owned(),
                cookies,
            })
        }
        409 => {
            let session_id = header_secret(&response, "x-apple-id-session-id")?;
            let scnt = header_secret(&response, "scnt")?;
            let code_length = parse_2fa_code_length(response.into_body().into_reader());
            Ok(IdmsaAuthState::AwaitingTwoFactor {
                account_name: account.to_owned(),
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
        .map(|val| SecretString::new(val.to_owned()))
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
    #[expect(
        clippy::disallowed_methods,
        reason = "process-boundary snapshot of keyring environment variables"
    )]
    pub fn from_process() -> Self {
        Self {
            os: env::consts::OS.to_owned(),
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
        && usable_keyring_bus(addr).is_some()
    {
        return KeyringAvailability {
            available: true,
            backend: "dbus-secret-service",
            reason: String::from("local DBUS_SESSION_BUS_ADDRESS configured"),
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

    /// Persists `cookies` for `account` only if `cancel` stays unset right up to
    /// initiating storage (including after any availability probe).
    ///
    /// Returns `Ok(true)` when stored, or `Ok(false)` when aborted by `cancel`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::KeyringUnavailable`] if unavailable or storage fails.
    fn store_session_cancellable(
        &self,
        account: &str,
        cookies: &AppleSessionCookies,
        cancel: Option<&AtomicBool>,
    ) -> Result<bool, CoreError> {
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Ok(false);
        }
        self.store_session(account, cookies)?;
        Ok(true)
    }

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

    /// Removes all persisted `xtoolbox` Apple Account sessions if supported by the backend.
    ///
    /// Returns `Ok(true)` when a service-wide clear was executed, or `Ok(false)` when
    /// only per-account clearing via [`Self::clear_session`] is supported.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::KeyringUnavailable`] on backend failure.
    fn clear_all_sessions(&self) -> Result<bool, CoreError> {
        Ok(false)
    }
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
    if !persist_session_if_supported_cancellable(backend, account, cookies, None)? {
        return Err(CoreError::KeyringUnavailable {
            reason: String::from("keyring persistence cancelled"),
        });
    }
    Ok(())
}

/// Persists session cookies only when [`KeyringBackend::availability`] reports
/// `available` and `cancel` remains unset before, immediately after probing
/// availability, and right before initiating storage.
///
/// Returns `Ok(true)` when stored, or `Ok(false)` when cancelled.
///
/// # Errors
///
/// Enforces the strict headless no-persistence contract by returning
/// [`CoreError::KeyringUnavailable`] whenever no Secret Service / Keychain is active.
pub fn persist_session_if_supported_cancellable(
    backend: &dyn KeyringBackend,
    account: &str,
    cookies: &AppleSessionCookies,
    cancel: Option<&AtomicBool>,
) -> Result<bool, CoreError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Ok(false);
    }
    let availability = backend.availability();
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Ok(false);
    }
    if !availability.available {
        return Err(CoreError::KeyringUnavailable {
            reason: availability.reason,
        });
    }
    backend.store_session_cancellable(account, cookies, cancel)
}

/// OS keyring service reserved for Toolbox Apple Account sessions.
pub const KEYRING_SERVICE_NAME: &str = "xtoolbox-apple-account";

const KEYRING_TIMEOUT_SECS: u64 = 15;
const KEYRING_POLL_MS: u64 = 10;
// Apple's interactive security command reads at most a 4096-byte line.
const KEYCHAIN_COMMAND_BYTES_MAX: usize = 4095;
const SECRET_LINE_BYTES_MAX: usize = 4096;

/// Reads a bounded credential line and zeroizes the temporary input buffer.
///
/// # Errors
///
/// Returns an authentication error for unreadable, oversized, or invalid UTF-8 input.
pub fn read_secret_line(reader: &mut impl Read) -> Result<SecretString, CoreError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(SECRET_LINE_BYTES_MAX));
    let mut next = Zeroizing::new([0u8; 1]);
    for _ in 0..SECRET_LINE_BYTES_MAX {
        match reader.read_exact(&mut *next) {
            Ok(()) if *next != *b"\n" => bytes.extend_from_slice(&*next),
            Ok(()) => return decode_secret_line(&bytes),
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => {
                return decode_secret_line(&bytes);
            }
            Err(_) => return Err(auth_input_error()),
        }
    }
    Err(auth_input_error())
}

fn decode_secret_line(bytes: &[u8]) -> Result<SecretString, CoreError> {
    let line = std::str::from_utf8(bytes).map_err(|_| auth_input_error())?;
    Ok(SecretString::new(line.trim_end_matches('\r')))
}

fn auth_input_error() -> CoreError {
    CoreError::AppleAuthFailed {
        stage: "input",
        message: "could not read a bounded UTF-8 credential line".into(),
    }
}

/// Stores Apple Account sessions using the host's Secret Service or Keychain CLI.
#[derive(Debug, Clone)]
pub struct OsKeyring {
    env: KeyringProbeEnv,
    path_env: Option<OsString>,
}

impl OsKeyring {
    /// Captures keyring and executable discovery settings from the process.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "process-boundary snapshot of PATH for keyring CLI discovery"
    )]
    pub fn from_process() -> Self {
        Self::new(KeyringProbeEnv::from_process(), env::var_os("PATH"))
    }

    /// Constructs an OS keyring over explicit environment settings.
    #[must_use]
    pub const fn new(env: KeyringProbeEnv, path_env: Option<OsString>) -> Self {
        Self { env, path_env }
    }

    fn executable(&self) -> Option<PathBuf> {
        let path = self.path_env.as_deref();
        match self.env.os.as_str() {
            "linux" => find_executable_in_os_path("secret-tool", path),
            "macos" => find_executable_in_os_path("security", path)
                .or_else(|| find_executable_in_os_path("security", Some(OsStr::new("/usr/bin")))),
            _ => None,
        }
    }

    fn command(&self, account: &str, action: &str) -> Result<Command, CoreError> {
        validate_keyring_account(account)?;
        let availability = self.availability();
        if !availability.available {
            return Err(keyring_error(availability.reason));
        }
        let bin = self
            .executable()
            .ok_or_else(|| keyring_error("keyring executable disappeared"))?;
        let mut command = Command::new(bin);
        if self.env.os == "linux" {
            configure_secret_service(&mut command, &self.env)?;
            secret_tool_args(&mut command, action, account);
        } else {
            match action {
                "store" => {
                    command.arg("-i");
                }
                "lookup" => {
                    command.args([
                        "find-generic-password",
                        "-w",
                        "-s",
                        KEYRING_SERVICE_NAME,
                        "-a",
                        account,
                    ]);
                }
                _ => {
                    command.args([
                        "delete-generic-password",
                        "-s",
                        KEYRING_SERVICE_NAME,
                        "-a",
                        account,
                    ]);
                }
            }
        }
        Ok(command)
    }
}

fn secret_tool_args(command: &mut Command, action: &str, account: &str) {
    command.arg(action);
    if action == "store" {
        command.arg("--label=xtoolbox Apple Account");
    }
    if account.starts_with('-') {
        command.arg("--");
    }
    command.args(["service", KEYRING_SERVICE_NAME, "account", account]);
}

fn configure_secret_service(
    command: &mut Command,
    probe: &KeyringProbeEnv,
) -> Result<(), CoreError> {
    let address = probe
        .dbus_session_bus_address
        .as_deref()
        .and_then(usable_keyring_bus);
    let runtime_bus;
    let address = if let Some(address) = address {
        address
    } else {
        let path = probe
            .xdg_runtime_dir
            .as_ref()
            .map(|dir| dir.join("bus"))
            .filter(|path| path.is_absolute() && is_unix_socket(path))
            .ok_or_else(|| keyring_error("no local D-Bus session bus socket"))?;
        let path = path
            .to_str()
            .filter(|path| valid_bus_endpoint(path))
            .ok_or_else(|| keyring_error("unsupported D-Bus session bus path"))?;
        runtime_bus = format!("unix:path={path}");
        &runtime_bus
    };
    command
        .env("DBUS_SESSION_BUS_ADDRESS", address)
        .env_remove("XDG_RUNTIME_DIR");
    Ok(())
}

fn usable_keyring_bus(address: &str) -> Option<&str> {
    address.trim().split(';').find(|segment| {
        let (endpoint, guid) = segment
            .split_once(',')
            .map_or((*segment, None), |(endpoint, guid)| (endpoint, Some(guid)));
        if guid.is_some_and(|guid| {
            !guid.strip_prefix("guid=").is_some_and(|guid| {
                guid.len() == 32 && guid.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        }) {
            return false;
        }
        if let Some(path) = endpoint.strip_prefix("unix:path=") {
            return Path::new(path).is_absolute()
                && valid_bus_endpoint(path)
                && is_unix_socket(Path::new(path));
        }
        // The bounded Secret Service probe verifies abstract sockets on Linux.
        cfg!(target_os = "linux")
            && endpoint
                .strip_prefix("unix:abstract=")
                .is_some_and(valid_bus_endpoint)
    })
}

fn valid_bus_endpoint(endpoint: &str) -> bool {
    !endpoint.is_empty()
        && !endpoint.contains(['%', ',', ';'])
        && !endpoint
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

fn probe_secret_service(bin: PathBuf, env: &KeyringProbeEnv) -> Result<(), CoreError> {
    let mut command = Command::new(bin);
    configure_secret_service(&mut command, env)?;
    secret_tool_args(&mut command, "lookup", "__xtoolbox_probe__");
    let output = run_command_with_stdin_bounded(&mut command, Zeroizing::new(Vec::new()))?;
    if output.status.success() || output.secret_tool_lookup_missing() {
        return Ok(());
    }
    Err(keyring_error(
        "D-Bus Secret Service is unavailable or locked",
    ))
}

fn probe_macos_keychain(bin: PathBuf) -> Result<(), CoreError> {
    let mut command = Command::new(bin);
    command.arg("show-keychain-info");
    let output = run_command_with_stdin_bounded(&mut command, Zeroizing::new(Vec::new()))?;
    if output.status.success() {
        return Ok(());
    }
    Err(keyring_error(
        "macOS Keychain is locked or unavailable (headless SSH); unlock with 'security unlock-keychain' or use --ephemeral for an in-memory session",
    ))
}

impl KeyringBackend for OsKeyring {
    fn availability(&self) -> KeyringAvailability {
        let mut availability = probe_keyring_availability(&self.env);
        if !availability.available {
            return availability;
        }
        if let Some(bin) = self.executable() {
            if self.env.os == "linux" && probe_secret_service(bin.clone(), &self.env).is_err() {
                availability.available = false;
                availability.reason = "D-Bus Secret Service is unavailable or locked".into();
            } else if self.env.os == "macos"
                && let Err(err) = probe_macos_keychain(bin)
            {
                availability.available = false;
                availability.backend = "macos-keychain-locked";
                availability.reason = err.to_string();
            }
        } else {
            availability.available = false;
            availability.reason = match self.env.os.as_str() {
                "linux" => "D-Bus session bus present; install secret-tool (libsecret-tools) to use the OS keyring",
                _ => "macOS Keychain requires the security executable",
            }.into();
        }
        availability
    }

    fn store_session(&self, account: &str, cookies: &AppleSessionCookies) -> Result<(), CoreError> {
        if !self.store_session_cancellable(account, cookies, None)? {
            return Err(keyring_error("Apple Account session storage cancelled"));
        }
        Ok(())
    }

    fn store_session_cancellable(
        &self,
        account: &str,
        cookies: &AppleSessionCookies,
        cancel: Option<&AtomicBool>,
    ) -> Result<bool, CoreError> {
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Ok(false);
        }
        let mut command = self.command(account, "store")?;
        let mut input = encode_keyring_session(cookies)?;
        if self.env.os == "macos" {
            input = keychain_store_input(account, &input)?;
        }
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Ok(false);
        }
        let output = run_command_with_stdin_bounded(&mut command, input)?;
        if output.status.success() {
            return Ok(true);
        }
        Err(keyring_error("could not store Apple Account session"))
    }

    fn load_session(&self, account: &str) -> Result<Option<AppleSessionCookies>, CoreError> {
        let mut command = self.command(account, "lookup")?;
        let output = run_command_with_stdin_bounded(&mut command, Zeroizing::new(Vec::new()))?;
        if output.status.success() {
            decode_keyring_session(&output.stdout, self.env.os == "macos").map(Some)
        } else if self.env.os == "linux" && output.secret_tool_lookup_missing()
            || self.env.os == "macos"
                && output.status.code() == Some(44)
                && output.stdout.is_empty()
        {
            Ok(None)
        } else {
            Err(keyring_error("could not load Apple Account session"))
        }
    }

    fn clear_session(&self, account: &str) -> Result<(), CoreError> {
        let mut command = self.command(account, "clear")?;
        let output = run_command_with_stdin_bounded(&mut command, Zeroizing::new(Vec::new()))?;
        if output.status.success()
            || self.env.os == "macos"
                && output.status.code() == Some(44)
                && output.stdout.is_empty()
        {
            return Ok(());
        }
        Err(keyring_error("could not clear Apple Account session"))
    }

    fn clear_all_sessions(&self) -> Result<bool, CoreError> {
        let availability = self.availability();
        if !availability.available {
            return Err(keyring_error(availability.reason));
        }
        let bin = self
            .executable()
            .ok_or_else(|| keyring_error("keyring executable disappeared"))?;
        match self.env.os.as_str() {
            "linux" => clear_all_secret_service(&bin, &self.env),
            "macos" => clear_all_macos_keychain(&bin),
            _ => Ok(false),
        }
    }
}

fn clear_all_secret_service(bin: &Path, env: &KeyringProbeEnv) -> Result<bool, CoreError> {
    let mut command = Command::new(bin);
    configure_secret_service(&mut command, env)?;
    command.args(["clear", "service", KEYRING_SERVICE_NAME]);
    let output = run_command_with_stdin_bounded(&mut command, Zeroizing::new(Vec::new()))?;
    if output.status.success() {
        return Ok(true);
    }
    Err(keyring_error(
        "could not clear xtoolbox Apple Account sessions",
    ))
}

fn clear_all_macos_keychain(bin: &Path) -> Result<bool, CoreError> {
    const MACOS_KEYCHAIN_CLEAR_MAX: usize = 16;
    let mut deleted_any = false;
    for _ in 0..MACOS_KEYCHAIN_CLEAR_MAX {
        let mut command = Command::new(bin);
        command.args(["delete-generic-password", "-s", KEYRING_SERVICE_NAME]);
        let output = run_command_with_stdin_bounded(&mut command, Zeroizing::new(Vec::new()))?;
        if output.status.success() {
            deleted_any = true;
            continue;
        }
        if output.status.code() == Some(44) && output.stdout.is_empty() {
            return Ok(deleted_any);
        }
        return Err(keyring_error(
            "could not clear xtoolbox Apple Account sessions",
        ));
    }
    Ok(deleted_any)
}

fn keyring_error(reason: impl Into<String>) -> CoreError {
    CoreError::KeyringUnavailable {
        reason: reason.into(),
    }
}

pub(crate) fn validate_keyring_account(account: &str) -> Result<(), CoreError> {
    const ACCOUNT_BYTES_MAX: usize = 256;
    if account.is_empty()
        || account.len() > ACCOUNT_BYTES_MAX
        || account
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '"' | '\\'))
    {
        return Err(keyring_error(
            "account must contain 1-256 bytes without quotes, backslashes, whitespace or control characters",
        ));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyringSession<'a> {
    myacinfo: Option<&'a str>,
    itctx: Option<&'a str>,
    adc_download_auth: Option<&'a str>,
}

impl KeyringSession<'_> {
    fn validate(&self) -> Result<(), CoreError> {
        let mut count = 0;
        for value in [self.myacinfo, self.itctx, self.adc_download_auth]
            .into_iter()
            .flatten()
        {
            if value.is_empty() || !value.bytes().all(|byte| matches!(byte, b'!' | b'#'..=b'+' | b'-'..=b':' | b'<'..=b'[' | b']'..=b'~')) {
                return Err(keyring_error("invalid Apple Account session cookie"));
            }
            count += 1;
        }
        if count == 0 {
            return Err(keyring_error("Apple Account session contains no cookies"));
        }
        Ok(())
    }
}

fn encode_keyring_session(cookies: &AppleSessionCookies) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let session = KeyringSession {
        myacinfo: cookies.myacinfo.as_ref().map(SecretString::expose),
        itctx: cookies.itctx.as_ref().map(SecretString::expose),
        adc_download_auth: cookies.adc_download_auth.as_ref().map(SecretString::expose),
    };
    session.validate()?;
    let cookie_bytes = [session.myacinfo, session.itctx, session.adc_download_auth]
        .into_iter()
        .flatten()
        .fold(0usize, |len, val| len.saturating_add(val.len()));
    if cookie_bytes > SUBPROCESS_OUTPUT_BYTES_MAX.saturating_sub(128) {
        return Err(keyring_error("Apple Account session exceeds storage limit"));
    }
    let mut output = Zeroizing::new(Vec::with_capacity(cookie_bytes.saturating_add(128)));
    serde_json::to_writer(&mut *output, &session)
        .map_err(|_| keyring_error("could not encode Apple Account session"))?;
    Ok(output)
}

fn keychain_store_input(account: &str, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut prefix = format!("add-generic-password -U -s {KEYRING_SERVICE_NAME} -a \"");
    for ch in account.chars() {
        if matches!(ch, '"' | '\\') {
            prefix.push('\\');
        }
        prefix.push(ch);
    }
    prefix.push_str("\" -w ");
    let line_bytes = prefix
        .len()
        .saturating_add(payload.len().saturating_mul(2))
        .saturating_add(1);
    if line_bytes > KEYCHAIN_COMMAND_BYTES_MAX {
        return Err(keyring_error(
            "Apple Account session exceeds Keychain command limit",
        ));
    }
    let mut input = Zeroizing::new(Vec::with_capacity(line_bytes));
    input.extend_from_slice(prefix.as_bytes());
    for byte in payload {
        write!(input, "{byte:02x}")
            .map_err(|_| keyring_error("could not encode Keychain input"))?;
    }
    input.push(b'\n');
    Ok(input)
}

fn decode_keyring_session(output: &[u8], macos: bool) -> Result<AppleSessionCookies, CoreError> {
    let bytes = output.trim_ascii();
    let decoded;
    let json = if macos && !bytes.starts_with(b"{") {
        decoded = decode_keychain_hex(bytes)?;
        decoded.as_slice()
    } else {
        bytes
    };
    let session: KeyringSession<'_> =
        serde_json::from_slice(json).map_err(|_| keyring_error("invalid keyring session data"))?;
    session.validate()?;
    Ok(AppleSessionCookies {
        myacinfo: session.myacinfo.map(SecretString::new),
        itctx: session.itctx.map(SecretString::new),
        adc_download_auth: session.adc_download_auth.map(SecretString::new),
    })
}

fn decode_keychain_hex(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut output = Zeroizing::new(Vec::with_capacity(bytes.len().div_ceil(2)));
    for pair in bytes.chunks(2) {
        let decoded = std::str::from_utf8(pair)
            .ok()
            .filter(|pair| pair.len() == 2)
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or_else(|| keyring_error("invalid Keychain session data"))?;
        output.push(decoded);
    }
    Ok(output)
}

struct KeyringCommandOutput {
    status: ExitStatus,
    stdout: Zeroizing<Vec<u8>>,
    stderr: Zeroizing<Vec<u8>>,
}

impl KeyringCommandOutput {
    fn secret_tool_lookup_missing(&self) -> bool {
        self.status.code() == Some(1) && self.stdout.is_empty() && self.stderr.is_empty()
    }
}

#[cfg(unix)]
fn run_command_with_stdin_bounded(
    command: &mut Command,
    input: Zeroizing<Vec<u8>>,
) -> Result<KeyringCommandOutput, CoreError> {
    let deadline = Instant::now() + Duration::from_secs(KEYRING_TIMEOUT_SECS);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn_keyring(command)?;
    let result = exchange_keyring_pipes(&mut child, deadline, input);
    if result.is_err() {
        if let Err(_err) = child.kill() {}
        if let Err(_err) = child.wait() {}
    }
    result
}

#[cfg(not(unix))]
fn run_command_with_stdin_bounded(
    _command: &mut Command,
    _input: Zeroizing<Vec<u8>>,
) -> Result<KeyringCommandOutput, CoreError> {
    Err(keyring_error("OS keyring subprocesses require Unix"))
}

#[cfg(unix)]
fn spawn_keyring(command: &mut Command) -> Result<Child, CoreError> {
    for _ in 0..5 {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(err) if err.kind() == ErrorKind::ExecutableFileBusy => {
                thread::sleep(Duration::from_millis(KEYRING_POLL_MS));
            }
            Err(_) => break,
        }
    }
    Err(keyring_error("could not start OS keyring command"))
}

#[cfg(unix)]
fn exchange_keyring_pipes(
    child: &mut Child,
    deadline: Instant,
    mut input: Zeroizing<Vec<u8>>,
) -> Result<KeyringCommandOutput, CoreError> {
    const KEYRING_STDERR_BYTES_MAX: usize = 4096;
    let stdin = child.stdin.take().ok_or_else(keyring_pipe_error)?;
    let stdout = child.stdout.take().ok_or_else(keyring_pipe_error)?;
    let stderr = child.stderr.take().ok_or_else(keyring_pipe_error)?;
    set_nonblocking(&stdin)?;
    set_nonblocking(&stdout)?;
    set_nonblocking(&stderr)?;
    let mut stdout = Some(stdout);
    let mut stderr = Some(stderr);
    let mut stdin = Some(stdin);
    let mut output = Zeroizing::new(Vec::with_capacity(SUBPROCESS_OUTPUT_BYTES_MAX));
    let mut written = 0;
    let mut diagnostics = Zeroizing::new(Vec::with_capacity(KEYRING_STDERR_BYTES_MAX));
    let mut status = None;
    for _ in 0..=KEYRING_TIMEOUT_SECS
        .saturating_mul(1_000)
        .div_ceil(KEYRING_POLL_MS)
    {
        if Instant::now() >= deadline {
            break;
        }
        if let Some(pipe) = stdin.as_mut() {
            written = write_keyring_input(pipe, &input, written)?;
            if written == input.len() {
                input.zeroize();
                stdin.take();
            }
        }
        drain_keyring_pipe(&mut stdout, &mut output, SUBPROCESS_OUTPUT_BYTES_MAX, true)?;
        drain_keyring_pipe(
            &mut stderr,
            &mut diagnostics,
            KEYRING_STDERR_BYTES_MAX,
            false,
        )?;
        if status.is_none() {
            status = child.try_wait().map_err(|_| keyring_pipe_error())?;
        }
        if let Some(exit) = status
            && stdout.is_none()
            && stderr.is_none()
        {
            return Ok(KeyringCommandOutput {
                status: exit,
                stdout: output,
                stderr: diagnostics,
            });
        }
        thread::sleep(Duration::from_millis(KEYRING_POLL_MS));
    }
    Err(keyring_error("OS keyring command timed out"))
}

#[cfg(unix)]
fn set_nonblocking(fd: impl std::os::fd::AsFd) -> Result<(), CoreError> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    let flags = fcntl_getfl(&fd).map_err(|_| keyring_pipe_error())?;
    fcntl_setfl(fd, flags | OFlags::NONBLOCK).map_err(|_| keyring_pipe_error())
}

#[cfg(unix)]
fn write_keyring_input(
    pipe: &mut impl Write,
    input: &[u8],
    written: usize,
) -> Result<usize, CoreError> {
    let rest = input.get(written..).ok_or_else(keyring_pipe_error)?;
    match pipe.write(rest) {
        Ok(count) => Ok(written.saturating_add(count)),
        Err(err) if matches!(err.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {
            Ok(written)
        }
        Err(_) => Err(keyring_pipe_error()),
    }
}

#[cfg(unix)]
fn drain_keyring_pipe(
    pipe: &mut Option<impl Read>,
    output: &mut Vec<u8>,
    limit: usize,
    fail_on_overflow: bool,
) -> Result<(), CoreError> {
    let Some(reader) = pipe.as_mut() else {
        return Ok(());
    };
    let mut buffer = Zeroizing::new([0u8; 4096]);
    match reader.read(&mut *buffer) {
        Ok(0) => {
            pipe.take();
        }
        Ok(count) => {
            let remaining = limit.saturating_sub(output.len());
            if fail_on_overflow && count > remaining {
                return Err(keyring_error("OS keyring output exceeded the size limit"));
            }
            output.extend_from_slice(
                buffer
                    .get(..count.min(remaining))
                    .ok_or_else(keyring_pipe_error)?,
            );
        }
        Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
        Err(_) => return Err(keyring_pipe_error()),
    }
    Ok(())
}

fn keyring_pipe_error() -> CoreError {
    keyring_error("OS keyring command pipe failed")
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
                "{}; this offline probe does not access the OS keyring",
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
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    #[cfg(not(unix))]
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
            guard.insert(account.to_owned(), cookies.clone());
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

    fn read_http_request_headers(
        reader: &mut BufReader<std::net::TcpStream>,
    ) -> (Vec<String>, usize) {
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
            headers.push(line.trim().to_owned());
        }
        (headers, content_len)
    }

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
                let (headers, content_len) = read_http_request_headers(&mut reader);
                let mut req_body = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut req_body).unwrap();
                }
                let req_body_str = String::from_utf8_lossy(&req_body).into_owned();
                captured_clone
                    .lock()
                    .unwrap()
                    .push((req_line, headers, req_body_str));
                if let Err(_err) = stream.write_all(&body).and_then(|()| stream.flush()) {}
            }
        });
        (format!("http://{addr}"), captured, handle)
    }

    #[test]
    fn idmsa_client_pins_authority_and_rejects_unsafe_base_paths() {
        for (url, loopback, allowed) in [
            (DEFAULT_IDMSA_BASE_URL, false, true),
            ("https://idmsa.apple.com:443/appleauth/auth", false, true),
            ("http://localhost:8080/auth", true, true),
            ("http://localhost:8080/auth", false, false),
            ("https://idmsa.apple.com:8443/auth", true, false),
            ("https://idmsa.apple.com@remote.test/auth", true, false),
            ("https://idmsa.apple.com.remote.test/auth", true, false),
            ("https://idmsa.apple.com/auth?account=remote", true, false),
            ("https://idmsa.apple.com/auth#fragment", true, false),
            ("http://127.0.0.1:80@remote.test/auth", true, false),
        ] {
            let config = IdmsaConfig {
                base_url: url.into(),
                allow_loopback_http: loopback,
                ..IdmsaConfig::default()
            };
            assert_eq!(IdmsaClient::new(config).is_ok(), allowed, "{url}");
        }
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
    fn keyring_probe_requires_real_socket_and_reports_offline_mode() {
        let dir = tempfile::TempDir::new().unwrap();
        let fake_file = dir.path().join("bus");
        fs::write(&fake_file, b"").unwrap();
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
        let offline = SystemKeyringProbe::new(sock_env).availability();
        assert!(!offline.available);
        assert!(offline.reason.contains("offline probe"));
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

#[cfg(test)]
#[cfg(unix)]
mod os_keyring_tests {
    use super::*;
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    use tempfile::TempDir;

    fn mock_keyring(os: &str, binary: &str, script: &str) -> (TempDir, UnixListener, OsKeyring) {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("bus");
        let listener = UnixListener::bind(&socket).unwrap();
        let executable = dir.path().join(binary);
        fs::write(
            &executable,
            format!(
                "#!/bin/sh\ncd -- '{}'\nprintf '%s\\n' \"$@\" >> argv\n{script}\n",
                dir.path().display()
            ),
        )
        .unwrap();
        fs::set_permissions(executable, fs::Permissions::from_mode(0o700)).unwrap();
        let backend = OsKeyring::new(
            KeyringProbeEnv {
                os: os.into(),
                dbus_session_bus_address: None,
                xdg_runtime_dir: Some(dir.path().into()),
            },
            Some(dir.path().as_os_str().into()),
        );
        (dir, listener, backend)
    }

    fn assert_round_trip(dir: &TempDir, backend: &OsKeyring) {
        let account = "developer@example.test";
        let mut cookies = AppleSessionCookies::default();
        cookies.merge_from_set_cookie_headers(["myacinfo=mock-private-cookie"]);
        assert!(backend.availability().available);
        assert_eq!(backend.load_session(account).unwrap(), None);
        assert!(
            backend
                .store_session(account, &AppleSessionCookies::default())
                .is_err()
        );
        assert!(backend.store_session("bad\naccount", &cookies).is_err());
        backend.store_session(account, &cookies).unwrap();
        assert_eq!(backend.load_session(account).unwrap(), Some(cookies));
        backend.clear_session(account).unwrap();
        assert_eq!(backend.load_session(account).unwrap(), None);
        let argv = fs::read_to_string(dir.path().join("argv")).unwrap();
        assert!(!argv.contains("mock-private-cookie"));
        assert!(!argv.contains("6d6f636b2d707269766174652d636f6f6b6965"));
    }

    #[test]
    fn secret_tool_pins_local_bus_and_distinguishes_errors_from_missing_sessions() {
        let (dir, _listener, mut backend) = mock_keyring(
            "linux",
            "secret-tool",
            r#"
printf '%s' "$DBUS_SESSION_BUS_ADDRESS" > address
case "$1:$5" in
  lookup:__xtoolbox_probe__)
    if test -f offline; then echo 'backend-private-detail' >&2; fi
    exit 1 ;;
  lookup:noisy)
    /bin/dd if=/dev/zero bs=4096 count=2 >&2 2>/dev/null
    exit 1 ;;
  lookup:present) echo 'backend-private-detail' >&2; exit 1 ;;
  lookup:*) exit 1 ;;
  clear:missing) exit 0 ;;
  clear:*) exit 1 ;;
esac"#,
        );
        let local = format!("unix:path={}", dir.path().join("bus").display());
        backend.env.dbus_session_bus_address =
            Some(format!("tcp:host=remote.test;{local};unix:path=/missing"));
        assert!(backend.availability().available);
        assert_eq!(
            fs::read_to_string(dir.path().join("address")).unwrap(),
            local
        );
        assert_eq!(backend.load_session("missing").unwrap(), None);
        for account in ["present", "noisy", "bad\"account", "bad\\account"] {
            let err = backend.load_session(account).unwrap_err();
            assert!(!err.to_string().contains("backend-private-detail"));
        }
        backend.clear_session("missing").unwrap();
        assert!(backend.clear_session("present").is_err());

        fs::write(dir.path().join("offline"), "").unwrap();
        let offline = backend.availability();
        assert!(!offline.available);
        assert!(!offline.reason.contains("backend-private-detail"));
    }

    #[test]
    fn quoted_cookie_values_are_unwrapped_before_use() {
        let mut cookies = AppleSessionCookies::default();
        cookies.merge_from_set_cookie_headers([
            "myacinfo=\"value=abc\"; Secure",
            "itctx=\"deleted\"",
            "ADCDownloadAuth=\"\"",
        ]);
        assert_eq!(
            cookies.to_cookie_header().unwrap().expose(),
            "myacinfo=value=abc"
        );
    }

    #[test]
    fn secret_tool_round_trip_and_refuses_missing_service() {
        let (dir, _listener, backend) = mock_keyring(
            "linux",
            "secret-tool",
            r#"
case "$1" in
  store) test "$2" = '--label=xtoolbox Apple Account' || exit 2
         /bin/cat > session ;;
  lookup) test -f session && /bin/cat session ;;
  clear) /bin/rm session ;;
esac"#,
        );
        assert_round_trip(&dir, &backend);
        fs::remove_file(dir.path().join("secret-tool")).unwrap();
        assert!(backend.availability().reason.contains("libsecret-tools"));
        fs::remove_file(dir.path().join("bus")).unwrap();
        assert!(backend.availability().reason.contains("headless"));
        assert!(backend.load_session("developer@example.test").is_err());
    }

    #[test]
    fn security_round_trip_uses_interactive_stdin() {
        let (dir, _listener, backend) = mock_keyring(
            "macos",
            "security",
            r#"
case "$1" in
  show-keychain-info) exit 0 ;;
  -i) read -r line && printf '%s\n' "${line##* }" > session ;;
  find-generic-password) test -f session || exit 44
                        /bin/cat session ;;
  delete-generic-password) /bin/rm session ;;
esac"#,
        );
        assert_round_trip(&dir, &backend);
    }

    #[test]
    fn security_locked_keychain_reports_locked_and_refuses_persistence() {
        let (dir, _listener, backend) = mock_keyring(
            "macos",
            "security",
            r#"
case "$1" in
  show-keychain-info)
    if test -f locked; then
      echo 'keychain-private-detail' >&2
      exit 36
    fi
    exit 0 ;;
  -i|find-generic-password|delete-generic-password)
    echo 'keychain-private-detail' >&2
    exit 36 ;;
esac"#,
        );
        let unlocked = backend.availability();
        assert!(unlocked.available);
        assert_eq!(unlocked.backend, "macos-keychain");

        fs::write(dir.path().join("locked"), "").unwrap();
        let locked = backend.availability();
        assert!(!locked.available);
        assert_eq!(locked.backend, "macos-keychain-locked");
        assert!(locked.reason.contains("security unlock-keychain"));
        assert!(locked.reason.contains("--ephemeral"));
        assert!(!locked.reason.contains("keychain-private-detail"));

        let mut cookies = AppleSessionCookies::default();
        cookies.merge_from_set_cookie_headers(["myacinfo=mock-private-cookie"]);
        let store_err = backend
            .store_session("developer@example.test", &cookies)
            .unwrap_err();
        assert!(matches!(store_err, CoreError::KeyringUnavailable { .. }));
        assert!(!store_err.to_string().contains("keychain-private-detail"));

        let load_err = backend.load_session("developer@example.test").unwrap_err();
        assert!(matches!(load_err, CoreError::KeyringUnavailable { .. }));
        assert!(!load_err.to_string().contains("keychain-private-detail"));
    }

    #[test]
    fn iris_auth_presence_distinguishes_myacinfo_from_partial_cookies() {
        let empty = AppleSessionCookies::default();
        assert!(!empty.has_iris_auth());

        let adc_only = AppleSessionCookies {
            adc_download_auth: Some(SecretString::new("adc-tok")),
            ..AppleSessionCookies::default()
        };
        assert!(adc_only.has_download_auth());
        assert!(!adc_only.has_iris_auth());

        let itctx_only = AppleSessionCookies {
            itctx: Some(SecretString::new("itctx-tok")),
            ..AppleSessionCookies::default()
        };
        assert!(!itctx_only.has_iris_auth());

        let with_myacinfo = AppleSessionCookies {
            myacinfo: Some(SecretString::new("myac-tok")),
            ..AppleSessionCookies::default()
        };
        assert!(with_myacinfo.has_iris_auth());
    }

    #[test]
    fn corrupt_keyring_payloads_fail_without_leaking_secret_bytes() {
        let secret_marker = "secret_corrupt_cookie_marker_98765";
        let (_dir, _listener, backend) = mock_keyring(
            "linux",
            "secret-tool",
            &format!(
                r#"
case "$1:$5" in
  lookup:__xtoolbox_probe__) exit 1 ;;
  lookup:bad-json) printf '{{"myacinfo":"%s"' '{secret_marker}' ;;
  lookup:empty-body) ;;
  lookup:empty-json) printf '{{}}' ;;
  lookup:bad-cookie) printf '{{"myacinfo":"%s;injected=1"}}' '{secret_marker}' ;;
  *) exit 1 ;;
esac"#
            ),
        );
        for account in ["bad-json", "empty-body", "empty-json", "bad-cookie"] {
            let err = backend.load_session(account).unwrap_err();
            assert!(matches!(err, CoreError::KeyringUnavailable { .. }));
            assert!(!err.to_string().contains(secret_marker), "{account}: {err}");
        }

        let (_mac_dir, _mac_listener, mac_backend) = mock_keyring(
            "macos",
            "security",
            &format!(
                r#"
case "$1" in
  show-keychain-info) exit 0 ;;
  find-generic-password) printf 'not-valid-hex-%s\n' '{secret_marker}' ;;
esac"#
            ),
        );
        let mac_err = mac_backend
            .load_session("developer@example.test")
            .unwrap_err();
        assert!(matches!(mac_err, CoreError::KeyringUnavailable { .. }));
        assert!(!mac_err.to_string().contains(secret_marker));
    }

    #[test]
    fn clear_all_sessions_sweeps_linux_and_macos_service_entries() {
        let (dir, _listener, backend) = mock_keyring(
            "linux",
            "secret-tool",
            r#"
case "$1" in
  lookup) exit 1 ;;
  clear)
    test "$2" = "service" && test "$3" = "xtoolbox-apple-account" && test "$#" -eq 3 || exit 2
    : > cleared_all
    exit 0 ;;
esac"#,
        );
        assert!(backend.clear_all_sessions().unwrap());
        assert!(dir.path().join("cleared_all").is_file());

        let (mac_dir, _mac_listener, mac_backend) = mock_keyring(
            "macos",
            "security",
            r#"
case "$1" in
  show-keychain-info) exit 0 ;;
  delete-generic-password)
    if test -f item2; then /bin/rm item2; exit 0; fi
    if test -f item1; then /bin/rm item1; exit 0; fi
    exit 44 ;;
esac"#,
        );
        fs::write(mac_dir.path().join("item1"), "").unwrap();
        fs::write(mac_dir.path().join("item2"), "").unwrap();
        assert!(mac_backend.clear_all_sessions().unwrap());
        assert!(!mac_dir.path().join("item1").exists());
        assert!(!mac_dir.path().join("item2").exists());
        assert!(!mac_backend.clear_all_sessions().unwrap());
    }

    #[derive(Debug)]
    struct ProbeCancelKeyring {
        cancel: std::sync::Arc<AtomicBool>,
        cancel_on_probe: bool,
        availability_calls: std::sync::atomic::AtomicUsize,
        store_calls: std::sync::atomic::AtomicUsize,
    }

    impl KeyringBackend for ProbeCancelKeyring {
        fn availability(&self) -> KeyringAvailability {
            self.availability_calls.fetch_add(1, Ordering::SeqCst);
            if self.cancel_on_probe {
                self.cancel.store(true, Ordering::Release);
            }
            KeyringAvailability {
                available: true,
                backend: "mock",
                reason: String::from("mock keyring available"),
            }
        }

        fn store_session(
            &self,
            _account: &str,
            _cookies: &AppleSessionCookies,
        ) -> Result<(), CoreError> {
            self.store_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn store_session_cancellable(
            &self,
            _account: &str,
            _cookies: &AppleSessionCookies,
            _cancel: Option<&AtomicBool>,
        ) -> Result<bool, CoreError> {
            self.store_calls.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }

        fn load_session(&self, _account: &str) -> Result<Option<AppleSessionCookies>, CoreError> {
            Ok(None)
        }

        fn clear_session(&self, _account: &str) -> Result<(), CoreError> {
            Ok(())
        }
    }

    #[test]
    fn persist_session_cancellable_stops_before_and_after_availability_probe() {
        use std::sync::{Arc, atomic::AtomicUsize};

        let mut cookies = AppleSessionCookies::default();
        cookies.merge_from_set_cookie_headers(["myacinfo=tok"]);

        let pre_cancel = Arc::new(AtomicBool::new(true));
        let pre_backend = ProbeCancelKeyring {
            cancel: Arc::clone(&pre_cancel),
            cancel_on_probe: false,
            availability_calls: AtomicUsize::new(0),
            store_calls: AtomicUsize::new(0),
        };
        assert!(
            !persist_session_if_supported_cancellable(
                &pre_backend,
                "dev@example.test",
                &cookies,
                Some(&pre_cancel)
            )
            .unwrap()
        );
        assert_eq!(pre_backend.availability_calls.load(Ordering::SeqCst), 0);
        assert_eq!(pre_backend.store_calls.load(Ordering::SeqCst), 0);

        let probe_cancel = Arc::new(AtomicBool::new(false));
        let probe_backend = ProbeCancelKeyring {
            cancel: Arc::clone(&probe_cancel),
            cancel_on_probe: true,
            availability_calls: AtomicUsize::new(0),
            store_calls: AtomicUsize::new(0),
        };
        assert!(
            !persist_session_if_supported_cancellable(
                &probe_backend,
                "dev@example.test",
                &cookies,
                Some(&probe_cancel)
            )
            .unwrap()
        );
        assert_eq!(probe_backend.availability_calls.load(Ordering::SeqCst), 1);
        assert_eq!(probe_backend.store_calls.load(Ordering::SeqCst), 0);
    }
}
