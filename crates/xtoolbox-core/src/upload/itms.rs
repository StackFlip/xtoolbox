//! Pure-Rust Apple `iTMSTransporter` JSON-RPC authentication client (`MZLabelService`)
//! and shared gzip-resilient HTTP JSON response decoder.
//!
//! Implements the two-step App-Specific Password session handshake against Apple's
//! `MZITunesProducerService` (`authenticateForSession`) and `MZITunesSoftwareService`
//! (`generateAppleConnectToken`) endpoints, resolving `ProviderPublicIds` shortname
//! to provider UUID mappings and producing a short-lived `DSToken` cookie for the
//! provider-prefixed App Store Connect `/iris/provider/<uuid>/v1` API.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::time::Duration;

use flate2::read::GzDecoder;
use serde::Serialize;
use zeroize::Zeroizing;

use super::auth::SecretString;
use crate::{PRODUCT_NAME, TOOLBOX_VERSION};

/// Default Apple `MZITunesProducerService` JSON-RPC endpoint (`authenticateForSession`).
pub const DEFAULT_ITMS_PRODUCER_URL: &str = "https://contentdelivery.itunes.apple.com/WebObjects/MZLabelService.woa/json/MZITunesProducerService";

/// Default Apple `MZITunesSoftwareService` JSON-RPC endpoint (`generateAppleConnectToken`).
pub const DEFAULT_ITMS_SOFTWARE_URL: &str = "https://contentdelivery.itunes.apple.com/WebObjects/MZLabelService.woa/json/MZITunesSoftwareService";

/// Client application identifier reported to `MZLabelService`.
pub const ITMS_APPLICATION: &str = "iTMSTransporter";

/// Base transporter protocol version reported to `MZLabelService`.
pub const ITMS_BASE_VERSION: &str = "4.3.0.4";

/// Transporter client version reported to `MZLabelService`.
pub const ITMS_VERSION: &str = "4.3.0.4";

/// Transporter mode reported to `authenticateForSession`.
pub const ITMS_MODE: &str = "upload";

/// Default cookie name used when `DSTokenCookieName` is omitted by Apple.
pub const DEFAULT_DS_TOKEN_COOKIE_NAME: &str = "myacinfo";

/// Maximum HTTP JSON-RPC response payload accepted from `MZLabelService` (4 MiB).
pub const ITMS_RESPONSE_BYTES_MAX: u64 = 4_194_304;

/// Default connect timeout in seconds for `MZLabelService` JSON-RPC calls.
pub const DEFAULT_ITMS_CONNECT_TIMEOUT_SECS: u64 = 15;

/// Default receive timeout in seconds for `MZLabelService` JSON-RPC calls.
pub const DEFAULT_ITMS_RECV_TIMEOUT_SECS: u64 = 60;

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// Configuration for [`ItmsClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItmsConfig {
    /// `MZITunesProducerService` endpoint URL (`https://` or loopback `http://` in tests).
    pub producer_url: String,
    /// `MZITunesSoftwareService` endpoint URL (`https://` or loopback `http://` in tests).
    pub software_url: String,
    /// Permits plain `http://` ONLY for loopback authorities (`127.0.0.1`, `localhost`, `[::1]`).
    pub allow_loopback_http: bool,
    /// TCP/TLS connect timeout in seconds.
    pub connect_timeout_secs: u64,
    /// Response receive timeout in seconds.
    pub recv_timeout_secs: u64,
}

impl Default for ItmsConfig {
    fn default() -> Self {
        Self {
            producer_url: String::from(DEFAULT_ITMS_PRODUCER_URL),
            software_url: String::from(DEFAULT_ITMS_SOFTWARE_URL),
            allow_loopback_http: false,
            connect_timeout_secs: DEFAULT_ITMS_CONNECT_TIMEOUT_SECS,
            recv_timeout_secs: DEFAULT_ITMS_RECV_TIMEOUT_SECS,
        }
    }
}

/// Authenticated `iTMSTransporter` session returned by `authenticateForSession`.
///
/// Secret fields (`session_id`, `shared_secret`) are wrapped in [`SecretString`]
/// and redacted as `"[REDACTED]"` in [`fmt::Debug`].
#[derive(Clone)]
pub struct ItmsSession {
    /// `SessionId` secret token returned by `authenticateForSession`.
    pub session_id: SecretString,
    /// `SharedSecret` secret token returned by `authenticateForSession`.
    pub shared_secret: SecretString,
    /// Non-secret session expiration timestamp or string, when provided by Apple.
    pub session_expiration: Option<String>,
    /// Non-secret mapping from App Store Connect provider shortname to provider UUID.
    pub provider_public_ids: BTreeMap<String, String>,
}

impl fmt::Debug for ItmsSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItmsSession")
            .field("session_id", &self.session_id)
            .field("shared_secret", &self.shared_secret)
            .field("session_expiration", &self.session_expiration)
            .field("provider_public_ids", &self.provider_public_ids)
            .finish()
    }
}

/// Resolved App Store Connect provider pair (`ItcProviderName` shortname and UUID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedProvider {
    /// Provider shortname passed as `ItcProviderName`.
    pub shortname: String,
    /// Provider public UUID used in `/iris/provider/<uuid>/v1`.
    pub public_id: String,
}

/// Ephemeral `DSToken` cookie returned by `generateAppleConnectToken`.
///
/// Secret `ds_token` is zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct AppleConnectToken {
    /// `DSToken` cookie value wrapped in [`SecretString`].
    pub ds_token: SecretString,
    /// Cookie name from `DSTokenCookieName` (defaults to `"myacinfo"`).
    pub cookie_name: String,
    /// Resolved provider shortname and UUID used to mint this token.
    pub provider: SelectedProvider,
}

impl fmt::Debug for AppleConnectToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleConnectToken")
            .field("ds_token", &self.ds_token)
            .field("cookie_name", &self.cookie_name)
            .field("provider", &self.provider)
            .finish()
    }
}

/// Errors produced by `MZLabelService` authentication and provider resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItmsError {
    /// Client configuration or timeout value was invalid.
    InvalidConfig {
        /// Safe error explanation.
        message: String,
    },
    /// Attempted to target a non-HTTPS or non-loopback endpoint URL.
    InsecureUrl {
        /// Safe error explanation.
        message: String,
    },
    /// Invalid Apple ID, App-Specific Password, or `--provider` argument.
    InvalidInput {
        /// Input field name.
        field: &'static str,
        /// Safe validation reason.
        reason: &'static str,
    },
    /// Underlying HTTP transport or TLS error.
    HttpTransport {
        /// RPC method name.
        operation: &'static str,
        /// Redacted transport diagnostic.
        message: String,
    },
    /// Non-2xx HTTP status returned by `MZLabelService`.
    HttpStatus {
        /// RPC method name.
        operation: &'static str,
        /// HTTP status code.
        status: u16,
        /// Redacted error detail.
        detail: String,
    },
    /// JSON-RPC fault or Apple `Errors` payload returned by `MZLabelService`.
    AuthRejected {
        /// RPC method name.
        operation: &'static str,
        /// Redacted server reason.
        detail: String,
    },
    /// Malformed, oversized, or gzip-corrupt response payload.
    InvalidResponse {
        /// RPC method name.
        operation: &'static str,
        /// Safe diagnostic message.
        message: String,
    },
    /// Apple session returned zero providers in `ProviderPublicIds`.
    NoProviders,
    /// Multiple providers exist and `--provider` was omitted.
    AmbiguousProvider {
        /// Available non-secret provider shortnames.
        available: Vec<String>,
    },
    /// Requested `--provider` did not match any entry in `ProviderPublicIds`.
    ProviderNotFound {
        /// Requested provider shortname or UUID.
        requested: String,
        /// Available non-secret provider shortnames.
        available: Vec<String>,
    },
}

impl fmt::Display for ItmsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { message } | Self::InsecureUrl { message } => {
                write!(f, "{message}")
            }
            Self::InvalidInput { field, reason } => write!(f, "invalid {field}: {reason}"),
            Self::HttpTransport { operation, message } => {
                write!(f, "{operation} transport error: {message}")
            }
            Self::HttpStatus {
                operation,
                status,
                detail,
            } => write!(f, "{operation} failed with HTTP {status}: {detail}"),
            Self::AuthRejected { operation, detail } => {
                write!(f, "{operation} rejected credentials: {detail}")
            }
            Self::InvalidResponse { operation, message } => {
                write!(f, "unexpected {operation} response: {message}")
            }
            Self::NoProviders => write!(
                f,
                "Apple session returned no providers in ProviderPublicIds; verify App Store Connect team membership"
            ),
            Self::AmbiguousProvider { available } => write!(
                f,
                "multiple App Store Connect providers available ({}); pass --provider <shortname-or-uuid>",
                available.join(", ")
            ),
            Self::ProviderNotFound {
                requested,
                available,
            } => write!(
                f,
                "provider '{requested}' not found in Apple account (available: {})",
                available.join(", ")
            ),
        }
    }
}

impl std::error::Error for ItmsError {}

#[derive(Serialize)]
struct JsonRpcRequest<'a, P> {
    jsonrpc: &'static str,
    id: &'a str,
    method: &'static str,
    params: P,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct AuthenticateForSessionParams<'a> {
    username: &'a str,
    password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    itc_provider_name: Option<&'a str>,
    include_provider_public_id: bool,
    application: &'static str,
    base_version: &'static str,
    version: &'static str,
    #[serde(rename = "iTMSTransporterMode")]
    itms_transporter_mode: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct GenerateAppleConnectTokenParams<'a> {
    username: &'a str,
    itc_provider_name: &'a str,
    session_id: &'a str,
    shared_secret: &'a str,
}

/// Blocking JSON-RPC 2.0 client for Apple's `MZLabelService` endpoints.
#[derive(Debug, Clone)]
pub struct ItmsClient {
    producer_url: String,
    software_url: String,
    agent: ureq::Agent,
}

impl ItmsClient {
    /// Builds an [`ItmsClient`] after validating both endpoint URLs and timeouts.
    ///
    /// # Errors
    ///
    /// Returns [`ItmsError::InvalidConfig`] or [`ItmsError::InsecureUrl`] when either URL
    /// is invalid or uses non-loopback `http://`.
    pub fn new(config: &ItmsConfig) -> Result<Self, ItmsError> {
        if config.connect_timeout_secs == 0 || config.recv_timeout_secs == 0 {
            return Err(ItmsError::InvalidConfig {
                message: String::from("iTMS timeouts must be at least 1 second"),
            });
        }
        let (producer_url, producer_loopback) =
            validate_itms_url(&config.producer_url, config.allow_loopback_http)?;
        let (software_url, software_loopback) =
            validate_itms_url(&config.software_url, config.allow_loopback_http)?;
        let allow_loopback = producer_loopback || software_loopback;

        let agent_cfg = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(config.connect_timeout_secs)))
            .timeout_recv_response(Some(Duration::from_secs(config.recv_timeout_secs)))
            .timeout_recv_body(Some(Duration::from_secs(config.recv_timeout_secs)))
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .https_only(!allow_loopback)
            .user_agent(format!("{PRODUCT_NAME}/{TOOLBOX_VERSION}"))
            .accept("application/json")
            .accept_encoding("gzip")
            .build();

        Ok(Self {
            producer_url,
            software_url,
            agent: ureq::Agent::new_with_config(agent_cfg),
        })
    }

    /// Executes Step A (`authenticateForSession`) against `MZITunesProducerService`.
    ///
    /// # Errors
    ///
    /// Returns [`ItmsError`] on invalid inputs, transport errors, rejected credentials,
    /// or malformed responses without ever leaking `password` or session secrets.
    pub fn authenticate_for_session(
        &self,
        username: &str,
        password: &SecretString,
        provider_hint: Option<&str>,
    ) -> Result<ItmsSession, ItmsError> {
        let clean_user = validate_non_empty_ascii_arg(username, "apple_id")?;
        let clean_pass = validate_secret_arg(password, "app_password")?;
        let clean_hint = match provider_hint {
            Some(raw) => Some(validate_provider_arg(raw)?),
            None => None,
        };
        // Only send `ItcProviderName` when the hint is a shortname, not a UUID.
        let itc_provider_name = clean_hint.as_deref().filter(|hint| !is_uuid_like(hint));

        let rpc = JsonRpcRequest {
            jsonrpc: "2.0",
            id: "1",
            method: "authenticateForSession",
            params: AuthenticateForSessionParams {
                username: &clean_user,
                password: clean_pass.expose(),
                itc_provider_name,
                include_provider_public_id: true,
                application: ITMS_APPLICATION,
                base_version: ITMS_BASE_VERSION,
                version: ITMS_VERSION,
                itms_transporter_mode: ITMS_MODE,
            },
        };
        let secrets = [clean_pass.expose()];
        let result =
            self.post_json_rpc(&self.producer_url, &rpc, "authenticateForSession", &secrets)?;
        parse_itms_session(&result, &secrets)
    }

    /// Executes Step B (`generateAppleConnectToken`) against `MZITunesSoftwareService`.
    ///
    /// # Errors
    ///
    /// Returns [`ItmsError`] on transport errors, rejected sessions, or malformed tokens
    /// without leaking `SessionId`, `SharedSecret`, or `DSToken`.
    pub fn generate_apple_connect_token(
        &self,
        username: &str,
        provider: &SelectedProvider,
        session: &ItmsSession,
    ) -> Result<AppleConnectToken, ItmsError> {
        let clean_user = validate_non_empty_ascii_arg(username, "apple_id")?;
        let clean_shortname = validate_provider_arg(&provider.shortname)?;
        let rpc = JsonRpcRequest {
            jsonrpc: "2.0",
            id: "2",
            method: "generateAppleConnectToken",
            params: GenerateAppleConnectTokenParams {
                username: &clean_user,
                itc_provider_name: &clean_shortname,
                session_id: session.session_id.expose(),
                shared_secret: session.shared_secret.expose(),
            },
        };
        let secrets = [session.session_id.expose(), session.shared_secret.expose()];
        let result = self.post_json_rpc(
            &self.software_url,
            &rpc,
            "generateAppleConnectToken",
            &secrets,
        )?;
        parse_apple_connect_token(&result, provider, &secrets)
    }

    /// Runs the full Step A -> provider selection -> Step B handshake to obtain a
    /// provider-scoped `DSToken` cookie.
    ///
    /// # Errors
    ///
    /// Returns [`ItmsError`] if authentication fails or provider disambiguation is required.
    pub fn authenticate_provider_session(
        &self,
        username: &str,
        password: &SecretString,
        provider_hint: Option<&str>,
    ) -> Result<(ItmsSession, AppleConnectToken), ItmsError> {
        let session = self.authenticate_for_session(username, password, provider_hint)?;
        let provider = select_provider(&session.provider_public_ids, provider_hint)?;
        let token = self.generate_apple_connect_token(username, &provider, &session)?;
        Ok((session, token))
    }

    fn post_json_rpc<P: Serialize>(
        &self,
        url: &str,
        request: &JsonRpcRequest<'_, P>,
        operation: &'static str,
        secrets: &[&str],
    ) -> Result<serde_json::Value, ItmsError> {
        let payload = Zeroizing::new(serde_json::to_vec(request).map_err(|err| {
            ItmsError::InvalidConfig {
                message: format!("failed to encode {operation} JSON-RPC request: {err}"),
            }
        })?);
        let response = self
            .agent
            .post(url)
            .header("Content-Type", "application/json")
            .send(payload.as_slice())
            .map_err(|err| ItmsError::HttpTransport {
                operation,
                message: classify_itms_transport_error(&err).to_owned(),
            })?;
        drop(payload);

        let status = response.status().as_u16();
        let body = read_and_decode_http_body(response, ITMS_RESPONSE_BYTES_MAX).map_err(|msg| {
            ItmsError::InvalidResponse {
                operation,
                message: msg,
            }
        })?;

        if !(200..300).contains(&status) {
            return Err(ItmsError::HttpStatus {
                operation,
                status,
                detail: summarize_rpc_http_error(&body, secrets),
            });
        }
        parse_json_rpc_result(&body, operation, secrets)
    }
}

/// Resolves a provider shortname or UUID against `ProviderPublicIds`.
///
/// Auto-selects the sole entry when `requested` is `None` and `providers.len() == 1`.
///
/// # Errors
///
/// Returns [`ItmsError::NoProviders`], [`ItmsError::AmbiguousProvider`],
/// [`ItmsError::ProviderNotFound`], or [`ItmsError::InvalidInput`].
pub fn select_provider(
    providers: &BTreeMap<String, String>,
    requested: Option<&str>,
) -> Result<SelectedProvider, ItmsError> {
    if providers.is_empty() {
        return Err(ItmsError::NoProviders);
    }
    let Some(raw) = requested else {
        if providers.len() == 1
            && let Some((shortname, public_id)) = providers.iter().next()
        {
            return Ok(SelectedProvider {
                shortname: shortname.clone(),
                public_id: public_id.clone(),
            });
        }
        return Err(ItmsError::AmbiguousProvider {
            available: providers.keys().cloned().collect(),
        });
    };

    let clean = validate_provider_arg(raw)?;
    if let Some(public_id) = providers.get(&clean) {
        return Ok(SelectedProvider {
            shortname: clean,
            public_id: public_id.clone(),
        });
    }
    let ci_key_matches: Vec<(&String, &String)> = providers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(&clean))
        .collect();
    if ci_key_matches.len() == 1
        && let Some((shortname, public_id)) = ci_key_matches.first()
    {
        return Ok(SelectedProvider {
            shortname: (*shortname).clone(),
            public_id: (*public_id).clone(),
        });
    }
    let uuid_matches: Vec<(&String, &String)> = providers
        .iter()
        .filter(|(_, uuid)| uuid.eq_ignore_ascii_case(&clean))
        .collect();
    if uuid_matches.len() == 1
        && let Some((shortname, public_id)) = uuid_matches.first()
    {
        return Ok(SelectedProvider {
            shortname: (*shortname).clone(),
            public_id: (*public_id).clone(),
        });
    }
    Err(ItmsError::ProviderNotFound {
        requested: clean,
        available: providers.keys().cloned().collect(),
    })
}

/// Returns `true` when `raw` matches standard hyphenated 36-character UUID syntax.
#[must_use]
pub fn is_uuid_like(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, byte) in bytes.iter().enumerate() {
        let is_dash = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash {
            if *byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Reads an HTTP response body up to `max_bytes` and transparently decompresses gzip
/// payloads when `Content-Encoding` indicates gzip or the payload starts with `0x1f 0x8b`.
pub(crate) fn read_and_decode_http_body(
    response: ureq::http::Response<ureq::Body>,
    max_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let has_gzip_header = response
        .headers()
        .get_all("content-encoding")
        .iter()
        .filter_map(|val| val.to_str().ok())
        .any(header_mentions_gzip);
    let raw = read_bounded_bytes(response.into_body().into_reader(), max_bytes)?;
    decode_gzip_if_needed(has_gzip_header, &raw, max_bytes)
}

/// Decompresses `raw` via [`GzDecoder`] whenever `has_gzip_header` is true or
/// `raw` begins with the `0x1f 0x8b` gzip magic bytes, enforcing `max_bytes`.
pub(crate) fn decode_gzip_if_needed(
    has_gzip_header: bool,
    raw: &[u8],
    max_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if raw.is_empty() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let has_magic = raw.get(..2) == Some(GZIP_MAGIC.as_slice());
    if !has_magic && !has_gzip_header {
        return Ok(Zeroizing::new(raw.to_vec()));
    }
    let decoder = GzDecoder::new(raw);
    let mut out = Zeroizing::new(Vec::new());
    decoder
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| String::from("failed to gunzip HTTP response body"))?;
    let actual = u64::try_from(out.len()).unwrap_or(u64::MAX);
    if actual > max_bytes {
        return Err(format!(
            "decompressed response exceeds {max_bytes}-byte cap"
        ));
    }
    Ok(out)
}

/// Reads at most `max_bytes` bytes from `reader`, failing if the stream exceeds the cap.
pub(crate) fn read_bounded_bytes<R: Read>(
    reader: R,
    max_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::new());
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| String::from("failed to read API response body"))?;
    let actual = u64::try_from(out.len()).unwrap_or(u64::MAX);
    if actual > max_bytes {
        return Err(format!("response exceeds {max_bytes}-byte cap"));
    }
    Ok(out)
}

fn header_mentions_gzip(value: &str) -> bool {
    value.split(',').any(|token| {
        let trimmed = token.trim();
        trimmed.eq_ignore_ascii_case("gzip") || trimmed.eq_ignore_ascii_case("x-gzip")
    })
}

fn parse_json_rpc_result(
    bytes: &[u8],
    operation: &'static str,
    secrets: &[&str],
) -> Result<serde_json::Value, ItmsError> {
    if bytes.is_empty() {
        return Err(ItmsError::InvalidResponse {
            operation,
            message: String::from("empty JSON-RPC response body"),
        });
    }
    let val: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|err| ItmsError::InvalidResponse {
            operation,
            message: format!("invalid JSON-RPC body: {err}"),
        })?;
    if let Some(rpc_err) = val.get("error").filter(|v| !v.is_null()) {
        return Err(ItmsError::AuthRejected {
            operation,
            detail: format_json_rpc_fault(rpc_err, secrets),
        });
    }
    let result = val
        .get("result")
        .filter(|v| v.is_object())
        .cloned()
        .ok_or_else(|| ItmsError::InvalidResponse {
            operation,
            message: String::from("missing JSON-RPC 'result' object"),
        })?;
    check_apple_result_errors(&result, operation, secrets)?;
    Ok(result)
}

fn check_apple_result_errors(
    result: &serde_json::Value,
    operation: &'static str,
    secrets: &[&str],
) -> Result<(), ItmsError> {
    let success_false = result
        .get("Success")
        .or_else(|| result.get("success"))
        .and_then(serde_json::Value::as_bool)
        == Some(false);
    let errors_val = result.get("Errors").or_else(|| result.get("errors"));
    let has_errors = errors_val
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    let err_msg = result
        .get("ErrorMessage")
        .or_else(|| result.get("errorMessage"))
        .and_then(serde_json::Value::as_str);

    if !success_false && !has_errors && err_msg.is_none() {
        return Ok(());
    }
    let mut parts = Vec::new();
    if let Some(items) = errors_val.and_then(serde_json::Value::as_array) {
        for item in items.iter().take(5) {
            parts.push(format_apple_error_entry(item, secrets));
        }
    }
    if let Some(msg) = err_msg {
        parts.push(sanitize_itms_text(msg, secrets));
    }
    let mut detail = if parts.is_empty() {
        String::from("Apple rejected authentication request")
    } else {
        parts.join("; ")
    };
    if operation == "authenticateForSession" {
        detail.push_str(" (verify Apple ID and App-Specific Password from account.apple.com)");
    }
    Err(ItmsError::AuthRejected { operation, detail })
}

fn format_apple_error_entry(entry: &serde_json::Value, secrets: &[&str]) -> String {
    if let Some(text) = entry.as_str() {
        return sanitize_itms_text(text, secrets);
    }
    let code = entry
        .get("Code")
        .or_else(|| entry.get("code"))
        .and_then(|v| match v {
            serde_json::Value::Number(n) => Some(n.to_string()),
            serde_json::Value::String(s) => Some(sanitize_itms_text(s, secrets)),
            _ => None,
        });
    let msg = entry
        .get("Message")
        .or_else(|| entry.get("message"))
        .or_else(|| entry.get("Description"))
        .or_else(|| entry.get("description"))
        .and_then(serde_json::Value::as_str)
        .map(|s| sanitize_itms_text(s, secrets));
    match (code, msg) {
        (Some(c), Some(m)) if !m.is_empty() => format!("[{c}] {m}"),
        (Some(c), _) => format!("[{c}]"),
        (None, Some(m)) if !m.is_empty() => m,
        _ => String::from("authentication error"),
    }
}

fn format_json_rpc_fault(rpc_err: &serde_json::Value, secrets: &[&str]) -> String {
    let code = rpc_err
        .get("code")
        .and_then(serde_json::Value::as_i64)
        .map(|n| n.to_string());
    let msg = rpc_err
        .get("message")
        .and_then(serde_json::Value::as_str)
        .map(|s| sanitize_itms_text(s, secrets));
    match (code, msg) {
        (Some(c), Some(m)) if !m.is_empty() => format!("JSON-RPC error {c}: {m}"),
        (Some(c), _) => format!("JSON-RPC error {c}"),
        (None, Some(m)) if !m.is_empty() => m,
        _ => String::from("JSON-RPC error"),
    }
}

fn summarize_rpc_http_error(bytes: &[u8], secrets: &[&str]) -> String {
    if bytes.is_empty() {
        return String::from("empty error response");
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes)
        && let Some(rpc_err) = val.get("error").filter(|v| !v.is_null())
    {
        return format_json_rpc_fault(rpc_err, secrets);
    }
    String::from("unexpected HTTP error response")
}

fn parse_itms_session(
    result: &serde_json::Value,
    secrets: &[&str],
) -> Result<ItmsSession, ItmsError> {
    let session_id = extract_secret_field(result, "SessionId", "authenticateForSession", secrets)?;
    let shared_secret =
        extract_secret_field(result, "SharedSecret", "authenticateForSession", secrets)?;
    let session_expiration = match result.get("SessionExpiration") {
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => {
            Some(sanitize_itms_text(s.trim(), secrets))
        }
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        _ => None,
    };
    let mut local_secrets = Vec::with_capacity(secrets.len().saturating_add(2));
    local_secrets.extend_from_slice(secrets);
    local_secrets.push(session_id.expose());
    local_secrets.push(shared_secret.expose());

    let provider_public_ids = parse_provider_public_ids(result, &local_secrets)?;
    Ok(ItmsSession {
        session_id,
        shared_secret,
        session_expiration,
        provider_public_ids,
    })
}

fn parse_provider_public_ids(
    result: &serde_json::Value,
    secrets: &[&str],
) -> Result<BTreeMap<String, String>, ItmsError> {
    let Some(raw_map) = result.get("ProviderPublicIds") else {
        return Ok(BTreeMap::new());
    };
    let map = raw_map
        .as_object()
        .ok_or_else(|| ItmsError::InvalidResponse {
            operation: "authenticateForSession",
            message: String::from("ProviderPublicIds must be a JSON object"),
        })?;
    let mut out = BTreeMap::new();
    for (shortname, val) in map {
        let Some(uuid) = val.as_str() else {
            return Err(ItmsError::InvalidResponse {
                operation: "authenticateForSession",
                message: String::from("ProviderPublicIds entry value must be a string"),
            });
        };
        let clean_name = validate_provider_response_token(shortname, secrets)?;
        let clean_uuid = validate_provider_response_token(uuid, secrets)?;
        out.insert(clean_name, clean_uuid);
    }
    Ok(out)
}

fn parse_apple_connect_token(
    result: &serde_json::Value,
    provider: &SelectedProvider,
    secrets: &[&str],
) -> Result<AppleConnectToken, ItmsError> {
    let ds_token = extract_secret_field(result, "DSToken", "generateAppleConnectToken", secrets)?;
    if ds_token.expose().contains(';')
        || ds_token
            .expose()
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ItmsError::InvalidResponse {
            operation: "generateAppleConnectToken",
            message: String::from("DSToken contains unsafe cookie characters"),
        });
    }
    let cookie_name = match result
        .get("DSTokenCookieName")
        .and_then(serde_json::Value::as_str)
    {
        Some(raw) if !raw.trim().is_empty() => validate_cookie_name(raw.trim(), secrets)?,
        _ => String::from(DEFAULT_DS_TOKEN_COOKIE_NAME),
    };
    Ok(AppleConnectToken {
        ds_token,
        cookie_name,
        provider: provider.clone(),
    })
}

fn extract_secret_field(
    obj: &serde_json::Value,
    field: &'static str,
    operation: &'static str,
    secrets: &[&str],
) -> Result<SecretString, ItmsError> {
    let raw = obj
        .get(field)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| ItmsError::InvalidResponse {
            operation,
            message: format!("missing or empty '{field}' in result"),
        })?;
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ItmsError::InvalidResponse {
            operation,
            message: format!("'{field}' contains whitespace or control characters"),
        });
    }
    if secrets
        .iter()
        .any(|secret| !secret.is_empty() && raw == *secret)
    {
        return Err(ItmsError::InvalidResponse {
            operation,
            message: format!("'{field}' echoed input secret unexpectedly"),
        });
    }
    Ok(SecretString::new(raw.to_owned()))
}

fn validate_cookie_name(name: &str, secrets: &[&str]) -> Result<String, ItmsError> {
    let valid = !name.is_empty()
        && name.is_ascii()
        && !name.contains(['=', ';'])
        && !name
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        && !secrets.iter().any(|s| !s.is_empty() && name.contains(s));
    if !valid {
        return Err(ItmsError::InvalidResponse {
            operation: "generateAppleConnectToken",
            message: String::from("invalid DSTokenCookieName"),
        });
    }
    Ok(name.to_owned())
}

fn validate_provider_response_token(raw: &str, secrets: &[&str]) -> Result<String, ItmsError> {
    let trimmed = raw.trim();
    let valid = !trimmed.is_empty()
        && trimmed.is_ascii()
        && !trimmed.contains(['/', '\\', '?', '#', '@'])
        && !trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        && !secrets.iter().any(|s| !s.is_empty() && trimmed.contains(s));
    if !valid {
        return Err(ItmsError::InvalidResponse {
            operation: "authenticateForSession",
            message: String::from("invalid provider identifier in ProviderPublicIds"),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_non_empty_ascii_arg(raw: &str, field: &'static str) -> Result<String, ItmsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ItmsError::InvalidInput {
            field,
            reason: "value must not be empty",
        });
    }
    if !trimmed.is_ascii()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ItmsError::InvalidInput {
            field,
            reason: "value must be printable ASCII without whitespace",
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_secret_arg(
    secret: &SecretString,
    field: &'static str,
) -> Result<SecretString, ItmsError> {
    let trimmed = secret.expose().trim();
    if trimmed.is_empty() {
        return Err(ItmsError::InvalidInput {
            field,
            reason: "value must not be empty",
        });
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ItmsError::InvalidInput {
            field,
            reason: "value must not contain whitespace or control characters",
        });
    }
    Ok(SecretString::new(trimmed.to_owned()))
}

fn validate_provider_arg(raw: &str) -> Result<String, ItmsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ItmsError::InvalidInput {
            field: "provider",
            reason: "value must not be empty",
        });
    }
    if !trimmed.is_ascii()
        || trimmed.contains(['/', '\\', '?', '#', '@'])
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ItmsError::InvalidInput {
            field: "provider",
            reason: "value contains disallowed path or control characters",
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_itms_url(raw: &str, allow_loopback_http: bool) -> Result<(String, bool), ItmsError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.contains(['?', '#', '@']) {
        return Err(ItmsError::InsecureUrl {
            message: String::from("iTMS URL must not include query, fragment, or userinfo"),
        });
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ItmsError::InsecureUrl {
            message: String::from("iTMS URL contains whitespace or control characters"),
        });
    }
    if trimmed
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        && trimmed.len() > 8
    {
        return Ok((trimmed.to_owned(), false));
    }
    if allow_loopback_http && super::asc::is_loopback_http_url(trimmed) {
        return Ok((trimmed.to_owned(), true));
    }
    Err(ItmsError::InsecureUrl {
        message: String::from("iTMS URL must use https:// (or loopback http:// in tests)"),
    })
}

fn sanitize_itms_text(raw: &str, secrets: &[&str]) -> String {
    let lower = Zeroizing::new(raw.to_ascii_lowercase());
    let markers = [
        "password",
        "sessionid",
        "sharedsecret",
        "dstoken",
        "myacinfo=",
        "itctx=",
        "cookie:",
        "authorization:",
    ];
    if secrets
        .iter()
        .any(|secret| !secret.is_empty() && raw.contains(secret))
        || markers.iter().any(|m| lower.contains(m))
    {
        return String::from("[REDACTED]");
    }
    raw.chars()
        .take(240)
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn classify_itms_transport_error(err: &ureq::Error) -> &'static str {
    match err {
        ureq::Error::Timeout(_) => "request timed out",
        ureq::Error::Io(_) => "I/O error",
        ureq::Error::ConnectionFailed => "connection failed",
        ureq::Error::HostNotFound => "host not found",
        ureq::Error::Protocol(_) => "HTTP protocol error",
        ureq::Error::BadUri(_) => "invalid URI",
        ureq::Error::Tls(_) => "TLS error",
        _ => "HTTP transport error",
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    fn read_http_req(stream: &mut TcpStream) -> (String, BTreeMap<String, String>, Vec<u8>) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        reader.read_line(&mut req_line).unwrap();
        let mut headers = BTreeMap::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let lower = k.trim().to_ascii_lowercase();
                if lower == "content-length" {
                    content_len = v.trim().parse().unwrap_or(0);
                }
                headers.insert(lower, v.trim().to_owned());
            }
        }
        let mut body = vec![0u8; content_len];
        reader.read_exact(&mut body).unwrap();
        (req_line, headers, body)
    }

    fn write_http_resp(
        stream: &mut TcpStream,
        status: u16,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) {
        let mut head = format!(
            "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.flush().unwrap();
    }

    #[test]
    fn decodes_gzip_with_or_without_header_and_rejects_oversized_bomb() {
        let payload = br#"{"jsonrpc":"2.0","result":{"ok":true}}"#;
        let gz = gzip_bytes(payload);
        assert!(gz.starts_with(&GZIP_MAGIC));

        let decoded_no_hdr = decode_gzip_if_needed(false, &gz, 4096).unwrap();
        assert_eq!(decoded_no_hdr.as_slice(), payload);

        let decoded_hdr = decode_gzip_if_needed(true, &gz, 4096).unwrap();
        assert_eq!(decoded_hdr.as_slice(), payload);

        let plain = decode_gzip_if_needed(false, payload, 4096).unwrap();
        assert_eq!(plain.as_slice(), payload);

        let empty = decode_gzip_if_needed(true, &[], 4096).unwrap();
        assert!(empty.is_empty());

        let bomb_err = decode_gzip_if_needed(false, &gz, 8).unwrap_err();
        assert!(bomb_err.contains("exceeds 8-byte cap"));

        let corrupt_err = decode_gzip_if_needed(true, b"\x1f\x8bbad", 4096).unwrap_err();
        assert!(corrupt_err.contains("gunzip"));
    }

    type CapturedRpcRequests = Arc<Mutex<Vec<(String, serde_json::Value)>>>;

    fn spawn_two_step_mock_server() -> (
        std::net::SocketAddr,
        CapturedRpcRequests,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<(String, serde_json::Value)>::new()));
        let captured_bg = Arc::clone(&captured);

        let handle = thread::spawn(move || {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let (req_line, _hdrs, body) = read_http_req(&mut stream);
                let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                captured_bg.lock().unwrap().push((req_line, json));
                if idx == 0 {
                    let resp = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": "1",
                        "result": {
                            "SessionId": "sess-secret-1",
                            "SharedSecret": "shared-secret-2",
                            "SessionExpiration": "2026-12-31T00:00:00Z",
                            "ProviderPublicIds": {
                                "StackFlip": "11111111-2222-3333-4444-555555555555"
                            }
                        }
                    });
                    // Deliberately omit Content-Encoding while returning raw 0x1f 0x8b gzip bytes.
                    let gz = gzip_bytes(&serde_json::to_vec(&resp).unwrap());
                    write_http_resp(
                        &mut stream,
                        200,
                        &[("Content-Type", "application/json")],
                        &gz,
                    );
                } else {
                    let resp = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": "2",
                        "result": {
                            "DSToken": "ds-token-secret-3",
                            "DSTokenCookieName": "myacinfo"
                        }
                    });
                    let gz = gzip_bytes(&serde_json::to_vec(&resp).unwrap());
                    write_http_resp(
                        &mut stream,
                        200,
                        &[
                            ("Content-Type", "application/json"),
                            ("Content-Encoding", "gzip"),
                        ],
                        &gz,
                    );
                }
            }
        });
        (addr, captured, handle)
    }

    #[test]
    fn full_two_step_itms_handshake_handles_raw_gzip_without_header_and_redacts_secrets() {
        let (addr, captured, handle) = spawn_two_step_mock_server();
        let client = ItmsClient::new(&ItmsConfig {
            producer_url: format!("http://{addr}/MZITunesProducerService"),
            software_url: format!("http://{addr}/MZITunesSoftwareService"),
            allow_loopback_http: true,
            ..ItmsConfig::default()
        })
        .unwrap();
        let pw = SecretString::new("abcd-efgh-ijkl-mnop");
        let (session, token) = client
            .authenticate_provider_session("dev@stackflip.dev", &pw, None)
            .unwrap();
        handle.join().unwrap();

        assert_eq!(token.provider.shortname, "StackFlip");
        assert_eq!(
            token.provider.public_id,
            "11111111-2222-3333-4444-555555555555"
        );
        assert_eq!(token.cookie_name, "myacinfo");
        assert_eq!(token.ds_token.expose(), "ds-token-secret-3");

        let dbg = format!("{session:?} {token:?}");
        for secret in [
            "abcd-efgh-ijkl-mnop",
            "sess-secret-1",
            "shared-secret-2",
            "ds-token-secret-3",
        ] {
            assert!(!dbg.contains(secret));
        }

        let reqs = captured.lock().unwrap();
        assert_eq!(reqs[0].1["method"], "authenticateForSession");
        assert_eq!(reqs[0].1["params"]["Application"], "iTMSTransporter");
        assert_eq!(reqs[0].1["params"]["BaseVersion"], "4.3.0.4");
        assert_eq!(reqs[0].1["params"]["Version"], "4.3.0.4");
        assert_eq!(reqs[0].1["params"]["iTMSTransporterMode"], "upload");
        assert_eq!(reqs[0].1["params"]["IncludeProviderPublicId"], true);
        assert_eq!(reqs[1].1["method"], "generateAppleConnectToken");
        assert_eq!(reqs[1].1["params"]["ItcProviderName"], "StackFlip");
        assert_eq!(reqs[1].1["params"]["SessionId"], "sess-secret-1");
        assert_eq!(reqs[1].1["params"]["SharedSecret"], "shared-secret-2");
    }

    #[test]
    fn provider_disambiguation_supports_auto_single_uuid_and_lists_multi() {
        let mut multi = BTreeMap::new();
        multi.insert(
            String::from("AcmeCorp"),
            String::from("aaaaaaaa-1111-2222-3333-444444444444"),
        );
        multi.insert(
            String::from("StackFlip"),
            String::from("bbbbbbbb-1111-2222-3333-444444444444"),
        );

        let err = select_provider(&multi, None).unwrap_err();
        assert!(matches!(err, ItmsError::AmbiguousProvider { .. }));
        let msg = err.to_string();
        assert!(msg.contains("AcmeCorp") && msg.contains("StackFlip"));

        let by_name = select_provider(&multi, Some("stackflip")).unwrap();
        assert_eq!(by_name.shortname, "StackFlip");

        let by_uuid =
            select_provider(&multi, Some("AAAAAAAA-1111-2222-3333-444444444444")).unwrap();
        assert_eq!(by_uuid.shortname, "AcmeCorp");

        let missing = select_provider(&multi, Some("Unknown")).unwrap_err();
        assert!(matches!(missing, ItmsError::ProviderNotFound { .. }));
        assert!(missing.to_string().contains("AcmeCorp"));
    }

    #[test]
    fn invalid_credentials_and_insecure_urls_fail_without_leaking_secrets() {
        let insecure = ItmsClient::new(&ItmsConfig {
            producer_url: String::from("http://example.com/rpc"),
            allow_loopback_http: true,
            ..ItmsConfig::default()
        })
        .unwrap_err();
        assert!(matches!(insecure, ItmsError::InsecureUrl { .. }));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut stream);
            let resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": "1",
                "result": {
                    "Success": false,
                    "Errors": [{"Code": -20209, "Message": "Invalid password super-secret-pw"}]
                }
            });
            write_http_resp(
                &mut stream,
                200,
                &[("Content-Type", "application/json")],
                &serde_json::to_vec(&resp).unwrap(),
            );
        });

        let client = ItmsClient::new(&ItmsConfig {
            producer_url: format!("http://{addr}/producer"),
            software_url: format!("http://{addr}/software"),
            allow_loopback_http: true,
            ..ItmsConfig::default()
        })
        .unwrap();
        let pw = SecretString::new("super-secret-pw");
        let err = client
            .authenticate_for_session("dev@stackflip.dev", &pw, None)
            .unwrap_err();
        handle.join().unwrap();
        assert!(matches!(err, ItmsError::AuthRejected { .. }));
        assert!(!err.to_string().contains("super-secret-pw"));
        assert!(err.to_string().contains("account.apple.com"));
    }
}
