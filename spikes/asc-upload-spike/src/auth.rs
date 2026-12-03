//! App Store Connect authentication (`v1` ES256 JWT and `iris` session cookies).
//!
//! All secret material (`.p8` PEM private keys, signed JWTs, and `myacinfo` /
//! `itctx` cookies) is wrapped in [`SecretString`] which zeroizes memory on drop
//! and redacts `Debug` output as `"[REDACTED]"`.

use std::env;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::SecretKey;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::DecodePrivateKey as _;
use serde::Serialize;
use zeroize::Zeroize as _;

/// ES256 JWT lifetime in seconds (15 minutes; Apple permits up to 20 minutes).
pub const JWT_TTL_SECS: u64 = 900;

/// Minimum remaining JWT lifetime before minting a fresh token (2 minutes).
pub const JWT_RENEWAL_MARGIN_SECS: u64 = 120;

/// Expected App Store Connect JWT audience claim.
pub const JWT_AUDIENCE: &str = "appstoreconnect-v1";

/// Maximum accepted `.p8` private key PEM file size (16 KiB).
pub const PRIVATE_KEY_PEM_BYTES_MAX: u64 = 16_384;

/// Maximum accepted `myacinfo` cookie file size (16 KiB).
pub const COOKIE_FILE_BYTES_MAX: u64 = 16_384;

/// Environment variable supplying the 10-character ASC API Key ID.
pub const ENV_ASC_KEY_ID: &str = "ASC_KEY_ID";

/// Environment variable supplying the ASC Issuer ID UUID.
pub const ENV_ASC_ISSUER_ID: &str = "ASC_ISSUER_ID";

/// Environment variable supplying the path to `AuthKey_<KEYID>.p8`.
pub const ENV_ASC_PRIVATE_KEY_PATH: &str = "ASC_PRIVATE_KEY_PATH";

/// Environment variable supplying the `myacinfo` session cookie value for `iris`.
pub const ENV_ASC_MYACINFO: &str = "ASC_MYACINFO";

/// Optional environment variable supplying the `itctx` cookie value for `iris`.
pub const ENV_ASC_ITCTX: &str = "ASC_ITCTX";

/// Secret string wrapper that zeroizes heap storage on drop and redacts `Debug`.
///
/// Intentionally does not implement `Display`, `Serialize`, or `Clone`.
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// Wraps a sensitive string value for zeroized lifetime management.
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self { inner: value }
    }

    /// Exposes the underlying secret slice at the point of consumption.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.inner
    }

    /// Returns `true` when the wrapped secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Target App Store Connect endpoint mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ApiMode {
    /// Official public API (`https://api.appstoreconnect.apple.com/v1`) with `.p8` ES256 JWT.
    #[serde(rename = "v1")]
    V1,
    /// Apple web `iris` API (`https://appstoreconnect.apple.com/iris/v1`) with `myacinfo` cookie.
    #[serde(rename = "iris")]
    Iris,
}

impl ApiMode {
    /// Parses `--mode` strings (`v1` or `iris`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "v1" => Some(Self::V1),
            "iris" => Some(Self::Iris),
            _ => None,
        }
    }

    /// Returns the default Apple base URL for this mode.
    #[must_use]
    pub const fn default_base_url(self) -> &'static str {
        match self {
            Self::V1 => "https://api.appstoreconnect.apple.com/v1",
            Self::Iris => "https://appstoreconnect.apple.com/iris/v1",
        }
    }

    /// Returns the lowercase mode identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::Iris => "iris",
        }
    }
}

/// App Store Connect `.p8` API key credentials (`AuthKey_<KEYID>.p8`).
pub struct AscKey {
    key_id: String,
    issuer_id: String,
    private_key_pem: SecretString,
}

impl AscKey {
    /// Validates and constructs an [`AscKey`] from in-memory credentials.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidCredentialField`] if `key_id` or `issuer_id` is empty
    /// or contains whitespace/control characters, or if `private_key_pem` is empty.
    pub fn new(
        key_id: &str,
        issuer_id: &str,
        private_key_pem: SecretString,
    ) -> Result<Self, AuthError> {
        let key_id = validate_identifier(key_id, "key_id")?;
        let issuer_id = validate_identifier(issuer_id, "issuer_id")?;
        if private_key_pem.expose().trim().is_empty() {
            return Err(AuthError::InvalidPrivateKey {
                message: String::from(".p8 private key PEM is empty"),
            });
        }
        Ok(Self {
            key_id,
            issuer_id,
            private_key_pem,
        })
    }

    /// Reads a `.p8` PEM private key from disk with a strict [`PRIVATE_KEY_PEM_BYTES_MAX`] cap.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if the file cannot be read, exceeds the cap, or contains
    /// invalid identifier metadata.
    pub fn from_pem_file(key_id: &str, issuer_id: &str, path: &Path) -> Result<Self, AuthError> {
        let pem = read_secret_file_bounded(path, PRIVATE_KEY_PEM_BYTES_MAX, "private key")?;
        Self::new(key_id, issuer_id, pem)
    }

    /// Returns the non-secret 10-character Key ID.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the non-secret Issuer ID UUID.
    #[must_use]
    pub fn issuer_id(&self) -> &str {
        &self.issuer_id
    }
}

impl fmt::Debug for AscKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AscKey")
            .field("key_id", &self.key_id)
            .field("issuer_id", &self.issuer_id)
            .field("private_key_pem", &self.private_key_pem)
            .finish()
    }
}

struct CachedJwt {
    token: SecretString,
    renew_at_unix: u64,
}

impl fmt::Debug for CachedJwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedJwt")
            .field("token", &self.token)
            .field("renew_at_unix", &self.renew_at_unix)
            .finish()
    }
}

/// ES256 JWT signer compatible with `xtool`'s `ASCKey.swift`.
///
/// Signs short-lived 15-minute JWTs (`aud = "appstoreconnect-v1"`) with a 2-minute
/// renewal margin using ECDSA P-256 + SHA-256 and raw 64-byte `r || s` signatures.
pub struct AscJwtGenerator {
    key_id: String,
    issuer_id: String,
    signing_key: SigningKey,
    cached: Option<CachedJwt>,
}

impl AscJwtGenerator {
    /// Parses the PKCS#8 EC P-256 PEM private key and initializes a JWT generator.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidPrivateKey`] if the PEM is malformed or not a P-256 key.
    pub fn new(key: &AscKey) -> Result<Self, AuthError> {
        let secret_key = SecretKey::from_pkcs8_pem(key.private_key_pem.expose()).map_err(|_| {
            AuthError::InvalidPrivateKey {
                message: String::from("failed to parse PKCS#8 EC P-256 private key PEM"),
            }
        })?;
        let signing_key = SigningKey::from(secret_key);
        Ok(Self {
            key_id: key.key_id.clone(),
            issuer_id: key.issuer_id.clone(),
            signing_key,
            cached: None,
        })
    }

    /// Returns a valid ES256 JWT at `now_unix_secs`, reusing the cached token when
    /// at least [`JWT_RENEWAL_MARGIN_SECS`] remain before expiration.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::ClockError`] on timestamp overflow.
    pub fn token_at(&mut self, now_unix_secs: u64) -> Result<&SecretString, AuthError> {
        let needs_refresh = match self.cached.as_ref() {
            Some(cached) => now_unix_secs >= cached.renew_at_unix,
            None => true,
        };
        if needs_refresh {
            let fresh = self.mint_jwt(now_unix_secs)?;
            self.cached = Some(fresh);
        }
        self.cached
            .as_ref()
            .map(|cached| &cached.token)
            .ok_or(AuthError::ClockError)
    }

    /// Returns a valid ES256 JWT using the current system clock.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::ClockError`] if the system clock precedes `UNIX_EPOCH`.
    pub fn token_now(&mut self) -> Result<&SecretString, AuthError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::ClockError)?
            .as_secs();
        self.token_at(now)
    }

    /// Returns the P-256 verifying (public) key corresponding to the signing key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from(&self.signing_key)
    }

    /// Returns the non-secret Key ID.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the non-secret Issuer ID.
    #[must_use]
    pub fn issuer_id(&self) -> &str {
        &self.issuer_id
    }

    fn mint_jwt(&self, iat: u64) -> Result<CachedJwt, AuthError> {
        let exp = iat.checked_add(JWT_TTL_SECS).ok_or(AuthError::ClockError)?;
        let renew_at_unix = exp.saturating_sub(JWT_RENEWAL_MARGIN_SECS);
        assert!(renew_at_unix < exp);

        // Field declarations are sorted alphabetically to match `JSONEncoder.outputFormatting = .sortedKeys`.
        let header = JwtHeader {
            alg: "ES256",
            kid: &self.key_id,
            typ: "JWT",
        };
        let payload = JwtPayload {
            aud: JWT_AUDIENCE,
            exp,
            iat,
            iss: &self.issuer_id,
        };

        let header_json = serde_json::to_vec(&header).map_err(|_| AuthError::JwtEncoding)?;
        let payload_json = serde_json::to_vec(&payload).map_err(|_| AuthError::JwtEncoding)?;
        let header_b64 = URL_SAFE_NO_PAD.encode(header_json);
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
        let signing_input = format!("{header_b64}.{payload_b64}");

        let signature: Signature = self.signing_key.sign(signing_input.as_bytes());
        let raw_sig = signature.to_bytes();
        let raw_bytes: &[u8] = raw_sig.as_ref();
        assert_eq!(raw_bytes.len(), 64);
        let sig_b64 = URL_SAFE_NO_PAD.encode(raw_bytes);

        let token = SecretString::new(format!("{signing_input}.{sig_b64}"));
        Ok(CachedJwt {
            token,
            renew_at_unix,
        })
    }
}

impl fmt::Debug for AscJwtGenerator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AscJwtGenerator")
            .field("key_id", &self.key_id)
            .field("issuer_id", &self.issuer_id)
            .field("signing_key", &"[REDACTED]")
            .field("cached", &self.cached)
            .finish()
    }
}

#[derive(Serialize)]
struct JwtHeader<'a> {
    alg: &'static str,
    kid: &'a str,
    typ: &'a str,
}

#[derive(Serialize)]
struct JwtPayload<'a> {
    aud: &'static str,
    exp: u64,
    iat: u64,
    iss: &'a str,
}

/// Session cookie credentials for Apple's web `iris` endpoint (`myacinfo` + optional `itctx`).
pub struct IrisSession {
    myacinfo: SecretString,
    itctx: Option<SecretString>,
}

impl IrisSession {
    /// Validates and constructs an [`IrisSession`] from secret cookie values.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidCookie`] if `myacinfo` (or `itctx` when supplied)
    /// is empty or contains header-unsafe characters (`\r`, `\n`, `;`, control chars).
    pub fn new(myacinfo: &SecretString, itctx: Option<&SecretString>) -> Result<Self, AuthError> {
        let clean_myacinfo = sanitize_cookie_value(myacinfo.expose(), "myacinfo")?;
        let clean_itctx = match itctx {
            Some(val) => Some(sanitize_cookie_value(val.expose(), "itctx")?),
            None => None,
        };
        Ok(Self {
            myacinfo: clean_myacinfo,
            itctx: clean_itctx,
        })
    }

    /// Reads `myacinfo` from a file bounded by [`COOKIE_FILE_BYTES_MAX`].
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if the file cannot be read, exceeds the cap, or contains
    /// an invalid cookie value.
    pub fn from_file(path: &Path, itctx: Option<&SecretString>) -> Result<Self, AuthError> {
        let myacinfo = read_secret_file_bounded(path, COOKIE_FILE_BYTES_MAX, "myacinfo cookie")?;
        Self::new(&myacinfo, itctx)
    }

    /// Formats the `Cookie` HTTP header value inside a [`SecretString`].
    #[must_use]
    pub fn cookie_header_value(&self) -> SecretString {
        let raw = match &self.itctx {
            Some(itctx) => format!(
                "myacinfo={}; itctx={}",
                self.myacinfo.expose(),
                itctx.expose()
            ),
            None => format!("myacinfo={}", self.myacinfo.expose()),
        };
        SecretString::new(raw)
    }
}

impl fmt::Debug for IrisSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrisSession")
            .field("myacinfo", &self.myacinfo)
            .field("itctx", &self.itctx)
            .finish()
    }
}

/// Redacted summary safe for logs and `--json` reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedAuthSummary {
    /// Selected endpoint mode (`v1` or `iris`).
    pub mode: ApiMode,
    /// HTTP header name carrying authentication (`Authorization` or `Cookie`).
    pub header_name: &'static str,
    /// Redacted preview (`Bearer [REDACTED]` or `myacinfo=[REDACTED]`).
    pub header_preview: String,
    /// Non-secret ASC Key ID (populated in `v1` mode).
    pub key_id: Option<String>,
    /// Non-secret ASC Issuer ID (populated in `v1` mode).
    pub issuer_id: Option<String>,
}

/// Configured App Store Connect authentication mechanism.
pub enum AuthMode {
    /// Public App Store Connect API v1 using an ES256 `.p8` key.
    PublicV1(AscJwtGenerator),
    /// Web `iris` API using `myacinfo` (and optional `itctx`) cookies.
    Iris(IrisSession),
}

impl AuthMode {
    /// Returns the target [`ApiMode`] for this authenticator.
    #[must_use]
    pub const fn api_mode(&self) -> ApiMode {
        match self {
            Self::PublicV1(_) => ApiMode::V1,
            Self::Iris(_) => ApiMode::Iris,
        }
    }

    /// Builds the HTTP authentication header name and secret header value.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if JWT generation fails.
    pub fn authorization_header(&mut self) -> Result<(&'static str, SecretString), AuthError> {
        match self {
            Self::PublicV1(generator) => {
                let jwt = generator.token_now()?;
                Ok((
                    "Authorization",
                    SecretString::new(format!("Bearer {}", jwt.expose())),
                ))
            }
            Self::Iris(session) => Ok(("Cookie", session.cookie_header_value())),
        }
    }

    /// Verifies that credentials are usable (including test-signing a JWT in `v1` mode)
    /// without returning or logging any secret value.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if signing or cookie checks fail.
    pub fn validate_ready(&mut self) -> Result<(), AuthError> {
        match self {
            Self::PublicV1(generator) => {
                let _ = generator.token_now()?;
                Ok(())
            }
            Self::Iris(session) => {
                if session.myacinfo.is_empty() {
                    return Err(AuthError::InvalidCookie {
                        field: "myacinfo",
                        reason: "value is empty",
                    });
                }
                Ok(())
            }
        }
    }

    /// Returns a best-effort secret fragment list for diagnostic sanitization.
    #[must_use]
    pub(crate) fn secret_fragments(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self {
            Self::PublicV1(generator) => {
                if let Some(cached) = generator.cached.as_ref()
                    && !cached.token.is_empty()
                {
                    out.push(cached.token.expose().to_string());
                }
            }
            Self::Iris(session) => {
                if !session.myacinfo.is_empty() {
                    out.push(session.myacinfo.expose().to_string());
                }
                if let Some(itctx) = session.itctx.as_ref()
                    && !itctx.is_empty()
                {
                    out.push(itctx.expose().to_string());
                }
            }
        }
        out
    }

    /// Returns a strictly redacted summary suitable for `--json` output.
    #[must_use]
    pub fn redacted_summary(&self) -> RedactedAuthSummary {
        match self {
            Self::PublicV1(generator) => RedactedAuthSummary {
                mode: ApiMode::V1,
                header_name: "Authorization",
                header_preview: String::from("Bearer [REDACTED]"),
                key_id: Some(generator.key_id().to_string()),
                issuer_id: Some(generator.issuer_id().to_string()),
            },
            Self::Iris(session) => RedactedAuthSummary {
                mode: ApiMode::Iris,
                header_name: "Cookie",
                header_preview: if session.itctx.is_some() {
                    String::from("myacinfo=[REDACTED]; itctx=[REDACTED]")
                } else {
                    String::from("myacinfo=[REDACTED]")
                },
                key_id: None,
                issuer_id: None,
            },
        }
    }
}

impl fmt::Debug for AuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicV1(generator) => f.debug_tuple("PublicV1").field(generator).finish(),
            Self::Iris(session) => f.debug_tuple("Iris").field(session).finish(),
        }
    }
}

/// Snapshot of ASC authentication environment variables without mutating process globals.
#[derive(Default)]
pub struct AuthEnvSnapshot {
    /// `ASC_KEY_ID`
    pub key_id: Option<String>,
    /// `ASC_ISSUER_ID`
    pub issuer_id: Option<String>,
    /// `ASC_PRIVATE_KEY_PATH`
    pub private_key_path: Option<PathBuf>,
    /// `ASC_MYACINFO`
    pub myacinfo: Option<SecretString>,
    /// `ASC_ITCTX`
    pub itctx: Option<SecretString>,
}

impl AuthEnvSnapshot {
    /// Captures relevant `ASC_*` variables from the current process environment.
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            key_id: non_empty_env(ENV_ASC_KEY_ID),
            issuer_id: non_empty_env(ENV_ASC_ISSUER_ID),
            private_key_path: non_empty_env(ENV_ASC_PRIVATE_KEY_PATH).map(PathBuf::from),
            myacinfo: non_empty_env(ENV_ASC_MYACINFO).map(SecretString::new),
            itctx: non_empty_env(ENV_ASC_ITCTX).map(SecretString::new),
        }
    }
}

impl fmt::Debug for AuthEnvSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthEnvSnapshot")
            .field("key_id", &self.key_id)
            .field("issuer_id", &self.issuer_id)
            .field("private_key_path", &self.private_key_path)
            .field("myacinfo", &self.myacinfo)
            .field("itctx", &self.itctx)
            .finish()
    }
}

/// Errors produced during credential loading, validation, or JWT signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Missing required credential argument or environment variable.
    MissingCredential {
        /// Human-readable name and remediation hint.
        message: String,
    },
    /// Invalid Key ID or Issuer ID string.
    InvalidCredentialField {
        /// Field name.
        field: &'static str,
        /// Rejection reason.
        reason: &'static str,
    },
    /// Secret file I/O failure.
    Io {
        /// Context label.
        operation: &'static str,
        /// File path.
        path: PathBuf,
        /// OS error detail.
        message: String,
    },
    /// Secret file exceeded its byte cap.
    SecretFileTooLarge {
        /// File path.
        path: PathBuf,
        /// Configured byte cap.
        max_bytes: u64,
    },
    /// Invalid or unsupported `.p8` PEM private key.
    InvalidPrivateKey {
        /// Safe error message containing zero key bytes.
        message: String,
    },
    /// Invalid cookie value for `iris` authentication.
    InvalidCookie {
        /// Cookie field name.
        field: &'static str,
        /// Safe validation failure reason.
        reason: &'static str,
    },
    /// System clock or timestamp overflow failure.
    ClockError,
    /// Unexpected JSON encoding error when assembling JWT claims.
    JwtEncoding,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCredential { message } | Self::InvalidPrivateKey { message } => {
                write!(f, "{message}")
            }
            Self::InvalidCredentialField { field, reason } => {
                write!(f, "invalid credential field '{field}': {reason}")
            }
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "{operation} '{}': {message}", path.display()),
            Self::SecretFileTooLarge { path, max_bytes } => write!(
                f,
                "credential file '{}' exceeds {max_bytes}-byte cap",
                path.display()
            ),
            Self::InvalidCookie { field, reason } => {
                write!(f, "invalid '{field}' cookie: {reason}")
            }
            Self::ClockError => write!(f, "system clock unavailable or JWT timestamp overflow"),
            Self::JwtEncoding => write!(f, "failed to serialize JWT header or payload"),
        }
    }
}

impl std::error::Error for AuthError {}

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name).ok().filter(|val| !val.trim().is_empty())
}

fn validate_identifier(raw: &str, field: &'static str) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AuthError::InvalidCredentialField {
            field,
            reason: "value must not be empty",
        });
    }
    if !trimmed.is_ascii()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AuthError::InvalidCredentialField {
            field,
            reason: "value must be printable ASCII without whitespace",
        });
    }
    Ok(trimmed.to_string())
}

fn sanitize_cookie_value(raw: &str, field: &'static str) -> Result<SecretString, AuthError> {
    let trimmed = raw.trim();
    let stripped = match field {
        "myacinfo" => trimmed.strip_prefix("myacinfo=").unwrap_or(trimmed),
        "itctx" => trimmed.strip_prefix("itctx=").unwrap_or(trimmed),
        _ => trimmed,
    }
    .trim();

    if stripped.is_empty() {
        return Err(AuthError::InvalidCookie {
            field,
            reason: "value must not be empty",
        });
    }
    if stripped
        .bytes()
        .any(|b| b == b';' || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AuthError::InvalidCookie {
            field,
            reason: "value contains semicolons, whitespace, or control characters",
        });
    }
    Ok(SecretString::new(stripped.to_string()))
}

struct ZeroizingBuf(Vec<u8>);

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn read_secret_file_bounded(
    path: &Path,
    max_bytes: u64,
    label: &'static str,
) -> Result<SecretString, AuthError> {
    let file = File::open(path).map_err(|err| AuthError::Io {
        operation: "open secret file",
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;

    let mut buf = ZeroizingBuf(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf.0)
        .map_err(|err| AuthError::Io {
            operation: "read secret file",
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;

    let actual_len = u64::try_from(buf.0.len()).unwrap_or(u64::MAX);
    if actual_len > max_bytes {
        return Err(AuthError::SecretFileTooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }

    let raw = std::mem::take(&mut buf.0);
    let text = String::from_utf8(raw).map_err(|err| {
        let mut bytes = err.into_bytes();
        bytes.zeroize();
        AuthError::InvalidPrivateKey {
            message: format!("{label} file '{}' is not valid UTF-8", path.display()),
        }
    })?;
    Ok(SecretString::new(text))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use p256::ecdsa::signature::Verifier as _;
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    use tempfile::TempDir;

    use super::*;

    fn test_pem_and_key() -> (String, AscKey) {
        let scalar = [0x42u8; 32];
        let secret = SecretKey::from_slice(&scalar).unwrap();
        let pem = secret.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let key = AscKey::new(
            "2X9R4HXF34",
            "57246542-96fe-1a63-e053-0824d011072a",
            SecretString::new(pem.clone()),
        )
        .unwrap();
        (pem, key)
    }

    #[test]
    fn generates_valid_es256_jwt_matching_asc_key_swift() {
        let (_pem, key) = test_pem_and_key();
        let mut jwt_gen = AscJwtGenerator::new(&key).unwrap();
        let verifying_key = jwt_gen.verifying_key();

        let token = jwt_gen
            .token_at(1_700_000_000)
            .unwrap()
            .expose()
            .to_string();
        assert!(!token.contains('+'));
        assert!(!token.contains('/'));
        assert!(!token.contains('='));

        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);

        let header_json = String::from_utf8(URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(
            header_json,
            r#"{"alg":"ES256","kid":"2X9R4HXF34","typ":"JWT"}"#
        );

        let payload_json = String::from_utf8(URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(
            payload_json,
            r#"{"aud":"appstoreconnect-v1","exp":1700000900,"iat":1700000000,"iss":"57246542-96fe-1a63-e053-0824d011072a"}"#
        );

        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        assert_eq!(sig_bytes.len(), 64);
        let signature = Signature::from_slice(&sig_bytes).unwrap();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .unwrap();
    }

    #[test]
    fn reuses_jwt_until_two_minute_renewal_margin() {
        let (_pem, key) = test_pem_and_key();
        let mut jwt_gen = AscJwtGenerator::new(&key).unwrap();

        let first = jwt_gen.token_at(1_000).unwrap().expose().to_string();
        // At iat + 779 (121s before exp), cached token is still reused.
        let reused = jwt_gen.token_at(1_779).unwrap().expose().to_string();
        assert_eq!(first, reused);

        // At iat + 780 (exact 120s renewal margin), a fresh JWT is minted.
        let renewed = jwt_gen.token_at(1_780).unwrap().expose().to_string();
        assert_ne!(first, renewed);

        let payload_b64 = renewed.split('.').nth(1).unwrap();
        let payload_val: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).unwrap()).unwrap();
        assert_eq!(payload_val["iat"], 1_780);
        assert_eq!(payload_val["exp"], 2_680);
    }

    #[test]
    fn rejects_invalid_credentials_oversized_pem_and_unsafe_cookies() {
        let dir = TempDir::new().unwrap();
        let big_pem_path = dir.path().join("big.p8");
        let big_size = usize::try_from(PRIVATE_KEY_PEM_BYTES_MAX + 16).unwrap();
        fs::write(&big_pem_path, vec![b'A'; big_size]).unwrap();

        let big_err =
            AscKey::from_pem_file("ABC123DEFG", "issuer-uuid", &big_pem_path).unwrap_err();
        assert!(matches!(big_err, AuthError::SecretFileTooLarge { .. }));

        let empty_id_err =
            AscKey::new("  ", "issuer", SecretString::new(String::from("pem"))).unwrap_err();
        assert!(matches!(
            empty_id_err,
            AuthError::InvalidCredentialField {
                field: "key_id",
                ..
            }
        ));

        let bad_pem_key = AscKey::new(
            "KEY1234567",
            "issuer-uuid",
            SecretString::new(String::from("not-a-valid-pem")),
        )
        .unwrap();
        let gen_err = AscJwtGenerator::new(&bad_pem_key).unwrap_err();
        assert!(matches!(gen_err, AuthError::InvalidPrivateKey { .. }));

        let bad_cookie =
            IrisSession::new(&SecretString::new(String::from("abc;injected=1")), None).unwrap_err();
        assert!(matches!(
            bad_cookie,
            AuthError::InvalidCookie {
                field: "myacinfo",
                ..
            }
        ));
    }

    #[test]
    fn redacts_all_secret_debug_representations_and_iris_cookie_headers() {
        let (pem, key) = test_pem_and_key();
        let pem_dbg = format!("{key:?}");
        assert!(pem_dbg.contains("[REDACTED]"));
        assert!(!pem_dbg.contains(&pem));

        let mut jwt_gen = AscJwtGenerator::new(&key).unwrap();
        let jwt = jwt_gen
            .token_at(1_700_000_000)
            .unwrap()
            .expose()
            .to_string();
        let gen_dbg = format!("{jwt_gen:?}");
        assert!(gen_dbg.contains("[REDACTED]"));
        assert!(!gen_dbg.contains(&jwt));

        let myac = SecretString::new(String::from("myacinfo=secret_cookie_val"));
        let itctx = SecretString::new(String::from("secret_itctx_val"));
        let iris = IrisSession::new(&myac, Some(&itctx)).unwrap();
        assert_eq!(
            iris.cookie_header_value().expose(),
            "myacinfo=secret_cookie_val; itctx=secret_itctx_val"
        );
        let iris_dbg = format!("{iris:?}");
        assert!(!iris_dbg.contains("secret_cookie_val"));
        assert!(!iris_dbg.contains("secret_itctx_val"));

        let mode = AuthMode::Iris(iris);
        let summary = mode.redacted_summary();
        assert_eq!(summary.header_name, "Cookie");
        assert_eq!(
            summary.header_preview,
            "myacinfo=[REDACTED]; itctx=[REDACTED]"
        );
    }
}
