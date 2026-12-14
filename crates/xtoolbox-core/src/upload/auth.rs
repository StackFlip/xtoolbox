//! App Store Connect authentication (`v1` ES256 JWT and `iris` session cookies).
//!
//! All secret material (`.p8` PEM private keys, signed JWTs, and `myacinfo` /
//! `itctx` cookies) is wrapped in [`SecretString`] which zeroizes memory on drop
//! and redacts `Debug` output as `"[REDACTED]"`.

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
use zeroize::Zeroizing;

pub use crate::apple_auth::SecretString;

/// ES256 JWT lifetime in seconds (15 minutes; Apple permits up to 20 minutes).
pub const JWT_TTL_SECS: u64 = 900;

/// Minimum remaining JWT lifetime before minting a fresh token (2 minutes).
pub const JWT_RENEWAL_MARGIN_SECS: u64 = 120;

/// Expected App Store Connect JWT audience claim.
pub const JWT_AUDIENCE: &str = "appstoreconnect-v1";

/// Subject required in place of an issuer for Individual API Keys.
pub const JWT_INDIVIDUAL_SUBJECT: &str = "user";

/// Maximum accepted `.p8` private key PEM file size (16 KiB).
pub const PRIVATE_KEY_PEM_BYTES_MAX: u64 = 16_384;

/// Maximum accepted `myacinfo` cookie file size (16 KiB).
pub const COOKIE_FILE_BYTES_MAX: u64 = 16_384;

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

/// Non-secret key classification used in upload reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AscKeyKind {
    /// Team API Key with an issuer.
    Team,
    /// Individual API Key with the user subject.
    Individual,
}

/// A team issuer and an individual subject are mutually exclusive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AscKeyScope {
    /// Team API Key.
    Team {
        /// Issuer ID from App Store Connect.
        issuer_id: String,
    },
    /// Individual API Key.
    Individual,
}

impl AscKeyScope {
    const fn kind(&self) -> AscKeyKind {
        match self {
            Self::Team { .. } => AscKeyKind::Team,
            Self::Individual => AscKeyKind::Individual,
        }
    }

    fn issuer_id(&self) -> Option<&str> {
        match self {
            Self::Team { issuer_id } => Some(issuer_id),
            Self::Individual => None,
        }
    }
}

/// App Store Connect `.p8` API key credentials (`AuthKey_<KEYID>.p8`).
pub struct AscKey {
    key_id: String,
    scope: AscKeyScope,
    private_key_pem: SecretString,
}

impl AscKey {
    /// Constructs a Team API Key.
    ///
    /// # Errors
    /// Returns an error if either identifier is invalid or the PEM is empty.
    pub fn new_team(
        key_id: &str,
        issuer_id: &str,
        private_key_pem: SecretString,
    ) -> Result<Self, AuthError> {
        Self::new(key_id, Some(issuer_id), private_key_pem)
    }

    /// Constructs an Individual API Key.
    ///
    /// # Errors
    /// Returns an error if the Key ID is invalid or the PEM is empty.
    pub fn new_individual(key_id: &str, private_key_pem: SecretString) -> Result<Self, AuthError> {
        Self::new(key_id, None, private_key_pem)
    }

    /// Validates and constructs an [`AscKey`] from in-memory credentials.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidCredentialField`] if `key_id` or `issuer_id` is empty
    /// or contains whitespace/control characters. An empty PEM returns
    /// [`AuthError::InvalidPrivateKey`].
    pub fn new(
        key_id: &str,
        issuer_id: Option<&str>,
        private_key_pem: SecretString,
    ) -> Result<Self, AuthError> {
        let key_id = validate_identifier(key_id, "key_id")?;
        let scope = match issuer_id {
            Some(id) => AscKeyScope::Team {
                issuer_id: validate_identifier(id, "issuer_id")?,
            },
            None => AscKeyScope::Individual,
        };
        if private_key_pem.expose().trim().is_empty() {
            return Err(AuthError::InvalidPrivateKey {
                message: String::from(".p8 private key PEM is empty"),
            });
        }
        Ok(Self {
            key_id,
            scope,
            private_key_pem,
        })
    }

    /// Reads a `.p8` PEM private key from disk with a strict [`PRIVATE_KEY_PEM_BYTES_MAX`] cap.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if the file cannot be read, exceeds the cap, or contains
    /// invalid identifier metadata.
    pub fn from_pem_file(
        key_id: &str,
        issuer_id: Option<&str>,
        path: &Path,
    ) -> Result<Self, AuthError> {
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
    pub fn issuer_id(&self) -> Option<&str> {
        self.scope.issuer_id()
    }

    /// Returns the classification of this ASC Key.
    #[must_use]
    pub const fn key_kind(&self) -> AscKeyKind {
        self.scope.kind()
    }
}

impl fmt::Debug for AscKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AscKey")
            .field("key_id", &self.key_id)
            .field("scope", &self.scope)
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
    scope: AscKeyScope,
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
            scope: key.scope.clone(),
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
    pub fn issuer_id(&self) -> Option<&str> {
        self.scope.issuer_id()
    }

    /// Returns the classification of this ASC Key.
    #[must_use]
    pub const fn key_kind(&self) -> AscKeyKind {
        self.scope.kind()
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
            iss: self.issuer_id(),
            sub: (self.key_kind() == AscKeyKind::Individual).then_some(JWT_INDIVIDUAL_SUBJECT),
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
        // Reserve the full 86-character base64url signature before appending secret bytes.
        let mut encoded = signing_input;
        encoded.reserve_exact(87);
        encoded.push('.');
        URL_SAFE_NO_PAD.encode_string(raw_bytes, &mut encoded);
        let token = SecretString::new(encoded);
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
            .field("scope", &self.scope)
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
    #[serde(skip_serializing_if = "Option::is_none")]
    iss: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub: Option<&'static str>,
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
        // Reserve both fields before copying cookies to avoid reallocating secret bytes.
        let context_len = self.itctx.as_ref().map_or(0, SecretString::len);
        let capacity = "myacinfo=; itctx="
            .len()
            .saturating_add(self.myacinfo.len())
            .saturating_add(context_len);
        let mut raw = String::with_capacity(capacity);
        raw.push_str("myacinfo=");
        raw.push_str(self.myacinfo.expose());
        if let Some(itctx) = &self.itctx {
            raw.push_str("; itctx=");
            raw.push_str(itctx.expose());
        }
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
    /// Team or individual for v1, absent for iris.
    pub key_kind: Option<AscKeyKind>,
    /// Non-secret ASC Issuer ID for Team API Keys only.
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
    pub(crate) fn secret_fragments(&self) -> Vec<&str> {
        let mut out = Vec::new();
        match self {
            Self::PublicV1(generator) => {
                if let Some(cached) = generator.cached.as_ref()
                    && !cached.token.is_empty()
                {
                    out.push(cached.token.expose());
                }
            }
            Self::Iris(session) => {
                if !session.myacinfo.is_empty() {
                    out.push(session.myacinfo.expose());
                }
                if let Some(itctx) = session.itctx.as_ref()
                    && !itctx.is_empty()
                {
                    out.push(itctx.expose());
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
                key_id: Some(generator.key_id().to_owned()),
                key_kind: Some(generator.key_kind()),
                issuer_id: generator.issuer_id().map(str::to_owned),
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
                key_kind: None,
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

/// Errors produced during credential loading, validation, or JWT signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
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
            Self::InvalidPrivateKey { message } => {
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
    Ok(trimmed.to_owned())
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
    Ok(SecretString::new(stripped.to_owned()))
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

    let limit = max_bytes.saturating_add(1);
    let capacity = usize::try_from(limit).map_err(|_| AuthError::SecretFileTooLarge {
        path: path.to_path_buf(),
        max_bytes,
    })?;
    let mut buf = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| AuthError::Io {
            operation: "read secret file",
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;

    let actual_len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if actual_len > max_bytes {
        return Err(AuthError::SecretFileTooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }

    let raw = std::mem::take(&mut *buf);
    let text = String::from_utf8(raw).map_err(|err| {
        drop(Zeroizing::new(err.into_bytes()));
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
        let key = AscKey::new_team(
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
        assert_eq!(key.key_kind(), AscKeyKind::Team);
        assert!(key.issuer_id().is_some());
        verify_claims(
            &key,
            r#"{"aud":"appstoreconnect-v1","exp":1700000900,"iat":1700000000,"iss":"57246542-96fe-1a63-e053-0824d011072a"}"#,
        );
    }

    #[test]
    fn individual_jwt_uses_only_subject_and_renews_at_margin() {
        let (pem, _) = test_pem_and_key();
        let key = AscKey::new_individual("2X9R4HXF34", SecretString::new(pem)).unwrap();
        assert_eq!(key.key_kind(), AscKeyKind::Individual);
        assert_eq!(key.issuer_id(), None);
        verify_claims(
            &key,
            r#"{"aud":"appstoreconnect-v1","exp":1700000900,"iat":1700000000,"sub":"user"}"#,
        );
        verify_renewal(&key);
    }

    fn verify_claims(key: &AscKey, expected: &str) {
        let mut jwt_gen = AscJwtGenerator::new(key).unwrap();
        let verifying_key = jwt_gen.verifying_key();

        let token = jwt_gen.token_at(1_700_000_000).unwrap().expose().to_owned();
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
        assert_eq!(payload_json, expected);
        let claims: serde_json::Value = serde_json::from_str(&payload_json).unwrap();
        assert_eq!(
            claims.get("iss").is_some(),
            key.key_kind() == AscKeyKind::Team
        );
        assert_eq!(
            claims.get("sub").is_some(),
            key.key_kind() == AscKeyKind::Individual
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
        verify_renewal(&key);
    }

    fn verify_renewal(key: &AscKey) {
        let mut jwt_gen = AscJwtGenerator::new(key).unwrap();

        let first = jwt_gen.token_at(1_000).unwrap().expose().to_owned();
        // At iat + 779 (121s before exp), cached token is still reused.
        let reused = jwt_gen.token_at(1_779).unwrap().expose().to_owned();
        assert_eq!(first, reused);

        // At iat + 780 (exact 120s renewal margin), a fresh JWT is minted.
        let renewed = jwt_gen.token_at(1_780).unwrap().expose().to_owned();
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
            AscKey::from_pem_file("ABC123DEFG", Some("issuer-uuid"), &big_pem_path).unwrap_err();
        assert!(matches!(big_err, AuthError::SecretFileTooLarge { .. }));

        let empty_id_err =
            AscKey::new_team("  ", "issuer", SecretString::new(String::from("pem"))).unwrap_err();
        assert!(matches!(
            empty_id_err,
            AuthError::InvalidCredentialField {
                field: "key_id",
                ..
            }
        ));

        let bad_pem_key = AscKey::new_team(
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
        let jwt = jwt_gen.token_at(1_700_000_000).unwrap().expose().to_owned();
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
