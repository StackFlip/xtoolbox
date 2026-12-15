//! App Store Connect authentication (`v1` ES256 JWT and `iris` session cookies).
//!
//! All secret material (`.p8` PEM private keys, signed JWTs, and `myacinfo` /
//! `itctx` cookies) is wrapped in [`SecretString`] which zeroizes memory on drop
//! and redacts `Debug` output as `"[REDACTED]"`.
//!
//! In `iris` mode (ADR-003 section 2 Tier 2), [`IrisSession::from_keyring`]
//! reuses `myacinfo` and optional `itctx` cookies persisted in [`crate::apple_auth::OsKeyring`]
//! by `xtoolbox apple login`. Note that [`crate::apple_auth::IdmsaClient`] currently
//! implements legacy plaintext `POST /signin` with trusted-device 2FA only (no SRP-6a,
//! no Hashcash, and no Olympus `/v1/session` exchange for `itctx`): offline tests
//! verify keyring reuse, override precedence, redaction, and loopback uploads, while
//! live Apple Account sign-in and live `iris` uploads still require SRP-6a and live
//! Apple verification.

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

use crate::CoreError;
pub use crate::apple_auth::SecretString;
use crate::apple_auth::{AppleSessionCookies, KeyringBackend, validate_keyring_account};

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

/// Non-secret provenance of an [`IrisSession`] credential set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IrisSessionSource {
    /// Direct in-memory or environment cookie values (`ASC_MYACINFO`).
    Explicit,
    /// Cookie file supplied via `--myacinfo-file`.
    File,
    /// Saved Apple Account session loaded from the OS keyring (`xtoolbox apple login`).
    Keyring,
}

/// Session cookie credentials for Apple's web `iris` endpoint (`myacinfo` + optional `itctx`).
pub struct IrisSession {
    myacinfo: SecretString,
    itctx: Option<SecretString>,
    source: IrisSessionSource,
    account_name: Option<String>,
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
            source: IrisSessionSource::Explicit,
            account_name: None,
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
        let mut session = Self::new(&myacinfo, itctx)?;
        session.source = IrisSessionSource::File;
        Ok(session)
    }

    /// Converts saved [`AppleSessionCookies`] for `account` into an [`IrisSession`].
    ///
    /// When `itctx_override` is supplied (for example via `ASC_ITCTX`), it takes
    /// precedence over or supplements any `itctx` cookie stored with the session.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::KeyringSessionIncomplete`] if `myacinfo` is absent, or
    /// [`AuthError::InvalidCookie`] if a cookie contains header-unsafe characters.
    pub fn from_apple_session(
        account: &str,
        cookies: &AppleSessionCookies,
        itctx_override: Option<&SecretString>,
    ) -> Result<Self, AuthError> {
        validate_keyring_account(account).map_err(keyring_core_error_to_auth)?;
        let Some(myacinfo) = cookies.myacinfo.as_ref() else {
            return Err(AuthError::KeyringSessionIncomplete {
                account: account.to_owned(),
                missing_cookie: "myacinfo",
            });
        };
        let effective_itctx = itctx_override.or(cookies.itctx.as_ref());
        let mut session = Self::new(myacinfo, effective_itctx)?;
        session.source = IrisSessionSource::Keyring;
        session.account_name = Some(account.to_owned());
        Ok(session)
    }

    /// Loads a saved Apple Account session from `backend` (`xtoolbox apple login`)
    /// and constructs an [`IrisSession`] for Tier 2 `iris` uploads.
    ///
    /// When `itctx_override` is supplied, it overrides or supplements any `itctx`
    /// cookie persisted in the keyring entry.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::KeyringUnavailable`] if the account identifier is invalid,
    /// the keyring is unavailable/locked, or the stored payload is corrupt;
    /// [`AuthError::KeyringSessionNotFound`] if no session is saved for `account`;
    /// [`AuthError::KeyringSessionIncomplete`] if the saved session lacks `myacinfo`;
    /// or [`AuthError::InvalidCookie`] if stored cookies contain unsafe characters.
    pub fn from_keyring(
        backend: &dyn KeyringBackend,
        account: &str,
        itctx_override: Option<&SecretString>,
    ) -> Result<Self, AuthError> {
        validate_keyring_account(account).map_err(keyring_core_error_to_auth)?;
        let cookies = backend
            .load_session(account)
            .map_err(keyring_core_error_to_auth)?
            .ok_or_else(|| AuthError::KeyringSessionNotFound {
                account: account.to_owned(),
            })?;
        Self::from_apple_session(account, &cookies, itctx_override)
    }

    /// Returns the non-secret provenance of this `iris` session.
    #[must_use]
    pub const fn source(&self) -> IrisSessionSource {
        self.source
    }

    /// Returns the non-secret Apple Account identifier when loaded from the OS keyring.
    #[must_use]
    pub fn account_name(&self) -> Option<&str> {
        self.account_name.as_deref()
    }

    /// Returns `true` when an `itctx` context cookie is attached to this session.
    #[must_use]
    pub const fn has_itctx(&self) -> bool {
        self.itctx.is_some()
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
            .field("source", &self.source)
            .field("account_name", &self.account_name)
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
    /// Non-secret credential provenance for `iris` sessions (`explicit`, `file`, or `keyring`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_source: Option<IrisSessionSource>,
    /// Non-secret Apple Account identifier when loaded from the OS keyring.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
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
                session_source: None,
                account_name: None,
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
                session_source: Some(session.source),
                account_name: session.account_name.clone(),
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
    /// OS keyring backend is unavailable, locked, or returned corrupt session data.
    KeyringUnavailable {
        /// Redacted diagnostic reason from the keyring backend.
        reason: String,
    },
    /// No saved Apple Account session exists in the OS keyring for the requested account.
    KeyringSessionNotFound {
        /// Non-secret Apple Account identifier.
        account: String,
    },
    /// Saved OS keyring session is missing a cookie required for `iris` uploads.
    KeyringSessionIncomplete {
        /// Non-secret Apple Account identifier.
        account: String,
        /// Required cookie name that was absent.
        missing_cookie: &'static str,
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
            Self::KeyringUnavailable { reason } => write!(
                f,
                "failed to load iris session from OS keyring: {reason}; \
                 run 'xtoolbox apple login --account <email>' or supply \
                 --myacinfo-file, ASC_MYACINFO, or a .p8 API key"
            ),
            Self::KeyringSessionNotFound { account } => write!(
                f,
                "no saved Apple Account session found in OS keyring for '{account}'; \
                 run 'xtoolbox apple login --account {account}', or supply \
                 --myacinfo-file, ASC_MYACINFO, or a .p8 API key"
            ),
            Self::KeyringSessionIncomplete {
                account,
                missing_cookie,
            } => write!(
                f,
                "saved OS keyring session for '{account}' is missing required '{missing_cookie}' \
                 cookie for iris uploads; run 'xtoolbox apple login --account {account}' or \
                 supply --myacinfo-file / ASC_MYACINFO"
            ),
            Self::ClockError => write!(f, "system clock unavailable or JWT timestamp overflow"),
            Self::JwtEncoding => write!(f, "failed to serialize JWT header or payload"),
        }
    }
}

fn keyring_core_error_to_auth(err: CoreError) -> AuthError {
    let reason = match err {
        CoreError::KeyringUnavailable { reason } => reason,
        other => other.to_string(),
    };
    AuthError::KeyringUnavailable { reason }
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
        assert_eq!(summary.session_source, Some(IrisSessionSource::Explicit));
        assert_eq!(summary.account_name, None);
    }

    #[derive(Debug, Default)]
    struct TestKeyring {
        available: bool,
        entries: std::collections::HashMap<String, AppleSessionCookies>,
        load_error: Option<String>,
    }

    impl KeyringBackend for TestKeyring {
        fn availability(&self) -> crate::apple_auth::KeyringAvailability {
            crate::apple_auth::KeyringAvailability {
                available: self.available,
                backend: if self.available { "test" } else { "none" },
                reason: if self.available {
                    String::from("test keyring available")
                } else {
                    String::from("headless test environment without Secret Service")
                },
            }
        }

        fn store_session(
            &self,
            _account: &str,
            _cookies: &AppleSessionCookies,
        ) -> Result<(), CoreError> {
            Ok(())
        }

        fn load_session(&self, account: &str) -> Result<Option<AppleSessionCookies>, CoreError> {
            if let Some(reason) = &self.load_error {
                return Err(CoreError::KeyringUnavailable {
                    reason: reason.clone(),
                });
            }
            if !self.available {
                return Err(CoreError::KeyringUnavailable {
                    reason: self.availability().reason,
                });
            }
            Ok(self.entries.get(account).cloned())
        }

        fn clear_session(&self, _account: &str) -> Result<(), CoreError> {
            Ok(())
        }
    }

    #[test]
    fn iris_session_from_keyring_loads_full_partial_and_itctx_overrides() {
        let mut keyring = TestKeyring {
            available: true,
            ..TestKeyring::default()
        };
        keyring.entries.insert(
            String::from("full@example.test"),
            AppleSessionCookies {
                myacinfo: Some(SecretString::new("keyring_myac_secret")),
                itctx: Some(SecretString::new("keyring_itctx_secret")),
                adc_download_auth: Some(SecretString::new("keyring_adc_secret")),
            },
        );
        keyring.entries.insert(
            String::from("myac-only@example.test"),
            AppleSessionCookies {
                myacinfo: Some(SecretString::new("keyring_only_myac")),
                itctx: None,
                adc_download_auth: None,
            },
        );

        let full = IrisSession::from_keyring(&keyring, "full@example.test", None).unwrap();
        assert_eq!(full.source(), IrisSessionSource::Keyring);
        assert_eq!(full.account_name(), Some("full@example.test"));
        assert!(full.has_itctx());
        assert_eq!(
            full.cookie_header_value().expose(),
            "myacinfo=keyring_myac_secret; itctx=keyring_itctx_secret"
        );
        let full_dbg = format!("{full:?}");
        assert!(!full_dbg.contains("keyring_myac_secret"));
        assert!(!full_dbg.contains("keyring_itctx_secret"));
        assert!(!full_dbg.contains("keyring_adc_secret"));

        let full_summary = AuthMode::Iris(full).redacted_summary();
        assert_eq!(
            full_summary.session_source,
            Some(IrisSessionSource::Keyring)
        );
        assert_eq!(
            full_summary.account_name.as_deref(),
            Some("full@example.test")
        );
        assert_eq!(
            full_summary.header_preview,
            "myacinfo=[REDACTED]; itctx=[REDACTED]"
        );

        let override_itctx = SecretString::new("explicit_env_itctx");
        let overridden =
            IrisSession::from_keyring(&keyring, "full@example.test", Some(&override_itctx))
                .unwrap();
        assert_eq!(
            overridden.cookie_header_value().expose(),
            "myacinfo=keyring_myac_secret; itctx=explicit_env_itctx"
        );

        let myac_only =
            IrisSession::from_keyring(&keyring, "myac-only@example.test", None).unwrap();
        assert!(!myac_only.has_itctx());
        assert_eq!(
            myac_only.cookie_header_value().expose(),
            "myacinfo=keyring_only_myac"
        );

        let supplemented =
            IrisSession::from_keyring(&keyring, "myac-only@example.test", Some(&override_itctx))
                .unwrap();
        assert!(supplemented.has_itctx());
        assert_eq!(
            supplemented.cookie_header_value().expose(),
            "myacinfo=keyring_only_myac; itctx=explicit_env_itctx"
        );
    }

    #[test]
    fn iris_session_from_keyring_rejects_missing_partial_and_unsafe_entries() {
        let mut keyring = TestKeyring {
            available: true,
            ..TestKeyring::default()
        };
        keyring.entries.insert(
            String::from("adc-only@example.test"),
            AppleSessionCookies {
                myacinfo: None,
                itctx: None,
                adc_download_auth: Some(SecretString::new("secret_adc_only")),
            },
        );
        keyring.entries.insert(
            String::from("itctx-only@example.test"),
            AppleSessionCookies {
                myacinfo: None,
                itctx: Some(SecretString::new("secret_itctx_only")),
                adc_download_auth: None,
            },
        );
        keyring.entries.insert(
            String::from("unsafe-cookie@example.test"),
            AppleSessionCookies {
                myacinfo: Some(SecretString::new("secret_bad;injected=1")),
                itctx: None,
                adc_download_auth: None,
            },
        );

        let missing =
            IrisSession::from_keyring(&keyring, "missing@example.test", None).unwrap_err();
        assert!(matches!(missing, AuthError::KeyringSessionNotFound { .. }));
        assert!(
            missing
                .to_string()
                .contains("xtoolbox apple login --account missing@example.test")
        );

        for partial_account in ["adc-only@example.test", "itctx-only@example.test"] {
            let err = IrisSession::from_keyring(&keyring, partial_account, None).unwrap_err();
            assert!(matches!(
                err,
                AuthError::KeyringSessionIncomplete {
                    missing_cookie: "myacinfo",
                    ..
                }
            ));
            let rendered = err.to_string();
            assert!(!rendered.contains("secret_adc_only"));
            assert!(!rendered.contains("secret_itctx_only"));
        }

        let bad_cookie =
            IrisSession::from_keyring(&keyring, "unsafe-cookie@example.test", None).unwrap_err();
        assert!(matches!(
            bad_cookie,
            AuthError::InvalidCookie {
                field: "myacinfo",
                ..
            }
        ));
        assert!(!bad_cookie.to_string().contains("secret_bad"));
    }

    #[test]
    fn iris_session_from_keyring_rejects_invalid_account_headless_and_corrupt_states() {
        let available = TestKeyring {
            available: true,
            ..TestKeyring::default()
        };
        for bad_account in [
            "",
            "bad account",
            "bad\"account",
            "bad\\account",
            "bad\naccount",
        ] {
            let err = IrisSession::from_keyring(&available, bad_account, None).unwrap_err();
            assert!(matches!(err, AuthError::KeyringUnavailable { .. }));
        }

        let headless = TestKeyring {
            available: false,
            ..TestKeyring::default()
        };
        let headless_err =
            IrisSession::from_keyring(&headless, "dev@example.test", None).unwrap_err();
        assert!(matches!(headless_err, AuthError::KeyringUnavailable { .. }));
        assert!(headless_err.to_string().contains("headless"));

        let corrupt = TestKeyring {
            available: true,
            load_error: Some(String::from("invalid keyring session data")),
            ..TestKeyring::default()
        };
        let corrupt_err =
            IrisSession::from_keyring(&corrupt, "dev@example.test", None).unwrap_err();
        assert!(matches!(corrupt_err, AuthError::KeyringUnavailable { .. }));
        assert!(
            corrupt_err
                .to_string()
                .contains("invalid keyring session data")
        );
    }

    #[cfg(unix)]
    fn setup_mock_os_keyring(
        dir: &TempDir,
    ) -> (
        std::os::unix::net::UnixListener,
        crate::apple_auth::OsKeyring,
    ) {
        use std::os::unix::{fs::PermissionsExt as _, net::UnixListener};

        use crate::apple_auth::{KeyringProbeEnv, OsKeyring};

        let bus_listener = UnixListener::bind(dir.path().join("bus")).unwrap();
        let binary = if cfg!(target_os = "macos") {
            "security"
        } else {
            "secret-tool"
        };
        let script = if cfg!(target_os = "macos") {
            format!(
                "#!/bin/sh\ncd -- '{}'\ncase \"$1\" in\n  show-keychain-info) exit 0 ;;\n  -i) read -r line && printf '%s\\n' \"${{line##* }}\" > session ;;\n  find-generic-password) test -f session || exit 44; /bin/cat session ;;\n  delete-generic-password) /bin/rm -f session ;;\nesac\n",
                dir.path().display()
            )
        } else {
            format!(
                "#!/bin/sh\ncd -- '{}'\ncase \"$1\" in\n  store) /bin/cat > session ;;\n  lookup) test -f session && /bin/cat session || exit 1 ;;\n  clear) /bin/rm -f session ;;\nesac\n",
                dir.path().display()
            )
        };
        let bin_path = dir.path().join(binary);
        fs::write(&bin_path, script).unwrap();
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o700)).unwrap();

        let keyring = OsKeyring::new(
            KeyringProbeEnv {
                os: std::env::consts::OS.to_owned(),
                dbus_session_bus_address: None,
                xdg_runtime_dir: Some(dir.path().to_path_buf()),
            },
            Some(dir.path().as_os_str().to_owned()),
        );
        (bus_listener, keyring)
    }

    #[cfg(unix)]
    fn read_loopback_http_request(stream: &std::net::TcpStream) {
        use std::io::{BufRead, BufReader};

        let mut reader = BufReader::new(stream);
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
        }
        let mut req_body = vec![0u8; content_len];
        if content_len > 0 {
            Read::read_exact(&mut reader, &mut req_body).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn idmsa_login_session_persisted_in_os_keyring_loads_into_iris_session() {
        use std::io::Write;
        use std::net::TcpListener;
        use std::thread;

        use crate::apple_auth::{
            AppleCredentials, IdmsaAuthState, IdmsaClient, IdmsaConfig,
            persist_session_if_supported,
        };

        let dir = TempDir::new().unwrap();
        let (_bus_listener, keyring) = setup_mock_os_keyring(&dir);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let responses = [
                b"HTTP/1.1 409 Conflict\r\nX-Apple-ID-Session-Id: sess-9\r\nscnt: scnt-9\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec(),
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                b"HTTP/1.1 200 OK\r\nSet-Cookie: myacinfo=idmsa_saved_myac; Path=/; HttpOnly\r\nSet-Cookie: itctx=idmsa_saved_itctx; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            ];
            for body in responses {
                let (mut stream, _) = listener.accept().unwrap();
                read_loopback_http_request(&stream);
                stream.write_all(&body).unwrap();
                stream.flush().unwrap();
            }
        });

        let idmsa = IdmsaClient::new(IdmsaConfig {
            base_url: format!("http://{addr}"),
            allow_loopback_http: true,
            ..IdmsaConfig::default()
        })
        .unwrap();
        let creds = AppleCredentials {
            account_name: String::from("dev@example.test"),
            password: SecretString::new("idmsa-test-password"),
        };
        let state = idmsa.sign_in(&creds).unwrap();
        let authed = idmsa
            .submit_two_factor_code(&state, &SecretString::new("654321"))
            .unwrap();
        server.join().unwrap();

        let IdmsaAuthState::Authenticated {
            account_name,
            cookies,
        } = authed
        else {
            panic!("expected authenticated IDMSA state");
        };
        persist_session_if_supported(&keyring, &account_name, &cookies).unwrap();

        let iris = IrisSession::from_keyring(&keyring, "dev@example.test", None).unwrap();
        assert_eq!(iris.source(), IrisSessionSource::Keyring);
        assert_eq!(iris.account_name(), Some("dev@example.test"));
        assert_eq!(
            iris.cookie_header_value().expose(),
            "myacinfo=idmsa_saved_myac; itctx=idmsa_saved_itctx"
        );
    }
}
