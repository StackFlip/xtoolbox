#![forbid(unsafe_code)]

//! Core domain types, versioned component store, signed manifest verification,
//! and resumable installer for `xtoolbox`.
//!
//! `xsim` Stage 3 integration (`container_engine`, `xsim` manifest contract,
//! and Linux `simctl` / `xsim` dispatch) alongside core store & artifact services.

mod apple_archive;
pub mod apple_auth;
pub mod apple_catalog;
pub mod apple_compat;
pub mod apple_store;
pub mod archive;
pub mod artifact_downloader;
pub mod atomic;
pub mod codesign;
pub mod command_schema;
pub mod completions;
pub mod config;
pub mod dev_onboarding;
pub mod doctor;
pub mod downloader;
pub mod env_setup;
pub mod hub;
pub mod installer;
pub mod macos_host;
pub mod macos_provision;
pub mod manifest;
pub mod mcp;
pub mod mobile_asset;
pub mod paths;
pub mod project;
pub mod rpc;
mod rpc_ext;
pub mod runner;
pub mod setup;
pub mod shim;
mod source_lines;
pub mod store;
pub mod swift;
pub mod update_check;
pub mod upload;
pub mod upstream;
pub mod xcrun;
pub mod xsim;
pub mod zsync;

use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::manifest::ComponentId;

/// Canonical executable and product name.
pub const PRODUCT_NAME: &str = "xtoolbox";

/// Publishing organization name.
pub const ORG_NAME: &str = "StackFlip";

/// Public project domain.
pub const DOMAIN: &str = "xtoolbox.dev";

/// Build version compiled into the workspace.
pub const TOOLBOX_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum length of a component version string accepted on disk or in config.
///
/// `SemVer` strings with build metadata are well under 64 bytes; this bound keeps
/// directory names short and predictable across filesystems.
pub const VERSION_LEN_MAX: usize = 64;

/// Errors produced by `xtoolbox-core` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Neither an explicit override nor `HOME` was present in the environment.
    MissingHomeDir,
    /// An environment variable override was present but empty.
    EmptyPathOverride {
        /// Environment variable name whose value was empty.
        variable: &'static str,
    },
    /// An environment variable override was not an absolute path.
    RelativePathOverride {
        /// Environment variable name whose value was relative.
        variable: &'static str,
    },
    /// `XTOOLBOX_BYPASS` exceeded the fixed entry limit.
    BypassListTooLarge {
        /// Number of comma-separated entries encountered.
        entry_count: u32,
        /// Fixed upper bound permitted.
        max_entries: u32,
    },
    /// A component version string was malformed or unsafe as a path component.
    InvalidVersion {
        /// The rejected version string.
        version: String,
        /// Short explanation of why it was rejected.
        reason: &'static str,
    },
    /// A filesystem or OS I/O operation failed.
    Io {
        /// Short name of the operation that failed.
        operation: &'static str,
        /// Path associated with the operation.
        path: PathBuf,
        /// Error detail from the OS.
        message: String,
    },
    /// A bounded file read exceeded its configured byte limit.
    FileTooLarge {
        /// Path that exceeded the cap.
        path: PathBuf,
        /// Maximum allowed bytes.
        limit_bytes: u64,
    },
    /// `CONFIG/config.toml` could not be parsed.
    ConfigParse {
        /// Path to the config file.
        path: PathBuf,
        /// Parser error message.
        message: String,
    },
    /// `CONFIG/config.toml` parsed syntactically but violated a semantic rule.
    ConfigInvalid {
        /// Description of the invalid value.
        message: String,
    },
    /// JSON serialization or deserialization failed.
    Json {
        /// Human-readable context for the JSON payload.
        context: &'static str,
        /// Parser or serializer message.
        message: String,
    },
    /// Another `xtoolbox` process currently holds this component's advisory lock.
    LockContended {
        /// Component whose lock was busy.
        component: ComponentId,
        /// Lock file path.
        path: PathBuf,
    },
    /// Requested component version is not installed or lacks a valid sentinel.
    ComponentNotInstalled {
        /// Component identifier.
        component: ComponentId,
        /// Version string requested.
        version: String,
    },
    /// No active version is currently installed for the component.
    NoActiveVersion {
        /// Component identifier.
        component: ComponentId,
    },
    /// No previous version is recorded for offline rollback.
    NoRollbackTarget {
        /// Component identifier.
        component: ComponentId,
    },
    /// Installing a preview-gated component requires explicit `--preview`.
    PreviewRequired {
        /// Component identifier.
        component: ComponentId,
    },
    /// Signed manifest signature verification failed.
    ManifestSignatureInvalid {
        /// Failure detail.
        message: String,
    },
    /// Signed manifest failed schema or semantic validation.
    ManifestInvalid {
        /// Failure detail.
        message: String,
    },
    /// Running `xtoolbox` binary is older than the manifest's `min_version_to_apply`.
    MinVersionRequired {
        /// Minimum version required by the manifest.
        required: String,
        /// Current running `xtoolbox` version.
        current: String,
    },
    /// Manifest has no asset matching the current host OS and architecture.
    UnsupportedHostPlatform {
        /// Target platform key (for example `linux-x86_64`).
        asset_key: String,
        /// Component identifier.
        component: ComponentId,
    },
    /// `xtoolbox` is owned by an external package manager and refuses self-update.
    PackageManagerOwned {
        /// Detected package manager name.
        manager: &'static str,
        /// Suggested upgrade command.
        upgrade_hint: &'static str,
    },
    /// Downloading an asset or manifest failed.
    DownloadFailed {
        /// Source URL attempted.
        url: String,
        /// Error detail.
        message: String,
    },
    /// Streamed SHA-256 did not match the signed manifest.
    ChecksumMismatch {
        /// Expected lowercase hex SHA-256 digest.
        expected: String,
        /// Actual computed lowercase hex SHA-256 digest.
        actual: String,
    },
    /// Streamed byte count did not match the signed manifest.
    ByteCountMismatch {
        /// Expected exact byte size.
        expected: u64,
        /// Actual byte count observed.
        actual: u64,
    },
    /// An archive failed path-traversal, symlink, entry-count, or size validation.
    ArchiveUnsafe {
        /// Description of the rejected archive property.
        message: String,
    },
    /// Post-staging version verification failed.
    SmokeCheckFailed {
        /// Component identifier.
        component: ComponentId,
        /// Failure detail.
        message: String,
    },
    /// Feature is gated on Stage 3 (`xsim` Metal Step 2+ release contract).
    Stage3Gated {
        /// Feature name.
        feature: &'static str,
    },
    /// Destructive `implode` operation was refused for safety or missing confirmation.
    ImplodeRefused {
        /// Reason the `implode` request was refused.
        message: String,
    },
    /// Provisioning or invoking the isolated `swiftly` Swift toolchain failed.
    SwiftProvisionFailed {
        /// Failure detail.
        message: String,
    },
    /// Installing the Darwin SDK with xtool failed.
    SdkInstallFailed {
        /// Failure detail.
        message: String,
    },
    /// An Apple Artifact file failed magic, header, or archive validation.
    ArtifactInvalid {
        /// Path to the invalid artifact file.
        path: PathBuf,
        /// Explanation of why validation failed.
        message: String,
    },
    /// No Apple Artifact matched the requested hash or prefix.
    ArtifactNotFound {
        /// Requested SHA-256 hash or prefix.
        query: String,
    },
    /// An Apple Artifact hash prefix matched multiple stored blobs.
    ArtifactAmbiguous {
        /// Ambiguous hash prefix supplied by the caller.
        prefix: String,
        /// Number of matching artifacts found in `index.json`.
        match_count: u32,
    },
    /// Removing an Apple Artifact was refused because active references remain.
    ArtifactReferenced {
        /// Full lowercase hex SHA-256 of the referenced artifact.
        sha256: String,
        /// Active reference identifiers holding the artifact.
        references: Vec<String>,
    },
    /// Available disk space is below the required artifact size plus safety floor.
    InsufficientDiskSpace {
        /// Target path inspected for filesystem capacity.
        path: PathBuf,
        /// Available bytes reported by the filesystem.
        available_bytes: u64,
        /// Required bytes (`incoming + floor`).
        required_bytes: u64,
    },
    /// OS keyring / Secret Service is unavailable on this host.
    KeyringUnavailable {
        /// Explanation of why session persistence is unavailable.
        reason: String,
    },
    /// Apple Account IDMSA authentication failed or received an invalid challenge state.
    AppleAuthFailed {
        /// Auth stage where failure occurred (for example `signin` or `2fa`).
        stage: &'static str,
        /// Redacted diagnostic failure reason.
        message: String,
    },
    /// A `xtoolbox setup` step failed during execution.
    SetupStepFailed {
        /// Canonical step name.
        step: &'static str,
        /// Failure detail.
        message: String,
    },
    /// App Store distribution codesigning or signature verification failed.
    CodesignFailed {
        /// Failure detail (never contains key material or secrets).
        message: String,
    },
}

impl CoreError {
    /// Constructs a [`CoreError::Io`] with operation context and path.
    #[must_use]
    pub fn io(operation: &'static str, path: impl Into<PathBuf>, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.into(),
            message: err.to_string(),
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_error(self, formatter)
    }
}

fn write_error(err: &CoreError, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let handled = write_local_error(err, f)?
        || write_stage1_error(err, f)?
        || write_stage2_error(err, f)?
        || write_install_error(err, f)?;
    assert!(handled);
    Ok(())
}

fn write_stage1_error(err: &CoreError, f: &mut fmt::Formatter<'_>) -> Result<bool, fmt::Error> {
    match err {
        CoreError::ImplodeRefused { message } => {
            write!(f, "implode refused: {message}")?;
        }
        CoreError::SwiftProvisionFailed { message } => {
            write!(f, "isolated Swift provisioning failed: {message}")?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn write_stage2_error(err: &CoreError, f: &mut fmt::Formatter<'_>) -> Result<bool, fmt::Error> {
    match err {
        CoreError::ArtifactInvalid { path, message } => {
            write!(f, "invalid Apple artifact '{}': {message}", path.display())?;
        }
        CoreError::ArtifactNotFound { query } => {
            write!(f, "Apple artifact not found for '{query}'")?;
        }
        CoreError::ArtifactAmbiguous {
            prefix,
            match_count,
        } => {
            write!(
                f,
                "artifact hash prefix '{prefix}' is ambiguous ({match_count} matches)"
            )?;
        }
        CoreError::ArtifactReferenced { sha256, references } => write!(
            f,
            "cannot remove Apple artifact {sha256}: still referenced by {}",
            references.join(", ")
        )?,
        CoreError::InsufficientDiskSpace {
            path,
            available_bytes,
            required_bytes,
        } => write!(
            f,
            "insufficient disk space at '{}': {available_bytes} bytes available, \
             {required_bytes} bytes required",
            path.display()
        )?,
        CoreError::KeyringUnavailable { reason } => {
            write!(f, "OS keyring unavailable: {reason}")?;
        }
        CoreError::AppleAuthFailed { stage, message } => {
            write!(f, "Apple authentication failed at {stage}: {message}")?;
        }
        CoreError::SdkInstallFailed { message } => {
            write!(f, "Darwin SDK installation failed: {message}")?;
        }
        CoreError::SetupStepFailed { step, message } => {
            write!(f, "setup step '{step}' failed: {message}")?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn write_local_error(err: &CoreError, f: &mut fmt::Formatter<'_>) -> Result<bool, fmt::Error> {
    match err {
        CoreError::MissingHomeDir => {
            write!(f, "cannot determine xtoolbox directories: HOME is not set")?;
        }
        CoreError::EmptyPathOverride { variable } => {
            write!(f, "environment variable {variable} is set but empty")?;
        }
        CoreError::RelativePathOverride { variable } => {
            write!(
                f,
                "environment variable {variable} must be an absolute path"
            )?;
        }
        CoreError::BypassListTooLarge {
            entry_count,
            max_entries,
        } => {
            write!(
                f,
                "XTOOLBOX_BYPASS has {entry_count} entries, exceeding cap of {max_entries}"
            )?;
        }
        CoreError::InvalidVersion { version, reason } => {
            write!(f, "invalid version '{version}': {reason}")?;
        }
        CoreError::Io {
            operation,
            path,
            message,
        } => write!(f, "{operation} '{}': {message}", path.display())?,
        CoreError::FileTooLarge { path, limit_bytes } => write!(
            f,
            "file '{}' exceeds maximum allowed size of {limit_bytes} bytes",
            path.display()
        )?,
        CoreError::ConfigParse { path, message } => {
            write!(f, "failed to parse config '{}': {message}", path.display())?;
        }
        CoreError::ConfigInvalid { message } => write!(f, "invalid config: {message}")?,
        CoreError::Json { context, message } => write!(f, "JSON error ({context}): {message}")?,
        CoreError::LockContended { component, path } => write!(
            f,
            "component '{}' is currently locked by another process ({})",
            component.as_str(),
            path.display()
        )?,
        CoreError::ComponentNotInstalled { component, version } => write!(
            f,
            "component '{}' version '{version}' is not installed",
            component.as_str()
        )?,
        CoreError::NoActiveVersion { component } => write!(
            f,
            "no active version installed for '{}'",
            component.as_str()
        )?,
        CoreError::NoRollbackTarget { component } => write!(
            f,
            "no previous version available to roll back for '{}'",
            component.as_str()
        )?,
        _ => return Ok(false),
    }
    Ok(true)
}

fn write_install_error(err: &CoreError, f: &mut fmt::Formatter<'_>) -> Result<bool, fmt::Error> {
    match err {
        CoreError::PreviewRequired { component } => write!(
            f,
            "component '{}' is marked preview; pass --preview to opt in",
            component.as_str()
        )?,
        CoreError::ManifestSignatureInvalid { message } => {
            write!(f, "manifest signature verification failed: {message}")?;
        }
        CoreError::ManifestInvalid { message } => write!(f, "invalid manifest: {message}")?,
        CoreError::MinVersionRequired { required, current } => write!(
            f,
            "manifest requires xtoolbox >= {required} (current: {current}); re-run install.sh"
        )?,
        CoreError::UnsupportedHostPlatform {
            asset_key,
            component,
        } => write!(
            f,
            "no '{}' asset published for host platform '{asset_key}'",
            component.as_str()
        )?,
        CoreError::PackageManagerOwned {
            manager,
            upgrade_hint,
        } => write!(
            f,
            "xtoolbox is managed by {manager}; refusing self-update. Upgrade via: {upgrade_hint}"
        )?,
        CoreError::DownloadFailed { url, message } => {
            write!(f, "download failed for '{url}': {message}")?;
        }
        CoreError::ChecksumMismatch { expected, actual } => {
            write!(f, "SHA-256 mismatch: expected {expected}, got {actual}")?;
        }
        CoreError::ByteCountMismatch { expected, actual } => {
            write!(f, "byte count mismatch: expected {expected}, got {actual}")?;
        }
        CoreError::ArchiveUnsafe { message } => write!(f, "unsafe archive rejected: {message}")?,
        CoreError::SmokeCheckFailed { component, message } => write!(
            f,
            "version verification failed for '{}': {message}",
            component.as_str()
        )?,
        CoreError::Stage3Gated { feature } => write!(
            f,
            "'{feature}' is gated on Stage 3 (xsim Metal Step 2+ release contract; see ADR-001)"
        )?,
        CoreError::CodesignFailed { message } => {
            write!(f, "App Store codesign failed: {message}")?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

impl std::error::Error for CoreError {}

/// Validates that a version string is safe to use as a single directory component.
///
/// # Errors
///
/// Returns [`CoreError::InvalidVersion`] when the string is empty, too long,
/// starts with `.`, contains `..`, path separators, or non-ASCII-safe characters.
///
/// # Panics
///
/// Panics only if an internal length-bound invariant is violated.
pub fn validate_version_str(version: &str) -> Result<(), CoreError> {
    if version.is_empty() {
        return Err(CoreError::InvalidVersion {
            version: String::new(),
            reason: "version must not be empty",
        });
    }
    if version.len() > VERSION_LEN_MAX {
        return Err(CoreError::InvalidVersion {
            version: version.to_owned(),
            reason: "version exceeds 64-byte maximum",
        });
    }
    if version.starts_with('.') {
        return Err(CoreError::InvalidVersion {
            version: version.to_owned(),
            reason: "version must not start with '.'",
        });
    }
    if version.contains("..") {
        return Err(CoreError::InvalidVersion {
            version: version.to_owned(),
            reason: "version must not contain '..'",
        });
    }
    for byte in version.bytes() {
        let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+');
        if !allowed {
            return Err(CoreError::InvalidVersion {
                version: version.to_owned(),
                reason: "version contains disallowed character",
            });
        }
    }
    assert_ne!(version, "");
    assert!(version.len() <= VERSION_LEN_MAX);
    Ok(())
}

/// Returns the current UNIX timestamp in seconds (0 if system clock predates epoch).
#[must_use]
pub fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_constants_are_non_empty() {
        assert_eq!(PRODUCT_NAME, "xtoolbox");
        assert_eq!(ORG_NAME, "StackFlip");
        assert_eq!(DOMAIN, "xtoolbox.dev");
        assert_ne!(TOOLBOX_VERSION, "");
    }

    #[test]
    fn validate_version_accepts_valid_and_rejects_traversal() {
        assert!(validate_version_str("1.22.2").is_ok());
        assert!(validate_version_str("0.1.0-dev+build.42").is_ok());
        assert!(validate_version_str("6.4.0_nightly").is_ok());

        assert!(validate_version_str("").is_err());
        assert!(validate_version_str("..").is_err());
        assert!(validate_version_str(".hidden").is_err());
        assert!(validate_version_str("1.0/../2.0").is_err());
        assert!(validate_version_str("1.0/2.0").is_err());
        assert!(validate_version_str("1.0\\2.0").is_err());
        assert!(validate_version_str("1.0 2.0").is_err());
        assert!(validate_version_str(&"a".repeat(VERSION_LEN_MAX + 1)).is_err());
    }
}
