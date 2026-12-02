#![forbid(unsafe_code)]

//! Core domain types and pure contract logic for `xtoolbox`.
//!
//! Stage 0 intentionally contains zero networking, archive extraction, or
//! `xsim-linux` coupling. It establishes the canonical directory layout,
//! `argv[0]` shim dispatch, `XSIM_*` environment contract, and manifest slot
//! definitions described in ADR-001 and ADR-002.

pub mod manifest;
pub mod paths;
pub mod shim;

use std::fmt;

/// Canonical executable and product name.
pub const PRODUCT_NAME: &str = "xtoolbox";

/// Publishing organization name.
pub const ORG_NAME: &str = "StackFlip";

/// Public project domain.
pub const DOMAIN: &str = "xtoolbox.dev";

/// Build version compiled into the workspace.
pub const TOOLBOX_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Errors produced by pure Stage 0 core operations.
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
}

impl fmt::Display for CoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHomeDir => {
                write!(
                    formatter,
                    "cannot determine xtoolbox directories: HOME is not set"
                )
            }
            Self::EmptyPathOverride { variable } => {
                write!(
                    formatter,
                    "environment variable {variable} is set but empty"
                )
            }
            Self::RelativePathOverride { variable } => {
                write!(
                    formatter,
                    "environment variable {variable} must be an absolute path"
                )
            }
            Self::BypassListTooLarge {
                entry_count,
                max_entries,
            } => {
                write!(
                    formatter,
                    "XTOOLBOX_BYPASS has {entry_count} entries, exceeding cap of {max_entries}"
                )
            }
        }
    }
}

impl std::error::Error for CoreError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_constants_are_non_empty() {
        assert_eq!(PRODUCT_NAME, "xtoolbox");
        assert_eq!(ORG_NAME, "StackFlip");
        assert_eq!(DOMAIN, "xtoolbox.dev");
        assert!(!TOOLBOX_VERSION.is_empty());
    }
}
