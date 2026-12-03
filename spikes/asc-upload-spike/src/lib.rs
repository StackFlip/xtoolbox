#![forbid(unsafe_code)]

//! Stage 2.2 App Store Connect `ASSET`-only `.ipa` upload spike.
//!
//! Standalone pure-Rust crate exercising bounded `.ipa` preflight, ES256 JWT
//! (`v1`) and `myacinfo` (`iris`) authentication, chunked presigned `PUT` uploads,
//! `sourceFileChecksums` commit, and bounded `buildUploads` status polling.

pub mod asc;
pub mod auth;
pub mod ipa;
