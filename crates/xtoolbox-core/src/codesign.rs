//! Clean-room pure-Rust App Store distribution codesigning and verification.
//!
//! Signs and verifies `.app` bundles on Linux/macOS without Apple's proprietary
//! `codesign` tool:
//! - Parses & validates `.mobileprovision` CMS `SignedData` + XML plist
//!   (rejects development/ad-hoc/enterprise profiles and expired dates for
//!   App Store distribution).
//! - Builds & verifies deterministic `_CodeSignature/CodeResources` XML plists
//!   (`rules`, `rules2`, `files`, `files2` SHA-1 + SHA-256 with symlink and
//!   path-traversal refusal).
//! - Builds & verifies 64-bit Mach-O `LC_CODE_SIGNATURE` `SuperBlobs`
//!   (`0xFADE0CC0`): `CodeDirectory` (`0xFADE0C02`, version `0x20400`, 4 KiB
//!   SHA-256 page hashes + special slots `-1`, `-2`, `-3`, `-5`, `-7`),
//!   XML/DER entitlements (`0xFADE7171` / `0xFADE7172`), `Requirements`
//!   (`0xFADE0C01`), and RFC 5652 CMS `SignedData` (`0xFADE0B01`) signed with
//!   ECDSA P-256 or RSA with SHA-256.
//! - Optionally assembles a deterministic `Payload/<App>.app` `.ipa` archive.
//!
//! Secret key material is kept in zeroized memory and never appears in `Debug`,
//! logs, errors, or `--json` responses.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use p256::ecdsa::signature::{
    RandomizedSigner as _, SignatureEncoding as _, Signer as _, Verifier as _,
};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
use pem_rfc7468::decode_vec as decode_pem_vec;
use plist::{Dictionary, Value};
use rsa::{
    RsaPrivateKey, RsaPublicKey, pkcs1::DecodeRsaPrivateKey as _, pkcs1v15, rand_core::OsRng,
    traits::PublicKeyParts as _,
};
use serde::Serialize;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use zeroize::{Zeroize as _, Zeroizing};
use zip::CompressionMethod;
use zip::write::{SimpleFileOptions, ZipWriter};

use crate::archive::validate_archive_rel_path;
use crate::atomic::{
    ensure_dir, read_bounded, remove_dir_best_effort, remove_file_best_effort, write_atomic,
};
use crate::{CoreError, unix_timestamp_secs};

/// Mach-O 64-bit little-endian magic (`MH_MAGIC_64`).
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_EXECUTE: u32 = 2;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const ARM64_PAGE_ALIGN: u64 = 16_384;

/// Apple code-signature `SuperBlob` magic (`CSMAGIC_EMBEDDED_SIGNATURE`).
pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
/// Apple `CodeDirectory` blob magic (`CSMAGIC_CODEDIRECTORY`).
pub const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
/// Apple `Requirements` blob magic (`CSMAGIC_REQUIREMENTS`).
pub const CSMAGIC_REQUIREMENTS: u32 = 0xfade_0c01;
/// Apple XML embedded entitlements blob magic (`CSMAGIC_EMBEDDED_ENTITLEMENTS`).
pub const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
/// Apple DER embedded entitlements blob magic (`CSMAGIC_EMBEDDED_DER_ENTITLEMENTS`).
pub const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;
/// Apple CMS signature wrapper blob magic (`CSMAGIC_BLOBWRAPPER`).
pub const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;

const CODEDIRECTORY_VERSION: u32 = 0x0002_0400;
const CODEDIRECTORY_HEADER_LEN: usize = 88;
const CODE_SIGN_PAGE_SHIFT: u8 = 12;
const CODE_SIGN_PAGE_SIZE: usize = 4_096;
const HASH_TYPE_SHA256: u8 = 2;
const SHA256_LEN: usize = 32;
const SPECIAL_SLOT_COUNT: u32 = 7;
const CSSLOT_CODEDIRECTORY: u32 = 0;
const CSSLOT_REQUIREMENTS: u32 = 2;
const CSSLOT_ENTITLEMENTS: u32 = 5;
const CSSLOT_DER_ENTITLEMENTS: u32 = 7;
const CSSLOT_SIGNATURESLOT: u32 = 0x0001_0000;

/// Maximum `.mobileprovision` file size (4 MiB).
pub const MOBILEPROVISION_BYTES_MAX: u64 = 4 * 1024 * 1024;
/// Maximum PEM certificate or private key size (256 KiB).
pub const PEM_BYTES_MAX: u64 = 256 * 1024;
/// Maximum Mach-O binary size supported for codesign (512 MiB).
pub const MACHO_BYTES_MAX: u64 = 512 * 1024 * 1024;
/// Maximum individual resource file size hashed into `CodeResources` (256 MiB).
pub const RESOURCE_FILE_BYTES_MAX: u64 = 256 * 1024 * 1024;
/// Maximum bundle entries hashed into `CodeResources`.
pub const BUNDLE_ENTRIES_MAX: usize = 32_768;
/// Maximum bundle directory traversal depth.
pub const BUNDLE_DEPTH_MAX: usize = 32;

const OID_ID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_ID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];

/// Secret PEM wrapper that zeroizes storage on drop and redacts `Debug`.
///
/// Intentionally omits `Clone`, `Display`, and `Serialize`.
pub struct SecretPem {
    inner: Zeroizing<String>,
}

impl SecretPem {
    /// Wraps a sensitive PEM string for zeroized memory management.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self {
            inner: Zeroizing::new(value),
        }
    }

    /// Reads a PEM file with bounded size into zeroized memory.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when reading fails, the size cap is exceeded, or UTF-8 fails.
    pub fn read_file(path: &Path) -> Result<Self, CoreError> {
        let mut raw = Zeroizing::new(read_bounded(path, PEM_BYTES_MAX)?);
        let text = String::from_utf8(std::mem::take(&mut *raw)).map_err(|_| {
            codesign_err("private key PEM is not valid UTF-8 (redacted)".to_owned())
        })?;
        Ok(Self::new(text))
    }

    /// Parses the wrapped PEM as an ECDSA P-256 [`SigningKey`] (PKCS#8 or SEC1).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::CodesignFailed`] without echoing any key material.
    pub fn to_p256_signing_key(&self) -> Result<SigningKey, CoreError> {
        if let Ok(key) = SigningKey::from_pkcs8_pem(&self.inner) {
            return Ok(key);
        }
        if let Ok(secret) = p256::SecretKey::from_sec1_pem(&self.inner) {
            return Ok(SigningKey::from(secret));
        }
        Err(codesign_err(
            "failed to parse ECDSA P-256 private key PEM (expected PKCS#8 or SEC1 EC key)"
                .to_owned(),
        ))
    }
}

impl Drop for SecretPem {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SecretPem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Validated Apple App Store distribution provisioning profile metadata.
#[derive(Debug, Clone)]
pub struct ProvisioningProfile {
    /// Human-readable `AppIDName` from the profile.
    pub app_id_name: String,
    /// Team identifier strings (`TeamIdentifier`).
    pub team_identifier: Vec<String>,
    /// Application identifier prefix strings (`ApplicationIdentifierPrefix`).
    pub application_identifier_prefix: Vec<String>,
    /// Entitlements dictionary declared by the profile.
    pub entitlements: Dictionary,
    /// UNIX seconds timestamp at profile `ExpirationDate`.
    pub expiration_unix: i64,
    /// DER-encoded X.509 certificate blobs in `DeveloperCertificates`.
    pub developer_certificate_ders: Vec<Vec<u8>>,
    /// Number of `ProvisionedDevices` entries (must be `0` for App Store distribution).
    pub provisioned_devices_count: usize,
    /// Value of `ProvisionsAllDevices` (must be `false` for App Store distribution).
    pub provisions_all_devices: bool,
    /// Value of `Entitlements["get-task-allow"]` (must be `false` for App Store).
    pub get_task_allow: bool,
    /// `Entitlements["application-identifier"]`, if present.
    pub application_identifier: Option<String>,
}

/// Parameters for `sign_app_for_distribution` and CLI `xtoolbox sign`.
#[derive(Debug, Clone)]
pub struct AppSignRequest {
    /// Path to `<Name>.app` bundle directory.
    pub app_dir: PathBuf,
    /// Path to `.mobileprovision` file (or bundle-embedded copy during `--verify-only`).
    pub profile_path: PathBuf,
    /// Path to signer X.509 certificate PEM (`cert.pem`; optional under `--verify-only`).
    pub cert_path: Option<PathBuf>,
    /// Path to signer ECDSA P-256 or RSA private key PEM (`key.pem`; unused under `--verify-only`/`--dry-run`).
    pub key_path: Option<PathBuf>,
    /// Optional explicit entitlements XML plist override (validated against profile).
    pub entitlements_path: Option<PathBuf>,
    /// Optional `.ipa` output path to package `Payload/<Name>.app`.
    pub output_ipa: Option<PathBuf>,
    /// When `true`, validates inputs and emits a dry-run plan without mutating the bundle.
    pub dry_run: bool,
    /// When `true`, verifies an already-signed `.app` bundle fail-closed without signing.
    pub verify_only: bool,
    /// Deterministic clock override in UNIX seconds (`None` uses system clock).
    pub now_unix: Option<i64>,
}

/// Structured, secret-free summary emitted by App Store distribution signing/verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppSignReport {
    /// Report schema version (`1`).
    pub schema_version: u32,
    /// Execution mode: `"dry-run"`, `"signed"`, or `"verified"`.
    pub mode: String,
    /// Canonical or input `.app` directory path.
    pub app_dir: String,
    /// `CFBundleIdentifier` from `Info.plist`.
    pub bundle_identifier: String,
    /// `CFBundleExecutable` from `Info.plist`.
    pub executable_name: String,
    /// Selected Team ID embedded in `CodeDirectory`.
    pub team_identifier: String,
    /// Lowercase SHA-256 hex digest of the `CodeDirectory` blob (`CDHash`).
    pub code_directory_sha256: String,
    /// Lowercase SHA-256 hex digest of `_CodeSignature/CodeResources` (`[dry-run]` before write).
    pub code_resources_sha256: String,
    /// Number of sealed resource files in `CodeResources` `files2`.
    pub sealed_resource_count: usize,
    /// Byte length of the Mach-O `LC_CODE_SIGNATURE` `SuperBlob` (`0` in dry-run).
    pub superblob_bytes: usize,
    /// Output `.ipa` path if packaged.
    pub output_ipa: Option<String>,
    /// Whether full cryptographic and policy verification succeeded (`false` for `--dry-run`).
    pub verified: bool,
}

#[derive(Debug, Clone)]
enum DistributionPublicKey {
    Ec(VerifyingKey),
    Rsa(RsaPublicKey),
}

enum DistributionKey {
    Ec(SigningKey),
    Rsa(Box<pkcs1v15::SigningKey<Sha256>>),
}

impl DistributionPublicKey {
    fn parse(spki: &[u8]) -> Result<Self, CoreError> {
        if let Ok(key) = VerifyingKey::from_public_key_der(spki) {
            return Ok(Self::Ec(key));
        }
        let key = RsaPublicKey::from_public_key_der(spki)
            .map_err(|_| codesign_err("expected a P-256 or RSA signing certificate".to_owned()))?;
        if !(2048..=4096).contains(&key.n().bits()) {
            return Err(codesign_err(
                "RSA distribution keys must be 2048 to 4096 bits".to_owned(),
            ));
        }
        Ok(Self::Rsa(key))
    }

    fn matching_key(&self, secret: &SecretPem) -> Result<DistributionKey, CoreError> {
        match self {
            Self::Ec(public) => {
                let key = secret.to_p256_signing_key()?;
                if key.verifying_key() == public {
                    return Ok(DistributionKey::Ec(key));
                }
            }
            Self::Rsa(public) => {
                let key = RsaPrivateKey::from_pkcs8_pem(&secret.inner)
                    .or_else(|_| RsaPrivateKey::from_pkcs1_pem(&secret.inner))
                    .map_err(|_| {
                        codesign_err("expected an unencrypted PKCS#8 or PKCS#1 RSA key".to_owned())
                    })?;
                if &key.to_public_key() == public {
                    return Ok(DistributionKey::Rsa(Box::new(pkcs1v15::SigningKey::new(
                        key,
                    ))));
                }
            }
        }
        Err(codesign_err(
            "private key does not match public key in signing certificate".to_owned(),
        ))
    }

    fn verify_cms(&self, si: &mut DerCursor<'_>, data: &[u8]) -> Result<(), CoreError> {
        let invalid = || codesign_err("CMS signature verification failed".to_owned());
        match self {
            Self::Ec(key) => {
                si.expect_algorithm(OID_ECDSA_WITH_SHA256)?;
                let bytes = si.expect_tag(0x04, "SignerInfo.signature")?.value;
                let sig = Signature::from_der(bytes).map_err(|_| invalid())?;
                key.verify(data, &sig).map_err(|_| invalid())?;
            }
            Self::Rsa(key) => {
                // CMS can specify rsaEncryption with SHA-256 in digestAlgorithm
                // or the combined sha256WithRSAEncryption identifier (RFC 5754).
                let mut alg = DerCursor::new(si.expect_tag(0x30, "signatureAlgorithm")?.value);
                let oid = alg.expect_tag(0x06, "algorithm")?.value;
                if oid != OID_RSA && oid != OID_RSA_WITH_SHA256 {
                    return Err(invalid());
                }
                if !alg.is_empty() && !alg.expect_tag(0x05, "NULL")?.value.is_empty() {
                    return Err(invalid());
                }
                alg.finish()?;
                let bytes = si.expect_tag(0x04, "SignerInfo.signature")?.value;
                if bytes.len() != key.size() {
                    return Err(invalid());
                }
                let sig = pkcs1v15::Signature::try_from(bytes).map_err(|_| invalid())?;
                pkcs1v15::VerifyingKey::<Sha256>::new(key.clone())
                    .verify(data, &sig)
                    .map_err(|_| invalid())?;
            }
        }
        si.finish()
    }
}

impl DistributionKey {
    fn sign_cms(&self, data: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
        let failed = || codesign_err("could not sign CMS attributes".to_owned());
        match self {
            Self::Ec(key) => {
                let sig: Signature = key.try_sign(data).map_err(|_| failed())?;
                Ok((
                    der_seq(&der_oid(OID_ECDSA_WITH_SHA256)),
                    sig.to_der().as_bytes().to_vec(),
                ))
            }
            Self::Rsa(key) => {
                let sig = key
                    .try_sign_with_rng(&mut OsRng, data)
                    .map_err(|_| failed())?;
                let alg = der_seq(&[der_oid(OID_RSA_WITH_SHA256), der_null()].concat());
                Ok((alg, sig.to_vec()))
            }
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedCert {
    der: Vec<u8>,
    issuer_tlv: Vec<u8>,
    serial_tlv: Vec<u8>,
    verifying_key: DistributionPublicKey,
    not_after_unix: Option<i64>,
}

#[derive(Debug, Clone)]
struct BundleMeta {
    bundle_id: String,
    executable_name: String,
    executable_path: PathBuf,
    info_plist_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
struct MachoLayout {
    filetype: u32,
    ncmds: u32,
    sizeofcmds: u32,
    min_section_offset: usize,
    exec_seg_base: u64,
    exec_seg_limit: u64,
    linkedit_cmd_off: Option<usize>,
    linkedit_fileoff: u64,
    code_sig_cmd_off: Option<usize>,
    old_code_sig_off: Option<u32>,
}

#[derive(Debug, Clone)]
struct SuperBlobSlots {
    code_directory: Vec<u8>,
    requirements: Vec<u8>,
    entitlements_xml: Vec<u8>,
    entitlements_der: Vec<u8>,
    cms_signature: Vec<u8>,
}

fn codesign_err(message: String) -> CoreError {
    CoreError::CodesignFailed { message }
}

fn current_unix_i64(override_secs: Option<i64>) -> Result<i64, CoreError> {
    if let Some(secs) = override_secs {
        return Ok(secs);
    }
    i64::try_from(unix_timestamp_secs())
        .map_err(|_| codesign_err("system clock seconds overflow i64".to_owned()))
}

// ============================================================================
// DER Reader & Encoder
// ============================================================================

struct DerCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

struct DerElem<'a> {
    tag: u8,
    value: &'a [u8],
    full_tlv: &'a [u8],
}

impl<'a> DerCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    const fn is_empty(&self) -> bool {
        self.offset >= self.bytes.len()
    }

    fn finish(&self) -> Result<(), CoreError> {
        if !self.is_empty() {
            return Err(codesign_err("unexpected trailing ASN.1 data".to_owned()));
        }
        Ok(())
    }

    fn expect_algorithm(&mut self, oid: &[u8]) -> Result<(), CoreError> {
        let algorithm = self.expect_tag(0x30, "AlgorithmIdentifier")?;
        let mut fields = Self::new(algorithm.value);
        if fields.expect_tag(0x06, "algorithm")?.value != oid {
            return Err(codesign_err("unsupported CMS algorithm".to_owned()));
        }
        if oid == OID_SHA256
            && !fields.is_empty()
            && !fields.expect_tag(0x05, "NULL")?.value.is_empty()
        {
            return Err(codesign_err("invalid SHA-256 parameters".to_owned()));
        }
        fields.finish()
    }

    fn next_elem(&mut self) -> Result<DerElem<'a>, CoreError> {
        let start = self.offset;
        let tag = *self
            .bytes
            .get(self.offset)
            .ok_or_else(|| codesign_err("unexpected EOF in ASN.1 DER".to_owned()))?;
        self.offset = self.offset.saturating_add(1);
        let len = self.read_length()?;
        let val_start = self.offset;
        let val_end = val_start
            .checked_add(len)
            .ok_or_else(|| codesign_err("ASN.1 DER length overflow".to_owned()))?;
        let value = self
            .bytes
            .get(val_start..val_end)
            .ok_or_else(|| codesign_err("truncated ASN.1 DER value".to_owned()))?;
        self.offset = val_end;
        let full_tlv = self.bytes.get(start..val_end).unwrap_or(&[]);
        Ok(DerElem {
            tag,
            value,
            full_tlv,
        })
    }

    fn expect_tag(&mut self, expected_tag: u8, label: &str) -> Result<DerElem<'a>, CoreError> {
        let elem = self.next_elem()?;
        if elem.tag != expected_tag {
            return Err(codesign_err(format!(
                "ASN.1 tag mismatch for {label}: expected 0x{expected_tag:02x}, got 0x{:02x}",
                elem.tag
            )));
        }
        Ok(elem)
    }

    fn read_length(&mut self) -> Result<usize, CoreError> {
        let first = *self
            .bytes
            .get(self.offset)
            .ok_or_else(|| codesign_err("truncated ASN.1 DER length".to_owned()))?;
        self.offset = self.offset.saturating_add(1);
        if (first & 0x80) == 0 {
            return Ok(usize::from(first));
        }
        let octets = usize::from(first & 0x7f);
        if octets == 0 || octets > 4 {
            return Err(codesign_err(
                "unsupported ASN.1 DER length encoding".to_owned(),
            ));
        }
        let slice = self
            .bytes
            .get(self.offset..self.offset + octets)
            .ok_or_else(|| codesign_err("truncated ASN.1 DER multi-byte length".to_owned()))?;
        self.offset = self.offset.saturating_add(octets);
        let mut len: usize = 0;
        for &byte in slice {
            len = len.saturating_mul(256).saturating_add(usize::from(byte));
        }
        Ok(len)
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len().saturating_add(6));
    out.push(tag);
    encode_der_length(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn encode_der_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        if let Ok(byte) = u8::try_from(len) {
            out.push(byte);
        }
        return;
    }
    let bytes = (len as u64).to_be_bytes();
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let tail = bytes.get(first_nonzero..).unwrap_or(&[]);
    if let Ok(count) = u8::try_from(tail.len()) {
        out.push(0x80 | count);
        out.extend_from_slice(tail);
    }
}

fn der_seq(body: &[u8]) -> Vec<u8> {
    der_tlv(0x30, body)
}

fn der_set(body: &[u8]) -> Vec<u8> {
    der_tlv(0x31, body)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_utf8_string(text: &str) -> Vec<u8> {
    der_tlv(0x0c, text.as_bytes())
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn der_integer_u8(val: u8) -> Vec<u8> {
    vec![0x02, 0x01, val]
}

fn der_explicit(idx: u8, body: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | (idx & 0x1f), body)
}

fn der_boolean(val: bool) -> Vec<u8> {
    vec![0x01, 0x01, if val { 0xff } else { 0x00 }]
}

fn der_integer_i64(val: i64) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let mut start = 0usize;
    while start < 7 {
        let cur = raw.get(start).copied().unwrap_or(0);
        let next = raw.get(start + 1).copied().unwrap_or(0);
        if (cur == 0 && (next & 0x80) == 0) || (cur == 0xff && (next & 0x80) != 0) {
            start += 1;
        } else {
            break;
        }
    }
    der_tlv(0x02, raw.get(start..).unwrap_or(&raw))
}

fn parse_der_oid(elem: &DerElem<'_>) -> Result<Vec<u8>, CoreError> {
    if elem.tag != 0x06 {
        return Err(codesign_err(format!(
            "expected ASN.1 OID (0x06), got 0x{:02x}",
            elem.tag
        )));
    }
    Ok(elem.value.to_vec())
}

// ============================================================================
// Certificate & ASN.1 Time Parsing
// ============================================================================

/// Loads and parses a PEM-encoded X.509 certificate (`-----BEGIN CERTIFICATE-----`).
///
/// # Errors
///
/// Returns [`CoreError`] when reading, PEM decoding, or X.509 public key parsing fails.
fn load_cert_pem(path: &Path) -> Result<ParsedCert, CoreError> {
    let pem = read_bounded(path, PEM_BYTES_MAX)?;
    let (label, der) = decode_pem_vec(&pem).map_err(|err| {
        codesign_err(format!(
            "invalid certificate PEM '{}': {err}",
            path.display()
        ))
    })?;
    if label != "CERTIFICATE" {
        return Err(codesign_err(format!(
            "unexpected PEM label '{label}' in '{}'; expected CERTIFICATE",
            path.display()
        )));
    }
    parse_x509_cert_der(&der)
}

fn parse_x509_cert_der(der: &[u8]) -> Result<ParsedCert, CoreError> {
    let mut outer = DerCursor::new(der);
    let cert_seq = outer.expect_tag(0x30, "Certificate")?;
    let mut cert_fields = DerCursor::new(cert_seq.value);
    let tbs_seq = cert_fields.expect_tag(0x30, "TBSCertificate")?;
    let mut tbs = DerCursor::new(tbs_seq.value);

    let first = tbs.next_elem()?;
    let serial_elem = if first.tag == 0xa0 {
        tbs.expect_tag(0x02, "serialNumber")?
    } else if first.tag == 0x02 {
        first
    } else {
        return Err(codesign_err(
            "X.509 TBSCertificate missing serialNumber".to_owned(),
        ));
    };
    let _sig_alg = tbs.expect_tag(0x30, "signatureAlgorithm")?;
    let issuer_elem = tbs.expect_tag(0x30, "issuer")?;
    let validity_elem = tbs.expect_tag(0x30, "validity")?;
    let _subject_elem = tbs.expect_tag(0x30, "subject")?;
    let spki_elem = tbs.expect_tag(0x30, "subjectPublicKeyInfo")?;

    let not_after_unix = parse_validity_not_after(validity_elem.value);
    let verifying_key = DistributionPublicKey::parse(spki_elem.full_tlv)?;
    Ok(ParsedCert {
        der: der.to_vec(),
        issuer_tlv: issuer_elem.full_tlv.to_vec(),
        serial_tlv: serial_elem.full_tlv.to_vec(),
        verifying_key,
        not_after_unix,
    })
}

fn parse_validity_not_after(validity_bytes: &[u8]) -> Option<i64> {
    let mut cur = DerCursor::new(validity_bytes);
    let _not_before = cur.next_elem().ok()?;
    let not_after = cur.next_elem().ok()?;
    let text = std::str::from_utf8(not_after.value).ok()?;
    match not_after.tag {
        0x17 => parse_utc_time_str(text),
        0x18 => parse_generalized_time_str(text),
        _ => None,
    }
}

fn parse_utc_time_str(text: &str) -> Option<i64> {
    if text.len() < 13 || !text.ends_with('Z') {
        return None;
    }
    let yy: i64 = text.get(0..2)?.parse().ok()?;
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    let month: u32 = text.get(2..4)?.parse().ok()?;
    let day: u32 = text.get(4..6)?.parse().ok()?;
    let hour: u32 = text.get(6..8)?.parse().ok()?;
    let min: u32 = text.get(8..10)?.parse().ok()?;
    let sec: u32 = text.get(10..12)?.parse().ok()?;
    ymdhms_to_unix(year, month, day, hour, min, sec)
}

fn parse_generalized_time_str(text: &str) -> Option<i64> {
    if text.len() < 15 || !text.ends_with('Z') {
        return None;
    }
    let year: i64 = text.get(0..4)?.parse().ok()?;
    let month: u32 = text.get(4..6)?.parse().ok()?;
    let day: u32 = text.get(6..8)?.parse().ok()?;
    let hour: u32 = text.get(8..10)?.parse().ok()?;
    let min: u32 = text.get(10..12)?.parse().ok()?;
    let sec: u32 = text.get(12..14)?.parse().ok()?;
    ymdhms_to_unix(year, month, day, hour, min, sec)
}

fn ymdhms_to_unix(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let mut y = year;
    let m = i64::from(month);
    if m <= 2 {
        y -= 1;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))
}

fn plist_date_to_unix(date: &plist::Date) -> Result<i64, CoreError> {
    let sys_time: SystemTime = (*date).into();
    match sys_time.duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_secs())
            .map_err(|_| codesign_err("profile ExpirationDate overflows i64".to_owned())),
        Err(err) => {
            let before = i64::try_from(err.duration().as_secs())
                .map_err(|_| codesign_err("profile ExpirationDate underflows i64".to_owned()))?;
            Ok(-before)
        }
    }
}

// ============================================================================
// .mobileprovision CMS Parsing & App Store Distribution Policy
// ============================================================================

/// Parses a `.mobileprovision` CMS envelope and validates App Store distribution rules.
///
/// Rejects expired profiles, profiles lacking required metadata, development/ad-hoc
/// profiles carrying `ProvisionedDevices`, enterprise `ProvisionsAllDevices` profiles,
/// and `get-task-allow == true` debuggable entitlements.
///
/// # Errors
///
/// Returns [`CoreError::CodesignFailed`] or [`CoreError::Io`] on malformed CMS data,
/// invalid XML plist fields, or policy violations.
pub fn parse_and_validate_mobileprovision(
    path: &Path,
    expected_bundle_id: Option<&str>,
    signer_cert_der: Option<&[u8]>,
    now_unix: Option<i64>,
) -> Result<ProvisioningProfile, CoreError> {
    let cms_bytes = read_bounded(path, MOBILEPROVISION_BYTES_MAX)?;
    validate_profile_bytes(&cms_bytes, expected_bundle_id, signer_cert_der, now_unix)
}

fn validate_profile_bytes(
    cms_bytes: &[u8],
    expected_bundle_id: Option<&str>,
    signer_cert_der: Option<&[u8]>,
    now_unix: Option<i64>,
) -> Result<ProvisioningProfile, CoreError> {
    let (sd, mut eci) = parse_cms_signed_data(cms_bytes)?;
    let econtent = eci.expect_tag(0xa0, "encapContentInfo.eContent [0]")?;
    eci.finish()?;
    let plist_bytes = collect_octet_strings(econtent.value)?;
    // This checks integrity against the embedded signer, not Apple root trust.
    verify_cms_signer(sd, &plist_bytes)?;
    let value = Value::from_reader_xml(Cursor::new(&plist_bytes))
        .map_err(|err| codesign_err(format!("invalid profile XML plist: {err}")))?;
    let dict = value
        .as_dictionary()
        .ok_or_else(|| codesign_err("profile plist must be a dictionary".to_owned()))?;
    let profile = decode_profile_dictionary(dict)?;
    validate_profile_distribution_policy(&profile, expected_bundle_id, signer_cert_der, now_unix)?;
    Ok(profile)
}

fn parse_cms_signed_data(cms_bytes: &[u8]) -> Result<(DerCursor<'_>, DerCursor<'_>), CoreError> {
    let mut root = DerCursor::new(cms_bytes);
    let content_info = root.expect_tag(0x30, "CMS ContentInfo")?;
    root.finish()?;
    let mut ci = DerCursor::new(content_info.value);
    let ct_oid = parse_der_oid(&ci.next_elem()?)?;
    if ct_oid != OID_ID_SIGNED_DATA {
        return Err(codesign_err(
            "CMS ContentInfo is not id-signedData (1.2.840.113549.1.7.2)".to_owned(),
        ));
    }
    let content_box = ci.expect_tag(0xa0, "SignedData [0]")?;
    ci.finish()?;
    let mut cb = DerCursor::new(content_box.value);
    let signed_data = cb.expect_tag(0x30, "SignedData")?;
    cb.finish()?;
    let mut sd = DerCursor::new(signed_data.value);
    let _version = sd.expect_tag(0x02, "SignedData.version")?;
    let mut algorithms = DerCursor::new(sd.expect_tag(0x31, "SignedData.digestAlgorithms")?.value);
    algorithms.expect_algorithm(OID_SHA256)?;
    algorithms.finish()?;
    let encap_seq = sd.expect_tag(0x30, "encapContentInfo")?;

    let mut eci = DerCursor::new(encap_seq.value);
    let eci_oid = parse_der_oid(&eci.next_elem()?)?;
    if eci_oid != OID_ID_DATA {
        return Err(codesign_err(
            "CMS encapContentInfo is not id-data (1.2.840.113549.1.7.1)".to_owned(),
        ));
    }
    Ok((sd, eci))
}

fn collect_octet_strings(bytes: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut cur = DerCursor::new(bytes);
    let first = cur.next_elem()?;
    cur.finish()?;
    if first.tag == 0x04 {
        return Ok(first.value.to_vec());
    }
    if first.tag == 0x24 {
        let mut out = Vec::new();
        let mut inner = DerCursor::new(first.value);
        while !inner.is_empty() {
            let chunk = inner.expect_tag(0x04, "constructed OCTET STRING chunk")?;
            out.extend_from_slice(chunk.value);
        }
        return Ok(out);
    }
    Err(codesign_err(format!(
        "unexpected CMS eContent tag 0x{:02x} (expected OCTET STRING)",
        first.tag
    )))
}

fn decode_profile_dictionary(dict: &Dictionary) -> Result<ProvisioningProfile, CoreError> {
    let app_id_name = read_non_empty_string(dict, "AppIDName")?;
    let team_identifier = read_non_empty_string_array(dict, "TeamIdentifier")?;
    let app_prefix = read_non_empty_string_array(dict, "ApplicationIdentifierPrefix")?;
    let entitlements = dict
        .get("Entitlements")
        .and_then(Value::as_dictionary)
        .cloned()
        .ok_or_else(|| {
            codesign_err("provisioning profile missing Entitlements dictionary".to_owned())
        })?;
    let exp_date = dict
        .get("ExpirationDate")
        .and_then(Value::as_date)
        .ok_or_else(|| codesign_err("provisioning profile missing ExpirationDate".to_owned()))?;
    let expiration_unix = plist_date_to_unix(&exp_date)?;
    let developer_certificate_ders = read_cert_array(dict)?;
    let provisioned_devices_count = dict
        .get("ProvisionedDevices")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let provisions_all_devices = dict
        .get("ProvisionsAllDevices")
        .and_then(Value::as_boolean)
        .unwrap_or(false);
    let get_task_allow = entitlements
        .get("get-task-allow")
        .and_then(Value::as_boolean)
        .unwrap_or(false);
    let application_identifier = entitlements
        .get("application-identifier")
        .and_then(Value::as_string)
        .map(str::to_owned);

    Ok(ProvisioningProfile {
        app_id_name,
        team_identifier,
        application_identifier_prefix: app_prefix,
        entitlements,
        expiration_unix,
        developer_certificate_ders,
        provisioned_devices_count,
        provisions_all_devices,
        get_task_allow,
        application_identifier,
    })
}

fn read_non_empty_string(dict: &Dictionary, key: &str) -> Result<String, CoreError> {
    let val = dict
        .get(key)
        .and_then(Value::as_string)
        .map_or("", str::trim);
    if val.is_empty() {
        return Err(codesign_err(format!(
            "provisioning profile missing non-empty '{key}'"
        )));
    }
    Ok(val.to_owned())
}

fn read_non_empty_string_array(dict: &Dictionary, key: &str) -> Result<Vec<String>, CoreError> {
    let arr = dict
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| codesign_err(format!("provisioning profile missing '{key}' array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(s) = item.as_string().map(str::trim).filter(|s| !s.is_empty()) {
            out.push(s.to_owned());
        }
    }
    if out.is_empty() {
        return Err(codesign_err(format!(
            "provisioning profile '{key}' array must contain at least one identifier"
        )));
    }
    Ok(out)
}

fn read_cert_array(dict: &Dictionary) -> Result<Vec<Vec<u8>>, CoreError> {
    let arr = dict
        .get("DeveloperCertificates")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            codesign_err("provisioning profile missing DeveloperCertificates".to_owned())
        })?;
    let mut certs = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(bytes) = item.as_data() else {
            return Err(codesign_err(
                "DeveloperCertificates entry must be plist <data>".to_owned(),
            ));
        };
        if !bytes.is_empty() {
            certs.push(bytes.to_vec());
        }
    }
    if certs.is_empty() {
        return Err(codesign_err(
            "DeveloperCertificates array must contain at least one certificate".to_owned(),
        ));
    }
    Ok(certs)
}

fn validate_profile_distribution_policy(
    profile: &ProvisioningProfile,
    expected_bundle_id: Option<&str>,
    signer_cert_der: Option<&[u8]>,
    now_unix: Option<i64>,
) -> Result<(), CoreError> {
    let now = current_unix_i64(now_unix)?;
    if profile.expiration_unix <= now {
        return Err(codesign_err(format!(
            "provisioning profile expired at UNIX {0} (current UNIX {now})",
            profile.expiration_unix
        )));
    }
    if profile.provisioned_devices_count > 0 {
        return Err(codesign_err(
            "development/ad-hoc provisioning profile (contains ProvisionedDevices) is rejected for App Store distribution"
                .to_owned(),
        ));
    }
    if profile.provisions_all_devices {
        return Err(codesign_err(
            "enterprise provisioning profile (ProvisionsAllDevices=true) is rejected for App Store distribution"
                .to_owned(),
        ));
    }
    if profile.get_task_allow {
        return Err(codesign_err(
            "profile entitlement get-task-allow=true is forbidden for App Store distribution"
                .to_owned(),
        ));
    }
    if let Some(bundle_id) = expected_bundle_id {
        verify_profile_app_id_matches(profile, bundle_id)?;
    }
    if let Some(cert_der) = signer_cert_der
        && !profile
            .developer_certificate_ders
            .iter()
            .any(|cand| cand.as_slice() == cert_der)
    {
        return Err(codesign_err(
            "signing certificate is not listed in profile DeveloperCertificates".to_owned(),
        ));
    }
    Ok(())
}

fn verify_profile_app_id_matches(
    profile: &ProvisioningProfile,
    bundle_id: &str,
) -> Result<(), CoreError> {
    let Some(app_id) = profile.application_identifier.as_deref() else {
        return Ok(());
    };
    let mut matched = false;
    for prefix in &profile.application_identifier_prefix {
        let exact = format!("{prefix}.{bundle_id}");
        let wildcard = format!("{prefix}.*");
        if app_id == exact || app_id == wildcard {
            matched = true;
            break;
        }
    }
    if !matched {
        return Err(codesign_err(format!(
            "profile application-identifier '{app_id}' does not match CFBundleIdentifier '{bundle_id}'"
        )));
    }
    Ok(())
}

// ============================================================================
// Bundle Inspection & Deterministic _CodeSignature/CodeResources
// ============================================================================

fn read_bundle_metadata(app_dir: &Path) -> Result<BundleMeta, CoreError> {
    let dir_meta = fs::symlink_metadata(app_dir)
        .map_err(|err| CoreError::io("inspect .app bundle", app_dir, &err))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(codesign_err(format!(
            "'{}' must be a non-symlink directory .app bundle",
            app_dir.display()
        )));
    }
    let info_path = app_dir.join("Info.plist");
    let info_meta = fs::symlink_metadata(&info_path)
        .map_err(|err| CoreError::io("inspect Info.plist", &info_path, &err))?;
    if info_meta.file_type().is_symlink() || !info_meta.is_file() {
        return Err(codesign_err(format!(
            "Info.plist '{}' must be a regular file (symlinks rejected)",
            info_path.display()
        )));
    }
    let info_plist_bytes = read_bounded(&info_path, 4 * 1024 * 1024)?;
    let info_val = Value::from_reader_xml(Cursor::new(&info_plist_bytes))
        .or_else(|_| Value::from_reader(Cursor::new(&info_plist_bytes)))
        .map_err(|err| {
            codesign_err(format!(
                "invalid Info.plist '{}': {err}",
                info_path.display()
            ))
        })?;
    let info_dict = info_val
        .as_dictionary()
        .ok_or_else(|| codesign_err("Info.plist root must be a dictionary".to_owned()))?;
    let bundle_id = read_non_empty_string(info_dict, "CFBundleIdentifier")?;
    let executable_name = read_non_empty_string(info_dict, "CFBundleExecutable")?;
    validate_archive_rel_path(Path::new(&executable_name))?;
    let executable_path = app_dir.join(&executable_name);
    let exe_meta = fs::symlink_metadata(&executable_path)
        .map_err(|err| CoreError::io("inspect bundle executable", &executable_path, &err))?;
    if exe_meta.file_type().is_symlink() || !exe_meta.is_file() {
        return Err(codesign_err(format!(
            "CFBundleExecutable '{}' must be a regular non-symlink Mach-O file",
            executable_path.display()
        )));
    }
    Ok(BundleMeta {
        bundle_id,
        executable_name,
        executable_path,
        info_plist_bytes,
    })
}

fn should_skip_code_resource(rel_path: &str, executable_name: &str) -> bool {
    rel_path == "_CodeSignature"
        || rel_path.starts_with("_CodeSignature/")
        || rel_path == "Info.plist"
        || rel_path == executable_name
}

type ResourceDigestMap = BTreeMap<String, ([u8; 20], [u8; 32])>;

fn collect_bundle_resource_hashes(
    app_dir: &Path,
    executable_name: &str,
) -> Result<ResourceDigestMap, CoreError> {
    let mut out = BTreeMap::new();
    for (name, meta) in bundle_entries(app_dir)? {
        if meta.is_file() && !should_skip_code_resource(&name, executable_name) {
            let digests = hash_resource_file_sha1_sha256(&app_dir.join(&name))?;
            out.insert(name, digests);
        }
    }
    Ok(out)
}

// Signing, sealing and packaging must agree on the set of permitted files.
// Ordered relative paths put each directory before its children when copying.
fn bundle_entries(root: &Path) -> Result<BTreeMap<String, fs::Metadata>, CoreError> {
    let mut entries = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let children =
            fs::read_dir(&dir).map_err(|err| CoreError::io("read bundle dir", &dir, &err))?;
        for child in children {
            if entries.len() >= BUNDLE_ENTRIES_MAX {
                return Err(codesign_err("app bundle entry limit exceeded".to_owned()));
            }
            let path = child
                .map_err(|err| CoreError::io("read bundle entry", &dir, &err))?
                .path();
            let rel = path
                .strip_prefix(root)
                .map_err(|_| codesign_err("bundle child escaped root".to_owned()))?;
            if rel.components().count() > BUNDLE_DEPTH_MAX {
                return Err(codesign_err("app bundle nesting depth exceeded".to_owned()));
            }
            let name = sanitize_bundle_rel_path(rel)?;
            let meta = fs::symlink_metadata(&path)
                .map_err(|err| CoreError::io("inspect bundle entry", &path, &err))?;
            if meta.is_dir() {
                pending.push(path);
            } else if !meta.is_file() {
                return Err(codesign_err(format!(
                    "symlink or special file in bundle: '{name}'"
                )));
            }
            entries.insert(name, meta);
        }
    }
    Ok(entries)
}

fn sanitize_bundle_rel_path(rel: &Path) -> Result<String, CoreError> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(codesign_err(format!(
                "invalid path component in bundle path '{}'",
                rel.display()
            )));
        };
        let utf8 = seg
            .to_str()
            .ok_or_else(|| codesign_err("non-UTF-8 path inside .app bundle".to_owned()))?;
        parts.push(utf8);
    }
    let joined = parts.join("/");
    validate_archive_rel_path(Path::new(&joined))?;
    Ok(joined)
}

fn hash_resource_file_sha1_sha256(path: &Path) -> Result<([u8; 20], [u8; 32]), CoreError> {
    let mut file =
        File::open(path).map_err(|err| CoreError::io("open bundle resource", path, &err))?;
    let mut sha1 = Sha1::new();
    let mut sha256 = Sha256::new();
    let mut buf = vec![0u8; 65_536];
    let mut total: u64 = 0;
    loop {
        let got = file
            .read(&mut buf)
            .map_err(|err| CoreError::io("read bundle resource", path, &err))?;
        if got == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(got).unwrap_or(u64::MAX));
        if total > RESOURCE_FILE_BYTES_MAX {
            return Err(codesign_err(format!(
                "resource '{}' exceeds {RESOURCE_FILE_BYTES_MAX}-byte cap",
                path.display()
            )));
        }
        let chunk = buf.get(..got).unwrap_or(&[]);
        sha1.update(chunk);
        sha256.update(chunk);
    }
    let mut out1 = [0u8; 20];
    let mut out2 = [0u8; 32];
    out1.copy_from_slice(&sha1.finalize());
    out2.copy_from_slice(&sha256.finalize());
    Ok((out1, out2))
}

fn build_code_resources_xml(hashes: &ResourceDigestMap) -> Result<Vec<u8>, CoreError> {
    let mut files = Dictionary::new();
    let mut files2 = Dictionary::new();
    for (rel_path, (sha1_raw, sha256_raw)) in hashes {
        files.insert(rel_path.clone(), Value::Data(sha1_raw.to_vec()));
        let mut entry = Dictionary::new();
        entry.insert(String::from("hash"), Value::Data(sha1_raw.to_vec()));
        entry.insert(String::from("hash2"), Value::Data(sha256_raw.to_vec()));
        files2.insert(rel_path.clone(), Value::Dictionary(entry));
    }

    let mut root = Dictionary::new();
    root.insert(String::from("files"), Value::Dictionary(files));
    root.insert(String::from("files2"), Value::Dictionary(files2));
    root.insert(String::from("rules"), Value::Dictionary(build_rules_v1()));
    root.insert(String::from("rules2"), Value::Dictionary(build_rules_v2()));

    let mut out = Vec::new();
    Value::Dictionary(root)
        .to_writer_xml(&mut out)
        .map_err(|err| codesign_err(format!("failed to encode CodeResources plist: {err}")))?;
    Ok(out)
}

fn build_rules_v1() -> Dictionary {
    let mut rules = Dictionary::new();
    rules.insert(String::from("^.*"), Value::Boolean(true));
    rules.insert(
        String::from("^.*\\.lproj/"),
        rule_dict(false, Some(1_000), true),
    );
    rules.insert(
        String::from("^Base\\.lproj/"),
        rule_dict(false, Some(1_010), false),
    );
    rules.insert(String::from("^version\\.plist$"), Value::Boolean(true));
    rules
}

fn build_rules_v2() -> Dictionary {
    let mut rules = Dictionary::new();
    rules.insert(String::from("^.*"), Value::Boolean(true));
    rules.insert(
        String::from("^.*\\.lproj/"),
        rule_dict(false, Some(1_000), true),
    );
    rules.insert(
        String::from("^Base\\.lproj/"),
        rule_dict(false, Some(1_010), false),
    );
    rules.insert(
        String::from("^Info\\.plist$"),
        rule_dict(true, Some(20), false),
    );
    rules.insert(String::from("^PkgInfo$"), rule_dict(true, Some(20), false));
    rules.insert(
        String::from("^_CodeSignature$"),
        rule_dict(true, Some(80), false),
    );
    rules
}

fn rule_dict(omit: bool, weight: Option<i64>, optional: bool) -> Value {
    let mut d = Dictionary::new();
    if omit {
        d.insert(String::from("omit"), Value::Boolean(true));
    }
    if optional {
        d.insert(String::from("optional"), Value::Boolean(true));
    }
    if let Some(w) = weight {
        d.insert(String::from("weight"), Value::Integer(w.into()));
    }
    Value::Dictionary(d)
}

fn verify_code_resources_bytes(
    app_dir: &Path,
    executable_name: &str,
    raw_xml: &[u8],
) -> Result<usize, CoreError> {
    let parsed = Value::from_reader_xml(Cursor::new(raw_xml))
        .map_err(|err| codesign_err(format!("invalid _CodeSignature/CodeResources XML: {err}")))?;
    let root = parsed
        .as_dictionary()
        .ok_or_else(|| codesign_err("CodeResources root must be a dictionary".to_owned()))?;
    let files2 = root
        .get("files2")
        .and_then(Value::as_dictionary)
        .ok_or_else(|| codesign_err("CodeResources missing 'files2' dictionary".to_owned()))?;

    let actual_files = collect_bundle_resource_hashes(app_dir, executable_name)?;
    let mut expected_paths = BTreeSet::new();
    for (rel_path, entry_val) in files2 {
        validate_archive_rel_path(Path::new(rel_path))?;
        expected_paths.insert(rel_path.clone());
        let entry = entry_val.as_dictionary().ok_or_else(|| {
            codesign_err(format!("CodeResources files2['{rel_path}'] must be dict"))
        })?;
        let sealed_sha256 = entry
            .get("hash2")
            .and_then(Value::as_data)
            .ok_or_else(|| codesign_err(format!("CodeResources '{rel_path}' missing hash2")))?;
        let (_, actual_sha256) = actual_files.get(rel_path).ok_or_else(|| {
            codesign_err(format!("sealed resource missing from bundle: '{rel_path}'"))
        })?;
        if sealed_sha256 != actual_sha256.as_slice() {
            return Err(codesign_err(format!(
                "SHA-256 mismatch for sealed resource '{rel_path}'"
            )));
        }
    }
    for rel_path in actual_files.keys() {
        if !expected_paths.contains(rel_path) {
            return Err(codesign_err(format!(
                "unsealed file present in app bundle: '{rel_path}'"
            )));
        }
    }
    Ok(actual_files.len())
}

// ============================================================================
// Entitlements (XML + DER), CodeDirectory, CMS SignedData, SuperBlob
// ============================================================================

fn load_and_merge_entitlements(
    profile: &ProvisioningProfile,
    override_path: Option<&Path>,
) -> Result<Dictionary, CoreError> {
    let mut merged = profile.entitlements.clone();
    if let Some(path) = override_path {
        let bytes = read_bounded(path, 1024 * 1024)?;
        let parsed = Value::from_reader_xml(Cursor::new(&bytes)).map_err(|err| {
            codesign_err(format!(
                "invalid entitlements plist '{}': {err}",
                path.display()
            ))
        })?;
        let explicit = parsed
            .as_dictionary()
            .ok_or_else(|| codesign_err("entitlements plist must be a dictionary".to_owned()))?;
        if explicit
            .get("get-task-allow")
            .and_then(Value::as_boolean)
            .unwrap_or(false)
        {
            return Err(codesign_err(
                "get-task-allow=true in explicit entitlements is forbidden for App Store distribution"
                    .to_owned(),
            ));
        }
        for (k, v) in explicit {
            if let Some(allowed) = profile.entitlements.get(k)
                && allowed != v
                && k != "aps-environment"
            {
                return Err(codesign_err(format!(
                    "entitlement '{k}' contradicts provisioning profile entitlement"
                )));
            }
            merged.insert(k.clone(), v.clone());
        }
    }
    Ok(merged)
}

fn wrap_cs_blob(magic: u32, payload: &[u8]) -> Result<Vec<u8>, CoreError> {
    let total_len = payload
        .len()
        .checked_add(8)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| codesign_err("code signature blob exceeds u32 length".to_owned()))?;
    let mut out = Vec::with_capacity(payload.len().saturating_add(8));
    out.extend_from_slice(&magic.to_be_bytes());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn encode_xml_entitlements_blob(dict: &Dictionary) -> Result<Vec<u8>, CoreError> {
    let mut xml = Vec::new();
    Value::Dictionary(dict.clone())
        .to_writer_xml(&mut xml)
        .map_err(|err| codesign_err(format!("failed to serialize XML entitlements: {err}")))?;
    wrap_cs_blob(CSMAGIC_EMBEDDED_ENTITLEMENTS, &xml)
}

fn encode_der_entitlements_blob(dict: &Dictionary) -> Result<Vec<u8>, CoreError> {
    let payload = encode_der_dict_value(dict)?;
    wrap_cs_blob(CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, &payload)
}

fn encode_der_dict_value(dict: &Dictionary) -> Result<Vec<u8>, CoreError> {
    let mut sorted_keys: Vec<&String> = dict.keys().collect();
    sorted_keys.sort();
    let mut entries = Vec::new();
    for key in sorted_keys {
        let val = dict
            .get(key)
            .ok_or_else(|| codesign_err("entitlement key disappeared".to_owned()))?;
        let mut pair = der_utf8_string(key);
        pair.extend_from_slice(&encode_der_plist_value(val)?);
        entries.extend_from_slice(&der_seq(&pair));
    }
    Ok(der_seq(&entries))
}

fn encode_der_plist_value(value: &Value) -> Result<Vec<u8>, CoreError> {
    match value {
        Value::Boolean(b) => Ok(der_boolean(*b)),
        Value::String(s) => Ok(der_utf8_string(s)),
        Value::Integer(num) => {
            let signed = num
                .as_signed()
                .ok_or_else(|| codesign_err("integer entitlement overflows i64".to_owned()))?;
            Ok(der_integer_i64(signed))
        }
        Value::Array(items) => {
            let mut body = Vec::new();
            for item in items {
                body.extend_from_slice(&encode_der_plist_value(item)?);
            }
            Ok(der_seq(&body))
        }
        Value::Dictionary(sub) => encode_der_dict_value(sub),
        other => Err(codesign_err(format!(
            "unsupported plist value type in DER entitlements: {other:?}"
        ))),
    }
}

fn encode_empty_requirements_blob() -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&CSMAGIC_REQUIREMENTS.to_be_bytes());
    out.extend_from_slice(&12u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

#[derive(Clone, Copy)]
struct CodeDirectoryParams<'a> {
    bundle_id: &'a str,
    team_id: &'a str,
    code_limit: u32,
    exec_seg_base: u64,
    exec_seg_limit: u64,
    exec_seg_flags: u64,
}

// The signature headers need the final length before any executable pages can be hashed.
fn build_code_directory_prefix(
    params: &CodeDirectoryParams<'_>,
    special_digests: &[[u8; SHA256_LEN]; SPECIAL_SLOT_COUNT as usize],
) -> Result<(Vec<u8>, usize), CoreError> {
    let code_limit_usize = usize::try_from(params.code_limit)
        .map_err(|_| codesign_err("codeLimit exceeds usize".to_owned()))?;
    let n_code_slots = code_limit_usize.div_ceil(CODE_SIGN_PAGE_SIZE);
    let n_code_slots_u32 = u32::try_from(n_code_slots)
        .map_err(|_| codesign_err("code slot count exceeds u32".to_owned()))?;

    let ident_bytes = params.bundle_id.as_bytes();
    let team_bytes = params.team_id.as_bytes();
    let ident_off = CODEDIRECTORY_HEADER_LEN;
    let team_off = ident_off
        .saturating_add(ident_bytes.len())
        .saturating_add(1);
    let special_start = team_off.saturating_add(team_bytes.len()).saturating_add(1);
    let hash_off = special_start.saturating_add((SPECIAL_SLOT_COUNT as usize) * SHA256_LEN);
    let total_len = hash_off.saturating_add(n_code_slots.saturating_mul(SHA256_LEN));
    let total_len_u32 = u32::try_from(total_len)
        .map_err(|_| codesign_err("CodeDirectory exceeds u32 length".to_owned()))?;

    let mut cd = Vec::with_capacity(total_len);
    write_codedir_header(
        &mut cd,
        total_len_u32,
        hash_off,
        ident_off,
        team_off,
        n_code_slots_u32,
        params,
    )?;
    cd.extend_from_slice(ident_bytes);
    cd.push(0);
    cd.extend_from_slice(team_bytes);
    cd.push(0);
    for slot in special_digests {
        cd.extend_from_slice(slot);
    }
    Ok((cd, total_len))
}

fn write_codedir_header(
    cd: &mut Vec<u8>,
    total_len: u32,
    hash_off: usize,
    ident_off: usize,
    team_off: usize,
    n_code_slots: u32,
    params: &CodeDirectoryParams<'_>,
) -> Result<(), CoreError> {
    let hash_off_u32 =
        u32::try_from(hash_off).map_err(|_| codesign_err("hashOffset overflows u32".to_owned()))?;
    let ident_off_u32 = u32::try_from(ident_off)
        .map_err(|_| codesign_err("identOffset overflows u32".to_owned()))?;
    let team_off_u32 =
        u32::try_from(team_off).map_err(|_| codesign_err("teamOffset overflows u32".to_owned()))?;

    cd.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    cd.extend_from_slice(&total_len.to_be_bytes());
    cd.extend_from_slice(&CODEDIRECTORY_VERSION.to_be_bytes());
    cd.extend_from_slice(&0u32.to_be_bytes());
    cd.extend_from_slice(&hash_off_u32.to_be_bytes());
    cd.extend_from_slice(&ident_off_u32.to_be_bytes());
    cd.extend_from_slice(&SPECIAL_SLOT_COUNT.to_be_bytes());
    cd.extend_from_slice(&n_code_slots.to_be_bytes());
    cd.extend_from_slice(&params.code_limit.to_be_bytes());
    cd.push(u8::try_from(SHA256_LEN).unwrap_or(32));
    cd.push(HASH_TYPE_SHA256);
    cd.push(0);
    cd.push(CODE_SIGN_PAGE_SHIFT);
    cd.extend_from_slice(&0u32.to_be_bytes());
    cd.extend_from_slice(&0u32.to_be_bytes());
    cd.extend_from_slice(&team_off_u32.to_be_bytes());
    cd.extend_from_slice(&0u32.to_be_bytes());
    cd.extend_from_slice(&0u64.to_be_bytes());
    cd.extend_from_slice(&params.exec_seg_base.to_be_bytes());
    cd.extend_from_slice(&params.exec_seg_limit.to_be_bytes());
    cd.extend_from_slice(&params.exec_seg_flags.to_be_bytes());
    Ok(())
}

fn build_cms_signature_blob(
    code_directory: &[u8],
    cert: &ParsedCert,
    signing_key: &DistributionKey,
) -> Result<Vec<u8>, CoreError> {
    let cd_digest = Sha256::digest(code_directory);
    let signed_attrs_inner = build_signed_attrs_inner(&cd_digest);
    let attrs_set_for_signing = der_set(&signed_attrs_inner);
    let (algorithm, signature) = signing_key.sign_cms(&attrs_set_for_signing)?;
    let sha256_alg = der_seq(&[der_oid(OID_SHA256), der_null()].concat());
    let sid = der_seq(&[cert.issuer_tlv.as_slice(), cert.serial_tlv.as_slice()].concat());
    let signer_info = der_seq(
        &[
            der_integer_u8(1),
            sid,
            sha256_alg.clone(),
            der_explicit(0, &signed_attrs_inner),
            algorithm,
            der_octet_string(&signature),
        ]
        .concat(),
    );
    let encap = der_seq(&der_oid(OID_ID_DATA));
    let signed_data = der_seq(
        &[
            der_integer_u8(1),
            der_set(&sha256_alg),
            encap,
            der_explicit(0, &cert.der),
            der_set(&signer_info),
        ]
        .concat(),
    );
    let content_info =
        der_seq(&[der_oid(OID_ID_SIGNED_DATA), der_explicit(0, &signed_data)].concat());
    wrap_cs_blob(CSMAGIC_BLOBWRAPPER, &content_info)
}

fn build_signed_attrs_inner(cd_digest: &[u8]) -> Vec<u8> {
    let attr_ct = der_seq(&[der_oid(OID_CONTENT_TYPE), der_set(&der_oid(OID_ID_DATA))].concat());
    let attr_md = der_seq(
        &[
            der_oid(OID_MESSAGE_DIGEST),
            der_set(&der_octet_string(cd_digest)),
        ]
        .concat(),
    );
    let mut attrs = [attr_ct, attr_md];
    attrs.sort();
    attrs.concat()
}

fn verify_cms_signature_blob(
    cms_blob: &[u8],
    code_directory: &[u8],
) -> Result<ParsedCert, CoreError> {
    let wrapper_payload = unwrap_cs_blob(cms_blob, CSMAGIC_BLOBWRAPPER, "CMS wrapper")?;
    let (sd, eci) = parse_cms_signed_data(wrapper_payload)?;
    eci.finish()?;
    verify_cms_signer(sd, code_directory)
}

fn verify_cms_signer(mut sd: DerCursor<'_>, content: &[u8]) -> Result<ParsedCert, CoreError> {
    let certificates = sd.expect_tag(0xa0, "SignedData.certificates")?;
    let signer_infos = sd.expect_tag(0x31, "SignedData.signerInfos")?;
    sd.finish()?;
    let mut sis = DerCursor::new(signer_infos.value);
    let si_seq = sis.expect_tag(0x30, "SignerInfo")?;
    sis.finish()?;
    let mut si = DerCursor::new(si_seq.value);
    let _ver = si.expect_tag(0x02, "SignerInfo.version")?;
    let signer_id_seq = si.expect_tag(0x30, "SignerInfo.sid")?;
    let mut sid = DerCursor::new(signer_id_seq.value);
    let issuer = sid.expect_tag(0x30, "IssuerAndSerialNumber.issuer")?;
    let serial = sid.expect_tag(0x02, "IssuerAndSerialNumber.serialNumber")?;
    sid.finish()?;
    let cert = find_cms_signer(certificates.value, issuer.full_tlv, serial.full_tlv)?;
    si.expect_algorithm(OID_SHA256)?;
    let signed_attrs = si.expect_tag(0xa0, "SignerInfo.signedAttrs [0]")?;
    verify_signed_attrs_digest(signed_attrs.value, &Sha256::digest(content))?;
    cert.verifying_key
        .verify_cms(&mut si, &der_set(signed_attrs.value))?;
    Ok(cert)
}

fn find_cms_signer(bytes: &[u8], issuer: &[u8], serial: &[u8]) -> Result<ParsedCert, CoreError> {
    // A short certificate chain is sufficient for a single distribution signer.
    const CERTIFICATES_MAX: usize = 16;
    let mut certs = DerCursor::new(bytes);
    let mut signer = None;
    for _ in 0..CERTIFICATES_MAX {
        if certs.is_empty() {
            break;
        }
        let elem = certs.expect_tag(0x30, "Certificate")?;
        let cert = parse_x509_cert_der(elem.full_tlv)?;
        if issuer == cert.issuer_tlv && serial == cert.serial_tlv {
            if signer.is_some() {
                return Err(codesign_err("ambiguous CMS signer certificate".to_owned()));
            }
            signer = Some(cert);
        }
    }
    certs.finish()?;
    signer.ok_or_else(|| codesign_err("CMS signer certificate missing".to_owned()))
}

fn verify_signed_attrs_digest(attrs_bytes: &[u8], expected_sha256: &[u8]) -> Result<(), CoreError> {
    let mut cur = DerCursor::new(attrs_bytes);
    let mut found_ct = false;
    let mut found_md = false;
    while !cur.is_empty() {
        let attr_seq = cur.expect_tag(0x30, "Attribute")?;
        let mut attr = DerCursor::new(attr_seq.value);
        let oid = parse_der_oid(&attr.next_elem()?)?;
        let vals = attr.expect_tag(0x31, "Attribute.values")?;
        attr.finish()?;
        let mut values = DerCursor::new(vals.value);
        let first_val = values.next_elem()?;
        if oid == OID_CONTENT_TYPE {
            values.finish()?;
            if found_ct || parse_der_oid(&first_val)? != OID_ID_DATA {
                return Err(codesign_err("invalid CMS contentType".to_owned()));
            }
            found_ct = true;
        } else if oid == OID_MESSAGE_DIGEST {
            values.finish()?;
            if found_md || first_val.tag != 0x04 || first_val.value != expected_sha256 {
                return Err(codesign_err(
                    "invalid CMS messageDigest for signed content".to_owned(),
                ));
            }
            found_md = true;
        }
    }
    if !found_ct || !found_md {
        return Err(codesign_err(
            "CMS signedAttrs missing required contentType or messageDigest".to_owned(),
        ));
    }
    Ok(())
}

fn assemble_superblob(slots: &SuperBlobSlots) -> Result<Vec<u8>, CoreError> {
    let entries: [(u32, &[u8]); 5] = [
        (CSSLOT_CODEDIRECTORY, &slots.code_directory),
        (CSSLOT_REQUIREMENTS, &slots.requirements),
        (CSSLOT_ENTITLEMENTS, &slots.entitlements_xml),
        (CSSLOT_DER_ENTITLEMENTS, &slots.entitlements_der),
        (CSSLOT_SIGNATURESLOT, &slots.cms_signature),
    ];
    let index_bytes = 12usize.saturating_add(entries.len().saturating_mul(8));
    let payload_bytes: usize = entries.iter().map(|(_, blob)| blob.len()).sum();
    let total_len = index_bytes.saturating_add(payload_bytes);
    let total_len_u32 = u32::try_from(total_len)
        .map_err(|_| codesign_err("SuperBlob exceeds u32 length".to_owned()))?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    out.extend_from_slice(&total_len_u32.to_be_bytes());
    out.extend_from_slice(&u32::try_from(entries.len()).unwrap_or(5).to_be_bytes());

    let mut offset = index_bytes;
    for &(slot_type, blob) in &entries {
        let off_u32 = u32::try_from(offset)
            .map_err(|_| codesign_err("SuperBlob slot offset overflows u32".to_owned()))?;
        out.extend_from_slice(&slot_type.to_be_bytes());
        out.extend_from_slice(&off_u32.to_be_bytes());
        offset = offset.saturating_add(blob.len());
    }
    for &(_, blob) in &entries {
        out.extend_from_slice(blob);
    }
    Ok(out)
}

fn unwrap_cs_blob<'a>(
    blob: &'a [u8],
    expected_magic: u32,
    label: &str,
) -> Result<&'a [u8], CoreError> {
    let magic = read_be_u32(blob, 0)?;
    let len = usize::try_from(read_be_u32(blob, 4)?)
        .map_err(|_| codesign_err(format!("{label} blob length invalid")))?;
    if magic != expected_magic {
        return Err(codesign_err(format!(
            "{label} magic mismatch: expected 0x{expected_magic:08x}, got 0x{magic:08x}"
        )));
    }
    if len < 8 || blob.len() < len {
        return Err(codesign_err(format!("{label} blob truncated")));
    }
    Ok(blob.get(8..len).unwrap_or(&[]))
}

fn parse_superblob(bytes: &[u8]) -> Result<SuperBlobSlots, CoreError> {
    let magic = read_be_u32(bytes, 0)?;
    if magic != CSMAGIC_EMBEDDED_SIGNATURE {
        return Err(codesign_err(format!(
            "SuperBlob magic mismatch: expected 0x{CSMAGIC_EMBEDDED_SIGNATURE:08x}, got 0x{magic:08x}"
        )));
    }
    let total_len = usize::try_from(read_be_u32(bytes, 4)?)
        .map_err(|_| codesign_err("SuperBlob length invalid".to_owned()))?;
    if bytes.len() < total_len || total_len < 12 {
        return Err(codesign_err(
            "SuperBlob length exceeds signature buffer".to_owned(),
        ));
    }
    let count = usize::try_from(read_be_u32(bytes, 8)?)
        .map_err(|_| codesign_err("SuperBlob slot count invalid".to_owned()))?;
    let mut cd = None;
    let mut req = None;
    let mut ent_xml = None;
    let mut ent_der = None;
    let mut sig = None;

    for idx in 0..count {
        let entry_off = 12usize.saturating_add(idx.saturating_mul(8));
        let slot_type = read_be_u32(bytes, entry_off)?;
        let blob_off = usize::try_from(read_be_u32(bytes, entry_off + 4)?)
            .map_err(|_| codesign_err("SuperBlob slot offset invalid".to_owned()))?;
        let slice = bytes
            .get(blob_off..total_len)
            .ok_or_else(|| codesign_err("SuperBlob slot offset out of bounds".to_owned()))?;
        let blob_len = usize::try_from(read_be_u32(slice, 4)?)
            .map_err(|_| codesign_err("SuperBlob child blob length invalid".to_owned()))?;
        let exact = slice
            .get(..blob_len)
            .ok_or_else(|| codesign_err("SuperBlob child blob truncated".to_owned()))?
            .to_vec();
        match slot_type {
            CSSLOT_CODEDIRECTORY => cd = Some(exact),
            CSSLOT_REQUIREMENTS => req = Some(exact),
            CSSLOT_ENTITLEMENTS => ent_xml = Some(exact),
            CSSLOT_DER_ENTITLEMENTS => ent_der = Some(exact),
            CSSLOT_SIGNATURESLOT => sig = Some(exact),
            _ => {}
        }
    }

    Ok(SuperBlobSlots {
        code_directory: cd
            .ok_or_else(|| codesign_err("SuperBlob missing CodeDirectory".to_owned()))?,
        requirements: req
            .ok_or_else(|| codesign_err("SuperBlob missing Requirements".to_owned()))?,
        entitlements_xml: ent_xml
            .ok_or_else(|| codesign_err("SuperBlob missing XML Entitlements".to_owned()))?,
        entitlements_der: ent_der
            .ok_or_else(|| codesign_err("SuperBlob missing DER Entitlements".to_owned()))?,
        cms_signature: sig
            .ok_or_else(|| codesign_err("SuperBlob missing CMS signature".to_owned()))?,
    })
}

// ============================================================================
// 64-bit Mach-O Header / Load Command Parsing & Mutation
// ============================================================================

fn parse_macho_layout(bytes: &[u8]) -> Result<MachoLayout, CoreError> {
    if read_le_u32(bytes, 0)? != MH_MAGIC_64 {
        return Err(codesign_err(
            "executable is not a 64-bit little-endian Mach-O (MH_MAGIC_64)".to_owned(),
        ));
    }
    let filetype = read_le_u32(bytes, 12)?;
    let ncmds = read_le_u32(bytes, 16)?;
    let sizeofcmds = read_le_u32(bytes, 20)?;
    let mut cursor: usize = 32;
    let cmds_end = cursor
        .checked_add(sizeofcmds as usize)
        .ok_or_else(|| codesign_err("Mach-O sizeofcmds overflow".to_owned()))?;
    if bytes.len() < cmds_end {
        return Err(codesign_err(
            "Mach-O load commands extend beyond EOF".to_owned(),
        ));
    }

    let mut min_section_offset = bytes.len();
    let mut exec_seg_base: u64 = 0;
    let mut exec_seg_limit: u64 = 0;
    let mut linkedit_cmd_off = None;
    let mut linkedit_fileoff: u64 = 0;
    let mut code_sig_cmd_off = None;
    let mut old_code_sig_off = None;

    for _ in 0..ncmds {
        if cursor >= cmds_end {
            return Err(codesign_err("Mach-O ncmds exceeds sizeofcmds".to_owned()));
        }
        let cmd = read_le_u32(bytes, cursor)?;
        let cmdsize = read_le_u32(bytes, cursor + 4)? as usize;
        if cmdsize < 8 || cursor.saturating_add(cmdsize) > cmds_end {
            return Err(codesign_err(
                "Mach-O load command bounds invalid".to_owned(),
            ));
        }
        if cmd == LC_SEGMENT_64 {
            let seg = parse_segment_64(bytes, cursor)?;
            min_section_offset = min_section_offset.min(seg.min_sect_off);
            if seg.name == "__TEXT" {
                exec_seg_base = seg.fileoff;
                exec_seg_limit = seg.filesize;
            } else if seg.name == "__LINKEDIT" {
                linkedit_cmd_off = Some(cursor);
                linkedit_fileoff = seg.fileoff;
            }
        } else if cmd == LC_CODE_SIGNATURE {
            code_sig_cmd_off = Some(cursor);
            old_code_sig_off = Some(read_le_u32(bytes, cursor + 8)?);
        }
        cursor = cursor.saturating_add(cmdsize);
    }

    Ok(MachoLayout {
        filetype,
        ncmds,
        sizeofcmds,
        min_section_offset,
        exec_seg_base,
        exec_seg_limit,
        linkedit_cmd_off,
        linkedit_fileoff,
        code_sig_cmd_off,
        old_code_sig_off,
    })
}

struct Segment64Summary {
    name: String,
    fileoff: u64,
    filesize: u64,
    min_sect_off: usize,
}

fn parse_segment_64(bytes: &[u8], off: usize) -> Result<Segment64Summary, CoreError> {
    let raw_name = bytes
        .get(off + 8..off + 24)
        .ok_or_else(|| codesign_err("truncated LC_SEGMENT_64 segname".to_owned()))?;
    let nul_pos = raw_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw_name.len());
    let name = String::from_utf8_lossy(raw_name.get(..nul_pos).unwrap_or(&[])).into_owned();
    let fileoff = read_le_u64(bytes, off + 40)?;
    let filesize = read_le_u64(bytes, off + 48)?;
    let nsects = read_le_u32(bytes, off + 64)? as usize;

    let mut min_sect_off = bytes.len();
    for sidx in 0..nsects {
        let sect_off = off + 72 + sidx.saturating_mul(80);
        let file_offset = read_le_u32(bytes, sect_off + 48)? as usize;
        if file_offset > 0 {
            min_sect_off = min_sect_off.min(file_offset);
        }
    }
    Ok(Segment64Summary {
        name,
        fileoff,
        filesize,
        min_sect_off,
    })
}

fn prepare_macho_for_signing(mut work: Vec<u8>) -> Result<(Vec<u8>, MachoLayout, u32), CoreError> {
    let mut layout = parse_macho_layout(&work)?;
    if let Some(old_sig_off) = layout.old_code_sig_off {
        let truncate_to = usize::try_from(old_sig_off)
            .map_err(|_| codesign_err("existing LC_CODE_SIGNATURE offset invalid".to_owned()))?;
        if truncate_to <= work.len() && truncate_to >= 32 + layout.sizeofcmds as usize {
            work.truncate(truncate_to);
        }
    }
    if layout.code_sig_cmd_off.is_none() {
        let insert_at = 32usize.saturating_add(layout.sizeofcmds as usize);
        if insert_at.saturating_add(16) > layout.min_section_offset {
            return Err(codesign_err(
                "Mach-O header lacks 16 bytes of padding to insert LC_CODE_SIGNATURE".to_owned(),
            ));
        }
        write_le_u32(&mut work, 16, layout.ncmds.saturating_add(1))?;
        write_le_u32(&mut work, 20, layout.sizeofcmds.saturating_add(16))?;
        write_le_u32(&mut work, insert_at, LC_CODE_SIGNATURE)?;
        write_le_u32(&mut work, insert_at + 4, 16)?;
        write_le_u32(&mut work, insert_at + 8, 0)?;
        write_le_u32(&mut work, insert_at + 12, 0)?;
        layout = parse_macho_layout(&work)?;
    }
    let aligned_end = align_up(work.len(), 16);
    work.resize(aligned_end, 0);
    let code_limit = u32::try_from(aligned_end)
        .map_err(|_| codesign_err("Mach-O codeLimit exceeds u32".to_owned()))?;
    Ok((work, layout, code_limit))
}

fn write_macho_signature_headers(
    work: &mut [u8],
    layout: &MachoLayout,
    code_limit: u32,
    reserved_datasize: u32,
) -> Result<(), CoreError> {
    let cs_cmd_off = layout
        .code_sig_cmd_off
        .ok_or_else(|| codesign_err("LC_CODE_SIGNATURE missing during finalization".to_owned()))?;
    write_le_u32(work, cs_cmd_off + 8, code_limit)?;
    write_le_u32(work, cs_cmd_off + 12, reserved_datasize)?;
    if let Some(le_off) = layout.linkedit_cmd_off {
        let total_end = u64::from(code_limit).saturating_add(u64::from(reserved_datasize));
        let new_le_filesize = total_end.saturating_sub(layout.linkedit_fileoff);
        let new_le_vmsize = align_up_u64(new_le_filesize, ARM64_PAGE_ALIGN).max(ARM64_PAGE_ALIGN);
        write_le_u64(work, le_off + 32, new_le_vmsize)?;
        write_le_u64(work, le_off + 48, new_le_filesize)?;
    }
    Ok(())
}

fn append_padded_superblob(
    work: &mut Vec<u8>,
    superblob: &[u8],
    reserved_datasize: u32,
) -> Result<(), CoreError> {
    let reserved_usize = usize::try_from(reserved_datasize)
        .map_err(|_| codesign_err("reserved signature size exceeds usize".to_owned()))?;
    if superblob.len() > reserved_usize {
        return Err(codesign_err(format!(
            "SuperBlob length {} exceeded preallocated Mach-O signature slot {reserved_usize}",
            superblob.len()
        )));
    }
    work.extend_from_slice(superblob);
    work.resize(
        work.len().saturating_add(reserved_usize - superblob.len()),
        0,
    );
    Ok(())
}

const fn align_up(value: usize, align: usize) -> usize {
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value.saturating_add(align - rem)
    }
}

const fn align_up_u64(value: u64, align: u64) -> u64 {
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value.saturating_add(align - rem)
    }
}

fn read_le_u32(bytes: &[u8], off: usize) -> Result<u32, CoreError> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| codesign_err("unexpected EOF reading u32 LE".to_owned()))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| codesign_err("slice len 4 mismatch".to_owned()))?;
    Ok(u32::from_le_bytes(arr))
}

fn read_le_u64(bytes: &[u8], off: usize) -> Result<u64, CoreError> {
    let slice = bytes
        .get(off..off + 8)
        .ok_or_else(|| codesign_err("unexpected EOF reading u64 LE".to_owned()))?;
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| codesign_err("slice len 8 mismatch".to_owned()))?;
    Ok(u64::from_le_bytes(arr))
}

fn read_be_u32(bytes: &[u8], off: usize) -> Result<u32, CoreError> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| codesign_err("unexpected EOF reading u32 BE".to_owned()))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| codesign_err("slice len 4 mismatch".to_owned()))?;
    Ok(u32::from_be_bytes(arr))
}

fn write_le_u32(bytes: &mut [u8], off: usize, val: u32) -> Result<(), CoreError> {
    let dst = bytes
        .get_mut(off..off + 4)
        .ok_or_else(|| codesign_err("out-of-bounds u32 LE write".to_owned()))?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_le_u64(bytes: &mut [u8], off: usize, val: u64) -> Result<(), CoreError> {
    let dst = bytes
        .get_mut(off..off + 8)
        .ok_or_else(|| codesign_err("out-of-bounds u64 LE write".to_owned()))?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

// ============================================================================
// Verification Engine
// ============================================================================

/// Verifies a signed `.app` bundle fail-closed (Mach-O `LC_CODE_SIGNATURE`,
/// `CodeDirectory` page hashes & special slots, ECDSA P-256 or RSA CMS `SignedData`,
/// `_CodeSignature/CodeResources`, and App Store distribution `.mobileprovision`).
///
/// # Errors
///
/// Returns [`CoreError`] on any tampering, expiry, dev/ad-hoc profile, or mismatch.
pub fn verify_app_distribution_signature(
    app_dir: &Path,
    explicit_profile_path: Option<&Path>,
    now_unix: Option<i64>,
) -> Result<AppSignReport, CoreError> {
    let bundle = read_bundle_metadata(app_dir)?;
    let embedded_profile = app_dir.join("embedded.mobileprovision");
    let profile_path = explicit_profile_path.unwrap_or(&embedded_profile);
    if !profile_path.is_file() {
        return Err(codesign_err(format!(
            "missing provisioning profile '{}'",
            profile_path.display()
        )));
    }
    let code_res_path = app_dir.join("_CodeSignature").join("CodeResources");
    let code_res_bytes = read_bounded(&code_res_path, 16 * 1024 * 1024)?;
    let sealed_resource_count =
        verify_code_resources_bytes(app_dir, &bundle.executable_name, &code_res_bytes)?;

    let macho = read_bounded(&bundle.executable_path, MACHO_BYTES_MAX)?;
    let layout = parse_macho_layout(&macho)?;
    let cs_off = layout
        .code_sig_cmd_off
        .ok_or_else(|| codesign_err("Mach-O executable lacks LC_CODE_SIGNATURE".to_owned()))?;
    let dataoff = usize::try_from(read_le_u32(&macho, cs_off + 8)?)
        .map_err(|_| codesign_err("LC_CODE_SIGNATURE dataoff invalid".to_owned()))?;
    let datasize = usize::try_from(read_le_u32(&macho, cs_off + 12)?)
        .map_err(|_| codesign_err("LC_CODE_SIGNATURE datasize invalid".to_owned()))?;
    let superblob_bytes = macho
        .get(dataoff..dataoff.saturating_add(datasize))
        .ok_or_else(|| codesign_err("LC_CODE_SIGNATURE slice out of bounds".to_owned()))?;

    let slots = parse_superblob(superblob_bytes)?;
    let signer_cert = verify_cms_signature_blob(&slots.cms_signature, &slots.code_directory)?;
    let profile = parse_and_validate_mobileprovision(
        profile_path,
        Some(&bundle.bundle_id),
        Some(&signer_cert.der),
        now_unix,
    )?;
    verify_codedirectory_slots(&macho, dataoff, &bundle, &code_res_bytes, &slots, &profile)?;

    Ok(AppSignReport {
        schema_version: 1,
        mode: String::from("verified"),
        app_dir: app_dir.display().to_string(),
        bundle_identifier: bundle.bundle_id,
        executable_name: bundle.executable_name,
        team_identifier: profile.team_identifier.first().cloned().unwrap_or_default(),
        code_directory_sha256: hex_lower(&Sha256::digest(&slots.code_directory)),
        code_resources_sha256: hex_lower(&Sha256::digest(&code_res_bytes)),
        sealed_resource_count,
        superblob_bytes: superblob_bytes.len(),
        output_ipa: None,
        verified: true,
    })
}

fn verify_codedirectory_slots(
    macho: &[u8],
    dataoff: usize,
    bundle: &BundleMeta,
    code_res_bytes: &[u8],
    slots: &SuperBlobSlots,
    profile: &ProvisioningProfile,
) -> Result<(), CoreError> {
    let cd = &slots.code_directory;
    if read_be_u32(cd, 0)? != CSMAGIC_CODEDIRECTORY {
        return Err(codesign_err("CodeDirectory magic invalid".to_owned()));
    }
    let hash_off = usize::try_from(read_be_u32(cd, 16)?)
        .map_err(|_| codesign_err("CodeDirectory hashOffset invalid".to_owned()))?;
    let ident_off = usize::try_from(read_be_u32(cd, 20)?)
        .map_err(|_| codesign_err("CodeDirectory identOffset invalid".to_owned()))?;
    let n_special = usize::try_from(read_be_u32(cd, 24)?)
        .map_err(|_| codesign_err("CodeDirectory nSpecialSlots invalid".to_owned()))?;
    let n_code = usize::try_from(read_be_u32(cd, 28)?)
        .map_err(|_| codesign_err("CodeDirectory nCodeSlots invalid".to_owned()))?;
    let code_limit = usize::try_from(read_be_u32(cd, 32)?)
        .map_err(|_| codesign_err("CodeDirectory codeLimit invalid".to_owned()))?;
    if n_special < SPECIAL_SLOT_COUNT as usize || code_limit != dataoff {
        return Err(codesign_err(
            "CodeDirectory nSpecialSlots or codeLimit mismatch".to_owned(),
        ));
    }
    if read_cstr_at(cd, ident_off)? != bundle.bundle_id {
        return Err(codesign_err(
            "CodeDirectory identifier does not match Info.plist CFBundleIdentifier".to_owned(),
        ));
    }
    let team_off = usize::try_from(read_be_u32(cd, 48)?)
        .map_err(|_| codesign_err("CodeDirectory teamOffset invalid".to_owned()))?;
    let cd_team = read_cstr_at(cd, team_off)?;
    if !profile.team_identifier.iter().any(|t| t == &cd_team) {
        return Err(codesign_err(
            "CodeDirectory TeamID does not match provisioning profile".to_owned(),
        ));
    }

    verify_special_slots(cd, hash_off, n_special, bundle, code_res_bytes, slots)?;
    verify_code_pages(cd, hash_off, n_code, macho, code_limit)
}

fn verify_special_slots(
    cd: &[u8],
    hash_off: usize,
    n_special: usize,
    bundle: &BundleMeta,
    code_res_bytes: &[u8],
    slots: &SuperBlobSlots,
) -> Result<(), CoreError> {
    let expected: [(usize, [u8; 32], &str); 5] = [
        (
            1,
            sha256_arr(&bundle.info_plist_bytes),
            "slot -1 Info.plist",
        ),
        (2, sha256_arr(&slots.requirements), "slot -2 Requirements"),
        (3, sha256_arr(code_res_bytes), "slot -3 CodeResources"),
        (
            5,
            sha256_arr(&slots.entitlements_xml),
            "slot -5 XML Entitlements",
        ),
        (
            7,
            sha256_arr(&slots.entitlements_der),
            "slot -7 DER Entitlements",
        ),
    ];
    for (neg_idx, digest, label) in expected {
        if neg_idx > n_special {
            return Err(codesign_err(format!("missing {label} in CodeDirectory")));
        }
        let slot_off = hash_off.saturating_sub(neg_idx.saturating_mul(SHA256_LEN));
        let stored = cd
            .get(slot_off..slot_off + SHA256_LEN)
            .ok_or_else(|| codesign_err(format!("CodeDirectory truncated at {label}")))?;
        if stored != digest.as_slice() {
            return Err(codesign_err(format!("{label} digest mismatch")));
        }
    }
    Ok(())
}

fn verify_code_pages(
    cd: &[u8],
    hash_off: usize,
    n_code: usize,
    macho: &[u8],
    code_limit: usize,
) -> Result<(), CoreError> {
    let code_slice = macho
        .get(..code_limit)
        .ok_or_else(|| codesign_err("Mach-O codeLimit out of bounds".to_owned()))?;
    if code_limit.div_ceil(CODE_SIGN_PAGE_SIZE) != n_code {
        return Err(codesign_err("CodeDirectory page count mismatch".to_owned()));
    }
    for (idx, chunk) in code_slice.chunks(CODE_SIGN_PAGE_SIZE).enumerate() {
        let slot_off = hash_off.saturating_add(idx.saturating_mul(SHA256_LEN));
        let stored = cd
            .get(slot_off..slot_off + SHA256_LEN)
            .ok_or_else(|| codesign_err("CodeDirectory code slot table truncated".to_owned()))?;
        let computed = Sha256::digest(chunk);
        if stored != computed.as_slice() {
            return Err(codesign_err(format!(
                "Mach-O code page {idx} SHA-256 mismatch (binary tampered)"
            )));
        }
    }
    Ok(())
}

fn read_cstr_at(bytes: &[u8], off: usize) -> Result<String, CoreError> {
    let tail = bytes
        .get(off..)
        .ok_or_else(|| codesign_err("CodeDirectory string offset out of bounds".to_owned()))?;
    let nul = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| codesign_err("CodeDirectory string missing NUL terminator".to_owned()))?;
    std::str::from_utf8(tail.get(..nul).unwrap_or(&[]))
        .map(str::to_owned)
        .map_err(|_| codesign_err("CodeDirectory string is not UTF-8".to_owned()))
}

fn sha256_arr(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(bytes));
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

// ============================================================================
// Deterministic .ipa Assembly
// ============================================================================

// Check the nearest existing ancestor before creating any missing output directories.
fn check_ipa_destination(app: &Path, output: &Path) -> Result<(), CoreError> {
    let root =
        fs::canonicalize(app).map_err(|err| CoreError::io("resolve app directory", app, &err))?;
    for ancestor in output.ancestors().skip(1) {
        let path = if ancestor.as_os_str().is_empty() {
            Path::new(".")
        } else {
            ancestor
        };
        match fs::canonicalize(path) {
            Ok(parent) if parent.starts_with(&root) => {
                return Err(codesign_err(
                    "IPA output must be outside the app bundle".to_owned(),
                ));
            }
            Ok(_) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(CoreError::io("resolve IPA directory", path, &err)),
        }
    }
    Err(codesign_err("invalid IPA destination".to_owned()))
}

fn assemble_ipa_zip(
    app_dir: &Path,
    out_ipa: &Path,
    executable_name: &str,
) -> Result<(), CoreError> {
    let app_name = app_dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| {
            Path::new(n)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
        })
        .ok_or_else(|| codesign_err("app bundle directory name must end with '.app'".to_owned()))?;
    let tmp_path = out_ipa.with_extension("ipa.tmp");
    if let Some(parent) = out_ipa.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_dir(parent)?;
    }

    let out_file = File::create_new(&tmp_path)
        .map_err(|err| CoreError::io("create temporary .ipa", &tmp_path, &err))?;
    let result =
        write_ipa_zip_contents(app_dir, out_file, app_name, executable_name).and_then(|()| {
            fs::rename(&tmp_path, out_ipa)
                .map_err(|err| CoreError::io("commit signed .ipa archive", out_ipa, &err))
        });
    if result.is_err() {
        remove_file_best_effort(&tmp_path);
    }
    result
}

fn write_ipa_zip_contents(
    app_dir: &Path,
    out_file: File,
    app_name: &str,
    executable_name: &str,
) -> Result<(), CoreError> {
    let mut writer = ZipWriter::new(out_file);
    let dir_opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer
        .add_directory("Payload/", dir_opts)
        .map_err(|err| codesign_err(format!("zip error creating Payload/: {err}")))?;
    writer
        .add_directory(format!("Payload/{app_name}/"), dir_opts)
        .map_err(|err| codesign_err(format!("zip error creating bundle root: {err}")))?;

    for (rel_path, meta) in bundle_entries(app_dir)? {
        if meta.is_dir() {
            continue;
        }
        let full_path = app_dir.join(&rel_path);
        let zip_entry = format!("Payload/{app_name}/{rel_path}");
        let mode = meta.permissions().mode() & 0o777;
        let mode = if rel_path == executable_name && mode & 0o111 == 0 {
            0o755
        } else {
            mode
        };
        let file_opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(mode);
        writer
            .start_file(&zip_entry, file_opts)
            .map_err(|err| codesign_err(format!("zip error adding '{zip_entry}': {err}")))?;
        let mut src = File::open(&full_path)
            .map_err(|err| CoreError::io("open bundle file for ipa", &full_path, &err))?;
        let mut buf = vec![0u8; 65_536];
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|err| CoreError::io("read bundle file for ipa", &full_path, &err))?;
            if n == 0 {
                break;
            }
            writer
                .write_all(buf.get(..n).unwrap_or(&[]))
                .map_err(|err| codesign_err(format!("zip write error for '{zip_entry}': {err}")))?;
        }
    }
    writer
        .finish()
        .map_err(|err| codesign_err(format!("zip finish error: {err}")))?;
    Ok(())
}

struct SigningStage(PathBuf);

impl SigningStage {
    fn create(app: &Path) -> Result<Self, CoreError> {
        static NONCE: AtomicU64 = AtomicU64::new(0);
        let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
        let path = app.with_file_name(format!(".xtoolbox-sign-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|err| CoreError::io("create private signing directory", &path, &err))?;
        Ok(Self(path))
    }

    fn copy_bundle(&self, app: &Path, executable: &str) -> Result<PathBuf, CoreError> {
        let name = app
            .file_name()
            .ok_or_else(|| codesign_err("missing bundle name".to_owned()))?;
        let staged = self.0.join(name);
        ensure_dir(&staged)?;
        for (name, meta) in bundle_entries(app)? {
            let dest = staged.join(&name);
            if meta.is_dir() {
                fs::DirBuilder::new()
                    .mode(meta.permissions().mode() & 0o777)
                    .create(&dest)
                    .map_err(|err| CoreError::io("create bundle directory", &dest, &err))?;
            } else {
                let cap = if name == executable {
                    MACHO_BYTES_MAX
                } else {
                    RESOURCE_FILE_BYTES_MAX
                };
                copy_bundle_file(&app.join(&name), &dest, cap, &meta)?;
            }
        }
        Ok(staged)
    }
}

impl Drop for SigningStage {
    fn drop(&mut self) {
        // After a successful exchange this holds the superseded bundle.
        remove_dir_best_effort(&self.0);
    }
}

fn copy_bundle_file(
    source: &Path,
    dest: &Path,
    cap: u64,
    meta: &fs::Metadata,
) -> Result<(), CoreError> {
    use rustix::fs::{Mode, OFlags, open};

    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let src = File::from(
        open(source, flags, Mode::empty())
            .map_err(|err| CoreError::io("open bundle file", source, &err.into()))?,
    );
    let mut out = File::create_new(dest)
        .map_err(|err| CoreError::io("create staged bundle file", dest, &err))?;
    let copied = std::io::copy(&mut src.take(cap.saturating_add(1)), &mut out)
        .map_err(|err| CoreError::io("copy bundle file", source, &err))?;
    if copied > cap {
        return Err(CoreError::FileTooLarge {
            path: source.to_owned(),
            limit_bytes: cap,
        });
    }
    if copied != meta.len() {
        return Err(codesign_err(
            "bundle file changed during staging".to_owned(),
        ));
    }
    out.set_permissions(fs::Permissions::from_mode(
        meta.permissions().mode() & 0o777,
    ))
    .map_err(|err| CoreError::io("preserve bundle file permissions", dest, &err))
}

// ============================================================================
// Public Signing & Dry-Run Entrypoint
// ============================================================================

/// Executes App Store distribution signing, verification, or dry-run planning.
///
/// # Errors
///
/// Returns [`CoreError`] when bundle inspection, profile validation, certificate/key
/// loading, Mach-O signing, verification, or `.ipa` packaging fails.
pub fn execute_app_sign(req: &AppSignRequest) -> Result<AppSignReport, CoreError> {
    if req.verify_only {
        let prof = (!req.profile_path.as_os_str().is_empty()).then_some(req.profile_path.as_path());
        return verify_app_distribution_signature(&req.app_dir, prof, req.now_unix);
    }

    let bundle = read_bundle_metadata(&req.app_dir)?;
    let cert_path = req
        .cert_path
        .as_deref()
        .ok_or_else(|| codesign_err("--cert <cert.pem> is required for signing".to_owned()))?;
    let cert = load_cert_pem(cert_path)?;
    if let Some(not_after) = cert.not_after_unix
        && not_after <= current_unix_i64(req.now_unix)?
    {
        return Err(codesign_err(format!(
            "signing certificate expired at UNIX {not_after}"
        )));
    }
    let profile_bytes = read_bounded(&req.profile_path, MOBILEPROVISION_BYTES_MAX)?;
    let profile = validate_profile_bytes(
        &profile_bytes,
        Some(&bundle.bundle_id),
        Some(&cert.der),
        req.now_unix,
    )?;
    let entitlements_dict =
        load_and_merge_entitlements(&profile, req.entitlements_path.as_deref())?;

    if req.dry_run {
        return build_dry_run_report(req, &bundle, &profile);
    }

    let stage = SigningStage::create(&req.app_dir)?;
    let staged = stage.copy_bundle(&req.app_dir, &bundle.executable_name)?;
    let staged_bundle = read_bundle_metadata(&staged)?;
    if staged_bundle.info_plist_bytes != bundle.info_plist_bytes {
        return Err(codesign_err("Info.plist changed during staging".to_owned()));
    }
    write_atomic(&staged.join("embedded.mobileprovision"), &profile_bytes)?;
    sign_and_commit_bundle(
        req,
        &staged,
        &staged_bundle,
        &cert,
        &profile,
        &entitlements_dict,
    )
}

fn build_dry_run_report(
    req: &AppSignRequest,
    bundle: &BundleMeta,
    profile: &ProvisioningProfile,
) -> Result<AppSignReport, CoreError> {
    let raw_macho = read_bounded(&bundle.executable_path, MACHO_BYTES_MAX)?;
    let _layout = parse_macho_layout(&raw_macho)?;
    let resource_hashes = collect_bundle_resource_hashes(&req.app_dir, &bundle.executable_name)?;
    let code_res_xml = build_code_resources_xml(&resource_hashes)?;
    Ok(AppSignReport {
        schema_version: 1,
        mode: String::from("dry-run"),
        app_dir: req.app_dir.display().to_string(),
        bundle_identifier: bundle.bundle_id.clone(),
        executable_name: bundle.executable_name.clone(),
        team_identifier: profile.team_identifier.first().cloned().unwrap_or_default(),
        code_directory_sha256: String::from("dry-run"),
        code_resources_sha256: hex_lower(&Sha256::digest(&code_res_xml)),
        sealed_resource_count: resource_hashes.len(),
        superblob_bytes: 0,
        output_ipa: req.output_ipa.as_ref().map(|p| p.display().to_string()),
        verified: false,
    })
}

fn sign_and_commit_bundle(
    req: &AppSignRequest,
    staged: &Path,
    bundle: &BundleMeta,
    cert: &ParsedCert,
    profile: &ProvisioningProfile,
    entitlements_dict: &Dictionary,
) -> Result<AppSignReport, CoreError> {
    let key_path = req
        .key_path
        .as_deref()
        .ok_or_else(|| codesign_err("--key <key.pem> is required when signing".to_owned()))?;
    let secret_pem = SecretPem::read_file(key_path)?;
    let signing_key = cert.verifying_key.matching_key(&secret_pem)?;

    let resource_hashes = collect_bundle_resource_hashes(staged, &bundle.executable_name)?;
    let code_res_xml = build_code_resources_xml(&resource_hashes)?;
    let code_sig_dir = staged.join("_CodeSignature");
    ensure_dir(&code_sig_dir)?;
    write_atomic(&code_sig_dir.join("CodeResources"), &code_res_xml)?;

    let team_id = profile.team_identifier.first().cloned().unwrap_or_default();
    let signed_macho = build_signed_macho_bytes(
        bundle,
        &team_id,
        cert,
        &signing_key,
        entitlements_dict,
        &code_res_xml,
    )?;
    let exe = &bundle.executable_path;
    let permissions = fs::metadata(exe)
        .map_err(|err| CoreError::io("inspect Mach-O permissions", exe, &err))?
        .permissions();
    write_atomic(exe, &signed_macho)?;
    // Verification reads the staged executable back from disk.
    drop(signed_macho);
    fs::set_permissions(exe, permissions)
        .map_err(|err| CoreError::io("restore Mach-O permissions", exe, &err))?;

    let mut report = verify_app_distribution_signature(staged, None, req.now_unix)?;
    report.mode = String::from("signed");
    report.app_dir = req.app_dir.display().to_string();
    if let Some(ipa_out) = &req.output_ipa {
        check_ipa_destination(&req.app_dir, ipa_out)?;
        check_ipa_destination(staged, ipa_out)?;
        assemble_ipa_zip(staged, ipa_out, &bundle.executable_name)?;
        report.output_ipa = Some(ipa_out.display().to_string());
    }
    exchange_bundle(staged, &req.app_dir)?;
    Ok(report)
}

fn exchange_bundle(staged: &Path, app: &Path) -> Result<(), CoreError> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};

    let meta = fs::symlink_metadata(app)
        .map_err(|err| CoreError::io("inspect app permissions", app, &err))?;
    if !meta.is_dir() {
        return Err(codesign_err(
            "app directory changed during signing".to_owned(),
        ));
    }
    fs::set_permissions(staged, meta.permissions())
        .map_err(|err| CoreError::io("preserve app permissions", staged, &err))?;
    renameat_with(CWD, staged, CWD, app, RenameFlags::EXCHANGE)
        .map_err(|err| CoreError::io("atomically exchange signed bundle", app, &err.into()))
}

fn build_signed_macho_bytes(
    bundle: &BundleMeta,
    team_id: &str,
    cert: &ParsedCert,
    signing_key: &DistributionKey,
    entitlements_dict: &Dictionary,
    code_res_xml: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let raw_macho = read_bounded(&bundle.executable_path, MACHO_BYTES_MAX)?;
    let (mut work_macho, layout, code_limit) = prepare_macho_for_signing(raw_macho)?;
    let req_blob = encode_empty_requirements_blob();
    let ent_xml_blob = encode_xml_entitlements_blob(entitlements_dict)?;
    let ent_der_blob = encode_der_entitlements_blob(entitlements_dict)?;
    let special_digests: [[u8; SHA256_LEN]; SPECIAL_SLOT_COUNT as usize] = [
        sha256_arr(&ent_der_blob),
        [0u8; SHA256_LEN],
        sha256_arr(&ent_xml_blob),
        [0u8; SHA256_LEN],
        sha256_arr(code_res_xml),
        sha256_arr(&req_blob),
        sha256_arr(&bundle.info_plist_bytes),
    ];
    let cd_params = CodeDirectoryParams {
        bundle_id: &bundle.bundle_id,
        team_id,
        code_limit,
        exec_seg_base: layout.exec_seg_base,
        exec_seg_limit: layout.exec_seg_limit,
        exec_seg_flags: u64::from(layout.filetype == MH_EXECUTE),
    };
    let (mut code_directory, directory_len) =
        build_code_directory_prefix(&cd_params, &special_digests)?;
    // The CMS signature is part of LC_CODE_SIGNATURE, whose size must be
    // fixed before hashing the executable. RSA signatures span the modulus.
    let signature_bytes = match &cert.verifying_key {
        DistributionPublicKey::Ec(_) => 72, // Maximum DER-encoded P-256 signature.
        DistributionPublicKey::Rsa(key) => key.size(),
    };
    let max_superblob_est = 640usize
        .saturating_add(signature_bytes)
        .saturating_add(directory_len)
        .saturating_add(req_blob.len())
        .saturating_add(ent_xml_blob.len())
        .saturating_add(ent_der_blob.len())
        .saturating_add(cert.der.len())
        .saturating_add(cert.issuer_tlv.len())
        .saturating_add(cert.serial_tlv.len());
    let reserved_datasize = u32::try_from(align_up(max_superblob_est, 16))
        .map_err(|_| codesign_err("reserved signature size exceeds u32".to_owned()))?;
    write_macho_signature_headers(&mut work_macho, &layout, code_limit, reserved_datasize)?;

    assert_eq!(work_macho.len(), code_limit as usize);
    for page in work_macho.chunks(CODE_SIGN_PAGE_SIZE) {
        code_directory.extend_from_slice(&Sha256::digest(page));
    }
    assert_eq!(code_directory.len(), directory_len);
    let cms_signature = build_cms_signature_blob(&code_directory, cert, signing_key)?;
    let superblob = assemble_superblob(&SuperBlobSlots {
        code_directory,
        requirements: req_blob,
        entitlements_xml: ent_xml_blob,
        entitlements_der: ent_der_blob,
        cms_signature,
    })?;
    append_padded_superblob(&mut work_macho, &superblob, reserved_datasize)?;
    Ok(work_macho)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::pkcs8::EncodePrivateKey as _;
    use p256::pkcs8::EncodePublicKey as _;
    use pem_rfc7468::{LineEnding, encode_string};
    use tempfile::TempDir;
    use zip::ZipArchive;

    struct SyntheticSigningFixture {
        dir: TempDir,
        app_dir: PathBuf,
        profile_path: PathBuf,
        cert_path: PathBuf,
        key_path: PathBuf,
        cert_der: Vec<u8>,
        signing_key: SigningKey,
    }

    fn build_synthetic_x509_cert(signing_key: &SigningKey, not_after_utc: &str) -> Vec<u8> {
        let spki_der = signing_key.verifying_key().to_public_key_der().unwrap();
        test_cert_with_spki(signing_key, not_after_utc, spki_der.as_bytes())
    }

    fn test_cert_with_spki(
        signing_key: &SigningKey,
        not_after_utc: &str,
        spki_der: &[u8],
    ) -> Vec<u8> {
        let cn = der_seq(
            &[
                der_oid(&[0x55, 0x04, 0x03]),
                der_utf8_string("iPhone Distribution: StackFlip"),
            ]
            .concat(),
        );
        let name = der_seq(&der_set(&cn));
        let validity = der_seq(
            &[
                der_tlv(0x17, b"260101000000Z"),
                der_tlv(0x17, not_after_utc.as_bytes()),
            ]
            .concat(),
        );
        let sig_alg = der_seq(&der_oid(OID_ECDSA_WITH_SHA256));
        let tbs = der_seq(
            &[
                der_explicit(0, &der_integer_u8(2)),
                der_integer_i64(0x1234_5678),
                sig_alg.clone(),
                name.clone(),
                validity,
                name,
                spki_der.to_vec(),
            ]
            .concat(),
        );
        let cert_sig: Signature = signing_key.sign(&tbs);
        let mut bit_str = Vec::with_capacity(cert_sig.to_der().as_bytes().len() + 1);
        bit_str.push(0);
        bit_str.extend_from_slice(cert_sig.to_der().as_bytes());
        der_seq(&[tbs, sig_alg, der_tlv(0x03, &bit_str)].concat())
    }

    fn build_cms_mobileprovision_bytes(
        cert_der: &[u8],
        bundle_id: &str,
        get_task_allow: bool,
        provisioned_devices: bool,
        exp_unix: i64,
    ) -> Vec<u8> {
        let exp_time =
            UNIX_EPOCH + std::time::Duration::from_secs(u64::try_from(exp_unix).unwrap());
        let mut ent = Dictionary::new();
        ent.insert(
            String::from("application-identifier"),
            Value::String(format!("TEAM123456.{bundle_id}")),
        );
        ent.insert(
            String::from("com.apple.developer.team-identifier"),
            Value::String(String::from("TEAM123456")),
        );
        ent.insert(
            String::from("get-task-allow"),
            Value::Boolean(get_task_allow),
        );

        let mut dict = Dictionary::new();
        dict.insert(
            String::from("AppIDName"),
            Value::String(String::from("StackFlip Dist")),
        );
        dict.insert(
            String::from("TeamIdentifier"),
            Value::Array(vec![Value::String(String::from("TEAM123456"))]),
        );
        dict.insert(
            String::from("ApplicationIdentifierPrefix"),
            Value::Array(vec![Value::String(String::from("TEAM123456"))]),
        );
        dict.insert(String::from("Entitlements"), Value::Dictionary(ent));
        dict.insert(
            String::from("ExpirationDate"),
            Value::Date(plist::Date::from(exp_time)),
        );
        dict.insert(
            String::from("DeveloperCertificates"),
            Value::Array(vec![Value::Data(cert_der.to_vec())]),
        );
        if provisioned_devices {
            dict.insert(
                String::from("ProvisionedDevices"),
                Value::Array(vec![Value::String(String::from("00008110-DEV123"))]),
            );
        }

        let mut plist_xml = Vec::new();
        Value::Dictionary(dict)
            .to_writer_xml(&mut plist_xml)
            .unwrap();
        sign_test_profile(&plist_xml)
    }

    fn sign_test_profile(plist_xml: &[u8]) -> Vec<u8> {
        // The profile signer and the app distribution signer have different keys.
        let key = SigningKey::from_slice(&[0x31; 32]).unwrap();
        let cert = parse_x509_cert_der(&build_synthetic_x509_cert(&key, "350101000000Z")).unwrap();
        let attrs = build_signed_attrs_inner(&Sha256::digest(plist_xml));
        let signature: Signature = key.sign(&der_set(&attrs));
        let sha_alg = der_seq(&[der_oid(OID_SHA256), der_null()].concat());
        let signer = der_seq(
            &[
                der_integer_u8(1),
                der_seq(&[cert.issuer_tlv, cert.serial_tlv].concat()),
                sha_alg.clone(),
                der_explicit(0, &attrs),
                der_seq(&der_oid(OID_ECDSA_WITH_SHA256)),
                der_octet_string(signature.to_der().as_bytes()),
            ]
            .concat(),
        );
        let eci = der_seq(
            &[
                der_oid(OID_ID_DATA),
                der_explicit(0, &der_octet_string(plist_xml)),
            ]
            .concat(),
        );
        let sd = der_seq(
            &[
                der_integer_u8(1),
                der_set(&sha_alg),
                eci,
                der_explicit(0, &cert.der),
                der_set(&signer),
            ]
            .concat(),
        );
        der_seq(&[der_oid(OID_ID_SIGNED_DATA), der_explicit(0, &sd)].concat())
    }

    fn build_minimal_arm64_macho() -> Vec<u8> {
        let mut out = vec![0u8; 8_192];
        // Header: MH_MAGIC_64, CPU_TYPE_ARM64, subtype 0, MH_EXECUTE, ncmds=2, sizeofcmds=224
        write_le_u32(&mut out, 0, MH_MAGIC_64).unwrap();
        write_le_u32(&mut out, 4, 0x0100_000c).unwrap();
        write_le_u32(&mut out, 8, 0).unwrap();
        write_le_u32(&mut out, 12, MH_EXECUTE).unwrap();
        write_le_u32(&mut out, 16, 2).unwrap();
        write_le_u32(&mut out, 20, 152 + 72).unwrap();

        // LC_SEGMENT_64 __TEXT (72 + 80 = 152 bytes) at offset 32
        write_le_u32(&mut out, 32, LC_SEGMENT_64).unwrap();
        write_le_u32(&mut out, 36, 152).unwrap();
        out[40..46].copy_from_slice(b"__TEXT");
        write_le_u64(&mut out, 32 + 24, 0x1_0000_0000).unwrap();
        write_le_u64(&mut out, 32 + 32, 4_096).unwrap();
        write_le_u64(&mut out, 32 + 40, 0).unwrap();
        write_le_u64(&mut out, 32 + 48, 4_096).unwrap();
        write_le_u32(&mut out, 32 + 64, 1).unwrap();
        // section __text at offset 104, fileoff=1024
        out[104..110].copy_from_slice(b"__text");
        out[120..126].copy_from_slice(b"__TEXT");
        write_le_u64(&mut out, 104 + 40, 1_024).unwrap();
        write_le_u32(&mut out, 104 + 48, 1_024).unwrap();
        out[1_024..2_048].copy_from_slice(&vec![0xd6; 1_024]);

        // LC_SEGMENT_64 __LINKEDIT (72 bytes) at offset 184
        write_le_u32(&mut out, 184, LC_SEGMENT_64).unwrap();
        write_le_u32(&mut out, 188, 72).unwrap();
        out[192..202].copy_from_slice(b"__LINKEDIT");
        write_le_u64(&mut out, 184 + 24, 0x1_0000_4000).unwrap();
        write_le_u64(&mut out, 184 + 32, ARM64_PAGE_ALIGN).unwrap();
        write_le_u64(&mut out, 184 + 40, 4_096).unwrap();
        write_le_u64(&mut out, 184 + 48, 4_096).unwrap();
        out
    }

    fn build_fixture(exp_unix: i64) -> SyntheticSigningFixture {
        let dir = TempDir::new().unwrap();
        let signing_key = SigningKey::from_slice(&[0x42u8; 32]).unwrap();
        let cert_der = build_synthetic_x509_cert(&signing_key, "350101000000Z");
        let cert_pem = encode_string("CERTIFICATE", LineEnding::LF, &cert_der).unwrap();
        let pkcs8_der = signing_key.to_pkcs8_der().unwrap();
        let key_pem = encode_string("PRIVATE KEY", LineEnding::LF, pkcs8_der.as_bytes()).unwrap();

        let app_dir = dir.path().join("SampleApp.app");
        fs::create_dir_all(app_dir.join("Base.lproj")).unwrap();
        let info = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>dev.stackflip.sample</string><key>CFBundleExecutable</key><string>SampleApp</string></dict></plist>\n";
        fs::write(app_dir.join("Info.plist"), info).unwrap();
        fs::write(app_dir.join("SampleApp"), build_minimal_arm64_macho()).unwrap();
        fs::write(
            app_dir.join("Base.lproj/Main.nib"),
            b"synthetic nib payload",
        )
        .unwrap();

        let profile_path = dir.path().join("dist.mobileprovision");
        fs::write(
            &profile_path,
            build_cms_mobileprovision_bytes(
                &cert_der,
                "dev.stackflip.sample",
                false,
                false,
                exp_unix,
            ),
        )
        .unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        fs::write(&cert_path, cert_pem).unwrap();
        fs::write(&key_path, key_pem).unwrap();

        SyntheticSigningFixture {
            dir,
            app_dir,
            profile_path,
            cert_path,
            key_path,
            cert_der,
            signing_key,
        }
    }

    fn base_sign_request(f: &SyntheticSigningFixture, out_ipa: Option<PathBuf>) -> AppSignRequest {
        AppSignRequest {
            app_dir: f.app_dir.clone(),
            profile_path: f.profile_path.clone(),
            cert_path: Some(f.cert_path.clone()),
            key_path: Some(f.key_path.clone()),
            entitlements_path: None,
            output_ipa: out_ipa,
            dry_run: false,
            verify_only: false,
            now_unix: Some(1_760_000_000),
        }
    }

    fn check_rsa_cms_algorithms(key: &RsaPrivateKey) {
        let public = DistributionPublicKey::Rsa(key.to_public_key());
        let private = DistributionKey::Rsa(Box::new(pkcs1v15::SigningKey::new(key.clone())));
        let data = b"signed attributes";
        let (_, signature) = private.sign_cms(data).unwrap();
        for oid in [OID_RSA, OID_RSA_WITH_SHA256, OID_ECDSA_WITH_SHA256] {
            let algorithm = der_seq(&[der_oid(oid), der_null()].concat());
            let signer = [algorithm, der_octet_string(&signature)].concat();
            let verify = |content: &[u8]| public.verify_cms(&mut DerCursor::new(&signer), content);
            assert_eq!(verify(data).is_ok(), oid != OID_ECDSA_WITH_SHA256);
            assert!(verify(b"changed attributes").is_err());
        }
    }

    #[test]
    fn signs_and_verifies_rsa_distribution_apps() {
        use rsa::{pkcs1::EncodeRsaPrivateKey as _, rand_core::SeedableRng as _};
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let spki = key.to_public_key().to_public_key_der().unwrap();
        check_rsa_cms_algorithms(&key);
        for (label, bytes) in [
            ("PRIVATE KEY", key.to_pkcs8_der().unwrap()),
            ("RSA PRIVATE KEY", key.to_pkcs1_der().unwrap()),
        ] {
            let fixture = build_fixture(2_000_000_000);
            let cert = test_cert_with_spki(&fixture.signing_key, "350101000000Z", spki.as_bytes());
            fs::write(
                &fixture.cert_path,
                encode_string("CERTIFICATE", LineEnding::LF, &cert).unwrap(),
            )
            .unwrap();
            fs::write(
                &fixture.profile_path,
                build_cms_mobileprovision_bytes(
                    &cert,
                    "dev.stackflip.sample",
                    false,
                    false,
                    2_000_000_000,
                ),
            )
            .unwrap();
            let req = base_sign_request(&fixture, Some(fixture.dir.path().join("Signed.ipa")));
            assert!(execute_app_sign(&req).is_err());
            fs::write(
                &fixture.key_path,
                encode_string(label, LineEnding::LF, bytes.as_bytes()).unwrap(),
            )
            .unwrap();
            assert!(execute_app_sign(&req).unwrap().verified);
            verify_app_distribution_signature(&fixture.app_dir, None, Some(1_760_000_000)).unwrap();
            let executable = fixture.app_dir.join("SampleApp");
            let mut signed = fs::read(&executable).unwrap();
            signed[80] ^= 1;
            fs::write(&executable, signed).unwrap();
            assert!(
                verify_app_distribution_signature(&fixture.app_dir, None, Some(1_760_000_000))
                    .is_err()
            );
        }
    }

    #[test]
    fn signing_reuses_the_aligned_executable_buffer_and_rejects_truncation() {
        let image = build_minimal_arm64_macho();
        let original = image.as_ptr();
        let (work, _, limit) = prepare_macho_for_signing(image).unwrap();
        assert_eq!(work.as_ptr(), original);
        assert_eq!(work.len(), limit as usize);
        assert!(prepare_macho_for_signing(vec![0; 16]).is_err());
    }

    #[test]
    fn signing_covers_aligned_and_partial_final_pages() {
        for extra_bytes in [0, 1] {
            let fixture = build_fixture(2_000_000_000);
            let mut image = build_minimal_arm64_macho();
            image.resize(image.len() + extra_bytes, 0x5a);
            let executable = fixture.app_dir.join("SampleApp");
            fs::write(&executable, &image).unwrap();
            let report = execute_app_sign(&base_sign_request(&fixture, None)).unwrap();
            assert!(report.verified);
            let mut signed = fs::read(&executable).unwrap();
            signed[image.len() - 1] ^= 1;
            fs::write(executable, signed).unwrap();
            assert!(
                verify_app_distribution_signature(&fixture.app_dir, None, Some(1_760_000_000))
                    .is_err()
            );
        }
    }

    #[test]
    fn rejects_tampered_profile_payload_and_signature() {
        let f = build_fixture(2_000_000_000);
        let validate =
            || parse_and_validate_mobileprovision(&f.profile_path, None, None, Some(1_760_000_000));
        validate().unwrap();
        let mut cms = fs::read(&f.profile_path).unwrap();
        let name = b"StackFlip Dist";
        let pos = cms.windows(name.len()).position(|w| w == name).unwrap();
        cms[pos] = b'X';
        fs::write(&f.profile_path, &cms).unwrap();
        assert!(validate().is_err());
        cms[pos] = b'S';
        *cms.last_mut().unwrap() ^= 1;
        fs::write(&f.profile_path, &cms).unwrap();
        assert!(validate().is_err());
    }

    #[test]
    fn failed_signing_preserves_original_bundle_and_removes_staging() {
        let f = build_fixture(2_000_000_000);
        let executable = f.app_dir.join("SampleApp");
        fs::write(&executable, b"invalid Mach-O").unwrap();
        let embedded = f.app_dir.join("embedded.mobileprovision");
        fs::write(&embedded, b"original").unwrap();
        let before = fs::read_dir(f.dir.path()).unwrap().count();
        assert!(execute_app_sign(&base_sign_request(&f, None)).is_err());
        assert_eq!(fs::read(embedded).unwrap(), b"original");
        assert_eq!(fs::read(executable).unwrap(), b"invalid Mach-O");
        assert!(!f.app_dir.join("_CodeSignature").exists());
        assert_eq!(fs::read_dir(f.dir.path()).unwrap().count(), before);
    }

    #[test]
    fn failed_packaging_after_verification_leaves_input_and_other_files_intact() {
        let f = build_fixture(2_000_000_000);
        let original = fs::read(f.app_dir.join("SampleApp")).unwrap();
        let output = f.dir.path().join("output.ipa");
        fs::create_dir(&output).unwrap();
        let before = fs::read_dir(f.dir.path()).unwrap().count();
        assert!(execute_app_sign(&base_sign_request(&f, Some(output))).is_err());
        assert_eq!(fs::read(f.app_dir.join("SampleApp")).unwrap(), original);
        assert!(!f.app_dir.join("embedded.mobileprovision").exists());
        assert!(!f.app_dir.join("_CodeSignature").exists());
        assert_eq!(fs::read_dir(f.dir.path()).unwrap().count(), before);
    }

    #[test]
    fn packaging_cannot_write_inside_input_through_a_directory_alias() {
        let f = build_fixture(2_000_000_000);
        let alias = f.dir.path().join("output");
        std::os::unix::fs::symlink(&f.app_dir, &alias).unwrap();
        let ipa = alias.join("nested/SampleApp.ipa");
        assert!(execute_app_sign(&base_sign_request(&f, Some(ipa))).is_err());
        assert!(!f.app_dir.join("nested").exists());
        assert!(!f.app_dir.join("_CodeSignature").exists());
    }

    #[cfg(unix)]
    #[test]
    fn signing_preserves_executable_and_helper_permissions() {
        use std::os::unix::fs::PermissionsExt as _;
        let f = build_fixture(2_000_000_000);
        let executable = f.app_dir.join("SampleApp");
        let helper = f.app_dir.join("Base.lproj/helper");
        fs::write(&helper, b"helper").unwrap();
        fs::set_permissions(&f.app_dir, fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o751)).unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o750)).unwrap();
        let ipa = f.dir.path().join("SampleApp.ipa");
        let report = execute_app_sign(&base_sign_request(&f, Some(ipa.clone()))).unwrap();
        assert_eq!(report.app_dir, f.app_dir.display().to_string());
        assert_eq!(
            fs::metadata(&f.app_dir).unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert_eq!(
            fs::metadata(executable).unwrap().permissions().mode() & 0o777,
            0o751
        );
        assert_eq!(
            fs::metadata(helper).unwrap().permissions().mode() & 0o777,
            0o750
        );
        let mut archive = ZipArchive::new(File::open(ipa).unwrap()).unwrap();
        let entry = archive
            .by_name("Payload/SampleApp.app/Base.lproj/helper")
            .unwrap();
        assert_eq!(entry.unix_mode().unwrap() & 0o777, 0o750);
    }

    #[test]
    fn signs_verifies_packages_ipa_and_redacts_secrets() {
        let f = build_fixture(2_000_000_000);
        let secret_wrap = SecretPem::read_file(&f.key_path).unwrap();
        assert_eq!(format!("{secret_wrap:?}"), "[REDACTED]");

        let dry = execute_app_sign(&AppSignRequest {
            key_path: None,
            dry_run: true,
            ..base_sign_request(&f, None)
        })
        .unwrap();
        assert_eq!(dry.mode, "dry-run");
        assert!(!dry.verified);
        assert!(!f.app_dir.join("_CodeSignature").exists());

        let ipa_path = f.dir.path().join("SampleApp.ipa");
        let report = execute_app_sign(&base_sign_request(&f, Some(ipa_path.clone()))).unwrap();
        assert_eq!(report.mode, "signed");
        assert!(report.verified);
        assert_eq!(report.team_identifier, "TEAM123456");
        assert!(report.superblob_bytes > 500);
        assert_eq!(report.sealed_resource_count, 2);

        let report_json = serde_json::to_string(&report).unwrap();
        assert!(!report_json.contains("PRIVATE KEY"));

        let verified = execute_app_sign(&AppSignRequest {
            cert_path: None,
            key_path: None,
            verify_only: true,
            ..base_sign_request(&f, None)
        })
        .unwrap();
        assert_eq!(verified.mode, "verified");
        assert!(verified.verified);

        let archive = ZipArchive::new(File::open(&ipa_path).unwrap()).unwrap();
        let names: Vec<&str> = archive.file_names().collect();
        assert!(names.contains(&"Payload/SampleApp.app/SampleApp"));
        assert!(names.contains(&"Payload/SampleApp.app/_CodeSignature/CodeResources"));
        assert!(names.contains(&"Payload/SampleApp.app/embedded.mobileprovision"));
    }

    #[test]
    fn detects_executable_info_plist_resource_and_unsealed_file_tampering() {
        let f = build_fixture(2_000_000_000);
        execute_app_sign(&base_sign_request(&f, None)).unwrap();

        let nib = f.app_dir.join("Base.lproj/Main.nib");
        let orig_nib = fs::read(&nib).unwrap();
        fs::write(&nib, b"tampered nib").unwrap();
        assert!(verify_app_distribution_signature(&f.app_dir, None, Some(1_760_000_000)).is_err());
        fs::write(&nib, orig_nib).unwrap();

        let rogue = f.app_dir.join("rogue.txt");
        fs::write(&rogue, b"unsealed").unwrap();
        assert!(verify_app_distribution_signature(&f.app_dir, None, Some(1_760_000_000)).is_err());
        fs::remove_file(&rogue).unwrap();

        let info_p = f.app_dir.join("Info.plist");
        let orig_info = fs::read(&info_p).unwrap();
        let mut tampered_info = orig_info.clone();
        tampered_info.push(b' ');
        fs::write(&info_p, tampered_info).unwrap();
        assert!(verify_app_distribution_signature(&f.app_dir, None, Some(1_760_000_000)).is_err());
        fs::write(&info_p, orig_info).unwrap();

        let exe_p = f.app_dir.join("SampleApp");
        let mut macho = fs::read(&exe_p).unwrap();
        macho[1_024] ^= 0xff;
        fs::write(&exe_p, macho).unwrap();
        assert!(verify_app_distribution_signature(&f.app_dir, None, Some(1_760_000_000)).is_err());
    }

    #[test]
    fn rejects_expired_dev_debuggable_wrong_cert_and_symlink_profiles() {
        let f = build_fixture(1_700_000_000);
        assert!(execute_app_sign(&base_sign_request(&f, None)).is_err());

        let f2 = build_fixture(2_000_000_000);
        let dev_prof = f2.dir.path().join("dev.mobileprovision");
        fs::write(
            &dev_prof,
            build_cms_mobileprovision_bytes(
                &f2.cert_der,
                "dev.stackflip.sample",
                false,
                true,
                2_000_000_000,
            ),
        )
        .unwrap();
        assert!(
            parse_and_validate_mobileprovision(
                &dev_prof,
                Some("dev.stackflip.sample"),
                None,
                Some(1_760_000_000)
            )
            .is_err()
        );

        let dbg_prof = f2.dir.path().join("dbg.mobileprovision");
        fs::write(
            &dbg_prof,
            build_cms_mobileprovision_bytes(
                &f2.cert_der,
                "dev.stackflip.sample",
                true,
                false,
                2_000_000_000,
            ),
        )
        .unwrap();
        assert!(
            parse_and_validate_mobileprovision(
                &dbg_prof,
                Some("dev.stackflip.sample"),
                None,
                Some(1_760_000_000)
            )
            .is_err()
        );

        let other_key = SigningKey::from_slice(&[0x99u8; 32]).unwrap();
        let other_cert_der = build_synthetic_x509_cert(&other_key, "350101000000Z");
        assert!(
            parse_and_validate_mobileprovision(
                &f2.profile_path,
                Some("dev.stackflip.sample"),
                Some(&other_cert_der),
                Some(1_760_000_000),
            )
            .is_err()
        );
        assert_ne!(f2.signing_key.verifying_key(), other_key.verifying_key());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", f2.app_dir.join("escape")).unwrap();
            assert!(execute_app_sign(&base_sign_request(&f2, None)).is_err());
        }
    }
}
