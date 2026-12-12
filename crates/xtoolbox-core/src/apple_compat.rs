//! Offline Apple compatibility matrix and macOS provisioning planner (ADR-0006).
//!
//! Resolves compatible `(Xcode, Simulator runtime)` selections strictly from
//! offline host facts and embedded metadata, decoupled from live Apple CDN or
//! Pallas acquisitions.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{CoreError, validate_version_str};

/// Compatibility matrix schema version supported by this binary.
pub const COMPAT_SCHEMA_VERSION: u32 = 1;

/// Maximum byte size accepted for embedded or candidate `compatibility.json` payloads.
///
/// Kept strictly below `clippy.toml`'s `65_536`-byte `max-include-file-size` threshold.
pub const COMPAT_MATRIX_BYTES_MAX: usize = 60_000;

/// Maximum number of entries permitted in `macos_releases`, `xcodes`, or `runtimes`.
pub const COMPAT_ROWS_MAX: usize = 256;

/// Reserve bytes required during native `.xip` expansion on top of download and expanded sizes.
pub const XIP_EXPANSION_RESERVE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Reserve bytes required during runtime disk-image registration.
pub const RUNTIME_INSTALL_RESERVE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Compiled-in canonical `compatibility.json` payload shipped with every `xtoolbox` release.
pub const BUNDLED_COMPATIBILITY_JSON: &str = include_str!("../data/compatibility.json");

/// Parsed Apple dotted numeric version (`major`, optional `minor`, optional `patch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppleVersion {
    /// Leading major component (for example `26` in `26.5`).
    pub major: u32,
    /// Middle minor component (defaults to `0` when omitted).
    pub minor: u32,
    /// Trailing patch component (defaults to `0` when omitted).
    pub patch: u32,
    /// Number of dot-separated segments (`1`, `2`, or `3`) present in the input string.
    pub component_count: u8,
}

impl AppleVersion {
    /// Parses a dotted Apple version string (`"15"`, `"26.2"`, `"26.4.1"`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut iter = trimmed.split('.');
        let major_raw = iter.next()?;
        let minor_raw = iter.next();
        let patch_raw = iter.next();
        if iter.next().is_some() {
            return None;
        }
        let major = parse_ascii_u32(major_raw)?;
        let (minor, component_count) = match (minor_raw, patch_raw) {
            (None, None) => (0, 1),
            (Some(m), None) => (parse_ascii_u32(m)?, 2),
            (Some(m), Some(p)) => {
                let minor_val = parse_ascii_u32(m)?;
                let patch_val = parse_ascii_u32(p)?;
                return Some(Self {
                    major,
                    minor: minor_val,
                    patch: patch_val,
                    component_count: 3,
                });
            }
            (None, Some(_)) => return None,
        };
        Some(Self {
            major,
            minor,
            patch: 0,
            component_count,
        })
    }

    /// Returns `true` when `self` satisfies an upper prefix bound (`"26"`, `"26.1"`, `"26.1.2"`).
    #[must_use]
    pub fn matches_upper_prefix(self, bound_raw: &str) -> Option<bool> {
        let bound = Self::parse(bound_raw)?;
        let ok = match bound.component_count {
            1 => self.major <= bound.major,
            2 => (self.major, self.minor) <= (bound.major, bound.minor),
            _ => (self.major, self.minor, self.patch) <= (bound.major, bound.minor, bound.patch),
        };
        Some(ok)
    }

    /// Compares semantic version triple while ignoring `component_count`.
    #[must_use]
    pub const fn triple(self) -> (u32, u32, u32) {
        (self.major, self.minor, self.patch)
    }
}

impl fmt::Display for AppleVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.component_count {
            1 => write!(f, "{}", self.major),
            2 => write!(f, "{}.{}", self.major, self.minor),
            _ => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

/// Parses a strictly ASCII-digit `u32` component.
fn parse_ascii_u32(raw: &str) -> Option<u32> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>().ok()
}

/// Provenance confidence level attached to a compatibility row or decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatEvidence {
    /// Derived from official Apple release notes, support tables, or `dvtdownloadableindex`.
    Derived,
    /// Confirmed end-to-end on real Apple Silicon / Intel macOS hardware.
    NativeVerified,
    /// User-authorized `--allow-unverified` selection outside curated matrix bounds.
    Unverified,
}

/// Release stability tag for Xcode or runtime rows inside `compatibility.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatChannel {
    /// Public stable Xcode / Simulator release.
    Release,
    /// Beta or Release Candidate build.
    Prerelease,
}

/// Provenance source metadata entry inside `compatibility.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompatSource {
    /// Short identifier (`apple_xcode_support`, `apple_simulator_index`, `apple_pallas_v2`).
    pub id: String,
    /// Host/path reference without scheme (`://` is prohibited).
    pub label: String,
    /// UTC RFC 3339 retrieval timestamp.
    pub retrieved_at: String,
}

/// Known `macOS` release family metadata row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacOsReleaseRow {
    /// Major `macOS` version (`15` for Sequoia, `26` for Tahoe).
    pub major: u32,
    /// Human-readable release name (`Sequoia`, `Tahoe`).
    pub codename: String,
    /// Latest patch/minor point release reflected when the matrix was generated.
    pub latest_known: String,
    /// Supported CPU architectures (`arm64`, `x86_64`).
    pub archs: Vec<String>,
}

/// Installable Xcode archive variant metadata (`.xip` download vs expanded sizing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XcodeArchiveVariant {
    /// Variant identifier (`apple_silicon` or `universal`).
    pub id: String,
    /// Supported CPU architectures (`arm64` or `["arm64", "x86_64"]`).
    pub archs: Vec<String>,
    /// Expected Apple archive filename hint (`Xcode_26.6_Apple_silicon.xip`).
    pub filename_hint: String,
    /// Approximate compressed `.xip` download size in bytes for disk preflight.
    pub approx_download_bytes: u64,
    /// Approximate expanded `.app` footprint on disk in bytes.
    pub approx_expanded_bytes: u64,
}

/// Curated Xcode release compatibility row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XcodeReleaseRow {
    /// Marketing Xcode version (`"26.6"`).
    pub version: String,
    /// Canonical Apple Xcode build identifier (`"17F113"`).
    pub build: String,
    /// Stability classification (`release` or `prerelease`).
    pub channel: CompatChannel,
    /// Hard minimum `macOS` version required to run this Xcode.
    pub macos_min: String,
    /// Optional prefix-bounded maximum `macOS` version (`"26"` or `"15"`).
    pub macos_max: Option<String>,
    /// Architectures supported by this Xcode release.
    pub archs: Vec<String>,
    /// Compile-time iOS SDK version bundled inside this Xcode (`"26.5"`).
    pub bundled_ios_sdk: String,
    /// Lowest downloadable iOS Simulator runtime supported by this Xcode (`"15.0"`).
    pub simulator_ios_min: String,
    /// Confidence level backing this row.
    pub evidence: CompatEvidence,
    /// Available `.xip` distribution variants.
    pub variants: Vec<XcodeArchiveVariant>,
}

/// Downloadable Simulator runtime archive variant (`arm64` vs `universal`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeArchiveVariant {
    /// Architecture tag (`arm64` or `universal`).
    pub arch: String,
    /// Apple downloadable identifier (`com.apple.dmg.iPhoneSimulatorSDK26_5_arm64`).
    pub identifier: String,
    /// Approximate compressed DMG size in bytes.
    pub approx_download_bytes: u64,
    /// Approximate installed runtime footprint in bytes.
    pub approx_installed_bytes: u64,
}

/// Curated downloadable Simulator runtime compatibility row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimRuntimeRow {
    /// Platform name (`"iOS"`).
    pub platform: String,
    /// iOS runtime version (`"26.5"`).
    pub version: String,
    /// Canonical Apple runtime build identifier (`"23F77"`).
    pub build: String,
    /// Stability classification (`release` or `prerelease`).
    pub channel: CompatChannel,
    /// Hard minimum `macOS` version required to register and run this runtime.
    pub macos_min: String,
    /// Optional prefix-bounded maximum `macOS` version.
    pub macos_max: Option<String>,
    /// Minimum Xcode version compatible with this runtime.
    pub xcode_min: String,
    /// Optional upper bound Xcode version for this runtime.
    pub xcode_max: Option<String>,
    /// Architectures supported by this runtime.
    pub archs: Vec<String>,
    /// Confidence level backing this compatibility row.
    pub evidence: CompatEvidence,
    /// Available runtime archive variants.
    pub variants: Vec<RuntimeArchiveVariant>,
}

/// Explicit verified exception or revocation pairing an Xcode build and runtime build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportOverrideRow {
    /// Xcode marketing version.
    pub xcode_version: String,
    /// Xcode Apple build identifier.
    pub xcode_build: String,
    /// Simulator runtime version.
    pub runtime_version: String,
    /// Simulator runtime Apple build identifier.
    pub runtime_build: String,
    /// Whether this pair is verified compatible (`true`) or explicitly revoked (`false`).
    pub allowed: bool,
    /// Evidence backing the override.
    pub evidence: CompatEvidence,
    /// Short explanation recorded for operator review.
    pub note: String,
}

/// Recommended Linux `xsim` default runtime versions keyed by host architecture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxXsimDefaults {
    /// Default recommended iOS runtime version on `x86_64` Linux.
    pub x86_64: String,
    /// Default recommended iOS runtime version on `arm64` Linux.
    pub arm64: String,
}

/// Full bundled or signed-refresh Apple compatibility matrix (Schema v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompatMatrix {
    /// Schema version (`1`).
    pub schema: u32,
    /// Strictly increasing release sequence number (`YYYYMMDDNN`) preventing rollback.
    pub sequence: u64,
    /// UTC RFC 3339 generation timestamp.
    pub generated_at: String,
    /// Highest `macOS` point release validated against this matrix revision.
    pub macos_known_max: String,
    /// Authoritative metadata sources (without URL schemes).
    pub sources: Vec<CompatSource>,
    /// Known `macOS` major families.
    pub macos_releases: Vec<MacOsReleaseRow>,
    /// Sorted list of Xcode releases.
    pub xcodes: Vec<XcodeReleaseRow>,
    /// Sorted list of Simulator runtime releases.
    pub runtimes: Vec<SimRuntimeRow>,
    /// Explicit verified exceptions or revocations.
    pub support_overrides: Vec<SupportOverrideRow>,
    /// Linux `xsim` default iOS runtime recommendations.
    pub linux_xsim_defaults: LinuxXsimDefaults,
}

/// Local `macOS` host facts probed offline before planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacHostFacts {
    /// Probed `macOS` `ProductVersion` (for example `"15.6.1"` or `"26.4"`).
    pub macos_version: String,
    /// Probed `macOS` `ProductBuildVersion` (for example `"24G90"`).
    pub macos_build: String,
    /// True physical CPU architecture (`"arm64"` or `"x86_64"`).
    pub physical_arch: String,
    /// Whether the current process runs under Rosetta translation on Apple Silicon.
    pub running_under_rosetta: bool,
    /// Available disk bytes on the destination volume (`None` skips the budget check in pure tests).
    pub available_disk_bytes: Option<u64>,
}

/// Summary of an already-installed local `Xcode.app` bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledXcodeSummary {
    /// Application bundle path (for example `/Applications/Xcode-26.6.app`).
    pub path: PathBuf,
    /// Marketing Xcode version.
    pub version: String,
    /// Canonical Xcode build ID.
    pub build: String,
    /// `LSMinimumSystemVersion` recorded inside `Contents/Info.plist`.
    pub min_macos: String,
    /// Bundled iOS SDK version inside `iPhoneSimulator.platform`.
    pub bundled_ios_sdk: String,
    /// Whether `xcode-select -p` currently points at this Xcode.
    pub active: bool,
}

/// Summary of an already-registered local CoreSimulator runtime image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledRuntimeSummary {
    /// Target platform (`"iOS"`).
    pub platform: String,
    /// iOS runtime version (`"26.5"`).
    pub version: String,
    /// Runtime build identifier (`"23F77"`).
    pub build: String,
    /// Whether CoreSimulator reports `state == "Ready"`.
    pub ready: bool,
}

/// User request parameters passed to [`resolve_macos_plan`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacSetupRequest {
    /// Explicit Xcode version constraint (`--xcode`).
    pub xcode_version: Option<String>,
    /// Explicit Simulator runtime constraint (`--ios-runtime`, exact or `"27.x"` family).
    pub ios_runtime: Option<String>,
    /// Permit uncataloged / soft-unverified versions while preserving hard `macos_min` floors.
    pub allow_unverified: bool,
}

/// Non-fatal diagnostic warning attached to a resolved [`MacProvisionPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatWarningCode {
    /// Binary runs under Rosetta 2 on Apple Silicon (`macos-aarch64` recommended).
    RunningUnderRosetta,
    /// Host point release is newer than `macos_known_max` within a known major family.
    UnknownMacosPointRelease,
    /// Selection relies on `--allow-unverified` outside curated matrix rows.
    UnverifiedSelection,
}

/// Structured non-fatal warning produced by [`resolve_macos_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatWarning {
    /// Machine-readable warning code.
    pub code: CompatWarningCode,
    /// Human-readable explanation.
    pub message: String,
}

/// Planned acquisition disposition for Xcode or a Simulator runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvisionArtifactAction {
    /// Reuse a verified already-installed local artifact (`xcode_action` / `runtime_action`).
    ReuseInstalled,
    /// Download from official Apple endpoints and install on the host.
    DownloadAndInstall,
}

/// Offline-resolved provisioning plan returned by [`resolve_macos_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacProvisionPlan {
    /// Sequence number of the compatibility matrix that produced this plan.
    pub matrix_sequence: u64,
    /// Host `macOS` version evaluated.
    pub host_macos: String,
    /// Normalized physical CPU architecture (`arm64` or `x86_64`).
    pub physical_arch: String,
    /// Selected Xcode version.
    pub selected_xcode_version: String,
    /// Selected Xcode build (or `"unverified"` for an uncataloged download).
    pub selected_xcode_build: String,
    /// Preferred archive variant (`apple_silicon` or `universal`).
    pub selected_xcode_variant: String,
    /// Path to reused existing `Xcode.app`, if satisfied locally.
    pub reused_xcode_path: Option<PathBuf>,
    /// Whether existing `Xcode.app` is reused or downloaded and expanded.
    pub xcode_action: ProvisionArtifactAction,
    /// `true` when Apple IDMSA auth may be needed (always `false` when Xcode is reused).
    pub need_apple_auth: bool,
    /// Selected iOS Simulator runtime version.
    pub selected_runtime_version: String,
    /// Selected Simulator runtime build identifier.
    pub selected_runtime_build: String,
    /// Preferred Simulator runtime archive variant (`arm64` or `universal`).
    pub selected_runtime_variant: String,
    /// Whether existing `Ready` Simulator runtime is reused or downloaded and registered.
    pub runtime_action: ProvisionArtifactAction,
    /// Estimated peak temporary disk overhead required in bytes.
    pub estimated_peak_disk_bytes: u64,
    /// Highest evidence level backing this plan.
    pub evidence: CompatEvidence,
    /// Non-fatal diagnostic warnings surfaced to CLI / `--json`.
    pub warnings: Vec<CompatWarning>,
}

/// Fail-closed compatibility resolution error classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatErrorCode {
    /// Host `macOS` major is older than every row in the matrix.
    HostMacosTooOld,
    /// Host `macOS` major is newer than any major known by this binary.
    UnknownHostMacosMajor,
    /// Requested Simulator runtime requires a newer `macOS` release than the host runs.
    RuntimeRequiresNewerMacos,
    /// Requested `--xcode` violates hard host `macOS` or architecture requirements.
    XcodeIncompatibleWithHost,
    /// No verified `(Xcode, runtime)` pair satisfies both the host and constraints.
    NoVerifiedCombination,
    /// Explicit `--xcode` is absent from the curated matrix without `--allow-unverified`.
    UnknownXcode,
    /// Explicit `--ios-runtime` is absent from the curated matrix without `--allow-unverified`.
    UnknownRuntime,
    /// Host free disk space is below the required `.xip` + runtime peak budget.
    InsufficientDiskSpace,
    /// Input host version or architecture string could not be parsed.
    InvalidInput,
}

/// Structured fail-closed error returned by [`resolve_macos_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatResolutionError {
    /// Stable machine-readable error code.
    pub code: CompatErrorCode,
    /// Matrix sequence consulted.
    pub matrix_sequence: u64,
    /// Clear diagnostic message naming exact version/host constraints.
    pub message: String,
    /// Actionable remediation steps or commands.
    pub remediation: Vec<String>,
}

impl fmt::Display for CompatResolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CompatResolutionError {}

/// Parses and semantically validates raw `compatibility.json` bytes offline.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if the file exceeds
/// [`COMPAT_MATRIX_BYTES_MAX`], contains prohibited `://` URL schemes, fails
/// strict schema parsing, or violates semantic bounds.
pub fn parse_and_validate_compat_json(bytes: &[u8]) -> Result<CompatMatrix, CoreError> {
    if bytes.is_empty() || bytes.len() > COMPAT_MATRIX_BYTES_MAX {
        return Err(compat_err(format!(
            "compatibility.json size {} outside 1..={COMPAT_MATRIX_BYTES_MAX} bytes",
            bytes.len()
        )));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|err| compat_err(format!("compatibility.json is not valid UTF-8: {err}")))?;
    if text.contains("://") {
        return Err(compat_err(
            "compatibility.json must not contain URL schemes ('://')",
        ));
    }
    let matrix: CompatMatrix = serde_json::from_str(text)
        .map_err(|err| compat_err(format!("invalid compatibility.json schema: {err}")))?;
    validate_compat_matrix(&matrix)?;
    Ok(matrix)
}

/// Loads and validates the compiled-in [`BUNDLED_COMPATIBILITY_JSON`] matrix.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] only if the embedded payload fails validation.
pub fn bundled_compat_matrix() -> Result<CompatMatrix, CoreError> {
    parse_and_validate_compat_json(BUNDLED_COMPATIBILITY_JSON.as_bytes())
}

/// Computes the lowercase hex SHA-256 digest of [`BUNDLED_COMPATIBILITY_JSON`].
#[must_use]
pub fn bundled_compat_sha256() -> String {
    format!(
        "{:x}",
        Sha256::digest(BUNDLED_COMPATIBILITY_JSON.as_bytes())
    )
}

/// Selects the active compatibility matrix using strict monotonic sequence anti-downgrade.
///
/// A cached or signed-refresh matrix is accepted only when `schema` matches and
/// `cached.sequence > bundled.sequence`; otherwise `bundled` wins unconditionally.
#[must_use]
pub fn effective_matrix(bundled: CompatMatrix, cached: Option<CompatMatrix>) -> CompatMatrix {
    match cached {
        Some(candidate)
            if candidate.schema == bundled.schema && candidate.sequence > bundled.sequence =>
        {
            candidate
        }
        _ => bundled,
    }
}

/// Validates all structural, hygiene, and semantic invariants on a parsed [`CompatMatrix`].
fn validate_compat_matrix(matrix: &CompatMatrix) -> Result<(), CoreError> {
    if matrix.schema != COMPAT_SCHEMA_VERSION || matrix.sequence == 0 {
        return Err(compat_err(format!(
            "unsupported matrix schema {} or zero sequence {}",
            matrix.schema, matrix.sequence
        )));
    }
    if matrix.generated_at.trim().is_empty()
        || AppleVersion::parse(&matrix.macos_known_max).is_none()
    {
        return Err(compat_err(
            "matrix missing valid generated_at or macos_known_max",
        ));
    }
    if matrix.macos_releases.is_empty()
        || matrix.macos_releases.len() > COMPAT_ROWS_MAX
        || matrix.xcodes.is_empty()
        || matrix.xcodes.len() > COMPAT_ROWS_MAX
        || matrix.runtimes.is_empty()
        || matrix.runtimes.len() > COMPAT_ROWS_MAX
    {
        return Err(compat_err(
            "matrix collection count empty or exceeds COMPAT_ROWS_MAX",
        ));
    }
    validate_macos_rows(&matrix.macos_releases)?;
    validate_xcode_rows(&matrix.xcodes)?;
    validate_runtime_rows(&matrix.runtimes)?;
    validate_cross_references(matrix)?;
    Ok(())
}

/// Validates descending unique `macos_releases` rows and architectures.
fn validate_macos_rows(rows: &[MacOsReleaseRow]) -> Result<(), CoreError> {
    let mut seen = BTreeSet::new();
    for row in rows {
        if row.codename.trim().is_empty()
            || AppleVersion::parse(&row.latest_known).is_none()
            || row.archs.is_empty()
        {
            return Err(compat_err(format!(
                "invalid macos_releases row {}",
                row.major
            )));
        }
        if !seen.insert(row.major) {
            return Err(compat_err(format!("duplicate macOS major {}", row.major)));
        }
    }
    for pair in rows.windows(2) {
        if let (Some(a), Some(b)) = (pair.first(), pair.get(1))
            && a.major <= b.major
        {
            return Err(compat_err(
                "macos_releases must be sorted strictly descending",
            ));
        }
    }
    Ok(())
}

/// Validates Xcode rows, version bounds, descending order, and `.xip` variant bytes.
fn validate_xcode_rows(rows: &[XcodeReleaseRow]) -> Result<(), CoreError> {
    let mut seen_keys = BTreeSet::new();
    let mut parsed_versions = Vec::with_capacity(rows.len());
    for row in rows {
        validate_version_str(&row.version)?;
        validate_version_str(&row.build)?;
        let ver = parse_apple_ver(&row.version, "xcode version")?;
        let min_os = parse_apple_ver(&row.macos_min, "xcode macos_min")?;
        if let Some(max_raw) = &row.macos_max {
            let _ = parse_apple_ver(max_raw, "xcode macos_max")?;
            if !min_os.matches_upper_prefix(max_raw).unwrap_or(false) {
                return Err(compat_err(format!(
                    "xcode {} has macos_min > macos_max",
                    row.version
                )));
            }
        }
        parse_apple_ver(&row.bundled_ios_sdk, "bundled_ios_sdk")?;
        parse_apple_ver(&row.simulator_ios_min, "simulator_ios_min")?;
        if row.archs.is_empty() || row.variants.is_empty() {
            return Err(compat_err(format!(
                "xcode {} requires non-empty archs and variants",
                row.version
            )));
        }
        for variant in &row.variants {
            if variant.approx_download_bytes == 0
                || variant.approx_download_bytes >= variant.approx_expanded_bytes
                || variant.filename_hint.trim().is_empty()
            {
                return Err(compat_err(format!(
                    "xcode {} variant '{}' has invalid size or filename_hint",
                    row.version, variant.id
                )));
            }
        }
        if !seen_keys.insert((row.version.clone(), row.build.clone())) {
            return Err(compat_err(format!(
                "duplicate xcode {} ({})",
                row.version, row.build
            )));
        }
        parsed_versions.push((ver.triple(), row.build.as_str()));
    }
    ensure_descending_versions(&parsed_versions, "xcodes")
}

/// Validates Simulator runtime rows, constraints, descending order, and variant sizes.
fn validate_runtime_rows(rows: &[SimRuntimeRow]) -> Result<(), CoreError> {
    let mut seen_keys = BTreeSet::new();
    let mut parsed_versions = Vec::with_capacity(rows.len());
    for row in rows {
        validate_version_str(&row.version)?;
        validate_version_str(&row.build)?;
        let ver = parse_apple_ver(&row.version, "runtime version")?;
        let min_os = parse_apple_ver(&row.macos_min, "runtime macos_min")?;
        if let Some(max_os_raw) = &row.macos_max {
            let _ = parse_apple_ver(max_os_raw, "runtime macos_max")?;
            if !min_os.matches_upper_prefix(max_os_raw).unwrap_or(false) {
                return Err(compat_err(format!(
                    "runtime {} macos_min > macos_max",
                    row.version
                )));
            }
        }
        let min_xc = parse_apple_ver(&row.xcode_min, "runtime xcode_min")?;
        if let Some(max_xc_raw) = &row.xcode_max {
            let _ = parse_apple_ver(max_xc_raw, "runtime xcode_max")?;
            if !min_xc.matches_upper_prefix(max_xc_raw).unwrap_or(false) {
                return Err(compat_err(format!(
                    "runtime {} xcode_min > xcode_max",
                    row.version
                )));
            }
        }
        if row.archs.is_empty() || row.variants.is_empty() {
            return Err(compat_err(format!(
                "runtime {} missing archs/variants",
                row.version
            )));
        }
        for variant in &row.variants {
            if variant.approx_download_bytes == 0
                || variant.approx_download_bytes >= variant.approx_installed_bytes
                || variant.identifier.trim().is_empty()
            {
                return Err(compat_err(format!(
                    "runtime {} variant '{}' has invalid bytes or id",
                    row.version, variant.arch
                )));
            }
        }
        if !seen_keys.insert((row.platform.clone(), row.version.clone(), row.build.clone())) {
            return Err(compat_err(format!(
                "duplicate runtime {} ({})",
                row.version, row.build
            )));
        }
        parsed_versions.push((ver.triple(), row.build.as_str()));
    }
    ensure_descending_versions(&parsed_versions, "runtimes")
}

/// Validates SDK-to-runtime coverage, host arch release coverage, and Linux defaults.
fn validate_cross_references(matrix: &CompatMatrix) -> Result<(), CoreError> {
    for xcode in &matrix.xcodes {
        let sdk = parse_apple_ver(&xcode.bundled_ios_sdk, "bundled_ios_sdk")?;
        if !matrix.runtimes.iter().any(|rt| {
            rt.platform.eq_ignore_ascii_case("iOS")
                && AppleVersion::parse(&rt.version).is_some_and(|v| v.triple() == sdk.triple())
        }) {
            return Err(compat_err(format!(
                "xcode {} bundled_ios_sdk {} has no matching runtime row",
                xcode.version, xcode.bundled_ios_sdk
            )));
        }
    }
    for release in &matrix.macos_releases {
        for arch in &release.archs {
            let has_release = matrix.xcodes.iter().any(|xc| {
                xc.channel == CompatChannel::Release
                    && xc.archs.iter().any(|a| a.eq_ignore_ascii_case(arch))
                    && AppleVersion::parse(&xc.macos_min)
                        .is_some_and(|min| min.major <= release.major)
                    && xc
                        .macos_max
                        .as_deref()
                        .and_then(AppleVersion::parse)
                        .is_none_or(|max| max.major >= release.major)
            });
            if !has_release {
                return Err(compat_err(format!(
                    "macOS {} ({arch}) has no compatible release Xcode",
                    release.codename
                )));
            }
        }
    }
    validate_version_str(&matrix.linux_xsim_defaults.x86_64)?;
    validate_version_str(&matrix.linux_xsim_defaults.arm64)?;
    Ok(())
}

/// Checks strictly descending sort order on `(version_triple, build)`.
fn ensure_descending_versions(
    items: &[((u32, u32, u32), &str)],
    label: &str,
) -> Result<(), CoreError> {
    for pair in items.windows(2) {
        if let (Some(a), Some(b)) = (pair.first(), pair.get(1))
            && a <= b
        {
            return Err(compat_err(format!(
                "{label} must be sorted strictly descending by version"
            )));
        }
    }
    Ok(())
}

/// Resolves a complete `(Xcode, Simulator runtime)` provisioning plan offline without network calls.
///
/// # Errors
///
/// Returns [`CompatResolutionError`] with a stable [`CompatErrorCode`] and actionable
/// remediation steps when the host `macOS` version, architecture, constraints, or disk
/// space cannot be satisfied cleanly.
pub fn resolve_macos_plan(
    matrix: &CompatMatrix,
    host: &MacHostFacts,
    installed_xcodes: &[InstalledXcodeSummary],
    installed_runtimes: &[InstalledRuntimeSummary],
    request: &MacSetupRequest,
) -> Result<MacProvisionPlan, CompatResolutionError> {
    let seq = matrix.sequence;
    let host_ver = parse_host_macos(host, seq)?;
    let arch = normalize_host_arch(&host.physical_arch, seq)?;
    let mut warnings = Vec::new();
    check_host_warnings_and_major(
        matrix,
        host,
        host_ver,
        installed_xcodes,
        request,
        &mut warnings,
    )?;

    let (chosen_xc, chosen_rt) = resolve_pair(
        matrix,
        host_ver,
        &arch,
        installed_xcodes,
        request,
        &mut warnings,
    )?;

    let runtime_reused = chosen_rt.build != "unverified"
        && installed_runtimes.iter().any(|ir| {
            ir.ready
                && ir.platform.eq_ignore_ascii_case("iOS")
                && ir.version == chosen_rt.version
                && (ir.build == chosen_rt.build || ir.build.is_empty())
        });
    let need_xcode_download = chosen_xc.reused_path.is_none();
    let need_runtime_download = !runtime_reused;
    let peak_bytes = compute_peak_disk_bytes(
        chosen_xc.dl_bytes,
        chosen_xc.expanded_bytes,
        chosen_rt.dl_bytes,
        chosen_rt.installed_bytes,
        need_xcode_download,
        need_runtime_download,
    );
    check_disk_budget(host.available_disk_bytes, peak_bytes, seq)?;

    let evidence = combine_evidence(chosen_xc.evidence, chosen_rt.evidence);
    Ok(MacProvisionPlan {
        matrix_sequence: seq,
        host_macos: host.macos_version.clone(),
        physical_arch: arch,
        selected_xcode_version: chosen_xc.version,
        selected_xcode_build: chosen_xc.build,
        selected_xcode_variant: chosen_xc.variant_id,
        reused_xcode_path: chosen_xc.reused_path,
        xcode_action: provision_action(need_xcode_download),
        need_apple_auth: need_xcode_download,
        selected_runtime_version: chosen_rt.version,
        selected_runtime_build: chosen_rt.build,
        selected_runtime_variant: chosen_rt.variant_arch,
        runtime_action: provision_action(need_runtime_download),
        estimated_peak_disk_bytes: peak_bytes,
        evidence,
        warnings,
    })
}

const fn provision_action(need_download: bool) -> ProvisionArtifactAction {
    if need_download {
        ProvisionArtifactAction::DownloadAndInstall
    } else {
        ProvisionArtifactAction::ReuseInstalled
    }
}

/// Resolved internal Xcode candidate representation before final plan assembly.
struct ChosenXcode {
    version: String,
    build: String,
    variant_id: String,
    dl_bytes: u64,
    expanded_bytes: u64,
    reused_path: Option<PathBuf>,
    evidence: CompatEvidence,
}

/// Resolved internal Simulator runtime candidate representation before final plan assembly.
struct ChosenRuntime<'a> {
    version: String,
    build: String,
    variant_arch: String,
    row: Option<&'a SimRuntimeRow>,
    dl_bytes: u64,
    installed_bytes: u64,
    evidence: CompatEvidence,
}

/// Validates host `macOS` major, emits Rosetta/point-release warnings, and fails closed on unknown majors.
fn check_host_warnings_and_major(
    matrix: &CompatMatrix,
    host: &MacHostFacts,
    host_ver: AppleVersion,
    installed_xcodes: &[InstalledXcodeSummary],
    request: &MacSetupRequest,
    warnings: &mut Vec<CompatWarning>,
) -> Result<(), CompatResolutionError> {
    if host.running_under_rosetta {
        warnings.push(CompatWarning {
            code: CompatWarningCode::RunningUnderRosetta,
            message: String::from(
                "xtoolbox is running under Rosetta 2 on Apple Silicon; install the native macos-aarch64 build",
            ),
        });
    }
    let min_major = matrix
        .macos_releases
        .iter()
        .map(|r| r.major)
        .min()
        .unwrap_or(0);
    let max_major = matrix
        .macos_releases
        .iter()
        .map(|r| r.major)
        .max()
        .unwrap_or(0);
    if host_ver.major < min_major {
        return Err(res_err(
            CompatErrorCode::HostMacosTooOld,
            matrix.sequence,
            format!(
                "macOS {} is older than minimum supported major {min_major}",
                host.macos_version
            ),
            vec![format!("Upgrade host macOS to major {min_major} or newer.")],
        ));
    }
    if let Some(row) = matrix
        .macos_releases
        .iter()
        .find(|r| r.major == host_ver.major)
    {
        if let Some(known_max) = AppleVersion::parse(&row.latest_known)
            && host_ver.triple() > known_max.triple()
        {
            warnings.push(CompatWarning {
                code: CompatWarningCode::UnknownMacosPointRelease,
                message: format!(
                    "macOS {} is newer than tested {} point release {}; run 'xtoolbox update' for refreshed metadata",
                    host.macos_version, row.codename, row.latest_known
                ),
            });
        }
        return Ok(());
    }
    if host_ver.major > max_major {
        return check_unknown_macos_major(matrix, host, host_ver, installed_xcodes, request);
    }
    Ok(())
}

/// Handles hosts whose `macOS` major exceeds every known release in the matrix.
fn check_unknown_macos_major(
    matrix: &CompatMatrix,
    host: &MacHostFacts,
    host_ver: AppleVersion,
    installed_xcodes: &[InstalledXcodeSummary],
    request: &MacSetupRequest,
) -> Result<(), CompatResolutionError> {
    let has_local_ok = installed_xcodes.iter().any(|xc| {
        AppleVersion::parse(&xc.min_macos).is_some_and(|m| m.triple() <= host_ver.triple())
    });
    if has_local_ok || (request.allow_unverified && request.xcode_version.is_some()) {
        return Ok(());
    }
    Err(res_err(
        CompatErrorCode::UnknownHostMacosMajor,
        matrix.sequence,
        format!(
            "Bundled compatibility matrix (seq {}) predates macOS {}.",
            matrix.sequence, host.macos_version
        ),
        vec![
            String::from("Run 'xtoolbox update' first to fetch a newer compatibility matrix."),
            String::from("Or pass '--xcode <ver> --allow-unverified' to test an unverified build."),
        ],
    ))
}

/// Resolve host constraints before ranking runtimes so both selections use the same builds.
fn resolve_pair<'a>(
    matrix: &'a CompatMatrix,
    host_ver: AppleVersion,
    arch: &str,
    installed: &[InstalledXcodeSummary],
    request: &MacSetupRequest,
    warnings: &mut Vec<CompatWarning>,
) -> Result<(ChosenXcode, ChosenRuntime<'a>), CompatResolutionError> {
    let requested = request.xcode_version.as_deref().map(str::trim);
    let mut candidates = host_xcode_candidates(matrix, host_ver, arch, request)?;
    let mut runtime =
        resolve_runtime_choice(matrix, host_ver, arch, request, &candidates, warnings)?;
    if let Some(version) = requested
        && candidates.is_empty()
    {
        warnings.push(CompatWarning {
            code: CompatWarningCode::UnverifiedSelection,
            message: format!(
                "Using unverified Xcode '{version}' absent from matrix seq {}",
                matrix.sequence
            ),
        });
        let xcode = build_unverified_xcode(version, arch, installed, host_ver, &runtime.version);
        return Ok((xcode, runtime));
    }

    let fallback = candidates.first().copied();
    candidates.retain(|xc| match runtime.row {
        Some(row) => runtime_supports_xcode(matrix, row, xc),
        None => runtime_meets_xcode_floor(&runtime.version, xc),
    });
    if candidates.is_empty()
        && let (Some(version), Some(row)) = (requested, fallback)
    {
        if !request.allow_unverified {
            return Err(res_err(
                CompatErrorCode::NoVerifiedCombination,
                matrix.sequence,
                format!(
                    "Xcode {version} is not verified to run iOS {} Simulator runtime.",
                    runtime.version
                ),
                vec![format!(
                    "Pass '--allow-unverified' to test Xcode {version} with iOS {} anyway.",
                    runtime.version
                )],
            ));
        }
        warnings.push(CompatWarning {
            code: CompatWarningCode::UnverifiedSelection,
            message: format!(
                "Using unverified Xcode {version} with iOS {} Simulator runtime (--allow-unverified)",
                runtime.version
            ),
        });
        runtime.evidence = CompatEvidence::Unverified;
        candidates.push(row);
    }
    let xcode = choose_xcode(
        &candidates,
        installed,
        host_ver,
        arch,
        &runtime,
        matrix.sequence,
    )?;
    Ok((xcode, runtime))
}

/// An empty result for an explicit version means the user opted into an uncataloged Xcode.
fn host_xcode_candidates<'a>(
    matrix: &'a CompatMatrix,
    host_ver: AppleVersion,
    arch: &str,
    request: &MacSetupRequest,
) -> Result<Vec<&'a XcodeReleaseRow>, CompatResolutionError> {
    let requested = request.xcode_version.as_deref().map(str::trim);
    let candidates: Vec<_> = matrix
        .xcodes
        .iter()
        .filter(|xc| {
            let matches = match requested {
                Some(version) => xc.version == version,
                None => xc.channel == CompatChannel::Release,
            };
            matches && xcode_fits_host(xc, host_ver, arch)
        })
        .collect();
    let Some(version) = requested.filter(|_| candidates.is_empty()) else {
        return Ok(candidates);
    };
    if let Some(row) = matrix.xcodes.iter().find(|xc| xc.version == version) {
        return Err(res_err(
            CompatErrorCode::XcodeIncompatibleWithHost,
            matrix.sequence,
            format!(
                "Xcode {} ({}) requires macOS {} (max {:?}) on {:?}, incompatible with macOS {host_ver} ({arch}).",
                row.version, row.build, row.macos_min, row.macos_max, row.archs
            ),
            vec![String::from(
                "Omit '--xcode' to let xtoolbox pick a host-compatible Xcode automatically.",
            )],
        ));
    }
    if request.allow_unverified {
        return Ok(candidates);
    }
    Err(res_err(
        CompatErrorCode::UnknownXcode,
        matrix.sequence,
        format!(
            "Xcode '{version}' is not in compatibility matrix seq {}.",
            matrix.sequence
        ),
        vec![
            String::from("Run 'xtoolbox update' to refresh supported Xcode releases."),
            format!(
                "Or pass '--xcode {version} --allow-unverified' to test outside curated bounds."
            ),
        ],
    ))
}

/// Prefer a compatible pair, retaining an explicit unmatched runtime for precise diagnostics.
fn resolve_runtime_choice<'a>(
    matrix: &'a CompatMatrix,
    host_ver: AppleVersion,
    arch: &str,
    request: &MacSetupRequest,
    candidates: &[&XcodeReleaseRow],
    warnings: &mut Vec<CompatWarning>,
) -> Result<ChosenRuntime<'a>, CompatResolutionError> {
    let query = request.ios_runtime.as_deref().map(strip_ios_family_prefix);
    let unknown_xcode = request.xcode_version.is_some() && candidates.is_empty();
    let mut matching = matrix
        .runtimes
        .iter()
        .filter(|rt| runtime_matches(rt, query));
    let mut on_host = matching
        .clone()
        .filter(|rt| runtime_fits_host(rt, host_ver, arch));
    if let Some(row) = on_host.clone().find(|rt| {
        unknown_xcode
            || candidates
                .iter()
                .any(|xc| runtime_supports_xcode(matrix, rt, xc))
    }) {
        return build_chosen_runtime(row, arch);
    }
    if let Some(clean) = query {
        if let Some(row) = on_host.next().or_else(|| matching.next()) {
            return validate_runtime_for_host(matrix, row, host_ver, arch, candidates);
        }
        if request.allow_unverified {
            warnings.push(CompatWarning {
                code: CompatWarningCode::UnverifiedSelection,
                message: format!(
                    "Using unverified iOS runtime '{clean}' absent from matrix seq {}",
                    matrix.sequence
                ),
            });
            return Ok(ChosenRuntime {
                version: clean.to_owned(),
                build: String::from("unverified"),
                variant_arch: String::from(arch),
                row: None,
                dl_bytes: 9_000_000_000,
                installed_bytes: 10_500_000_000,
                evidence: CompatEvidence::Unverified,
            });
        }
        return Err(unknown_runtime_err(matrix, clean));
    }
    Err(res_err(
        CompatErrorCode::NoVerifiedCombination,
        matrix.sequence,
        format!(
            "No verified iOS Simulator runtime fits macOS {host_ver} ({arch}) and the requested Xcode."
        ),
        vec![String::from(
            "Run 'xtoolbox update' or select another Xcode.",
        )],
    ))
}

/// Validates a matched [`SimRuntimeRow`] against host `macOS` and CPU architecture.
fn validate_runtime_for_host<'a>(
    matrix: &CompatMatrix,
    row: &'a SimRuntimeRow,
    host_ver: AppleVersion,
    arch: &str,
    candidates: &[&XcodeReleaseRow],
) -> Result<ChosenRuntime<'a>, CompatResolutionError> {
    let min_os = AppleVersion::parse(&row.macos_min).unwrap_or(host_ver);
    if host_ver.triple() < min_os.triple() {
        let best_alt = best_runtime_for_host(matrix, host_ver, arch, candidates);
        let mut remediation = vec![format!(
            "Upgrade host macOS to {} or later to run iOS {} ({}).",
            row.macos_min, row.version, row.build
        )];
        if let Some(alt) = best_alt {
            remediation.push(format!(
                "Or keep macOS {host_ver} and run 'xtoolbox setup --dry-run --ios-runtime {}' instead.",
                alt.version
            ));
        }
        return Err(res_err(
            CompatErrorCode::RuntimeRequiresNewerMacos,
            matrix.sequence,
            format!(
                "iOS {} Simulator runtime ({}) requires macOS >= {} (and Xcode >= {}), but host runs macOS {host_ver}.",
                row.version, row.build, row.macos_min, row.xcode_min
            ),
            remediation,
        ));
    }
    if !row.archs.iter().any(|a| a.eq_ignore_ascii_case(arch))
        || row
            .macos_max
            .as_deref()
            .is_some_and(|m| !host_ver.matches_upper_prefix(m).unwrap_or(true))
    {
        return Err(res_err(
            CompatErrorCode::NoVerifiedCombination,
            matrix.sequence,
            format!(
                "iOS {} runtime does not support macOS {host_ver} on {arch}.",
                row.version
            ),
            vec![String::from(
                "Select a runtime supporting your host architecture and macOS version.",
            )],
        ));
    }
    build_chosen_runtime(row, arch)
}

/// Prefer a usable active installation, then the newest usable installation in matrix order.
fn choose_xcode(
    candidates: &[&XcodeReleaseRow],
    installed: &[InstalledXcodeSummary],
    host_ver: AppleVersion,
    arch: &str,
    runtime: &ChosenRuntime<'_>,
    sequence: u64,
) -> Result<ChosenXcode, CompatResolutionError> {
    let mut reused = None;
    for row in candidates {
        if let Some(local) = find_installed_xcode(
            installed,
            &row.version,
            Some(&row.build),
            host_ver,
            &runtime.version,
        ) {
            if local.active {
                return build_chosen_xcode(row, arch, Some(local.path.clone()));
            }
            if reused.is_none() {
                reused = Some((*row, local));
            }
        }
    }
    if let Some((row, local)) = reused {
        return build_chosen_xcode(row, arch, Some(local.path.clone()));
    }
    let preferred = candidates
        .iter()
        .copied()
        .find(|xc| xc.bundled_ios_sdk == runtime.version)
        .or_else(|| candidates.first().copied())
        .ok_or_else(|| {
            res_err(
                CompatErrorCode::NoVerifiedCombination,
                sequence,
                format!(
                    "No verified Xcode satisfies macOS {host_ver} ({arch}) for iOS {}.",
                    runtime.version
                ),
                vec![String::from(
                    "Upgrade macOS or select a compatible --ios-runtime.",
                )],
            )
        })?;
    build_chosen_xcode(preferred, arch, None)
}

/// Local bundle metadata must independently establish host and SDK compatibility.
fn find_installed_xcode<'a>(
    installed: &'a [InstalledXcodeSummary],
    version: &str,
    build: Option<&str>,
    host_ver: AppleVersion,
    runtime: &str,
) -> Option<&'a InstalledXcodeSummary> {
    let target = AppleVersion::parse(runtime)?;
    installed
        .iter()
        .filter(|xc| {
            if xc.version != version {
                return false;
            }
            let build_matches = match build {
                Some(expected) => xc.build == expected,
                None => {
                    validate_version_str(&xc.build).is_ok()
                        && !matches!(xc.build.as_str(), "unknown" | "unverified")
                }
            };
            let host_ok = AppleVersion::parse(&xc.min_macos)
                .is_some_and(|min| min.triple() <= host_ver.triple());
            let sdk_ok = AppleVersion::parse(&xc.bundled_ios_sdk)
                .is_some_and(|sdk| sdk.triple() >= target.triple());
            build_matches && host_ok && sdk_ok
        })
        .max_by_key(|xc| xc.active)
}

/// Only an explicit uncataloged version can use the build ID from a local bundle.
fn build_unverified_xcode(
    clean: &str,
    arch: &str,
    installed: &[InstalledXcodeSummary],
    host_ver: AppleVersion,
    runtime: &str,
) -> ChosenXcode {
    let local = find_installed_xcode(installed, clean, None, host_ver, runtime);
    ChosenXcode {
        version: clean.to_owned(),
        build: local.map_or_else(|| String::from("unverified"), |xc| xc.build.clone()),
        variant_id: String::from(if arch == "arm64" {
            "apple_silicon"
        } else {
            "universal"
        }),
        dl_bytes: 4_500_000_000,
        expanded_bytes: 16_000_000_000,
        reused_path: local.map(|xc| xc.path.clone()),
        evidence: CompatEvidence::Unverified,
    }
}

/// Constructs [`ChosenRuntime`] picking `arm64` variant before `universal` on Apple Silicon.
fn build_chosen_runtime<'a>(
    row: &'a SimRuntimeRow,
    arch: &str,
) -> Result<ChosenRuntime<'a>, CompatResolutionError> {
    let preferred = row
        .variants
        .iter()
        .find(|v| v.arch.eq_ignore_ascii_case(arch))
        .or_else(|| {
            row.variants
                .iter()
                .find(|v| v.arch.eq_ignore_ascii_case("universal"))
        })
        .or_else(|| row.variants.first())
        .ok_or_else(|| CompatResolutionError {
            code: CompatErrorCode::NoVerifiedCombination,
            matrix_sequence: 0,
            message: format!("runtime {} has no variant for {arch}", row.version),
            remediation: Vec::new(),
        })?;
    Ok(ChosenRuntime {
        version: row.version.clone(),
        build: row.build.clone(),
        variant_arch: preferred.arch.clone(),
        row: Some(row),
        dl_bytes: preferred.approx_download_bytes,
        installed_bytes: preferred.approx_installed_bytes,
        evidence: row.evidence,
    })
}

/// Constructs [`ChosenXcode`] picking `apple_silicon` variant before `universal` on Apple Silicon.
fn build_chosen_xcode(
    row: &XcodeReleaseRow,
    arch: &str,
    reused_path: Option<PathBuf>,
) -> Result<ChosenXcode, CompatResolutionError> {
    let preferred = if arch == "arm64" {
        row.variants
            .iter()
            .find(|v| v.id == "apple_silicon")
            .or_else(|| row.variants.first())
    } else {
        row.variants
            .iter()
            .find(|v| v.archs.iter().any(|a| a.eq_ignore_ascii_case(arch)))
            .or_else(|| row.variants.first())
    }
    .ok_or_else(|| CompatResolutionError {
        code: CompatErrorCode::XcodeIncompatibleWithHost,
        matrix_sequence: 0,
        message: format!("Xcode {} has no variant supporting {arch}", row.version),
        remediation: Vec::new(),
    })?;
    Ok(ChosenXcode {
        version: row.version.clone(),
        build: row.build.clone(),
        variant_id: preferred.id.clone(),
        dl_bytes: preferred.approx_download_bytes,
        expanded_bytes: preferred.approx_expanded_bytes,
        reused_path,
        evidence: row.evidence,
    })
}

/// Parses and validates host `macOS` version input.
fn parse_host_macos(host: &MacHostFacts, seq: u64) -> Result<AppleVersion, CompatResolutionError> {
    AppleVersion::parse(&host.macos_version).ok_or_else(|| {
        res_err(
            CompatErrorCode::InvalidInput,
            seq,
            format!("invalid host macOS version '{}'", host.macos_version),
            Vec::new(),
        )
    })
}

/// Normalizes physical architecture strings (`aarch64` -> `arm64`).
fn normalize_host_arch(raw: &str, seq: u64) -> Result<String, CompatResolutionError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "aarch64" | "arm64" => Ok(String::from("arm64")),
        "x86_64" | "amd64" => Ok(String::from("x86_64")),
        _ => Err(res_err(
            CompatErrorCode::InvalidInput,
            seq,
            format!("unsupported macOS CPU architecture '{raw}'"),
            Vec::new(),
        )),
    }
}

/// Strips an optional `iOS-` or `iOS ` prefix while retaining any family suffix.
fn strip_ios_family_prefix(raw: &str) -> &str {
    let mut s = raw.trim();
    if s.get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("ios-") || p.eq_ignore_ascii_case("ios "))
    {
        s = s.get(4..).unwrap_or("").trim();
    }
    s
}

/// A default or family request selects releases only. An exact version can opt into a prerelease.
fn runtime_matches(rt: &SimRuntimeRow, query: Option<&str>) -> bool {
    if !rt.platform.eq_ignore_ascii_case("iOS") {
        return false;
    }
    let Some(query) = query else {
        return rt.channel == CompatChannel::Release;
    };
    if let Some(major) = query
        .strip_suffix(".x")
        .or_else(|| query.strip_suffix(".X"))
        .and_then(parse_ascii_u32)
    {
        return rt.channel == CompatChannel::Release
            && AppleVersion::parse(&rt.version).is_some_and(|v| v.major == major);
    }
    rt.version == query
}

/// Checks whether a [`SimRuntimeRow`] meets host `macOS` version and arch limits.
fn runtime_fits_host(rt: &SimRuntimeRow, host_ver: AppleVersion, arch: &str) -> bool {
    let min_ok =
        AppleVersion::parse(&rt.macos_min).is_some_and(|m| host_ver.triple() >= m.triple());
    let max_ok = rt
        .macos_max
        .as_deref()
        .is_none_or(|m| host_ver.matches_upper_prefix(m).unwrap_or(true));
    let arch_ok = rt.archs.iter().any(|a| a.eq_ignore_ascii_case(arch));
    min_ok && max_ok && arch_ok
}

/// Checks whether an [`XcodeReleaseRow`] meets host `macOS` version and arch limits.
fn xcode_fits_host(xc: &XcodeReleaseRow, host_ver: AppleVersion, arch: &str) -> bool {
    let min_ok =
        AppleVersion::parse(&xc.macos_min).is_some_and(|m| host_ver.triple() >= m.triple());
    let max_ok = xc
        .macos_max
        .as_deref()
        .is_none_or(|m| host_ver.matches_upper_prefix(m).unwrap_or(true));
    let arch_ok = xc.archs.iter().any(|a| a.eq_ignore_ascii_case(arch));
    min_ok && max_ok && arch_ok
}

/// Checks whether `rt` and `xc` are mutually compatible according to overrides and bounds.
fn runtime_supports_xcode(matrix: &CompatMatrix, rt: &SimRuntimeRow, xc: &XcodeReleaseRow) -> bool {
    if let Some(ov) = matrix.support_overrides.iter().find(|o| {
        o.xcode_version == xc.version
            && o.xcode_build == xc.build
            && o.runtime_version == rt.version
            && o.runtime_build == rt.build
    }) {
        return ov.allowed;
    }
    let Some(xc_ver) = AppleVersion::parse(&xc.version) else {
        return false;
    };
    let min_xc_ok =
        AppleVersion::parse(&rt.xcode_min).is_some_and(|m| xc_ver.triple() >= m.triple());
    let max_xc_ok = rt
        .xcode_max
        .as_deref()
        .and_then(AppleVersion::parse)
        .is_none_or(|m| xc_ver.triple() <= m.triple());
    min_xc_ok && max_xc_ok && runtime_meets_xcode_floor(&rt.version, xc)
}

fn runtime_meets_xcode_floor(runtime: &str, xc: &XcodeReleaseRow) -> bool {
    let Some(rt_ver) = AppleVersion::parse(runtime) else {
        return false;
    };
    AppleVersion::parse(&xc.simulator_ios_min).is_some_and(|f| rt_ver.triple() >= f.triple())
}

/// Suggest only alternatives that work with the same host and Xcode constraints.
fn best_runtime_for_host<'a>(
    matrix: &'a CompatMatrix,
    host_ver: AppleVersion,
    arch: &str,
    candidates: &[&XcodeReleaseRow],
) -> Option<&'a SimRuntimeRow> {
    matrix
        .runtimes
        .iter()
        .filter(|rt| runtime_matches(rt, None) && runtime_fits_host(rt, host_ver, arch))
        .find(|rt| {
            candidates
                .iter()
                .any(|xc| runtime_supports_xcode(matrix, rt, xc))
        })
}

/// Computes peak disk budget across required Xcode + runtime provisioning steps.
fn compute_peak_disk_bytes(
    xc_dl: u64,
    xc_exp: u64,
    rt_dl: u64,
    rt_inst: u64,
    need_xcode: bool,
    need_runtime: bool,
) -> u64 {
    let xc_peak = if need_xcode {
        xc_dl
            .saturating_add(xc_exp)
            .saturating_add(xc_dl / 2)
            .saturating_add(XIP_EXPANSION_RESERVE_BYTES)
    } else {
        0
    };
    let rt_peak = if need_runtime {
        rt_dl
            .saturating_add(rt_inst)
            .saturating_add(RUNTIME_INSTALL_RESERVE_BYTES)
    } else {
        0
    };
    xc_peak.saturating_add(rt_peak)
}

/// Fails closed before network transfers if available disk is below `peak_bytes`.
fn check_disk_budget(
    avail: Option<u64>,
    peak_bytes: u64,
    seq: u64,
) -> Result<(), CompatResolutionError> {
    if let Some(free) = avail
        && free < peak_bytes
    {
        return Err(res_err(
            CompatErrorCode::InsufficientDiskSpace,
            seq,
            format!(
                "Insufficient free disk space: {free} bytes available, {peak_bytes} bytes peak required."
            ),
            vec![format!(
                "Ensure at least {} GiB is free, then rerun 'xtoolbox setup --dry-run'.",
                peak_bytes / (1024 * 1024 * 1024) + 1
            )],
        ));
    }
    Ok(())
}

/// Combines two [`CompatEvidence`] levels conservatively (`Unverified` < `Derived` < `NativeVerified`).
const fn combine_evidence(a: CompatEvidence, b: CompatEvidence) -> CompatEvidence {
    match (a, b) {
        (CompatEvidence::Unverified, _) | (_, CompatEvidence::Unverified) => {
            CompatEvidence::Unverified
        }
        (CompatEvidence::NativeVerified, CompatEvidence::NativeVerified) => {
            CompatEvidence::NativeVerified
        }
        _ => CompatEvidence::Derived,
    }
}

/// Builds an error when `--ios-runtime` is absent from the curated matrix.
fn unknown_runtime_err(matrix: &CompatMatrix, clean: &str) -> CompatResolutionError {
    let known: Vec<&str> = matrix.runtimes.iter().map(|r| r.version.as_str()).collect();
    res_err(
        CompatErrorCode::UnknownRuntime,
        matrix.sequence,
        format!(
            "iOS runtime '{clean}' is not in compatibility matrix seq {}.",
            matrix.sequence
        ),
        vec![
            format!("Known runtimes: {}", known.join(", ")),
            String::from(
                "Run 'xtoolbox update' or pass '--allow-unverified' to inspect live Apple metadata.",
            ),
        ],
    )
}

/// Parses an [`AppleVersion`] during validation or returns [`CoreError::ConfigInvalid`].
fn parse_apple_ver(raw: &str, field: &str) -> Result<AppleVersion, CoreError> {
    AppleVersion::parse(raw).ok_or_else(|| compat_err(format!("invalid {field} version '{raw}'")))
}

/// Constructs [`CoreError::ConfigInvalid`] for compatibility validation failures.
fn compat_err(message: impl Into<String>) -> CoreError {
    CoreError::ConfigInvalid {
        message: message.into(),
    }
}

/// Constructs [`CompatResolutionError`].
const fn res_err(
    code: CompatErrorCode,
    matrix_sequence: u64,
    message: String,
    remediation: Vec<String>,
) -> CompatResolutionError {
    CompatResolutionError {
        code,
        matrix_sequence,
        message,
        remediation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scaleway_host(macos: &str) -> MacHostFacts {
        MacHostFacts {
            macos_version: macos.to_owned(),
            macos_build: String::from("24G90"),
            physical_arch: String::from("aarch64"),
            running_under_rosetta: false,
            available_disk_bytes: Some(150 * 1024 * 1024 * 1024),
        }
    }

    #[test]
    fn bundled_matrix_validates_and_stays_under_include_cap() {
        assert!(BUNDLED_COMPATIBILITY_JSON.len() < COMPAT_MATRIX_BYTES_MAX);
        let matrix = bundled_compat_matrix().unwrap();
        assert_eq!(matrix.schema, COMPAT_SCHEMA_VERSION);
        assert!(matrix.sequence >= 2_026_121_201);
        assert_eq!(bundled_compat_sha256().len(), 64);
    }

    #[test]
    fn resolves_scaleway_m2_sequoia_vs_tahoe_for_ios_26_5() {
        let matrix = bundled_compat_matrix().unwrap();
        let req_26_5 = MacSetupRequest {
            xcode_version: None,
            ios_runtime: Some(String::from("26.5")),
            allow_unverified: false,
        };

        // Case A: Sequoia 15.6.1 cannot host Xcode/iOS 26.5 -> fail closed before login/download.
        let err =
            resolve_macos_plan(&matrix, &scaleway_host("15.6.1"), &[], &[], &req_26_5).unwrap_err();
        assert_eq!(err.code, CompatErrorCode::RuntimeRequiresNewerMacos);
        assert!(err.message.contains("26.2"));
        assert!(
            err.remediation
                .iter()
                .any(|r| r.contains("--ios-runtime 26.2"))
        );

        // Case B: Tahoe 26.4 resolves Apple Silicon Xcode 26.6 + iOS 26.5 (arm64).
        let plan_b =
            resolve_macos_plan(&matrix, &scaleway_host("26.4"), &[], &[], &req_26_5).unwrap();
        assert_eq!(plan_b.physical_arch, "arm64");
        assert_eq!(plan_b.selected_xcode_version, "26.6");
        assert_eq!(plan_b.selected_xcode_build, "17F113");
        assert_eq!(plan_b.selected_xcode_variant, "apple_silicon");
        assert_eq!(plan_b.selected_runtime_version, "26.5");
        assert_eq!(plan_b.selected_runtime_build, "23F77");
        assert_eq!(plan_b.selected_runtime_variant, "arm64");
        assert_eq!(
            plan_b.xcode_action,
            ProvisionArtifactAction::DownloadAndInstall
        );
        assert!(plan_b.need_apple_auth);
        assert_eq!(
            plan_b.runtime_action,
            ProvisionArtifactAction::DownloadAndInstall
        );

        // Case C: Preinstalled Xcode 26.6 + request iOS 26.2 reuses Xcode & skips auth.
        let installed_xc = vec![InstalledXcodeSummary {
            path: PathBuf::from("/Applications/Xcode-26.6.app"),
            version: String::from("26.6"),
            build: String::from("17F113"),
            min_macos: String::from("26.2"),
            bundled_ios_sdk: String::from("26.5"),
            active: true,
        }];
        let plan_c = resolve_macos_plan(
            &matrix,
            &scaleway_host("26.4"),
            &installed_xc,
            &[],
            &MacSetupRequest {
                xcode_version: None,
                ios_runtime: Some(String::from("26.2")),
                allow_unverified: false,
            },
        )
        .unwrap();
        assert_eq!(plan_c.xcode_action, ProvisionArtifactAction::ReuseInstalled);
        assert!(!plan_c.need_apple_auth);
        assert_eq!(
            plan_c.runtime_action,
            ProvisionArtifactAction::DownloadAndInstall
        );
    }

    #[test]
    fn explicit_xcode_constrains_default_and_family_runtime_selection() {
        let matrix = bundled_compat_matrix().unwrap();
        let host = scaleway_host("26.4");
        for ios_runtime in [None, Some(String::from("26.x"))] {
            for allow_unverified in [false, true] {
                let request = MacSetupRequest {
                    xcode_version: Some(String::from("26.3")),
                    ios_runtime: ios_runtime.clone(),
                    allow_unverified,
                };
                let plan = resolve_macos_plan(&matrix, &host, &[], &[], &request).unwrap();
                assert_eq!(plan.selected_xcode_version, "26.3");
                assert_eq!(plan.selected_runtime_version, "26.2");
                assert_eq!(plan.evidence, CompatEvidence::Derived);
                assert_eq!(plan.warnings, [] as [CompatWarning; 0]);
            }
        }
    }

    #[test]
    fn newer_runtime_remediation_respects_the_requested_xcode() {
        let matrix = bundled_compat_matrix().unwrap();
        let request = MacSetupRequest {
            xcode_version: Some(String::from("26.3")),
            ios_runtime: Some(String::from("27.x")),
            allow_unverified: true,
        };
        let err =
            resolve_macos_plan(&matrix, &scaleway_host("26.4"), &[], &[], &request).unwrap_err();
        assert_eq!(err.code, CompatErrorCode::RuntimeRequiresNewerMacos);
        assert!(
            err.remediation
                .iter()
                .any(|step| step.contains("--ios-runtime 26.2"))
        );
    }

    #[test]
    fn forced_incompatible_pair_is_unverified_and_warns() {
        let matrix = bundled_compat_matrix().unwrap();
        let host = scaleway_host("26.4");
        let mut request = MacSetupRequest {
            xcode_version: Some(String::from("26.3")),
            ios_runtime: Some(String::from("26.5")),
            allow_unverified: false,
        };
        let err = resolve_macos_plan(&matrix, &host, &[], &[], &request).unwrap_err();
        assert_eq!(err.code, CompatErrorCode::NoVerifiedCombination);
        request.allow_unverified = true;
        let plan = resolve_macos_plan(&matrix, &host, &[], &[], &request).unwrap();
        assert_eq!(plan.selected_xcode_version, "26.3");
        assert_eq!(plan.selected_runtime_version, "26.5");
        assert_eq!(plan.evidence, CompatEvidence::Unverified);
        assert!(plan.warnings.iter().any(|warning| {
            warning.code == CompatWarningCode::UnverifiedSelection
                && warning.message.contains("26.3")
                && warning.message.contains("26.5")
        }));
        let err =
            resolve_macos_plan(&matrix, &scaleway_host("15.6"), &[], &[], &request).unwrap_err();
        assert_eq!(err.code, CompatErrorCode::RuntimeRequiresNewerMacos);
    }

    fn local_xcode(
        version: &str,
        build: &str,
        min_macos: &str,
        sdk: &str,
    ) -> InstalledXcodeSummary {
        InstalledXcodeSummary {
            path: PathBuf::from("/Applications/Xcode.app"),
            version: version.to_owned(),
            build: build.to_owned(),
            min_macos: min_macos.to_owned(),
            bundled_ios_sdk: sdk.to_owned(),
            active: true,
        }
    }

    #[test]
    fn automatic_and_explicit_reuse_require_matching_build_host_and_sdk() {
        let matrix = bundled_compat_matrix().unwrap();
        let host = scaleway_host("26.4");
        for xcode_version in [None, Some(String::from("26.6"))] {
            let request = MacSetupRequest {
                xcode_version,
                ..MacSetupRequest::default()
            };
            for (build, min_macos, sdk) in [
                ("17F112", "26.2", "26.5"),
                ("", "26.2", "26.5"),
                ("17F113", "26.4.1", "26.5"),
                ("17F113", "unknown", "26.5"),
                ("17F113", "26.2", "26.4"),
                ("17F113", "26.2", "unknown"),
            ] {
                let installed = [local_xcode("26.6", build, min_macos, sdk)];
                let plan = resolve_macos_plan(&matrix, &host, &installed, &[], &request).unwrap();
                assert_eq!(plan.selected_xcode_build, "17F113");
                assert_eq!(
                    plan.xcode_action,
                    ProvisionArtifactAction::DownloadAndInstall
                );
                assert!(plan.reused_xcode_path.is_none());
                assert!(plan.need_apple_auth);
            }
            let installed = [local_xcode("26.6", "17F113", "26.4.0", "26.5.0")];
            let plan = resolve_macos_plan(&matrix, &host, &installed, &[], &request).unwrap();
            assert_eq!(plan.xcode_action, ProvisionArtifactAction::ReuseInstalled);
            assert!(!plan.need_apple_auth);
        }
    }

    #[test]
    fn uncataloged_xcode_reuse_requires_local_evidence_and_reports_actual_build() {
        let matrix = bundled_compat_matrix().unwrap();
        let host = scaleway_host("26.4");
        let request = MacSetupRequest {
            xcode_version: Some(String::from("26.9")),
            ios_runtime: Some(String::from("26.5")),
            allow_unverified: true,
        };
        for local in [
            local_xcode("26.9", "17X1", "26.5", "26.5"),
            local_xcode("26.9", "17X1", "26.2", "26.2"),
            local_xcode("26.9", "unknown", "26.2", "26.5"),
            local_xcode("26.8", "17X1", "26.2", "26.5"),
        ] {
            let plan = resolve_macos_plan(&matrix, &host, &[local], &[], &request).unwrap();
            assert!(plan.reused_xcode_path.is_none());
            assert_eq!(plan.selected_xcode_build, "unverified");
        }
        let installed = [local_xcode("26.9", "17X1", "26.2", "26.5")];
        let plan = resolve_macos_plan(&matrix, &host, &installed, &[], &request).unwrap();
        assert_eq!(plan.xcode_action, ProvisionArtifactAction::ReuseInstalled);
        assert_eq!(plan.selected_xcode_build, "17X1");
        assert_eq!(plan.evidence, CompatEvidence::Unverified);
    }

    #[test]
    fn enforces_staleness_and_override_rules() {
        let matrix = bundled_compat_matrix().unwrap();

        // Newer same-major point release (26.7) warns and succeeds.
        let point_plan = resolve_macos_plan(
            &matrix,
            &scaleway_host("26.7"),
            &[],
            &[],
            &MacSetupRequest::default(),
        )
        .unwrap();
        assert!(
            point_plan
                .warnings
                .iter()
                .any(|w| w.code == CompatWarningCode::UnknownMacosPointRelease)
        );

        // Unknown new major (28.0) fails closed without installed Xcode.
        let maj_err = resolve_macos_plan(
            &matrix,
            &scaleway_host("28.0"),
            &[],
            &[],
            &MacSetupRequest::default(),
        )
        .unwrap_err();
        assert_eq!(maj_err.code, CompatErrorCode::UnknownHostMacosMajor);

        // Hard-incompatible --xcode 26.6 on Sequoia 15.6 rejected EVEN WITH allow_unverified.
        let hard_err = resolve_macos_plan(
            &matrix,
            &scaleway_host("15.6"),
            &[],
            &[],
            &MacSetupRequest {
                xcode_version: Some(String::from("26.6")),
                ios_runtime: Some(String::from("26.2")),
                allow_unverified: true,
            },
        )
        .unwrap_err();
        assert_eq!(hard_err.code, CompatErrorCode::XcodeIncompatibleWithHost);

        let host = scaleway_host("26.4");
        let mut request = MacSetupRequest {
            xcode_version: Some(String::from("26.9")),
            ios_runtime: Some(String::from("26.5")),
            allow_unverified: false,
        };
        let unk_err = resolve_macos_plan(&matrix, &host, &[], &[], &request).unwrap_err();
        assert_eq!(unk_err.code, CompatErrorCode::UnknownXcode);
        request.allow_unverified = true;
        let allowed = resolve_macos_plan(&matrix, &host, &[], &[], &request).unwrap();
        assert_eq!(allowed.evidence, CompatEvidence::Unverified);
    }

    #[test]
    fn enforces_disk_budget_and_matrix_antidowngrade() {
        let matrix = bundled_compat_matrix().unwrap();
        let mut small_host = scaleway_host("26.4");
        small_host.available_disk_bytes = Some(5 * 1024 * 1024 * 1024);
        let disk_err = resolve_macos_plan(
            &matrix,
            &small_host,
            &[],
            &[],
            &MacSetupRequest {
                xcode_version: None,
                ios_runtime: Some(String::from("26.5")),
                allow_unverified: false,
            },
        )
        .unwrap_err();
        assert_eq!(disk_err.code, CompatErrorCode::InsufficientDiskSpace);

        let mut stale = matrix.clone();
        stale.sequence -= 1;
        assert_eq!(
            effective_matrix(matrix.clone(), Some(stale)).sequence,
            matrix.sequence
        );
        let mut newer = matrix.clone();
        newer.sequence += 10;
        assert_eq!(
            effective_matrix(matrix, Some(newer.clone())).sequence,
            newer.sequence
        );
    }

    #[test]
    fn rejects_url_schemes_oversized_unknown_fields_and_bad_bounds() {
        assert!(parse_and_validate_compat_json(b"").is_err());
        assert!(parse_and_validate_compat_json(&vec![b' '; COMPAT_MATRIX_BYTES_MAX + 1]).is_err());

        let with_url = BUNDLED_COMPATIBILITY_JSON.replace(
            "gdmf.apple.com/v2/assets",
            "https://gdmf.apple.com/v2/assets",
        );
        assert!(parse_and_validate_compat_json(with_url.as_bytes()).is_err());

        let unknown_field = BUNDLED_COMPATIBILITY_JSON.replacen(
            "\"schema\": 1,",
            "\"schema\": 1,\n  \"extra\": true,",
            1,
        );
        assert!(parse_and_validate_compat_json(unknown_field.as_bytes()).is_err());

        let bad_bounds = BUNDLED_COMPATIBILITY_JSON.replacen(
            "\"macos_min\": \"26.2\",\n      \"macos_max\": \"26\"",
            "\"macos_min\": \"26.5\",\n      \"macos_max\": \"26.2\"",
            1,
        );
        assert!(parse_and_validate_compat_json(bad_bounds.as_bytes()).is_err());
    }
}
