//! Signed manifest schema v1, minisign signature verification, `min_version_to_apply`
//! checks, `xsim` OCI release pins, and compatibility matrix evaluation (ADR-001..004).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::Path;

use minisign_verify::{PublicKey, Signature};
use rustix::fs::{Mode, OFlags, open, openat};
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

use crate::config::ToolboxConfig;
use crate::paths::ToolboxPaths;
use crate::{CoreError, TOOLBOX_VERSION, validate_version_str};

/// Current signed manifest JSON schema version (ADR-002).
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted manifest payload size in bytes (1 MiB).
///
/// A real release manifest is a few kilobytes; capping reads at 1 MiB prevents
/// unbounded memory allocation on corrupt or hostile responses.
pub const MANIFEST_BYTES_MAX: u64 = 1_048_576;

/// Maximum accepted detached `.minisig` file size in bytes (4 KiB).
pub const MINISIG_BYTES_MAX: u64 = 4_096;

/// Maximum asset download size accepted from a manifest (2 GiB).
///
/// Toolchain tarballs and `xtool` `AppImage` binaries stay well below 2 GiB;
/// large Apple artifacts are handled separately in Stage 2.1 (not in release manifests).
pub const ASSET_BYTES_MAX: u64 = 2 * 1024 * 1024 * 1024;

/// Maximum compatibility matrix rules permitted in a single manifest.
pub const COMPAT_RULES_MAX: usize = 128;

/// Maximum Component advisories permitted in a single manifest.
pub const ADVISORIES_MAX: usize = 64;

/// Maximum byte length of advisory `reason` and `remedy` text.
pub const ADVISORY_TEXT_BYTES_MAX: usize = 512;

/// Compiled-in `StackFlip` minisign public key (base64).
///
/// Official `StackFlip` CI release signing public key (ADR-002). The
/// corresponding secret key lives only in CI secrets.
pub const PRODUCTION_MINISIGN_PUBKEY: &str =
    "RWRnWsxbtW+bAQOUz+x4G/QwZuaQHKS+QxKnklz8K40gr3lqXBZfYAaH";

/// Release stream for signed manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    /// Promoted releases vetted on nightly first.
    Stable,
    /// Scheduled builds from `main`.
    Nightly,
}

impl Channel {
    /// Canonical lowercase name used in manifests, URLs, and config files.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Nightly => "nightly",
        }
    }

    /// Parses a canonical channel name.
    ///
    /// # Panics
    ///
    /// Panics only if an internal canonical-name invariant is violated.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let parsed = match trimmed {
            "stable" => Some(Self::Stable),
            "nightly" => Some(Self::Nightly),
            _ => None,
        };
        if let Some(channel) = parsed {
            assert_eq!(channel.as_str(), trimmed);
        }
        parsed
    }
}

/// Returns whether `version` is valid SemVer with a prerelease identifier, including `dev`.
#[must_use]
pub fn is_prerelease_version(version: &str) -> bool {
    Version::parse(version).is_ok_and(|version| !version.pre.is_empty())
}

/// Returns whether `version` parses as strict SemVer 2.0.0.
#[must_use]
pub fn is_valid_semver(version: &str) -> bool {
    Version::parse(version).is_ok()
}

/// Versioned component managed by `xtoolbox`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComponentId {
    /// The `xtoolbox` static CLI binary itself.
    Xtoolbox,
    /// Pinned `xtool` `AppImage` managed by `xtoolbox`.
    Xtool,
    /// Managed Swift toolchain (isolated `swiftly` in v1).
    Swift,
    /// Managed `xsim` simulator runtime host package.
    Xsim,
    /// Managed sibling `xdev` React Native / Expo / `NitroUI` builder CLI.
    Xdev,
}

impl ComponentId {
    /// Canonical lowercase identifier used on disk and in manifests.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xtoolbox => "xtoolbox",
            Self::Xtool => "xtool",
            Self::Swift => "swift",
            Self::Xsim => "xsim",
            Self::Xdev => "xdev",
        }
    }

    /// Parses a canonical component identifier.
    ///
    /// # Panics
    ///
    /// Panics only if an internal canonical-name invariant is violated.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let parsed = match trimmed {
            "xtoolbox" => Some(Self::Xtoolbox),
            "xtool" => Some(Self::Xtool),
            "swift" => Some(Self::Swift),
            "xsim" => Some(Self::Xsim),
            "xdev" => Some(Self::Xdev),
            _ => None,
        };
        if let Some(component) = parsed {
            assert_eq!(component.as_str(), trimmed);
        }
        parsed
    }
}

/// Visibility status of a component entry in a manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComponentStatus {
    /// Visible and installable by default.
    Stable,
    /// Hidden behind explicit `--preview` opt-in (ADR-001 Hard Boundary).
    Preview,
}

impl ComponentStatus {
    /// Canonical lowercase status string in `manifest.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Preview => "preview",
        }
    }

    /// Returns whether this component is visible for the given preview flag.
    #[must_use]
    pub const fn is_visible(self, include_preview: bool) -> bool {
        match self {
            Self::Stable => true,
            Self::Preview => include_preview,
        }
    }
}

/// Static declaration of a component slot in the toolbox manifest schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentSlot {
    /// Component identifier.
    pub id: ComponentId,
    /// Default exposure status before Stage 3 unlocks `xsim`.
    pub status: ComponentStatus,
}

/// Canonical component slots reserved in the manifest schema (ADR-001 & ADR-002).
pub const RESERVED_COMPONENT_SLOTS: [ComponentSlot; 5] = [
    ComponentSlot {
        id: ComponentId::Xtoolbox,
        status: ComponentStatus::Stable,
    },
    ComponentSlot {
        id: ComponentId::Xtool,
        status: ComponentStatus::Stable,
    },
    ComponentSlot {
        id: ComponentId::Swift,
        status: ComponentStatus::Stable,
    },
    ComponentSlot {
        id: ComponentId::Xsim,
        status: ComponentStatus::Stable,
    },
    ComponentSlot {
        id: ComponentId::Xdev,
        status: ComponentStatus::Stable,
    },
];

/// Looks up the default manifest slot for a component.
#[must_use]
pub const fn slot_for(component: ComponentId) -> ComponentSlot {
    let status = match component {
        ComponentId::Xtoolbox
        | ComponentId::Xtool
        | ComponentId::Swift
        | ComponentId::Xsim
        | ComponentId::Xdev => ComponentStatus::Stable,
    };
    ComponentSlot {
        id: component,
        status,
    }
}

/// Downloadable release asset pinned by SHA-256 and exact byte count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetSpec {
    /// HTTPS download URL (loopback HTTP allowed only in local tests).
    pub url: String,
    /// Lowercase 64-character hex SHA-256 digest.
    pub sha256: String,
    /// Exact expected byte length.
    pub bytes: u64,
    /// Optional `.zsync` delta URL (reserved for post-MVP optimization).
    #[serde(default)]
    pub zsync: Option<String>,
    /// Optional upstream signature URL.
    #[serde(default)]
    pub sig: Option<String>,
}

/// `xtoolbox` self-release section inside `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolboxReleaseEntry {
    /// Published `xtoolbox` version.
    pub version: String,
    /// Minimum running `xtoolbox` version capable of applying this manifest.
    pub min_version_to_apply: String,
    /// Target platform key (for example `linux-x86_64`) to asset spec.
    pub assets: BTreeMap<String, AssetSpec>,
}

/// Pinned upstream OCI runtime container image and matching GPL-3.0 corresponding source metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciRuntimePin {
    /// Upstream OCI image repository (`ghcr.io/stackflip/xsim-runtime`).
    pub repository: String,
    /// Release tag (`wave6.27e`).
    pub tag: String,
    /// Immutable OCI manifest digest (`sha256:<64 hex>`).
    pub digest: String,
    /// Verified OCI image ID (64 lowercase hex characters).
    pub image_id: String,
    /// Container platform (`linux/amd64`).
    pub platform: String,
    /// Optional URL to the corresponding GPL-3.0 fork source archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpl_source_url: Option<String>,
    /// Optional SHA-256 of the corresponding GPL-3.0 fork source archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpl_source_sha256: Option<String>,
    /// Optional exact byte size of the corresponding GPL-3.0 fork source archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpl_source_bytes: Option<u64>,
}

impl OciRuntimePin {
    /// Returns the immutable OCI image reference (`<repository>@<digest>`).
    #[must_use]
    pub fn pinned_ref(&self) -> String {
        format!("{}@{}", self.repository, self.digest)
    }
}

/// Managed component entry inside `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentEntry {
    /// Pinned component version for this channel.
    pub version: String,
    /// Visibility status; defaults to `stable` (`preview` requires explicit `--preview`).
    #[serde(default = "default_stable_status")]
    pub status: ComponentStatus,
    /// Target platform key to asset spec.
    #[serde(default)]
    pub assets: BTreeMap<String, AssetSpec>,
    /// Pinned OCI runtime image metadata (populated for Stage 3+ `xsim`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci: Option<OciRuntimePin>,
}

const fn default_stable_status() -> ComponentStatus {
    ComponentStatus::Stable
}

/// Components table inside `manifest.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestComponents {
    /// Pinned `xtool` `AppImage` release.
    #[serde(default)]
    pub xtool: Option<ComponentEntry>,
    /// Pinned Swift toolchain / `swiftly` release.
    #[serde(default)]
    pub swift: Option<ComponentEntry>,
    /// Managed `xsim` simulator host entry (optional).
    #[serde(default)]
    pub xsim: Option<ComponentEntry>,
    /// Managed sibling `xdev` CLI release (optional).
    #[serde(default)]
    pub xdev: Option<ComponentEntry>,
}

/// Compatibility classification in the manifest's `compat` matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompatStatus {
    /// Combination was tested together.
    Supported,
    /// Known incompatible combination.
    Unsupported,
}

/// One row of the `xtool` / `swift` compatibility matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatRule {
    /// `SemVer` requirement for `xtool` (for example `1.22.x` or `<1.21`).
    pub xtool: String,
    /// `SemVer` requirement for `swift` (for example `6.4.x` or `*`).
    pub swift: String,
    /// Support status when both requirements match.
    pub status: CompatStatus,
}

/// Known-bad version range published for one Component without a new `xtoolbox` release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentAdvisory {
    /// Affected Component.
    pub component: ComponentId,
    /// `SemVer` requirement matching affected versions (for example `<1.26.0`).
    pub known_bad: String,
    /// First version known to fix the problem, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_known_good: Option<String>,
    /// Short human-readable description of the problem.
    pub reason: String,
    /// Command that moves the user off the affected version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remedy: Option<String>,
}

/// Result of evaluating an `(xtool, swift)` version pair against `compat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum CompatEvaluation {
    /// Matched a `supported` rule.
    Supported,
    /// Matched an `unsupported` rule.
    Unsupported {
        /// Rule describing the incompatibility.
        rule: CompatRule,
    },
    /// No rule matched (for example a custom user pin outside the tested matrix).
    Unknown,
}

/// Verified, schema-validated `manifest.json` (schema v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManifest {
    /// Schema version (must equal [`MANIFEST_SCHEMA_VERSION`]).
    pub schema: u32,
    /// Channel this manifest belongs to.
    pub channel: Channel,
    /// Publication timestamp (RFC 3339 UTC).
    pub published_at: String,
    /// `xtoolbox` self-update release metadata.
    pub xtoolbox: ToolboxReleaseEntry,
    /// Managed component definitions.
    pub components: ManifestComponents,
    /// Tested `xtool` / `swift` compatibility rules.
    #[serde(default)]
    pub compat: Vec<CompatRule>,
    /// Known-bad Component versions; absent from manifests that publish none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<ComponentAdvisory>,
}

impl SignedManifest {
    /// A valid signature can outlive a change to the configured release channel.
    pub(crate) fn cached_channel_warning(
        &self,
        paths: &ToolboxPaths,
    ) -> Result<Option<String>, CoreError> {
        let configured = ToolboxConfig::load(paths)?.effective_channel(TOOLBOX_VERSION);
        if self.channel == configured {
            return Ok(None);
        }
        Ok(Some(format!(
            "cached manifest channel '{}' does not match configured channel '{}'. \
             Run 'xtoolbox update --check' to refresh it.",
            self.channel.as_str(),
            configured.as_str()
        )))
    }

    /// Verifies that `current_version` satisfies `xtoolbox.min_version_to_apply`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::MinVersionRequired`] if the running binary is older than
    /// `min_version_to_apply`, or [`CoreError::ManifestInvalid`] if either version is
    /// not valid `SemVer`.
    pub fn check_min_version(&self, current_version: &str) -> Result<(), CoreError> {
        let required = Version::parse(&self.xtoolbox.min_version_to_apply).map_err(|err| {
            CoreError::ManifestInvalid {
                message: format!("invalid min_version_to_apply: {err}"),
            }
        })?;
        let current =
            Version::parse(current_version).map_err(|err| CoreError::ManifestInvalid {
                message: format!("invalid current xtoolbox version '{current_version}': {err}"),
            })?;
        if current.cmp_precedence(&required).is_lt() {
            return Err(CoreError::MinVersionRequired {
                required: self.xtoolbox.min_version_to_apply.clone(),
                current: current_version.to_owned(),
            });
        }
        Ok(())
    }

    /// Returns the published version and asset map for `component`, enforcing preview visibility.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::PreviewRequired`] when a `preview` component is requested without
    /// `allow_preview`, or [`CoreError::ManifestInvalid`] if the component is absent.
    pub fn component_release(
        &self,
        component: ComponentId,
        allow_preview: bool,
    ) -> Result<(&str, &BTreeMap<String, AssetSpec>), CoreError> {
        match component {
            ComponentId::Xtoolbox => Ok((self.xtoolbox.version.as_str(), &self.xtoolbox.assets)),
            ComponentId::Xtool => resolve_entry(
                ComponentId::Xtool,
                self.components.xtool.as_ref(),
                allow_preview,
            ),
            ComponentId::Swift => resolve_entry(
                ComponentId::Swift,
                self.components.swift.as_ref(),
                allow_preview,
            ),
            ComponentId::Xsim => resolve_entry(
                ComponentId::Xsim,
                self.components.xsim.as_ref(),
                allow_preview,
            ),
            ComponentId::Xdev => resolve_entry(
                ComponentId::Xdev,
                self.components.xdev.as_ref(),
                allow_preview,
            ),
        }
    }

    /// Resolves the exact asset for `(component, asset_key)`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::PreviewRequired`], [`CoreError::ManifestInvalid`], or
    /// [`CoreError::UnsupportedHostPlatform`].
    pub fn resolve_asset(
        &self,
        component: ComponentId,
        asset_key: &str,
        allow_preview: bool,
    ) -> Result<(&str, &AssetSpec), CoreError> {
        let (version, assets) = self.component_release(component, allow_preview)?;
        let asset = assets
            .get(asset_key)
            .ok_or_else(|| CoreError::UnsupportedHostPlatform {
                asset_key: asset_key.to_owned(),
                component,
            })?;
        Ok((version, asset))
    }

    /// Evaluates whether an `(xtool_version, swift_version)` pair is supported by `compat`.
    #[must_use]
    pub fn evaluate_compat(&self, xtool_version: &str, swift_version: &str) -> CompatEvaluation {
        let (Ok(xtool_sem), Ok(swift_sem)) =
            (Version::parse(xtool_version), Version::parse(swift_version))
        else {
            return CompatEvaluation::Unknown;
        };

        for rule in &self.compat {
            let (Ok(xtool_req), Ok(swift_req)) =
                (parse_compat_req(&rule.xtool), parse_compat_req(&rule.swift))
            else {
                continue;
            };
            if xtool_req.matches(&xtool_sem) && swift_req.matches(&swift_sem) {
                return match rule.status {
                    CompatStatus::Supported => CompatEvaluation::Supported,
                    CompatStatus::Unsupported => {
                        CompatEvaluation::Unsupported { rule: rule.clone() }
                    }
                };
            }
        }
        CompatEvaluation::Unknown
    }
}

/// Returns the canonical manifest asset key for the current host OS and architecture.
#[must_use]
pub fn host_asset_key() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Verifies a detached minisign signature against `payload_bytes` and `public_key`
/// and returns its cryptographically authenticated `trusted comment` text.
///
/// Rejects legacy (unhashed) signatures, wrong key IDs, tampered bytes or trusted
/// comments, and oversized inputs.
///
/// # Errors
///
/// Returns [`CoreError::ManifestSignatureInvalid`] if verification fails.
pub fn verify_minisign_and_extract_trusted_comment(
    payload_bytes: &[u8],
    signature_text: &str,
    public_key: &str,
) -> Result<String, CoreError> {
    if (payload_bytes.len() as u64) > MANIFEST_BYTES_MAX {
        return Err(CoreError::ManifestSignatureInvalid {
            message: format!("manifest exceeds {MANIFEST_BYTES_MAX}-byte cap"),
        });
    }
    let pk = decode_public_key(public_key)?;
    let sig =
        Signature::decode(signature_text).map_err(|err| CoreError::ManifestSignatureInvalid {
            message: format!("malformed minisign signature: {err}"),
        })?;
    pk.verify(payload_bytes, &sig, false)
        .map_err(|err| CoreError::ManifestSignatureInvalid {
            message: err.to_string(),
        })?;
    Ok(sig.trusted_comment().to_owned())
}

/// Verifies a detached minisign signature against `manifest_bytes` and `public_key`.
///
/// Rejects legacy (unhashed) signatures, wrong key IDs, tampered bytes, and
/// oversized inputs.
///
/// # Errors
///
/// Returns [`CoreError::ManifestSignatureInvalid`] if verification fails.
pub fn verify_manifest_signature(
    manifest_bytes: &[u8],
    signature_text: &str,
    public_key: &str,
) -> Result<(), CoreError> {
    let _ =
        verify_minisign_and_extract_trusted_comment(manifest_bytes, signature_text, public_key)?;
    Ok(())
}

/// Verifies the minisign signature first, then parses and validates Schema v1.
///
/// Never parses untrusted JSON before signature verification succeeds.
///
/// # Errors
///
/// Returns [`CoreError::ManifestSignatureInvalid`] or [`CoreError::ManifestInvalid`].
pub fn verify_and_parse_manifest(
    manifest_bytes: &[u8],
    signature_text: &str,
    public_key: &str,
    allow_loopback_http: bool,
) -> Result<SignedManifest, CoreError> {
    verify_manifest_signature(manifest_bytes, signature_text, public_key)?;
    parse_and_validate_manifest(manifest_bytes, allow_loopback_http)
}

/// Parses and validates manifest bytes (caller must verify signature first).
///
/// # Errors
///
/// Returns [`CoreError::ManifestInvalid`] if schema version, versions, assets,
/// URLs, hashes, or compat rules fail validation.
pub fn parse_and_validate_manifest(
    manifest_bytes: &[u8],
    allow_loopback_http: bool,
) -> Result<SignedManifest, CoreError> {
    if (manifest_bytes.len() as u64) > MANIFEST_BYTES_MAX {
        return Err(CoreError::ManifestInvalid {
            message: format!("manifest exceeds {MANIFEST_BYTES_MAX}-byte cap"),
        });
    }
    let manifest: SignedManifest =
        serde_json::from_slice(manifest_bytes).map_err(|err| CoreError::ManifestInvalid {
            message: format!("JSON parse error: {err}"),
        })?;
    validate_manifest(&manifest, allow_loopback_http)?;
    Ok(manifest)
}

/// Loads and re-verifies `CACHE/manifest.json` + `CACHE/manifest.json.minisig`.
///
/// Returns `Ok(None)` only when both public cache entries are absent.
///
/// # Errors
///
/// Returns [`CoreError::ManifestSignatureInvalid`], [`CoreError::ManifestInvalid`],
/// [`CoreError::FileTooLarge`], or [`CoreError::Io`].
pub fn load_cached_manifest(
    paths: &ToolboxPaths,
    public_key: &str,
    allow_loopback_http: bool,
) -> Result<Option<SignedManifest>, CoreError> {
    let manifest_path = paths.manifest_cache_path();
    let sig_path = paths.manifest_sig_cache_path();
    let (manifest_kind, sig_kind) = match (cache_kind(&manifest_path)?, cache_kind(&sig_path)?) {
        (None, None) => return Ok(None),
        (Some(manifest), Some(sig)) => (manifest, sig),
        _ => {
            return Err(CoreError::ManifestSignatureInvalid {
                message: String::from(
                    "incomplete cached manifest pair. Run 'xtoolbox update --check'",
                ),
            });
        }
    };
    // Hold one generation across both reads. The downloader may already hold the cache lock.
    let managed = if manifest_kind.is_symlink() || sig_kind.is_symlink() {
        Some(open_managed_directory(paths)?)
    } else {
        None
    };
    let manifest_bytes = read_cache_file(
        &manifest_path,
        manifest_kind,
        managed.as_ref(),
        MANIFEST_BYTES_MAX,
    )?;
    let sig_bytes = read_cache_file(&sig_path, sig_kind, managed.as_ref(), MINISIG_BYTES_MAX)?;
    let sig_text =
        String::from_utf8(sig_bytes).map_err(|err| CoreError::ManifestSignatureInvalid {
            message: format!("signature file is not UTF-8: {err}"),
        })?;
    let verified =
        verify_and_parse_manifest(&manifest_bytes, &sig_text, public_key, allow_loopback_http)?;
    Ok(Some(verified))
}

fn cache_kind(path: &Path) -> Result<Option<fs::FileType>, CoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta.file_type())),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CoreError::io("inspect cached manifest", path, &err)),
    }
}

fn invalid_cache_entry(path: &Path) -> CoreError {
    CoreError::ManifestSignatureInvalid {
        message: format!("invalid cached manifest entry '{}'", path.display()),
    }
}

fn open_managed_directory(paths: &ToolboxPaths) -> Result<File, CoreError> {
    let downloads = paths.downloads_dir();
    let manifest = downloads.join("manifest");
    for path in [&downloads, &manifest] {
        if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir()) {
            return Err(invalid_cache_entry(path));
        }
    }
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY;
    let parent =
        open(&downloads, flags, Mode::empty()).map_err(|_| invalid_cache_entry(&downloads))?;
    let directory = openat(parent, "manifest", flags, Mode::empty())
        .map_err(|_| invalid_cache_entry(&manifest))?;
    Ok(File::from(directory))
}

fn read_cache_file(
    path: &Path,
    kind: fs::FileType,
    managed: Option<&File>,
    limit_bytes: u64,
) -> Result<Vec<u8>, CoreError> {
    let invalid = || invalid_cache_entry(path);
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = if kind.is_file() {
        open(path, flags, Mode::empty())
            .map_err(|err| CoreError::io("open cached file", path, &err.into()))?
    } else if kind.is_symlink() {
        let name = path.file_name().ok_or_else(invalid)?;
        let relative = Path::new("downloads/manifest").join(name);
        let target = fs::read_link(path).map_err(|_| invalid())?;
        if target.as_os_str() != relative.as_os_str() {
            return Err(invalid());
        }
        if !fs::symlink_metadata(path.with_file_name(relative)).is_ok_and(|meta| meta.is_file()) {
            return Err(invalid());
        }
        openat(managed.ok_or_else(invalid)?, name, flags, Mode::empty()).map_err(|_| invalid())?
    } else {
        return Err(invalid());
    };
    let file = File::from(fd);
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(limit_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| CoreError::io("read cached file", path, &err))?;
    if bytes.len() as u64 > limit_bytes {
        return Err(CoreError::FileTooLarge {
            path: path.to_owned(),
            limit_bytes,
        });
    }
    Ok(bytes)
}

/// Checks whether a string is a valid 64-character lowercase hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates that a URL uses HTTPS (or loopback HTTP when explicitly permitted).
#[must_use]
pub fn is_allowed_download_url(url: &str, allow_loopback_http: bool) -> bool {
    parse_download_url(url, allow_loopback_http).is_some()
}

pub(crate) fn parse_download_url(url: &str, allow_loopback_http: bool) -> Option<ureq::http::Uri> {
    if url.chars().any(|ch| ch.is_control() || ch.is_whitespace()) || url.contains('\\') {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') || authority.ends_with(':') {
        return None;
    }
    let uri: ureq::http::Uri = url.parse().ok()?;
    let host = uri.host()?;
    let port_suffix = authority.strip_prefix(host)?;
    if !port_suffix.is_empty() {
        let port = port_suffix.strip_prefix(':')?;
        if !port.bytes().all(|byte| byte.is_ascii_digit())
            || uri.port_u16().is_none_or(|value| value == 0)
        {
            return None;
        }
    }
    match scheme {
        "https" if valid_download_host(host) => Some(uri),
        "http"
            if allow_loopback_http
                && matches!(host, "127.0.0.1" | "[::1]" | "localhost")
                && uri.port_u16().is_some_and(|port| port > 0) =>
        {
            Some(uri)
        }
        _ => None,
    }
}

fn valid_download_host(host: &str) -> bool {
    if let Some(ipv6) = host
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'))
    {
        return ipv6.parse::<std::net::Ipv6Addr>().is_ok();
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn decode_public_key(raw: &str) -> Result<PublicKey, CoreError> {
    let trimmed = raw.trim();
    if trimmed.contains('\n') {
        PublicKey::decode(trimmed)
    } else {
        PublicKey::from_base64(trimmed)
    }
    .map_err(|err| CoreError::ManifestSignatureInvalid {
        message: format!("invalid minisign public key: {err}"),
    })
}

fn resolve_entry(
    component: ComponentId,
    entry: Option<&ComponentEntry>,
    allow_preview: bool,
) -> Result<(&str, &BTreeMap<String, AssetSpec>), CoreError> {
    let Some(found) = entry else {
        return Err(CoreError::ManifestInvalid {
            message: format!("manifest does not list component '{}'", component.as_str()),
        });
    };
    if !found.status.is_visible(allow_preview) {
        return Err(CoreError::PreviewRequired { component });
    }
    Ok((found.version.as_str(), &found.assets))
}

fn validate_manifest(
    manifest: &SignedManifest,
    allow_loopback_http: bool,
) -> Result<(), CoreError> {
    if manifest.schema != MANIFEST_SCHEMA_VERSION {
        return Err(CoreError::ManifestInvalid {
            message: format!(
                "unsupported manifest schema {}; expected {MANIFEST_SCHEMA_VERSION}",
                manifest.schema
            ),
        });
    }
    validate_version_str(&manifest.xtoolbox.version)?;
    validate_version_str(&manifest.xtoolbox.min_version_to_apply)?;
    let xtoolbox_ver =
        Version::parse(&manifest.xtoolbox.version).map_err(|err| CoreError::ManifestInvalid {
            message: format!("xtoolbox.version is not valid SemVer: {err}"),
        })?;
    if manifest.channel == Channel::Stable && !xtoolbox_ver.pre.is_empty() {
        return Err(CoreError::ManifestInvalid {
            message: format!(
                "stable channel manifest must not publish prerelease xtoolbox version '{}'",
                manifest.xtoolbox.version
            ),
        });
    }
    let min_ver = Version::parse(&manifest.xtoolbox.min_version_to_apply).map_err(|err| {
        CoreError::ManifestInvalid {
            message: format!("xtoolbox.min_version_to_apply is not valid SemVer: {err}"),
        }
    })?;
    if xtoolbox_ver.cmp_precedence(&min_ver).is_lt() {
        return Err(CoreError::ManifestInvalid {
            message: format!(
                "xtoolbox.version '{}' is older than xtoolbox.min_version_to_apply '{}'",
                manifest.xtoolbox.version, manifest.xtoolbox.min_version_to_apply
            ),
        });
    }
    validate_assets(&manifest.xtoolbox.assets, allow_loopback_http)?;

    for entry in [
        manifest.components.xtool.as_ref(),
        manifest.components.swift.as_ref(),
        manifest.components.xsim.as_ref(),
        manifest.components.xdev.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        validate_version_str(&entry.version)?;
        validate_assets(&entry.assets, allow_loopback_http)?;
        if let Some(oci) = &entry.oci {
            validate_oci_pin(oci, allow_loopback_http)?;
        }
    }

    if manifest.compat.len() > COMPAT_RULES_MAX {
        return Err(CoreError::ManifestInvalid {
            message: format!("compat matrix exceeds cap of {COMPAT_RULES_MAX} rules"),
        });
    }
    for rule in &manifest.compat {
        parse_compat_req(&rule.xtool)?;
        parse_compat_req(&rule.swift)?;
    }
    validate_advisories(&manifest.advisories)
}

fn validate_advisories(advisories: &[ComponentAdvisory]) -> Result<(), CoreError> {
    let invalid = |message: String| CoreError::ManifestInvalid { message };
    if advisories.len() > ADVISORIES_MAX {
        return Err(invalid(format!(
            "advisories exceed cap of {ADVISORIES_MAX} entries"
        )));
    }
    for advisory in advisories {
        let name = advisory.component.as_str();
        let known_bad = VersionReq::parse(advisory.known_bad.trim()).map_err(|err| {
            invalid(format!(
                "invalid {name} advisory known_bad '{}': {err}",
                advisory.known_bad
            ))
        })?;
        if let Some(raw) = &advisory.min_known_good {
            let good = Version::parse(raw).map_err(|err| {
                invalid(format!(
                    "invalid {name} advisory min_known_good '{raw}': {err}"
                ))
            })?;
            if known_bad.matches(&good) {
                return Err(invalid(format!(
                    "{name} advisory min_known_good '{raw}' is inside known_bad '{}'",
                    advisory.known_bad
                )));
            }
        }
        for text in std::iter::once(&advisory.reason).chain(&advisory.remedy) {
            if text.trim().is_empty()
                || text.len() > ADVISORY_TEXT_BYTES_MAX
                || text.chars().any(char::is_control)
            {
                return Err(invalid(format!(
                    "{name} advisory reason and remedy must be one non-empty line of at most \
                     {ADVISORY_TEXT_BYTES_MAX} bytes"
                )));
            }
        }
    }
    Ok(())
}

fn validate_oci_pin(oci: &OciRuntimePin, allow_loopback_http: bool) -> Result<(), CoreError> {
    for (field, value) in [
        ("oci.repository", oci.repository.as_str()),
        ("oci.tag", oci.tag.as_str()),
        ("oci.platform", oci.platform.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(CoreError::ManifestInvalid {
                message: format!("{field} must not be empty"),
            });
        }
    }
    let valid_digest = oci
        .digest
        .strip_prefix("sha256:")
        .is_some_and(is_valid_sha256_hex);
    if !valid_digest {
        return Err(CoreError::ManifestInvalid {
            message: format!("invalid oci.digest '{}'", oci.digest),
        });
    }
    if !is_valid_sha256_hex(&oci.image_id) {
        return Err(CoreError::ManifestInvalid {
            message: format!("invalid oci.image_id '{}'", oci.image_id),
        });
    }
    if let Some(url) = &oci.gpl_source_url
        && !is_allowed_download_url(url, allow_loopback_http)
    {
        return Err(CoreError::ManifestInvalid {
            message: format!("disallowed oci.gpl_source_url '{url}'"),
        });
    }
    if let Some(sha) = &oci.gpl_source_sha256
        && !is_valid_sha256_hex(sha)
    {
        return Err(CoreError::ManifestInvalid {
            message: format!("invalid oci.gpl_source_sha256 '{sha}'"),
        });
    }
    if let Some(bytes) = oci.gpl_source_bytes
        && (bytes == 0 || bytes > ASSET_BYTES_MAX)
    {
        return Err(CoreError::ManifestInvalid {
            message: format!("oci.gpl_source_bytes ({bytes}) must be in 1..={ASSET_BYTES_MAX}"),
        });
    }
    Ok(())
}

fn validate_assets(
    assets: &BTreeMap<String, AssetSpec>,
    allow_loopback_http: bool,
) -> Result<(), CoreError> {
    for (key, asset) in assets {
        if key.trim().is_empty() {
            return Err(CoreError::ManifestInvalid {
                message: String::from("asset platform key must not be empty"),
            });
        }
        if !is_allowed_download_url(&asset.url, allow_loopback_http) {
            return Err(CoreError::ManifestInvalid {
                message: format!("disallowed asset URL scheme: '{}'", asset.url),
            });
        }
        if !is_valid_sha256_hex(&asset.sha256) {
            return Err(CoreError::ManifestInvalid {
                message: format!("invalid SHA-256 hex digest for '{key}'"),
            });
        }
        if asset.bytes == 0 || asset.bytes > ASSET_BYTES_MAX {
            return Err(CoreError::ManifestInvalid {
                message: format!(
                    "asset '{key}' bytes ({}) must be in 1..={ASSET_BYTES_MAX}",
                    asset.bytes
                ),
            });
        }
    }
    Ok(())
}

fn parse_compat_req(raw: &str) -> Result<VersionReq, CoreError> {
    let trimmed = raw.trim();
    VersionReq::parse(trimmed).map_err(|err| CoreError::ManifestInvalid {
        message: format!("invalid compat version requirement '{trimmed}': {err}"),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Cursor;
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::paths::EnvSnapshot;
    use tempfile::TempDir;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn cache_paths(dir: &TempDir) -> TestResult<ToolboxPaths> {
        Ok(ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_owned()),
            ..EnvSnapshot::default()
        })?)
    }

    pub(crate) fn write_signed_cache(paths: &ToolboxPaths) -> TestResult<String> {
        let bytes = sample_manifest_json("0.1.0");
        let (key, signature) = sign_fixture(&bytes);
        fs::create_dir_all(paths.cache_dir())?;
        fs::write(paths.manifest_cache_path(), bytes)?;
        fs::write(paths.manifest_sig_cache_path(), signature)?;
        Ok(key)
    }

    fn write_managed_cache(paths: &ToolboxPaths) -> TestResult<String> {
        let key = write_signed_cache(paths)?;
        fs::create_dir_all(paths.downloads_dir().join("manifest"))?;
        for path in [paths.manifest_cache_path(), paths.manifest_sig_cache_path()] {
            let name = path.file_name().ok_or("missing cache file name")?;
            let relative = Path::new("downloads/manifest").join(name);
            fs::rename(&path, paths.cache_dir().join(&relative))?;
            symlink(relative, path)?;
        }
        Ok(key)
    }

    fn assert_invalid_cache(paths: &ToolboxPaths, key: &str) {
        assert!(matches!(
            load_cached_manifest(paths, key, false),
            Err(CoreError::ManifestSignatureInvalid { .. })
        ));
    }

    #[test]
    fn cached_manifest_absent_only_when_both_files_are_missing() -> TestResult {
        let dir = TempDir::new()?;
        let paths = cache_paths(&dir)?;
        assert!(load_cached_manifest(&paths, PRODUCTION_MINISIGN_PUBKEY, false)?.is_none());
        let key = write_signed_cache(&paths)?;
        fs::remove_file(paths.manifest_sig_cache_path())?;
        assert_invalid_cache(&paths, &key);
        fs::remove_file(paths.manifest_cache_path())?;
        fs::write(paths.manifest_sig_cache_path(), b"orphan")?;
        assert_invalid_cache(&paths, &key);
        Ok(())
    }

    #[test]
    fn cached_manifest_accepts_managed_links_and_regular_files_during_migration() -> TestResult {
        let dir = TempDir::new()?;
        let paths = cache_paths(&dir)?;
        let key = write_managed_cache(&paths)?;
        let managed = load_cached_manifest(&paths, &key, false)?;
        assert_eq!(managed.as_ref().map(|m| m.channel), Some(Channel::Stable));
        let target = paths.downloads_dir().join("manifest/manifest.json");
        fs::rename(target, paths.manifest_cache_path())?;
        assert_eq!(load_cached_manifest(&paths, &key, false)?, managed);
        Ok(())
    }

    #[test]
    fn cached_manifest_rejects_unmanaged_links_and_directories_on_either_side() -> TestResult {
        let dir = TempDir::new()?;
        let paths = cache_paths(&dir)?;
        for path in [paths.manifest_cache_path(), paths.manifest_sig_cache_path()] {
            let key = write_signed_cache(&paths)?;
            let external = dir.path().join("external");
            fs::rename(&path, &external)?;
            symlink(&external, &path)?;
            assert_invalid_cache(&paths, &key);
            fs::remove_file(external)?;
            assert_invalid_cache(&paths, &key);
            fs::remove_file(&path)?;
            fs::create_dir(&path)?;
            assert_invalid_cache(&paths, &key);
            fs::remove_dir(path)?;
        }
        Ok(())
    }

    #[test]
    fn cached_manifest_bounds_both_managed_files() -> TestResult {
        let dir = TempDir::new()?;
        let paths = cache_paths(&dir)?;
        let key = write_managed_cache(&paths)?;
        for (path, limit_bytes) in [
            (paths.manifest_sig_cache_path(), MINISIG_BYTES_MAX),
            (paths.manifest_cache_path(), MANIFEST_BYTES_MAX),
        ] {
            let file = File::options().write(true).open(&path)?;
            let length = file.metadata()?.len();
            file.set_len(limit_bytes.saturating_add(1))?;
            assert_eq!(
                load_cached_manifest(&paths, &key, false),
                Err(CoreError::FileTooLarge { path, limit_bytes })
            );
            file.set_len(length)?;
        }
        Ok(())
    }

    #[test]
    fn cached_manifest_rejects_aliases_even_when_they_resolve_to_signed_bytes() -> TestResult {
        let dir = TempDir::new()?;
        let paths = cache_paths(&dir)?;
        let key = write_managed_cache(&paths)?;
        let path = paths.manifest_cache_path();
        for target in [
            paths.downloads_dir().join("manifest/manifest.json"),
            "downloads/manifest/../manifest/manifest.json".into(),
            "downloads/./manifest/manifest.json".into(),
        ] {
            fs::remove_file(&path)?;
            symlink(target, &path)?;
            assert_invalid_cache(&paths, &key);
        }
        Ok(())
    }

    #[test]
    fn cached_manifest_rejects_redirected_managed_directories_and_targets() -> TestResult {
        let dir = TempDir::new()?;
        let paths = cache_paths(&dir)?;
        let key = write_managed_cache(&paths)?;
        let downloads = paths.downloads_dir();
        let external = dir.path().join("external");
        for path in [
            downloads.clone(),
            downloads.join("manifest"),
            downloads.join("manifest/manifest.json"),
            downloads.join("manifest/manifest.json.minisig"),
        ] {
            fs::rename(&path, &external)?;
            assert_invalid_cache(&paths, &key);
            symlink(&external, &path)?;
            assert_invalid_cache(&paths, &key);
            fs::remove_file(&path)?;
            fs::rename(&external, &path)?;
        }
        Ok(())
    }

    fn sample_manifest_json(min_version: &str) -> Vec<u8> {
        let json = serde_json::json!({
            "schema": 1,
            "channel": "stable",
            "published_at": "2026-12-03T00:00:00Z",
            "xtoolbox": {
                "version": "1.0.0",
                "min_version_to_apply": min_version,
                "assets": {
                    "linux-x86_64": {
                        "url": "https://xtoolbox.dev/releases/1.0.0/xtoolbox-linux-x86_64.tar.gz",
                        "sha256": "a".repeat(64),
                        "bytes": 1024
                    }
                }
            },
            "components": {
                "xtool": {
                    "version": "1.22.2",
                    "status": "stable",
                    "assets": {
                        "linux-x86_64": {
                            "url": "https://github.com/xtool-org/xtool/releases/download/1.22.2/xtool-x86_64.AppImage",
                            "sha256": "b".repeat(64),
                            "bytes": 4096
                        }
                    }
                },
                "swift": {
                    "version": "6.4.0",
                    "status": "stable",
                    "assets": {
                        "linux-x86_64": {
                            "url": "https://download.swift.org/swiftly/linux/swiftly-x86_64.tar.gz",
                            "sha256": "c".repeat(64),
                            "bytes": 2048
                        }
                    }
                },
                "xsim": {
                    "version": "0.1.0",
                    "status": "preview",
                    "assets": {}
                }
            },
            "compat": [
                { "xtool": "1.22.x", "swift": "6.4.x", "status": "supported" },
                { "xtool": "<1.21", "swift": "*", "status": "unsupported" }
            ]
        });
        serde_json::to_vec_pretty(&json).unwrap()
    }

    fn sign_fixture(bytes: &[u8]) -> (String, String) {
        let keypair = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = keypair.pk.to_base64();
        let sig_box = minisign::sign(
            Some(&keypair.pk),
            &keypair.sk,
            Cursor::new(bytes),
            Some("xtoolbox-test-manifest"),
            None,
        )
        .unwrap();
        (pubkey, sig_box.to_string())
    }

    #[test]
    fn download_urls_require_a_valid_authority_and_exact_loopback() {
        assert!(is_allowed_download_url("https://example.test/file", false));
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let url = format!("http://{host}:8080/file");
            assert!(is_allowed_download_url(&url, true));
            assert!(!is_allowed_download_url(&url, false));
        }
        for url in [
            "http://127.0.0.1:80@attacker.example/",
            "http://localhost:/",
            "http://localhost:+80/",
            "http://localhost:0/",
            "http://[::1]:bad/",
            "http://localhost/",
            "https:///file",
            "https://trusted.test@attacker.example/",
            "https://bad..host/file",
            "https://example.test:65536/file",
            "https://example.test/file name",
            "https://example.test/file\n",
        ] {
            assert!(!is_allowed_download_url(url, true), "{url}");
        }
    }

    #[test]
    fn production_pubkey_decodes_cleanly() {
        assert!(decode_public_key(PRODUCTION_MINISIGN_PUBKEY).is_ok());
    }

    #[test]
    fn channel_round_trip_and_negative_space() {
        assert_eq!(Channel::parse("stable"), Some(Channel::Stable));
        assert_eq!(Channel::parse("nightly"), Some(Channel::Nightly));
        assert_eq!(Channel::parse(" stable "), Some(Channel::Stable));
        assert_eq!(Channel::parse("beta"), None);
        assert_eq!(Channel::parse(""), None);
    }

    #[test]
    fn prerelease_detection_requires_valid_semver() {
        assert!(is_prerelease_version("0.1.0-dev"));
        assert!(is_prerelease_version("1.0.0-rc.1+build.7"));
        assert!(!is_prerelease_version("1.0.0+preview.1"));
        assert!(!is_prerelease_version("custom-nightly"));
    }

    #[test]
    fn stable_rejects_prerelease_toolbox_versions() -> TestResult {
        let mut manifest: SignedManifest =
            serde_json::from_slice(&sample_manifest_json("0.1.0-dev"))?;
        for version in ["0.1.0-preview.1", "0.1.0-nightly.1", "0.1.0-dev"] {
            manifest.xtoolbox.version = version.to_owned();
            let expected = format!(
                "stable channel manifest must not publish prerelease xtoolbox version '{version}'"
            );
            assert!(matches!(
                validate_manifest(&manifest, false),
                Err(CoreError::ManifestInvalid { message }) if message == expected
            ));
        }
        Ok(())
    }

    #[test]
    fn prerelease_minimum_is_valid_on_stable_and_preview_is_valid_on_nightly() -> TestResult {
        let mut manifest: SignedManifest =
            serde_json::from_slice(&sample_manifest_json("0.1.0-dev"))?;
        manifest.xtoolbox.version = "0.1.0".to_owned();
        validate_manifest(&manifest, false)?;
        manifest.channel = Channel::Nightly;
        manifest.xtoolbox.version = "0.1.0-preview.1".to_owned();
        validate_manifest(&manifest, false)?;
        Ok(())
    }

    #[test]
    fn validate_manifest_rejects_version_below_min_version_to_apply() -> TestResult {
        let mut manifest: SignedManifest = serde_json::from_slice(&sample_manifest_json("0.1.0"))?;
        manifest.channel = Channel::Nightly;
        manifest.xtoolbox.version = "0.1.0-nightly.1".to_owned();
        assert!(matches!(
            validate_manifest(&manifest, false),
            Err(CoreError::ManifestInvalid { message })
                if message.contains("0.1.0-nightly.1") && message.contains("0.1.0")
        ));

        manifest.xtoolbox.min_version_to_apply = "0.1.0-0".to_owned();
        validate_manifest(&manifest, false)?;
        manifest.check_min_version("0.1.0-nightly.1")?;
        Ok(())
    }

    #[test]
    fn min_version_uses_semver_precedence_ignoring_build_metadata() -> TestResult {
        let mut manifest: SignedManifest =
            serde_json::from_slice(&sample_manifest_json("1.2.3+ci-b"))?;
        manifest.xtoolbox.version = "1.2.3+ci-a".to_owned();
        validate_manifest(&manifest, false)?;
        manifest.check_min_version("1.2.3+ci-a")?;
        assert!(matches!(
            manifest.check_min_version("1.2.2+zz"),
            Err(CoreError::MinVersionRequired { .. })
        ));
        Ok(())
    }

    #[test]
    fn is_valid_semver_accepts_and_rejects_strict_versions() {
        for valid in ["0.1.0", "0.1.0-0", "0.1.0-nightly.1", "1.2.3+ci-linux"] {
            assert!(
                is_valid_semver(valid),
                "expected '{valid}' to be valid SemVer"
            );
        }
        for invalid in ["01.2.3", "1.2.3+abc..foo", "v0.1.0", "1.2"] {
            assert!(
                !is_valid_semver(invalid),
                "expected '{invalid}' to be rejected as invalid SemVer"
            );
        }
    }

    #[test]
    fn verify_minisign_extracts_authenticated_trusted_comment() -> TestResult {
        let keypair = minisign::KeyPair::generate_unencrypted_keypair()?;
        let payload = b"hash  xtoolbox-app-linux-x86_64.tar.gz\n";
        let sig_text = minisign::sign(
            Some(&keypair.pk),
            &keypair.sk,
            Cursor::new(payload),
            Some("xtoolbox-app:0.1.0-nightly.1"),
            Some("desktop checksums"),
        )?
        .to_string();
        let comment = verify_minisign_and_extract_trusted_comment(
            payload,
            &sig_text,
            &keypair.pk.to_base64(),
        )?;
        assert_eq!(comment, "xtoolbox-app:0.1.0-nightly.1");

        let tampered_sig = sig_text.replace("0.1.0-nightly.1", "0.2.0");
        assert!(matches!(
            verify_minisign_and_extract_trusted_comment(
                payload,
                &tampered_sig,
                &keypair.pk.to_base64(),
            ),
            Err(CoreError::ManifestSignatureInvalid { .. })
        ));
        Ok(())
    }

    #[test]
    fn component_id_round_trip_and_negative_space() {
        for component in [
            ComponentId::Xtoolbox,
            ComponentId::Xtool,
            ComponentId::Swift,
            ComponentId::Xsim,
            ComponentId::Xdev,
        ] {
            assert_eq!(ComponentId::parse(component.as_str()), Some(component));
        }
        assert_eq!(ComponentId::parse("simctl"), None);
        assert_eq!(ComponentId::parse(""), None);
    }

    #[test]
    fn xsim_slot_defaults_stable_and_validates_oci_pins() {
        let xsim_slot = slot_for(ComponentId::Xsim);
        assert_eq!(xsim_slot.status, ComponentStatus::Stable);
        assert!(xsim_slot.status.is_visible(false));

        let stable_bytes = serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "channel": "stable",
            "published_at": "2026-12-09T00:00:00Z",
            "xtoolbox": { "version": "1.0.0", "min_version_to_apply": "0.1.0", "assets": {} },
            "components": {
                "xsim": {
                    "version": "0.1.0-dev",
                    "status": "stable",
                    "assets": {
                        "linux-x86_64": {
                            "url": "https://releases.stackflip.dev/xsim/0.1.0-dev/xsim.tar.gz",
                            "sha256": "e".repeat(64),
                            "bytes": 4096
                        }
                    },
                    "oci": {
                        "repository": "ghcr.io/stackflip/xsim-runtime",
                        "tag": "wave6.27e",
                        "digest": format!("sha256:{}", "a".repeat(64)),
                        "image_id": "b".repeat(64),
                        "platform": "linux/amd64",
                        "gpl_source_url": "https://releases.stackflip.dev/xsim/0.1.0-dev/src.tar.zst",
                        "gpl_source_sha256": "c".repeat(64),
                        "gpl_source_bytes": 1024
                    }
                }
            },
            "compat": []
        }))
        .unwrap();
        let manifest = parse_and_validate_manifest(&stable_bytes, false).unwrap();
        assert!(manifest.component_release(ComponentId::Xsim, false).is_ok());
        assert_eq!(
            manifest
                .components
                .xsim
                .as_ref()
                .unwrap()
                .oci
                .as_ref()
                .unwrap()
                .pinned_ref(),
            format!("ghcr.io/stackflip/xsim-runtime@sha256:{}", "a".repeat(64))
        );

        let mut bad_oci = serde_json::from_slice::<serde_json::Value>(&stable_bytes).unwrap();
        bad_oci["components"]["xsim"]["oci"]["digest"] = serde_json::json!("bad");
        assert!(
            parse_and_validate_manifest(&serde_json::to_vec(&bad_oci).unwrap(), false).is_err()
        );
    }

    #[test]
    fn minisign_verifies_valid_and_rejects_tampered_or_wrong_key() {
        let bytes = sample_manifest_json("0.1.0-dev");
        let (pubkey, sig) = sign_fixture(&bytes);

        let manifest = verify_and_parse_manifest(&bytes, &sig, &pubkey, false).unwrap();
        assert_eq!(manifest.schema, 1);
        assert_eq!(manifest.xtoolbox.version, "1.0.0");

        // Tampered payload MUST fail signature verification.
        let mut tampered = bytes.clone();
        tampered.push(b' ');
        assert!(matches!(
            verify_and_parse_manifest(&tampered, &sig, &pubkey, false),
            Err(CoreError::ManifestSignatureInvalid { .. })
        ));

        // Wrong public key MUST fail signature verification.
        let other_kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        assert!(matches!(
            verify_and_parse_manifest(&bytes, &sig, &other_kp.pk.to_base64(), false),
            Err(CoreError::ManifestSignatureInvalid { .. })
        ));
    }

    #[test]
    fn enforces_min_version_preview_gate_and_compat_matrix() {
        let bytes = sample_manifest_json("0.5.0");
        let (pubkey, sig) = sign_fixture(&bytes);
        let manifest = verify_and_parse_manifest(&bytes, &sig, &pubkey, false).unwrap();

        assert!(matches!(
            manifest.check_min_version("0.1.0-dev"),
            Err(CoreError::MinVersionRequired { .. })
        ));
        assert!(manifest.check_min_version("0.5.0").is_ok());
        assert!(manifest.check_min_version("1.0.0").is_ok());

        // xsim stays hidden behind --preview.
        assert_eq!(
            manifest.component_release(ComponentId::Xsim, false),
            Err(CoreError::PreviewRequired {
                component: ComponentId::Xsim
            })
        );
        assert!(manifest.component_release(ComponentId::Xsim, true).is_ok());

        // Compat matrix matches supported, unsupported, and unknown pairs.
        assert_eq!(
            manifest.evaluate_compat("1.22.2", "6.4.0"),
            CompatEvaluation::Supported
        );
        assert!(matches!(
            manifest.evaluate_compat("1.20.0", "6.4.0"),
            CompatEvaluation::Unsupported { .. }
        ));
        assert_eq!(
            manifest.evaluate_compat("1.22.2", "6.3.0"),
            CompatEvaluation::Unknown
        );
    }

    #[test]
    fn rejects_non_https_urls_bad_sha256_and_wrong_schema() {
        let bad_url = serde_json::json!({
            "schema": 1,
            "channel": "stable",
            "published_at": "2026-12-03T00:00:00Z",
            "xtoolbox": {
                "version": "1.0.0",
                "min_version_to_apply": "0.1.0",
                "assets": {
                    "linux-x86_64": {
                        "url": "http://evil.example/xtoolbox.tar.gz",
                        "sha256": "a".repeat(64),
                        "bytes": 100
                    }
                }
            },
            "components": {}
        });
        assert!(matches!(
            parse_and_validate_manifest(&serde_json::to_vec(&bad_url).unwrap(), false),
            Err(CoreError::ManifestInvalid { .. })
        ));
        assert!(!is_valid_sha256_hex(&"A".repeat(64)));
        assert!(!is_valid_sha256_hex("deadbeef"));
        assert!(is_valid_sha256_hex(&"0123456789abcdef".repeat(4)));

        let mut bad_xdev = serde_json::from_value::<serde_json::Value>(serde_json::json!({
            "schema": 1,
            "channel": "stable",
            "published_at": "2026-12-03T00:00:00Z",
            "xtoolbox": {
                "version": "1.0.0",
                "min_version_to_apply": "0.1.0",
                "assets": {}
            },
            "components": {
                "xdev": {
                    "version": "0.1.0",
                    "assets": {
                        "linux-x86_64": {
                            "url": "http://insecure.example/xdev.tar.zst",
                            "sha256": "a".repeat(64),
                            "bytes": 100
                        }
                    }
                }
            },
            "compat": []
        }))
        .unwrap();
        assert!(matches!(
            parse_and_validate_manifest(&serde_json::to_vec(&bad_xdev).unwrap(), false),
            Err(CoreError::ManifestInvalid { .. })
        ));
        bad_xdev["components"]["xdev"]["assets"]["linux-x86_64"]["url"] =
            serde_json::json!("https://releases.stackflip.dev/xdev.tar.zst");
        bad_xdev["components"]["xdev"]["assets"]["linux-x86_64"]["sha256"] =
            serde_json::json!("not-sha256");
        assert!(matches!(
            parse_and_validate_manifest(&serde_json::to_vec(&bad_xdev).unwrap(), false),
            Err(CoreError::ManifestInvalid { .. })
        ));
    }

    #[test]
    fn compat_matrix_accepts_xtool_1x_range_and_rejects_2x_prereleases_and_old_versions() {
        let manifest: SignedManifest = serde_json::from_value(serde_json::json!({
            "schema": 1,
            "channel": "stable",
            "published_at": "2026-12-24T00:00:00Z",
            "xtoolbox": {
                "version": "1.0.0",
                "min_version_to_apply": "0.1.0-0",
                "assets": {}
            },
            "components": {},
            "compat": [
                { "xtool": ">=1.24, <2.0", "swift": "6.4.x", "status": "supported" },
                { "xtool": ">=2.0.0-0", "swift": "*", "status": "unsupported" },
                { "xtool": "<1.21", "swift": "*", "status": "unsupported" }
            ]
        }))
        .unwrap();
        validate_manifest(&manifest, false).unwrap();

        assert_eq!(
            manifest.evaluate_compat("1.24.0", "6.4.3"),
            CompatEvaluation::Supported
        );
        assert_eq!(
            manifest.evaluate_compat("1.26.0", "6.4.3"),
            CompatEvaluation::Supported
        );
        assert!(matches!(
            manifest.evaluate_compat("2.0.0-beta.5", "6.4.3"),
            CompatEvaluation::Unsupported { .. }
        ));
        assert!(matches!(
            manifest.evaluate_compat("2.0.0", "6.4.3"),
            CompatEvaluation::Unsupported { .. }
        ));
        assert!(matches!(
            manifest.evaluate_compat("1.20.9", "6.4.3"),
            CompatEvaluation::Unsupported { .. }
        ));
    }

    #[test]
    fn advisories_round_trip_and_stay_absent_from_manifests_without_them() -> TestResult {
        let plain = sample_manifest_json("0.1.0");
        let manifest = parse_and_validate_manifest(&plain, false)?;
        assert_eq!(manifest.advisories, Vec::new());
        assert!(!serde_json::to_string(&manifest)?.contains("advisories"));

        let mut json: serde_json::Value = serde_json::from_slice(&plain)?;
        json["advisories"] = serde_json::json!([{
            "component": "xtool",
            "known_bad": "<1.26.0",
            "min_known_good": "1.26.0",
            "reason": "known Apple sign-in failure"
        }]);
        let manifest = parse_and_validate_manifest(&serde_json::to_vec(&json)?, false)?;
        let advisory = manifest.advisories.first().ok_or("missing advisory")?;
        assert_eq!(advisory.component, ComponentId::Xtool);
        assert_eq!(advisory.known_bad, "<1.26.0");
        assert_eq!(advisory.min_known_good.as_deref(), Some("1.26.0"));
        assert_eq!(advisory.remedy, None);
        assert_eq!(
            serde_json::to_value(&manifest)?["advisories"],
            json["advisories"]
        );
        Ok(())
    }

    #[test]
    fn advisories_reject_invalid_ranges_versions_text_and_counts() -> TestResult {
        let base: serde_json::Value = serde_json::from_slice(&sample_manifest_json("0.1.0"))?;
        let valid = serde_json::json!({
            "component": "xtool",
            "known_bad": "<1.26.0",
            "min_known_good": "1.26.0",
            "reason": "known Apple sign-in failure",
            "remedy": "xtoolbox update xtool"
        });
        let parse = |advisories: serde_json::Value| -> TestResult<Result<_, CoreError>> {
            let mut json = base.clone();
            json["advisories"] = advisories;
            Ok(parse_and_validate_manifest(
                &serde_json::to_vec(&json)?,
                false,
            ))
        };
        assert!(parse(serde_json::json!([valid]))?.is_ok());
        for (field, bad) in [
            ("component", "unknown"),
            ("known_bad", "not a range"),
            ("known_bad", ""),
            ("min_known_good", "1.26"),
            ("min_known_good", "1.25.0"),
            ("reason", "  "),
            ("reason", "two\nlines"),
            ("remedy", ""),
        ] {
            let mut advisory = valid.clone();
            advisory[field] = serde_json::json!(bad);
            assert!(
                matches!(
                    parse(serde_json::json!([advisory]))?,
                    Err(CoreError::ManifestInvalid { .. })
                ),
                "{field}={bad:?} must be rejected"
            );
        }
        let at_cap = vec![valid.clone(); ADVISORIES_MAX];
        assert!(parse(serde_json::json!(at_cap))?.is_ok());
        let over_cap = vec![valid; ADVISORIES_MAX + 1];
        assert!(parse(serde_json::json!(over_cap))?.is_err());
        Ok(())
    }
}
