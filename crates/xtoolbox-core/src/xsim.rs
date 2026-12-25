//! `xsim` Stage 3 integration: OCI container engine onboarding (`Podman` default, `Docker`
//! first-class option), distro install planning (`sudo` / `pkexec`), and iOS runtime staging.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::apple_catalog::ArchFilter;
use crate::apple_store::{
    AppleArtifactKind, AppleArtifactRecord, add_reference, list_artifacts, resolve_artifact_hash,
};
use crate::atomic::{ensure_dir, read_bounded};
#[cfg(not(target_os = "macos"))]
use crate::config::ToolboxConfig;
use crate::doctor::find_executable_in_os_path;
#[cfg(not(target_os = "macos"))]
use crate::manifest::ComponentId;
use crate::manifest::MANIFEST_BYTES_MAX;
use crate::paths::ToolboxPaths;
#[cfg(not(target_os = "macos"))]
use crate::project::discover_project_pins;
#[cfg(not(target_os = "macos"))]
use crate::store::ComponentStore;
#[cfg(not(target_os = "macos"))]
use crate::swift::IsolatedSwiftlyProvider;
use crate::swift::run_command_bounded;
use crate::{CoreError, validate_version_str};

/// Environment variable selecting or overriding the `xsim` OCI container engine.
pub const ENV_XSIM_ENGINE: &str = "XSIM_ENGINE";

/// Environment variable pointing `xsim` at persisted config under `CONFIG/xsim`.
pub const ENV_XSIM_CONFIG_DIR: &str = "XSIM_CONFIG_DIR";

/// Environment variable overriding the `xsim` executable path with highest precedence.
pub const ENV_XTOOLBOX_XSIM_BIN: &str = "XTOOLBOX_XSIM_BIN";

/// Environment variable overriding the `xsim` executable path when `XTOOLBOX_XSIM_BIN` is unset.
pub const ENV_XSIM_BIN: &str = "XSIM_BIN";

/// `PolicyKit` action ID authorizing 1-click GUI container engine installation.
pub const POLKIT_INSTALL_ENGINE_ACTION: &str = "dev.stackflip.xsim.install-engine";

/// Bounded timeout in seconds for host OCI engine availability probes (`podman`/`docker`).
pub const ENGINE_PROBE_TIMEOUT_SECS: u64 = 5;

/// Maximum directories scanned per runtimes root during `xsim` runtime discovery.
pub const RUNTIME_SCAN_MAX: usize = 64;
/// Present in every fully extracted iOS runtime.
const RUNTIME_VERSION_FILE: &str = "RuntimeRoot/System/Library/CoreServices/SystemVersion.plist";

/// Default recommended iOS Simulator runtime version on `x86_64` hosts (native speed).
pub const RECOMMENDED_IOS_RUNTIME_X86_64: &str = "26.5";

/// Default recommended iOS Simulator runtime version on `arm64` hosts.
pub const RECOMMENDED_IOS_RUNTIME_ARM64: &str = "27.0";

/// Arch-aware iOS Simulator runtime recommendation entry shown during onboarding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosRuntimeChoice {
    /// Canonical iOS runtime version string (`"26.5"` or `"27.0"`).
    pub version: String,
    /// Human-facing label (for example `"iOS 26.5"` or `"iOS 27.x"`).
    pub label: String,
    /// Recommended download architecture filter for this host and runtime pair.
    pub arch_filter: ArchFilter,
    /// Whether this runtime is the recommended default for the host architecture.
    pub recommended: bool,
    /// Whether this runtime executes natively without cross-architecture translation on the host.
    pub native_on_host: bool,
    /// Short onboarding rationale shown alongside the option.
    pub summary: String,
}

/// Returns ordered iOS Simulator runtime choices tailored for `host_arch`.
///
/// On `x86_64` hosts, `iOS 26.5` is marked recommended for native execution speed while
/// `iOS 27.x` remains available as an experimental `arm64` option. On `arm64` (`aarch64`)
/// hosts, `iOS 27.x` is recommended natively ahead of `iOS 26.5`.
#[must_use]
pub fn ios_runtime_choices_for_arch(host_arch: &str) -> Vec<IosRuntimeChoice> {
    let trimmed = host_arch.trim();
    let is_arm64 = trimmed.eq_ignore_ascii_case("aarch64") || trimmed.eq_ignore_ascii_case("arm64");
    if is_arm64 {
        return vec![
            IosRuntimeChoice {
                version: String::from(RECOMMENDED_IOS_RUNTIME_ARM64),
                label: String::from("iOS 27.x"),
                arch_filter: ArchFilter::Arm64,
                recommended: true,
                native_on_host: true,
                summary: String::from("Recommended on arm64: native arm64 runtime"),
            },
            IosRuntimeChoice {
                version: String::from(RECOMMENDED_IOS_RUNTIME_X86_64),
                label: String::from("iOS 26.5"),
                arch_filter: ArchFilter::Arm64,
                recommended: false,
                native_on_host: true,
                summary: String::from("Previous iOS 26.5 runtime (universal/arm64)"),
            },
        ];
    }
    vec![
        IosRuntimeChoice {
            version: String::from(RECOMMENDED_IOS_RUNTIME_X86_64),
            label: String::from("iOS 26.5"),
            arch_filter: ArchFilter::X86_64,
            recommended: true,
            native_on_host: true,
            summary: String::from("Recommended on x86_64: native x86_64 speed, live-verified"),
        },
        IosRuntimeChoice {
            version: String::from(RECOMMENDED_IOS_RUNTIME_ARM64),
            label: String::from("iOS 27.x"),
            arch_filter: ArchFilter::Arm64,
            recommended: false,
            native_on_host: false,
            summary: String::from(
                "arm64-only runtime (experimental on x86_64; requires ARM64 translation)",
            ),
        },
    ]
}

/// Returns the primary recommended iOS Simulator runtime choice for `host_arch`.
#[must_use]
pub fn recommended_ios_runtime_for_arch(host_arch: &str) -> IosRuntimeChoice {
    ios_runtime_choices_for_arch(host_arch)
        .into_iter()
        .next()
        .unwrap_or_else(|| IosRuntimeChoice {
            version: String::from(RECOMMENDED_IOS_RUNTIME_X86_64),
            label: String::from("iOS 26.5"),
            arch_filter: ArchFilter::X86_64,
            recommended: true,
            native_on_host: true,
            summary: String::from("Recommended on x86_64: native x86_64 speed, live-verified"),
        })
}

/// Normalizes and validates an explicit iOS Simulator runtime preference.
///
/// Accepts inputs like `"26.5"`, `"27.x"`, `"iOS 27.x"`, or `"ios-26.5"`, strips any
/// leading `ios-` / `ios ` prefix, maps `"26"` / `"26.x"` -> `"26.5"` and
/// `"27"` / `"27.x"` -> `"27.0"`, and validates the resulting directory-safe version.
///
/// # Errors
///
/// Returns [`CoreError::InvalidVersion`] if the input is empty, unsafe as a path
/// component, or does not begin with an ASCII digit after prefix stripping.
pub fn normalize_ios_runtime_preference(raw: &str) -> Result<String, CoreError> {
    let mut cleaned = raw.trim();
    if cleaned.get(..4).is_some_and(|prefix| {
        prefix.eq_ignore_ascii_case("ios-") || prefix.eq_ignore_ascii_case("ios ")
    }) {
        cleaned = cleaned.get(4..).unwrap_or("").trim();
    }
    let normalized = if cleaned.eq_ignore_ascii_case("27") || cleaned.eq_ignore_ascii_case("27.x") {
        String::from(RECOMMENDED_IOS_RUNTIME_ARM64)
    } else if cleaned.eq_ignore_ascii_case("26") || cleaned.eq_ignore_ascii_case("26.x") {
        String::from(RECOMMENDED_IOS_RUNTIME_X86_64)
    } else {
        cleaned.to_owned()
    };
    validate_version_str(&normalized)?;
    if !normalized
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_digit())
    {
        return Err(CoreError::InvalidVersion {
            version: normalized,
            reason: "iOS runtime version must start with a digit",
        });
    }
    Ok(normalized)
}

/// Supported upstream OCI container engines for running `xsim` containers.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerEngine {
    /// Rootless `podman` (default engine).
    #[default]
    Podman,
    /// `docker` engine running the exact same signed OCI runtime image.
    Docker,
}

impl ContainerEngine {
    /// Returns the canonical lowercase engine name used in CLI flags and config files.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Podman => "podman",
            Self::Docker => "docker",
        }
    }

    /// Parses a canonical engine identifier (`podman` or `docker`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "podman" => Some(Self::Podman),
            "docker" => Some(Self::Docker),
            _ => None,
        }
    }
}

impl fmt::Display for ContainerEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Live availability probe result for host OCI container engines.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineProbe {
    /// Whether `podman --version` succeeds cleanly on `PATH`.
    pub podman_available: bool,
    /// Whether the `docker` daemon responds cleanly to `docker info`.
    pub docker_daemon_reachable: bool,
}

/// Resolution result for selecting a container engine or prompting onboarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineSelection {
    /// Proceed with the resolved OCI container engine.
    UseEngine(ContainerEngine),
    /// `podman` is missing while `docker` daemon is reachable; ask to use Docker or install Podman.
    PromptUseDockerOrInstallPodman,
    /// Neither engine is available; prompt to install `podman` (`sudo` CLI / `pkexec` GUI).
    PromptInstallPodman,
}

impl EngineSelection {
    /// Returns the canonical kebab-case status label emitted in `--json` diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UseEngine(ContainerEngine::Podman) => "use-podman",
            Self::UseEngine(ContainerEngine::Docker) => "use-docker",
            Self::PromptUseDockerOrInstallPodman => "prompt-docker-or-podman",
            Self::PromptInstallPodman => "prompt-install-podman",
        }
    }
}

/// Resolves the active container engine using `cli -> env -> config -> podman -> docker` precedence.
#[must_use]
pub const fn resolve_engine(
    cli_override: Option<ContainerEngine>,
    env_override: Option<ContainerEngine>,
    configured: Option<ContainerEngine>,
    probe: EngineProbe,
) -> EngineSelection {
    if let Some(engine) = cli_override {
        return EngineSelection::UseEngine(engine);
    }
    if let Some(engine) = env_override {
        return EngineSelection::UseEngine(engine);
    }
    if let Some(engine) = configured {
        return EngineSelection::UseEngine(engine);
    }
    if probe.podman_available {
        return EngineSelection::UseEngine(ContainerEngine::Podman);
    }
    if probe.docker_daemon_reachable {
        return EngineSelection::PromptUseDockerOrInstallPodman;
    }
    EngineSelection::PromptInstallPodman
}

/// Probes `podman --version` and `docker info` on `path_env` with a bounded timeout.
#[must_use]
pub fn probe_host_engines(path_env: Option<&OsStr>) -> EngineProbe {
    let (podman_available, docker_daemon_reachable) = std::thread::scope(|scope| {
        let podman = scope.spawn(|| check_engine_binary("podman", "--version", path_env));
        let docker = scope.spawn(|| check_engine_binary("docker", "info", path_env));
        (
            podman.join().unwrap_or(false),
            docker.join().unwrap_or(false),
        )
    });
    EngineProbe {
        podman_available,
        docker_daemon_reachable,
    }
}

fn check_engine_binary(binary: &str, arg: &str, path_env: Option<&OsStr>) -> bool {
    let Some(bin_path) = find_executable_in_os_path(binary, path_env) else {
        return false;
    };
    let mut cmd = Command::new(bin_path);
    cmd.arg(arg);
    match run_command_bounded(&mut cmd, ENGINE_PROBE_TIMEOUT_SECS) {
        Ok(out) => !out.timed_out && out.success,
        Err(_) => false,
    }
}

/// Linux distribution family recognized for OCI engine onboarding plans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DistroFamily {
    /// Debian, Ubuntu, `Pop!_OS`, Linux Mint, or derivative using `apt-get`.
    DebianUbuntu,
    /// Fedora, RHEL, `CentOS`, Rocky, `AlmaLinux`, or derivative using `dnf`.
    FedoraRhel,
    /// Arch Linux or derivative (including `Omarchy`) using `pacman`.
    Arch,
    /// `NixOS` declarative distribution using flakes and `services.usbmuxd.enable`.
    #[serde(rename = "nixos")]
    NixOs,
    /// openSUSE or SUSE Linux Enterprise using `zypper`.
    #[serde(rename = "opensuse")]
    OpenSuse,
    /// Unrecognized distribution requiring manual container engine installation.
    Unknown,
}

impl DistroFamily {
    /// Returns the canonical kebab-case distro family identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DebianUbuntu => "debian-ubuntu",
            Self::FedoraRhel => "fedora-rhel",
            Self::Arch => "arch",
            Self::NixOs => "nixos",
            Self::OpenSuse => "opensuse",
            Self::Unknown => "unknown",
        }
    }
}

/// Distro-aware CLI (`sudo`) and GUI (`pkexec`) `podman` onboarding plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineInstallPlan {
    /// Classified host distribution family.
    pub distro_family: DistroFamily,
    /// Distro package manager name (`apt-get`, `dnf`, `pacman`, `zypper`, or `manual`).
    pub package_manager: String,
    /// Debian/Ubuntu package dependency string (`podman | docker.io, usbmuxd`).
    pub debian_depends: String,
    /// RPM boolean dependency string (`(podman or docker-ce or moby-engine), usbmuxd`).
    pub rpm_requires: String,
    /// Arch optional dependency description string.
    pub arch_optdepends: String,
    /// `PolicyKit` action ID for elevated GUI onboarding (`dev.stackflip.xsim.install-engine`).
    pub polkit_action: String,
    /// Command vector run by CLI onboarding (`sudo ...`).
    pub cli_sudo_argv: Vec<String>,
    /// Command vector run by GUI onboarding (`pkexec ...`).
    pub gpui_pkexec_argv: Vec<String>,
    /// Verification command vector (`podman --version`).
    pub verify_argv: Vec<String>,
}

/// Parses `/etc/os-release` contents into a [`DistroFamily`].
#[must_use]
pub fn parse_os_release(content: &str) -> DistroFamily {
    let mut id_val = String::new();
    let mut id_like_val = String::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(raw) = trimmed.strip_prefix("ID=") {
            id_val = unquote_os_release(raw);
        } else if let Some(raw) = trimmed.strip_prefix("ID_LIKE=") {
            id_like_val = unquote_os_release(raw);
        }
    }
    if let Some(family) = classify_distro_token(&id_val) {
        return family;
    }
    for tok in id_like_val.split_whitespace() {
        if let Some(family) = classify_distro_token(tok) {
            return family;
        }
    }
    DistroFamily::Unknown
}

/// Reads `/etc/os-release` if available and returns the classified [`DistroFamily`].
#[must_use]
pub fn detect_host_distro() -> DistroFamily {
    let Ok(raw) = read_bounded(Path::new("/etc/os-release"), 65_536) else {
        return DistroFamily::Unknown;
    };
    let text = String::from_utf8_lossy(&raw);
    parse_os_release(&text)
}

/// Builds the CLI (`sudo`) and GUI (`pkexec`) onboarding plan for `distro`.
#[must_use]
pub fn install_plan_for_distro(distro: DistroFamily) -> EngineInstallPlan {
    let (pkg_mgr, args): (&str, Vec<&str>) = match distro {
        DistroFamily::DebianUbuntu => (
            "apt-get",
            vec!["apt-get", "install", "-y", "podman", "usbmuxd"],
        ),
        DistroFamily::FedoraRhel => ("dnf", vec!["dnf", "install", "-y", "podman", "usbmuxd"]),
        DistroFamily::Arch => (
            "pacman",
            vec!["pacman", "-S", "--noconfirm", "podman", "usbmuxd"],
        ),
        DistroFamily::NixOs => ("nix", Vec::new()),
        DistroFamily::OpenSuse => (
            "zypper",
            vec![
                "zypper",
                "--non-interactive",
                "install",
                "podman",
                "usbmuxd",
            ],
        ),
        DistroFamily::Unknown => ("manual", Vec::new()),
    };
    let cli_sudo_argv = prefix_argv("sudo", &args);
    let gpui_pkexec_argv = prefix_argv("pkexec", &args);
    EngineInstallPlan {
        distro_family: distro,
        package_manager: pkg_mgr.to_owned(),
        debian_depends: String::from("podman | docker.io, usbmuxd"),
        rpm_requires: String::from("(podman or docker-ce or moby-engine), usbmuxd"),
        arch_optdepends: String::from(
            "podman: default rootless OCI container engine; docker: optional OCI container engine; usbmuxd: USB iOS device daemon",
        ),
        polkit_action: String::from(POLKIT_INSTALL_ENGINE_ACTION),
        cli_sudo_argv,
        gpui_pkexec_argv,
        verify_argv: vec![String::from("podman"), String::from("--version")],
    }
}

/// Builds the `sudo` package-manager command to install only `usbmuxd` when Podman is already ready.
#[must_use]
pub fn usbmuxd_install_argv_for_distro(distro: DistroFamily) -> Vec<String> {
    let args: Vec<&str> = match distro {
        DistroFamily::DebianUbuntu => vec!["apt-get", "install", "-y", "usbmuxd"],
        DistroFamily::FedoraRhel => vec!["dnf", "install", "-y", "usbmuxd"],
        DistroFamily::Arch => vec!["pacman", "-S", "--noconfirm", "usbmuxd"],
        DistroFamily::NixOs | DistroFamily::Unknown => Vec::new(),
        DistroFamily::OpenSuse => vec!["zypper", "--non-interactive", "install", "usbmuxd"],
    };
    prefix_argv("sudo", &args)
}

/// Builds the `sudo` package-manager command to install `secret-tool` (`libsecret`)
/// for secure Apple Account keyring storage on Linux.
#[must_use]
pub fn secret_tool_install_argv_for_distro(distro: DistroFamily) -> Vec<String> {
    let args: Vec<&str> = match distro {
        DistroFamily::DebianUbuntu => vec!["apt-get", "install", "-y", "libsecret-tools"],
        DistroFamily::FedoraRhel => vec!["dnf", "install", "-y", "libsecret"],
        DistroFamily::Arch => vec!["pacman", "-S", "--noconfirm", "libsecret"],
        DistroFamily::NixOs | DistroFamily::Unknown => Vec::new(),
        DistroFamily::OpenSuse => vec!["zypper", "--non-interactive", "install", "libsecret-tools"],
    };
    prefix_argv("sudo", &args)
}

fn prefix_argv(prefix: &str, rest: &[&str]) -> Vec<String> {
    if rest.is_empty() {
        return Vec::new();
    }
    std::iter::once(prefix)
        .chain(rest.iter().copied())
        .map(str::to_owned)
        .collect()
}

fn unquote_os_release(raw: &str) -> String {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or(trimmed);
    inner.to_ascii_lowercase()
}

fn classify_distro_token(tok: &str) -> Option<DistroFamily> {
    match tok {
        "debian" | "ubuntu" | "pop" | "linuxmint" | "elementary" | "zorin" | "kali"
        | "raspbian" => Some(DistroFamily::DebianUbuntu),
        "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "nobara" => {
            Some(DistroFamily::FedoraRhel)
        }
        "arch" | "omarchy" | "manjaro" | "endeavouros" | "cachyos" | "garuda" | "steamos" => {
            Some(DistroFamily::Arch)
        }
        "nixos" | "nix" => Some(DistroFamily::NixOs),
        "opensuse" | "opensuse-tumbleweed" | "opensuse-leap" | "suse" | "sles" => {
            Some(DistroFamily::OpenSuse)
        }
        _ => None,
    }
}

/// Metadata summary for a prepared iOS simulator runtime directory under `DATA/runtimes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedRuntimeInfo {
    /// Directory identifier relative to scanning root (for example `ios-26.5`).
    pub id: String,
    /// iOS runtime version string from `prepared-manifest.json`.
    pub version: String,
    /// iOS build identifier string from `prepared-manifest.json`.
    pub build_version: String,
    /// Path to the prepared runtime directory on disk.
    pub path: PathBuf,
    /// Reserved per-runtime prefix storage directory under `STATE/xsim/prefixes`.
    pub prefix_dir: PathBuf,
    /// Whether the iOS files are on disk outside the DMG, so the runtime works without it.
    #[serde(default)]
    pub extracted: bool,
}

/// Returns whether a prepared runtime has made the stored simulator DMG `record` unnecessary.
///
/// The iOS version must match, and so must the build when the DMG's name carries one. A DMG that
/// anything other than that runtime refers to is still needed.
#[must_use]
pub fn is_unneeded_runtime_dmg(
    record: &AppleArtifactRecord,
    prepared: &[PreparedRuntimeInfo],
) -> bool {
    let Some(label) = record.version.as_deref() else {
        return false;
    };
    if record.kind != AppleArtifactKind::SimulatorRuntimeDmg {
        return false;
    }
    let stem = record.original_filename.trim_end_matches(".dmg");
    let builds: Vec<&str> = name_parts(label)
        .chain(name_parts(stem))
        .filter(|part| is_build_id(part))
        .collect();
    let version = name_parts(label).next().unwrap_or_default();
    prepared.iter().any(|runtime| {
        let reference = runtime_reference_id(&runtime.version);
        runtime.extracted
            && runtime.version == version
            && builds.iter().all(|build| *build == runtime.build_version)
            && record.references.iter().all(|held| *held == reference)
    })
}

fn runtime_reference_id(version: &str) -> String {
    format!("xsim-runtime-{version}")
}

fn name_parts(name: &str) -> impl Iterator<Item = &str> {
    name.split(['_', '-', ' ']).filter(|part| !part.is_empty())
}

/// Matches Apple build identifiers such as `23F77` or `24A5279h`.
fn is_build_id(part: &str) -> bool {
    let rest = part.trim_start_matches(|c: char| c.is_ascii_digit());
    let mut chars = rest.chars();
    rest.len() < part.len()
        && chars.next().is_some_and(|c| c.is_ascii_uppercase())
        && chars.next().is_some_and(|c| c.is_ascii_digit())
}

#[derive(Deserialize)]
struct PreparedManifestStub {
    runtime_version: String,
    #[serde(default)]
    runtime_build: String,
}

/// Discovers prepared iOS runtimes under `DATA/runtimes/` (flat `<dir>`) and nested
/// `DATA/runtimes/<platform>/<ver>` (for example `DATA/runtimes/ios/<ver>`).
///
/// # Errors
///
/// Returns [`CoreError::Io`] only on unexpected read errors while reading existing directories.
pub fn discover_ios_runtimes(paths: &ToolboxPaths) -> Result<Vec<PreparedRuntimeInfo>, CoreError> {
    let runtimes_root = paths.runtimes_dir();
    let prefixes_root = paths.xsim_prefixes_dir();
    let mut found = Vec::new();
    if !runtimes_root.is_dir() {
        return Ok(found);
    }
    let canonical = fs::canonicalize(&runtimes_root)
        .map_err(|err| CoreError::io("resolve runtimes dir", &runtimes_root, &err))?;
    let mut seen_paths = BTreeSet::from([canonical]);
    let platforms = scan_runtimes_dir(&runtimes_root, &prefixes_root, &mut seen_paths, &mut found)?;
    // Only the root and one platform level are part of the public layout.
    for platform in platforms {
        scan_runtimes_dir(&platform, &prefixes_root, &mut seen_paths, &mut found)?;
    }
    found.sort_by(|left, right| {
        left.version
            .cmp(&right.version)
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(found)
}

fn scan_runtimes_dir(
    dir: &Path,
    prefixes_root: &Path,
    seen_paths: &mut BTreeSet<PathBuf>,
    out: &mut Vec<PreparedRuntimeInfo>,
) -> Result<Vec<PathBuf>, CoreError> {
    let mut platforms = Vec::new();
    let entries = fs::read_dir(dir).map_err(|err| CoreError::io("read runtimes dir", dir, &err))?;
    let mut entries: Vec<_> = entries.take(RUNTIME_SCAN_MAX).flatten().collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        if !fs::metadata(&path).is_ok_and(|meta| meta.is_dir()) {
            continue;
        }
        let Ok(canonical) = fs::canonicalize(&path) else {
            continue;
        };
        if !seen_paths.insert(canonical) {
            continue;
        }
        let manifest_path = path.join("prepared-manifest.json");
        if !manifest_path.is_file() {
            platforms.push(path);
            continue;
        }
        let Ok(raw) = read_bounded(&manifest_path, MANIFEST_BYTES_MAX) else {
            continue;
        };
        let Ok(stub) = serde_json::from_slice::<PreparedManifestStub>(&raw) else {
            continue;
        };
        if stub.runtime_version.trim().is_empty() {
            continue;
        }
        let id = entry
            .file_name()
            .to_str()
            .map_or_else(|| format!("ios-{}", stub.runtime_version), str::to_owned);
        let prefix_dir = prefixes_root.join(&id);
        let extracted = path.join(RUNTIME_VERSION_FILE).is_file();
        out.push(PreparedRuntimeInfo {
            id,
            version: stub.runtime_version,
            build_version: stub.runtime_build,
            path,
            prefix_dir,
            extracted,
        });
    }
    Ok(platforms)
}

/// Receipt produced when staging an iOS simulator runtime DMG reference for `xsim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedRuntimeReference {
    /// Clean runtime version string (for example `26.5`).
    pub runtime_version: String,
    /// Full lowercase hex SHA-256 of the backing DMG blob in `DATA/apple/blobs/sha256`.
    pub artifact_sha256: String,
    /// Reference tag registered on the blob (`xsim-runtime-<version>`).
    pub reference_id: String,
    /// Provisioned runtime extraction directory under `DATA/runtimes/ios/<version>`.
    pub runtime_dir: PathBuf,
    /// Provisioned per-runtime prefix directory under `STATE/xsim/prefixes/ios-<version>`.
    pub prefix_dir: PathBuf,
}

/// Validates and registers a stored simulator runtime DMG for `DATA/runtimes/ios/<ver>` staging.
///
/// # Errors
///
/// Returns [`CoreError::InvalidVersion`], [`CoreError::ArtifactNotFound`],
/// [`CoreError::ArtifactAmbiguous`], [`CoreError::ArtifactInvalid`] (if the referenced blob
/// is not a simulator runtime DMG), or filesystem persistence errors.
pub fn stage_runtime_from_apple_store(
    paths: &ToolboxPaths,
    dmg_hash_or_prefix: &str,
    runtime_version: &str,
) -> Result<StagedRuntimeReference, CoreError> {
    validate_version_str(runtime_version)?;
    let full_hash = resolve_artifact_hash(paths, dmg_hash_or_prefix)?;
    let records = list_artifacts(paths)?;
    let Some(record) = records.into_iter().find(|r| r.sha256 == full_hash) else {
        return Err(CoreError::ArtifactNotFound {
            query: dmg_hash_or_prefix.to_owned(),
        });
    };
    if record.kind != AppleArtifactKind::SimulatorRuntimeDmg {
        return Err(CoreError::ArtifactInvalid {
            path: paths.apple_blobs_dir().join(&full_hash),
            message: String::from("staged artifact must be a simulator runtime DMG"),
        });
    }

    let runtime_dir = paths.ios_runtime_dir(runtime_version)?;
    let prefix_dir = paths
        .xsim_prefixes_dir()
        .join(format!("ios-{runtime_version}"));
    ensure_dir(&runtime_dir)?;
    ensure_dir(&prefix_dir)?;

    let reference_id = runtime_reference_id(runtime_version);
    let _ = add_reference(paths, &full_hash, &reference_id)?;
    Ok(StagedRuntimeReference {
        runtime_version: runtime_version.to_owned(),
        artifact_sha256: full_hash,
        reference_id,
        runtime_dir,
        prefix_dir,
    })
}

/// Applies the `xsim` directory contract and container engine environment onto `command`,
/// preserving any non-empty `XSIM_*` overrides already present in the caller environment.
#[expect(
    clippy::disallowed_methods,
    reason = "exec seam: respects caller XSIM_* overrides before applying managed xtoolbox defaults"
)]
pub fn apply_xsim_command_env(
    command: &mut Command,
    paths: &ToolboxPaths,
    configured_engine: Option<ContainerEngine>,
) {
    apply_xsim_command_env_with(command, paths, configured_engine, |key| {
        std::env::var_os(key)
    });
}

/// Pure implementation of [`apply_xsim_command_env`] parameterized over environment lookup.
fn apply_xsim_command_env_with<F>(
    command: &mut Command,
    paths: &ToolboxPaths,
    configured_engine: Option<ContainerEngine>,
    mut env_lookup: F,
) where
    F: FnMut(&str) -> Option<OsString>,
{
    let should_default = |val: Option<OsString>| val.is_none_or(|v| v.is_empty());
    let contract = paths.xsim_env_contract();
    for (key, value) in contract.as_env_pairs() {
        if should_default(env_lookup(key)) {
            command.env(key, value);
        }
    }
    if should_default(env_lookup(ENV_XSIM_CONFIG_DIR)) {
        command.env(ENV_XSIM_CONFIG_DIR, paths.xsim_config_dir());
    }
    if should_default(env_lookup(ENV_XSIM_ENGINE))
        && let Some(engine) = configured_engine
    {
        command.env(ENV_XSIM_ENGINE, engine.as_str());
    }
}

/// Resolves an explicit `xsim` executable override from environment variables using `env_lookup`.
///
/// Checks `XTOOLBOX_XSIM_BIN` before `XSIM_BIN`, ignoring unset, empty, or whitespace-only
/// values and failing closed if the first configured override does not name an executable file.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] when a configured override path does not exist,
/// is not a regular file, or lacks executable permissions.
pub fn resolve_xsim_bin_override_with<F>(mut env_lookup: F) -> Result<Option<PathBuf>, CoreError>
where
    F: FnMut(&str) -> Option<OsString>,
{
    for key in [ENV_XTOOLBOX_XSIM_BIN, ENV_XSIM_BIN] {
        let Some(raw) = env_lookup(key) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let candidate = match raw.to_str() {
            Some(text) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                PathBuf::from(trimmed)
            }
            None => PathBuf::from(raw),
        };
        if is_executable_file(&candidate) {
            return Ok(Some(candidate));
        }
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "{key} points to '{}', which is not an executable file",
                candidate.display()
            ),
        });
    }
    Ok(None)
}

/// Resolves an explicit `xsim` executable override (`XTOOLBOX_XSIM_BIN` -> `XSIM_BIN`)
/// from the process environment.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] when a configured override path does not exist,
/// is not a regular file, or lacks executable permissions.
#[expect(
    clippy::disallowed_methods,
    reason = "exec seam: resolves explicit XTOOLBOX_XSIM_BIN / XSIM_BIN developer override"
)]
pub fn resolve_xsim_bin_override() -> Result<Option<PathBuf>, CoreError> {
    resolve_xsim_bin_override_with(|key| std::env::var_os(key))
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;

    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111) != 0
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

/// Builds a configured [`Command`] targeting `xsim` (respecting `.xtool-version` pins on
/// Linux) or `xcrun` on macOS.
///
/// # Errors
///
/// Returns [`CoreError::NoActiveVersion`] when `xsim` is not installed on non-macOS hosts,
/// or propagates config/pin/store lookup errors.
#[cfg(target_os = "macos")]
#[expect(
    clippy::unnecessary_wraps,
    reason = "cross-platform API returns Result on non-macOS hosts where xsim resolution is fallible"
)]
pub fn build_xsim_command(
    _paths: &ToolboxPaths,
    _cwd: Option<&Path>,
) -> Result<Command, CoreError> {
    Ok(Command::new("xcrun"))
}

/// Builds a configured [`Command`] targeting the resolved `xsim` executable and environment
/// seam (`XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, `XSIM_STATE_DIR`, `XSIM_CONFIG_DIR`, `XSIM_ENGINE`).
///
/// # Errors
///
/// Returns [`CoreError::NoActiveVersion`] when `xsim` is not installed, or propagates
/// project-pin/store/config errors.
#[cfg(not(target_os = "macos"))]
pub fn build_xsim_command(paths: &ToolboxPaths, cwd: Option<&Path>) -> Result<Command, CoreError> {
    let xsim_bin = if let Some(override_bin) = resolve_xsim_bin_override()? {
        override_bin
    } else {
        let project_pins = match cwd {
            Some(dir) => discover_project_pins(dir)?,
            None => None,
        };
        let pin = project_pins
            .as_ref()
            .and_then(|pins| pins.version_for(ComponentId::Xsim));
        let store = ComponentStore::new(paths);
        let provider = IsolatedSwiftlyProvider;
        store
            .resolve_effective_executable(ComponentId::Xsim, pin, &provider)?
            .ok_or(CoreError::NoActiveVersion {
                component: ComponentId::Xsim,
            })?
    };
    let cfg = ToolboxConfig::load(paths)?;
    let mut command = Command::new(xsim_bin);
    apply_xsim_command_env(&mut command, paths, cfg.container_engine);
    Ok(command)
}

/// Identifiers of the prepared runtimes that the active `xsim` wants to prepare again, for example
/// after an `xsim` update. Empty when `xsim` is not installed, or is too old to report them.
///
/// # Errors
///
/// Returns [`CoreError`] when `xsim doctor` cannot run or prints something else than its report.
#[cfg(not(target_os = "macos"))]
pub fn outdated_runtimes(paths: &ToolboxPaths) -> Result<Vec<String>, CoreError> {
    const DOCTOR_TIMEOUT_SECS: u64 = 30;
    let mut command = match build_xsim_command(paths, None) {
        Ok(command) => command,
        Err(CoreError::NoActiveVersion { .. }) => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    // A failed check, such as a missing engine, also ends the command with an error; the report is still valid.
    let output = run_command_bounded(command.args(["doctor", "--json"]), DOCTOR_TIMEOUT_SECS)?;
    parse_outdated_runtimes(&output.stdout)
}

/// macOS uses Apple's own simulator runtimes, which `xsim` does not prepare.
///
/// # Errors
///
/// Never fails on macOS.
#[cfg(target_os = "macos")]
#[expect(
    clippy::unnecessary_wraps,
    reason = "cross-platform API returns Result on non-macOS hosts where xsim runs"
)]
pub const fn outdated_runtimes(_paths: &ToolboxPaths) -> Result<Vec<String>, CoreError> {
    Ok(Vec::new())
}

#[cfg(any(test, not(target_os = "macos")))]
fn parse_outdated_runtimes(report: &str) -> Result<Vec<String>, CoreError> {
    #[derive(Deserialize)]
    struct Report {
        #[serde(default)]
        outdated_runtimes: Vec<String>,
    }
    let report: Report = serde_json::from_str(report).map_err(|err| CoreError::Json {
        context: "decode xsim doctor report",
        message: err.to_string(),
    })?;
    Ok(report.outdated_runtimes)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use tempfile::TempDir;

    use super::*;
    use crate::apple_store::{ImportOptions, import_artifact, remove_artifact};
    use crate::paths::EnvSnapshot;

    #[test]
    fn outdated_runtimes_come_from_the_doctor_report() {
        let id = "com.apple.CoreSimulator.SimRuntime.iOS-26-5";
        let report = format!(r#"{{"ok":false,"outdated_runtimes":["{id}"],"checks":[]}}"#);
        assert_eq!(parse_outdated_runtimes(&report).unwrap(), [id]);
        // An xsim from before this field exists must not look outdated.
        assert_eq!(
            parse_outdated_runtimes(r#"{"ok":true}"#).unwrap(),
            Vec::<String>::new()
        );
        assert!(parse_outdated_runtimes("").is_err());
        assert!(parse_outdated_runtimes(r#"{"outdated_runtimes":"all"}"#).is_err());
    }

    #[test]
    fn resolves_container_engine_precedence_and_parses_names() {
        assert_eq!(ContainerEngine::default(), ContainerEngine::Podman);
        assert_eq!(
            ContainerEngine::parse(" podman "),
            Some(ContainerEngine::Podman)
        );
        assert_eq!(
            ContainerEngine::parse("docker"),
            Some(ContainerEngine::Docker)
        );
        assert_eq!(ContainerEngine::parse("bwrap"), None);

        let both = EngineProbe {
            podman_available: true,
            docker_daemon_reachable: true,
        };
        assert_eq!(
            resolve_engine(
                Some(ContainerEngine::Docker),
                Some(ContainerEngine::Podman),
                Some(ContainerEngine::Podman),
                both
            ),
            EngineSelection::UseEngine(ContainerEngine::Docker)
        );
        assert_eq!(
            resolve_engine(
                None,
                Some(ContainerEngine::Docker),
                Some(ContainerEngine::Podman),
                both
            ),
            EngineSelection::UseEngine(ContainerEngine::Docker)
        );
        assert_eq!(
            resolve_engine(None, None, Some(ContainerEngine::Docker), both),
            EngineSelection::UseEngine(ContainerEngine::Docker)
        );
        assert_eq!(
            resolve_engine(None, None, None, both),
            EngineSelection::UseEngine(ContainerEngine::Podman)
        );

        let docker_only = EngineProbe {
            podman_available: false,
            docker_daemon_reachable: true,
        };
        assert_eq!(
            resolve_engine(None, None, None, docker_only),
            EngineSelection::PromptUseDockerOrInstallPodman
        );
        assert_eq!(
            resolve_engine(None, None, None, EngineProbe::default()),
            EngineSelection::PromptInstallPodman
        );
    }

    #[test]
    fn parses_distros_and_builds_sudo_pkexec_install_plans() {
        assert_eq!(
            parse_os_release("ID=pop\nID_LIKE=\"ubuntu debian\"\n"),
            DistroFamily::DebianUbuntu
        );
        assert_eq!(parse_os_release("ID=fedora\n"), DistroFamily::FedoraRhel);
        assert_eq!(parse_os_release("ID=arch\n"), DistroFamily::Arch);
        assert_eq!(
            parse_os_release("ID=\"opensuse-tumbleweed\"\n"),
            DistroFamily::OpenSuse
        );
        assert_eq!(parse_os_release("ID=void\n"), DistroFamily::Unknown);

        let deb = install_plan_for_distro(DistroFamily::DebianUbuntu);
        assert_eq!(deb.package_manager, "apt-get");
        assert_eq!(deb.debian_depends, "podman | docker.io, usbmuxd");
        assert_eq!(deb.polkit_action, POLKIT_INSTALL_ENGINE_ACTION);
        assert_eq!(
            deb.cli_sudo_argv,
            vec!["sudo", "apt-get", "install", "-y", "podman", "usbmuxd"]
        );
        assert_eq!(
            deb.gpui_pkexec_argv,
            vec!["pkexec", "apt-get", "install", "-y", "podman", "usbmuxd"]
        );

        let arch = install_plan_for_distro(DistroFamily::Arch);
        assert!(arch.cli_sudo_argv.contains(&String::from("usbmuxd")));
        assert!(
            !arch
                .cli_sudo_argv
                .contains(&String::from("libimobiledevice-utils"))
        );

        let unk = install_plan_for_distro(DistroFamily::Unknown);
        assert_eq!(unk.cli_sudo_argv, [] as [String; 0]);
        assert_eq!(unk.gpui_pkexec_argv, [] as [String; 0]);
    }

    #[test]
    fn parses_omarchy_and_nixos_distros_cleanly() {
        assert_eq!(
            parse_os_release("ID=omarchy\nNAME=\"Omarchy\"\nID_LIKE=arch\n"),
            DistroFamily::Arch
        );
        assert_eq!(parse_os_release("ID=omarchy\n"), DistroFamily::Arch);
        assert_eq!(parse_os_release("ID=nixos\n"), DistroFamily::NixOs);
        assert_eq!(DistroFamily::NixOs.as_str(), "nixos");

        let nix = install_plan_for_distro(DistroFamily::NixOs);
        assert_eq!(nix.package_manager, "nix");
        assert_eq!(nix.cli_sudo_argv.len(), 0);
        assert_eq!(nix.gpui_pkexec_argv.len(), 0);
        assert_eq!(
            usbmuxd_install_argv_for_distro(DistroFamily::NixOs).len(),
            0
        );
    }

    #[test]
    fn distro_family_serde_matches_as_str_for_all_variants() {
        let variants = [
            (DistroFamily::DebianUbuntu, "debian-ubuntu"),
            (DistroFamily::FedoraRhel, "fedora-rhel"),
            (DistroFamily::Arch, "arch"),
            (DistroFamily::NixOs, "nixos"),
            (DistroFamily::OpenSuse, "opensuse"),
            (DistroFamily::Unknown, "unknown"),
        ];
        for (variant, expected) in variants {
            assert_eq!(variant.as_str(), expected);
            let encoded = serde_json::to_string(&variant).unwrap();
            assert_eq!(encoded, format!("\"{expected}\""));
            let decoded: DistroFamily = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, variant);
        }
        assert!(serde_json::from_str::<DistroFamily>("\"open-suse\"").is_err());
    }

    #[test]
    fn secret_tool_install_argv_matches_all_distro_families() {
        assert_eq!(
            secret_tool_install_argv_for_distro(DistroFamily::DebianUbuntu),
            vec!["sudo", "apt-get", "install", "-y", "libsecret-tools"]
        );
        assert_eq!(
            secret_tool_install_argv_for_distro(DistroFamily::FedoraRhel),
            vec!["sudo", "dnf", "install", "-y", "libsecret"]
        );
        assert_eq!(
            secret_tool_install_argv_for_distro(DistroFamily::Arch),
            vec!["sudo", "pacman", "-S", "--noconfirm", "libsecret"]
        );
        assert_eq!(
            secret_tool_install_argv_for_distro(DistroFamily::OpenSuse),
            vec![
                "sudo",
                "zypper",
                "--non-interactive",
                "install",
                "libsecret-tools"
            ]
        );
        assert_eq!(
            secret_tool_install_argv_for_distro(DistroFamily::NixOs),
            [] as [String; 0]
        );
        assert_eq!(
            secret_tool_install_argv_for_distro(DistroFamily::Unknown),
            [] as [String; 0]
        );
    }

    #[cfg(unix)]
    #[test]
    fn probes_mock_podman_and_docker_on_isolated_path() {
        use std::os::unix::fs::PermissionsExt as _;

        assert_eq!(
            probe_host_engines(Some(OsStr::new(""))),
            EngineProbe::default()
        );

        let dir = TempDir::new().unwrap();
        let podman = dir.path().join("podman");
        let docker = dir.path().join("docker");
        fs::write(&podman, "#!/bin/sh\necho 'podman version 5.0.0'\n").unwrap();
        fs::write(&docker, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&podman, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();

        let probe = probe_host_engines(Some(dir.path().as_os_str()));
        assert_eq!(
            probe,
            EngineProbe {
                podman_available: true,
                docker_daemon_reachable: false,
            }
        );

        fs::write(&docker, "#!/bin/sh\nexit 0\n").unwrap();
        let both = probe_host_engines(Some(OsString::from(dir.path()).as_os_str()));
        assert_eq!(
            both,
            EngineProbe {
                podman_available: true,
                docker_daemon_reachable: true,
            }
        );
    }

    fn synthetic_dmg(version: &str, body: &[u8]) -> Vec<u8> {
        let plist = format!(
            "<plist><dict><key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>"
        );
        let mut trailer = [0u8; 512];
        trailer[0..4].copy_from_slice(b"koly");
        trailer[4..8].copy_from_slice(&4u32.to_be_bytes());
        trailer[8..12].copy_from_slice(&512u32.to_be_bytes());
        trailer[216..224].copy_from_slice(&(body.len() as u64).to_be_bytes());
        trailer[224..232].copy_from_slice(&(plist.len() as u64).to_be_bytes());

        let mut out = Vec::with_capacity(body.len() + plist.len() + 512);
        out.extend_from_slice(body);
        out.extend_from_slice(plist.as_bytes());
        out.extend_from_slice(&trailer);
        out
    }

    fn synthetic_xip(version: &str, body: &[u8]) -> Vec<u8> {
        let toc = format!("<xar><toc><version>{version}</version></toc></xar>");
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(toc.as_bytes()).unwrap();
        let comp = enc.finish().unwrap();

        let mut out = Vec::with_capacity(28 + comp.len() + body.len());
        out.extend_from_slice(b"xar!");
        out.extend_from_slice(&28u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(comp.len() as u64).to_be_bytes());
        out.extend_from_slice(&(toc.len() as u64).to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&comp);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn discovers_runtimes_and_protects_staged_dmg_reference() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();

        let direct_rt = paths.runtimes_dir().join("ios-26.5");
        let nested_rt = paths.runtimes_dir().join("ios/26.4");
        fs::create_dir_all(&direct_rt).unwrap();
        fs::create_dir_all(&nested_rt).unwrap();
        fs::write(
            direct_rt.join("prepared-manifest.json"),
            r#"{"runtime_version":"26.5","runtime_build":"23F77"}"#,
        )
        .unwrap();
        fs::write(
            nested_rt.join("prepared-manifest.json"),
            r#"{"runtime_version":"26.4","runtime_build":"23E10"}"#,
        )
        .unwrap();

        let found = discover_ios_runtimes(&paths).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].version, "26.4");
        assert_eq!(found[1].version, "26.5");
        assert_eq!(
            found[1].prefix_dir,
            paths.xsim_prefixes_dir().join("ios-26.5")
        );

        let options = ImportOptions {
            copy: true,
            yes: true,
            ..ImportOptions::default()
        };
        let dmg_path = dir.path().join("iOS_26.5_Simulator_Runtime.dmg");
        fs::write(&dmg_path, synthetic_dmg("26.5", b"dmg-payload")).unwrap();
        let dmg_res = import_artifact(&paths, &dmg_path, &options).unwrap();

        let xip_path = dir.path().join("Xcode_16.3.xip");
        fs::write(&xip_path, synthetic_xip("16.3", b"xip-payload")).unwrap();
        let xip_res = import_artifact(&paths, &xip_path, &options).unwrap();

        assert!(
            stage_runtime_from_apple_store(&paths, &xip_res.record.sha256, "16.3").is_err(),
            "Xcode.xip must not stage as a simulator runtime DMG"
        );

        let staged = stage_runtime_from_apple_store(
            &paths,
            dmg_res.record.sha256.get(..12).unwrap(),
            "26.5",
        )
        .unwrap();
        assert!(staged.runtime_dir.is_dir());
        assert!(staged.prefix_dir.is_dir());
        assert_eq!(staged.reference_id, "xsim-runtime-26.5");
        assert!(matches!(
            remove_artifact(&paths, &dmg_res.record.sha256),
            Err(CoreError::ArtifactReferenced { .. })
        ));

        let version_file = direct_rt.join(RUNTIME_VERSION_FILE);
        fs::create_dir_all(version_file.parent().unwrap()).unwrap();
        fs::write(&version_file, "plist").unwrap();
        assert!(!found[1].extracted);
        assert!(discover_ios_runtimes(&paths).unwrap()[1].extracted);
        remove_artifact(&paths, &dmg_res.record.sha256).unwrap();
        assert!(version_file.is_file());
    }

    fn runtime_dmg(version: &str, filename: &str, references: &[&str]) -> AppleArtifactRecord {
        AppleArtifactRecord {
            sha256: "a".repeat(64),
            kind: AppleArtifactKind::SimulatorRuntimeDmg,
            version: Some(version.to_owned()),
            original_filename: filename.to_owned(),
            bytes: 1,
            imported_at_unix: 0,
            references: references.iter().map(|r| (*r).to_owned()).collect(),
        }
    }

    #[test]
    fn a_prepared_runtime_makes_only_its_own_dmg_unneeded() {
        let runtime = PreparedRuntimeInfo {
            id: String::from("ios-26.5"),
            version: String::from("26.5"),
            build_version: String::from("23F77"),
            path: PathBuf::from("/runtimes/ios-26.5"),
            prefix_dir: PathBuf::from("/prefixes/ios-26.5"),
            extracted: true,
        };
        let prepared = std::slice::from_ref(&runtime);
        for (version, filename, references, unneeded) in [
            ("26.5", "iOS_26.5_Simulator_Runtime.dmg", &[][..], true),
            ("26.5", "runtime.dmg", &["xsim-runtime-26.5"], true),
            ("26.5_Universal_Simulator_23F77", "x.dmg", &[], true),
            ("26.5", "iOS_26.5_Simulator_23F79.dmg", &[], false),
            ("26.5_Universal_Simulator_23F79", "x.dmg", &[], false),
            ("26.4", "iOS_26.4.dmg", &[], false),
            ("26.5.1", "iOS_26.5.1.dmg", &[], false),
            ("26.5", "x.dmg", &["xsim-runtime-26.4"], false),
            ("26.5", "x.dmg", &["xsim-runtime-26.5", "pending"], false),
        ] {
            let record = runtime_dmg(version, filename, references);
            assert_eq!(
                is_unneeded_runtime_dmg(&record, prepared),
                unneeded,
                "{version} {filename} {references:?}"
            );
        }
        let record = runtime_dmg("26.5", "x.dmg", &[]);
        assert!(!is_unneeded_runtime_dmg(&record, &[]));
        let unfinished = PreparedRuntimeInfo {
            extracted: false,
            ..runtime.clone()
        };
        assert!(!is_unneeded_runtime_dmg(&record, &[unfinished]));
        let xcode = AppleArtifactRecord {
            kind: AppleArtifactKind::XcodeXip,
            ..record.clone()
        };
        assert!(!is_unneeded_runtime_dmg(&xcode, prepared));
        let unversioned = AppleArtifactRecord {
            version: None,
            ..record
        };
        assert!(!is_unneeded_runtime_dmg(&unversioned, prepared));
    }

    #[test]
    fn apply_xsim_command_env_sets_defaults_when_unset() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();

        let mut command = Command::new("xsim");
        apply_xsim_command_env_with(&mut command, &paths, Some(ContainerEngine::Podman), |_| {
            None
        });

        let envs: BTreeMap<&OsStr, Option<&OsStr>> = command.get_envs().collect();
        let contract = paths.xsim_env_contract();
        assert_eq!(
            envs.get(OsStr::new("XSIM_APPLE_STORE")).copied().flatten(),
            Some(contract.apple_store_dir().as_os_str())
        );
        assert_eq!(
            envs.get(OsStr::new("XSIM_RUNTIMES_DIR")).copied().flatten(),
            Some(contract.runtimes_dir().as_os_str())
        );
        assert_eq!(
            envs.get(OsStr::new("XSIM_STATE_DIR")).copied().flatten(),
            Some(contract.state_dir().as_os_str())
        );
        assert_eq!(
            envs.get(OsStr::new(ENV_XSIM_CONFIG_DIR)).copied().flatten(),
            Some(paths.xsim_config_dir().as_os_str())
        );
        assert_eq!(
            envs.get(OsStr::new(ENV_XSIM_ENGINE)).copied().flatten(),
            Some(OsStr::new("podman"))
        );
    }

    #[test]
    fn apply_xsim_command_env_preserves_caller_overrides_and_replaces_empty() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();

        let mut command = Command::new("xsim");
        apply_xsim_command_env_with(&mut command, &paths, Some(ContainerEngine::Podman), |key| {
            match key {
                "XSIM_APPLE_STORE" => Some(OsString::from("/override/apple")),
                "XSIM_RUNTIMES_DIR" => Some(OsString::from("/override/runtimes")),
                "XSIM_STATE_DIR" => Some(OsString::from("/override/state")),
                "XSIM_ENGINE" => Some(OsString::from("docker")),
                "XSIM_CONFIG_DIR" => Some(OsString::new()),
                _ => None,
            }
        });

        let envs: BTreeMap<&OsStr, Option<&OsStr>> = command.get_envs().collect();
        assert!(!envs.contains_key(OsStr::new("XSIM_APPLE_STORE")));
        assert!(!envs.contains_key(OsStr::new("XSIM_RUNTIMES_DIR")));
        assert!(!envs.contains_key(OsStr::new("XSIM_STATE_DIR")));
        assert!(!envs.contains_key(OsStr::new(ENV_XSIM_ENGINE)));
        assert_eq!(
            envs.get(OsStr::new(ENV_XSIM_CONFIG_DIR)).copied().flatten(),
            Some(paths.xsim_config_dir().as_os_str())
        );
    }

    #[test]
    fn resolve_xsim_bin_override_precedence_and_empty_fallthrough() {
        let dir = TempDir::new().unwrap();
        let bin_a = dir.path().join("xsim-a");
        let bin_b = dir.path().join("xsim-b");
        fs::write(&bin_a, "#!/bin/sh\n").unwrap();
        fs::write(&bin_b, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&bin_a, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&bin_b, fs::Permissions::from_mode(0o755)).unwrap();
        }

        assert_eq!(resolve_xsim_bin_override_with(|_| None).unwrap(), None);
        assert_eq!(
            resolve_xsim_bin_override_with(|_| Some(OsString::from("   "))).unwrap(),
            None
        );
        assert_eq!(
            resolve_xsim_bin_override_with(|key| match key {
                ENV_XSIM_BIN => Some(bin_a.as_os_str().to_os_string()),
                _ => None,
            })
            .unwrap(),
            Some(bin_a.clone())
        );
        assert_eq!(
            resolve_xsim_bin_override_with(|key| match key {
                ENV_XTOOLBOX_XSIM_BIN => Some(bin_b.as_os_str().to_os_string()),
                ENV_XSIM_BIN => Some(bin_a.as_os_str().to_os_string()),
                _ => None,
            })
            .unwrap(),
            Some(bin_b)
        );
        assert_eq!(
            resolve_xsim_bin_override_with(|key| match key {
                ENV_XTOOLBOX_XSIM_BIN => Some(OsString::from("  \t ")),
                ENV_XSIM_BIN => Some(bin_a.as_os_str().to_os_string()),
                _ => None,
            })
            .unwrap(),
            Some(bin_a)
        );
    }

    #[test]
    fn resolve_xsim_bin_override_rejects_missing_dir_and_non_executable() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("missing-xsim");
        let missing_err = resolve_xsim_bin_override_with(|key| match key {
            ENV_XSIM_BIN => Some(missing.as_os_str().to_os_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(matches!(missing_err, CoreError::ConfigInvalid { .. }));
        assert!(missing_err.to_string().contains(ENV_XSIM_BIN));

        let dir_err = resolve_xsim_bin_override_with(|key| match key {
            ENV_XTOOLBOX_XSIM_BIN => Some(dir.path().as_os_str().to_os_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(matches!(dir_err, CoreError::ConfigInvalid { .. }));
        assert!(dir_err.to_string().contains(ENV_XTOOLBOX_XSIM_BIN));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let non_exec = dir.path().join("non-exec-xsim");
            fs::write(&non_exec, "#!/bin/sh\n").unwrap();
            fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
            let non_exec_err = resolve_xsim_bin_override_with(|key| match key {
                ENV_XSIM_BIN => Some(non_exec.as_os_str().to_os_string()),
                _ => None,
            })
            .unwrap_err();
            assert!(matches!(non_exec_err, CoreError::ConfigInvalid { .. }));
            assert!(non_exec_err.to_string().contains(ENV_XSIM_BIN));
        }
    }

    #[test]
    fn recommends_arch_aware_ios_runtime_defaults_and_normalizes_inputs() {
        let x86_choices = ios_runtime_choices_for_arch("x86_64");
        assert_eq!(x86_choices.len(), 2);
        assert_eq!(x86_choices[0].version, RECOMMENDED_IOS_RUNTIME_X86_64);
        assert!(x86_choices[0].recommended);
        assert!(x86_choices[0].native_on_host);
        assert_eq!(x86_choices[0].arch_filter, ArchFilter::X86_64);
        assert_eq!(x86_choices[1].version, RECOMMENDED_IOS_RUNTIME_ARM64);
        assert!(!x86_choices[1].recommended);
        assert!(!x86_choices[1].native_on_host);
        assert_eq!(x86_choices[1].arch_filter, ArchFilter::Arm64);

        for arch in ["aarch64", "arm64", "ARM64"] {
            let arm_rec = recommended_ios_runtime_for_arch(arch);
            assert_eq!(arm_rec.version, RECOMMENDED_IOS_RUNTIME_ARM64);
            assert!(arm_rec.recommended);
            assert!(arm_rec.native_on_host);
            assert_eq!(arm_rec.arch_filter, ArchFilter::Arm64);
            let arm_choices = ios_runtime_choices_for_arch(arch);
            assert_eq!(arm_choices[1].version, RECOMMENDED_IOS_RUNTIME_X86_64);
            assert!(arm_choices[1].native_on_host);
        }

        assert_eq!(normalize_ios_runtime_preference("26.5").unwrap(), "26.5");
        assert_eq!(
            normalize_ios_runtime_preference("ios-26.5").unwrap(),
            "26.5"
        );
        assert_eq!(normalize_ios_runtime_preference("27.x").unwrap(), "27.0");
        assert_eq!(
            normalize_ios_runtime_preference("iOS 27.x").unwrap(),
            "27.0"
        );
        assert_eq!(normalize_ios_runtime_preference("27.2").unwrap(), "27.2");

        for invalid in ["", "latest", "../26.5", "26/5", "ios--26.5"] {
            assert!(
                normalize_ios_runtime_preference(invalid).is_err(),
                "expected error for '{invalid}'"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn runtime_links_are_bounded_and_deduplicated() {
        use std::os::unix::fs::symlink;
        let home = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(home.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let root = paths.runtimes_dir();
        let external = home.path().join("external");
        for dir in [&external, &root.join("too/deep/runtime")] {
            fs::create_dir_all(dir).unwrap();
            fs::write(
                dir.join("prepared-manifest.json"),
                br#"{"runtime_version":"26.5"}"#,
            )
            .unwrap();
        }
        symlink(&root, root.join("cycle")).unwrap();
        symlink("missing", root.join("broken")).unwrap();
        symlink(&external, root.join("prepared-ios26.5")).unwrap();
        symlink(&external, root.join("second")).unwrap();
        let found = discover_ios_runtimes(&paths).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].path.canonicalize().unwrap(),
            external.canonicalize().unwrap()
        );
    }

    #[test]
    fn discover_ios_runtimes_scans_both_flat_and_nested_platform_layouts() {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let flat = paths.runtimes_dir().join("ios-26.4");
        let nested_ios = paths.runtimes_dir().join("ios/26.5");
        let nested_other = paths.runtimes_dir().join("iOS/27.0");
        for (dir_path, ver) in [
            (&flat, "26.4"),
            (&nested_ios, "26.5"),
            (&nested_other, "27.0"),
        ] {
            fs::create_dir_all(dir_path).unwrap();
            fs::write(
                dir_path.join("prepared-manifest.json"),
                format!(r#"{{"runtime_version":"{ver}"}}"#),
            )
            .unwrap();
        }
        let found = discover_ios_runtimes(&paths).unwrap();
        let versions: Vec<&str> = found.iter().map(|r| r.version.as_str()).collect();
        assert_eq!(versions, vec!["26.4", "26.5", "27.0"]);
    }

    #[cfg(unix)]
    #[test]
    fn probe_host_engines_runs_podman_and_docker_concurrently() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().unwrap();
        let bin_dir = dir.path().join("bin");
        let sync_dir = dir.path().join("sync");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&sync_dir).unwrap();
        for (name, peer) in [("podman", "docker"), ("docker", "podman")] {
            let script = format!(
                "#!/bin/sh\n\
                 touch '{sync}/{name}.ready'\n\
                 i=0\n\
                 while [ ! -f '{sync}/{peer}.ready' ] && [ $i -lt 80 ]; do\n\
                   sleep 0.02\n\
                   i=$((i + 1))\n\
                 done\n\
                 [ -f '{sync}/{peer}.ready' ]\n",
                sync = sync_dir.display(),
            );
            let path = bin_dir.join(name);
            fs::write(&path, script).unwrap();
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).unwrap();
        }
        let probe = probe_host_engines(Some(bin_dir.as_os_str()));
        assert!(probe.podman_available);
        assert!(probe.docker_daemon_reachable);
    }
}
