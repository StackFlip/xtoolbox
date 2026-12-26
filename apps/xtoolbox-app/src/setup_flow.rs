//! Platform-aware Setup Assistant state machine, sequential installation queue,
//! `.part` download progress polling, validated `pkexec` helpers, and host probe.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use xtoolbox_core::CoreError;
use xtoolbox_core::apple_auth::{KeyringBackend as _, KeyringProbeEnv, OsKeyring};
use xtoolbox_core::apple_catalog::{
    ArchFilter, DEFAULT_SIMULATOR_INDEX_URL, fetch_simulator_catalog, matches_architectures,
};
use xtoolbox_core::apple_store::{
    AppleArtifactKind, DEFAULT_DISK_SPACE_FLOOR_BYTES, DiskSpaceStats, disk_space_stats_bytes,
};
use xtoolbox_core::artifact_downloader::CHUNK_STATE_BYTES_MAX;
use xtoolbox_core::atomic::read_bounded;
use xtoolbox_core::completions::{
    CompletionInstallOutcome, CompletionShell, ShellDetectionEnv, detect_current_shell,
    install_all_completions, install_completion, is_completion_installed,
};
use xtoolbox_core::config::ToolboxConfig;
use xtoolbox_core::dev_onboarding::OnboardingEnvSnapshot;
use xtoolbox_core::doctor::{CheckStatus, DoctorContext, DoctorReport, run_doctor};
use xtoolbox_core::manifest::{
    ComponentId, PRODUCTION_MINISIGN_PUBKEY, host_asset_key, load_cached_manifest,
};
use xtoolbox_core::mobile_asset::MOBILE_ASSET_DISK_FLOOR_BYTES;
use xtoolbox_core::paths::ToolboxPaths;
use xtoolbox_core::setup::{SetupState, SetupStep, StepStatus};
use xtoolbox_core::xsim::{
    ContainerEngine, DistroFamily, EngineProbe, RECOMMENDED_IOS_RUNTIME_ARM64,
    RECOMMENDED_IOS_RUNTIME_X86_64, detect_host_distro, install_plan_for_distro, outdated_runtimes,
    probe_host_engines, recommended_ios_runtime_for_arch, secret_tool_install_argv_for_distro,
    usbmuxd_install_argv_for_distro,
};

use crate::daemon::DaemonShellSnapshot;
use crate::launch::EntryMode;
use crate::prefs::{DesktopPrefs, set_apple_account};
#[cfg(feature = "gui")]
use crate::theme::icons::AppIcon;

/// Official Apple Downloads portal URL opened in the user's browser for manual `Xcode.xip` download.
pub const APPLE_DOWNLOADS_URL: &str = "https://developer.apple.com/download/all/";

/// Command drawer key for the unified Core Components row commands.
pub const CMD_CORE: &str = "core";
/// Command drawer key for `xtool` CLI install command.
pub const CMD_XTOOL: &str = "xtool";
/// Command drawer key for Swift toolchain install command.
pub const CMD_SWIFT: &str = "swift";
/// Command drawer key for Linux `usbmuxd` install command.
pub const CMD_USBMUXD: &str = "usbmuxd";
/// Command drawer key for Linux container engine setup/install command.
pub const CMD_ENGINE: &str = "engine";
/// Command drawer key for sourcing terminal `PATH` startup script.
pub const CMD_SHELL: &str = "shell";
/// Command drawer key for installing shell auto-completions.
pub const CMD_COMPLETIONS: &str = "completions";
/// Command drawer key for `xtoolbox apple import` command.
pub const CMD_XCODE: &str = "xcode";
/// Command drawer key for `xtoolbox apple login` terminal flow.
pub const CMD_APPLE_LOGIN: &str = "apple_login";
/// Command drawer key for unauthenticated Pallas/MobileAsset simulator runtime download.
pub const CMD_SIMULATOR: &str = "simulator";

const MB_DIVISOR: f64 = 1_048_576.0;
const GIB_BYTES: u64 = 1_073_741_824;
const DOWNLOAD_DIR_SCAN_MAX: usize = 64;
/// Minimum free space required before enabling the `Xcode.xip` download
/// (archive + `2 GiB` safety floor).
pub const XCODE_DOWNLOAD_REQUIRED_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Before Pallas resolution, estimate 10 GiB each for transport and DMG.
/// The CLI checks the actual selected sizes and remaining space again.
pub const IOS_RUNTIME_DOWNLOAD_REQUIRED_BYTES: u64 = MOBILE_ASSET_DISK_FLOOR_BYTES + 20 * GIB_BYTES;
const COMBINED_DOWNLOAD_REQUIRED_BYTES: u64 =
    XCODE_DOWNLOAD_REQUIRED_BYTES.saturating_add(IOS_RUNTIME_DOWNLOAD_REQUIRED_BYTES);
/// Maximum number of sanitized terminal lines retained for the collapsible Install Output drawer.
pub const MAX_INSTALL_LOG_LINES: usize = 200;
/// Default non-secret keyring label used when signing in via the `WebView` modal.
pub const DEFAULT_APPLE_ACCOUNT_LABEL: &str = "apple-developer";

/// Five user-facing Setup Assistant panes mapped over the core 7 `SetupStep`s.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SetupPane {
    /// Step 1: Spacious centered Welcome Greeting (`Welcome to xtoolbox`).
    #[default]
    Greeting,
    /// Step 2: Host readiness plus core tools (`xtool`, `Swift`, Linux `usbmuxd`).
    CoreComponents,
    /// Step 3: Container runtime preference (`Podman`/`Docker` on Linux) and shell snippets.
    Environment,
    /// Step 4: Apple Development (`Xcode.xip` Required, iOS Simulator Runtime Optional).
    Apple,
    /// Step 5: Honest readiness summary before opening the workspace.
    Ready,
}

impl SetupPane {
    /// Ordered panes shown inside the steps 2..=5 footer dot indicator.
    pub const STEPPER_DOTS: [Self; 4] = [
        Self::CoreComponents,
        Self::Environment,
        Self::Apple,
        Self::Ready,
    ];

    /// Heading displayed under the pane icon.
    #[must_use]
    pub const fn title(self, is_macos: bool) -> &'static str {
        match self {
            Self::Greeting => "Welcome to xtoolbox",
            Self::CoreComponents => "iOS Build Tools",
            Self::Environment if is_macos => "Terminal",
            Self::Environment => "Terminal & Containers",
            Self::Apple => "Xcode & Runtimes",
            Self::Ready => "Setup Summary",
        }
    }

    /// Concise single-sentence subtitle explaining the pane's purpose.
    #[must_use]
    pub const fn subtitle(self, is_macos: bool) -> &'static str {
        match self {
            Self::Greeting => {
                "Manage xtool, Swift toolchains, Apple SDKs, and iOS runtimes from one place."
            }
            Self::CoreComponents if is_macos => {
                "Install xtool and the Swift toolchain for iOS builds."
            }
            Self::CoreComponents => {
                "Verify host readiness and install xtool, Swift, and Linux device support."
            }
            Self::Environment if is_macos => {
                "Configure your terminal PATH and shell auto-completions."
            }
            Self::Environment => {
                "Choose a container engine, configure your terminal PATH, and install shell completions."
            }
            Self::Apple => {
                "Import your Xcode SDK archive and optionally fetch an iOS Simulator runtime."
            }
            Self::Ready => "Review your setup readiness before entering the xtoolbox workspace.",
        }
    }

    #[cfg(feature = "gui")]
    /// Semantic icon displayed at the top of the stepper stage.
    #[must_use]
    pub const fn icon(self) -> AppIcon {
        match self {
            Self::Greeting => AppIcon::Setup,
            Self::CoreComponents => AppIcon::Components,
            Self::Environment => AppIcon::ContainerEngine,
            Self::Apple => AppIcon::AppleStore,
            Self::Ready => AppIcon::ReadyOk,
        }
    }

    /// Previous pane in the 5-step stepper, or `None` on Greeting.
    #[must_use]
    pub const fn prev(self) -> Option<Self> {
        match self {
            Self::Greeting => None,
            Self::CoreComponents => Some(Self::Greeting),
            Self::Environment => Some(Self::CoreComponents),
            Self::Apple => Some(Self::Environment),
            Self::Ready => Some(Self::Apple),
        }
    }

    /// Next pane in the 5-step stepper, or `None` on Ready.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::Greeting => Some(Self::CoreComponents),
            Self::CoreComponents => Some(Self::Environment),
            Self::Environment => Some(Self::Apple),
            Self::Apple => Some(Self::Ready),
            Self::Ready => None,
        }
    }

    /// Zero-based footer dot index on panes 2..=5, or `None` on the clean Greeting screen.
    #[must_use]
    pub const fn dot_index(self) -> Option<usize> {
        match self {
            Self::Greeting => None,
            Self::CoreComponents => Some(0),
            Self::Environment => Some(1),
            Self::Apple => Some(2),
            Self::Ready => Some(3),
        }
    }
}

/// Top-level window mode switching cleanly between Setup Stepper and normal Workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootMode {
    /// Full-window Setup Assistant (`reentry = true` when reopened from `About -> Welcome page`).
    Setup {
        /// Active step pane.
        pane: SetupPane,
        /// When opened from About, Close/Esc return to the workspace without rewriting dismissal.
        reentry: bool,
    },
    /// Normal two-pane workspace shell.
    Workspace,
}

/// Snapshot of asynchronous work currently in flight inside Setup or quick-install banners.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum TaskStatus {
    /// No Setup background command is active.
    #[default]
    Idle,
    /// A component install, import, download, or engine setup command is running.
    Running {
        /// Concise activity summary shown inline.
        label: String,
    },
    /// Most recent background Setup action succeeded.
    Succeeded {
        /// Concise completion message.
        message: String,
    },
    /// Most recent background Setup action failed cleanly.
    Failed {
        /// Sanitized human-readable failure message.
        message: String,
    },
}

/// Individual step items supported by the sequential Core Components installer queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CoreInstallItem {
    /// Linux `usbmuxd` system daemon installed via validated `pkexec`.
    Usbmuxd,
    /// Linux `secret-tool` (`libsecret`) package installed via validated `pkexec`.
    Keyring,
    /// Managed `xtool` `AppImage` / binary.
    Xtool,
    /// Managed Swift toolchain (`swiftly` / pinned Swift).
    Swift,
    /// Managed sibling `xdev` CLI.
    Xdev,
    /// Managed `xsim` containerized iOS Simulator manager (`Linux`).
    Xsim,
}

impl CoreInstallItem {
    /// Display label used in progress banners (`usbmuxd`, `OS Keyring`, `xtool`, `Swift`, `xdev`, `xsim`).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Usbmuxd => "usbmuxd",
            Self::Keyring => "OS Keyring",
            Self::Xtool => "xtool",
            Self::Swift => "Swift",
            Self::Xdev => "xdev",
            Self::Xsim => "xsim",
        }
    }

    /// Corresponding [`ComponentId`] when backed by `xtoolbox install`.
    #[must_use]
    pub const fn component_id(self) -> Option<ComponentId> {
        match self {
            Self::Usbmuxd | Self::Keyring => None,
            Self::Xtool => Some(ComponentId::Xtool),
            Self::Swift => Some(ComponentId::Swift),
            Self::Xdev => Some(ComponentId::Xdev),
            Self::Xsim => Some(ComponentId::Xsim),
        }
    }
}

/// Sequential batch queue installing missing Linux packages then `xtool` -> `Swift` one at a time.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct CoreInstallQueueState {
    /// Active item currently running, if any.
    pub current: Option<CoreInstallItem>,
    /// Remaining queued items awaiting execution after `current`.
    pub pending: VecDeque<CoreInstallItem>,
    /// Total item count in the current batch (for `1 of N` clarity).
    pub total_items: usize,
    /// Zero-based index of the current item within the batch.
    pub completed_count: usize,
    /// Live byte fraction (`0.0..=1.0`) when manifest asset bytes are known.
    pub progress_fraction: Option<f32>,
    /// Human-readable live readout (for example `"xtool · 42% · 38.4 / 91.0 MB"`).
    pub progress_label: String,
    /// Non-secret item failures collected while draining the queue.
    pub failures: Vec<String>,
    /// Bounded live sanitized stdout/stderr lines captured from Core Components installs.
    pub log_lines: Vec<String>,
    /// Whether the collapsible Install Output drawer is currently expanded.
    pub log_expanded: bool,
}

impl CoreInstallQueueState {
    /// Replaces the queue with `items` and starts on the first entry if non-empty.
    pub fn start_batch(&mut self, items: Vec<CoreInstallItem>) {
        self.pending = items.into_iter().collect();
        self.total_items = self.pending.len();
        self.completed_count = 0;
        self.failures.clear();
        self.log_lines.clear();
        self.log_expanded = false;
        self.current = self.pending.pop_front();
        self.progress_fraction = Some(0.0);
        self.progress_label = self
            .current
            .map_or_else(String::new, |item| format!("Starting {}…", item.label()));
    }

    /// Appends one sanitized terminal output line, keeping at most [`MAX_INSTALL_LOG_LINES`].
    pub fn append_log_line(&mut self, line: String) {
        self.log_lines.push(line);
        let overflow = self.log_lines.len().saturating_sub(MAX_INSTALL_LOG_LINES);
        if overflow > 0 {
            self.log_lines.drain(..overflow);
        }
    }

    /// Records a sanitized per-item failure without aborting the remaining queue.
    pub fn record_failure(&mut self, message: String) {
        self.failures.push(message);
    }

    /// Marks the active item finished and advances to the next queued item, if any.
    #[must_use]
    pub fn advance(&mut self) -> Option<CoreInstallItem> {
        if self.current.is_some() {
            self.completed_count = self.completed_count.saturating_add(1);
        }
        self.current = self.pending.pop_front();
        self.progress_fraction = self.current.map(|_| 0.0);
        self.progress_label = self
            .current
            .map_or_else(String::new, |item| format!("Starting {}…", item.label()));
        self.current
    }

    /// Clears active queue fields when a batch finishes while preserving `log_lines`
    /// and `log_expanded` so users can inspect or copy the output afterward.
    pub fn finish_batch(&mut self) {
        self.current = None;
        self.pending.clear();
        self.total_items = 0;
        self.completed_count = 0;
        self.progress_fraction = None;
        self.progress_label.clear();
        self.failures.clear();
    }

    /// Clears the queue completely, including retained terminal output lines.
    pub fn clear(&mut self) {
        self.finish_batch();
        self.log_lines.clear();
        self.log_expanded = false;
    }

    /// Returns `true` while any core component item is actively installing or queued.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.current.is_some()
    }
}

/// Live `.part` file download readout polled safely from `CACHE/downloads`.
#[derive(Debug, Clone, PartialEq)]
pub struct DownloadProgress {
    /// Bytes currently written to the `.part` file.
    pub downloaded_bytes: u64,
    /// Expected manifest byte total, if manifest metadata is cached and valid.
    pub total_bytes: Option<u64>,
    /// Clamped progress ratio `0.0..=1.0`, when `total_bytes > 0`.
    pub fraction: Option<f32>,
    /// Human-readable status summary suitable for inline UI display.
    pub label: String,
}

/// Non-secret capability scope of a saved OS keyring Apple Account session.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AppleKeyringScope {
    /// Session has download authentication only (missing `myacinfo` for `iris` uploads).
    #[default]
    DownloadOnly,
    /// Session carries `myacinfo`, enabling App Store Connect `iris` uploads.
    DownloadAndIris,
}

/// Active GUI Apple Account sign-in state (cookies remain strictly in OS keyring).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum AppleSignInStatus {
    /// No Apple Account keyring session is active.
    #[default]
    SignedOut,
    /// Authenticated session exists in the OS keyring for `account`.
    SignedIn {
        /// Non-secret Apple Account identifier (email).
        account: String,
        /// Whether the saved keyring session includes `myacinfo` for `iris` uploads.
        scope: AppleKeyringScope,
    },
}

impl AppleSignInStatus {
    /// Returns the signed-in email identifier when authenticated.
    #[must_use]
    pub fn account(&self) -> Option<&str> {
        match self {
            Self::SignedOut => None,
            Self::SignedIn { account, .. } => Some(account.as_str()),
        }
    }

    /// Returns `true` when an authenticated OS keyring session is ready.
    #[must_use]
    pub const fn is_signed_in(&self) -> bool {
        matches!(self, Self::SignedIn { .. })
    }

    /// Returns `true` when the saved keyring session includes `myacinfo` for `iris` uploads.
    #[must_use]
    pub const fn has_iris_upload_auth(&self) -> bool {
        matches!(
            self,
            Self::SignedIn {
                scope: AppleKeyringScope::DownloadAndIris,
                ..
            }
        )
    }
}

/// Action explicitly requested before opening Apple sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppleSignInIntent {
    /// Save the session without starting a transfer.
    SignInOnly,
    /// Download Xcode once authentication succeeds and space permits.
    SignInAndDownloadXcode,
}

/// Modal overlay presented on top of the Setup Assistant window.
#[derive(Debug, Default, Clone)]
pub enum SetupOverlay {
    /// No modal overlay is open.
    #[default]
    None,
    /// Native ephemeral `WebKit` Apple Developer sign-in dialog.
    AppleSignIn {
        /// Action to take after a successful sign-in.
        intent: AppleSignInIntent,
        /// Redacted non-secret error message from the last attempt, if any.
        error: Option<String>,
    },
    /// Guided `Xcode.xip` download & local file import dialog.
    XcodeImport,
}

/// Non-blocking host facts cached for Setup UI rendering and refreshed asynchronously.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupHostProbe {
    /// `true` when running on Apple macOS (`cfg`/`OS == "macos"`).
    pub is_macos: bool,
    /// Canonical host CPU architecture (`std::env::consts::ARCH`).
    pub host_arch: String,
    /// Classified Linux distribution family for validated `pkexec` hints.
    pub distro: DistroFamily,
    /// Cached result of probing `podman --version` and `docker info`.
    pub engines: EngineProbe,
    /// Non-mutating host diagnostic check results run asynchronously.
    pub local_doctor: Option<DoctorReport>,
    /// Whether both `CONFIG/env` and `CONFIG/env.fish` exist on disk.
    pub snippets_present: bool,
    /// Persisted container engine in `CONFIG/config.toml`, if any.
    pub configured_engine: Option<ContainerEngine>,
    /// Architecture selected together with the saved version.
    pub configured_arch: Option<ArchFilter>,
    /// Persisted iOS Simulator runtime preference in `CONFIG/config.toml`, if any.
    pub configured_runtime: Option<String>,
    /// Active Apple Account session state resolved from `desktop.toml` + OS keyring.
    pub apple_status: AppleSignInStatus,
    /// Auto-detected shell from `NU_VERSION` / `SHELL`.
    pub detected_shell: Option<CompletionShell>,
    /// Shells whose `xtoolbox` auto-completion scripts are currently installed.
    pub installed_completions: BTreeSet<CompletionShell>,
    /// Whether the OS keyring (`secret-tool` / `security`) is usable for Apple sessions.
    pub keyring_ready: bool,
    /// Tightest filesystem capacity readout covering `CACHE/downloads` and `DATA/apple`.
    pub disk_space: Option<DiskSpaceStats>,
    /// How many prepared simulator runtimes were made for another `xsim` version.
    pub outdated_runtimes: usize,
}

impl SetupHostProbe {
    /// Fast, subprocess-free local read of OS/arch, distro classification, config, and snippets.
    #[must_use]
    pub fn fast_local(paths: &ToolboxPaths) -> Self {
        let cfg = ToolboxConfig::load(paths).ok();
        let is_macos = std::env::consts::OS == "macos";
        Self {
            is_macos,
            host_arch: std::env::consts::ARCH.to_owned(),
            distro: if is_macos {
                DistroFamily::Unknown
            } else {
                detect_host_distro()
            },
            engines: EngineProbe::default(),
            local_doctor: None,
            snippets_present: paths.env_sh_path().is_file() && paths.env_fish_path().is_file(),
            configured_engine: cfg.as_ref().and_then(|c| c.container_engine),
            configured_arch: cfg.as_ref().and_then(|cfg| cfg.preferred_ios_runtime_arch),
            configured_runtime: cfg.and_then(|c| c.preferred_ios_runtime),
            apple_status: AppleSignInStatus::SignedOut,
            detected_shell: detect_current_shell(&ShellDetectionEnv::from_process()),
            installed_completions: BTreeSet::new(),
            keyring_ready: is_macos,
            disk_space: probe_download_disk_space(paths),
            outdated_runtimes: 0,
        }
    }

    /// Full probe including engines, local doctor checks, Apple keyring, and shell completions.
    #[must_use]
    pub fn probe_blocking(paths: &ToolboxPaths, is_sandboxed: bool) -> Self {
        let path_env = OnboardingEnvSnapshot::from_process().path;
        Self::probe_blocking_with_path(paths, path_env.as_deref(), is_sandboxed)
    }

    /// Full host probe parameterized by an explicit `PATH` variable for deterministic testing.
    #[must_use]
    pub fn probe_blocking_with_path(
        paths: &ToolboxPaths,
        path_env: Option<&OsStr>,
        is_sandboxed: bool,
    ) -> Self {
        let mut info = Self::fast_local(paths);
        if !info.is_macos {
            info.engines = probe_host_engines(path_env);
        }
        let mut doc_ctx = DoctorContext::from_process(paths.clone());
        if let Some(p) = path_env {
            doc_ctx.path_env = Some(p.to_os_string());
        }
        info.local_doctor = Some(run_doctor(&doc_ctx));
        info.keyring_ready = info.is_macos
            || OsKeyring::new(
                KeyringProbeEnv::from_process(),
                path_env.map(OsStr::to_os_string),
            )
            .availability()
            .available;
        info.apple_status = check_apple_sign_in_status(paths);
        // Without a report there is nothing to offer; the doctor checks show what is wrong with xsim.
        info.outdated_runtimes = outdated_runtimes(paths).map_or(0, |ids| ids.len());

        let user_home = (!is_sandboxed)
            .then(|| OnboardingEnvSnapshot::from_process().home)
            .flatten();
        for shell in CompletionShell::ALL {
            if is_completion_installed(shell, paths, user_home.as_deref(), is_sandboxed) {
                info.installed_completions.insert(shell);
            }
        }
        info
    }

    /// Returns whether the recommended host architecture for default runtime selection is ARM64.
    #[must_use]
    pub fn is_arm64_host(&self) -> bool {
        matches!(self.host_arch.as_str(), "aarch64" | "arm64")
    }
}

/// Disk headroom tier for Apple downloads on `Setup -> Apple Development`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppleStorageTier {
    /// Enough free space for both `Xcode.xip` (`>= 5 GiB`) and iOS runtimes (`>= 40 GiB`).
    Ready,
    /// Enough free space for `Xcode.xip` (`>= 5 GiB`) but below the combined budget.
    XcodeOnly,
    /// Below the `5 GiB` minimum required even for `Xcode.xip`.
    Low,
}

/// Returns the tighter filesystem capacity readout across `CACHE/downloads` and
/// `DATA/apple` so pre-download headroom checks cover split mounts.
#[must_use]
pub fn probe_download_disk_space(paths: &ToolboxPaths) -> Option<DiskSpaceStats> {
    let downloads = disk_space_stats_bytes(&paths.apple_downloads_dir()).ok();
    let store = disk_space_stats_bytes(&paths.apple_store_dir()).ok();
    match (downloads, store) {
        (Some(dl), Some(st)) => Some(if dl.available_bytes <= st.available_bytes {
            dl
        } else {
            st
        }),
        (Some(dl), None) => Some(dl),
        (None, Some(st)) => Some(st),
        (None, None) => None,
    }
}

/// Returns `true` when `stats` is unknown (`None`) or meets `required_bytes`.
#[must_use]
pub const fn has_enough_disk_space(stats: Option<DiskSpaceStats>, required_bytes: u64) -> bool {
    match stats {
        Some(value) => value.available_bytes >= required_bytes,
        None => true,
    }
}

/// Classifies disk headroom against the Xcode (`5 GiB`) and iOS Simulator (`40 GiB`) floors.
#[must_use]
pub const fn classify_apple_storage(stats: Option<DiskSpaceStats>) -> AppleStorageTier {
    let Some(value) = stats else {
        return AppleStorageTier::Ready;
    };
    if value.available_bytes >= COMBINED_DOWNLOAD_REQUIRED_BYTES {
        AppleStorageTier::Ready
    } else if value.available_bytes >= XCODE_DOWNLOAD_REQUIRED_BYTES {
        AppleStorageTier::XcodeOnly
    } else {
        AppleStorageTier::Low
    }
}

/// Formats `bytes` cleanly in binary `GB` (`GiB`) to one decimal place without float loss.
#[must_use]
pub fn format_gigabytes(bytes: u64) -> String {
    let tenths = u128::from(bytes).saturating_mul(10) / u128::from(GIB_BYTES);
    format!("{}.{} GB", tenths / 10, tenths % 10)
}

/// Maps free space relative to the combined Xcode and Simulator budget onto `0.0..=1.0`.
#[must_use]
pub fn apple_storage_headroom_fraction(stats: DiskSpaceStats) -> f32 {
    let scaled = u128::from(stats.available_bytes).saturating_mul(1_000)
        / u128::from(COMBINED_DOWNLOAD_REQUIRED_BYTES);
    let clamped = u16::try_from(scaled.min(1_000)).unwrap_or(1_000);
    f32::from(clamped) / 1_000.0
}

const SUBDIR_ENTRY_SCAN_MAX: usize = 16;
const DOWNLOAD_DIR_NAME_MAX: usize = 128;

/// Category of an interrupted Apple download staged in `CACHE/downloads`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResumableDownloadKind {
    /// Resumable `Xcode.xip` transfer staged from `download.developer.apple.com`.
    XcodeXip,
    /// Resumable iOS Simulator runtime `.dmg` staged from Apple's CDN.
    IosSimulatorDmg,
}

/// Active pausable Apple download slot currently running in `Setup` / `Apple Store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveAppleDownloadKind {
    /// Downloading `Xcode.xip`.
    Xcode,
    /// Downloading an iOS Simulator Runtime `.dmg`.
    IosRuntime,
}

/// A local deletion awaiting explicit confirmation in the corresponding row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingAppleDelete {
    /// A stored, unreferenced Apple Artifact.
    Artifact { sha256: String, label: String },
    /// Staged files from a paused transfer.
    PartialDownload {
        kind: ActiveAppleDownloadKind,
        label: String,
    },
}

/// Deterministic composite index key for staged resumable downloads under `CACHE/downloads`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResumableDownloadKey {
    /// Classified artifact type based on target extension.
    pub kind: ResumableDownloadKind,
    /// Inferred normalized artifact version (`"26.5"`, `"27.0"`, `"16.3"`), when present.
    pub version: Option<String>,
    /// Inferred target architecture (`"arm64"`, `"x86_64"`, `"universal"`), when present.
    pub arch: Option<String>,
    /// Bounded staging subdirectory name (`fingerprint`) under `CACHE/downloads`.
    pub fingerprint: String,
}

/// Metadata parsed safely from `<CACHE>/downloads/<fingerprint>/*.chunks.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumableAppleDownload {
    /// Bounded subdirectory name under `CACHE/downloads`.
    pub dir_name: String,
    /// Staging subdirectory fingerprint under `CACHE/downloads` (identical to `dir_name`).
    pub fingerprint: String,
    /// Inferred artifact version from staged filename or source URL.
    pub version: Option<String>,
    /// Inferred normalized architecture (`"arm64"`, `"x86_64"`, `"universal"`), if known.
    pub arch: Option<String>,
    /// Target filename without `.chunks.json` (for example `"Xcode_16.3.xip"`).
    pub filename: String,
    /// Classified artifact type based on target extension.
    pub kind: ResumableDownloadKind,
    /// Cumulative bytes committed by completed HTTP Range chunks.
    pub completed_bytes: u64,
    /// Expected total byte size from the verified server response / manifest.
    pub total_bytes: u64,
    /// Count of completed Range chunks on disk.
    pub completed_chunks: usize,
    /// Total Range chunk count in the plan.
    pub total_chunks: usize,
    /// Allocated byte size of the paired `.part` file currently on disk.
    pub part_allocated_bytes: u64,
}

impl ResumableAppleDownload {
    /// Builds the composite [`ResumableDownloadKey`] for this staged partial transfer.
    #[must_use]
    pub fn index_key(&self) -> ResumableDownloadKey {
        ResumableDownloadKey {
            kind: self.kind,
            version: self.version.clone(),
            arch: self.arch.clone(),
            fingerprint: self.fingerprint.clone(),
        }
    }
}

/// Staged resumable partial Apple downloads detected in `CACHE/downloads`, indexed by
/// `(kind, version, arch, fingerprint)`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResumableAppleDownloads {
    /// Latest partial `Xcode.xip` download on disk, if any.
    pub xcode: Option<ResumableAppleDownload>,
    /// Latest partial iOS Simulator Runtime `.dmg` download on disk (summary fallback).
    pub simulator: Option<ResumableAppleDownload>,
    /// All partial downloads indexed by `(artifact_kind, version, arch, fingerprint)`.
    pub by_key: BTreeMap<ResumableDownloadKey, ResumableAppleDownload>,
}

impl ResumableAppleDownloads {
    /// Inserts `item` into the keyed index and updates the summary slots cleanly.
    pub fn insert(&mut self, item: ResumableAppleDownload) {
        self.by_key.insert(item.index_key(), item.clone());
        let slot = match item.kind {
            ResumableDownloadKind::XcodeXip => &mut self.xcode,
            ResumableDownloadKind::IosSimulatorDmg => &mut self.simulator,
        };
        if slot
            .as_ref()
            .is_none_or(|prev| item.completed_bytes > prev.completed_bytes)
        {
            *slot = Some(item);
        }
    }

    /// Returns the matching partial `Xcode.xip` download, if present.
    #[must_use]
    pub fn xcode_partial(&self) -> Option<&ResumableAppleDownload> {
        self.xcode.as_ref().or_else(|| {
            self.by_key
                .iter()
                .filter(|(key, _)| key.kind == ResumableDownloadKind::XcodeXip)
                .map(|(_, val)| val)
                .max_by_key(|item| item.completed_bytes)
        })
    }

    /// Returns ONLY a partial iOS Simulator Runtime matching `(selected_runtime, target_arch)`
    /// across `(kind, version, arch, fingerprint)` so version/arch switches never match stale partials.
    #[must_use]
    pub fn simulator_partial(
        &self,
        selected_runtime: &str,
        target_arch: &str,
    ) -> Option<&ResumableAppleDownload> {
        self.by_key
            .iter()
            .filter(|(key, _)| {
                key.kind == ResumableDownloadKind::IosSimulatorDmg
                    && key
                        .version
                        .as_deref()
                        .is_some_and(|ver| runtime_version_matches(ver, selected_runtime))
                    && key
                        .arch
                        .as_deref()
                        .is_none_or(|arch| download_arch_matches(arch, target_arch))
            })
            .max_by_key(|(key, item)| {
                let exact_arch = u8::from(key.arch.as_deref() == Some(target_arch));
                (exact_arch, item.completed_bytes, key.fingerprint.as_str())
            })
            .map(|(_, item)| item)
    }
}

#[derive(Deserialize)]
struct ChunkStateFile {
    #[serde(default)]
    url: Option<String>,
    expected_bytes: u64,
    chunks: Vec<ChunkStateEntry>,
}

#[derive(Deserialize)]
struct ChunkStateEntry {
    start: u64,
    end_inclusive: u64,
    completed: bool,
}

/// Scans `CACHE/downloads` (bounded, ignoring symlinks) for resumable `.chunks.json`
/// state files written by the pure-Rust parallel Range downloader.
#[must_use]
pub fn scan_resumable_apple_downloads(paths: &ToolboxPaths) -> ResumableAppleDownloads {
    let mut result = ResumableAppleDownloads::default();
    let downloads_dir = paths.apple_downloads_dir();
    let Ok(entries) = fs::read_dir(&downloads_dir) else {
        return result;
    };
    for entry in entries.take(DOWNLOAD_DIR_SCAN_MAX).flatten() {
        let Ok(meta) = entry.path().symlink_metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Some(dir_name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !is_safe_download_dir_name(&dir_name) {
            continue;
        }
        for found in scan_resumable_subdir(&entry.path(), &dir_name) {
            result.insert(found);
        }
    }
    result
}

fn is_safe_download_dir_name(dir_name: &str) -> bool {
    !dir_name.is_empty()
        && dir_name.len() <= DOWNLOAD_DIR_NAME_MAX
        && dir_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn scan_resumable_subdir(subdir: &Path, dir_name: &str) -> Vec<ResumableAppleDownload> {
    let Ok(entries) = fs::read_dir(subdir) else {
        return Vec::new();
    };
    entries
        .take(SUBDIR_ENTRY_SCAN_MAX)
        .flatten()
        .filter_map(|entry| parse_resumable_chunk_file(dir_name, &entry.path()))
        .collect()
}

fn parse_resumable_chunk_file(dir_name: &str, state_path: &Path) -> Option<ResumableAppleDownload> {
    let raw_name = state_path.file_name()?.to_str()?;
    let staged_name = raw_name.strip_suffix(".chunks.json")?;
    let filename = staged_name
        .strip_suffix(".part")
        .unwrap_or(staged_name)
        .to_owned();
    let lower_name = filename.to_ascii_lowercase();
    let kind = if Path::new(&lower_name)
        .extension()
        .is_some_and(|ext| ext == "xip")
    {
        ResumableDownloadKind::XcodeXip
    } else if Path::new(&lower_name)
        .extension()
        .is_some_and(|ext| ext == "dmg" || ext == "aar")
    {
        ResumableDownloadKind::IosSimulatorDmg
    } else {
        return None;
    };

    let state_meta = state_path.symlink_metadata().ok()?;
    if state_meta.file_type().is_symlink()
        || !state_meta.is_file()
        || state_meta.len() > CHUNK_STATE_BYTES_MAX
    {
        return None;
    }
    let part_path = state_path.with_file_name(staged_name);
    let part_meta = part_path.symlink_metadata().ok()?;
    if part_meta.file_type().is_symlink() || !part_meta.is_file() {
        return None;
    }

    let bytes = read_bounded(state_path, CHUNK_STATE_BYTES_MAX).ok()?;
    let plan: ChunkStateFile = serde_json::from_slice(&bytes).ok()?;
    if plan.expected_bytes == 0 || plan.chunks.is_empty() {
        return None;
    }
    let mut completed_bytes: u64 = 0;
    let mut completed_chunks: usize = 0;
    for chunk in &plan.chunks {
        if chunk.completed
            && chunk.end_inclusive >= chunk.start
            && chunk.end_inclusive < plan.expected_bytes
        {
            let len = chunk
                .end_inclusive
                .saturating_sub(chunk.start)
                .saturating_add(1);
            completed_bytes = completed_bytes.saturating_add(len);
            completed_chunks = completed_chunks.saturating_add(1);
        }
    }
    let (version, arch) = infer_download_version_and_arch(&filename, plan.url.as_deref());
    Some(ResumableAppleDownload {
        dir_name: dir_name.to_owned(),
        fingerprint: dir_name.to_owned(),
        version,
        arch,
        filename,
        kind,
        completed_bytes: completed_bytes.min(plan.expected_bytes),
        total_bytes: plan.expected_bytes,
        completed_chunks,
        total_chunks: plan.chunks.len(),
        part_allocated_bytes: part_meta.len(),
    })
}

fn infer_download_version_and_arch(
    filename: &str,
    url: Option<&str>,
) -> (Option<String>, Option<String>) {
    let url_tail = url
        .and_then(|u| u.split('?').next())
        .and_then(|u| u.rsplit('/').next());
    let (mut version, mut arch) = extract_tokens_version_and_arch(filename);
    if let Some(tail) = url_tail {
        let (u_ver, u_arch) = extract_tokens_version_and_arch(tail);
        if version.is_none() {
            version = u_ver;
        }
        if arch.is_none() {
            arch = u_arch;
        }
    }
    (version, arch)
}

fn extract_tokens_version_and_arch(raw_name: &str) -> (Option<String>, Option<String>) {
    let stem = raw_name
        .strip_suffix(".dmg")
        .or_else(|| raw_name.strip_suffix(".aar"))
        .or_else(|| raw_name.strip_suffix(".xip"))
        .or_else(|| raw_name.strip_suffix(".AAR"))
        .or_else(|| raw_name.strip_suffix(".DMG"))
        .or_else(|| raw_name.strip_suffix(".XIP"))
        .unwrap_or(raw_name);
    let lower = stem.to_ascii_lowercase();
    let arch = if lower.contains("x86_64") || lower.contains("x86-64") || lower.contains("amd64") {
        Some(String::from("x86_64"))
    } else if lower.contains("arm64")
        || lower.contains("aarch64")
        || lower.contains("apple_silicon")
        || lower.contains("apple-silicon")
    {
        Some(String::from("arm64"))
    } else if lower.contains("universal") {
        Some(String::from("universal"))
    } else {
        None
    };

    let mut version = None;
    let tokens: Vec<&str> = stem
        .split(['_', '-', ' '])
        .filter(|t| !t.is_empty())
        .collect();
    for (idx, token) in tokens.iter().enumerate() {
        let clean = token.strip_prefix('v').unwrap_or(token);
        if is_dotted_numeric_version(clean) {
            version = Some(clean.to_owned());
            break;
        }
        let lower_tok = token.to_ascii_lowercase();
        if matches!(lower_tok.as_str(), "ios" | "xcode")
            && let Some(next) = tokens.get(idx.saturating_add(1))
            && next.bytes().all(|b| b.is_ascii_digit())
        {
            version = Some((*next).to_owned());
            break;
        }
    }
    (version, arch)
}

fn is_dotted_numeric_version(token: &str) -> bool {
    let mut parts = token.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    !first.is_empty()
        && !second.is_empty()
        && first.bytes().all(|b| b.is_ascii_digit())
        && second.bytes().all(|b| b.is_ascii_digit())
        && parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn normalize_download_arch(raw: &str) -> &str {
    match raw {
        "aarch64" => "arm64",
        other => other,
    }
}

fn download_arch_matches(partial_arch: &str, target_arch: &str) -> bool {
    let left = normalize_download_arch(partial_arch);
    let right = normalize_download_arch(target_arch);
    right == "all" || left == "universal" || left == right
}

/// Deletes a single validated staging subdirectory under `CACHE/downloads`.
///
/// # Errors
///
/// Returns [`CoreError`] if `dir_name` fails validation, points through a
/// symlink, or removal fails.
pub fn discard_resumable_apple_download(
    paths: &ToolboxPaths,
    dir_name: &str,
) -> Result<(), CoreError> {
    if !is_safe_download_dir_name(dir_name) {
        return Err(CoreError::ConfigInvalid {
            message: format!("invalid staged download identifier '{dir_name}'"),
        });
    }
    let target = paths.apple_downloads_dir().join(dir_name);
    match target.symlink_metadata() {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CoreError::ConfigInvalid {
                    message: String::from(
                        "refusing to remove non-directory or symlink staging entry",
                    ),
                });
            }
            fs::remove_dir_all(&target)
                .map_err(|err| CoreError::io("discard staged download", &target, &err))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::io("inspect staged download", &target, &err)),
    }
}

/// Returns `true` when disk space suffices to start or resume a transfer
/// (crediting bytes already preallocated in `resumable.part`).
#[must_use]
pub const fn apple_download_has_enough_space(
    disk: Option<DiskSpaceStats>,
    required_bytes: u64,
    floor_bytes: u64,
    resumable: Option<&ResumableAppleDownload>,
) -> bool {
    let needed = match resumable {
        Some(partial) if partial.total_bytes > 0 => {
            let on_disk = if partial.part_allocated_bytes < partial.total_bytes {
                partial.part_allocated_bytes
            } else {
                partial.total_bytes
            };
            partial
                .total_bytes
                .saturating_sub(on_disk)
                .saturating_add(floor_bytes)
        }
        _ => required_bytes,
    };
    has_enough_disk_space(disk, needed)
}

/// Computes `0.0..=1.0` completion progress for a staged resumable Apple download.
#[must_use]
pub fn resumable_download_fraction(item: &ResumableAppleDownload) -> f32 {
    if item.total_bytes == 0 {
        return 0.0;
    }
    let scaled =
        u128::from(item.completed_bytes).saturating_mul(1_000) / u128::from(item.total_bytes);
    let clamped = u16::try_from(scaled.min(1_000)).unwrap_or(1_000);
    f32::from(clamped) / 1_000.0
}

/// Formats human-readable progress text for a running or paused resumable transfer.
#[must_use]
pub fn format_resumable_progress(item: &ResumableAppleDownload, active: bool) -> String {
    let pct = if item.total_bytes == 0 {
        0
    } else {
        (u128::from(item.completed_bytes).saturating_mul(100) / u128::from(item.total_bytes))
            .min(100)
    };
    let done = format_gigabytes(item.completed_bytes);
    let total = format_gigabytes(item.total_bytes);
    if active {
        format!(
            "{pct}% · {done} / {total} · {}/{} chunks · 8 streams",
            item.completed_chunks, item.total_chunks
        )
    } else {
        format!(
            "Paused at {pct}% · {done} / {total} saved ({}/{} chunks)",
            item.completed_chunks, item.total_chunks
        )
    }
}

fn check_apple_sign_in_status(paths: &ToolboxPaths) -> AppleSignInStatus {
    let Ok(prefs) = DesktopPrefs::load(paths) else {
        return AppleSignInStatus::SignedOut;
    };
    let Some(account) = prefs.apple_account else {
        return AppleSignInStatus::SignedOut;
    };
    let keyring = OsKeyring::from_process();
    if keyring.availability().available
        && let Ok(Some(session)) = keyring.load_session(&account)
    {
        let scope = if session.has_iris_auth() {
            AppleKeyringScope::DownloadAndIris
        } else {
            AppleKeyringScope::DownloadOnly
        };
        return AppleSignInStatus::SignedIn { account, scope };
    }
    AppleSignInStatus::SignedOut
}

/// One exact version with its supported CLI filters, in Apple catalog order.
#[derive(Debug, Clone)]
pub struct RuntimeOption {
    /// Numeric version advertised by Apple.
    pub version: String,
    /// Supported architectures. Legacy records may lack architecture metadata.
    pub arches: Vec<ArchFilter>,
}

impl RuntimeOption {
    /// Host recommendation for a specific architecture.
    #[must_use]
    pub fn recommended(&self, host: &str, arch: ArchFilter) -> bool {
        if matches!(host, "arm64" | "aarch64") {
            self.version.starts_with("27.") && arch == ArchFilter::Arm64
        } else {
            self.version == RECOMMENDED_IOS_RUNTIME_X86_64 && arch == ArchFilter::X86_64
        }
    }
}

/// Loads only public iOS metadata. Never retain transport URLs in desktop state.
///
/// # Errors
///
/// Returns a catalog transport or parsing failure.
pub fn fetch_runtime_options() -> Result<Vec<RuntimeOption>, CoreError> {
    let entries = fetch_simulator_catalog(DEFAULT_SIMULATOR_INDEX_URL, false)?;
    let mut choices = Vec::new();
    for entry in entries {
        add_catalog_runtime(
            &mut choices,
            &entry.platform,
            &entry.version,
            &entry.architectures,
        );
    }
    Ok(choices)
}

fn add_catalog_runtime(
    choices: &mut Vec<RuntimeOption>,
    platform: &str,
    version: &str,
    arches: &[String],
) {
    // The index is already sorted newest first. Collapse build variants per version.
    if platform != "iOS"
        || xtoolbox_core::validate_version_str(version).is_err()
        || !version.split('.').all(|part| part.parse::<u16>().is_ok())
    {
        return;
    }
    let filters = [
        ArchFilter::X86_64,
        ArchFilter::Arm64,
        ArchFilter::Universal,
        ArchFilter::All,
    ];
    let mut supported = filters
        .into_iter()
        .filter(|filter| {
            if arches.is_empty() {
                *filter == ArchFilter::All
            } else {
                *filter != ArchFilter::All && matches_architectures(arches, *filter)
            }
        })
        .peekable();
    if supported.peek().is_none() {
        return;
    }
    if choices.last().is_none_or(|row| row.version != version) {
        choices.push(RuntimeOption {
            version: version.to_owned(),
            arches: Vec::new(),
        });
    }
    if let Some(row) = choices.last_mut() {
        for filter in supported {
            if !row.arches.contains(&filter) {
                row.arches.push(filter);
            }
        }
    }
}

/// The picker only accepts a selection once catalog loading has finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimePicker {
    /// Hidden, optionally retaining previous entries.
    Closed,
    /// One background request in flight.
    Loading,
    /// Showing version and architecture choices.
    Open,
}

/// Complete mutable Setup Stepper & Components-banner state owned by `AppShellWindow`.
#[derive(Debug, Clone)]
pub struct SetupUiState {
    /// Active Linux container engine selection shown in Step 3.
    pub selected_engine: ContainerEngine,
    /// Cached Apple catalog for the current window.
    pub runtime_options: Vec<RuntimeOption>,
    /// Whether to show the version and architecture picker.
    pub runtime_picker: RuntimePicker,
    /// Selected exact iOS Simulator runtime version.
    pub selected_ios_runtime: String,
    /// Selected shell target inside Step 3 Auto-Completions selector.
    pub selected_completion_shell: CompletionShell,
    /// Whether the terminal `PATH` setup switch in Step 3 is enabled.
    pub snippets_enabled: bool,
    /// Commands whose expandable `$ xtoolbox ...` drawer is currently toggled open.
    pub open_commands: BTreeSet<&'static str>,
    /// Non-blocking cached host/config/snippet/doctor/keyring probe.
    pub host_probe: SetupHostProbe,
    /// Current background action state.
    pub task_status: TaskStatus,
    /// Active sequential core components installation queue.
    pub install_queue: CoreInstallQueueState,
    /// Active modal overlay (`None`, `AppleSignIn`, or `XcodeImport`).
    pub overlay: SetupOverlay,
    /// User-dismissed flag for the `Components` `"Resume Setup"` banner in Workspace mode.
    pub banner_dismissed: bool,
    /// The one destructive action currently awaiting confirmation.
    pub pending_confirm_delete: Option<PendingAppleDelete>,
    /// Changes when a sign-in starts or the dialog closes.
    pub auth_generation: u64,
    /// True while an Apple Account request is in flight.
    pub auth_busy: bool,
    /// Cooperative cancel flag signalled when the active sign-in dialog is dismissed.
    pub active_auth_cancel: Option<Arc<AtomicBool>>,
    /// Latest staged `.chunks.json` downloads discovered in `CACHE/downloads`.
    pub resumable_downloads: ResumableAppleDownloads,
    /// Which Apple download slot is actively streaming right now, if any.
    pub active_apple_download: Option<ActiveAppleDownloadKind>,
    /// Cooperative cancel/pause flag signalled when clicking `Pause`.
    pub active_download_cancel: Option<Arc<AtomicBool>>,
    /// Only the latest DMG byte counts are retained between display refreshes.
    pub extraction: Arc<Mutex<Option<(u64, u64)>>>,
}

impl SetupUiState {
    /// Initializes Setup UI state from fast local config and host architecture defaults.
    #[must_use]
    pub fn from_paths(paths: &ToolboxPaths) -> Self {
        let host_probe = SetupHostProbe::fast_local(paths);
        let resumable_downloads = scan_resumable_apple_downloads(paths);
        let selected_engine = host_probe
            .configured_engine
            .unwrap_or(ContainerEngine::Podman);
        let default_runtime = recommended_ios_runtime_for_arch(&host_probe.host_arch).version;
        let selected_ios_runtime = host_probe
            .configured_runtime
            .clone()
            .unwrap_or(default_runtime);
        let selected_completion_shell = host_probe.detected_shell.unwrap_or(CompletionShell::Bash);
        let snippets_enabled = true;

        Self {
            selected_engine,
            runtime_options: Vec::new(),
            runtime_picker: RuntimePicker::Closed,
            selected_ios_runtime,
            selected_completion_shell,
            snippets_enabled,
            open_commands: BTreeSet::new(),
            host_probe,
            task_status: TaskStatus::Idle,
            install_queue: CoreInstallQueueState::default(),
            overlay: SetupOverlay::None,
            banner_dismissed: false,
            pending_confirm_delete: None,
            auth_generation: 0,
            auth_busy: false,
            active_auth_cancel: None,
            resumable_downloads,
            active_apple_download: None,
            active_download_cancel: None,
            extraction: Arc::default(),
        }
    }

    /// Explicit catalog choice or the host default for older configs.
    #[must_use]
    pub fn runtime_arch(&self) -> &'static str {
        self.host_probe.configured_arch.map_or_else(
            || ios_download_arch_arg(&self.selected_ios_runtime, &self.host_probe.host_arch),
            ArchFilter::as_str,
        )
    }

    /// Signals cancellation on any in-flight Apple `WebView` authentication child process.
    pub fn cancel_active_auth(&mut self) {
        if let Some(flag) = self.active_auth_cancel.take() {
            flag.store(true, Ordering::Release);
        }
    }

    /// Closing a dialog invalidates the helper even if another dialog opens immediately.
    pub fn close_overlay(&mut self) {
        self.cancel_active_auth();
        self.auth_generation = self.auth_generation.wrapping_add(1);
        self.auth_busy = false;
        self.pending_confirm_delete = None;
        self.overlay = SetupOverlay::None;
    }

    /// Starts one helper request for the currently displayed intent.
    pub fn begin_apple_sign_in(&mut self) -> bool {
        if self.auth_busy || !matches!(self.overlay, SetupOverlay::AppleSignIn { .. }) {
            return false;
        }
        self.cancel_active_auth();
        if let SetupOverlay::AppleSignIn { error, .. } = &mut self.overlay {
            *error = None;
        }
        self.auth_generation = self.auth_generation.wrapping_add(1);
        self.auth_busy = true;
        self.active_auth_cancel = Some(Arc::new(AtomicBool::new(false)));
        true
    }

    /// Only the current request may release the busy state or act on its result.
    pub fn finish_apple_sign_in(&mut self, request_gen: u64) -> Option<AppleSignInIntent> {
        if request_gen != self.auth_generation || !self.auth_busy {
            return None;
        }
        let SetupOverlay::AppleSignIn { intent, .. } = self.overlay else {
            return None;
        };
        self.auth_busy = false;
        self.active_auth_cancel = None;
        Some(intent)
    }

    /// Recheck the filesystems after a potentially long sign-in or idle period.
    pub fn refresh_download_space(&mut self, paths: &ToolboxPaths) {
        if let Some(stats) = probe_download_disk_space(paths) {
            self.host_probe.disk_space = Some(stats);
        }
    }

    /// Returns the staged simulator partial matching the currently selected runtime version
    /// and target architecture, if any.
    #[must_use]
    pub fn selected_simulator_partial(&self) -> Option<&ResumableAppleDownload> {
        self.resumable_downloads
            .simulator_partial(&self.selected_ios_runtime, self.runtime_arch())
    }

    /// Apply the same per-transfer budget to row actions and automatic downloads.
    #[must_use]
    pub fn download_has_space(&self, kind: ActiveAppleDownloadKind) -> bool {
        let (required, floor, partial) = match kind {
            ActiveAppleDownloadKind::Xcode => (
                XCODE_DOWNLOAD_REQUIRED_BYTES,
                DEFAULT_DISK_SPACE_FLOOR_BYTES,
                self.resumable_downloads.xcode_partial(),
            ),
            ActiveAppleDownloadKind::IosRuntime => {
                let partial = self.selected_simulator_partial();
                let unpacked = partial
                    .filter(|item| {
                        Path::new(&item.filename)
                            .extension()
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("aar"))
                    })
                    .map_or(0, |item| item.total_bytes);
                (
                    IOS_RUNTIME_DOWNLOAD_REQUIRED_BYTES,
                    MOBILE_ASSET_DISK_FLOOR_BYTES.saturating_add(unpacked),
                    partial,
                )
            }
        };
        apple_download_has_enough_space(self.host_probe.disk_space, required, floor, partial)
    }

    /// A standalone Apple Account login must never start a download.
    #[must_use]
    pub fn should_download_xcode(&self, intent: AppleSignInIntent) -> bool {
        matches!(intent, AppleSignInIntent::SignInAndDownloadXcode)
            && self.download_has_space(ActiveAppleDownloadKind::Xcode)
    }

    /// Toggles visibility of an inline `$ command` drawer identified by `key`.
    pub fn toggle_command_drawer(&mut self, key: &'static str) {
        if !self.open_commands.remove(key) {
            self.open_commands.insert(key);
        }
    }

    /// Returns whether the inline `$ command` drawer for `key` is expanded.
    #[must_use]
    pub fn is_command_open(&self, key: &'static str) -> bool {
        self.open_commands.contains(key)
    }

    /// Applies a completed asynchronous host probe, syncing runtime/engine/shell defaults.
    pub fn apply_host_probe(&mut self, probe: SetupHostProbe) {
        self.pending_confirm_delete = None;
        if let Some(engine) = probe.configured_engine {
            self.selected_engine = engine;
        }
        if self.active_apple_download != Some(ActiveAppleDownloadKind::IosRuntime)
            && let Some(runtime) = &probe.configured_runtime
        {
            self.selected_ios_runtime.clone_from(runtime);
        }
        if self.host_probe.detected_shell.is_none()
            && let Some(shell) = probe.detected_shell
        {
            self.selected_completion_shell = shell;
        }
        if probe.snippets_present {
            self.snippets_enabled = true;
        }
        self.host_probe = probe;
    }
}

impl Drop for SetupUiState {
    fn drop(&mut self) {
        self.cancel_active_auth();
    }
}

/// Formats the Apple Account status headline without exposing the internal default label.
#[must_use]
pub fn format_signed_in_label(account: &str) -> String {
    if account == DEFAULT_APPLE_ACCOUNT_LABEL {
        String::from("Signed in")
    } else {
        format!("Signed in as {account}")
    }
}

/// Resolves the initial window mode on startup from CLI entry flags, `DesktopPrefs`, and `setup.json`.
#[must_use]
pub fn resolve_initial_root_mode(
    entry_mode: EntryMode,
    prefs: &DesktopPrefs,
    setup_state: &SetupState,
    snapshot: Option<&DaemonShellSnapshot>,
    probe: &SetupHostProbe,
) -> RootMode {
    match entry_mode {
        EntryMode::ForceSetup => RootMode::Setup {
            pane: SetupPane::Greeting,
            reentry: false,
        },
        EntryMode::FromInstaller => RootMode::Setup {
            pane: resume_pane_for_state(setup_state, snapshot, probe),
            reentry: false,
        },
        EntryMode::Auto => {
            let verify_completed = setup_state
                .steps
                .get(&SetupStep::Verify)
                .is_some_and(|rec| rec.status == StepStatus::Completed);
            if prefs.setup_dismissed || verify_completed || is_build_tools_ready(snapshot, probe) {
                return RootMode::Workspace;
            }
            let pane = if setup_state.steps.is_empty() && !setup_state.from_installer {
                SetupPane::Greeting
            } else {
                resume_pane_for_state(setup_state, snapshot, probe)
            };
            RootMode::Setup {
                pane,
                reentry: false,
            }
        }
    }
}

/// Reconciles an automatic or `--from-installer` Setup pane once the first
/// live daemon snapshot arrives, without overriding explicit user navigation
/// or re-entry / workspace modes.
#[must_use]
pub fn reconcile_startup_root_mode(
    current_mode: RootMode,
    entry_mode: EntryMode,
    prefs: &DesktopPrefs,
    setup_state: &SetupState,
    snapshot: &DaemonShellSnapshot,
    probe: &SetupHostProbe,
) -> RootMode {
    if !matches!(current_mode, RootMode::Setup { reentry: false, .. }) {
        return current_mode;
    }
    resolve_initial_root_mode(entry_mode, prefs, setup_state, Some(snapshot), probe)
}

/// Returns the earliest incomplete step pane (`CoreComponents..=Ready`) for resume / `--from-installer`.
#[must_use]
pub fn resume_pane_for_state(
    setup_state: &SetupState,
    snapshot: Option<&DaemonShellSnapshot>,
    probe: &SetupHostProbe,
) -> SetupPane {
    let step_done = |step: SetupStep| {
        setup_state
            .steps
            .get(&step)
            .is_some_and(|rec| rec.status == StepStatus::Completed)
    };
    let core_ready = if snapshot.is_some() {
        is_build_tools_ready(snapshot, probe)
    } else {
        step_done(SetupStep::Doctor) && step_done(SetupStep::Components)
    };
    if !core_ready {
        return SetupPane::CoreComponents;
    }

    let engine_ready = probe.is_macos
        || probe.configured_engine.is_some()
        || step_done(SetupStep::ContainerEngine);
    let shell_ready = probe.snippets_present || step_done(SetupStep::Shell);
    if !engine_ready || !shell_ready {
        return SetupPane::Environment;
    }

    let apple_ready = if snapshot.is_some() {
        xcode_readiness_state(snapshot, probe.is_macos) == XcodeReadiness::Configured
    } else {
        step_done(SetupStep::Apple)
    };
    if !apple_ready {
        return SetupPane::Apple;
    }

    SetupPane::Ready
}

/// Returns whether a managed component (`xtool`, `swift`, etc.) has an active version.
#[must_use]
pub fn component_active_version<'a>(
    snapshot: Option<&'a DaemonShellSnapshot>,
    component_id: &str,
) -> Option<&'a str> {
    snapshot?
        .components
        .components
        .iter()
        .find(|entry| entry.component == component_id)
        .and_then(|entry| entry.active.as_deref())
}

/// Returns `true` if `component_id` reports an active installed version.
#[must_use]
pub fn is_component_installed(snapshot: Option<&DaemonShellSnapshot>, component_id: &str) -> bool {
    component_active_version(snapshot, component_id).is_some()
}

/// Returns the most recent host diagnostics, preferring the live daemon snapshot and
/// falling back to the local non-mutating probe.
#[must_use]
pub fn effective_doctor<'a>(
    snapshot: Option<&'a DaemonShellSnapshot>,
    probe: &'a SetupHostProbe,
) -> Option<&'a DoctorReport> {
    snapshot
        .map(|snap| &snap.doctor)
        .or(probe.local_doctor.as_ref())
}

/// Returns `true` if any diagnostic check reported [`CheckStatus::Fail`].
#[must_use]
pub fn has_doctor_failure(snapshot: Option<&DaemonShellSnapshot>, probe: &SetupHostProbe) -> bool {
    effective_doctor(snapshot, probe).is_some_and(|report| !report.ok)
}

/// Returns `true` if `usbmuxd` is ready (always `true` on macOS, or installed for on-demand USB activation on Linux).
#[must_use]
pub fn is_usbmuxd_ready(snapshot: Option<&DaemonShellSnapshot>, probe: &SetupHostProbe) -> bool {
    if probe.is_macos {
        return true;
    }
    effective_doctor(snapshot, probe).is_some_and(|report| {
        report.checks.iter().any(|check| {
            check.id == "usbmuxd"
                && (check.status == CheckStatus::Ok
                    || (check.status == CheckStatus::Warn
                        && check.summary.starts_with("usbmuxd installed at ")
                        && check.summary.ends_with(" (socket inactive)")))
        })
    })
}

/// Installation readiness of Apple's Xcode toolchain or locally saved archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XcodeReadiness {
    /// Neither an active macOS Xcode installation nor a saved `Xcode.xip` exists.
    NotInstalled,
    /// An `Xcode.xip` archive is saved locally, without an active SDK extraction reference.
    Downloaded,
    /// Active Xcode on macOS or an `Xcode.xip` linked to an extracted SDK (`xtool-sdk*`).
    Configured,
}

/// Returns `true` when an `Xcode.xip` artifact is present in `DATA/apple` or active on macOS.
#[must_use]
pub fn is_xcode_ready(snapshot: Option<&DaemonShellSnapshot>, is_macos: bool) -> bool {
    xcode_readiness_state(snapshot, is_macos) != XcodeReadiness::NotInstalled
}

/// Distinguishes `NotInstalled`, `Downloaded`, and `Configured` Xcode readiness.
#[must_use]
pub fn xcode_readiness_state(
    snapshot: Option<&DaemonShellSnapshot>,
    is_macos: bool,
) -> XcodeReadiness {
    let Some(snap) = snapshot else {
        return XcodeReadiness::NotInstalled;
    };
    if is_macos
        && snap
            .doctor
            .checks
            .iter()
            .any(|check| check.id == "xcode_installation" && check.status == CheckStatus::Ok)
    {
        return XcodeReadiness::Configured;
    }
    let mut has_archive = false;
    for artifact in &snap.apple_artifacts {
        if artifact.kind == AppleArtifactKind::XcodeXip {
            has_archive = true;
            if artifact
                .references
                .iter()
                .any(|tag| tag == "xtool-sdk" || tag.starts_with("xtool-sdk-"))
            {
                return XcodeReadiness::Configured;
            }
        }
    }
    if has_archive {
        XcodeReadiness::Downloaded
    } else {
        XcodeReadiness::NotInstalled
    }
}

/// Returns `true` when Setup needs Linux system packages (`usbmuxd` or OS keyring) via `pkexec`.
#[must_use]
pub fn core_setup_needs_privileged_packages(
    snapshot: Option<&DaemonShellSnapshot>,
    probe: &SetupHostProbe,
) -> bool {
    missing_core_install_items(snapshot, probe)
        .iter()
        .any(|item| matches!(item, CoreInstallItem::Usbmuxd | CoreInstallItem::Keyring))
}

/// Readiness state of an iOS Simulator runtime for the active host platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimulatorRuntimeReadiness {
    /// Runtime is installed/available natively (`CoreSimulator` on macOS) or prepared on Linux.
    Installed,
    /// A matching `.dmg` archive is saved in `DATA/apple`, not yet installed/prepared.
    SavedArchive,
    /// Neither installed/prepared nor saved locally.
    NotInstalled,
}

fn runtime_version_matches(candidate: &str, runtime_version: &str) -> bool {
    if candidate == runtime_version {
        return true;
    }
    if let Some(family_prefix) = runtime_version.strip_suffix(".x") {
        candidate == family_prefix
            || candidate
                .strip_prefix(family_prefix)
                .is_some_and(|rest| rest.starts_with('.'))
    } else {
        false
    }
}

/// Computes platform-aware readiness of an iOS Simulator runtime matching `runtime_version`.
#[must_use]
pub fn simulator_runtime_readiness(
    snapshot: Option<&DaemonShellSnapshot>,
    runtime_version: &str,
    is_macos: bool,
) -> SimulatorRuntimeReadiness {
    runtime_readiness_for_arch(snapshot, runtime_version, is_macos, "all")
}

/// Match explicit download architectures when a saved archive advertises one.
#[must_use]
pub fn runtime_readiness_for_arch(
    snapshot: Option<&DaemonShellSnapshot>,
    runtime_version: &str,
    is_macos: bool,
    arch: &str,
) -> SimulatorRuntimeReadiness {
    let Some(snap) = snapshot else {
        return SimulatorRuntimeReadiness::NotInstalled;
    };
    let installed = if is_macos {
        snap.native_sim_runtimes.iter().any(|rt| {
            rt.available
                && crate::daemon::is_ios_runtime(rt)
                && runtime_version_matches(&rt.version, runtime_version)
        })
    } else {
        snap.prepared_runtimes
            .iter()
            .any(|rt| runtime_version_matches(&rt.version, runtime_version))
    };
    if installed {
        return SimulatorRuntimeReadiness::Installed;
    }
    let has_dmg = snap.apple_artifacts.iter().any(|artifact| {
        artifact.kind == AppleArtifactKind::SimulatorRuntimeDmg
            && artifact
                .version
                .as_deref()
                .is_some_and(|ver| runtime_version_matches(ver, runtime_version))
            && extract_tokens_version_and_arch(&artifact.original_filename)
                .1
                .as_deref()
                .is_none_or(|saved| download_arch_matches(saved, arch))
    });
    if has_dmg {
        SimulatorRuntimeReadiness::SavedArchive
    } else {
        SimulatorRuntimeReadiness::NotInstalled
    }
}

/// Returns `true` when an iOS Simulator runtime matching `runtime_version` (e.g. `"26.5"` or `"27.0"`)
/// is ready on this host (native `CoreSimulator` runtime on macOS; prepared runtime or saved `.dmg` on Linux).
#[must_use]
pub fn is_simulator_runtime_ready(
    snapshot: Option<&DaemonShellSnapshot>,
    runtime_version: &str,
    is_macos: bool,
) -> bool {
    let readiness = simulator_runtime_readiness(snapshot, runtime_version, is_macos);
    if is_macos {
        readiness == SimulatorRuntimeReadiness::Installed
    } else {
        readiness != SimulatorRuntimeReadiness::NotInstalled
    }
}

/// Computes the ordered list of missing core items: Linux host packages (`usbmuxd`,
/// `OS Keyring`) first, followed by managed toolchains (`xtool` -> `Swift` -> `xdev` -> `xsim`).
#[must_use]
pub fn missing_core_install_items(
    snapshot: Option<&DaemonShellSnapshot>,
    probe: &SetupHostProbe,
) -> Vec<CoreInstallItem> {
    let mut items = Vec::new();
    if !probe.is_macos
        && !is_usbmuxd_ready(snapshot, probe)
        && !pkexec_usbmuxd_argv(probe.distro).is_empty()
    {
        items.push(CoreInstallItem::Usbmuxd);
    }
    if !probe.is_macos && !probe.keyring_ready && !pkexec_keyring_argv(probe.distro).is_empty() {
        items.push(CoreInstallItem::Keyring);
    }
    if !is_component_installed(snapshot, "xtool") {
        items.push(CoreInstallItem::Xtool);
    }
    if !is_component_installed(snapshot, "swift") {
        items.push(CoreInstallItem::Swift);
    }
    if !is_component_installed(snapshot, "xdev") {
        items.push(CoreInstallItem::Xdev);
    }
    if !probe.is_macos && !is_component_installed(snapshot, "xsim") {
        items.push(CoreInstallItem::Xsim);
    }
    items
}

/// Returns `true` when Step 2 (`CoreComponents`) allows advancing without blocking required items.
#[must_use]
pub fn can_continue_core_components(
    snapshot: Option<&DaemonShellSnapshot>,
    probe: &SetupHostProbe,
) -> bool {
    !has_doctor_failure(snapshot, probe)
}

/// Validates an optional Apple Account label entered before launching `WebView` sign-in,
/// falling back to [`DEFAULT_APPLE_ACCOUNT_LABEL`] when left blank.
///
/// # Errors
///
/// Returns an error if the non-empty label exceeds 256 bytes or contains whitespace,
/// double quotes, or backslashes.
pub fn resolve_apple_account_label(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::from(DEFAULT_APPLE_ACCOUNT_LABEL));
    }
    if trimmed.len() > 256 || trimmed.contains(['"', '\\']) || trimmed.contains(char::is_whitespace)
    {
        return Err(String::from(
            "Enter a single-token Apple Account label without spaces.",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Saves the non-secret Apple Account label in `<CONFIG>/desktop.toml` once the
/// isolated `WebView` helper has persisted cookies in the OS keyring.
///
/// # Errors
///
/// Returns a non-secret error message if updating `<CONFIG>/desktop.toml` fails.
pub fn persist_webview_apple_account(
    paths: &ToolboxPaths,
    account: &str,
) -> Result<String, String> {
    set_apple_account(paths, Some(account.to_owned())).map_err(|err| err.to_string())?;
    Ok(account.to_owned())
}

/// Signs out by clearing the Apple Account session from OS keyring and `desktop.toml`.
///
/// # Errors
///
/// Returns a non-secret error message if clearing the session or updating `<CONFIG>/desktop.toml` fails.
pub fn execute_apple_sign_out(paths: &ToolboxPaths, account: &str) -> Result<(), String> {
    sign_out_with_keyring(paths, account, &OsKeyring::from_process())
}

fn sign_out_with_keyring(
    paths: &ToolboxPaths,
    account: &str,
    keyring: &OsKeyring,
) -> Result<(), String> {
    keyring
        .clear_session(account)
        .map_err(|err| err.to_string())?;
    set_apple_account(paths, None).map_err(|err| err.to_string())?;
    Ok(())
}

/// Installs shell auto-completions for `shell` cleanly respecting `--sandbox` isolation.
///
/// # Errors
///
/// Propagates [`CoreError::Io`] on directory or atomic write errors.
pub fn install_setup_completion(
    shell: CompletionShell,
    paths: &ToolboxPaths,
    is_sandboxed: bool,
) -> Result<CompletionInstallOutcome, CoreError> {
    let user_home = (!is_sandboxed)
        .then(|| OnboardingEnvSnapshot::from_process().home)
        .flatten();
    install_completion(shell, paths, user_home.as_deref(), is_sandboxed)
}

/// Installs shell auto-completions for all supported shells (`Bash`, `Zsh`, `Fish`, `Nushell`)
/// in one pass, respecting `--sandbox` isolation.
///
/// # Errors
///
/// Propagates [`CoreError::Io`] on directory or atomic write errors.
pub fn install_all_setup_completions(
    paths: &ToolboxPaths,
    is_sandboxed: bool,
) -> Result<Vec<CompletionInstallOutcome>, CoreError> {
    let user_home = (!is_sandboxed)
        .then(|| OnboardingEnvSnapshot::from_process().home)
        .flatten();
    install_all_completions(paths, user_home.as_deref(), is_sandboxed)
}

/// Returns `true` when completion scripts for all supported shells are present.
#[must_use]
pub fn all_completions_installed(probe: &SetupHostProbe) -> bool {
    CompletionShell::ALL
        .iter()
        .all(|shell| probe.installed_completions.contains(shell))
}

/// Returns the user-copyable CLI command to install completions for `shell`.
#[must_use]
pub fn completion_cli_command(shell: CompletionShell, is_sandboxed: bool) -> String {
    if is_sandboxed {
        format!(
            "xtoolbox completions install --shell {} --config-only",
            shell.as_str()
        )
    } else {
        format!("xtoolbox completions install --shell {}", shell.as_str())
    }
}

/// Returns `true` when iOS Build Tools (`xtool`, `Swift`, and supported-distro Linux
/// host packages) are installed and host diagnostics report no blocking failures.
#[must_use]
pub fn is_build_tools_ready(
    snapshot: Option<&DaemonShellSnapshot>,
    probe: &SetupHostProbe,
) -> bool {
    snapshot.is_some()
        && is_component_installed(snapshot, "xtool")
        && is_component_installed(snapshot, "swift")
        && !core_setup_needs_privileged_packages(snapshot, probe)
        && !has_doctor_failure(snapshot, probe)
}

/// Returns `true` when the dismissible `"Resume Setup"` banner should be shown outside Overview.
#[must_use]
pub fn should_show_resume_setup_banner(
    snapshot: Option<&DaemonShellSnapshot>,
    probe: &SetupHostProbe,
    banner_dismissed: bool,
) -> bool {
    if banner_dismissed || snapshot.is_none() {
        return false;
    }
    !is_build_tools_ready(snapshot, probe)
}

/// Returns the non-interactive `pkexec` argument vector for installing only `usbmuxd` on `distro`.
#[must_use]
pub fn pkexec_usbmuxd_argv(distro: DistroFamily) -> Vec<String> {
    pkexec_from_sudo(&usbmuxd_install_argv_for_distro(distro))
}

/// Returns the non-interactive `pkexec` argument vector for installing `secret-tool` (`libsecret`)
/// on `distro`.
#[must_use]
pub fn pkexec_keyring_argv(distro: DistroFamily) -> Vec<String> {
    pkexec_from_sudo(&secret_tool_install_argv_for_distro(distro))
}

fn pkexec_from_sudo(sudo_argv: &[String]) -> Vec<String> {
    if sudo_argv.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(sudo_argv.len());
    out.push(String::from("pkexec"));
    if let Some(rest) = sudo_argv.get(1..) {
        out.extend(rest.iter().cloned());
    }
    out
}

/// Validates an elevated GUI `pkexec` command vector (allowlisted distro package manager, zero shell metas).
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if the vector is empty, does not invoke `pkexec`
/// followed by an allowlisted package manager binary, or contains whitespace/shell metacharacters.
pub fn validate_pkexec_argv(argv: &[String]) -> Result<(), CoreError> {
    if argv.len() < 3 {
        return Err(CoreError::ConfigInvalid {
            message: String::from("elevated install command vector is incomplete"),
        });
    }
    if argv.first().map(String::as_str) != Some("pkexec") {
        return Err(CoreError::ConfigInvalid {
            message: String::from("elevated GUI install must invoke 'pkexec' directly"),
        });
    }
    let pkg_mgr = argv.get(1).map(String::as_str);
    if !matches!(pkg_mgr, Some("apt-get" | "dnf" | "pacman" | "zypper")) {
        return Err(CoreError::ConfigInvalid {
            message: String::from("unsupported package manager for elevated GUI install"),
        });
    }
    for arg in argv {
        if arg.is_empty()
            || arg.chars().any(|ch| {
                ch.is_control()
                    || ch.is_whitespace()
                    || matches!(ch, ';' | '|' | '&' | '$' | '`' | '<' | '>' | '\'' | '"')
            })
        {
            return Err(CoreError::ConfigInvalid {
                message: String::from("invalid character in elevated install argument"),
            });
        }
    }
    Ok(())
}

/// Constructs a validated `std::process::Command` for `pkexec`, stripping sensitive ASC variables.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if [`validate_pkexec_argv`] rejects `argv`.
pub fn build_validated_pkexec_command(argv: &[String]) -> Result<Command, CoreError> {
    validate_pkexec_argv(argv)?;
    let binary = argv.first().map_or("pkexec", String::as_str);
    let rest = argv.get(1..).unwrap_or(&[]);
    let mut cmd = Command::new(binary);
    cmd.args(rest);
    for secret_var in [
        "ASC_KEY_ID",
        "ASC_ISSUER_ID",
        "ASC_PRIVATE_KEY_PATH",
        "ASC_MYACINFO",
        "ASC_ITCTX",
    ] {
        cmd.env_remove(secret_var);
    }
    Ok(cmd)
}

/// Polls active `.part` byte progress for `component` against cached verified `manifest.json`.
#[must_use]
pub fn poll_component_download_progress(
    paths: &ToolboxPaths,
    component: ComponentId,
) -> DownloadProgress {
    let manifest = load_cached_manifest(paths, PRODUCTION_MINISIGN_PUBKEY, false)
        .ok()
        .flatten();
    if let Some((version, expected_bytes)) = manifest.and_then(|m| {
        m.resolve_asset(component, &host_asset_key(), false)
            .ok()
            .map(|(v, asset)| (v.to_owned(), asset.bytes))
    }) {
        let part_path = paths
            .downloads_dir()
            .join(format!("{}-{version}.part", component.as_str()));
        let downloaded = fs::metadata(&part_path).map_or(0, |meta| meta.len());
        return format_download_progress(component, downloaded, Some(expected_bytes));
    }

    let fallback_bytes = latest_matching_part_bytes(&paths.downloads_dir(), component);
    format_download_progress(component, fallback_bytes, None)
}

fn format_download_progress(
    component: ComponentId,
    downloaded_bytes: u64,
    total_bytes: Option<u64>,
) -> DownloadProgress {
    let name = match component {
        ComponentId::Swift => "Swift",
        _ => component.as_str(),
    };
    if let Some(total) = total_bytes
        && total > 0
    {
        #[expect(
            clippy::cast_precision_loss,
            reason = "UI progress bar ratio tolerates f64 precision on byte sizes"
        )]
        let ratio = (downloaded_bytes as f64 / total as f64).clamp(0.0, 1.0);
        let pct = downloaded_bytes.saturating_mul(100) / total;
        let pct = pct.min(100);
        let label = format!(
            "{name} · {pct}% · {} / {}",
            format_megabytes(downloaded_bytes),
            format_megabytes(total)
        );
        #[expect(
            clippy::cast_possible_truncation,
            reason = "ratio is clamped to 0.0..=1.0 before narrowing to f32"
        )]
        return DownloadProgress {
            downloaded_bytes,
            total_bytes: Some(total),
            fraction: Some(ratio as f32),
            label,
        };
    }

    let label = if downloaded_bytes > 0 {
        format!("{name} · {}", format_megabytes(downloaded_bytes))
    } else {
        format!("Installing {name}…")
    };
    DownloadProgress {
        downloaded_bytes,
        total_bytes,
        fraction: None,
        label,
    }
}

fn latest_matching_part_bytes(downloads_dir: &Path, component: ComponentId) -> u64 {
    let prefix = format!("{}-", component.as_str());
    let Ok(entries) = fs::read_dir(downloads_dir) else {
        return 0;
    };
    entries
        .take(DOWNLOAD_DIR_SCAN_MAX)
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name();
            let text = name.to_str()?;
            let is_part = Path::new(text)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("part"));
            if text.starts_with(&prefix) && is_part {
                entry.metadata().ok().map(|meta| meta.len())
            } else {
                None
            }
        })
        .max()
        .unwrap_or(0)
}

fn format_megabytes(bytes: u64) -> String {
    #[expect(
        clippy::cast_precision_loss,
        reason = "human-readable MB formatting does not require exact 53+ bit integer precision"
    )]
    let mb = bytes as f64 / MB_DIVISOR;
    format!("{mb:.1} MB")
}

/// Returns the user-copyable CLI command to install `usbmuxd` on `distro`.
#[must_use]
pub fn usbmuxd_cli_command(distro: DistroFamily) -> String {
    let argv = usbmuxd_install_argv_for_distro(distro);
    if argv.is_empty() {
        String::from("# Install usbmuxd using your distro package manager")
    } else {
        argv.join(" ")
    }
}

/// Returns the user-copyable CLI command to install `secret-tool` (`libsecret`) on `distro`.
#[must_use]
pub fn keyring_cli_command(distro: DistroFamily) -> String {
    let argv = secret_tool_install_argv_for_distro(distro);
    if argv.is_empty() {
        String::from("# Install libsecret / secret-tool using your distro package manager")
    } else {
        argv.join(" ")
    }
}

/// Returns the user-copyable CLI command to install Podman or switch engine on `distro`.
#[must_use]
pub fn engine_cli_command(
    engine: ContainerEngine,
    distro: DistroFamily,
    podman_ready: bool,
) -> String {
    if engine == ContainerEngine::Podman && !podman_ready {
        let sudo_argv = install_plan_for_distro(distro).cli_sudo_argv;
        if !sudo_argv.is_empty() {
            return sudo_argv.join(" ");
        }
    }
    format!("xtoolbox setup --engine {}", engine.as_str())
}

/// Returns a command to source the matching shell environment script.
#[must_use]
pub fn shell_source_command(
    paths: &ToolboxPaths,
    detected_shell: Option<CompletionShell>,
) -> String {
    let escaped = if detected_shell == Some(CompletionShell::Fish) {
        paths
            .env_fish_path()
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('\'', "\\'")
    } else {
        paths.env_sh_path().to_string_lossy().replace('\'', "'\\''")
    };
    format!("source '{escaped}'")
}

/// Returns the `--arch` flag argument for `xtoolbox apple download` given runtime selection and host arch.
#[must_use]
pub fn ios_download_arch_arg(selected_runtime: &str, host_arch: &str) -> &'static str {
    if host_arch == "universal" {
        "universal"
    } else if host_arch == "all" {
        "all"
    } else if selected_runtime.starts_with("27.") || matches!(host_arch, "aarch64" | "arm64") {
        "arm64"
    } else {
        "x86_64"
    }
}

/// Returns the user-copyable CLI command for downloading the selected iOS Simulator runtime.
#[must_use]
pub fn ios_runtime_cli_command(selected_runtime: &str, host_arch: &str) -> String {
    ios_runtime_cli_command_for_arch(selected_runtime, None, host_arch)
}

/// Returns the CLI command honoring an explicit catalog architecture when selected.
#[must_use]
pub fn ios_runtime_cli_command_for_arch(
    selected_runtime: &str,
    configured_arch: Option<ArchFilter>,
    host_arch: &str,
) -> String {
    let version = if selected_runtime.trim() == "27.x" {
        RECOMMENDED_IOS_RUNTIME_ARM64
    } else {
        selected_runtime.trim()
    };
    let arch = configured_arch.map_or_else(
        || ios_download_arch_arg(version, host_arch),
        ArchFilter::as_str,
    );
    format!("xtoolbox apple download {version} --kind simulator --platform ios --arch {arch}")
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use xtoolbox_core::atomic::ensure_dir;
    use xtoolbox_core::paths::EnvSnapshot;
    use xtoolbox_core::setup::StepRecord;

    use super::*;

    fn temp_paths() -> (TempDir, ToolboxPaths) {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        (dir, paths)
    }

    #[test]
    fn root_mode_resolution_honors_fresh_dismissal_and_force_setup() {
        let (_dir, paths) = temp_paths();
        let probe = SetupHostProbe::fast_local(&paths);
        let fresh = SetupState::default();

        assert_eq!(
            resolve_initial_root_mode(
                EntryMode::Auto,
                &DesktopPrefs::default(),
                &fresh,
                None,
                &probe
            ),
            RootMode::Setup {
                pane: SetupPane::Greeting,
                reentry: false,
            }
        );

        let dismissed = DesktopPrefs {
            setup_dismissed: true,
            ..DesktopPrefs::default()
        };
        assert_eq!(
            resolve_initial_root_mode(EntryMode::Auto, &dismissed, &fresh, None, &probe),
            RootMode::Workspace
        );
        assert_eq!(
            resolve_initial_root_mode(EntryMode::ForceSetup, &dismissed, &fresh, None, &probe),
            RootMode::Setup {
                pane: SetupPane::Greeting,
                reentry: false,
            }
        );
    }

    #[test]
    fn root_mode_resolution_honors_partial_resume_installer_and_verify() {
        let (_dir, paths) = temp_paths();
        let probe = SetupHostProbe::fast_local(&paths);
        let dismissed = DesktopPrefs {
            setup_dismissed: true,
            ..DesktopPrefs::default()
        };

        let mut partial = SetupState::default();
        partial.steps.insert(
            SetupStep::Doctor,
            StepRecord {
                status: StepStatus::Completed,
                updated_at_unix: 1,
                detail: String::from("ok"),
            },
        );
        partial.steps.insert(
            SetupStep::Components,
            StepRecord {
                status: StepStatus::Completed,
                updated_at_unix: 1,
                detail: String::from("ok"),
            },
        );
        assert_eq!(
            resolve_initial_root_mode(
                EntryMode::Auto,
                &DesktopPrefs::default(),
                &partial,
                None,
                &probe
            ),
            RootMode::Setup {
                pane: SetupPane::Environment,
                reentry: false,
            }
        );
        assert_eq!(
            resolve_initial_root_mode(EntryMode::FromInstaller, &dismissed, &partial, None, &probe),
            RootMode::Setup {
                pane: SetupPane::Environment,
                reentry: false,
            }
        );

        let mut complete = SetupState {
            steps: BTreeMap::new(),
            ..partial
        };
        complete.steps.insert(
            SetupStep::Verify,
            StepRecord {
                status: StepStatus::Completed,
                updated_at_unix: 2,
                detail: String::from("verified"),
            },
        );
        assert_eq!(
            resolve_initial_root_mode(
                EntryMode::Auto,
                &DesktopPrefs::default(),
                &complete,
                None,
                &probe
            ),
            RootMode::Workspace
        );
    }

    #[test]
    fn probe_blocking_with_empty_path_populates_local_doctor_and_avoids_panics() {
        let (_dir, paths) = temp_paths();
        let probe = SetupHostProbe::probe_blocking_with_path(&paths, Some(OsStr::new("")), true);
        assert!(!probe.engines.podman_available);
        assert!(!probe.engines.docker_daemon_reachable);
        assert!(probe.local_doctor.is_some());
        assert_eq!(probe.apple_status, AppleSignInStatus::SignedOut);

        assert!(
            install_setup_completion(CompletionShell::Zsh, &paths, true)
                .unwrap()
                .installed_path
                .starts_with(paths.config_dir())
        );
        assert_eq!(
            completion_cli_command(CompletionShell::Zsh, true),
            "xtoolbox completions install --shell zsh --config-only"
        );

        let all = install_all_setup_completions(&paths, true).unwrap();
        assert_eq!(all.len(), CompletionShell::ALL.len());
    }

    #[test]
    fn pkexec_validation_rejects_shell_injection_and_disallowed_binaries() {
        let valid = pkexec_usbmuxd_argv(DistroFamily::DebianUbuntu);
        assert_eq!(valid, vec!["pkexec", "apt-get", "install", "-y", "usbmuxd"]);
        assert!(validate_pkexec_argv(&valid).is_ok());
        assert!(build_validated_pkexec_command(&valid).is_ok());

        let valid_keyring = pkexec_keyring_argv(DistroFamily::DebianUbuntu);
        assert_eq!(
            valid_keyring,
            vec!["pkexec", "apt-get", "install", "-y", "libsecret-tools"]
        );
        assert!(validate_pkexec_argv(&valid_keyring).is_ok());
        assert!(build_validated_pkexec_command(&valid_keyring).is_ok());
        assert_eq!(
            keyring_cli_command(DistroFamily::DebianUbuntu),
            "sudo apt-get install -y libsecret-tools"
        );

        // Negative cases: missing pkexec, raw sh, whitespace, and shell metacharacters.
        assert!(validate_pkexec_argv(&[]).is_err());
        assert!(
            validate_pkexec_argv(&[
                String::from("sudo"),
                String::from("apt-get"),
                String::from("install"),
            ])
            .is_err()
        );
        assert!(
            validate_pkexec_argv(&[
                String::from("pkexec"),
                String::from("sh"),
                String::from("-c"),
            ])
            .is_err()
        );
        assert!(
            validate_pkexec_argv(&[
                String::from("pkexec"),
                String::from("pacman"),
                String::from("usbmuxd;rm"),
            ])
            .is_err()
        );
    }

    #[test]
    fn download_progress_poller_formats_fallback_part_bytes_safely() {
        let (_dir, paths) = temp_paths();
        let empty = poll_component_download_progress(&paths, ComponentId::Xtool);
        assert_eq!(empty.downloaded_bytes, 0);
        assert_eq!(empty.total_bytes, None);
        assert_eq!(empty.fraction, None);

        ensure_dir(&paths.downloads_dir()).unwrap();
        let part = paths.downloads_dir().join("xtool-1.22.0.part");
        fs::write(&part, vec![0_u8; 2_097_152]).unwrap();
        let partial = poll_component_download_progress(&paths, ComponentId::Xtool);
        assert_eq!(partial.downloaded_bytes, 2_097_152);
        assert_eq!(partial.label, "xtool · 2.0 MB");
    }

    #[test]
    fn catalog_preserves_order_and_filters_unrelated_or_duplicate_entries() {
        let mut choices = Vec::new();
        for (platform, version, arches) in [
            ("tvOS", "27.3", vec!["arm64"]),
            ("iOS", "../bad", vec![]),
            ("iOS", "27.3", vec!["arm64"]),
            ("iOS", "27.3", vec!["arm64"]),
            ("iOS", "26.5", vec!["arm64", "x86_64"]),
            ("iOS", "12.4", vec![]),
        ] {
            add_catalog_runtime(
                &mut choices,
                platform,
                version,
                &arches.into_iter().map(String::from).collect::<Vec<_>>(),
            );
        }
        assert_eq!(choices.len(), 3);
        assert_eq!(choices[0].version, "27.3");
        assert_eq!(choices[0].arches, [ArchFilter::Arm64]);
        assert_eq!(
            choices[1].arches,
            [ArchFilter::X86_64, ArchFilter::Arm64, ArchFilter::Universal]
        );
        assert_eq!(choices[2].arches, [ArchFilter::All]);
        assert!(choices[0].recommended("aarch64", ArchFilter::Arm64));
        assert!(!choices[0].recommended("x86_64", ArchFilter::Arm64));
        assert!(choices[1].recommended("x86_64", ArchFilter::X86_64));
        assert!(!runtime_version_matches("27.1", "27.3"));
        assert!(!runtime_version_matches("27.1", "27.0"));
        let snap = snapshot_with(
            vec![test_dmg_artifact("iOS_26.5_arm64.dmg", "26.5")],
            vec![],
        );
        assert_eq!(
            runtime_readiness_for_arch(Some(&snap), "26.5", false, "x86_64"),
            SimulatorRuntimeReadiness::NotInstalled
        );
        assert_eq!(
            runtime_readiness_for_arch(Some(&snap), "26.5", false, "arm64"),
            SimulatorRuntimeReadiness::SavedArchive
        );
    }

    #[test]
    fn ios_runtime_cli_command_for_arch_honors_explicit_arch() {
        assert_eq!(
            ios_runtime_cli_command_for_arch("27.0", Some(ArchFilter::X86_64), "aarch64"),
            "xtoolbox apple download 27.0 --kind simulator --platform ios --arch x86_64"
        );
        assert_eq!(
            ios_runtime_cli_command_for_arch("26.5", Some(ArchFilter::All), "x86_64"),
            "xtoolbox apple download 26.5 --kind simulator --platform ios --arch all"
        );
    }

    #[test]
    fn ios_runtime_commands_and_queue_progression_behave_deterministically() {
        assert_eq!(
            ios_runtime_cli_command("26.5", "x86_64"),
            "xtoolbox apple download 26.5 --kind simulator --platform ios --arch x86_64"
        );
        assert_eq!(
            ios_runtime_cli_command("27.0", "x86_64"),
            "xtoolbox apple download 27.0 --kind simulator --platform ios --arch arm64"
        );
        assert_eq!(
            ios_runtime_cli_command("27.x", "aarch64"),
            "xtoolbox apple download 27.0 --kind simulator --platform ios --arch arm64"
        );

        let mut queue = CoreInstallQueueState::default();
        queue.start_batch(vec![CoreInstallItem::Xtool, CoreInstallItem::Swift]);
        assert_eq!(queue.current, Some(CoreInstallItem::Xtool));
        assert!(queue.is_active());
        assert!(!queue.log_expanded);
        queue.log_expanded = true;
        queue.record_failure(String::from("xtool: offline"));
        for idx in 0..210 {
            queue.append_log_line(format!("line {idx}"));
        }
        assert_eq!(queue.log_lines.len(), MAX_INSTALL_LOG_LINES);
        assert_eq!(queue.log_lines.first().map(String::as_str), Some("line 10"));
        assert_eq!(queue.advance(), Some(CoreInstallItem::Swift));
        assert_eq!(queue.completed_count, 1);
        assert_eq!(queue.failures, vec![String::from("xtool: offline")]);
        assert_eq!(queue.advance(), None);
        assert!(!queue.is_active());
        queue.finish_batch();
        assert_eq!(queue.failures, [] as [String; 0]);
        assert_eq!(queue.log_lines.len(), MAX_INSTALL_LOG_LINES);
        assert!(queue.log_expanded);
        queue.clear();
        assert_eq!(queue.log_lines, [] as [String; 0]);
        assert!(!queue.log_expanded);

        let (_dir, paths) = temp_paths();
        let mut probe = SetupHostProbe::fast_local(&paths);
        probe.is_macos = false;
        probe.distro = DistroFamily::DebianUbuntu;
        probe.keyring_ready = false;
        assert_eq!(
            missing_core_install_items(None, &probe),
            vec![
                CoreInstallItem::Usbmuxd,
                CoreInstallItem::Keyring,
                CoreInstallItem::Xtool,
                CoreInstallItem::Swift,
                CoreInstallItem::Xdev,
                CoreInstallItem::Xsim,
            ]
        );
        probe.is_macos = true;
        assert_eq!(
            missing_core_install_items(None, &probe),
            vec![
                CoreInstallItem::Xtool,
                CoreInstallItem::Swift,
                CoreInstallItem::Xdev,
            ]
        );
        probe.is_macos = false;
        probe.keyring_ready = true;
        assert!(!all_completions_installed(&probe));
        for shell in CompletionShell::ALL {
            probe.installed_completions.insert(shell);
        }
        assert!(all_completions_installed(&probe));
    }

    #[test]
    fn cancelled_sign_in_cannot_complete_or_clear_a_new_request() {
        let (_dir, paths) = temp_paths();
        let mut state = SetupUiState::from_paths(&paths);
        assert_eq!(state.auth_generation, 0);
        state.overlay = SetupOverlay::AppleSignIn {
            intent: AppleSignInIntent::SignInAndDownloadXcode,
            error: None,
        };
        assert!(state.begin_apple_sign_in());
        let cancel_flag = state.active_auth_cancel.clone().unwrap();
        let cancelled = state.auth_generation;
        assert!(!state.begin_apple_sign_in());
        state.close_overlay();
        assert!(cancel_flag.load(Ordering::Acquire));
        assert!(state.active_auth_cancel.is_none());
        assert!(!state.auth_busy);
        assert_eq!(state.finish_apple_sign_in(cancelled), None);

        state.overlay = SetupOverlay::AppleSignIn {
            intent: AppleSignInIntent::SignInOnly,
            error: None,
        };
        assert!(state.begin_apple_sign_in());
        let current = state.auth_generation;
        assert_ne!(cancelled, current);
        assert_eq!(state.finish_apple_sign_in(cancelled), None);
        assert!(state.auth_busy);
        assert_eq!(
            state.finish_apple_sign_in(current),
            Some(AppleSignInIntent::SignInOnly)
        );
        assert!(!state.auth_busy);
        assert_eq!(state.finish_apple_sign_in(current), None);
    }

    #[test]
    fn only_explicit_xcode_sign_in_can_start_a_download_with_space() {
        let (_dir, paths) = temp_paths();
        let mut state = SetupUiState::from_paths(&paths);
        for (free, enough) in [
            (XCODE_DOWNLOAD_REQUIRED_BYTES - 1, false),
            (XCODE_DOWNLOAD_REQUIRED_BYTES, true),
        ] {
            state.host_probe.disk_space = Some(DiskSpaceStats {
                available_bytes: free,
                total_bytes: u64::MAX,
            });
            assert!(!state.should_download_xcode(AppleSignInIntent::SignInOnly));
            assert_eq!(
                state.should_download_xcode(AppleSignInIntent::SignInAndDownloadXcode),
                enough
            );
            assert!(!state.download_has_space(ActiveAppleDownloadKind::IosRuntime));
        }
    }

    #[test]
    fn failed_keyring_clear_preserves_account_preference() {
        let (_dir, paths) = temp_paths();
        let account = DEFAULT_APPLE_ACCOUNT_LABEL;
        persist_webview_apple_account(&paths, account).unwrap();
        let keyring = OsKeyring::new(
            KeyringProbeEnv {
                os: String::from("linux"),
                dbus_session_bus_address: None,
                xdg_runtime_dir: None,
            },
            None,
        );
        assert!(sign_out_with_keyring(&paths, account, &keyring).is_err());
        assert_eq!(
            DesktopPrefs::load(&paths).unwrap().apple_account.as_deref(),
            Some(account)
        );
    }

    #[test]
    fn shell_source_command_matches_detected_shell() {
        let (_dir, paths) = temp_paths();
        assert_eq!(
            shell_source_command(&paths, Some(CompletionShell::Fish)),
            format!("source '{}'", paths.env_fish_path().display())
        );
        for shell in [
            None,
            Some(CompletionShell::Bash),
            Some(CompletionShell::Zsh),
        ] {
            assert_eq!(
                shell_source_command(&paths, shell),
                format!("source '{}'", paths.env_sh_path().display())
            );
        }
    }

    #[test]
    fn runtime_selection_is_stable_during_download_and_reload_cancels_deletion() {
        let (_dir, paths) = temp_paths();
        let mut state = SetupUiState::from_paths(&paths);
        state.pending_confirm_delete = Some(PendingAppleDelete::PartialDownload {
            kind: ActiveAppleDownloadKind::Xcode,
            label: String::from("Xcode.xip"),
        });
        state.selected_ios_runtime = String::from("26.5");
        state.active_apple_download = Some(ActiveAppleDownloadKind::IosRuntime);
        let mut probe = state.host_probe.clone();
        probe.configured_runtime = Some(String::from("27.0"));
        state.apply_host_probe(probe);
        assert_eq!(state.selected_ios_runtime, "26.5");
        assert_eq!(state.pending_confirm_delete, None);
    }

    #[test]
    fn apple_storage_thresholds_fraction_and_formatting_behave_deterministically() {
        use AppleStorageTier::{Low, Ready, XcodeOnly};
        assert!(has_enough_disk_space(
            None,
            IOS_RUNTIME_DOWNLOAD_REQUIRED_BYTES
        ));
        assert_eq!(classify_apple_storage(None), Ready);
        assert_eq!(
            format_gigabytes(XCODE_DOWNLOAD_REQUIRED_BYTES - 1),
            "4.9 GB"
        );

        let cases = [
            (0_u64, Low, false, false, "0.0 GB", 0.0_f32),
            (31, Low, false, false, "3.1 GB", 3.1 / 45.0),
            (50, XcodeOnly, true, false, "5.0 GB", 5.0 / 45.0),
            (120, XcodeOnly, true, false, "12.0 GB", 12.0 / 45.0),
            (200, XcodeOnly, true, false, "20.0 GB", 20.0 / 45.0),
            (399, XcodeOnly, true, false, "39.9 GB", 39.9 / 45.0),
            (400, XcodeOnly, true, true, "40.0 GB", 40.0 / 45.0),
            (450, Ready, true, true, "45.0 GB", 1.0),
            (5_000, Ready, true, true, "500.0 GB", 1.0),
        ];
        for (tenths, tier, xcode_ok, sim_ok, text, frac) in cases {
            let stats = DiskSpaceStats {
                total_bytes: u64::MAX,
                available_bytes: (tenths * GIB_BYTES).div_ceil(10),
            };
            assert_eq!(classify_apple_storage(Some(stats)), tier);
            assert_eq!(
                has_enough_disk_space(Some(stats), XCODE_DOWNLOAD_REQUIRED_BYTES),
                xcode_ok
            );
            assert_eq!(
                has_enough_disk_space(Some(stats), IOS_RUNTIME_DOWNLOAD_REQUIRED_BYTES),
                sim_ok
            );
            assert_eq!(format_gigabytes(stats.available_bytes), text);
            assert!((apple_storage_headroom_fraction(stats) - frac).abs() < 0.002);
        }

        let max = DiskSpaceStats {
            total_bytes: u64::MAX,
            available_bytes: u64::MAX,
        };
        assert_ne!(format_gigabytes(max.available_bytes), "");
        assert!((apple_storage_headroom_fraction(max) - 1.0).abs() < f32::EPSILON);
    }

    #[test]
    fn resumable_apple_downloads_scan_credit_and_discard_safely() {
        let (_dir, paths) = temp_paths();
        let xip_dir = paths.downloads_dir().join("abc123_xip");
        let dmg_dir = paths.downloads_dir().join("def456_dmg");
        fs::create_dir_all(&xip_dir).unwrap();
        fs::create_dir_all(&dmg_dir).unwrap();

        let total = 4_u64 * GIB_BYTES;
        let xip_part = xip_dir.join("Xcode_16.3.xip");
        fs::write(&xip_part, vec![0_u8; 64]).unwrap();
        fs::write(
            xip_dir.join("Xcode_16.3.xip.chunks.json"),
            serde_json::json!({
                "expected_bytes": total,
                "chunks": [
                    { "start": 0, "end_inclusive": 2 * GIB_BYTES - 1, "completed": true },
                    { "start": 2 * GIB_BYTES, "end_inclusive": total - 1, "completed": false }
                ]
            })
            .to_string(),
        )
        .unwrap();

        fs::write(dmg_dir.join("iOS_26.5.dmg"), vec![0_u8; 64]).unwrap();
        fs::write(
            dmg_dir.join("iOS_26.5.dmg.chunks.json"),
            serde_json::json!({
                "expected_bytes": 1000_u64,
                "chunks": [{ "start": 0, "end_inclusive": 499, "completed": true }]
            })
            .to_string(),
        )
        .unwrap();

        let scanned = scan_resumable_apple_downloads(&paths);
        let xcode = scanned.xcode.expect("xcode partial should scan");
        assert_eq!(xcode.filename, "Xcode_16.3.xip");
        assert_eq!(xcode.completed_chunks, 1);
        assert_eq!(xcode.total_chunks, 2);
        assert!((resumable_download_fraction(&xcode) - 0.5).abs() < 0.002);
        assert!(format_resumable_progress(&xcode, false).starts_with("Paused at 50%"));
        assert!(format_resumable_progress(&xcode, true).contains("8 streams"));

        let sim = scanned.simulator.expect("simulator partial should scan");
        assert_eq!(sim.filename, "iOS_26.5.dmg");
        assert_eq!(sim.completed_bytes, 500);

        // Preallocated partial already consumes disk space, so only remaining + floor counts.
        let low_disk = DiskSpaceStats {
            total_bytes: 50 * GIB_BYTES,
            available_bytes: DEFAULT_DISK_SPACE_FLOOR_BYTES + total,
        };
        assert!(apple_download_has_enough_space(
            Some(low_disk),
            XCODE_DOWNLOAD_REQUIRED_BYTES,
            DEFAULT_DISK_SPACE_FLOOR_BYTES,
            Some(&xcode),
        ));

        assert!(discard_resumable_apple_download(&paths, "../escape").is_err());
        discard_resumable_apple_download(&paths, "abc123_xip").unwrap();
        assert!(!xip_dir.exists());
        let after = scan_resumable_apple_downloads(&paths);
        assert!(after.xcode.is_none());
        assert!(after.simulator.is_some());
    }

    #[test]
    fn resumable_downloads_indexed_by_version_arch_and_fingerprint_isolate_switching() {
        let (_dir, paths) = temp_paths();
        let fp_26_5 = "fp_ios_26_5_x86_64";
        let fp_27_0 = "fp_ios_27_0_arm64";
        for (fp, name, expected_bytes, completed_bytes) in [
            (
                fp_26_5,
                "iOS_26.5_x86_64.aar",
                10 * GIB_BYTES,
                8 * GIB_BYTES,
            ),
            (fp_27_0, "iOS_27.0_arm64.dmg", 14 * GIB_BYTES, GIB_BYTES),
        ] {
            let dir = paths.downloads_dir().join(fp);
            fs::create_dir_all(&dir).unwrap();
            let part = dir.join(name);
            fs::write(&part, vec![0_u8; 64]).unwrap();
            fs::write(
                dir.join(format!("{name}.chunks.json")),
                serde_json::json!({
                    "url": format!("https://updates.cdn-apple.com/example/{name}"),
                    "expected_bytes": expected_bytes,
                    "chunks": [{ "start": 0, "end_inclusive": completed_bytes - 1, "completed": true }]
                })
                .to_string(),
            )
            .unwrap();
        }

        let mut state = SetupUiState::from_paths(&paths);
        state.host_probe.host_arch = String::from("x86_64");
        state.selected_ios_runtime = String::from("26.5");
        // Set disk free space just enough for remaining 27.0? Wait: give 26.5 partial huge allocated
        // vs 27.0 partial small allocated to confirm zero cross-crediting!
        state
            .resumable_downloads
            .by_key
            .values_mut()
            .for_each(|entry| {
                if entry.fingerprint == fp_26_5 {
                    entry.part_allocated_bytes = 8 * GIB_BYTES;
                }
            });
        state.host_probe.disk_space = Some(DiskSpaceStats {
            available_bytes: 12 * GIB_BYTES + MOBILE_ASSET_DISK_FLOOR_BYTES,
            total_bytes: 100 * GIB_BYTES,
        });

        let selected_26_5 = state
            .selected_simulator_partial()
            .expect("26.5 x86_64 partial should match");
        assert_eq!(selected_26_5.fingerprint, fp_26_5);
        assert!(state.download_has_space(ActiveAppleDownloadKind::IosRuntime));

        // Switch while paused to 27.0 (requires arm64): must show ONLY 27.0 and NOT credit 26.5 bytes.
        state.selected_ios_runtime = String::from("27.0");
        let selected_27_0 = state
            .selected_simulator_partial()
            .expect("27.0 arm64 partial should match");
        assert_eq!(selected_27_0.fingerprint, fp_27_0);
        assert!(!state.download_has_space(ActiveAppleDownloadKind::IosRuntime));

        // Unstarted runtime version (26.4) must show NO partial and require full 40 GiB headroom.
        state.selected_ios_runtime = String::from("26.4");
        assert!(state.selected_simulator_partial().is_none());
        state.host_probe.disk_space = Some(DiskSpaceStats {
            available_bytes: IOS_RUNTIME_DOWNLOAD_REQUIRED_BYTES - 1,
            total_bytes: 100 * GIB_BYTES,
        });
        assert!(!state.download_has_space(ActiveAppleDownloadKind::IosRuntime));
    }

    fn snapshot_with(
        artifacts: Vec<xtoolbox_core::apple_store::AppleArtifactRecord>,
        checks: Vec<xtoolbox_core::doctor::DoctorCheck>,
    ) -> DaemonShellSnapshot {
        DaemonShellSnapshot {
            status: crate::daemon::DaemonStatusPayload {
                version: String::from("0.1.0-dev"),
                channel: String::from("stable"),
                bare_shims: false,
                container_engine: None,
                data_dir: std::path::PathBuf::from("/tmp/data"),
                state_dir: std::path::PathBuf::from("/tmp/state"),
            },
            components: crate::daemon::ComponentsSummaryPayload {
                channel: String::from("stable"),
                components: Vec::new(),
            },
            doctor: DoctorReport {
                ok: true,
                os: String::from("linux"),
                arch: String::from("x86_64"),
                checks,
            },
            apple_artifacts: artifacts,
            apple_artifacts_error: None,
            prepared_runtimes: Vec::new(),
            prepared_runtimes_error: None,
            native_sim_runtimes: Vec::new(),
            native_sim_runtimes_error: None,
        }
    }

    #[test]
    fn xcode_readiness_distinguishes_not_installed_downloaded_and_configured() {
        use xtoolbox_core::apple_store::AppleArtifactRecord;
        use xtoolbox_core::doctor::DoctorCheck;

        assert_eq!(
            xcode_readiness_state(None, false),
            XcodeReadiness::NotInstalled
        );
        let empty = snapshot_with(vec![], vec![]);
        assert_eq!(
            xcode_readiness_state(Some(&empty), false),
            XcodeReadiness::NotInstalled
        );

        let downloaded = snapshot_with(
            vec![AppleArtifactRecord {
                sha256: "a".repeat(64),
                kind: AppleArtifactKind::XcodeXip,
                version: Some(String::from("16.3")),
                original_filename: String::from("Xcode_16.3.xip"),
                bytes: 100,
                imported_at_unix: 1,
                references: vec![],
            }],
            vec![],
        );
        assert_eq!(
            xcode_readiness_state(Some(&downloaded), false),
            XcodeReadiness::Downloaded
        );
        assert!(is_xcode_ready(Some(&downloaded), false));

        let configured_sdk = snapshot_with(
            vec![AppleArtifactRecord {
                sha256: "b".repeat(64),
                kind: AppleArtifactKind::XcodeXip,
                version: Some(String::from("16.3")),
                original_filename: String::from("Xcode_16.3.xip"),
                bytes: 100,
                imported_at_unix: 1,
                references: vec![String::from("xtool-sdk-16.3")],
            }],
            vec![],
        );
        assert_eq!(
            xcode_readiness_state(Some(&configured_sdk), false),
            XcodeReadiness::Configured
        );

        let macos_ok = snapshot_with(
            vec![],
            vec![DoctorCheck {
                id: String::from("xcode_installation"),
                status: CheckStatus::Ok,
                summary: String::from("ok"),
                detail: String::new(),
            }],
        );
        assert_eq!(
            xcode_readiness_state(Some(&macos_ok), true),
            XcodeReadiness::Configured
        );
        assert_eq!(
            xcode_readiness_state(Some(&macos_ok), false),
            XcodeReadiness::NotInstalled
        );
    }

    fn resume_test_tools() -> Vec<crate::daemon::ComponentEntrySummary> {
        use crate::daemon::ComponentEntrySummary;
        vec![
            ComponentEntrySummary {
                component: String::from("xtool"),
                active: Some(String::from("1.9.0")),
                previous: None,
                installed: vec![String::from("1.9.0")],
                pinned: None,
                rollback_available: false,
            },
            ComponentEntrySummary {
                component: String::from("swift"),
                active: Some(String::from("6.1.0")),
                previous: None,
                installed: vec![String::from("6.1.0")],
                pinned: None,
                rollback_available: false,
            },
            ComponentEntrySummary {
                component: String::from("xdev"),
                active: Some(String::from("0.1.0")),
                previous: None,
                installed: vec![String::from("0.1.0")],
                pinned: None,
                rollback_available: false,
            },
            ComponentEntrySummary {
                component: String::from("xsim"),
                active: Some(String::from("0.1.0")),
                previous: None,
                installed: vec![String::from("0.1.0")],
                pinned: None,
                rollback_available: false,
            },
        ]
    }

    #[test]
    fn resume_pane_matches_overview_for_privileged_linux_and_downloaded_xcode() {
        let mut linux_probe =
            SetupHostProbe::probe_blocking_with_path(&temp_paths().1, Some(OsStr::new("")), true);
        linux_probe.is_macos = false;
        linux_probe.distro = DistroFamily::DebianUbuntu;
        linux_probe.keyring_ready = false;
        linux_probe.snippets_present = true;
        linux_probe.configured_engine = Some(ContainerEngine::Podman);

        let mut snap = snapshot_with(vec![], vec![]);
        snap.components.components = resume_test_tools();
        assert_eq!(
            resume_pane_for_state(&SetupState::default(), Some(&snap), &linux_probe),
            SetupPane::CoreComponents
        );
    }

    #[test]
    fn resume_pane_requires_sdk_configuration_even_when_apple_step_completed() {
        use xtoolbox_core::apple_store::AppleArtifactRecord;

        let mut linux_probe =
            SetupHostProbe::probe_blocking_with_path(&temp_paths().1, Some(OsStr::new("")), true);
        linux_probe.is_macos = false;
        linux_probe.distro = DistroFamily::Unknown;
        linux_probe.keyring_ready = true;
        linux_probe.snippets_present = true;
        linux_probe.configured_engine = Some(ContainerEngine::Podman);

        let mut snap = snapshot_with(
            vec![AppleArtifactRecord {
                sha256: "c".repeat(64),
                kind: AppleArtifactKind::XcodeXip,
                version: Some(String::from("16.3")),
                original_filename: String::from("Xcode_16.3.xip"),
                bytes: 100,
                imported_at_unix: 1,
                references: vec![],
            }],
            vec![],
        );
        snap.components.components = resume_test_tools();

        let mut persisted = SetupState::default();
        persisted.steps.insert(
            SetupStep::Apple,
            StepRecord {
                status: StepStatus::Completed,
                updated_at_unix: 1,
                detail: String::from("Xcode archive imported"),
            },
        );
        assert_eq!(
            resume_pane_for_state(&persisted, Some(&snap), &linux_probe),
            SetupPane::Apple
        );

        let mut macos_probe = linux_probe.clone();
        macos_probe.is_macos = true;
        assert_eq!(
            resume_pane_for_state(&persisted, Some(&snap), &macos_probe),
            SetupPane::Apple
        );

        if let Some(first) = snap.apple_artifacts.first_mut() {
            first.references.push(String::from("xtool-sdk-16.3"));
        }
        assert_eq!(
            resume_pane_for_state(&persisted, Some(&snap), &linux_probe),
            SetupPane::Ready
        );
        assert_eq!(
            resume_pane_for_state(&persisted, Some(&snap), &macos_probe),
            SetupPane::Ready
        );
    }

    fn completed_apple_pending_verify_state() -> SetupState {
        let mut persisted = SetupState::default();
        for step in [
            SetupStep::Doctor,
            SetupStep::Components,
            SetupStep::ContainerEngine,
            SetupStep::Shell,
            SetupStep::Apple,
        ] {
            persisted.steps.insert(
                step,
                StepRecord {
                    status: StepStatus::Completed,
                    updated_at_unix: 1,
                    detail: String::from("ok"),
                },
            );
        }
        persisted.steps.insert(
            SetupStep::Verify,
            StepRecord {
                status: StepStatus::ActionRequired,
                updated_at_unix: 2,
                detail: String::from("run xtoolbox apple install-sdk"),
            },
        );
        persisted
    }

    #[test]
    fn reconcile_auto_skips_optional_apple_setup_for_healthy_cli_tools() {
        use xtoolbox_core::apple_store::AppleArtifactRecord;

        let mut linux_probe =
            SetupHostProbe::probe_blocking_with_path(&temp_paths().1, Some(OsStr::new("")), true);
        linux_probe.is_macos = false;
        linux_probe.distro = DistroFamily::Unknown;
        linux_probe.keyring_ready = true;
        linux_probe.snippets_present = true;
        linux_probe.configured_engine = Some(ContainerEngine::Podman);

        let prefs = DesktopPrefs::default();
        let persisted = completed_apple_pending_verify_state();
        let initial_offline =
            resolve_initial_root_mode(EntryMode::Auto, &prefs, &persisted, None, &linux_probe);
        assert_eq!(
            initial_offline,
            RootMode::Setup {
                pane: SetupPane::Ready,
                reentry: false,
            }
        );

        let mut snap = snapshot_with(
            vec![AppleArtifactRecord {
                sha256: "d".repeat(64),
                kind: AppleArtifactKind::XcodeXip,
                version: Some(String::from("16.3")),
                original_filename: String::from("Xcode_16.3.xip"),
                bytes: 100,
                imported_at_unix: 1,
                references: vec![],
            }],
            vec![],
        );
        snap.components.components = resume_test_tools();

        let reconcile = |mode| {
            reconcile_startup_root_mode(
                mode,
                EntryMode::Auto,
                &prefs,
                &persisted,
                &snap,
                &linux_probe,
            )
        };
        assert_eq!(reconcile(initial_offline), RootMode::Workspace);
        assert_eq!(reconcile(RootMode::Workspace), RootMode::Workspace);
        let reentry = RootMode::Setup {
            pane: SetupPane::Greeting,
            reentry: true,
        };
        assert_eq!(reconcile(reentry), reentry);
    }

    #[test]
    fn supported_linux_distro_reconciles_to_apple_after_keyring_probe_completes() {
        use xtoolbox_core::apple_store::AppleArtifactRecord;
        use xtoolbox_core::doctor::DoctorCheck;

        let mut fast_local_linux =
            SetupHostProbe::probe_blocking_with_path(&temp_paths().1, Some(OsStr::new("")), true);
        fast_local_linux.is_macos = false;
        fast_local_linux.distro = DistroFamily::DebianUbuntu;
        fast_local_linux.keyring_ready = false;
        fast_local_linux.snippets_present = true;
        fast_local_linux.configured_engine = Some(ContainerEngine::Podman);

        let mut snap = snapshot_with(
            vec![AppleArtifactRecord {
                sha256: "e".repeat(64),
                kind: AppleArtifactKind::XcodeXip,
                version: Some(String::from("16.3")),
                original_filename: String::from("Xcode_16.3.xip"),
                bytes: 100,
                imported_at_unix: 1,
                references: vec![],
            }],
            vec![DoctorCheck {
                id: String::from("usbmuxd"),
                status: CheckStatus::Ok,
                summary: String::from("usbmuxd active"),
                detail: String::new(),
            }],
        );
        snap.components.components = resume_test_tools();
        let persisted = completed_apple_pending_verify_state();
        let prefs = DesktopPrefs::default();

        let offline = resolve_initial_root_mode(
            EntryMode::FromInstaller,
            &prefs,
            &persisted,
            None,
            &fast_local_linux,
        );
        let reconcile = |probe: &SetupHostProbe| {
            reconcile_startup_root_mode(
                offline,
                EntryMode::FromInstaller,
                &prefs,
                &persisted,
                &snap,
                probe,
            )
        };
        // Before host_probe finishes, fast_local has keyring_ready=false, which would hit CoreComponents.
        assert_eq!(
            reconcile(&fast_local_linux),
            RootMode::Setup {
                pane: SetupPane::CoreComponents,
                reentry: false,
            }
        );

        let mut probed_linux = fast_local_linux;
        probed_linux.keyring_ready = true;
        assert_eq!(
            reconcile(&probed_linux),
            RootMode::Setup {
                pane: SetupPane::Apple,
                reentry: false,
            }
        );
    }

    #[test]
    fn setup_pane_titles_follow_canonical_ios_build_tools_and_platform_copy() {
        assert_eq!(SetupPane::Greeting.title(false), "Welcome to xtoolbox");
        assert_eq!(SetupPane::CoreComponents.title(false), "iOS Build Tools");
        assert_eq!(SetupPane::Environment.title(false), "Terminal & Containers");
        assert_eq!(SetupPane::Environment.title(true), "Terminal");
        assert_eq!(SetupPane::Apple.title(false), "Xcode & Runtimes");
        assert_eq!(SetupPane::Ready.title(false), "Setup Summary");
    }

    #[test]
    fn build_tools_readiness_and_resume_banner_match_platform_and_doctor_checks() {
        let mut probe =
            SetupHostProbe::probe_blocking_with_path(&temp_paths().1, Some(OsStr::new("")), true);
        probe.is_macos = false;
        probe.distro = DistroFamily::DebianUbuntu;
        probe.keyring_ready = true;

        assert!(!is_build_tools_ready(None, &probe));
        assert!(!should_show_resume_setup_banner(None, &probe, false));

        let mut snap = snapshot_with(
            vec![],
            vec![xtoolbox_core::doctor::DoctorCheck {
                id: String::from("usbmuxd"),
                status: CheckStatus::Warn,
                summary: String::from("usbmuxd missing"),
                detail: String::new(),
            }],
        );
        snap.components.components = resume_test_tools();
        assert!(!is_build_tools_ready(Some(&snap), &probe));
        assert!(should_show_resume_setup_banner(Some(&snap), &probe, false));
        assert!(!should_show_resume_setup_banner(Some(&snap), &probe, true));

        let state = completed_apple_pending_verify_state();
        let auto = |snap: &DaemonShellSnapshot| {
            resolve_initial_root_mode(
                EntryMode::Auto,
                &DesktopPrefs::default(),
                &state,
                Some(snap),
                &probe,
            )
        };
        assert_ne!(auto(&snap), RootMode::Workspace);
        snap.doctor.checks[0].summary =
            String::from("usbmuxd installed at /usr/sbin/usbmuxd (socket inactive)");
        assert!(is_usbmuxd_ready(Some(&snap), &probe));
        assert_eq!(auto(&snap), RootMode::Workspace);
        snap.doctor.checks[0].status = CheckStatus::Fail;
        assert!(!is_usbmuxd_ready(Some(&snap), &probe));
        snap.doctor.checks[0].status = CheckStatus::Ok;
        assert!(is_build_tools_ready(Some(&snap), &probe));
        assert!(!should_show_resume_setup_banner(Some(&snap), &probe, false));

        snap.doctor.ok = false;
        assert!(!is_build_tools_ready(Some(&snap), &probe));
        assert!(should_show_resume_setup_banner(Some(&snap), &probe, false));
    }

    #[test]
    fn format_signed_in_label_hides_internal_default_account() {
        assert_eq!(
            format_signed_in_label(DEFAULT_APPLE_ACCOUNT_LABEL),
            "Signed in"
        );
        assert_eq!(
            format_signed_in_label("dev@example.com"),
            "Signed in as dev@example.com"
        );
    }

    fn test_sim_runtime(
        identifier: &str,
        name: &str,
        version: &str,
        platform: &str,
        available: bool,
    ) -> crate::daemon::SimRuntimeSummary {
        crate::daemon::SimRuntimeSummary {
            identifier: String::from(identifier),
            name: String::from(name),
            version: String::from(version),
            build_version: None,
            platform: Some(String::from(platform)),
            supported_device_types: Vec::new(),
            available,
        }
    }

    fn test_dmg_artifact(
        filename: &str,
        version: &str,
    ) -> xtoolbox_core::apple_store::AppleArtifactRecord {
        xtoolbox_core::apple_store::AppleArtifactRecord {
            sha256: "b".repeat(64),
            kind: AppleArtifactKind::SimulatorRuntimeDmg,
            original_filename: String::from(filename),
            version: Some(String::from(version)),
            bytes: 1024,
            imported_at_unix: 0,
            references: vec![],
        }
    }

    #[test]
    fn simulator_runtime_readiness_tracks_coresimulator_and_exact_versions() {
        use std::path::PathBuf;
        use xtoolbox_core::xsim::PreparedRuntimeInfo;

        let mut snap = snapshot_with(vec![], vec![]);
        snap.apple_artifacts = vec![test_dmg_artifact("iOS_26.5_Simulator_Runtime.dmg", "26.5")];
        snap.native_sim_runtimes_error = Some(String::from("sim.runtimes failed"));
        assert_eq!(
            simulator_runtime_readiness(Some(&snap), "26.5", true),
            SimulatorRuntimeReadiness::SavedArchive
        );
        assert!(!is_simulator_runtime_ready(Some(&snap), "26.5", true));
        assert!(is_simulator_runtime_ready(Some(&snap), "26.5", false));

        // Linux prepared runtime does not mark macOS installed, and tvOS / unavailable runtimes are ignored.
        snap.prepared_runtimes.push(PreparedRuntimeInfo {
            id: String::from("ios-26.5"),
            version: String::from("26.5"),
            build_version: String::from("23A1"),
            extracted: true,
            path: PathBuf::new(),
            prefix_dir: PathBuf::new(),
        });
        snap.native_sim_runtimes.push(test_sim_runtime(
            "com.apple.CoreSimulator.SimRuntime.tvOS-26-5",
            "tvOS 26.5",
            "26.5",
            "tvOS",
            true,
        ));
        snap.native_sim_runtimes.push(test_sim_runtime(
            "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
            "iOS 26.5",
            "26.5",
            "iOS",
            false,
        ));
        assert!(!is_simulator_runtime_ready(Some(&snap), "26.5", true));

        snap.prepared_runtimes.clear();
        snap.native_sim_runtimes.push(test_sim_runtime(
            "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
            "iOS 26.5",
            "26.5",
            "iOS",
            true,
        ));
        assert_eq!(
            simulator_runtime_readiness(Some(&snap), "26.5", true),
            SimulatorRuntimeReadiness::Installed
        );
        assert!(is_simulator_runtime_ready(Some(&snap), "26.5", true));
    }

    #[test]
    fn simulator_runtime_readiness_requires_exact_26_5_and_matches_27_family() {
        use std::path::PathBuf;
        use xtoolbox_core::xsim::PreparedRuntimeInfo;

        let mut snap = snapshot_with(vec![], vec![]);
        snap.apple_artifacts = vec![test_dmg_artifact("iOS_26.0_Simulator_Runtime.dmg", "26.0")];
        snap.prepared_runtimes.push(PreparedRuntimeInfo {
            id: String::from("ios-26.0"),
            version: String::from("26.0"),
            build_version: String::from("23A0"),
            extracted: true,
            path: PathBuf::new(),
            prefix_dir: PathBuf::new(),
        });
        snap.native_sim_runtimes.push(test_sim_runtime(
            "com.apple.CoreSimulator.SimRuntime.iOS-26-0",
            "iOS 26.0",
            "26.0",
            "iOS",
            true,
        ));

        // An unrelated 26.0 runtime or archive never satisfies exact 26.5 selection.
        assert_eq!(
            simulator_runtime_readiness(Some(&snap), RECOMMENDED_IOS_RUNTIME_X86_64, true),
            SimulatorRuntimeReadiness::NotInstalled
        );
        assert_eq!(
            simulator_runtime_readiness(Some(&snap), RECOMMENDED_IOS_RUNTIME_X86_64, false),
            SimulatorRuntimeReadiness::NotInstalled
        );

        // Only explicit 27.x wildcards match the 27.* family, excluding 270.* lookalikes.
        snap.native_sim_runtimes.push(test_sim_runtime(
            "com.apple.CoreSimulator.SimRuntime.iOS-270-0",
            "iOS 270.0",
            "270.0",
            "iOS",
            true,
        ));
        assert_eq!(
            simulator_runtime_readiness(Some(&snap), "27.x", true),
            SimulatorRuntimeReadiness::NotInstalled
        );
        snap.apple_artifacts
            .push(test_dmg_artifact("iOS_27.2_Simulator_Runtime.dmg", "27.2"));
        assert_eq!(
            simulator_runtime_readiness(Some(&snap), "27.2", false),
            SimulatorRuntimeReadiness::SavedArchive
        );
        snap.native_sim_runtimes.push(test_sim_runtime(
            "com.apple.CoreSimulator.SimRuntime.iOS-27-1",
            "iOS 27.1",
            "27.1",
            "iOS",
            true,
        ));
        assert_eq!(
            simulator_runtime_readiness(Some(&snap), "27.1", true),
            SimulatorRuntimeReadiness::Installed
        );
        assert_eq!(
            simulator_runtime_readiness(Some(&snap), "27.x", true),
            SimulatorRuntimeReadiness::Installed
        );
    }
}
