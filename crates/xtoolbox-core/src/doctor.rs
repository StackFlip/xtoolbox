//! Fast (`< 2 s`) host, OCI engine, and toolbox diagnostics (ADR-001..004).
//!
//! Performs zero slow VM or container boots: inspects `/dev/fuse` for `xtool`
//! `AppImage`, probes `podman --version` / `docker info` with bounded timeout,
//! scans `DATA/runtimes` for prepared iOS runtimes, and reads `~/.config/xtool`
//! and `~/.swiftpm` strictly read-only.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::apple_compat::{
    CompatErrorCode, MacSetupRequest, ProvisionArtifactAction, bundled_compat_matrix,
    effective_matrix, resolve_macos_plan,
};
use crate::apple_store::{DEFAULT_DISK_SPACE_FLOOR_BYTES, available_disk_space_bytes};
use crate::config::ToolboxConfig;
use crate::installer::collect_compat_warnings;
use crate::macos_host::{MacHostSnapshot, probe_macos_host};
use crate::manifest::{ComponentId, PRODUCTION_MINISIGN_PUBKEY, load_cached_manifest};
use crate::paths::ToolboxPaths;
use crate::store::ComponentStore;
use crate::xsim::{
    EngineSelection, detect_host_distro, discover_ios_runtimes, install_plan_for_distro,
    probe_host_engines, resolve_engine,
};

/// Maximum `PATH` entries inspected when searching for external binaries.
pub const PATH_ENTRIES_MAX: usize = 256;

/// Maximum top-level entries counted when inspecting read-only upstream directories.
pub const UPSTREAM_DIR_SCAN_MAX: usize = 1_024;

/// Default Linux FUSE device node used by `xtool` `AppImage` direct mounting.
pub const DEFAULT_FUSE_DEVICE: &str = "/dev/fuse";

/// Default `usbmuxd` socket paths inspected on Linux hosts.
pub const DEFAULT_USBMUXD_SOCKETS: [&str; 2] = ["/var/run/usbmuxd", "/run/usbmuxd"];

/// Outcome severity for a single [`DoctorCheck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    /// Check passed with no issues.
    Ok,
    /// Optional capability missing or non-fatal fallback active.
    Warn,
    /// Actionable failure preventing reliable operation.
    Fail,
}

/// Structured diagnostic entry emitted by `xtoolbox doctor --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    /// Stable machine-readable check identifier.
    pub id: String,
    /// Severity level (`ok`, `warn`, or `fail`).
    pub status: CheckStatus,
    /// Concise single-line status summary.
    pub summary: String,
    /// Actionable remediation or diagnostic detail.
    pub detail: String,
}

/// Aggregated diagnostic report returned by [`run_doctor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// `true` when zero checks reported [`CheckStatus::Fail`].
    pub ok: bool,
    /// Host operating system (`std::env::consts::OS` or injected override).
    pub os: String,
    /// Host CPU architecture (`std::env::consts::ARCH` or injected override).
    pub arch: String,
    /// Ordered list of diagnostic checks.
    pub checks: Vec<DoctorCheck>,
}

/// Injectable environment context for [`run_doctor`] so tests stay offline and isolated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorContext {
    /// Resolved `xtoolbox` directory layout.
    pub paths: ToolboxPaths,
    /// User home directory used solely for read-only `.config/xtool` and `.swiftpm` inspection.
    pub user_home: Option<PathBuf>,
    /// `PATH` string used to search for `usbmuxd` and `aria2c`.
    pub path_env: Option<OsString>,
    /// Path checked for `xtool` `AppImage` FUSE direct-mount support.
    pub fuse_device_path: PathBuf,
    /// Candidate `usbmuxd` UNIX socket paths checked on Linux.
    pub usbmuxd_socket_paths: Vec<PathBuf>,
    /// Minimum free disk-space floor in bytes.
    pub disk_space_floor_bytes: u64,
    /// Minisign public key used to verify `CACHE/manifest.json`.
    pub manifest_pubkey: String,
    /// Permit loopback HTTP URLs inside cached test manifests.
    pub allow_loopback_http: bool,
    /// Host OS name.
    pub os: String,
    /// Host CPU architecture.
    pub arch: String,
    /// Optional read-only `macOS` host snapshot (`None` on Linux).
    pub macos_host: Option<MacHostSnapshot>,
}

impl DoctorContext {
    /// Captures a [`DoctorContext`] from the current process environment.
    #[expect(
        clippy::disallowed_methods,
        reason = "process-environment capture seam for DoctorContext"
    )]
    #[must_use]
    pub fn from_process(paths: ToolboxPaths) -> Self {
        let user_home = env::var_os("HOME").map(PathBuf::from);
        let macos_host = if env::consts::OS == "macos" {
            Some(probe_macos_host(user_home.as_deref(), paths.data_dir()))
        } else {
            None
        };
        Self {
            paths,
            user_home,
            path_env: env::var_os("PATH"),
            fuse_device_path: PathBuf::from(DEFAULT_FUSE_DEVICE),
            usbmuxd_socket_paths: DEFAULT_USBMUXD_SOCKETS.iter().map(PathBuf::from).collect(),
            disk_space_floor_bytes: DEFAULT_DISK_SPACE_FLOOR_BYTES,
            manifest_pubkey: PRODUCTION_MINISIGN_PUBKEY.to_owned(),
            allow_loopback_http: false,
            os: env::consts::OS.to_owned(),
            arch: env::consts::ARCH.to_owned(),
            macos_host,
        }
    }
}

/// Searches `path_env` (bounded to [`PATH_ENTRIES_MAX`]) for an executable named `binary_name`.
#[must_use]
pub fn find_executable_in_path(binary_name: &str, path_env: Option<&str>) -> Option<PathBuf> {
    let raw = path_env?;
    find_executable_in_os_path(binary_name, Some(std::ffi::OsStr::new(raw)))
}

/// Searches an [`std::ffi::OsStr`] `PATH` value for an executable named `binary_name`.
#[must_use]
pub fn find_executable_in_os_path(
    binary_name: &str,
    path_env: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    if binary_name.is_empty()
        || binary_name.contains('/')
        || binary_name.contains('\\')
        || binary_name == "."
        || binary_name == ".."
    {
        return None;
    }
    let raw = path_env?;
    for (idx, dir) in env::split_paths(raw).enumerate() {
        if idx >= PATH_ENTRIES_MAX {
            break;
        }
        let candidate = dir.join(binary_name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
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

#[cfg(unix)]
fn is_unix_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt as _;

    fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
}

#[cfg(not(unix))]
fn is_unix_socket(path: &Path) -> bool {
    path.exists()
}

/// Executes all fast host, container-engine, and toolbox diagnostic checks using `ctx`.
///
/// # Panics
///
/// Panics only if an internal check-count invariant is violated.
#[must_use]
pub fn run_doctor(ctx: &DoctorContext) -> DoctorReport {
    let mut checks = run_core_checks_concurrently(ctx);
    if ctx.os == "macos" {
        checks.extend(check_macos_diagnostics(ctx.macos_host.as_ref()));
        assert_eq!(checks.len(), 16);
    } else {
        assert_eq!(checks.len(), 11);
    }
    let ok = checks.iter().all(|check| check.status != CheckStatus::Fail);
    DoctorReport {
        ok,
        os: ctx.os.clone(),
        arch: ctx.arch.clone(),
        checks,
    }
}

fn join_check(
    handle: std::thread::ScopedJoinHandle<'_, DoctorCheck>,
    fallback_id: &'static str,
) -> DoctorCheck {
    handle.join().unwrap_or_else(|_panic| DoctorCheck {
        id: String::from(fallback_id),
        status: CheckStatus::Fail,
        summary: String::from("diagnostic probe panicked"),
        detail: String::from("internal thread error while running doctor check"),
    })
}

fn run_core_checks_concurrently(ctx: &DoctorContext) -> Vec<DoctorCheck> {
    std::thread::scope(|scope| {
        let disk = scope.spawn(|| check_disk_space(ctx));
        let fuse = scope.spawn(|| check_fuse_appimage(ctx));
        let usbmuxd = scope.spawn(|| check_usbmuxd(ctx));
        let aria2c = scope.spawn(|| check_aria2c(ctx));
        let xtool_state = scope.spawn(|| {
            check_upstream_dir(
                "upstream_xtool_state",
                ctx.user_home.as_deref(),
                ".config/xtool",
            )
        });
        let swiftpm_state = scope.spawn(|| {
            check_upstream_dir(
                "upstream_swiftpm_state",
                ctx.user_home.as_deref(),
                ".swiftpm",
            )
        });
        let components = scope.spawn(|| check_components(ctx));
        let compat = scope.spawn(|| check_compat(ctx));
        let engine = scope.spawn(|| check_container_engine(ctx));
        let xsim_runtime = scope.spawn(|| check_xsim_runtime(ctx));
        vec![
            check_os_arch(ctx),
            join_check(disk, "disk_space"),
            join_check(fuse, "fuse_appimage"),
            join_check(usbmuxd, "usbmuxd"),
            join_check(aria2c, "aria2c"),
            join_check(xtool_state, "upstream_xtool_state"),
            join_check(swiftpm_state, "upstream_swiftpm_state"),
            join_check(components, "components"),
            join_check(compat, "compat"),
            join_check(engine, "container_engine"),
            join_check(xsim_runtime, "xsim_runtime"),
        ]
    })
}

fn check_os_arch(ctx: &DoctorContext) -> DoctorCheck {
    let supported_os = matches!(ctx.os.as_str(), "linux" | "macos");
    let supported_arch = matches!(ctx.arch.as_str(), "x86_64" | "aarch64");
    if supported_os && supported_arch {
        DoctorCheck {
            id: String::from("os_arch"),
            status: CheckStatus::Ok,
            summary: format!("supported platform {}-{}", ctx.os, ctx.arch),
            detail: String::from("host OS and CPU architecture match published release targets"),
        }
    } else {
        DoctorCheck {
            id: String::from("os_arch"),
            status: CheckStatus::Warn,
            summary: format!("untested platform {}-{}", ctx.os, ctx.arch),
            detail: String::from("official manifests target linux/macos on x86_64 and aarch64"),
        }
    }
}

fn check_disk_space(ctx: &DoctorContext) -> DoctorCheck {
    use crate::downloader::format_bytes_human;

    let data_dir = ctx.paths.data_dir();
    match available_disk_space_bytes(data_dir) {
        Ok(avail) if avail >= ctx.disk_space_floor_bytes => DoctorCheck {
            id: String::from("disk_space"),
            status: CheckStatus::Ok,
            summary: format!(
                "{} available at {}",
                format_bytes_human(avail),
                data_dir.display()
            ),
            detail: format!(
                "meets safety floor of {}",
                format_bytes_human(ctx.disk_space_floor_bytes)
            ),
        },
        Ok(avail) => DoctorCheck {
            id: String::from("disk_space"),
            status: CheckStatus::Fail,
            summary: format!(
                "only {} free at {} (floor {})",
                format_bytes_human(avail),
                data_dir.display(),
                format_bytes_human(ctx.disk_space_floor_bytes)
            ),
            detail: String::from("free space or set XTOOLBOX_DATA_DIR to a larger filesystem"),
        },
        Err(err) => DoctorCheck {
            id: String::from("disk_space"),
            status: CheckStatus::Fail,
            summary: format!("failed to inspect disk space for {}", data_dir.display()),
            detail: err.to_string(),
        },
    }
}

fn check_fuse_appimage(ctx: &DoctorContext) -> DoctorCheck {
    if ctx.os == "macos" {
        return DoctorCheck {
            id: String::from("fuse_appimage"),
            status: CheckStatus::Ok,
            summary: String::from("not required on macOS"),
            detail: String::from("AppImage FUSE mount applies only to Linux xtool AppImages"),
        };
    }
    if ctx.fuse_device_path.exists() {
        DoctorCheck {
            id: String::from("fuse_appimage"),
            status: CheckStatus::Ok,
            summary: format!(
                "{} present for direct xtool AppImage mount",
                ctx.fuse_device_path.display()
            ),
            detail: String::from("xtool AppImage runs without extract-and-run overhead"),
        }
    } else {
        DoctorCheck {
            id: String::from("fuse_appimage"),
            status: CheckStatus::Warn,
            summary: format!(
                "{} unavailable; xtool AppImage will use APPIMAGE_EXTRACT_AND_RUN=1",
                ctx.fuse_device_path.display()
            ),
            detail: String::from("xtoolbox automatically enables APPIMAGE_EXTRACT_AND_RUN=1"),
        }
    }
}

pub(crate) fn usbmuxd_available(ctx: &DoctorContext) -> bool {
    ctx.os == "macos"
        || ctx
            .usbmuxd_socket_paths
            .iter()
            .any(|path| is_unix_socket(path))
        || find_executable_in_os_path("usbmuxd", ctx.path_env.as_deref()).is_some()
}

fn check_usbmuxd(ctx: &DoctorContext) -> DoctorCheck {
    if ctx.os == "macos" {
        return DoctorCheck {
            id: String::from("usbmuxd"),
            status: CheckStatus::Ok,
            summary: String::from("provided natively by macOS"),
            detail: String::from("system usbmuxd service manages USB iOS devices"),
        };
    }
    let bin = find_executable_in_os_path("usbmuxd", ctx.path_env.as_deref());
    let sock = ctx
        .usbmuxd_socket_paths
        .iter()
        .find(|path| is_unix_socket(path));
    match (bin, sock) {
        (Some(bin_path), Some(sock_path)) => DoctorCheck {
            id: String::from("usbmuxd"),
            status: CheckStatus::Ok,
            summary: format!("usbmuxd ready (socket {})", sock_path.display()),
            detail: format!("binary at {}", bin_path.display()),
        },
        (Some(bin_path), None) => DoctorCheck {
            id: String::from("usbmuxd"),
            status: CheckStatus::Warn,
            summary: format!(
                "usbmuxd installed at {} (socket inactive)",
                bin_path.display()
            ),
            detail: String::from("start usbmuxd service before deploying over USB"),
        },
        (None, Some(sock_path)) => DoctorCheck {
            id: String::from("usbmuxd"),
            status: CheckStatus::Ok,
            summary: format!("usbmuxd socket active at {}", sock_path.display()),
            detail: String::from("socket reachable for physical iOS device connections"),
        },
        (None, None) => DoctorCheck {
            id: String::from("usbmuxd"),
            status: CheckStatus::Warn,
            summary: String::from("usbmuxd binary and socket not found"),
            detail: String::from("install usbmuxd if deploying builds to USB iOS devices"),
        },
    }
}

fn check_aria2c(ctx: &DoctorContext) -> DoctorCheck {
    match find_executable_in_os_path("aria2c", ctx.path_env.as_deref()) {
        Some(path) => DoctorCheck {
            id: String::from("aria2c"),
            status: CheckStatus::Ok,
            summary: format!("aria2c found at {}", path.display()),
            detail: String::from("Apple catalog downloads use the native HTTP Range verifier"),
        },
        None => DoctorCheck {
            id: String::from("aria2c"),
            status: CheckStatus::Warn,
            summary: String::from(
                "aria2c not on PATH; Apple catalog downloads use the native HTTP Range verifier",
            ),
            detail: String::from(
                "built-in pure-Rust multi-connection Range engine remains available",
            ),
        },
    }
}

fn check_upstream_dir(id: &str, user_home: Option<&Path>, rel: &str) -> DoctorCheck {
    let Some(home) = user_home else {
        return DoctorCheck {
            id: String::from(id),
            status: CheckStatus::Warn,
            summary: String::from("HOME unset; skipped upstream state check"),
            detail: format!("cannot locate ~/{rel} without HOME"),
        };
    };
    let target = home.join(rel);
    match fs::symlink_metadata(&target) {
        Ok(meta) if meta.is_dir() => {
            let entry_count = fs::read_dir(&target).map_or(0, |iter| {
                iter.take(UPSTREAM_DIR_SCAN_MAX.saturating_add(1)).count()
            });
            let count_label = if entry_count > UPSTREAM_DIR_SCAN_MAX {
                format!("{UPSTREAM_DIR_SCAN_MAX}+")
            } else {
                entry_count.to_string()
            };
            DoctorCheck {
                id: String::from(id),
                status: CheckStatus::Ok,
                summary: format!("present at {} ({count_label} entries)", target.display()),
                detail: String::from("inspected strictly read-only"),
            }
        }
        Ok(_) => DoctorCheck {
            id: String::from(id),
            status: CheckStatus::Warn,
            summary: format!("{} exists but is not a directory", target.display()),
            detail: String::from("inspected strictly read-only"),
        },
        Err(_) => DoctorCheck {
            id: String::from(id),
            status: CheckStatus::Ok,
            summary: format!("{} not initialized yet", target.display()),
            detail: String::from("will be created by upstream tool on first use (read-only check)"),
        },
    }
}

fn check_components(ctx: &DoctorContext) -> DoctorCheck {
    let store = ComponentStore::new(&ctx.paths);
    let mut active_parts = Vec::new();
    let mut missing = Vec::new();
    for id in [
        ComponentId::Xtoolbox,
        ComponentId::Xtool,
        ComponentId::Swift,
    ] {
        match store.active_version(id) {
            Ok(Some(ver)) => active_parts.push(format!("{}={ver}", id.as_str())),
            Ok(None) => missing.push(id.as_str()),
            Err(err) => {
                return DoctorCheck {
                    id: String::from("components"),
                    status: CheckStatus::Fail,
                    summary: format!("failed reading active {} pointer", id.as_str()),
                    detail: err.to_string(),
                };
            }
        }
    }
    let xdev_installed = match store.active_version(ComponentId::Xdev) {
        Ok(Some(ver)) => {
            active_parts.push(format!("xdev={ver}"));
            true
        }
        Ok(None) => {
            active_parts.push(String::from("xdev=not installed"));
            false
        }
        Err(err) => {
            return DoctorCheck {
                id: String::from("components"),
                status: CheckStatus::Fail,
                summary: String::from("failed reading active xdev pointer"),
                detail: err.to_string(),
            };
        }
    };
    if missing.is_empty() {
        let detail = if xdev_installed {
            String::from("all core components have active verified installations")
        } else {
            String::from("core tools active; install sibling helper with 'xtoolbox install xdev'")
        };
        DoctorCheck {
            id: String::from("components"),
            status: CheckStatus::Ok,
            summary: format!("active components: {}", active_parts.join(", ")),
            detail,
        }
    } else {
        DoctorCheck {
            id: String::from("components"),
            status: CheckStatus::Warn,
            summary: format!(
                "missing active components: {} ({})",
                missing.join(", "),
                active_parts.join(", ")
            ),
            detail: String::from(
                "run 'xtoolbox setup --install' or 'xtoolbox install <component>'",
            ),
        }
    }
}

fn check_compat(ctx: &DoctorContext) -> DoctorCheck {
    let manifest =
        match load_cached_manifest(&ctx.paths, &ctx.manifest_pubkey, ctx.allow_loopback_http) {
            Ok(Some(m)) => m,
            Ok(None) => {
                return DoctorCheck {
                    id: String::from("compat"),
                    status: CheckStatus::Ok,
                    summary: String::from("no cached manifest yet"),
                    detail: String::from(
                        "run 'xtoolbox update --check' to cache signed compat rules",
                    ),
                };
            }
            Err(err) => {
                return DoctorCheck {
                    id: String::from("compat"),
                    status: CheckStatus::Fail,
                    summary: String::from("cached manifest failed verification"),
                    detail: err.to_string(),
                };
            }
        };

    match manifest.cached_channel_warning(&ctx.paths) {
        Ok(None) => {}
        Ok(Some(detail)) => {
            return DoctorCheck {
                id: String::from("compat"),
                status: CheckStatus::Warn,
                summary: String::from("cached manifest channel mismatch"),
                detail,
            };
        }
        Err(err) => {
            return DoctorCheck {
                id: String::from("compat"),
                status: CheckStatus::Fail,
                summary: String::from("failed to read the configured channel"),
                detail: err.to_string(),
            };
        }
    }

    let store = ComponentStore::new(&ctx.paths);
    match collect_compat_warnings(store, &manifest) {
        Ok(warnings) if warnings.is_empty() => DoctorCheck {
            id: String::from("compat"),
            status: CheckStatus::Ok,
            summary: String::from("no compatibility warnings"),
            detail: format!(
                "evaluated against {} channel manifest",
                manifest.channel.as_str()
            ),
        },
        Ok(warnings) => DoctorCheck {
            id: String::from("compat"),
            status: CheckStatus::Warn,
            summary: format!("{} compatibility warning(s)", warnings.len()),
            detail: warnings.join("; "),
        },
        Err(err) => DoctorCheck {
            id: String::from("compat"),
            status: CheckStatus::Fail,
            summary: String::from("failed to evaluate compatibility matrix"),
            detail: err.to_string(),
        },
    }
}

fn check_container_engine(ctx: &DoctorContext) -> DoctorCheck {
    if ctx.os == "macos" {
        return DoctorCheck {
            id: String::from("container_engine"),
            status: CheckStatus::Ok,
            summary: String::from("not required on macOS"),
            detail: String::from("macOS dispatches simctl directly to xcrun simctl"),
        };
    }
    let configured = match ToolboxConfig::load(&ctx.paths) {
        Ok(cfg) => cfg.container_engine,
        Err(err) => {
            return DoctorCheck {
                id: String::from("container_engine"),
                status: CheckStatus::Fail,
                summary: String::from("failed reading configured container_engine"),
                detail: err.to_string(),
            };
        }
    };
    let probe = probe_host_engines(ctx.path_env.as_deref());
    let plan = install_plan_for_distro(detect_host_distro());
    match resolve_engine(None, None, configured, probe) {
        EngineSelection::UseEngine(eng) => DoctorCheck {
            id: String::from("container_engine"),
            status: CheckStatus::Ok,
            summary: format!("OCI engine ready ({})", eng.as_str()),
            detail: format!(
                "podman={}, docker={}, deps={}",
                probe.podman_available, probe.docker_daemon_reachable, plan.debian_depends
            ),
        },
        EngineSelection::PromptUseDockerOrInstallPodman => DoctorCheck {
            id: String::from("container_engine"),
            status: CheckStatus::Warn,
            summary: String::from("podman missing while docker daemon is reachable"),
            detail: String::from("run 'xtoolbox setup --engine docker' or install podman"),
        },
        EngineSelection::PromptInstallPodman => {
            let cmd_hint = if plan.cli_sudo_argv.is_empty() {
                String::from("install podman or docker via your package manager")
            } else {
                format!("run '{}'", plan.cli_sudo_argv.join(" "))
            };
            DoctorCheck {
                id: String::from("container_engine"),
                status: CheckStatus::Warn,
                summary: String::from("neither podman nor docker daemon detected"),
                detail: format!("{cmd_hint} (polkit: {})", plan.polkit_action),
            }
        }
    }
}

fn check_xsim_runtime_macos(macos_host: Option<&MacHostSnapshot>) -> DoctorCheck {
    if let Some(snapshot) = macos_host {
        if let Some(xcode) = snapshot.active_xcode() {
            return DoctorCheck {
                id: String::from("xsim_runtime"),
                status: CheckStatus::Ok,
                summary: format!("native xcrun simctl via Xcode {}", xcode.version),
                detail: format!(
                    "xtoolbox simctl passes through to {} (iOS SDK {})",
                    xcode.path.display(),
                    xcode.bundled_ios_sdk
                ),
            };
        }
        return DoctorCheck {
            id: String::from("xsim_runtime"),
            status: CheckStatus::Warn,
            summary: String::from("native xcrun simctl requires an active Xcode.app"),
            detail: xcode_remediation(snapshot),
        };
    }
    DoctorCheck {
        id: String::from("xsim_runtime"),
        status: CheckStatus::Ok,
        summary: String::from("native xcrun simctl available on macOS"),
        detail: String::from("xtoolbox simctl passes through to Apple xcrun simctl"),
    }
}

fn check_xsim_runtime(ctx: &DoctorContext) -> DoctorCheck {
    if ctx.os == "macos" {
        return check_xsim_runtime_macos(ctx.macos_host.as_ref());
    }
    let store = ComponentStore::new(&ctx.paths);
    let xsim_ver = match store.active_version(ComponentId::Xsim) {
        Ok(ver) => ver,
        Err(err) => {
            return DoctorCheck {
                id: String::from("xsim_runtime"),
                status: CheckStatus::Fail,
                summary: String::from("corrupt active xsim pointer"),
                detail: err.to_string(),
            };
        }
    };
    let runtimes = discover_ios_runtimes(&ctx.paths).unwrap_or_default();
    match (xsim_ver, runtimes.len()) {
        (Some(ver), 0) => DoctorCheck {
            id: String::from("xsim_runtime"),
            status: CheckStatus::Warn,
            summary: format!("xsim={ver}, prepared_runtimes=0 (no prepared iOS simulator runtime)"),
            detail: String::from(
                "download a runtime with 'xtoolbox apple download <ver> --kind simulator' and add it with 'xtoolbox simctl runtime add <dmg>'",
            ),
        },
        (Some(ver), rt_count) => DoctorCheck {
            id: String::from("xsim_runtime"),
            status: CheckStatus::Ok,
            summary: format!("xsim={ver}, prepared_runtimes={rt_count}"),
            detail: format!("XSIM_RUNTIMES_DIR={}", ctx.paths.runtimes_dir().display()),
        },
        (None, 0) => DoctorCheck {
            id: String::from("xsim_runtime"),
            status: CheckStatus::Warn,
            summary: String::from("xsim not installed (prepared_runtimes=0)"),
            detail: String::from(
                "install with 'xtoolbox install xsim', then run 'xtoolbox apple download <ver> --kind simulator' and 'xtoolbox simctl runtime add <dmg>'",
            ),
        },
        (None, rt_count) => DoctorCheck {
            id: String::from("xsim_runtime"),
            status: CheckStatus::Warn,
            summary: format!("xsim not installed (prepared_runtimes={rt_count})"),
            detail: String::from("run 'xtoolbox install xsim' to enable Linux simctl"),
        },
    }
}

fn check_macos_diagnostics(snapshot: Option<&MacHostSnapshot>) -> [DoctorCheck; 5] {
    [
        check_macos_host_info(snapshot),
        check_rosetta_status(snapshot),
        check_xcode_installation(snapshot),
        check_macos_sim_runtimes(snapshot),
        check_macos_compat_plan(snapshot),
    ]
}

fn check_macos_host_info(snapshot: Option<&MacHostSnapshot>) -> DoctorCheck {
    let Some(snap) = snapshot else {
        return DoctorCheck {
            id: String::from("macos_host"),
            status: CheckStatus::Warn,
            summary: String::from("macOS host probe snapshot unavailable"),
            detail: String::from("host version and installed Xcode bundles were not probed"),
        };
    };
    let Some(ver) = &snap.macos_version else {
        return DoctorCheck {
            id: String::from("macos_host"),
            status: CheckStatus::Warn,
            summary: format!(
                "could not determine macOS version (arch {})",
                snap.physical_arch
            ),
            detail: snap.probe_notes.join("; "),
        };
    };
    let build = snap.macos_build.as_deref().unwrap_or("unknown");
    let mode_note = if snap.command_line_tools_only {
        "CommandLineTools active without Xcode.app"
    } else if snap.active_developer_dir.is_some() {
        "developer directory configured"
    } else {
        "no active developer directory configured"
    };
    DoctorCheck {
        id: String::from("macos_host"),
        status: CheckStatus::Ok,
        summary: format!("macOS {ver} ({build}) on physical {}", snap.physical_arch),
        detail: if snap.probe_notes.is_empty() {
            mode_note.to_owned()
        } else {
            format!("{mode_note}; {}", snap.probe_notes.join("; "))
        },
    }
}

fn check_rosetta_status(snapshot: Option<&MacHostSnapshot>) -> DoctorCheck {
    let Some(snap) = snapshot else {
        return DoctorCheck {
            id: String::from("rosetta"),
            status: CheckStatus::Ok,
            summary: String::from("Rosetta translation probe skipped"),
            detail: String::from("host snapshot unavailable"),
        };
    };
    if snap.running_under_rosetta {
        DoctorCheck {
            id: String::from("rosetta"),
            status: CheckStatus::Warn,
            summary: String::from("running x86_64 binary under Rosetta on Apple Silicon"),
            detail: String::from(
                "reinstall the native macos-aarch64 xtoolbox binary for native arm64 builds",
            ),
        }
    } else {
        DoctorCheck {
            id: String::from("rosetta"),
            status: CheckStatus::Ok,
            summary: format!(
                "native {} process on physical {}",
                snap.process_arch, snap.physical_arch
            ),
            detail: String::from("no Rosetta 2 binary translation active"),
        }
    }
}

fn xcode_remediation(snapshot: &MacHostSnapshot) -> String {
    if snapshot.installed_xcodes.is_empty() {
        String::from(
            "preview compatible versions with 'xtoolbox setup --dry-run', then install Xcode from the Mac App Store or Apple Developer Downloads",
        )
    } else {
        String::from(
            "check compatibility with 'xtoolbox setup --dry-run', then select Xcode with 'sudo xcode-select --switch /path/to/Xcode.app/Contents/Developer'",
        )
    }
}

fn check_xcode_installation(snapshot: Option<&MacHostSnapshot>) -> DoctorCheck {
    let Some(snap) = snapshot else {
        return DoctorCheck {
            id: String::from("xcode_installation"),
            status: CheckStatus::Warn,
            summary: String::from("Xcode discovery skipped (no macOS host snapshot)"),
            detail: String::from("run 'xtoolbox setup --dry-run' on macOS to inspect Xcode.app"),
        };
    };
    if let Some(active) = snap.active_xcode() {
        return DoctorCheck {
            id: String::from("xcode_installation"),
            status: CheckStatus::Ok,
            summary: format!(
                "Xcode {} ({}) active (iOS SDK {})",
                active.version, active.build, active.bundled_ios_sdk
            ),
            detail: active.path.display().to_string(),
        };
    }
    if !snap.installed_xcodes.is_empty() {
        return DoctorCheck {
            id: String::from("xcode_installation"),
            status: CheckStatus::Warn,
            summary: format!(
                "{} Xcode bundle(s) found but none active via xcode-select -p",
                snap.installed_xcodes.len()
            ),
            detail: xcode_remediation(snap),
        };
    }
    DoctorCheck {
        id: String::from("xcode_installation"),
        status: CheckStatus::Warn,
        summary: if snap.command_line_tools_only {
            String::from("CommandLineTools installed without full Xcode.app")
        } else {
            String::from("no Xcode.app installation detected")
        },
        detail: xcode_remediation(snap),
    }
}

fn check_macos_sim_runtimes(snapshot: Option<&MacHostSnapshot>) -> DoctorCheck {
    let Some(snap) = snapshot else {
        return DoctorCheck {
            id: String::from("macos_sim_runtimes"),
            status: CheckStatus::Warn,
            summary: String::from("Simulator runtime discovery skipped"),
            detail: String::from("no macOS host snapshot available"),
        };
    };
    if snap.active_xcode().is_none() {
        return DoctorCheck {
            id: String::from("macos_sim_runtimes"),
            status: CheckStatus::Warn,
            summary: String::from("Simulator runtimes uninspected without active Xcode.app"),
            detail: xcode_remediation(snap),
        };
    }
    let ready_versions: Vec<String> = snap
        .installed_runtimes
        .iter()
        .filter(|rt| rt.ready && rt.platform.eq_ignore_ascii_case("iOS"))
        .map(|rt| format!("iOS {} ({})", rt.version, rt.build))
        .collect();
    if ready_versions.is_empty() {
        DoctorCheck {
            id: String::from("macos_sim_runtimes"),
            status: CheckStatus::Warn,
            summary: String::from("no Ready iOS Simulator runtimes registered"),
            detail: String::from(
                "preview the plan with 'xtoolbox setup --dry-run', then run 'xcodebuild -downloadPlatform iOS' to download the iOS Simulator runtime",
            ),
        }
    } else {
        DoctorCheck {
            id: String::from("macos_sim_runtimes"),
            status: CheckStatus::Ok,
            summary: format!("{} Ready iOS runtime(s)", ready_versions.len()),
            detail: ready_versions.join(", "),
        }
    }
}

fn check_macos_compat_plan(snapshot: Option<&MacHostSnapshot>) -> DoctorCheck {
    let bundled = match bundled_compat_matrix() {
        Ok(m) => effective_matrix(m, None),
        Err(err) => {
            return DoctorCheck {
                id: String::from("macos_compat_plan"),
                status: CheckStatus::Fail,
                summary: String::from("corrupt embedded compatibility.json"),
                detail: err.to_string(),
            };
        }
    };
    let Some(snap) = snapshot else {
        return DoctorCheck {
            id: String::from("macos_compat_plan"),
            status: CheckStatus::Warn,
            summary: String::from("compatibility plan skipped without macOS snapshot"),
            detail: format!("embedded compatibility.json seq {}", bundled.sequence),
        };
    };
    let Ok(facts) = snap.to_host_facts() else {
        return DoctorCheck {
            id: String::from("macos_compat_plan"),
            status: CheckStatus::Warn,
            summary: String::from("compatibility plan skipped (host macOS version missing)"),
            detail: format!("embedded compatibility.json seq {}", bundled.sequence),
        };
    };
    match resolve_macos_plan(
        &bundled,
        &facts,
        &snap.installed_xcodes,
        &snap.installed_runtimes,
        &MacSetupRequest::default(),
    ) {
        Ok(plan) => format_compat_plan_ok(&plan),
        Err(err) => DoctorCheck {
            id: String::from("macos_compat_plan"),
            status: CheckStatus::Warn,
            summary: format!(
                "compat check [{}]: {}",
                compat_error_label(err.code),
                err.message
            ),
            detail: err.remediation.join("; "),
        },
    }
}

fn format_compat_plan_ok(plan: &crate::apple_compat::MacProvisionPlan) -> DoctorCheck {
    let xc_tag = artifact_action_label(plan.xcode_action);
    let rt_tag = artifact_action_label(plan.runtime_action);
    if plan.warnings.is_empty() {
        return DoctorCheck {
            id: String::from("macos_compat_plan"),
            status: CheckStatus::Ok,
            summary: format!(
                "plan Xcode {} ({xc_tag}) + iOS {} ({rt_tag})",
                plan.selected_xcode_version, plan.selected_runtime_version
            ),
            detail: format!("offline compatibility matrix seq {}", plan.matrix_sequence),
        };
    }
    let warn_msg: Vec<&str> = plan.warnings.iter().map(|w| w.message.as_str()).collect();
    DoctorCheck {
        id: String::from("macos_compat_plan"),
        status: CheckStatus::Warn,
        summary: format!(
            "plan Xcode {} + iOS {} ({} warning(s))",
            plan.selected_xcode_version,
            plan.selected_runtime_version,
            plan.warnings.len()
        ),
        detail: warn_msg.join("; "),
    }
}

const fn artifact_action_label(action: ProvisionArtifactAction) -> &'static str {
    match action {
        ProvisionArtifactAction::ReuseInstalled => "reuse",
        ProvisionArtifactAction::DownloadAndInstall => "install",
    }
}

const fn compat_error_label(code: CompatErrorCode) -> &'static str {
    match code {
        CompatErrorCode::HostMacosTooOld => "host_macos_too_old",
        CompatErrorCode::UnknownHostMacosMajor => "unknown_host_macos_major",
        CompatErrorCode::RuntimeRequiresNewerMacos => "runtime_requires_newer_macos",
        CompatErrorCode::XcodeIncompatibleWithHost => "xcode_incompatible_with_host",
        CompatErrorCode::NoVerifiedCombination => "no_verified_combination",
        CompatErrorCode::UnknownXcode => "unknown_xcode",
        CompatErrorCode::UnknownRuntime => "unknown_runtime",
        CompatErrorCode::InsufficientDiskSpace => "insufficient_disk_space",
        CompatErrorCode::InvalidInput => "invalid_input",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::EnvSnapshot;
    use tempfile::TempDir;

    fn make_isolated_ctx(dir: &TempDir) -> DoctorContext {
        let home = dir.path().join("fake-home");
        fs::create_dir_all(&home).unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().join("toolbox-home")),
            ..EnvSnapshot::default()
        })
        .unwrap();
        DoctorContext {
            paths,
            user_home: Some(home),
            path_env: Some(OsString::new()),
            fuse_device_path: dir.path().join("no-fuse"),
            usbmuxd_socket_paths: vec![dir.path().join("no-usbmuxd")],
            disk_space_floor_bytes: 1_024,
            manifest_pubkey: PRODUCTION_MINISIGN_PUBKEY.to_owned(),
            allow_loopback_http: false,
            os: String::from("linux"),
            arch: String::from("x86_64"),
            macos_host: None,
        }
    }

    #[test]
    fn compat_warns_on_channel_mismatch() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let mut ctx = make_isolated_ctx(&dir);
        ctx.manifest_pubkey = crate::manifest::tests::write_signed_cache(&ctx.paths)?;
        let mut config = ToolboxConfig {
            channel: Some(crate::manifest::Channel::Stable),
            ..ToolboxConfig::default()
        };
        config.save(&ctx.paths)?;
        assert_eq!(check_compat(&ctx).status, CheckStatus::Ok);
        config.channel = Some(crate::manifest::Channel::Nightly);
        config.save(&ctx.paths)?;
        let check = check_compat(&ctx);
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("stable"));
        assert!(check.detail.contains("nightly"));
        assert!(check.detail.contains("xtoolbox update --check"));
        Ok(())
    }

    #[test]
    fn compat_fails_on_tampered_or_incomplete_cache() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let mut ctx = make_isolated_ctx(&dir);
        ctx.manifest_pubkey = crate::manifest::tests::write_signed_cache(&ctx.paths)?;
        fs::write(ctx.paths.manifest_cache_path(), b"tampered")?;
        assert_eq!(check_compat(&ctx).status, CheckStatus::Fail);
        fs::remove_file(ctx.paths.manifest_cache_path())?;
        assert_eq!(check_compat(&ctx).status, CheckStatus::Fail);
        Ok(())
    }

    #[test]
    fn doctor_enforces_hard_boundary_and_stays_read_only() {
        let dir = TempDir::new().unwrap();
        let ctx = make_isolated_ctx(&dir);
        let fake_home = ctx.user_home.as_ref().unwrap();

        let report = run_doctor(&ctx);
        assert!(report.ok);
        assert_eq!(report.checks.len(), 11);
        assert!(!fake_home.join(".config/xtool").exists());
        assert!(!fake_home.join(".swiftpm").exists());

        let json_lower = serde_json::to_string(&report).unwrap().to_ascii_lowercase();
        for forbidden in ["darling", "vulkan", "lavapipe"] {
            assert!(
                !json_lower.contains(forbidden),
                "doctor JSON leaked forbidden term {forbidden}"
            );
        }
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "container_engine")
                .unwrap()
                .status,
            CheckStatus::Warn
        );
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "xsim_runtime")
                .unwrap()
                .status,
            CheckStatus::Warn
        );

        let fuse = report
            .checks
            .iter()
            .find(|c| c.id == "fuse_appimage")
            .unwrap();
        assert_eq!(fuse.status, CheckStatus::Warn);
        assert!(fuse.summary.contains("APPIMAGE_EXTRACT_AND_RUN=1"));
    }

    #[cfg(unix)]
    #[test]
    fn doctor_detects_executables_sockets_and_disk_space_failures() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = TempDir::new().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        for tool in ["aria2c", "usbmuxd"] {
            let tool_path = bin_dir.join(tool);
            fs::write(&tool_path, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(&tool_path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let fuse = dir.path().join("dev-fuse");
        let fake_file_sock = dir.path().join("not-a-sock");
        let real_sock = dir.path().join("usbmuxd.sock");
        fs::write(&fuse, b"").unwrap();
        fs::write(&fake_file_sock, b"").unwrap();
        let _listener = UnixListener::bind(&real_sock).unwrap();

        let mut ctx = make_isolated_ctx(&dir);
        ctx.path_env = Some(bin_dir.into_os_string());
        ctx.fuse_device_path = fuse;
        ctx.usbmuxd_socket_paths = vec![fake_file_sock.clone()];
        ctx.disk_space_floor_bytes = u64::MAX;

        let report_fake_sock = run_doctor(&ctx);
        assert_eq!(
            report_fake_sock
                .checks
                .iter()
                .find(|c| c.id == "usbmuxd")
                .unwrap()
                .status,
            CheckStatus::Warn
        );

        ctx.usbmuxd_socket_paths = vec![fake_file_sock, real_sock];
        let report = run_doctor(&ctx);
        assert!(!report.ok);
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "usbmuxd")
                .unwrap()
                .status,
            CheckStatus::Ok
        );
        let aria2c = report.checks.iter().find(|c| c.id == "aria2c").unwrap();
        assert_eq!(aria2c.status, CheckStatus::Ok);
        assert!(aria2c.detail.contains("native HTTP Range verifier"));
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "fuse_appimage")
                .unwrap()
                .status,
            CheckStatus::Ok
        );
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "disk_space")
                .unwrap()
                .status,
            CheckStatus::Fail
        );
    }

    #[test]
    fn doctor_reports_macos_rosetta_clt_only_and_old_host() {
        use crate::macos_host::COMMAND_LINE_TOOLS_DEV_DIR;

        let dir = TempDir::new().unwrap();
        let mut ctx = make_isolated_ctx(&dir);
        ctx.os = String::from("macos");
        ctx.arch = String::from("x86_64");
        ctx.disk_space_floor_bytes = 1_024;
        ctx.macos_host = Some(MacHostSnapshot {
            macos_version: Some(String::from("15.6.1")),
            macos_build: Some(String::from("24G90")),
            product_name: Some(String::from("macOS")),
            physical_arch: String::from("arm64"),
            process_arch: String::from("x86_64"),
            running_under_rosetta: true,
            active_developer_dir: Some(PathBuf::from(COMMAND_LINE_TOOLS_DEV_DIR)),
            command_line_tools_only: true,
            installed_xcodes: Vec::new(),
            installed_runtimes: Vec::new(),
            available_disk_bytes: Some(80 * 1024 * 1024 * 1024),
            probe_notes: Vec::new(),
        });

        let find_status =
            |rep: &DoctorReport, id: &str| rep.checks.iter().find(|c| c.id == id).unwrap().status;

        let clt_report = run_doctor(&ctx);
        assert!(clt_report.ok);
        assert_eq!(clt_report.checks.len(), 16);
        assert_eq!(find_status(&clt_report, "macos_host"), CheckStatus::Ok);
        assert_eq!(find_status(&clt_report, "rosetta"), CheckStatus::Warn);
        assert_eq!(
            find_status(&clt_report, "xcode_installation"),
            CheckStatus::Warn
        );
        assert_eq!(
            find_status(&clt_report, "macos_sim_runtimes"),
            CheckStatus::Warn
        );
        assert_eq!(find_status(&clt_report, "xsim_runtime"), CheckStatus::Warn);
        let missing = check_xcode_installation(ctx.macos_host.as_ref());
        assert!(missing.detail.contains("xtoolbox setup --dry-run"));
        assert!(missing.detail.contains("App Store"));
        assert!(
            check_xsim_runtime(&ctx)
                .detail
                .contains("xtoolbox setup --dry-run")
        );
        let compat_rosetta = clt_report
            .checks
            .iter()
            .find(|c| c.id == "macos_compat_plan")
            .unwrap();
        assert_eq!(compat_rosetta.status, CheckStatus::Warn);
        assert!(compat_rosetta.detail.contains("Rosetta 2"));

        if let Some(snap) = ctx.macos_host.as_mut() {
            snap.macos_version = Some(String::from("14.5"));
        }
        let old_report = run_doctor(&ctx);
        assert!(old_report.ok);
        let compat = old_report
            .checks
            .iter()
            .find(|c| c.id == "macos_compat_plan")
            .unwrap();
        assert_eq!(compat.status, CheckStatus::Warn);
        assert!(compat.summary.contains("host_macos_too_old"));
    }

    #[test]
    fn doctor_reports_macos_ready_xcode_and_runtime() {
        use crate::apple_compat::{InstalledRuntimeSummary, InstalledXcodeSummary};

        let dir = TempDir::new().unwrap();
        let mut ctx = make_isolated_ctx(&dir);
        ctx.os = String::from("macos");
        ctx.arch = String::from("aarch64");
        ctx.disk_space_floor_bytes = 1_024;
        ctx.macos_host = Some(MacHostSnapshot {
            macos_version: Some(String::from("26.4")),
            macos_build: Some(String::from("25E210")),
            product_name: Some(String::from("macOS")),
            physical_arch: String::from("arm64"),
            process_arch: String::from("aarch64"),
            running_under_rosetta: false,
            active_developer_dir: Some(PathBuf::from(
                "/Applications/Xcode-26.6.app/Contents/Developer",
            )),
            command_line_tools_only: false,
            installed_xcodes: vec![InstalledXcodeSummary {
                path: PathBuf::from("/Applications/Xcode-26.6.app"),
                version: String::from("26.6"),
                build: String::from("17F113"),
                min_macos: String::from("26.2"),
                bundled_ios_sdk: String::from("26.5"),
                active: true,
            }],
            installed_runtimes: vec![InstalledRuntimeSummary {
                platform: String::from("iOS"),
                version: String::from("26.5"),
                build: String::from("23F77"),
                ready: true,
            }],
            available_disk_bytes: Some(80 * 1024 * 1024 * 1024),
            probe_notes: Vec::new(),
        });

        let ready_report = run_doctor(&ctx);
        assert!(ready_report.ok);
        assert_eq!(ready_report.checks.len(), 16);
        for id in [
            "macos_host",
            "rosetta",
            "xcode_installation",
            "macos_sim_runtimes",
            "xsim_runtime",
            "macos_compat_plan",
        ] {
            let status = ready_report
                .checks
                .iter()
                .find(|c| c.id == id)
                .unwrap()
                .status;
            assert_eq!(status, CheckStatus::Ok, "{id}");
        }
        let snapshot = ctx.macos_host.as_mut().unwrap();
        snapshot.installed_runtimes.clear();
        let runtime = check_macos_sim_runtimes(Some(snapshot));
        assert!(runtime.detail.contains("xtoolbox setup --dry-run"));
        assert!(runtime.detail.contains("xcodebuild -downloadPlatform iOS"));
        snapshot.installed_xcodes.first_mut().unwrap().active = false;
        let inactive = check_xcode_installation(Some(snapshot));
        assert!(inactive.detail.contains("xtoolbox setup --dry-run"));
        assert!(inactive.detail.contains("xcode-select"));
    }

    #[test]
    fn doctor_warns_when_xsim_has_zero_prepared_runtimes_and_reports_xdev_and_human_disk() {
        let dir = TempDir::new().unwrap();
        let mut ctx = make_isolated_ctx(&dir);
        ctx.os = String::from("linux");
        let xsim_active = ctx.paths.component_active_path(ComponentId::Xsim);
        fs::create_dir_all(xsim_active.parent().unwrap()).unwrap();
        fs::write(&xsim_active, r#"{"version":"0.1.0"}"#).unwrap();

        let report = run_doctor(&ctx);
        let disk = report.checks.iter().find(|c| c.id == "disk_space").unwrap();
        assert!(
            disk.summary.contains("GiB")
                || disk.summary.contains("MiB")
                || disk.summary.contains("KiB")
                || disk.summary.contains(" B "),
            "disk={}",
            disk.summary
        );
        let comps = report.checks.iter().find(|c| c.id == "components").unwrap();
        assert!(comps.summary.contains("xdev=not installed"));

        let xsim_rt = report
            .checks
            .iter()
            .find(|c| c.id == "xsim_runtime")
            .unwrap();
        assert_eq!(xsim_rt.status, CheckStatus::Warn);
        assert!(
            xsim_rt
                .detail
                .contains("xtoolbox apple download <ver> --kind simulator")
        );
        assert!(xsim_rt.detail.contains("xtoolbox simctl runtime add <dmg>"));
    }

    #[cfg(unix)]
    #[test]
    fn run_doctor_preserves_deterministic_order_under_concurrency() {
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

        let mut ctx = make_isolated_ctx(&dir);
        ctx.os = String::from("linux");
        ctx.path_env = Some(bin_dir.into_os_string());
        let expected_ids = vec![
            "os_arch",
            "disk_space",
            "fuse_appimage",
            "usbmuxd",
            "aria2c",
            "upstream_xtool_state",
            "upstream_swiftpm_state",
            "components",
            "compat",
            "container_engine",
            "xsim_runtime",
        ];
        for _ in 0..3 {
            if let Err(_err) = fs::remove_file(sync_dir.join("podman.ready")) {}
            if let Err(_err) = fs::remove_file(sync_dir.join("docker.ready")) {}
            let report = run_doctor(&ctx);
            let ids: Vec<&str> = report.checks.iter().map(|c| c.id.as_str()).collect();
            assert_eq!(ids, expected_ids);
            let engine = report
                .checks
                .iter()
                .find(|c| c.id == "container_engine")
                .unwrap();
            assert_eq!(engine.status, CheckStatus::Ok);
        }
    }
}
