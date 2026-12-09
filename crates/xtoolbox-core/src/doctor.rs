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

use crate::apple_store::{DEFAULT_DISK_SPACE_FLOOR_BYTES, available_disk_space_bytes};
use crate::config::ToolboxConfig;
use crate::installer::collect_compat_warnings;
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
}

impl DoctorContext {
    /// Captures a [`DoctorContext`] from the current process environment.
    #[expect(
        clippy::disallowed_methods,
        reason = "process-environment capture seam for DoctorContext"
    )]
    #[must_use]
    pub fn from_process(paths: ToolboxPaths) -> Self {
        Self {
            paths,
            user_home: env::var_os("HOME").map(PathBuf::from),
            path_env: env::var_os("PATH"),
            fuse_device_path: PathBuf::from(DEFAULT_FUSE_DEVICE),
            usbmuxd_socket_paths: DEFAULT_USBMUXD_SOCKETS.iter().map(PathBuf::from).collect(),
            disk_space_floor_bytes: DEFAULT_DISK_SPACE_FLOOR_BYTES,
            manifest_pubkey: PRODUCTION_MINISIGN_PUBKEY.to_owned(),
            allow_loopback_http: false,
            os: env::consts::OS.to_owned(),
            arch: env::consts::ARCH.to_owned(),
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
    let checks = vec![
        check_os_arch(ctx),
        check_disk_space(ctx),
        check_fuse_appimage(ctx),
        check_usbmuxd(ctx),
        check_aria2c(ctx),
        check_upstream_dir(
            "upstream_xtool_state",
            ctx.user_home.as_deref(),
            ".config/xtool",
        ),
        check_upstream_dir(
            "upstream_swiftpm_state",
            ctx.user_home.as_deref(),
            ".swiftpm",
        ),
        check_components(ctx),
        check_compat(ctx),
        check_container_engine(ctx),
        check_xsim_runtime(ctx),
    ];
    let ok = checks.iter().all(|check| check.status != CheckStatus::Fail);
    assert_eq!(checks.len(), 11);
    DoctorReport {
        ok,
        os: ctx.os.clone(),
        arch: ctx.arch.clone(),
        checks,
    }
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
    let data_dir = ctx.paths.data_dir();
    match available_disk_space_bytes(data_dir) {
        Ok(avail) if avail >= ctx.disk_space_floor_bytes => DoctorCheck {
            id: String::from("disk_space"),
            status: CheckStatus::Ok,
            summary: format!("{avail} bytes available at {}", data_dir.display()),
            detail: format!("meets safety floor of {} bytes", ctx.disk_space_floor_bytes),
        },
        Ok(avail) => DoctorCheck {
            id: String::from("disk_space"),
            status: CheckStatus::Fail,
            summary: format!(
                "only {avail} bytes free at {} (floor {} bytes)",
                data_dir.display(),
                ctx.disk_space_floor_bytes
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
    match store.active_version(ComponentId::Xdev) {
        Ok(Some(ver)) => active_parts.push(format!("xdev={ver}")),
        Ok(None) => {}
        Err(err) => {
            return DoctorCheck {
                id: String::from("components"),
                status: CheckStatus::Fail,
                summary: String::from("failed reading active xdev pointer"),
                detail: err.to_string(),
            };
        }
    }
    if missing.is_empty() {
        DoctorCheck {
            id: String::from("components"),
            status: CheckStatus::Ok,
            summary: format!("active components: {}", active_parts.join(", ")),
            detail: String::from("all core components have active verified installations"),
        }
    } else {
        DoctorCheck {
            id: String::from("components"),
            status: CheckStatus::Warn,
            summary: format!("missing active components: {}", missing.join(", ")),
            detail: String::from("run 'xtoolbox setup' or 'xtoolbox install <component>'"),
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

fn check_xsim_runtime(ctx: &DoctorContext) -> DoctorCheck {
    if ctx.os == "macos" {
        return DoctorCheck {
            id: String::from("xsim_runtime"),
            status: CheckStatus::Ok,
            summary: String::from("native xcrun simctl available on macOS"),
            detail: String::from("xtoolbox simctl passes through to Apple xcrun simctl"),
        };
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
        (Some(ver), rt_count) => DoctorCheck {
            id: String::from("xsim_runtime"),
            status: CheckStatus::Ok,
            summary: format!("xsim={ver}, prepared_runtimes={rt_count}"),
            detail: format!("XSIM_RUNTIMES_DIR={}", ctx.paths.runtimes_dir().display()),
        },
        (None, rt_count) => DoctorCheck {
            id: String::from("xsim_runtime"),
            status: CheckStatus::Warn,
            summary: format!("xsim not installed (prepared_runtimes={rt_count})"),
            detail: String::from("run 'xtoolbox install xsim' to enable Linux simctl"),
        },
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
        }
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
}
