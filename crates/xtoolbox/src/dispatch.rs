//! Prefixed wrapped tool dispatch (`xtoolbox xtool/swift/simctl/xsim`) and
//! optional `argv[0]` Shim dispatch (ADR-001..004).
//!
//! Stdout belongs exclusively to the wrapped tool; all `xtoolbox` diagnostics
//! write to stderr.

use std::env;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use xtoolbox_core::config::ToolboxConfig;
use xtoolbox_core::manifest::ComponentId;
use xtoolbox_core::paths::ToolboxPaths;
use xtoolbox_core::project::{ProjectPins, discover_project_pins};
use xtoolbox_core::shim::{BypassPolicy, PrefixedTool, ShimTool};
use xtoolbox_core::store::ComponentStore;
use xtoolbox_core::swift::{IsolatedSwiftlyProvider, SwiftProvider};
use xtoolbox_core::xsim::{
    ContainerEngine, ENV_XSIM_ENGINE, apply_xsim_command_env, resolve_xsim_bin_override,
};
use xtoolbox_core::{CoreError, PRODUCT_NAME};

#[cfg(not(target_os = "macos"))]
use xtoolbox_core::xcrun::{EXIT_TOOL_NOT_FOUND, XcrunRequest, parse_xcrun_args};

use crate::write_line;

/// Non-zero exit code used when a tool is unavailable or fails pre-flight lookup.
pub const EXIT_UNAVAILABLE: u8 = 2;

#[cfg(not(target_os = "macos"))]
const XCRUN_USAGE: &str = "Usage: xcrun [--find] <tool name> [arguments]
Runs simctl and swift through xtoolbox, and any other tool from PATH.
The options --sdk, --toolchain, --run, --log, --verbose, --no-cache and --kill-cache have no effect.";

/// Resolves `component` using the nearest `.xtool-version` in `cwd` if present,
/// falling back to the global active version pointer.
pub(crate) fn resolve_tool_executable(
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    component: ComponentId,
) -> Result<Option<PathBuf>, CoreError> {
    if component == ComponentId::Xsim
        && let Some(override_bin) = resolve_xsim_bin_override()?
    {
        return Ok(Some(override_bin));
    }
    let project_pins = match cwd {
        Some(dir) => discover_project_pins(dir)?,
        None => None,
    };
    let store = ComponentStore::new(paths);
    let provider = IsolatedSwiftlyProvider;
    resolve_tool_with_pins(store, provider, project_pins.as_ref(), component)
}

fn resolve_tool_with_pins(
    store: ComponentStore<'_>,
    provider: IsolatedSwiftlyProvider,
    project_pins: Option<&ProjectPins>,
    component: ComponentId,
) -> Result<Option<PathBuf>, CoreError> {
    if component == ComponentId::Xsim
        && let Some(override_bin) = resolve_xsim_bin_override()?
    {
        return Ok(Some(override_bin));
    }
    let pin = project_pins.and_then(|pins| pins.version_for(component));
    store.resolve_effective_executable(component, pin, &provider)
}

fn resolve_xsim_configured_engine(
    paths: &ToolboxPaths,
    env_xsim_engine: Option<&std::ffi::OsStr>,
) -> Option<ContainerEngine> {
    let unset_or_empty = env_xsim_engine.is_none_or(std::ffi::OsStr::is_empty);
    if !unset_or_empty {
        return None;
    }
    ToolboxConfig::load(paths)
        .ok()
        .and_then(|cfg| cfg.container_engine)
}

/// Applies the `xsim` directory and container-engine environment seam onto `command`.
#[expect(
    clippy::disallowed_methods,
    reason = "exec seam: skips config.toml read when XSIM_ENGINE is already set"
)]
pub(crate) fn apply_xsim_env(command: &mut Command, paths: &ToolboxPaths) {
    let env_engine = env::var_os(ENV_XSIM_ENGINE);
    let configured = resolve_xsim_configured_engine(paths, env_engine.as_deref());
    apply_xsim_command_env(command, paths, configured);
}

/// Dispatches an optional `argv[0]` symlink Shim invocation.
pub fn run_shim(
    tool: ShimTool,
    args: &[String],
    bypass: BypassPolicy,
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if bypass.is_bypassed(tool) {
        return run_bypassed_from_path(tool, args, paths, stderr);
    }
    let prefixed = match tool {
        ShimTool::Xtool => PrefixedTool::Xtool,
        ShimTool::Swift => PrefixedTool::Swift,
        ShimTool::Simctl => PrefixedTool::Simctl,
        ShimTool::Xcrun => return run_xcrun(args, paths, cwd, stdout, stderr),
        ShimTool::Xdev => PrefixedTool::Xdev,
        ShimTool::Xsim => PrefixedTool::Xsim,
    };
    run_prefixed(prefixed, args, paths, cwd, stderr)
}

/// Dispatches a prefixed tool command (`xtoolbox xtool/swift/simctl/xsim/xdev ...`).
pub fn run_prefixed(
    tool: PrefixedTool,
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stderr: &mut dyn Write,
) -> ExitCode {
    match tool {
        PrefixedTool::Xtool => run_xtool(args, paths, cwd, stderr),
        PrefixedTool::Swift => run_swift(args, paths, cwd, stderr),
        PrefixedTool::Simctl => run_simctl(args, paths, cwd, stderr),
        PrefixedTool::Xsim => run_xsim(args, paths, cwd, stderr),
        PrefixedTool::Xdev => run_xdev(args, paths, cwd, stderr),
    }
}

#[cfg(target_os = "macos")]
fn run_xcrun(
    args: &[String],
    _paths: &ToolboxPaths,
    _cwd: Option<&Path>,
    _stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let apple = Path::new("/usr/bin/xcrun");
    exec_or_status(Command::new(apple).args(args), apple, stderr)
}

/// Runs `simctl` and `swift` through `xtoolbox`, and any other tool from `PATH`, as Apple's `xcrun` does.
#[cfg(not(target_os = "macos"))]
fn run_xcrun(
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let request = match parse_xcrun_args(args) {
        Ok(request) => request,
        Err(message) => {
            write_line(stderr, format_args!("xcrun: error: {message}"));
            return ExitCode::FAILURE;
        }
    };
    match request {
        XcrunRequest::Help => write_line(stdout, format_args!("{XCRUN_USAGE}")),
        XcrunRequest::Version => write_line(
            stdout,
            format_args!("xcrun ({PRODUCT_NAME} {})", env!("CARGO_PKG_VERSION")),
        ),
        XcrunRequest::KillCache => {}
        XcrunRequest::ShowSdk(option) => {
            write_line(
                stderr,
                format_args!("xcrun: error: '{option}' is not supported on Linux"),
            );
            return ExitCode::FAILURE;
        }
        XcrunRequest::Find(tool) => match find_xcrun_tool(&tool, paths) {
            Some(path) => write_line(stdout, format_args!("{}", path.display())),
            None => return xcrun_tool_not_found(&tool, stderr),
        },
        XcrunRequest::Run { tool, args } => match tool.as_str() {
            "simctl" => return run_simctl(&args, paths, cwd, stderr),
            "swift" => return run_swift(&args, paths, cwd, stderr),
            _ => {
                return match find_xcrun_tool(&tool, paths) {
                    Some(path) => exec_or_status(Command::new(&path).args(&args), &path, stderr),
                    None => xcrun_tool_not_found(&tool, stderr),
                };
            }
        },
    }
    ExitCode::SUCCESS
}

#[cfg(not(target_os = "macos"))]
fn find_xcrun_tool(tool: &str, paths: &ToolboxPaths) -> Option<PathBuf> {
    let managed = match tool {
        "simctl" | "swift" => Some(paths.shim_path(tool)),
        _ => None,
    };
    managed
        .filter(|shim| shim.exists())
        .or_else(|| find_next_on_path(tool, &paths.bin_dir()))
}

#[cfg(not(target_os = "macos"))]
fn xcrun_tool_not_found(tool: &str, stderr: &mut dyn Write) -> ExitCode {
    write_line(
        stderr,
        format_args!(
            "xcrun: error: unable to find utility \"{tool}\", not a developer tool or in PATH"
        ),
    );
    ExitCode::from(EXIT_TOOL_NOT_FOUND)
}

fn run_xdev(
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stderr: &mut dyn Write,
) -> ExitCode {
    let project_pins = match cwd {
        Some(dir) => match discover_project_pins(dir) {
            Ok(pins) => pins,
            Err(err) => {
                write_line(stderr, format_args!("{PRODUCT_NAME}: {err}"));
                return ExitCode::from(EXIT_UNAVAILABLE);
            }
        },
        None => None,
    };
    let store = ComponentStore::new(paths);
    let swift_provider = IsolatedSwiftlyProvider;
    let executable = match resolve_tool_with_pins(
        store,
        swift_provider,
        project_pins.as_ref(),
        ComponentId::Xdev,
    ) {
        Ok(Some(path)) => path,
        Ok(None) => {
            write_line(
                stderr,
                format_args!("{PRODUCT_NAME}: xdev is not installed. Run 'xtoolbox install xdev'."),
            );
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
        Err(err) => {
            write_line(stderr, format_args!("{PRODUCT_NAME}: {err}"));
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };

    let mut command = Command::new(&executable);
    command.args(args);
    command.env(
        "PATH",
        prepend_path_dir(&swift_provider.path_prepend_dir(paths)),
    );
    for (key, value) in swift_provider.env_pairs(paths) {
        command.env(key, value);
    }
    apply_xdev_sibling_env(
        &mut command,
        paths,
        store,
        swift_provider,
        project_pins.as_ref(),
    );

    // Fallback automatically when FUSE is absent on Linux containers/hosts so `XTOOLBOX_XTOOL`
    // AppImage can execute inside `xdev` subprocesses too.
    #[cfg(target_os = "linux")]
    set_appimage_extract_env_if_no_fuse(&mut command);

    exec_or_status(&mut command, &executable, stderr)
}

#[cfg(target_os = "linux")]
#[expect(
    clippy::disallowed_methods,
    reason = "exec seam: respects user APPIMAGE_EXTRACT_AND_RUN override"
)]
fn set_appimage_extract_env_if_no_fuse(command: &mut Command) {
    if !Path::new("/dev/fuse").exists() && env::var_os("APPIMAGE_EXTRACT_AND_RUN").is_none() {
        command.env("APPIMAGE_EXTRACT_AND_RUN", "1");
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "exec seam: checks XTOOLBOX_DARWIN_SDK override and HOME/.swiftpm darwin.artifactbundle"
)]
fn apply_xdev_sibling_env(
    command: &mut Command,
    paths: &ToolboxPaths,
    store: ComponentStore<'_>,
    swift_provider: IsolatedSwiftlyProvider,
    project_pins: Option<&ProjectPins>,
) {
    // Keep XTOOLBOX_HOME untouched so nested `xtoolbox which` / `simctl` calls see the root.
    command.env("XTOOLBOX_DATA_DIR", paths.data_dir());
    command.env("XTOOLBOX_CACHE_DIR", paths.cache_dir());
    if let Ok(Some(xtool_bin)) =
        resolve_tool_with_pins(store, swift_provider, project_pins, ComponentId::Xtool)
    {
        command.env("XTOOLBOX_XTOOL", xtool_bin);
    }
    if let Ok(Some(swift_bin)) =
        resolve_tool_with_pins(store, swift_provider, project_pins, ComponentId::Swift)
    {
        command.env("XTOOLBOX_SWIFT", swift_bin);
    }
    #[cfg(target_os = "macos")]
    command.env("XTOOLBOX_SIMCTL", "/usr/bin/xcrun");
    #[cfg(not(target_os = "macos"))]
    if matches!(
        resolve_tool_with_pins(store, swift_provider, project_pins, ComponentId::Xsim),
        Ok(Some(_))
    ) {
        let xtoolbox_shim = paths.bin_dir().join("xtoolbox");
        if xtoolbox_shim.exists() {
            command.env("XTOOLBOX_SIMCTL", xtoolbox_shim);
        } else if let Ok(current_exe) = env::current_exe() {
            command.env("XTOOLBOX_SIMCTL", current_exe);
        } else {
            let simctl_shim = paths.bin_dir().join("simctl");
            if simctl_shim.exists() {
                command.env("XTOOLBOX_SIMCTL", simctl_shim);
            }
        }
    }
    if env::var_os("XTOOLBOX_DARWIN_SDK").is_none()
        && let Some(home) = env::var_os("HOME")
    {
        let bundle = PathBuf::from(home)
            .join(".swiftpm")
            .join("swift-sdks")
            .join("darwin.artifactbundle");
        if bundle.is_dir() {
            command.env("XTOOLBOX_DARWIN_SDK", bundle);
        }
    }
}

fn run_xtool(
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stderr: &mut dyn Write,
) -> ExitCode {
    let swift_provider = IsolatedSwiftlyProvider;
    let executable = match resolve_tool_executable(paths, cwd, ComponentId::Xtool) {
        Ok(Some(path)) => path,
        Ok(None) => {
            write_line(
                stderr,
                format_args!(
                    "{PRODUCT_NAME}: xtool is not installed. Run 'xtoolbox install xtool'."
                ),
            );
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
        Err(err) => {
            write_line(stderr, format_args!("{PRODUCT_NAME}: {err}"));
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };

    let mut command = Command::new(&executable);
    command.args(args);

    // Prepend isolated managed Swift bin directory and isolate swiftly env vars (ADR-002).
    let swift_bin = swift_provider.path_prepend_dir(paths);
    command.env("PATH", prepend_path_dir(&swift_bin));
    for (key, value) in swift_provider.env_pairs(paths) {
        command.env(key, value);
    }

    // Fallback automatically when FUSE is absent on Linux containers/hosts (ADR-002).
    #[cfg(target_os = "linux")]
    set_appimage_extract_env_if_no_fuse(&mut command);

    exec_or_status(&mut command, &executable, stderr)
}

fn run_swift(
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stderr: &mut dyn Write,
) -> ExitCode {
    let swift_provider = IsolatedSwiftlyProvider;
    let swift_bin = match resolve_tool_executable(paths, cwd, ComponentId::Swift) {
        Ok(Some(path)) => path,
        Ok(None) => {
            let expected = swift_provider.swift_binary_path(paths);
            write_line(
                stderr,
                format_args!(
                    "{PRODUCT_NAME}: managed Swift toolchain is not installed under '{}'. \
                     Run 'xtoolbox install swift'.",
                    expected.display()
                ),
            );
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
        Err(err) => {
            write_line(stderr, format_args!("{PRODUCT_NAME}: {err}"));
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };

    let mut command = Command::new(&swift_bin);
    command.args(args);
    command.env(
        "PATH",
        prepend_path_dir(&swift_provider.path_prepend_dir(paths)),
    );
    for (key, value) in swift_provider.env_pairs(paths) {
        command.env(key, value);
    }

    exec_or_status(&mut command, &swift_bin, stderr)
}

#[cfg(target_os = "macos")]
fn run_simctl(
    args: &[String],
    _paths: &ToolboxPaths,
    _cwd: Option<&Path>,
    stderr: &mut dyn Write,
) -> ExitCode {
    let mut command = Command::new("xcrun");
    command.arg("simctl").args(args);
    exec_or_status(&mut command, Path::new("xcrun"), stderr)
}

#[cfg(not(target_os = "macos"))]
fn run_simctl(
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stderr: &mut dyn Write,
) -> ExitCode {
    exec_xsim_target(Some("simctl"), args, paths, cwd, stderr)
}

#[cfg(not(target_os = "macos"))]
fn run_xsim(
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stderr: &mut dyn Write,
) -> ExitCode {
    exec_xsim_target(None, args, paths, cwd, stderr)
}

#[cfg(target_os = "macos")]
fn run_xsim(
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stderr: &mut dyn Write,
) -> ExitCode {
    exec_xsim_target(None, args, paths, cwd, stderr)
}

fn exec_xsim_target(
    mode_subcommand: Option<&str>,
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stderr: &mut dyn Write,
) -> ExitCode {
    let xsim_bin = match resolve_tool_executable(paths, cwd, ComponentId::Xsim) {
        Ok(Some(path)) => path,
        Ok(None) => {
            write_line(
                stderr,
                format_args!("{PRODUCT_NAME}: xsim is not installed. Run 'xtoolbox install xsim'."),
            );
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
        Err(err) => {
            write_line(stderr, format_args!("{PRODUCT_NAME}: {err}"));
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };

    let mut command = Command::new(&xsim_bin);
    if let Some(sub) = mode_subcommand {
        command.arg(sub);
    }
    command.args(args);
    apply_xsim_env(&mut command, paths);

    exec_or_status(&mut command, &xsim_bin, stderr)
}

fn run_bypassed_from_path(
    tool: ShimTool,
    args: &[String],
    paths: &ToolboxPaths,
    stderr: &mut dyn Write,
) -> ExitCode {
    let shim_bin_dir = paths.bin_dir();
    let Some(next_binary) = find_next_on_path(tool.as_str(), &shim_bin_dir) else {
        write_line(
            stderr,
            format_args!(
                "{PRODUCT_NAME}: shim '{}' bypassed via XTOOLBOX_BYPASS, \
                 but no other '{}' binary was found on PATH.",
                tool.as_str(),
                tool.as_str()
            ),
        );
        return ExitCode::from(EXIT_UNAVAILABLE);
    };

    let mut command = Command::new(&next_binary);
    command.args(args);
    exec_or_status(&mut command, &next_binary, stderr)
}

#[expect(
    clippy::disallowed_methods,
    reason = "shim bypass seam: searches process PATH for next executable"
)]
fn find_next_on_path(program: &str, skip_dir: &Path) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        if dir == skip_dir {
            continue;
        }
        let candidate = dir.join(program);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[expect(
    clippy::disallowed_methods,
    reason = "exec seam: inherits process PATH while prepending managed swift bin dir"
)]
fn prepend_path_dir(prefix_dir: &Path) -> OsString {
    let mut dirs = vec![prefix_dir.to_path_buf()];
    if let Some(existing) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&existing));
    }
    env::join_paths(dirs).unwrap_or_else(|_| prefix_dir.as_os_str().to_os_string())
}

#[cfg(unix)]
fn exec_or_status(command: &mut Command, display_path: &Path, stderr: &mut dyn Write) -> ExitCode {
    use std::os::unix::process::CommandExt;

    let err = command.exec();
    write_line(
        stderr,
        format_args!(
            "{PRODUCT_NAME}: failed to exec '{}': {err}",
            display_path.display()
        ),
    );
    ExitCode::from(EXIT_UNAVAILABLE)
}

#[cfg(not(unix))]
fn exec_or_status(command: &mut Command, display_path: &Path, stderr: &mut dyn Write) -> ExitCode {
    match command.status() {
        Ok(status) => {
            let code = status.code().unwrap_or(1);
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
        Err(err) => {
            write_line(
                stderr,
                format_args!(
                    "{PRODUCT_NAME}: failed to execute '{}': {err}",
                    display_path.display()
                ),
            );
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::fs;
    use xtoolbox_core::paths::EnvSnapshot;

    #[test]
    fn resolve_xsim_configured_engine_skips_config_load_when_env_is_non_empty() {
        let dir = tempfile::TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        fs::create_dir_all(paths.config_dir()).unwrap();
        fs::write(paths.config_dir().join("config.toml"), "invalid = [toml").unwrap();

        assert_eq!(
            resolve_xsim_configured_engine(&paths, Some(OsStr::new("podman"))),
            None
        );

        fs::write(
            paths.config_dir().join("config.toml"),
            "container_engine = \"docker\"\n",
        )
        .unwrap();
        assert_eq!(
            resolve_xsim_configured_engine(&paths, None),
            Some(ContainerEngine::Docker)
        );
        assert_eq!(
            resolve_xsim_configured_engine(&paths, Some(OsStr::new(""))),
            Some(ContainerEngine::Docker)
        );
    }
}
