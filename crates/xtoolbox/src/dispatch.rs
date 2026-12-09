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
use xtoolbox_core::project::discover_project_pins;
use xtoolbox_core::shim::{BypassPolicy, PrefixedTool, ShimTool};
use xtoolbox_core::store::ComponentStore;
use xtoolbox_core::swift::{IsolatedSwiftlyProvider, SwiftProvider};
use xtoolbox_core::xsim::{ENV_XSIM_CONFIG_DIR, ENV_XSIM_ENGINE};
use xtoolbox_core::{CoreError, PRODUCT_NAME};

use crate::write_line;

/// Non-zero exit code used when a tool is unavailable or fails pre-flight lookup.
pub const EXIT_UNAVAILABLE: u8 = 2;

/// Resolves `component` using the nearest `.xtool-version` in `cwd` if present,
/// falling back to the global active version pointer.
pub(crate) fn resolve_tool_executable(
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    component: ComponentId,
) -> Result<Option<PathBuf>, CoreError> {
    let project_pins = match cwd {
        Some(dir) => discover_project_pins(dir)?,
        None => None,
    };
    let pin = project_pins
        .as_ref()
        .and_then(|pins| pins.version_for(component));
    let store = ComponentStore::new(paths);
    let provider = IsolatedSwiftlyProvider;
    store.resolve_effective_executable(component, pin, &provider)
}

/// Applies the `xsim` directory and container-engine environment seam onto `command`.
#[expect(
    clippy::disallowed_methods,
    reason = "exec seam: checks whether caller already supplied XSIM_ENGINE before applying config"
)]
pub(crate) fn apply_xsim_env(command: &mut Command, paths: &ToolboxPaths) {
    let contract = paths.xsim_env_contract();
    for (key, value) in contract.as_env_pairs() {
        command.env(key, value);
    }
    command.env(ENV_XSIM_CONFIG_DIR, paths.xsim_config_dir());

    if env::var_os(ENV_XSIM_ENGINE).is_none()
        && let Ok(cfg) = ToolboxConfig::load(paths)
        && let Some(engine) = cfg.container_engine
    {
        command.env(ENV_XSIM_ENGINE, engine.as_str());
    }
}

/// Dispatches an optional `argv[0]` symlink Shim invocation.
pub fn run_shim(
    tool: ShimTool,
    args: &[String],
    bypass: BypassPolicy,
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stderr: &mut dyn Write,
) -> ExitCode {
    if bypass.is_bypassed(tool) {
        return run_bypassed_from_path(tool, args, paths, stderr);
    }
    let prefixed = match tool {
        ShimTool::Xtool => PrefixedTool::Xtool,
        ShimTool::Swift => PrefixedTool::Swift,
        ShimTool::Simctl => PrefixedTool::Simctl,
    };
    run_prefixed(prefixed, args, paths, cwd, stderr)
}

/// Dispatches a prefixed tool command (`xtoolbox xtool/swift/simctl/xsim ...`).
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
    }
}

#[cfg_attr(
    target_os = "linux",
    expect(
        clippy::disallowed_methods,
        reason = "exec seam: respects user APPIMAGE_EXTRACT_AND_RUN override"
    )
)]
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
    if !Path::new("/dev/fuse").exists() && env::var_os("APPIMAGE_EXTRACT_AND_RUN").is_none() {
        command.env("APPIMAGE_EXTRACT_AND_RUN", "1");
    }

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
