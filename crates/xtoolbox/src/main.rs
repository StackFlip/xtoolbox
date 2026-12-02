#![forbid(unsafe_code)]

//! Thin CLI entry point for `xtoolbox`.
//!
//! Stage 0 implements `argv[0]` dispatch, `--version`, `--help`, and the
//! `simctl` Shim seam (macOS `xcrun simctl` passthrough; truthful Linux Stage 3
//! placeholder with zero `xsim-linux` coupling).

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

use xtoolbox_core::shim::{
    BypassPolicy, ENV_XTOOLBOX_BYPASS, InvocationMode, ShimTool, resolve_invocation,
    resolve_toolbox_subcommand,
};
use xtoolbox_core::{DOMAIN, ORG_NAME, PRODUCT_NAME, TOOLBOX_VERSION};

/// Exit code used for unimplemented or usage-error CLI invocations.
const EXIT_UNAVAILABLE: u8 = 2;

fn main() -> ExitCode {
    let mut raw_args = env::args();
    let argv0 = raw_args.next();
    let args: Vec<String> = raw_args.collect();
    let bypass_raw = env::var(ENV_XTOOLBOX_BYPASS).ok();

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    dispatch(
        argv0.as_deref(),
        &args,
        bypass_raw.as_deref(),
        &mut stdout,
        &mut stderr,
    )
}

fn dispatch(
    argv0: Option<&str>,
    args: &[String],
    bypass_raw: Option<&str>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let bypass = match BypassPolicy::parse(bypass_raw) {
        Ok(policy) => policy,
        Err(error) => {
            let _ = writeln!(stderr, "{PRODUCT_NAME}: {error}");
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };

    match resolve_invocation(argv0) {
        InvocationMode::Shim(tool) => run_shim(tool, args, bypass, stderr),
        InvocationMode::Toolbox => run_toolbox(args, bypass, stdout, stderr),
    }
}

fn run_toolbox(
    args: &[String],
    bypass: BypassPolicy,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let first = args.first().map(String::as_str);
    match first {
        None | Some("-h" | "--help" | "help") => {
            let _ = write!(stdout, "{}", help_text());
            ExitCode::SUCCESS
        }
        Some("-V" | "--version") => {
            let _ = writeln!(stdout, "{PRODUCT_NAME} {TOOLBOX_VERSION}");
            ExitCode::SUCCESS
        }
        Some(subcommand) => {
            if let Some(tool) = resolve_toolbox_subcommand(Some(subcommand)) {
                let forwarded = args.get(1..).unwrap_or(&[]);
                return run_shim(tool, forwarded, bypass, stderr);
            }
            let _ = writeln!(
                stderr,
                "{PRODUCT_NAME}: subcommand '{subcommand}' is not available in Stage 0 \
                 (see docs/adr/ for the staged roadmap)."
            );
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

fn run_shim(
    tool: ShimTool,
    args: &[String],
    bypass: BypassPolicy,
    stderr: &mut dyn Write,
) -> ExitCode {
    assert!(!tool.as_str().is_empty());
    if bypass.is_bypassed(tool) {
        let _ = writeln!(
            stderr,
            "{PRODUCT_NAME}: shim '{}' bypassed via {ENV_XTOOLBOX_BYPASS}; \
             bypass PATH passthrough lands in Stage 1.",
            tool.as_str()
        );
        return ExitCode::from(EXIT_UNAVAILABLE);
    }

    match tool {
        ShimTool::Simctl => run_simctl(args, stderr),
        ShimTool::Xtool | ShimTool::Swift => {
            let _ = writeln!(
                stderr,
                "{PRODUCT_NAME}: '{}' shim activation lands in Stage 1 (ADR-002).",
                tool.as_str()
            );
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

#[cfg(target_os = "macos")]
fn run_simctl(args: &[String], stderr: &mut dyn Write) -> ExitCode {
    use std::process::Command;

    match Command::new("xcrun").arg("simctl").args(args).status() {
        Ok(status) => {
            let code = status.code().unwrap_or(1);
            let clamped = u8::try_from(code).unwrap_or(1);
            ExitCode::from(clamped)
        }
        Err(error) => {
            let _ = writeln!(
                stderr,
                "{PRODUCT_NAME}: failed to execute xcrun simctl: {error}"
            );
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn run_simctl(args: &[String], stderr: &mut dyn Write) -> ExitCode {
    let _ = args;
    let _ = writeln!(
        stderr,
        "{PRODUCT_NAME}: Linux 'simctl' backend is gated on Stage 3 \
         (xsim Metal Step 2+ release contract; see ADR-001)."
    );
    ExitCode::from(EXIT_UNAVAILABLE)
}

fn help_text() -> String {
    format!(
        "{PRODUCT_NAME} {TOOLBOX_VERSION} ({ORG_NAME} · {DOMAIN})\n\
         Single-binary iOS development toolbox manager for Linux (with macOS passthrough).\n\
         \n\
         Stage 0 bootstrap build — core ADRs and workspace scaffold.\n\
         \n\
         USAGE:\n\
         \x20   {PRODUCT_NAME} [--help | --version]\n\
         \x20   {PRODUCT_NAME} simctl [ARGS...]\n\
         \n\
         RESERVED SHIMS (via argv[0] symlink in DATA/bin):\n\
         \x20   simctl    Apple simctl interface (macOS passthrough; Linux xsim in Stage 3)\n\
         \x20   xtool     Pinned xtool AppImage shim (Stage 1)\n\
         \x20   swift     Managed Swift toolchain shim (Stage 1)\n"
    )
}
