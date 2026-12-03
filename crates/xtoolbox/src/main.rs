#![forbid(unsafe_code)]

//! Thin CLI entry point for `xtoolbox`.
//!
//! Supports prefixed developer subcommands by default (`xtoolbox xtool`,
//! `xtoolbox swift`, `xtoolbox simctl`, `xtoolbox xsim`) alongside full Stage 1
//! lifecycle commands (`status`, `which`, `pin`, `unpin`, `rollback`, `install`,
//! `update`) and retained `argv[0]` Shim dispatch (ADR-001 & ADR-002).

mod commands;
mod dispatch;

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

use xtoolbox_core::paths::{EnvSnapshot, ToolboxPaths};
use xtoolbox_core::shim::{
    BypassPolicy, ENV_XTOOLBOX_BYPASS, InvocationMode, resolve_invocation,
    resolve_prefixed_subcommand,
};
use xtoolbox_core::{DOMAIN, ORG_NAME, PRODUCT_NAME, TOOLBOX_VERSION};

use crate::dispatch::EXIT_UNAVAILABLE;

fn main() -> ExitCode {
    let mut raw_args = env::args();
    let argv0 = raw_args.next();
    let args: Vec<String> = raw_args.collect();
    let bypass_raw = env::var(ENV_XTOOLBOX_BYPASS).ok();
    let env_snapshot = EnvSnapshot::from_process();

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run(
        argv0.as_deref(),
        &args,
        bypass_raw.as_deref(),
        &env_snapshot,
        &mut stdout,
        &mut stderr,
    )
}

fn run(
    argv0: Option<&str>,
    args: &[String],
    bypass_raw: Option<&str>,
    env_snapshot: &EnvSnapshot,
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

    let mode = resolve_invocation(argv0);
    if mode == InvocationMode::Toolbox
        && let Some(early) = handle_stateless_toolbox_flags(args, stdout)
    {
        return early;
    }

    let paths = match ToolboxPaths::resolve(env_snapshot) {
        Ok(resolved) => resolved,
        Err(error) => {
            let _ = writeln!(stderr, "{PRODUCT_NAME}: {error}");
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };

    match mode {
        InvocationMode::Shim(tool) => dispatch::run_shim(tool, args, bypass, &paths, stderr),
        InvocationMode::Toolbox => run_toolbox(args, &paths, stdout, stderr),
    }
}

fn handle_stateless_toolbox_flags(args: &[String], stdout: &mut dyn Write) -> Option<ExitCode> {
    match args.first().map(String::as_str) {
        None | Some("-h" | "--help" | "help") => {
            let _ = write!(stdout, "{}", help_text());
            Some(ExitCode::SUCCESS)
        }
        Some("-V" | "--version") => {
            let _ = writeln!(stdout, "{PRODUCT_NAME} {TOOLBOX_VERSION}");
            Some(ExitCode::SUCCESS)
        }
        _ => None,
    }
}

fn run_toolbox(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let Some(subcommand) = args.first().map(String::as_str) else {
        let _ = write!(stdout, "{}", help_text());
        return ExitCode::SUCCESS;
    };
    let tail = args.get(1..).unwrap_or(&[]);

    if let Some(tool) = resolve_prefixed_subcommand(Some(subcommand)) {
        return dispatch::run_prefixed(tool, tail, paths, stderr);
    }

    match subcommand {
        "status" => commands::cmd_status(tail, paths, stdout, stderr),
        "which" => commands::cmd_which(tail, paths, stdout, stderr),
        "pin" => commands::cmd_pin(tail, paths, stdout, stderr),
        "unpin" => commands::cmd_unpin(tail, paths, stdout, stderr),
        "rollback" => commands::cmd_rollback(tail, paths, stdout, stderr),
        "install" => commands::cmd_install(tail, paths, stdout, stderr),
        "update" => commands::cmd_update(tail, paths, stdout, stderr),
        other => {
            let _ = writeln!(
                stderr,
                "{PRODUCT_NAME}: unknown or unimplemented subcommand '{other}' \
                 (run '{PRODUCT_NAME} --help' for available Stage 1 commands)."
            );
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

fn help_text() -> String {
    format!(
        "{PRODUCT_NAME} {TOOLBOX_VERSION} ({ORG_NAME} · {DOMAIN})\n\
         Single-binary iOS development toolbox manager for Linux (with macOS passthrough).\n\
         \n\
         USAGE:\n\
         \x20   {PRODUCT_NAME} <COMMAND> [OPTIONS]\n\
         \n\
         WRAPPED TOOLS (prefixed default in v1; argv[0] shims retained in core):\n\
         \x20   xtool [ARGS...]         Run the active managed xtool AppImage\n\
         \x20   swift [ARGS...]         Run the isolated managed Swift toolchain\n\
         \x20   simctl [ARGS...]        Apple simctl interface (macOS passthrough; Linux Stage 3)\n\
         \x20   xsim [ARGS...]          Reserved simulator maintenance (Linux Stage 3)\n\
         \n\
         MANAGEMENT COMMANDS:\n\
         \x20   status [--json]                     Show active versions, pins, channel, and paths\n\
         \x20   which <tool> [--json]               Print the active executable path for a tool\n\
         \x20   install <component> [ver] [--json]  Download, verify, and activate a component\n\
         \x20   update [component...] [--check]     Check or apply signed manifest updates\n\
         \x20   rollback <component> [--json]       Roll back offline to previous.json\n\
         \x20   pin <component> <version|--unset>   Hold a component at a pinned version\n\
         \x20   unpin <component> [--json]          Remove a component version pin\n\
         \n\
         GLOBAL FLAGS:\n\
         \x20   -h, --help              Show this help message\n\
         \x20   -V, --version           Print version\n"
    )
}
