#![forbid(unsafe_code)]

//! Thin CLI entry point for `xtoolbox`.
//!
//! Supports prefixed developer subcommands by default (`xtoolbox xtool`,
//! `xtoolbox swift`, `xtoolbox simctl`, `xtoolbox xsim`) alongside full Stage 1
//! lifecycle commands (`status`, `which`, `pin`, `unpin`, `rollback`, `install`,
//! `update`) and retained `argv[0]` Shim dispatch (ADR-001 & ADR-002).

mod cmd_stage1;
mod cmd_stage2;
mod cmd_stage4;
mod cmd_stage4_2;
mod cmd_stage4_4;
mod cmd_upload;
mod commands;
mod dispatch;

use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use xtoolbox_core::config::ToolboxConfig;
use xtoolbox_core::manifest::Channel;
use xtoolbox_core::paths::{EnvSnapshot, ToolboxPaths};
use xtoolbox_core::shim::{
    BypassPolicy, ENV_XTOOLBOX_BYPASS, InvocationMode, resolve_invocation,
    resolve_prefixed_subcommand,
};
use xtoolbox_core::update_check::{
    UpdateCheckEnv, UpdateCheckRecord, format_tty_notice, is_check_due_for_channel,
    is_update_check_suppressed, load_update_check_record, mark_notice_prompted,
};
use xtoolbox_core::{DOMAIN, ORG_NAME, PRODUCT_NAME, TOOLBOX_VERSION, unix_timestamp_secs};

use crate::dispatch::EXIT_UNAVAILABLE;

#[expect(
    clippy::disallowed_methods,
    reason = "process entry point captures CLI argv, cwd for .xtool-version, and bypass env var"
)]
fn main() -> ExitCode {
    let mut raw_args = env::args();
    let argv0 = raw_args.next();
    let args: Vec<String> = raw_args.collect();
    let bypass_raw = env::var(ENV_XTOOLBOX_BYPASS).ok();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    let mode = resolve_invocation(argv0.as_deref());
    run(
        mode,
        &args,
        bypass_raw.as_deref(),
        EnvSnapshot::from_process,
        || env::current_dir().ok(),
        &mut stdout,
        &mut stderr,
    )
}

pub(crate) fn write_line(writer: &mut dyn Write, args: std::fmt::Arguments<'_>) {
    if let Err(_err) = writeln!(writer, "{args}") {}
}

pub(crate) fn write_raw(writer: &mut dyn Write, args: std::fmt::Arguments<'_>) {
    if let Err(_err) = write!(writer, "{args}") {}
}

fn run<E, C>(
    mode: InvocationMode,
    args: &[String],
    bypass_raw: Option<&str>,
    resolve_env: E,
    mut resolve_cwd: C,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode
where
    E: FnOnce() -> EnvSnapshot,
    C: FnMut() -> Option<PathBuf>,
{
    if mode == InvocationMode::Toolbox
        && let Some(early) = handle_stateless_toolbox_flags(args, stdout)
    {
        return early;
    }

    let bypass = match BypassPolicy::parse(bypass_raw) {
        Ok(policy) => policy,
        Err(error) => {
            write_line(stderr, format_args!("{PRODUCT_NAME}: {error}"));
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };

    let env_snapshot = resolve_env();
    let paths = match ToolboxPaths::resolve(&env_snapshot)
        .and_then(|paths| paths.with_configured_storage())
    {
        Ok(resolved) => resolved,
        Err(error) => {
            write_line(stderr, format_args!("{PRODUCT_NAME}: {error}"));
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };

    match mode {
        InvocationMode::Shim(tool) => {
            let cwd = if bypass.is_bypassed(tool) {
                None
            } else {
                resolve_cwd()
            };
            dispatch::run_shim(tool, args, bypass, &paths, cwd.as_deref(), stdout, stderr)
        }
        InvocationMode::Toolbox => run_toolbox(args, &paths, &mut resolve_cwd, stdout, stderr),
    }
}

fn handle_stateless_toolbox_flags(args: &[String], stdout: &mut dyn Write) -> Option<ExitCode> {
    match args.first().map(String::as_str) {
        None | Some("-h" | "--help" | "help") => {
            write_raw(stdout, format_args!("{}", help_text()));
            Some(ExitCode::SUCCESS)
        }
        Some("-V" | "--version") => {
            write_line(stdout, format_args!("{PRODUCT_NAME} {TOOLBOX_VERSION}"));
            Some(ExitCode::SUCCESS)
        }
        Some(subcommand) => {
            let asked = args
                .iter()
                .skip(1)
                .any(|arg| arg == "-h" || arg == "--help");
            let help = subcommand_help(subcommand).filter(|_| asked)?;
            write_line(stdout, format_args!("{help}"));
            Some(ExitCode::SUCCESS)
        }
    }
}

/// Commands whose only help is their entry in [`help_text`]. The others print more themselves.
const LISTED_HELP: [&str; 16] = [
    "completions",
    "disk",
    "doctor",
    "env",
    "implode",
    "install",
    "pin",
    "rollback",
    "run",
    "serve",
    "setup",
    "status",
    "uninstall",
    "unpin",
    "update",
    "which",
];

/// Usage and description of one command, taken from the full help.
fn subcommand_help(subcommand: &str) -> Option<String> {
    if !LISTED_HELP.contains(&subcommand) {
        return None;
    }
    let name = if subcommand == "implode" {
        "uninstall"
    } else {
        subcommand
    };
    let help = help_text();
    let (usage, description) = help
        .lines()
        .filter_map(|line| line.trim_start().split_once("  "))
        .find(|(usage, _)| usage.split(' ').next() == Some(name))?;
    Some(format!(
        "{}\n\nUsage: {PRODUCT_NAME} {usage}",
        description.trim_start()
    ))
}

fn subcommand_uses_cwd(subcommand: &str) -> bool {
    matches!(subcommand, "status" | "which" | "run")
}

fn run_toolbox<F>(
    args: &[String],
    paths: &ToolboxPaths,
    resolve_cwd: &mut F,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode
where
    F: FnMut() -> Option<PathBuf>,
{
    let Some(subcommand) = args.first().map(String::as_str) else {
        write_raw(stdout, format_args!("{}", help_text()));
        return ExitCode::SUCCESS;
    };
    let tail = args.get(1..).unwrap_or(&[]);

    if let Some(tool) = resolve_prefixed_subcommand(Some(subcommand)) {
        let cwd = resolve_cwd();
        return dispatch::run_prefixed(tool, tail, paths, cwd.as_deref(), stderr);
    }

    let cwd = if subcommand_uses_cwd(subcommand) {
        resolve_cwd()
    } else {
        None
    };
    let exit = dispatch_toolbox_subcommand(subcommand, tail, paths, cwd.as_deref(), stdout, stderr);

    if exit == ExitCode::SUCCESS && should_emit_update_notice(subcommand, tail) {
        maybe_handle_tty_update_checks(subcommand, tail, paths, stderr);
    }
    exit
}

fn dispatch_toolbox_subcommand(
    subcommand: &str,
    tail: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    match subcommand {
        "status" => commands::cmd_status(tail, paths, cwd, stdout, stderr),
        "disk" => commands::cmd_disk(tail, paths, stdout, stderr),
        "gc" => commands::cmd_gc(tail, paths, stdout, stderr),
        "which" => commands::cmd_which(tail, paths, cwd, stdout, stderr),
        "pin" => commands::cmd_pin(tail, paths, stdout, stderr),
        "unpin" => commands::cmd_unpin(tail, paths, stdout, stderr),
        "rollback" => commands::cmd_rollback(tail, paths, stdout, stderr),
        "install" => commands::cmd_install(tail, paths, stdout, stderr),
        "update" => commands::cmd_update(tail, paths, stdout, stderr),
        "env" => cmd_stage1::cmd_env(tail, paths, stdout, stderr),
        "completions" => cmd_stage1::cmd_completions(tail, paths, stdout, stderr),
        "uninstall" | "implode" => {
            cmd_stage1::cmd_uninstall(subcommand, tail, paths, stdout, stderr)
        }
        "apple" => cmd_stage2::cmd_apple(tail, paths, stdout, stderr),
        "doctor" => cmd_stage2::cmd_doctor(tail, paths, stdout, stderr),
        "setup" => cmd_stage2::cmd_setup(tail, paths, stdout, stderr),
        "run" => cmd_stage4::cmd_run(tail, paths, cwd, stdout, stderr),
        "serve" => cmd_stage4::cmd_serve(tail, paths, stdout, stderr),
        "rpc" => cmd_stage4::cmd_rpc(tail, paths, stdout, stderr),
        "lldb-setup" => cmd_stage4_2::cmd_lldb_setup(tail, paths, stdout, stderr),
        "symbolicate" => cmd_stage4_2::cmd_symbolicate(tail, paths, stdout, stderr),
        "device" => cmd_stage4_2::cmd_device(tail, paths, stdout, stderr),
        "distro" => cmd_stage4_2::cmd_distro(tail, paths, stdout, stderr),
        "schema" => cmd_stage4::cmd_schema(tail, stdout, stderr),
        "mcp" => cmd_stage4::cmd_mcp(tail, paths, stdout, stderr),
        "hub" => cmd_stage4::cmd_hub(tail, paths, stdout, stderr),
        "upload" => cmd_upload::cmd_upload(tail, stdout, stderr),
        "sign" => cmd_stage4_4::cmd_sign(tail, stdout, stderr),
        other => {
            write_line(
                stderr,
                format_args!(
                    "{PRODUCT_NAME}: unknown or unimplemented subcommand '{other}' \
                     (run '{PRODUCT_NAME} --help' for available commands)."
                ),
            );
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

fn maybe_handle_tty_update_checks(
    subcommand: &str,
    tail: &[String],
    paths: &ToolboxPaths,
    stderr: &mut dyn Write,
) {
    if !io::stderr().is_terminal() {
        return;
    }
    let update_env = UpdateCheckEnv::from_process();
    if is_update_check_suppressed(&update_env) {
        return;
    }
    maybe_emit_cached_update_notice(paths, &update_env, stderr);
    maybe_spawn_background_update_check(subcommand, tail, paths, &update_env);
}

fn should_emit_update_notice(subcommand: &str, tail: &[String]) -> bool {
    if matches!(
        subcommand,
        "uninstall" | "implode" | "serve" | "rpc" | "mcp" | "hub" | "gc" | "disk"
    ) {
        return false;
    }
    if tail
        .iter()
        .any(|arg| matches!(arg.as_str(), "--json" | "--dry-run"))
    {
        return false;
    }
    !(subcommand == "update" && tail.iter().any(|arg| arg == "--background"))
}

fn should_spawn_background_check(
    subcommand: &str,
    tail: &[String],
    is_stderr_tty: bool,
    env_vars: &UpdateCheckEnv,
    record: Option<&UpdateCheckRecord>,
    channel: Channel,
    now_unix: u64,
) -> bool {
    if !is_stderr_tty || is_update_check_suppressed(env_vars) {
        return false;
    }
    if subcommand == "update" || !should_emit_update_notice(subcommand, tail) {
        return false;
    }
    is_check_due_for_channel(record, channel, now_unix)
}

fn maybe_spawn_background_update_check(
    subcommand: &str,
    tail: &[String],
    paths: &ToolboxPaths,
    update_env: &UpdateCheckEnv,
) {
    let record = load_update_check_record(paths).ok().flatten();
    let channel = ToolboxConfig::load(paths).map_or(Channel::Stable, |cfg| {
        cfg.effective_channel(TOOLBOX_VERSION)
    });
    let now = unix_timestamp_secs();
    if !should_spawn_background_check(
        subcommand,
        tail,
        true,
        update_env,
        record.as_ref(),
        channel,
        now,
    ) {
        return;
    }
    let Ok(exe) = env::current_exe() else {
        return;
    };
    if let Err(_err) = Command::new(exe)
        .args(["update", "--check", "--background"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {}
}

fn maybe_emit_cached_update_notice(
    paths: &ToolboxPaths,
    update_env: &UpdateCheckEnv,
    stderr: &mut dyn Write,
) {
    let Ok(Some(record)) = load_update_check_record(paths) else {
        return;
    };
    let now = unix_timestamp_secs();
    if let Some(notice) = format_tty_notice(&record, TOOLBOX_VERSION, true, update_env, now) {
        write_line(stderr, format_args!("{PRODUCT_NAME}: {notice}"));
        if let Err(_err) = mark_notice_prompted(paths, &record, now) {}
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
         \x20   simctl [ARGS...]        Apple simctl interface via xsim on Linux (macOS passthrough)\n\
         \x20   xsim [ARGS...]          Managed xsim container lifecycle and compat maintenance\n\
         \x20   xdev [ARGS...]          Managed sibling xdev CLI with exported toolbox paths\n\
         \n\
         MANAGEMENT COMMANDS:\n\
         \x20   status [--disk] [--json]            Show active versions, pins, channel, and paths\n\
         \x20   disk [--json]                       Show human-readable disk usage by store category\n\
         \x20   gc [--dry-run] [-y|--yes] [--no-wait] [--json]  Clean abandoned partials and stale caches\n\
         \x20   which <tool> [--json]               Print the active executable path for a tool\n\
         \x20   install <component> [ver] [--upstream] [--json]  Download, verify, and activate a component\n\
         \x20   update [component...] [--check] [--upstream]     Check or apply manifest or upstream updates\n\
         \x20   rollback <component> [--json]       Roll back offline to previous.json\n\
         \x20   pin <component> <version|--unset>   Hold a component at a pinned version\n\
         \x20   unpin <component> [--json]          Remove a component version pin\n\
         \x20   env <setup|on|off> [--json]         Configure shell PATH snippets and bare shims\n\
         \x20   completions <bash|zsh|fish|nushell|install> [--json]  Print or install shell completions\n\
         \x20   uninstall [-y|--yes] [--profile <path>...] [--purge-images] [--keep-keyring] [--json]  Remove xtoolbox cleanly (alias: implode)\n\
         \x20   doctor [--json]                     Run host, component, OCI engine, and runtime checks\n\
         \x20   setup [--install] [--no-pull] [--engine podman|docker] [--ios-runtime <ver>] [--xcode <ver>] [--dry-run] [--allow-unverified] [--redo <step>] [--json]  Run or preview onboarding\n\
         \x20   apple <command> [--help]            Sign in, browse, download, or manage Apple Artifacts\n\
         \x20   run --app <path.app> [--device <sel>] [--terminate-existing] [--screenshot <path>] [--open-url <url>] [--json]  Boot, install & launch .app\n\
         \x20   serve [--socket <path>] [--max-requests <N>] [--json]       Run local JSON RPC socket\n\
         \x20   rpc <method> [--params <json>] [--socket <path>] [--json]   Call local xtoolbox serve RPC\n\
         \x20   lldb-setup [--toolchain <dir>] [--sdk <dir>] [--python-home <dir>] [--copy] [--json]  Prepare isolated Swift/LLDB shadow tree\n\
         \x20   symbolicate <report.ips> [--binary <path>]... [--json]      Symbolicate iOS JSON .ips crash report\n\
         \x20   device <usb|tailnet> ... [--json]                           Inspect USB readiness or plan iOS 27 Tailnet workflow\n\
         \x20   distro [--os-release <path>] [--json]                       Show Linux distro onboarding and package guidance\n\
         \x20   schema [--format cli|rpc|mcp|all] [--json]                  Print unified command schemas\n\
         \x20   mcp [--max-requests <N>]                                    Run stdio JSON-RPC 2.0 MCP server\n\
         \x20   mcp --print-config                                          Print MCP client configuration as JSON\n\
         \x20   hub [--bind 127.0.0.1:<port>] [--token-env <VAR>] [--json]  Run loopback Browser Hub & HTTP MCP\n\
         \x20   upload <PATH> [--wait] [--dry-run] [--json]  Submit an IPA to App Store Connect\n\
         \x20       Use App-Specific Password (--mode asp / upload login), Team API Key, Individual API Key, or iris (upload --help)\n\
         \x20   sign --app <path.app> --profile <file> --cert <pem> --key <pem> [--output-ipa <ipa>] [--verify-only] [--dry-run] [--json]  Sign/verify App Store .app/.ipa\n\
         \n\
         GLOBAL FLAGS:\n\
         \x20   -h, --help              Show this help message\n\
         \x20   -V, --version           Print version\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_suppresses_cached_notices_and_background_checks_on_a_tty() {
        let env = UpdateCheckEnv::default();
        let tail = [String::from("--xcode=26.3"), String::from("--dry-run")];
        for command in ["setup", "sign", "upload"] {
            assert!(should_emit_update_notice(command, &[]));
            assert!(should_spawn_background_check(
                command,
                &[],
                true,
                &env,
                None,
                Channel::Stable,
                100_010
            ));
            assert!(!should_emit_update_notice(command, &tail));
            assert!(!should_spawn_background_check(
                command,
                &tail,
                true,
                &env,
                None,
                Channel::Stable,
                100_010
            ));
        }
    }

    #[test]
    fn background_spawn_predicate_checks_tty_subcommand_json_and_channel() {
        let clean = UpdateCheckEnv::default();
        let recent_stable = UpdateCheckRecord {
            checked_at_unix: 100_000,
            latest_version: String::from("1.0.0"),
            channel: Channel::Stable,
            prompted_at_unix: None,
        };
        assert!(!should_spawn_background_check(
            "status",
            &[],
            false,
            &clean,
            None,
            Channel::Stable,
            100_010
        ));
        assert!(!should_spawn_background_check(
            "update",
            &[],
            true,
            &clean,
            None,
            Channel::Stable,
            100_010
        ));
        assert!(!should_spawn_background_check(
            "status",
            &[String::from("--json")],
            true,
            &clean,
            None,
            Channel::Stable,
            100_010
        ));
        assert!(!should_spawn_background_check(
            "status",
            &[],
            true,
            &clean,
            Some(&recent_stable),
            Channel::Stable,
            100_010
        ));
        assert!(should_spawn_background_check(
            "status",
            &[],
            true,
            &clean,
            Some(&recent_stable),
            Channel::Nightly,
            100_010
        ));
        assert!(!should_emit_update_notice("uninstall", &[]));
        assert!(!should_emit_update_notice("implode", &[]));
    }

    #[test]
    fn shim_and_stateless_hot_paths_skip_cwd_probe() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut cwd_calls = 0usize;
        let mut env_calls = 0usize;
        let help_args = [String::from("--help")];
        let code = run(
            InvocationMode::Toolbox,
            &help_args,
            None,
            || {
                env_calls += 1;
                EnvSnapshot::default()
            },
            || {
                cwd_calls += 1;
                None
            },
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(cwd_calls, 0);
        assert_eq!(env_calls, 0);

        let dir = tempfile::TempDir::new().unwrap();
        let isolated = EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        };
        let mut bypass_out = Vec::new();
        let mut bypass_err = Vec::new();
        let bypass_code = run(
            InvocationMode::Shim(xtoolbox_core::shim::ShimTool::Simctl),
            &[],
            Some("simctl"),
            || isolated.clone(),
            || {
                cwd_calls += 1;
                None
            },
            &mut bypass_out,
            &mut bypass_err,
        );
        assert_eq!(cwd_calls, 0);
        assert_ne!(bypass_code, ExitCode::SUCCESS);

        let version_args = [String::from("version")];
        let mut ver_out = Vec::new();
        let mut ver_err = Vec::new();
        let ver_code = run(
            InvocationMode::Toolbox,
            &version_args,
            None,
            || isolated.clone(),
            || {
                cwd_calls += 1;
                None
            },
            &mut ver_out,
            &mut ver_err,
        );
        assert_eq!(cwd_calls, 0);
        assert_ne!(ver_code, ExitCode::SUCCESS);
    }
}
