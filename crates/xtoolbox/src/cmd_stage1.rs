//! Stage 1.3 management CLI commands (`env`, `completions`, and `uninstall` / `implode`),
//! each supporting `--json`.

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use serde::Serialize;

use xtoolbox_core::PRODUCT_NAME;
use xtoolbox_core::apple_auth::OsKeyring;
use xtoolbox_core::completions::{
    CompletionInstallOutcome, CompletionShell, ShellDetectionEnv, detect_current_shell,
    install_completion, render_completion_script,
};
use xtoolbox_core::env_setup::{
    EnvSetupOptions, EnvSetupOutcome, EnvShimOutcome, ShellKind, SystemUninstallRunner,
    UninstallEnv, UninstallOptions, UninstallOutcome, set_bare_shims, setup_env,
    uninstall_with_hooks,
};
use xtoolbox_core::paths::{EnvSnapshot, ToolboxPaths};

use crate::dispatch::EXIT_UNAVAILABLE;
use crate::{write_line, write_raw};

const IMPLODE_PROFILES_MAX: usize = 16;

/// Executes `xtoolbox env <setup|on|off> [options]`.
pub fn cmd_env(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        return fail_msg(stderr, "usage: xtoolbox env <setup|on|off> [--json]");
    };
    let tail = args.get(1..).unwrap_or(&[]);
    match sub {
        "setup" => cmd_env_setup(tail, paths, stdout, stderr),
        "on" => cmd_env_toggle(tail, paths, true, stdout, stderr),
        "off" => cmd_env_toggle(tail, paths, false, stdout, stderr),
        other => fail_msg(
            stderr,
            &format!("unknown env subcommand '{other}'; expected setup, on, or off"),
        ),
    }
}

/// Executes `xtoolbox completions <bash|zsh|fish|nushell|install>`.
pub fn cmd_completions(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        return fail_msg(
            stderr,
            "usage: xtoolbox completions <bash|zsh|fish|nushell|install [--shell <name>] [--json]>",
        );
    };
    if sub == "install" {
        let tail = args.get(1..).unwrap_or(&[]);
        return cmd_completions_install(tail, paths, stdout, stderr);
    }
    if args.len() > 1 {
        return fail_msg(
            stderr,
            "usage: xtoolbox completions <bash|zsh|fish|nushell|install [--shell <name>] [--json]>",
        );
    }
    let Some(shell) = CompletionShell::parse(sub) else {
        return fail_msg(
            stderr,
            &format!("unsupported shell '{sub}' (expected bash, zsh, fish, or nushell)"),
        );
    };
    write_raw(stdout, format_args!("{}", render_completion_script(shell)));
    ExitCode::SUCCESS
}

fn cmd_completions_install(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let parsed = match parse_completions_install_args(args) {
        Ok(opts) => opts,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let Some(shell) = parsed
        .shell
        .or_else(|| detect_current_shell(&ShellDetectionEnv::from_process()))
    else {
        return fail_msg(
            stderr,
            "could not detect current shell; pass --shell bash|zsh|fish|nushell",
        );
    };
    let env_snap = EnvSnapshot::from_process();
    match install_completion(shell, paths, env_snap.home.as_deref(), parsed.config_only) {
        Ok(outcome) => emit_completions_install(&outcome, parsed.json, stdout, stderr),
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

struct ParsedCompletionsInstall {
    shell: Option<CompletionShell>,
    config_only: bool,
    json: bool,
}

fn parse_completions_install_args(args: &[String]) -> Result<ParsedCompletionsInstall, String> {
    let mut shell = None;
    let mut config_only = false;
    let mut json = false;
    let mut idx = 0_usize;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "--json" => json = true,
            "--config-only" => config_only = true,
            "--shell" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--shell requires bash, zsh, fish, or nushell"))?;
                shell = Some(CompletionShell::parse(val).ok_or_else(|| {
                    format!("unsupported shell '{val}' (expected bash, zsh, fish, or nushell)")
                })?);
            }
            other => {
                return Err(format!(
                    "unknown argument '{other}' for completions install"
                ));
            }
        }
        idx = idx.saturating_add(1);
    }
    Ok(ParsedCompletionsInstall {
        shell,
        config_only,
        json,
    })
}

fn emit_completions_install(
    outcome: &CompletionInstallOutcome,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(outcome, stdout, stderr);
    }
    write_line(
        stdout,
        format_args!(
            "Installed {} completions: {}",
            outcome.shell.as_str(),
            outcome.installed_path.display()
        ),
    );
    write_line(stdout, format_args!("{}", outcome.activation_hint));
    ExitCode::SUCCESS
}

/// Executes `xtoolbox uninstall [-y|--yes] [--profile <path>...] [--purge-images] [--keep-keyring] [--json]`
/// (and backward-compatible alias `xtoolbox implode`).
pub fn cmd_uninstall(
    command_name: &str,
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let parsed = match parse_uninstall_args(command_name, args) {
        Ok(opts) => opts,
        Err(msg) => return fail_msg(stderr, &msg),
    };

    let confirmed = if parsed.yes {
        true
    } else if !parsed.json && io::stdin().is_terminal() {
        prompt_uninstall_confirmation(stderr)
    } else {
        false
    };

    let env_snap = UninstallEnv::from_process();
    let runner = SystemUninstallRunner::new(env_snap.path_env.clone());
    let keyring = OsKeyring::from_process();
    let options = UninstallOptions {
        confirmed,
        user_home_guard: env_snap.home,
        path_env: env_snap.path_env,
        xdg_data_home: env_snap.xdg_data_home,
        install_bin_dir: env_snap.install_bin_dir,
        ..parsed.options
    };

    match uninstall_with_hooks(paths, &options, &runner, Some(&keyring)) {
        Ok(outcome) => emit_uninstall(&outcome, parsed.json, stdout, stderr),
        Err(err) => {
            write_line(stderr, format_args!("{PRODUCT_NAME}: {err}"));
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

fn cmd_env_setup(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let (options, json) = match parse_env_setup_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    match setup_env(paths, &options) {
        Ok(outcome) => emit_env_setup(&outcome, json, stdout, stderr),
        Err(err) => {
            write_line(stderr, format_args!("{PRODUCT_NAME}: {err}"));
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

fn cmd_env_toggle(
    args: &[String],
    paths: &ToolboxPaths,
    enabled: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let json = match parse_json_only(args, if enabled { "env on" } else { "env off" }) {
        Ok(flag) => flag,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    match set_bare_shims(paths, enabled) {
        Ok(outcome) => emit_env_toggle(&outcome, json, stdout, stderr),
        Err(err) => {
            write_line(stderr, format_args!("{PRODUCT_NAME}: {err}"));
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

fn parse_env_setup_args(args: &[String]) -> Result<(EnvSetupOptions, bool), String> {
    let mut options = EnvSetupOptions::default();
    let mut json = false;
    let mut idx: usize = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "--refresh" => options.refresh = true,
            "--json" => json = true,
            "--profile" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| String::from("--profile requires a file path"))?;
                options.profile_path = Some(PathBuf::from(val));
            }
            "--shell" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--shell requires posix or fish"))?;
                options.shell =
                    Some(ShellKind::parse(val).ok_or_else(|| {
                        format!("unsupported shell '{val}' (expected posix|fish)")
                    })?);
            }
            other => return Err(format!("unknown argument '{other}' for env setup")),
        }
        idx = idx.saturating_add(1);
    }

    Ok((options, json))
}

struct ParsedUninstallArgs {
    yes: bool,
    json: bool,
    options: UninstallOptions,
}

fn parse_uninstall_args(
    command_name: &str,
    args: &[String],
) -> Result<ParsedUninstallArgs, String> {
    let mut yes = false;
    let mut json = false;
    let mut options = UninstallOptions::default();
    let mut idx: usize = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-y" | "--yes" => yes = true,
            "--json" => json = true,
            "--purge-images" => options.purge_images = true,
            "--keep-keyring" => options.keep_keyring = true,
            "--profile" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| String::from("--profile requires a file path"))?;
                if options.profile_paths.len() >= IMPLODE_PROFILES_MAX {
                    return Err(format!(
                        "too many --profile arguments (max {IMPLODE_PROFILES_MAX})"
                    ));
                }
                options.profile_paths.push(PathBuf::from(val));
            }
            other => return Err(format!("unknown argument '{other}' for {command_name}")),
        }
        idx = idx.saturating_add(1);
    }

    Ok(ParsedUninstallArgs { yes, json, options })
}

fn parse_json_only(args: &[String], cmd: &str) -> Result<bool, String> {
    let mut json = false;
    for arg in args {
        if arg == "--json" {
            json = true;
        } else {
            return Err(format!("unknown argument '{arg}' for {cmd}"));
        }
    }
    Ok(json)
}

fn prompt_uninstall_confirmation(stderr: &mut dyn Write) -> bool {
    write_raw(
        stderr,
        format_args!(
            "{PRODUCT_NAME}: this stops running xsim sessions, removes xtoolbox data, cache, \
             config, and state directories, and cleans shell/desktop/keyring entries.\n\
             Type 'yes' to confirm: "
        ),
    );
    if let Err(_err) = stderr.flush() {}
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_err() {
        return false;
    }
    input.trim().eq_ignore_ascii_case("yes")
}

fn emit_env_setup(
    outcome: &EnvSetupOutcome,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(outcome, stdout, stderr);
    }
    write_line(stdout, format_args!("Wrote shell environment snippets:"));
    write_line(
        stdout,
        format_args!("  POSIX: {}", outcome.snippets.posix_env.display()),
    );
    write_line(
        stdout,
        format_args!("  fish:  {}", outcome.snippets.fish_env.display()),
    );
    if outcome.shims_synced {
        write_line(
            stdout,
            format_args!(
                "Synchronized shims in {} (bare_shims: {}).",
                outcome.snippets.bin_dir.display(),
                outcome.bare_shims
            ),
        );
    }
    if let Some(profile) = &outcome.updated_profile {
        write_line(
            stdout,
            format_args!("Updated profile: {}", profile.display()),
        );
    } else {
        let escaped = xtoolbox_core::env_setup::escape_posix_single_quoted(
            &outcome.snippets.posix_env.display().to_string(),
        );
        write_line(stdout, format_args!("Source in POSIX shell: . {escaped}"));
    }
    ExitCode::SUCCESS
}

fn emit_env_toggle(
    outcome: &EnvShimOutcome,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(outcome, stdout, stderr);
    }
    if outcome.bare_shims {
        write_line(
            stdout,
            format_args!(
                "Enabled bare shims (xtool, swift, simctl{}) in {}.",
                if cfg!(target_os = "macos") {
                    ""
                } else {
                    ", xcrun"
                },
                outcome.bin_dir.display()
            ),
        );
    } else {
        write_line(
            stdout,
            format_args!(
                "Disabled bare shims in {} (xtoolbox, xdev, and xsim remain active).",
                outcome.bin_dir.display()
            ),
        );
    }
    ExitCode::SUCCESS
}

fn emit_uninstall(
    outcome: &UninstallOutcome,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(outcome, stdout, stderr);
    }
    emit_uninstall_runtime_summary(outcome, stdout);
    if outcome.removed_dirs.is_empty() {
        write_line(
            stdout,
            format_args!("No xtoolbox directories were present."),
        );
    } else {
        write_line(stdout, format_args!("Removed xtoolbox directories:"));
        for dir in &outcome.removed_dirs {
            write_line(stdout, format_args!("  {}", dir.display()));
        }
    }
    for profile in &outcome.cleaned_profiles {
        write_line(
            stdout,
            format_args!("Cleaned profile block: {}", profile.display()),
        );
    }
    for file in &outcome.removed_desktop_files {
        write_line(
            stdout,
            format_args!("Removed desktop entry: {}", file.display()),
        );
    }
    for link in &outcome.removed_external_symlinks {
        write_line(
            stdout,
            format_args!("Removed external symlink: {}", link.display()),
        );
    }
    for warning in &outcome.warnings {
        write_line(stderr, format_args!("{PRODUCT_NAME}: warning: {warning}"));
    }
    ExitCode::SUCCESS
}

fn emit_uninstall_runtime_summary(outcome: &UninstallOutcome, stdout: &mut dyn Write) {
    if outcome.xsim_shutdown_attempted {
        write_line(stdout, format_args!("Stopped running xsim sessions."));
    }
    if !outcome.removed_containers.is_empty() {
        write_line(
            stdout,
            format_args!(
                "Removed {} xsim container(s): {}",
                outcome.removed_container_count,
                outcome.removed_containers.join(", ")
            ),
        );
    }
    if outcome.purge_images_requested {
        if outcome.removed_images.is_empty() {
            write_line(
                stdout,
                format_args!("No xsim-runtime OCI images were found to purge."),
            );
        } else {
            write_line(
                stdout,
                format_args!(
                    "Removed xsim-runtime OCI image(s): {}",
                    outcome.removed_images.join(", ")
                ),
            );
        }
    } else {
        write_line(
            stdout,
            format_args!("Kept xsim-runtime OCI images (pass --purge-images to remove them)."),
        );
    }
    if outcome.keyring.kept {
        write_line(
            stdout,
            format_args!("Kept OS keyring entries (--keep-keyring)."),
        );
    } else if !outcome.keyring.cleared_accounts.is_empty() || outcome.keyring.cleared_service {
        write_line(
            stdout,
            format_args!("Cleared saved Apple Account entries from the OS keyring."),
        );
    }
}

fn emit_json<T: Serialize>(value: &T, stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(rendered) => {
            write_line(stdout, format_args!("{rendered}"));
            ExitCode::SUCCESS
        }
        Err(err) => fail_msg(stderr, &format!("failed to serialize JSON output: {err}")),
    }
}

fn fail_msg(stderr: &mut dyn Write, message: &str) -> ExitCode {
    write_line(stderr, format_args!("{PRODUCT_NAME}: {message}"));
    ExitCode::from(EXIT_UNAVAILABLE)
}
