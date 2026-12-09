//! Stage 5.1 CLI commands (`run` and `serve`), each supporting `--json`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::thread;
use std::time::Duration;

use xtoolbox_core::PRODUCT_NAME;
use xtoolbox_core::manifest::ComponentId;
use xtoolbox_core::paths::ToolboxPaths;
use xtoolbox_core::rpc::{ServeOptions, serve_unix_socket};
use xtoolbox_core::runner::{
    LAUNCH_RETRY_DELAYS_SECS, RunOutcome, build_run_steps, is_transient_launch_error,
    parse_launch_pid, parse_simctl_devices_json, read_app_bundle_id, select_target_device,
};

use crate::dispatch::{EXIT_UNAVAILABLE, apply_xsim_env, resolve_tool_executable};
use crate::write_line;

#[derive(Debug, Default)]
struct ServeFlags {
    socket: Option<PathBuf>,
    max_requests: Option<u64>,
    json: bool,
}

#[derive(Debug, Default)]
struct RunFlags {
    app: Option<PathBuf>,
    device: Option<String>,
    bundle_id: Option<String>,
    dry_run: bool,
    json: bool,
    launch_args: Vec<String>,
}

/// Executes `xtoolbox serve [--socket <path>] [--max-requests <N>] [--json]`.
pub fn cmd_serve(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_serve_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let options = ServeOptions {
        socket_path: flags.socket,
        max_requests: flags.max_requests,
    };
    #[cfg(unix)]
    {
        match serve_unix_socket(paths, &options) {
            Ok(report) => {
                if flags.json {
                    return emit_json(&report, stdout, stderr);
                }
                write_line(
                    stdout,
                    format_args!(
                        "Served {} request(s) on {}",
                        report.requests_served,
                        report.socket_path.display()
                    ),
                );
                ExitCode::SUCCESS
            }
            Err(err) => fail_msg(stderr, &err.to_string()),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (stdout, options, paths);
        fail_msg(
            stderr,
            "xtoolbox serve UNIX domain sockets are only supported on Unix hosts",
        )
    }
}

/// Executes `xtoolbox run --app <path.app> [--device <sel>] [--bundle-id <id>] [--dry-run] [--json] [-- <args...>]`.
pub fn cmd_run(
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_run_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let Some(app_path) = flags.app else {
        return fail_msg(
            stderr,
            "usage: xtoolbox run --app <path.app> [--device <udid|name|booted>] [--bundle-id <id>] [--dry-run] [--json] [-- <args...>]",
        );
    };
    if !app_path.is_dir() {
        return fail_msg(
            stderr,
            &format!(
                "app bundle '{}' does not exist or is not a directory",
                app_path.display()
            ),
        );
    }

    let bundle_id = match flags.bundle_id {
        Some(id) if !id.trim().is_empty() => id,
        Some(_) => return fail_msg(stderr, "--bundle-id must not be empty"),
        None => match read_app_bundle_id(&app_path) {
            Ok(id) => id,
            Err(err) => return fail_msg(stderr, &err.to_string()),
        },
    };

    let outcome = match execute_run_flow(
        paths,
        cwd,
        &app_path,
        &bundle_id,
        flags.device.as_deref(),
        flags.dry_run,
        &flags.launch_args,
    ) {
        Ok(res) => res,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    emit_run_outcome(&outcome, flags.json, stdout, stderr)
}

fn execute_run_flow(
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    app_path: &Path,
    bundle_id: &str,
    device_selector: Option<&str>,
    dry_run: bool,
    launch_args: &[String],
) -> Result<RunOutcome, String> {
    let list_argv = ["simctl", "list", "devices", "--json"];
    let list_out = run_simctl_captured(paths, cwd, &list_argv)?;
    let devices = parse_simctl_devices_json(&list_out).map_err(|err| err.to_string())?;
    let device = select_target_device(&devices, device_selector).map_err(|err| err.to_string())?;
    let steps = build_run_steps(app_path, bundle_id, &device, launch_args);

    let mut pid = None;
    if !dry_run {
        for action in &steps {
            let argv_strs: Vec<&str> = action.argv.iter().map(String::as_str).collect();
            if action.step == "launch" {
                let step_stdout = execute_launch_with_retry(paths, cwd, &argv_strs)?;
                let text = String::from_utf8_lossy(&step_stdout);
                pid = parse_launch_pid(&text, bundle_id);
            } else {
                run_simctl_captured(paths, cwd, &argv_strs)?;
            }
        }
    }

    Ok(RunOutcome {
        ok: true,
        dry_run,
        app_path: app_path.to_path_buf(),
        bundle_id: bundle_id.to_owned(),
        device,
        steps,
        pid,
    })
}

fn execute_launch_with_retry(
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    argv: &[&str],
) -> Result<Vec<u8>, String> {
    let mut attempt = 0usize;
    loop {
        match run_simctl_captured(paths, cwd, argv) {
            Ok(stdout) => return Ok(stdout),
            Err(err) => {
                let Some(delay_secs) = LAUNCH_RETRY_DELAYS_SECS.get(attempt).copied() else {
                    return Err(err);
                };
                if !is_transient_launch_error(&err) {
                    return Err(err);
                }
                attempt = attempt.saturating_add(1);
                thread::sleep(Duration::from_secs(delay_secs));
            }
        }
    }
}

fn run_simctl_captured(
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    argv: &[&str],
) -> Result<Vec<u8>, String> {
    let mut cmd = build_simctl_command(paths, cwd)?;
    cmd.args(argv);
    let output = cmd
        .output()
        .map_err(|err| format!("failed to execute simulator backend: {err}"))?;
    if !output.status.success() {
        let stderr_text = String::from_utf8_lossy(&output.stderr);
        let stdout_text = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr_text.trim().is_empty() {
            stdout_text.trim().to_owned()
        } else {
            stderr_text.trim().to_owned()
        };
        return Err(format!(
            "'{}' exited with {}: {detail}",
            argv.join(" "),
            output.status.code().unwrap_or(1)
        ));
    }
    Ok(output.stdout)
}

#[cfg(target_os = "macos")]
fn build_simctl_command(_paths: &ToolboxPaths, _cwd: Option<&Path>) -> Result<Command, String> {
    Ok(Command::new("xcrun"))
}

#[cfg(not(target_os = "macos"))]
fn build_simctl_command(paths: &ToolboxPaths, cwd: Option<&Path>) -> Result<Command, String> {
    let xsim_bin = resolve_tool_executable(paths, cwd, ComponentId::Xsim)
        .map_err(|err| err.to_string())?
        .ok_or_else(|| String::from("xsim is not installed. Run 'xtoolbox install xsim'."))?;
    let mut command = Command::new(&xsim_bin);
    apply_xsim_env(&mut command, paths);
    Ok(command)
}

fn parse_serve_args(args: &[String]) -> Result<ServeFlags, String> {
    let mut flags = ServeFlags::default();
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "--json" => flags.json = true,
            "--socket" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--socket requires a path"))?;
                flags.socket = Some(PathBuf::from(val));
            }
            "--max-requests" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--max-requests requires a positive integer"))?;
                flags.max_requests = Some(parse_positive_u64(val, "--max-requests")?);
            }
            _ => {
                if let Some(raw) = arg.strip_prefix("--socket=") {
                    flags.socket = Some(PathBuf::from(raw));
                } else if let Some(raw) = arg.strip_prefix("--max-requests=") {
                    flags.max_requests = Some(parse_positive_u64(raw, "--max-requests")?);
                } else {
                    return Err(format!("unknown option '{arg}' for serve"));
                }
            }
        }
        idx = idx.saturating_add(1);
    }
    Ok(flags)
}

fn parse_positive_u64(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("{flag} requires an integer >= 1"))
}

fn parse_run_args(args: &[String]) -> Result<RunFlags, String> {
    let mut flags = RunFlags::default();
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        if arg == "--" {
            flags.launch_args = args.get(idx.saturating_add(1)..).unwrap_or(&[]).to_vec();
            break;
        }
        if assign_run_flag(arg, args.get(idx.saturating_add(1)), &mut flags, &mut idx)? {
            idx = idx.saturating_add(1);
            continue;
        }
        if !arg.starts_with('-') && flags.app.is_none() {
            flags.app = Some(PathBuf::from(arg));
            idx = idx.saturating_add(1);
            continue;
        }
        return Err(format!("unknown argument '{arg}' for run"));
    }
    Ok(flags)
}

fn assign_run_flag(
    arg: &str,
    next: Option<&String>,
    flags: &mut RunFlags,
    idx: &mut usize,
) -> Result<bool, String> {
    match arg {
        "--json" => flags.json = true,
        "--dry-run" => flags.dry_run = true,
        "--app" | "--device" | "--bundle-id" => {
            *idx = idx.saturating_add(1);
            let val = next.ok_or_else(|| format!("{arg} requires a value"))?;
            set_run_kv_flag(arg, val, flags);
        }
        _ => {
            if let Some(val) = arg.strip_prefix("--app=") {
                set_run_kv_flag("--app", val, flags);
            } else if let Some(val) = arg.strip_prefix("--device=") {
                set_run_kv_flag("--device", val, flags);
            } else if let Some(val) = arg.strip_prefix("--bundle-id=") {
                set_run_kv_flag("--bundle-id", val, flags);
            } else {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn set_run_kv_flag(flag: &str, val: &str, flags: &mut RunFlags) {
    match flag {
        "--app" => flags.app = Some(PathBuf::from(val)),
        "--device" => flags.device = Some(val.to_owned()),
        "--bundle-id" => flags.bundle_id = Some(val.to_owned()),
        _ => {}
    }
}

fn emit_run_outcome(
    outcome: &RunOutcome,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(outcome, stdout, stderr);
    }
    let pid_note = outcome
        .pid
        .map_or(String::new(), |pid| format!(" (pid {pid})"));
    let mode = if outcome.dry_run {
        "Planned"
    } else {
        "Launched"
    };
    write_line(
        stdout,
        format_args!(
            "{mode} {}{pid_note} on {} ({})",
            outcome.bundle_id, outcome.device.name, outcome.device.udid
        ),
    );
    ExitCode::SUCCESS
}

fn emit_json(
    value: &impl serde::Serialize,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(text) => {
            write_line(stdout, format_args!("{text}"));
            ExitCode::SUCCESS
        }
        Err(err) => fail_msg(stderr, &format!("JSON serialization failed: {err}")),
    }
}

fn fail_msg(stderr: &mut dyn Write, msg: &str) -> ExitCode {
    write_line(stderr, format_args!("{PRODUCT_NAME}: {msg}"));
    ExitCode::from(EXIT_UNAVAILABLE)
}
