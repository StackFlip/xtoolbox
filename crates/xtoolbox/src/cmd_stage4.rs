//! Stage 4.3 & 5.1–5.2 CLI commands (`run`, `serve`, `rpc`, `schema`, `mcp`, `hub`),
//! each supporting `--json` where applicable.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::thread;
use std::time::Duration;

use xtoolbox_core::command_schema::{
    COMMAND_TABLE, CommandCategory, SchemaFormat, export_schema_json,
};
use xtoolbox_core::hub::{HubOptions, HubServer, read_bearer_token_from_env};
use xtoolbox_core::manifest::ComponentId;
use xtoolbox_core::mcp::serve_mcp_stdio;
use xtoolbox_core::paths::ToolboxPaths;
use xtoolbox_core::rpc::{RPC_PROTOCOL_VERSION, RpcRequest, ServeOptions, serve_unix_socket};
use xtoolbox_core::runner::{
    LAUNCH_RETRY_DELAYS_SECS, RunOutcome, RunStepOptions, build_run_steps_with_options,
    is_transient_launch_error, parse_launch_pid, parse_simctl_devices_json, read_app_bundle_id,
    select_target_device, simctl_command_prefix, simulator_failure_detail,
};
use xtoolbox_core::xsim::build_xsim_command;
use xtoolbox_core::{CoreError, PRODUCT_NAME};

use crate::dispatch::EXIT_UNAVAILABLE;
use crate::write_line;

#[derive(Debug, Default)]
struct ServeFlags {
    socket: Option<PathBuf>,
    max_requests: Option<u64>,
    json: bool,
}

#[derive(Debug, Default)]
struct RpcFlags {
    method: Option<String>,
    params_raw: Option<String>,
    socket: Option<PathBuf>,
    json: bool,
    help: bool,
}

#[derive(Debug, Default)]
struct RunFlags {
    app: Option<PathBuf>,
    device: Option<String>,
    bundle_id: Option<String>,
    screenshot: Option<PathBuf>,
    open_url: Option<String>,
    terminate_existing: bool,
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

/// Executes `xtoolbox rpc <method> [--params <json>] [--socket <path>] [--json]`.
pub fn cmd_rpc(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_rpc_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    if flags.help {
        write_line(
            stdout,
            format_args!(
                "Usage: {PRODUCT_NAME} rpc <method> [--params <json>] [--socket <path>] [--json]"
            ),
        );
        return ExitCode::SUCCESS;
    }
    let Some(method) = flags.method else {
        return fail_msg(
            stderr,
            "usage: xtoolbox rpc <method> [--params <json>] [--socket <path>] [--json]",
        );
    };
    let params = match flags.params_raw {
        Some(raw) => match serde_json::from_str::<serde_json::Value>(&raw) {
            Ok(val) => val,
            Err(err) => return fail_msg(stderr, &format!("invalid --params JSON: {err}")),
        },
        None => serde_json::json!({}),
    };
    let socket_path = flags.socket.unwrap_or_else(|| paths.rpc_socket_path());
    let req = RpcRequest {
        protocol: Some(RPC_PROTOCOL_VERSION),
        id: serde_json::json!(1),
        method,
        params,
    };

    #[cfg(unix)]
    {
        let resp = match xtoolbox_core::rpc::send_rpc_request(&socket_path, &req) {
            Ok(r) => r,
            Err(err) => return fail_msg(stderr, &err.to_string()),
        };
        if flags.json {
            let emit_code = emit_json(&resp, stdout, stderr);
            if !resp.ok {
                return ExitCode::from(EXIT_UNAVAILABLE);
            }
            return emit_code;
        }
        if resp.ok {
            let payload = resp.result.unwrap_or(serde_json::Value::Null);
            return emit_json(&payload, stdout, stderr);
        }
        let err_detail = resp.error.map_or_else(
            || String::from("RPC call failed"),
            |e| format!("{}: {}", e.code, e.message),
        );
        fail_msg(stderr, &err_detail)
    }
    #[cfg(not(unix))]
    {
        let _ = (stdout, req, socket_path);
        fail_msg(
            stderr,
            "xtoolbox rpc UNIX domain sockets are only supported on Unix hosts",
        )
    }
}

/// Executes `xtoolbox run --app <path.app> [--device <sel>] [--bundle-id <id>] [--terminate-existing] [--screenshot <path>] [--open-url <url>] [--dry-run] [--json] [-- <args...>]`.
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
    let Some(ref app_path) = flags.app else {
        return fail_msg(
            stderr,
            "usage: xtoolbox run --app <path.app> [--device <udid|name|booted>] [--bundle-id <id>] [--terminate-existing] [--screenshot <path>] [--open-url <url>] [--dry-run] [--json] [-- <args...>]",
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
    let bundle_id = match resolve_run_bundle_id(app_path, flags.bundle_id.as_deref()) {
        Ok(id) => id,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let outcome = match execute_run_flow(paths, cwd, app_path, &bundle_id, &flags) {
        Ok(res) => res,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    emit_run_outcome(&outcome, flags.json, stdout, stderr)
}

fn resolve_run_bundle_id(app_path: &Path, override_id: Option<&str>) -> Result<String, String> {
    match override_id {
        Some(id) if !id.trim().is_empty() => Ok(id.to_owned()),
        Some(_) => Err(String::from("--bundle-id must not be empty")),
        None => read_app_bundle_id(app_path).map_err(|err| err.to_string()),
    }
}

fn execute_run_flow(
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    app_path: &Path,
    bundle_id: &str,
    flags: &RunFlags,
) -> Result<RunOutcome, String> {
    let list_argv = ["simctl", "list", "devices", "--json"];
    let list_out = run_simctl_captured(paths, cwd, &list_argv)?;
    let devices = parse_simctl_devices_json(&list_out).map_err(|err| err.to_string())?;
    let device =
        select_target_device(&devices, flags.device.as_deref()).map_err(|err| err.to_string())?;
    let step_opts = RunStepOptions {
        terminate_existing: flags.terminate_existing,
        open_url: flags.open_url.as_deref(),
        screenshot_path: flags.screenshot.as_deref(),
    };
    let steps =
        build_run_steps_with_options(app_path, bundle_id, &device, &flags.launch_args, &step_opts);

    let mut pid = None;
    if !flags.dry_run {
        for action in &steps {
            let argv_strs: Vec<&str> = action.argv.iter().map(String::as_str).collect();
            match action.step.as_str() {
                "terminate" => if run_simctl_captured(paths, cwd, &argv_strs).is_err() {},
                "launch" => {
                    let step_stdout = execute_launch_with_retry(paths, cwd, &argv_strs)?;
                    let text = String::from_utf8_lossy(&step_stdout);
                    pid = parse_launch_pid(&text, bundle_id);
                }
                "screenshot" => {
                    let delay = screenshot_settle_delay();
                    if !delay.is_zero() {
                        thread::sleep(delay);
                    }
                    let _ = run_simctl_captured(paths, cwd, &argv_strs)?;
                }
                _ => {
                    let _ = run_simctl_captured(paths, cwd, &argv_strs)?;
                }
            }
        }
    }

    Ok(RunOutcome {
        ok: true,
        dry_run: flags.dry_run,
        app_path: app_path.to_path_buf(),
        bundle_id: bundle_id.to_owned(),
        device,
        steps,
        pid,
        screenshot_path: flags.screenshot.clone(),
        opened_url: flags.open_url.clone(),
    })
}

#[expect(
    clippy::disallowed_methods,
    reason = "Read the screenshot delay at the CLI boundary only when capturing a screenshot."
)]
fn screenshot_settle_delay() -> Duration {
    let value = std::env::var("XTOOLBOX_SCREENSHOT_DELAY_MS").ok();
    parse_screenshot_delay(value.as_deref())
}

fn parse_screenshot_delay(value: Option<&str>) -> Duration {
    // Allow slower apps to settle without delaying a run by more than ten seconds.
    const DELAY_MS_MAX: u64 = 10_000;
    let millis = value
        .and_then(|raw| raw.parse::<u64>().ok())
        .unwrap_or(1500);
    Duration::from_millis(millis.min(DELAY_MS_MAX))
}

enum SimctlFailure {
    Command(String),
    Exited {
        prefix: &'static str,
        code: i32,
        detail: String,
    },
}

impl From<SimctlFailure> for String {
    fn from(failure: SimctlFailure) -> Self {
        match failure {
            SimctlFailure::Command(message) => message,
            SimctlFailure::Exited {
                prefix,
                code,
                detail,
            } => {
                format!("{prefix} exited with {code}: {detail}")
            }
        }
    }
}

fn execute_launch_with_retry(
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    argv: &[&str],
) -> Result<Vec<u8>, String> {
    for delay_secs in LAUNCH_RETRY_DELAYS_SECS {
        match run_simctl_captured(paths, cwd, argv) {
            Ok(stdout) => return Ok(stdout),
            Err(SimctlFailure::Exited { detail, .. }) if is_transient_launch_error(&detail) => {
                thread::sleep(Duration::from_secs(delay_secs));
            }
            Err(err) => return Err(err.into()),
        }
    }
    run_simctl_captured(paths, cwd, argv).map_err(String::from)
}

fn run_simctl_captured(
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    argv: &[&str],
) -> Result<Vec<u8>, SimctlFailure> {
    let mut cmd = build_simctl_command(paths, cwd).map_err(SimctlFailure::Command)?;
    cmd.args(argv);
    let output = cmd.output().map_err(|err| {
        SimctlFailure::Command(format!("failed to execute simulator backend: {err}"))
    })?;
    if !output.status.success() {
        return Err(SimctlFailure::Exited {
            prefix: simctl_command_prefix(argv),
            code: output.status.code().unwrap_or(1),
            detail: simulator_failure_detail(&output, argv),
        });
    }
    Ok(output.stdout)
}

fn build_simctl_command(paths: &ToolboxPaths, cwd: Option<&Path>) -> Result<Command, String> {
    build_xsim_command(paths, cwd).map_err(|err| match err {
        CoreError::NoActiveVersion {
            component: ComponentId::Xsim,
        } => String::from("xsim is not installed. Run 'xtoolbox install xsim'."),
        other => other.to_string(),
    })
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

fn parse_rpc_args(args: &[String]) -> Result<RpcFlags, String> {
    let mut flags = RpcFlags::default();
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => {
                flags.help = true;
                return Ok(flags);
            }
            "--json" => flags.json = true,
            "--params" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--params requires a JSON string"))?;
                flags.params_raw = Some(val.clone());
            }
            "--socket" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--socket requires a path"))?;
                flags.socket = Some(PathBuf::from(val));
            }
            _ => parse_rpc_extra(arg, &mut flags)?,
        }
        idx = idx.saturating_add(1);
    }
    Ok(flags)
}

fn parse_rpc_extra(arg: &str, flags: &mut RpcFlags) -> Result<(), String> {
    if let Some(raw) = arg.strip_prefix("--params=") {
        flags.params_raw = Some(raw.to_owned());
        return Ok(());
    }
    if let Some(raw) = arg.strip_prefix("--socket=") {
        flags.socket = Some(PathBuf::from(raw));
        return Ok(());
    }
    if !arg.starts_with('-') && flags.method.is_none() {
        flags.method = Some(arg.to_owned());
        return Ok(());
    }
    Err(format!("unknown argument '{arg}' for rpc"))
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
        "--terminate-existing" => flags.terminate_existing = true,
        "--app" | "--device" | "--bundle-id" | "--screenshot" | "--open-url" => {
            *idx = idx.saturating_add(1);
            let val = next.ok_or_else(|| format!("{arg} requires a value"))?;
            set_run_kv_flag(arg, val, flags)?;
        }
        _ => {
            if let Some((key, val)) = split_run_kv_eq(arg) {
                set_run_kv_flag(key, val, flags)?;
            } else {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn split_run_kv_eq(arg: &str) -> Option<(&'static str, &str)> {
    for (prefix, key) in [
        ("--app=", "--app"),
        ("--device=", "--device"),
        ("--bundle-id=", "--bundle-id"),
        ("--screenshot=", "--screenshot"),
        ("--open-url=", "--open-url"),
    ] {
        if let Some(val) = arg.strip_prefix(prefix) {
            return Some((key, val));
        }
    }
    None
}

fn set_run_kv_flag(flag: &str, val: &str, flags: &mut RunFlags) -> Result<(), String> {
    match flag {
        "--app" => flags.app = Some(PathBuf::from(val)),
        "--device" => flags.device = Some(val.to_owned()),
        "--bundle-id" => flags.bundle_id = Some(val.to_owned()),
        "--screenshot" => flags.screenshot = Some(PathBuf::from(val)),
        "--open-url" => {
            if val.trim().is_empty() {
                return Err(String::from("--open-url must not be empty"));
            }
            flags.open_url = Some(val.to_owned());
        }
        _ => {}
    }
    Ok(())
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

#[derive(Debug, Default)]
struct SchemaFlags {
    format: SchemaFormat,
    category: Option<CommandCategory>,
    json: bool,
    help: bool,
}

#[derive(Debug, Default)]
struct McpFlags {
    print_config: bool,
    max_requests: Option<u64>,
    help: bool,
}

#[derive(Debug, Default)]
struct HubFlags {
    bind: Option<String>,
    token_env: Option<String>,
    allow_non_loopback: bool,
    max_requests: Option<u64>,
    json: bool,
    help: bool,
}

/// Executes `xtoolbox schema [--format cli|rpc|mcp|all] [--category <cat>] [--json]`.
pub fn cmd_schema(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    let flags = match parse_schema_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    if flags.help {
        write_line(
            stdout,
            format_args!(
                "Usage: {PRODUCT_NAME} schema [--format cli|rpc|mcp|all] [--category <cat>] [--json]"
            ),
        );
        return ExitCode::SUCCESS;
    }
    if flags.json {
        let payload = export_schema_json(flags.format, flags.category);
        return emit_json(&payload, stdout, stderr);
    }
    for desc in COMMAND_TABLE {
        if flags.category.is_some_and(|cat| desc.category != cat) {
            continue;
        }
        let target = match flags.format {
            SchemaFormat::Rpc => desc.rpc_method,
            SchemaFormat::Mcp => desc.mcp_tool,
            SchemaFormat::Cli | SchemaFormat::All => desc.cli_command,
        };
        let id = desc.id;
        let category = desc.category.as_str();
        let summary = desc.summary;
        write_line(
            stdout,
            format_args!("{id:<24} [{category:<10}] {target:<38} {summary}"),
        );
    }
    ExitCode::SUCCESS
}

/// Executes `xtoolbox mcp [--print-config | --max-requests <N>]` over bounded NDJSON stdin/stdout.
pub fn cmd_mcp(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_mcp_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    if flags.help {
        write_line(
            stderr,
            format_args!(
                "Usage: {PRODUCT_NAME} mcp [--print-config | --max-requests <N>]\n  --print-config  Print MCP client configuration as JSON and exit."
            ),
        );
        return ExitCode::SUCCESS;
    }
    if flags.print_config {
        return emit_json(
            &serde_json::json!({
                "mcpServers": {"xtoolbox": {"command": PRODUCT_NAME, "args": ["mcp"]}}
            }),
            stdout,
            stderr,
        );
    }
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    match serve_mcp_stdio(paths, &mut reader, stdout, flags.max_requests) {
        Ok(_) => ExitCode::SUCCESS,
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

/// Executes `xtoolbox hub [--bind 127.0.0.1:<port>] [--token-env <VAR>] [--max-requests <N>] [--json]`.
pub fn cmd_hub(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_hub_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    if flags.help {
        write_line(
            stdout,
            format_args!(
                "Usage: {PRODUCT_NAME} hub [--bind 127.0.0.1:<port>] [--token-env <VAR>] [--max-requests <N>] [--json]"
            ),
        );
        return ExitCode::SUCCESS;
    }
    let bearer_token = match flags.token_env.as_deref() {
        Some(var_name) => match read_bearer_token_from_env(var_name) {
            Ok(secret) => Some(secret),
            Err(err) => return fail_msg(stderr, &err.to_string()),
        },
        None => None,
    };
    let options = HubOptions {
        bind_addr: flags.bind,
        allow_non_loopback: flags.allow_non_loopback,
        bearer_token,
        max_requests: flags.max_requests,
    };
    let server = match HubServer::bind(paths, &options) {
        Ok(srv) => srv,
        Err(err) => return fail_msg(stderr, &err.to_string()),
    };
    write_line(
        stderr,
        format_args!(
            "{PRODUCT_NAME}: hub listening on http://{}",
            server.local_addr()
        ),
    );
    if let Err(_err) = stderr.flush() {}
    match server.run() {
        Ok(report) => {
            if flags.json {
                return emit_json(&report, stdout, stderr);
            }
            write_line(
                stdout,
                format_args!(
                    "Served {} hub request(s) on http://{}",
                    report.requests_served, report.bind_addr
                ),
            );
            ExitCode::SUCCESS
        }
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

fn parse_schema_args(args: &[String]) -> Result<SchemaFlags, String> {
    let mut flags = SchemaFlags::default();
    let mut idx = 0_usize;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => {
                flags.help = true;
                return Ok(flags);
            }
            "--json" => flags.json = true,
            "--format" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--format requires cli|rpc|mcp|all"))?;
                flags.format = parse_schema_format_val(val)?;
            }
            "--category" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--category requires a category name"))?;
                flags.category = Some(parse_schema_category_val(val)?);
            }
            _ => {
                if let Some(raw) = arg.strip_prefix("--format=") {
                    flags.format = parse_schema_format_val(raw)?;
                } else if let Some(raw) = arg.strip_prefix("--category=") {
                    flags.category = Some(parse_schema_category_val(raw)?);
                } else {
                    return Err(format!("unknown option '{arg}' for schema"));
                }
            }
        }
        idx = idx.saturating_add(1);
    }
    Ok(flags)
}

fn parse_schema_format_val(raw: &str) -> Result<SchemaFormat, String> {
    SchemaFormat::parse(raw)
        .ok_or_else(|| format!("invalid --format '{raw}' (expected cli, rpc, mcp, or all)"))
}

fn parse_schema_category_val(raw: &str) -> Result<CommandCategory, String> {
    CommandCategory::parse(raw).ok_or_else(|| format!("invalid --category '{raw}'"))
}

fn parse_mcp_args(args: &[String]) -> Result<McpFlags, String> {
    let mut flags = McpFlags::default();
    let mut idx = 0_usize;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => {
                flags.help = true;
                return Ok(flags);
            }
            "--print-config" => flags.print_config = true,
            "--max-requests" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--max-requests requires a positive integer"))?;
                flags.max_requests = Some(parse_positive_u64(val, "--max-requests")?);
            }
            _ => {
                if let Some(raw) = arg.strip_prefix("--max-requests=") {
                    flags.max_requests = Some(parse_positive_u64(raw, "--max-requests")?);
                } else {
                    return Err(format!("unknown option '{arg}' for mcp"));
                }
            }
        }
        idx = idx.saturating_add(1);
    }
    Ok(flags)
}

fn parse_hub_args(args: &[String]) -> Result<HubFlags, String> {
    let mut flags = HubFlags::default();
    let mut idx = 0_usize;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => {
                flags.help = true;
                return Ok(flags);
            }
            "--json" => flags.json = true,
            "--allow-non-loopback" => flags.allow_non_loopback = true,
            "--bind" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--bind requires host:port"))?;
                flags.bind = Some(val.clone());
            }
            "--token-env" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--token-env requires an env var name"))?;
                flags.token_env = Some(val.clone());
            }
            "--max-requests" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--max-requests requires a positive integer"))?;
                flags.max_requests = Some(parse_positive_u64(val, "--max-requests")?);
            }
            _ => parse_hub_eq_flag(arg, &mut flags)?,
        }
        idx = idx.saturating_add(1);
    }
    Ok(flags)
}

fn parse_hub_eq_flag(arg: &str, flags: &mut HubFlags) -> Result<(), String> {
    if let Some(raw) = arg.strip_prefix("--bind=") {
        flags.bind = Some(raw.to_owned());
        return Ok(());
    }
    if let Some(raw) = arg.strip_prefix("--token-env=") {
        flags.token_env = Some(raw.to_owned());
        return Ok(());
    }
    if let Some(raw) = arg.strip_prefix("--max-requests=") {
        flags.max_requests = Some(parse_positive_u64(raw, "--max-requests")?);
        return Ok(());
    }
    Err(format!("unknown option '{arg}' for hub"))
}

fn fail_msg(stderr: &mut dyn Write, msg: &str) -> ExitCode {
    write_line(stderr, format_args!("{PRODUCT_NAME}: {msg}"));
    ExitCode::from(EXIT_UNAVAILABLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screenshot_delay_defaults_clamps_and_accepts_zero() {
        for value in [None, Some(""), Some("invalid"), Some("-1")] {
            assert_eq!(parse_screenshot_delay(value), Duration::from_millis(1500));
        }
        assert_eq!(parse_screenshot_delay(Some("0")), Duration::ZERO);
        assert_eq!(
            parse_screenshot_delay(Some("42")),
            Duration::from_millis(42)
        );
        assert_eq!(
            parse_screenshot_delay(Some("10001")),
            Duration::from_secs(10)
        );
    }
}
