#![forbid(unsafe_code)]

//! Binary entry point for `xtoolbox-desktop` supporting interactive GPUI launch
//! and headless `--dry-run --json` probing over `0600 STATE/rpc.sock`.

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use xtoolbox_core::PRODUCT_NAME;
use xtoolbox_core::paths::{EnvSnapshot, ToolboxPaths};
use xtoolbox_desktop::client::RpcDaemonClient;
use xtoolbox_desktop::state::DesktopState;
use xtoolbox_desktop::ui::run_desktop_app;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum LaunchMode {
    #[default]
    Gui,
    DryRun,
    Help,
    Version,
}

#[derive(Debug, Default)]
struct CliFlags {
    socket: Option<PathBuf>,
    mode: LaunchMode,
    json: bool,
}

#[expect(
    clippy::disallowed_methods,
    reason = "binary entry point parses CLI argv and resolves XTOOLBOX_HOME"
)]
fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let env_snapshot = EnvSnapshot::from_process();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_entry(&args, &env_snapshot, &mut stdout, &mut stderr)
}

fn run_entry(
    args: &[String],
    env_snapshot: &EnvSnapshot,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_line(stderr, &msg),
    };
    match flags.mode {
        LaunchMode::Help => {
            write_line(
                stdout,
                format_args!(
                    "Usage: {PRODUCT_NAME}-desktop [--socket <path>] [--dry-run] [--json]"
                ),
            );
            return ExitCode::SUCCESS;
        }
        LaunchMode::Version => {
            write_line(
                stdout,
                format_args!("{PRODUCT_NAME}-desktop {}", env!("CARGO_PKG_VERSION")),
            );
            return ExitCode::SUCCESS;
        }
        LaunchMode::Gui | LaunchMode::DryRun => {}
    }

    let socket_path = match resolve_socket_path(flags.socket, env_snapshot) {
        Ok(path) => path,
        Err(msg) => return fail_line(stderr, &msg),
    };
    let client = RpcDaemonClient::new(socket_path);
    if flags.mode == LaunchMode::DryRun {
        return run_dry_run(&client, flags.json, stdout, stderr);
    }
    run_desktop_app(client);
    ExitCode::SUCCESS
}

fn resolve_socket_path(
    override_path: Option<PathBuf>,
    env_snapshot: &EnvSnapshot,
) -> Result<PathBuf, String> {
    if let Some(path) = override_path {
        if path.as_os_str().is_empty() {
            return Err(String::from("--socket path must not be empty"));
        }
        return Ok(path);
    }
    ToolboxPaths::resolve(env_snapshot)
        .map(|paths| paths.rpc_socket_path())
        .map_err(|err| err.to_string())
}

fn run_dry_run(
    client: &RpcDaemonClient,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let mut state = DesktopState::new(client.socket_path().to_path_buf());
    if client.socket_path().exists() {
        match client.fetch_snapshot() {
            Ok(snapshot) => state.ingest_snapshot(&snapshot),
            Err(err) => state.record_rpc_error("dry-run probe", &err),
        }
    }
    let report = state.probe_report();
    if json {
        return match serde_json::to_string_pretty(&report) {
            Ok(text) => {
                write_line(stdout, format_args!("{text}"));
                ExitCode::SUCCESS
            }
            Err(err) => fail_line(stderr, &format!("failed to encode probe JSON: {err}")),
        };
    }
    write_line(
        stdout,
        format_args!(
            "socket={} connected={} components={}",
            report.socket_path.display(),
            report.connected,
            report.component_count
        ),
    );
    ExitCode::SUCCESS
}

fn parse_args(args: &[String]) -> Result<CliFlags, String> {
    let mut flags = CliFlags::default();
    let mut idx = 0_usize;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => {
                flags.mode = LaunchMode::Help;
                return Ok(flags);
            }
            "-V" | "--version" => {
                flags.mode = LaunchMode::Version;
                return Ok(flags);
            }
            "--dry-run" => flags.mode = LaunchMode::DryRun,
            "--json" => flags.json = true,
            "--socket" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--socket requires a path"))?;
                flags.socket = Some(PathBuf::from(val));
            }
            _ => {
                if let Some(raw) = arg.strip_prefix("--socket=") {
                    flags.socket = Some(PathBuf::from(raw));
                } else {
                    return Err(format!("unknown option '{arg}'"));
                }
            }
        }
        idx = idx.saturating_add(1);
    }
    Ok(flags)
}

fn write_line(writer: &mut dyn Write, args: std::fmt::Arguments<'_>) {
    if let Err(_err) = writeln!(writer, "{args}") {}
}

fn fail_line(stderr: &mut dyn Write, msg: &str) -> ExitCode {
    write_line(stderr, format_args!("{PRODUCT_NAME}-desktop: {msg}"));
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::Duration;

    use tempfile::TempDir;
    use xtoolbox_core::rpc::{ServeOptions, serve_unix_socket};

    use super::*;

    #[test]
    fn dry_run_probe_reports_offline_and_live_0600_socket_as_pure_json() {
        let dir = TempDir::new().unwrap();
        let snap = EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        };

        let mut offline_out = Vec::new();
        let mut offline_err = Vec::new();
        let offline_code = run_entry(
            &[String::from("--dry-run"), String::from("--json")],
            &snap,
            &mut offline_out,
            &mut offline_err,
        );
        assert_eq!(offline_code, ExitCode::SUCCESS);
        let offline_json: serde_json::Value = serde_json::from_slice(&offline_out).unwrap();
        assert_eq!(offline_json["connected"], false);

        let paths = ToolboxPaths::resolve(&snap).unwrap();
        let sock = paths.rpc_socket_path();
        assert!(!sock.exists());
        assert_eq!(offline_err, b"");
        let handle = thread::spawn(move || {
            serve_unix_socket(
                &paths,
                &ServeOptions {
                    socket_path: None,
                    max_requests: Some(10),
                },
            )
            .unwrap()
        });
        assert!(xtoolbox_desktop::client::wait_for_socket_ready(
            &sock,
            Duration::from_secs(2)
        ));

        let mut live_out = Vec::new();
        let mut live_err = Vec::new();
        let live_code = run_entry(
            &[
                String::from("--socket"),
                sock.to_string_lossy().into_owned(),
                String::from("--dry-run"),
                String::from("--json"),
            ],
            &snap,
            &mut live_out,
            &mut live_err,
        );
        assert_eq!(live_code, ExitCode::SUCCESS);
        let live_json: serde_json::Value = serde_json::from_slice(&live_out).unwrap();
        assert_eq!(live_json["connected"], true);
        assert_eq!(live_json["component_count"], 5);
        assert!(live_json["pkexec_preview"].is_string());

        let report = handle.join().unwrap();
        assert_eq!(report.requests_served, 10);
    }
}
