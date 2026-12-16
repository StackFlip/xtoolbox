#![forbid(unsafe_code)]

//! Binary entry point for `xtoolbox-app` supporting interactive GPUI launch
//! and headless `--dry-run --json` probing over `0600 STATE/rpc.sock`.

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

use xtoolbox_app::daemon::DaemonClient;
use xtoolbox_app::launch::{LaunchEnv, LaunchMode, ResolvedLaunch, parse_args, resolve_launch};
use xtoolbox_app::ui::run_app;
use xtoolbox_core::PRODUCT_NAME;

/// Usage fragment for the developer-only Apple `SF Pro` / SF Symbols preview flags.
///
/// Release builds still parse `--sf` and `--sf-symbols` but do not advertise them, because
/// the Apple-licensed fonts and symbols they point at are never bundled or redistributed.
#[cfg(debug_assertions)]
const USAGE_DEV_SF_FLAGS: &str = " [--sf] [--sf-symbols <dir>]";
/// Empty in release builds; see the debug definition for the flags it withholds.
#[cfg(not(debug_assertions))]
const USAGE_DEV_SF_FLAGS: &str = "";

#[expect(
    clippy::disallowed_methods,
    reason = "binary entry point parses CLI argv and captures environment snapshot once"
)]
fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let launch_env = LaunchEnv::from_process();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_entry(&args, &launch_env, &mut stdout, &mut stderr)
}

fn run_entry(
    args: &[String],
    launch_env: &LaunchEnv,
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
                    "Usage: {PRODUCT_NAME}-app [--float] [--sandbox] [--setup] \
                     [--from-installer]{USAGE_DEV_SF_FLAGS} [--ui-font <family>] \
                     [--mono-font <family>] [--font-dir <dir>] \
                     [--home <abs-path>] [--socket <path>] [--dry-run] [--json] \
                     [-h|--help] [-V|--version]"
                ),
            );
            return ExitCode::SUCCESS;
        }
        LaunchMode::Version => {
            write_line(
                stdout,
                format_args!("{PRODUCT_NAME}-app {}", env!("CARGO_PKG_VERSION")),
            );
            return ExitCode::SUCCESS;
        }
        LaunchMode::Gui | LaunchMode::DryRun => {}
    }

    let resolved = match resolve_launch(&flags, launch_env) {
        Ok(launch) => launch,
        Err(msg) => return fail_line(stderr, &msg),
    };
    if flags.mode == LaunchMode::DryRun {
        return run_dry_run(&resolved, stdout, stderr);
    }
    run_app(resolved);
    ExitCode::SUCCESS
}

fn run_dry_run(
    resolved: &ResolvedLaunch,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let client = DaemonClient::new(resolved.socket_path.clone());
    let report = client.probe_dry_run(&resolved.paths);
    if resolved.json {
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
            "socket={} connected={} components={} artifacts={} runtimes={}",
            report.socket_path.display(),
            report.connected,
            report.component_count,
            report.artifact_count,
            report.runtime_count
        ),
    );
    ExitCode::SUCCESS
}

fn write_line(writer: &mut dyn Write, args: std::fmt::Arguments<'_>) {
    if let Err(_err) = writeln!(writer, "{args}") {}
}

fn fail_line(stderr: &mut dyn Write, msg: &str) -> ExitCode {
    write_line(stderr, format_args!("{PRODUCT_NAME}-app: {msg}"));
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::Duration;

    use tempfile::TempDir;
    use xtoolbox_app::daemon::wait_for_socket_ready;
    use xtoolbox_core::paths::{EnvSnapshot, ToolboxPaths};
    use xtoolbox_core::rpc::{ServeOptions, serve_unix_socket};

    use super::*;

    #[test]
    fn cli_handles_help_version_and_invalid_options() {
        let env = LaunchEnv::default();

        let mut help_out = Vec::new();
        let mut help_err = Vec::new();
        let help_code = run_entry(
            &[String::from("--help")],
            &env,
            &mut help_out,
            &mut help_err,
        );
        assert_eq!(help_code, ExitCode::SUCCESS);
        let help_text = String::from_utf8_lossy(&help_out);
        assert!(help_text.contains("--float"));
        assert!(help_text.contains("--sandbox"));
        assert!(help_text.contains("--setup"));
        assert!(help_text.contains("--from-installer"));
        assert!(help_text.contains("--ui-font <family>"));
        assert!(help_text.contains("--font-dir <dir>"));
        // Apple SF preview flags are advertised to developers only, never in release builds.
        assert_eq!(help_text.contains("--sf"), cfg!(debug_assertions));
        assert_eq!(help_text.contains("--sf-symbols"), cfg!(debug_assertions));
        assert!(!help_text.contains("  "));
        assert!(help_text.contains("--dry-run"));
        assert!(help_text.contains("--json"));
        assert_eq!(help_err, b"");

        let mut ver_out = Vec::new();
        let mut ver_err = Vec::new();
        let ver_code = run_entry(&[String::from("-V")], &env, &mut ver_out, &mut ver_err);
        assert_eq!(ver_code, ExitCode::SUCCESS);
        assert!(String::from_utf8_lossy(&ver_out).contains("xtoolbox-app"));
        assert_eq!(ver_err, b"");

        let mut bad_out = Vec::new();
        let mut bad_err = Vec::new();
        let bad_code = run_entry(
            &[String::from("--unknown")],
            &env,
            &mut bad_out,
            &mut bad_err,
        );
        assert_eq!(bad_code, ExitCode::from(2));
        assert_eq!(bad_out, b"");
        assert!(String::from_utf8_lossy(&bad_err).contains("unknown option"));
    }

    #[test]
    fn dry_run_json_reports_offline_and_live_0600_socket() {
        let dir = TempDir::new().unwrap();
        let env = LaunchEnv {
            env_snapshot: EnvSnapshot {
                xtoolbox_home: Some(dir.path().to_path_buf()),
                ..EnvSnapshot::default()
            },
            ..LaunchEnv::default()
        };

        let mut off_out = Vec::new();
        let mut off_err = Vec::new();
        let off_code = run_entry(
            &[String::from("--dry-run"), String::from("--json")],
            &env,
            &mut off_out,
            &mut off_err,
        );
        assert_eq!(off_code, ExitCode::SUCCESS);
        assert_eq!(off_err, b"");
        let off_json: serde_json::Value = serde_json::from_slice(&off_out).unwrap();
        assert_eq!(off_json["connected"], false);

        let paths = ToolboxPaths::resolve(&env.env_snapshot).unwrap();
        let sock = paths.rpc_socket_path();
        let handle = thread::spawn(move || {
            serve_unix_socket(
                &paths,
                &ServeOptions {
                    socket_path: None,
                    max_requests: Some(12),
                },
            )
            .unwrap()
        });
        assert!(wait_for_socket_ready(&sock, Duration::from_secs(3)));

        let mut live_out = Vec::new();
        let mut live_err = Vec::new();
        let live_code = run_entry(
            &[String::from("--dry-run"), String::from("--json")],
            &env,
            &mut live_out,
            &mut live_err,
        );
        assert_eq!(live_code, ExitCode::SUCCESS);
        assert_eq!(live_err, b"");
        let live_json: serde_json::Value = serde_json::from_slice(&live_out).unwrap();
        assert_eq!(live_json["connected"], true);
        assert_eq!(live_json["component_count"], 5);

        DaemonClient::new(sock).shutdown().unwrap();
        let report = handle.join().unwrap();
        assert!(report.shutdown_requested);
    }
}
