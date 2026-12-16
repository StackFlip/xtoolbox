#![forbid(unsafe_code)]
//! CLI binary entry point for the isolated Apple Account `WebView` sign-in helper.

use std::env;
use std::io::{self, Write as _};
use std::process::ExitCode;

use xtoolbox_apple_auth::{CliMode, WebViewAuthResult, parse_args, probe_dry_run};

const EXIT_CANCELLED: u8 = 2;

fn write_stdout_line(text: &str) -> Result<(), io::Error> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

fn emit_json<T: serde::Serialize>(payload: &T) -> bool {
    let Ok(json) = serde_json::to_string(payload) else {
        return false;
    };
    write_stdout_line(&json).is_ok()
}

fn run_platform_webview(account: &str, cancel_on_stdin_eof: bool) -> WebViewAuthResult {
    #[cfg(target_os = "linux")]
    {
        xtoolbox_apple_auth::linux_webview::run_apple_webview_sign_in(account, cancel_on_stdin_eof)
    }
    #[cfg(target_os = "macos")]
    {
        xtoolbox_apple_auth::macos_webview::run_apple_webview_sign_in(account, cancel_on_stdin_eof)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (account, cancel_on_stdin_eof);
        WebViewAuthResult::failure(String::from(
            "Embedded WebView sign-in helper is only supported on Linux and macOS.",
        ))
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "binary entry point parses CLI argv once"
)]
fn main() -> ExitCode {
    let args = match parse_args(env::args().skip(1)) {
        Ok(parsed) => parsed,
        Err(error) => {
            let _ = emit_json(&WebViewAuthResult::failure(error));
            return ExitCode::FAILURE;
        }
    };

    match args.mode {
        CliMode::Help => {
            if write_stdout_line(
                "Usage: xtoolbox-apple-auth [--account <label>] [--dry-run] [--cancel-on-stdin-eof] [-h|--help] [-V|--version]",
            )
            .is_ok()
            {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        CliMode::Version => {
            if write_stdout_line(concat!("xtoolbox-apple-auth ", env!("CARGO_PKG_VERSION"))).is_ok()
            {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        CliMode::DryRun => {
            if emit_json(&probe_dry_run(args.account)) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        CliMode::Interactive => {
            let result = run_platform_webview(&args.account, args.cancel_on_stdin_eof);
            if !emit_json(&result) {
                return ExitCode::FAILURE;
            }
            if result.ok {
                ExitCode::SUCCESS
            } else if result.cancelled {
                ExitCode::from(EXIT_CANCELLED)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
