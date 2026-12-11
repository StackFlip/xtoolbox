//! CLI command handler for Stage 4.4 native App Store distribution codesigning
//! (`xtoolbox sign`).

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use xtoolbox_core::PRODUCT_NAME;
use xtoolbox_core::codesign::{AppSignReport, AppSignRequest, execute_app_sign};

use crate::dispatch::EXIT_UNAVAILABLE;
use crate::write_line;

const SIGN_USAGE: &str = "Usage: xtoolbox sign --app <path.app> --profile <file.mobileprovision> --cert <cert.pem> --key <key.pem> [--entitlements <file.plist>] [--output-ipa <out.ipa>] [--verify-only] [--dry-run] [--json]";

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    #[default]
    Text,
    Json,
}

#[derive(Default)]
struct SignFlags {
    app: Option<PathBuf>,
    profile: Option<PathBuf>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    entitlements: Option<PathBuf>,
    output_ipa: Option<PathBuf>,
    verify_only: bool,
    dry_run: bool,
    output: OutputFormat,
    help: bool,
}

/// Executes `xtoolbox sign ...`.
pub fn cmd_sign(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    let flags = match parse_sign_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    if flags.help {
        write_line(stdout, format_args!("{SIGN_USAGE}"));
        return ExitCode::SUCCESS;
    }
    let output_fmt = flags.output;
    let req = match build_sign_request(flags) {
        Ok(req) => req,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    match execute_app_sign(&req) {
        Ok(report) => emit_sign_report(&report, output_fmt, stdout, stderr),
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

fn build_sign_request(flags: SignFlags) -> Result<AppSignRequest, String> {
    if flags.verify_only && flags.dry_run {
        return Err(String::from("cannot combine --verify-only and --dry-run"));
    }
    let app_dir = flags
        .app
        .ok_or_else(|| format!("missing required --app <path.app>\n{SIGN_USAGE}"))?;
    let profile_path = if flags.verify_only {
        flags.profile.unwrap_or_default()
    } else {
        flags.profile.ok_or_else(|| {
            format!("missing required --profile <file.mobileprovision>\n{SIGN_USAGE}")
        })?
    };
    if !flags.verify_only && flags.cert.is_none() {
        return Err(format!("missing required --cert <cert.pem>\n{SIGN_USAGE}"));
    }
    if !flags.verify_only && !flags.dry_run && flags.key.is_none() {
        return Err(format!("missing required --key <key.pem>\n{SIGN_USAGE}"));
    }
    Ok(AppSignRequest {
        app_dir,
        profile_path,
        cert_path: flags.cert,
        key_path: flags.key,
        entitlements_path: flags.entitlements,
        output_ipa: flags.output_ipa,
        dry_run: flags.dry_run,
        verify_only: flags.verify_only,
        now_unix: None,
    })
}

fn parse_sign_args(args: &[String]) -> Result<SignFlags, String> {
    let mut flags = SignFlags::default();
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "-h" | "--help" => flags.help = true,
            "--verify-only" => flags.verify_only = true,
            "--dry-run" => flags.dry_run = true,
            "--json" => flags.output = OutputFormat::Json,
            "--app" | "--profile" | "--cert" | "--key" | "--entitlements" | "--output-ipa" => {
                let val = take_path_value(args, &mut idx, arg)?;
                assign_path_flag(&mut flags, arg, val);
            }
            other => return Err(format!("unknown flag '{other}' for sign")),
        }
        idx += 1;
    }
    Ok(flags)
}

fn assign_path_flag(flags: &mut SignFlags, flag: &str, val: PathBuf) {
    match flag {
        "--app" => flags.app = Some(val),
        "--profile" => flags.profile = Some(val),
        "--cert" => flags.cert = Some(val),
        "--key" => flags.key = Some(val),
        "--entitlements" => flags.entitlements = Some(val),
        "--output-ipa" => flags.output_ipa = Some(val),
        _ => {}
    }
}

fn take_path_value(args: &[String], idx: &mut usize, flag: &str) -> Result<PathBuf, String> {
    *idx += 1;
    let raw = args
        .get(*idx)
        .ok_or_else(|| format!("missing path value after {flag}"))?;
    if raw.is_empty() {
        return Err(format!("empty path value after {flag}"));
    }
    Ok(PathBuf::from(raw))
}

fn emit_sign_report(
    report: &AppSignReport,
    output: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if output == OutputFormat::Json {
        return emit_json(report, stdout, stderr);
    }
    let ipa_note = report
        .output_ipa
        .as_deref()
        .map_or(String::new(), |p| format!(" -> {p}"));
    write_line(
        stdout,
        format_args!(
            "{}: {} ({}) team={} cdhash={}{ipa_note}",
            report.mode,
            report.bundle_identifier,
            report.executable_name,
            report.team_identifier,
            report.code_directory_sha256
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
