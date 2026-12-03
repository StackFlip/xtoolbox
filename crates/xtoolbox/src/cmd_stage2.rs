//! Stage 2.1 CLI subcommands: `apple` (`import`, `list`, `remove`), `doctor`, and `setup`.
//!
//! All `--json` invocations emit exclusively valid JSON on stdout; diagnostics
//! and errors write to stderr.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;

use xtoolbox_core::PRODUCT_NAME;
use xtoolbox_core::apple_store::{
    AppleArtifactRecord, ImportOptions, ImportOutcome, import_artifact_with_confirm,
    list_artifacts, remove_artifact,
};
use xtoolbox_core::doctor::{CheckStatus, DoctorContext, DoctorReport, run_doctor};
use xtoolbox_core::paths::ToolboxPaths;
use xtoolbox_core::setup::{SetupEvent, SetupOptions, SetupReport, SetupStep, run_setup};

use crate::dispatch::EXIT_UNAVAILABLE;

#[derive(Debug, Default)]
struct AppleImportFlags {
    path: Option<PathBuf>,
    copy: bool,
    yes: bool,
    json: bool,
}

#[derive(Debug, Default)]
struct SetupFlags {
    redo: Option<SetupStep>,
    from_installer: bool,
    json: bool,
}

#[derive(Debug, Serialize)]
struct AppleListOutput {
    artifacts: Vec<AppleArtifactRecord>,
}

/// Executes `xtoolbox apple <import|list|remove> [options]`.
pub fn cmd_apple(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return fail_msg(
            stderr,
            "usage: xtoolbox apple <import|list|remove> [options]",
        );
    };
    let tail = args.get(1..).unwrap_or(&[]);
    match subcommand {
        "import" => cmd_apple_import(tail, paths, stdout, stderr),
        "list" => cmd_apple_list(tail, paths, stdout, stderr),
        "remove" => cmd_apple_remove(tail, paths, stdout, stderr),
        "-h" | "--help" | "help" => {
            let _ = writeln!(
                stdout,
                "usage: {PRODUCT_NAME} apple <import <path> [--copy] [--yes] [--json] | list [--json] | remove <hash> [--json]>"
            );
            ExitCode::SUCCESS
        }
        other => fail_msg(stderr, &format!("unknown apple subcommand '{other}'")),
    }
}

fn cmd_apple_import(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_apple_import_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let Some(source_path) = flags.path.as_deref() else {
        return fail_msg(
            stderr,
            "usage: xtoolbox apple import <path> [--copy] [--yes] [--json]",
        );
    };

    let options = ImportOptions {
        copy: flags.copy,
        yes: flags.yes,
        ..ImportOptions::default()
    };
    let outcome = import_artifact_with_confirm(paths, source_path, &options, |src| {
        if flags.json {
            return false;
        }
        prompt_source_delete(src, stderr)
    });
    match outcome {
        Ok(result) => emit_apple_import(&result, flags.json, stdout, stderr),
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

fn cmd_apple_list(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let json = match parse_json_only_flag(args, "apple list") {
        Ok(flag) => flag,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    match list_artifacts(paths) {
        Ok(artifacts) => emit_apple_list(&artifacts, json, stdout, stderr),
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

fn cmd_apple_remove(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let (hash_or_prefix, json) = match parse_single_positional(args, "apple remove <hash> [--json]")
    {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    match remove_artifact(paths, &hash_or_prefix) {
        Ok(removed) => {
            if json {
                return emit_json(&removed, stdout, stderr);
            }
            let prefix = removed.sha256.get(..12).unwrap_or(&removed.sha256);
            let _ = writeln!(
                stdout,
                "Removed Apple artifact {prefix} ({})",
                removed.original_filename
            );
            ExitCode::SUCCESS
        }
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

/// Executes `xtoolbox doctor [--json]`.
pub fn cmd_doctor(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let json = match parse_json_only_flag(args, "doctor") {
        Ok(flag) => flag,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let ctx = DoctorContext::from_process(paths.clone());
    let report = run_doctor(&ctx);
    emit_doctor(&report, json, stdout, stderr)
}

/// Executes `xtoolbox setup [--redo <step>] [--from-installer] [--json]`.
pub fn cmd_setup(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_setup_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let options = SetupOptions {
        redo: flags.redo,
        from_installer: flags.from_installer,
        ..SetupOptions::default()
    };

    let result = run_setup(paths, &options, |event| {
        if !flags.json {
            print_setup_event(event, stderr);
        }
    });
    match result {
        Ok(report) => emit_setup(&report, flags.json, stdout, stderr),
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

fn parse_apple_import_args(args: &[String]) -> Result<AppleImportFlags, String> {
    let mut flags = AppleImportFlags::default();
    let mut after_double_dash = false;
    for arg in args {
        if after_double_dash {
            if flags.path.is_none() {
                flags.path = Some(PathBuf::from(arg));
            } else {
                return Err(format!(
                    "unexpected extra argument '{arg}' for apple import"
                ));
            }
            continue;
        }
        match arg.as_str() {
            "--" => after_double_dash = true,
            "--copy" => flags.copy = true,
            "--yes" | "-y" => flags.yes = true,
            "--json" => flags.json = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for apple import"));
            }
            path if flags.path.is_none() => flags.path = Some(PathBuf::from(path)),
            extra => {
                return Err(format!(
                    "unexpected extra argument '{extra}' for apple import"
                ));
            }
        }
    }
    Ok(flags)
}

fn parse_setup_args(args: &[String]) -> Result<SetupFlags, String> {
    let mut flags = SetupFlags::default();
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "--json" => flags.json = true,
            "--from-installer" => flags.from_installer = true,
            "--redo" => {
                idx = idx.saturating_add(1);
                let val = args.get(idx).ok_or_else(|| {
                    String::from(
                        "--redo requires a step (doctor|components|shell|apple|apple_login|verify)",
                    )
                })?;
                flags.redo = Some(
                    SetupStep::parse(val)
                        .ok_or_else(|| format!("unknown setup step '{val}' for --redo"))?,
                );
            }
            other => return Err(format!("unknown option '{other}' for setup")),
        }
        idx = idx.saturating_add(1);
    }
    Ok(flags)
}

fn parse_json_only_flag(args: &[String], cmd: &str) -> Result<bool, String> {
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

fn parse_single_positional(args: &[String], usage: &str) -> Result<(String, bool), String> {
    let mut json = false;
    let mut value: Option<String> = None;
    for arg in args {
        if arg == "--json" {
            json = true;
        } else if arg.starts_with('-') {
            return Err(format!(
                "unknown option '{arg}'; usage: {PRODUCT_NAME} {usage}"
            ));
        } else if value.is_none() {
            value = Some(arg.clone());
        } else {
            return Err(format!(
                "unexpected extra argument '{arg}'; usage: {PRODUCT_NAME} {usage}"
            ));
        }
    }
    let Some(pos) = value else {
        return Err(format!("usage: {PRODUCT_NAME} {usage}"));
    };
    Ok((pos, json))
}

fn prompt_source_delete(source_path: &Path, stderr: &mut dyn Write) -> bool {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return false;
    }
    let _ = write!(
        stderr,
        "{PRODUCT_NAME}: verified cross-FS copy complete; delete source '{}'? [y/N]: ",
        source_path.display()
    );
    let _ = stderr.flush();
    let mut line = String::new();
    if stdin.lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn emit_apple_import(
    outcome: &ImportOutcome,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(outcome, stdout, stderr);
    }
    let prefix = outcome
        .record
        .sha256
        .get(..12)
        .unwrap_or(&outcome.record.sha256);
    let ver = outcome.record.version.as_deref().unwrap_or("unknown");
    let _ = writeln!(
        stdout,
        "Imported {} ({}, version {ver}, {} bytes) -> {}",
        outcome.record.original_filename,
        outcome.record.kind.as_str(),
        outcome.record.bytes,
        prefix
    );
    if outcome.source_deletion_pending {
        let _ = writeln!(
            stderr,
            "{PRODUCT_NAME}: source file was preserved after cross-FS verification (pass --yes to delete automatically)"
        );
    }
    ExitCode::SUCCESS
}

fn emit_apple_list(
    artifacts: &[AppleArtifactRecord],
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(
            &AppleListOutput {
                artifacts: artifacts.to_vec(),
            },
            stdout,
            stderr,
        );
    }
    if artifacts.is_empty() {
        let _ = writeln!(stdout, "No Apple artifacts in store.");
        return ExitCode::SUCCESS;
    }
    for rec in artifacts {
        let prefix = rec.sha256.get(..12).unwrap_or(&rec.sha256);
        let ver = rec.version.as_deref().unwrap_or("unknown");
        let _ = writeln!(
            stdout,
            "{prefix}  {:<21}  {:<10}  {:>12} B  refs={}  {}",
            rec.kind.as_str(),
            ver,
            rec.bytes,
            rec.references.len(),
            rec.original_filename
        );
    }
    ExitCode::SUCCESS
}

fn emit_doctor(
    report: &DoctorReport,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let status = if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_UNAVAILABLE)
    };
    if json {
        let json_status = emit_json(report, stdout, stderr);
        return if report.ok { json_status } else { status };
    }
    let _ = writeln!(
        stdout,
        "{PRODUCT_NAME} doctor ({}-{})",
        report.os, report.arch
    );
    for check in &report.checks {
        let tag = match check.status {
            CheckStatus::Ok => "OK",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        };
        let _ = writeln!(stdout, "  [{tag:<4}] {:<22} {}", check.id, check.summary);
    }
    status
}

fn emit_setup(
    report: &SetupReport,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let status = if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_UNAVAILABLE)
    };
    if json {
        let json_status = emit_json(report, stdout, stderr);
        return if report.ok { json_status } else { status };
    }
    let state_label = if !report.ok {
        "failed"
    } else if report.ready {
        "complete"
    } else {
        "incomplete (action required)"
    };
    let _ = writeln!(
        stdout,
        "{PRODUCT_NAME} setup {state_label} ({} steps recorded)",
        report.state.steps.len()
    );
    status
}

fn print_setup_event(event: &SetupEvent, stderr: &mut dyn Write) {
    match event {
        SetupEvent::StepStarted { step } => {
            let _ = writeln!(stderr, "[setup] running {}", step.as_str());
        }
        SetupEvent::StepSkipped { step, reason } => {
            let _ = writeln!(stderr, "[setup] skipped {}: {reason}", step.as_str());
        }
        SetupEvent::StepCompleted { step, detail } => {
            let _ = writeln!(stderr, "[setup] completed {}: {detail}", step.as_str());
        }
        SetupEvent::StepFailed { step, message } => {
            let _ = writeln!(stderr, "[setup] failed {}: {message}", step.as_str());
        }
        SetupEvent::ActionRequired { step, instruction } => {
            let _ = writeln!(
                stderr,
                "[setup] action required for {}: {instruction}",
                step.as_str()
            );
        }
    }
}

fn emit_json<T: Serialize>(value: &T, stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(rendered) => {
            let _ = writeln!(stdout, "{rendered}");
            ExitCode::SUCCESS
        }
        Err(err) => fail_msg(stderr, &format!("failed to serialize JSON output: {err}")),
    }
}

fn fail_msg(stderr: &mut dyn Write, message: &str) -> ExitCode {
    let _ = writeln!(stderr, "{PRODUCT_NAME}: {message}");
    ExitCode::from(EXIT_UNAVAILABLE)
}
