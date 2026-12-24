#![forbid(unsafe_code)]

//! CLI entry point for `xtoolbox-release` (ADR-001 & ADR-002).
//!
//! Prepares and verifies signed release bundles and manages release metadata.

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use serde::Serialize;
use xtoolbox_core::manifest::{Channel, PRODUCTION_MINISIGN_PUBKEY};
use xtoolbox_release::{
    BuildManifestOptions, BuildZsyncOptions, CompatCheckOptions, CompatVerifyIndexOptions,
    CompatVerifyIndexReport, KeygenOptions, PackageTarballOptions, PromoteReleaseOptions,
    PromoteVerifyOptions, ReleaseError, SecretKeySource, SignDesktopOptions, VerifyDesktopOptions,
    VerifyManifestOptions, VerifyReleaseOptions, run_build_manifest, run_build_zsync,
    run_compat_check, run_compat_verify_index, run_keygen, run_package_tarball,
    run_promote_release, run_sign_desktop, run_verify_desktop, run_verify_manifest,
    run_verify_release,
};

const USAGE: &str = "\
Usage:
  xtoolbox-release keygen --out-dir <dir> [--force] [--json]
  xtoolbox-release package-tarball --bin <path> --out <path.tar.gz> [--json]
  xtoolbox-release build-zsync --in <path> --out <path.zsync>
      [--filename <name>] [--url <url>] [--blocksize <N>] [--json]
  xtoolbox-release build-manifest --spec <spec.json> --channel <stable|nightly> --out-dir <dir>
      [--artifacts-dir <dir>] (--secret-key <path> | --secret-key-env <VAR>)
      [--require-production-pubkey] [--allow-loopback-http] [--json]
  xtoolbox-release prepare-release --spec <spec.json> --channel <stable|nightly> --out-dir <dir>
      --artifacts-dir <dir> (--secret-key <path> | --secret-key-env <VAR>)
      [--require-production-pubkey] [--allow-loopback-http] [--json]
  xtoolbox-release verify-release --dir <release-dir> --channel <stable|nightly>
      (--pubkey <base64> | --use-production-pubkey)
      [--verify-binary-format] [--require-static-linux] [--allow-loopback-http] [--json]
  xtoolbox-release verify-manifest --dir <manifest-dir> --channel <stable|nightly>
      (--pubkey <base64> | --use-production-pubkey) [--allow-loopback-http] [--json]
  xtoolbox-release sign-desktop --artifacts-dir <dir> --out-dir <dir> --version <semver>
      (--secret-key <path> | --secret-key-env <VAR>)
      [--require-production-pubkey] [--require-all-targets] [--json]
  xtoolbox-release verify-desktop --dir <desktop-dir> --expected-version <semver>
      (--pubkey <base64> | --use-production-pubkey)
      [--require-all-targets] [--json]
  xtoolbox-release promote --from-dir <nightly-dir> --out-dir <stable-dir>
      (--pubkey <base64> | --use-production-pubkey)
      (--secret-key <path> | --secret-key-env <VAR>)
      [--published-at <RFC3339-UTC>] [--require-production-pubkey]
      [--verify-binary-format] [--require-static-linux] [--allow-loopback-http] [--json]
  xtoolbox-release compat-check --file <path> [--require-embedded-match] [--json]
  xtoolbox-release compat-verify-index --file <compatibility.json>
      --index <index2.dvtdownloadableindex> [--json]
";

#[derive(Debug)]
enum ParsedCommand {
    Help,
    Keygen {
        options: KeygenOptions,
        json: bool,
    },
    PackageTarball {
        options: PackageTarballOptions,
        json: bool,
    },
    BuildZsync {
        options: BuildZsyncOptions,
        json: bool,
    },
    BuildManifest {
        options: BuildManifestOptions,
        json: bool,
    },
    VerifyRelease {
        options: VerifyReleaseOptions,
        json: bool,
    },
    VerifyManifest {
        options: VerifyManifestOptions,
        json: bool,
    },
    SignDesktop {
        options: SignDesktopOptions,
        json: bool,
    },
    VerifyDesktop {
        options: VerifyDesktopOptions,
        json: bool,
    },
    Promote {
        options: PromoteReleaseOptions,
        json: bool,
    },
    CompatVerifyIndex {
        options: CompatVerifyIndexOptions,
        json: bool,
    },
    CompatCheck {
        options: CompatCheckOptions,
        json: bool,
    },
}

#[expect(
    clippy::disallowed_methods,
    reason = "CLI entry point captures process argv"
)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_args(&args, &mut stdout, &mut stderr)
}

fn run_args(args: &[String], stdout: &mut impl Write, stderr: &mut impl Write) -> ExitCode {
    match parse_command(args) {
        Ok(ParsedCommand::Help) => {
            if let Err(_err) = write!(stdout, "{USAGE}") {}
            ExitCode::SUCCESS
        }
        Ok(cmd) => match execute_command(cmd, stdout) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                if let Err(_err) = writeln!(stderr, "xtoolbox-release: {err}") {}
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            if let Err(_err) = writeln!(stderr, "xtoolbox-release: {err}") {}
            if let Err(_err) = write!(stderr, "{USAGE}") {}
            ExitCode::FAILURE
        }
    }
}

fn emit_output(
    stdout: &mut impl Write,
    json: bool,
    value: &impl Serialize,
    text: &str,
) -> Result<(), ReleaseError> {
    if json {
        write_json(stdout, value)
    } else {
        writeln_out(stdout, text)
    }
}

fn execute_command(cmd: ParsedCommand, stdout: &mut impl Write) -> Result<(), ReleaseError> {
    match cmd {
        ParsedCommand::Help => Ok(()),
        ParsedCommand::Keygen { options, json } => {
            let report = run_keygen(&options)?;
            let text = format!(
                "generated minisign keypair {} (pubkey: {})\nsecret: {}\npublic: {}\npubkey_txt: {}",
                report.key_id_hex,
                report.public_key_base64,
                report.secret_key_path.display(),
                report.public_key_path.display(),
                report.pubkey_txt_path.display()
            );
            emit_output(stdout, json, &report, &text)
        }
        ParsedCommand::PackageTarball { options, json } => {
            let report = run_package_tarball(&options)?;
            let text = format!(
                "packaged {} ({} bytes, sha256 {})",
                report.out_path.display(),
                report.bytes,
                report.sha256
            );
            emit_output(stdout, json, &report, &text)
        }
        ParsedCommand::BuildZsync { options, json } => {
            let report = run_build_zsync(&options)?;
            let text = format!(
                "built zsync {} ({} bytes, {} blocks) -> {}",
                report.filename,
                report.length,
                report.blocks,
                report.out_path.display()
            );
            emit_output(stdout, json, &report, &text)
        }
        ParsedCommand::BuildManifest { options, json } => {
            execute_build_manifest(&options, json, stdout)
        }
        ParsedCommand::VerifyRelease { options, json } => {
            execute_verify_release(&options, json, stdout)
        }
        ParsedCommand::VerifyManifest { options, json } => {
            execute_verify_manifest(&options, json, stdout)
        }
        ParsedCommand::SignDesktop { options, json } => {
            execute_sign_desktop(&options, json, stdout)
        }
        ParsedCommand::VerifyDesktop { options, json } => {
            execute_verify_desktop(&options, json, stdout)
        }
        ParsedCommand::Promote { options, json } => execute_promote(&options, json, stdout),
        ParsedCommand::CompatVerifyIndex { options, json } => {
            execute_compat_verify_index(&options, json, stdout)
        }
        ParsedCommand::CompatCheck { options, json } => {
            execute_compat_check(&options, json, stdout)
        }
    }
}

fn execute_build_manifest(
    options: &BuildManifestOptions,
    json: bool,
    stdout: &mut impl Write,
) -> Result<(), ReleaseError> {
    let report = run_build_manifest(options)?;
    let mut text = format!(
        "built {} manifest {} ({} targets) -> {}",
        report.channel.as_str(),
        report.version,
        report.xtoolbox_targets.len(),
        report.manifest_path.display()
    );
    if let Some(path) = &report.sha256sums_signature_path {
        text.push_str("\nsigned SHA256SUMS -> ");
        text.push_str(&path.display().to_string());
    }
    emit_output(stdout, json, &report, &text)
}

fn execute_verify_release(
    options: &VerifyReleaseOptions,
    json: bool,
    stdout: &mut impl Write,
) -> Result<(), ReleaseError> {
    let report = run_verify_release(options)?;
    let text = format!(
        "verified {} release {} ({} tarballs, signed SHA256SUMS) in {}",
        report.channel.as_str(),
        report.version,
        report.verified_targets.len(),
        report.dir.display()
    );
    emit_output(stdout, json, &report, &text)
}

fn execute_verify_manifest(
    options: &VerifyManifestOptions,
    json: bool,
    stdout: &mut impl Write,
) -> Result<(), ReleaseError> {
    let report = run_verify_manifest(options)?;
    let text = format!(
        "verified {} manifest {} ({} targets) in {}",
        report.channel.as_str(),
        report.version,
        report.xtoolbox_targets.len(),
        report.dir.display()
    );
    emit_output(stdout, json, &report, &text)
}

fn execute_sign_desktop(
    options: &SignDesktopOptions,
    json: bool,
    stdout: &mut impl Write,
) -> Result<(), ReleaseError> {
    let report = run_sign_desktop(options)?;
    let text = format!(
        "signed desktop bundle {} ({} targets) -> {}",
        report.version,
        report.targets.len(),
        report.sha256sums_signature_path.display()
    );
    emit_output(stdout, json, &report, &text)
}

fn execute_verify_desktop(
    options: &VerifyDesktopOptions,
    json: bool,
    stdout: &mut impl Write,
) -> Result<(), ReleaseError> {
    let report = run_verify_desktop(options)?;
    let text = format!(
        "verified desktop bundle {} ({} archives, signed xtoolbox-app-SHA256SUMS) in {}",
        report.version,
        report.verified_targets.len(),
        report.dir.display()
    );
    emit_output(stdout, json, &report, &text)
}

fn execute_promote(
    options: &PromoteReleaseOptions,
    json: bool,
    stdout: &mut impl Write,
) -> Result<(), ReleaseError> {
    let report = run_promote_release(options)?;
    let text = format!(
        "promoted {} release {} -> {} ({} tarballs) in {}",
        report.from_channel.as_str(),
        report.version,
        report.to_channel.as_str(),
        report.promoted_targets.len(),
        report.out_dir.display()
    );
    emit_output(stdout, json, &report, &text)
}

fn execute_compat_check(
    options: &CompatCheckOptions,
    json: bool,
    stdout: &mut impl Write,
) -> Result<(), ReleaseError> {
    let report = run_compat_check(options)?;
    let text = format!(
        "verified compatibility matrix {} (schema {}, seq {}, {} xcodes, {} runtimes, embedded_match={})",
        report.file.display(),
        report.schema,
        report.sequence,
        report.xcodes,
        report.runtimes,
        report.matches_embedded
    );
    emit_output(stdout, json, &report, &text)
}

fn execute_compat_verify_index(
    options: &CompatVerifyIndexOptions,
    json: bool,
    stdout: &mut impl Write,
) -> Result<(), ReleaseError> {
    let report = run_compat_verify_index(options)?;
    if json {
        write_json(stdout, &report)?;
    } else {
        write_index_report(stdout, &report)?;
    }
    if !report.ok {
        return Err(ReleaseError::VerificationFailed(
            "matrix minimum versions fall below simulator host requirements".into(),
        ));
    }
    Ok(())
}

fn write_index_report(
    stdout: &mut impl Write,
    report: &CompatVerifyIndexReport,
) -> Result<(), ReleaseError> {
    writeln_out(
        stdout,
        &format!(
            "Matrix {} has {} matches, {} drifts, {} unmatched",
            report.sequence,
            report.matches.len(),
            report.drifts.len(),
            report.unmatched.len()
        ),
    )?;
    for row in &report.matches {
        writeln_out(
            stdout,
            &format!(
                "match iOS {} ({})  downloadables={}  minHostVersion={}  minXcodeVersion={}  SDK builds=[{}]",
                row.version,
                row.build,
                row.downloadables,
                row.min_host_version.as_deref().unwrap_or("-"),
                row.min_xcode_version.as_deref().unwrap_or("-"),
                row.sdk_builds.join(", ")
            ),
        )?;
    }
    for drift in &report.drifts {
        let severity = if drift.hard { "hard" } else { "advisory" };
        writeln_out(
            stdout,
            &format!(
                "{severity} drift iOS {} ({})  {}  matrix={}  index={}",
                drift.version, drift.build, drift.field, drift.matrix, drift.index
            ),
        )?;
    }
    for row in &report.unmatched {
        writeln_out(
            stdout,
            &format!(
                "unmatched {}  iOS {} ({})",
                row.source,
                row.version.as_deref().unwrap_or("-"),
                row.build.as_deref().unwrap_or("-")
            ),
        )?;
    }
    Ok(())
}

fn write_json(stdout: &mut impl Write, value: &impl Serialize) -> Result<(), ReleaseError> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|err| ReleaseError::InvalidArgument(format!("encode JSON output: {err}")))?;
    writeln_out(stdout, &text)
}

fn writeln_out(stdout: &mut impl Write, line: &str) -> Result<(), ReleaseError> {
    writeln!(stdout, "{line}").map_err(|err| ReleaseError::Io {
        operation: "write stdout",
        path: PathBuf::from("<stdout>"),
        message: err.to_string(),
    })
}

fn parse_command(args: &[String]) -> Result<ParsedCommand, ReleaseError> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "missing subcommand",
        )));
    };
    let rest = args.get(1..).unwrap_or(&[]);
    match subcommand {
        "-h" | "--help" | "help" => Ok(ParsedCommand::Help),
        "keygen" => parse_keygen(rest),
        "package-tarball" => parse_package_tarball(rest),
        "build-zsync" => parse_build_zsync(rest),
        "build-manifest" | "prepare-release" => parse_build_manifest(subcommand, rest),
        "verify-release" => parse_verify_release(rest),
        "verify-manifest" => parse_verify_manifest(rest),
        "sign-desktop" => parse_sign_desktop(rest),
        "verify-desktop" => parse_verify_desktop(rest),
        "promote" => parse_promote(rest),
        "compat-check" => parse_compat_check(rest),
        "compat-verify-index" => parse_compat_verify_index(rest),
        other => Err(ReleaseError::InvalidArgument(format!(
            "unknown subcommand '{other}'"
        ))),
    }
}

fn parse_keygen(args: &[String]) -> Result<ParsedCommand, ReleaseError> {
    let mut out_dir: Option<PathBuf> = None;
    let mut force = false;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => return Ok(ParsedCommand::Help),
            "--force" => force = true,
            "--json" => json = true,
            "--out-dir" => out_dir = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            other => {
                return Err(ReleaseError::InvalidArgument(format!(
                    "unknown keygen flag '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let Some(out_dir) = out_dir else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "keygen requires --out-dir <dir>",
        )));
    };
    Ok(ParsedCommand::Keygen {
        options: KeygenOptions { out_dir, force },
        json,
    })
}

fn parse_package_tarball(args: &[String]) -> Result<ParsedCommand, ReleaseError> {
    let mut bin_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => return Ok(ParsedCommand::Help),
            "--json" => json = true,
            "--bin" => bin_path = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            "--out" => out_path = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            other => {
                return Err(ReleaseError::InvalidArgument(format!(
                    "unknown package-tarball flag '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let Some(bin_path) = bin_path else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "package-tarball requires --bin <path>",
        )));
    };
    let Some(out_path) = out_path else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "package-tarball requires --out <path.tar.gz>",
        )));
    };
    Ok(ParsedCommand::PackageTarball {
        options: PackageTarballOptions { bin_path, out_path },
        json,
    })
}

fn parse_build_zsync(args: &[String]) -> Result<ParsedCommand, ReleaseError> {
    let mut in_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut filename: Option<String> = None;
    let mut url: Option<String> = None;
    let mut blocksize: u32 = 0;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => return Ok(ParsedCommand::Help),
            "--json" => json = true,
            "--in" => in_path = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            "--out" => out_path = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            "--filename" => filename = Some(next_flag_value(args, &mut idx, arg)?.to_owned()),
            "--url" => url = Some(next_flag_value(args, &mut idx, arg)?.to_owned()),
            "--blocksize" => {
                let raw = next_flag_value(args, &mut idx, arg)?;
                blocksize = raw.parse::<u32>().map_err(|_| {
                    ReleaseError::InvalidArgument(format!("invalid blocksize '{raw}'"))
                })?;
            }
            other => {
                return Err(ReleaseError::InvalidArgument(format!(
                    "unknown build-zsync flag '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let Some(in_path) = in_path else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "build-zsync requires --in <path>",
        )));
    };
    let Some(out_path) = out_path else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "build-zsync requires --out <path.zsync>",
        )));
    };
    Ok(ParsedCommand::BuildZsync {
        options: BuildZsyncOptions {
            in_path,
            out_path,
            filename,
            url,
            blocksize,
        },
        json,
    })
}

#[derive(Default)]
struct BuildManifestBuilder {
    spec_path: Option<PathBuf>,
    channel: Option<Channel>,
    out_dir: Option<PathBuf>,
    artifacts_dir: Option<PathBuf>,
    secret_key_file: Option<PathBuf>,
    secret_key_env: Option<String>,
    allow_loopback_http: bool,
    require_production_pubkey: bool,
    json: bool,
}

fn parse_build_manifest(command: &str, args: &[String]) -> Result<ParsedCommand, ReleaseError> {
    let mut b = BuildManifestBuilder::default();
    let mut idx = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => return Ok(ParsedCommand::Help),
            "--allow-loopback-http" => b.allow_loopback_http = true,
            "--require-production-pubkey" => b.require_production_pubkey = true,
            "--json" => b.json = true,
            "--spec" => b.spec_path = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            "--channel" => b.channel = Some(parse_channel(next_flag_value(args, &mut idx, arg)?)?),
            "--out-dir" => b.out_dir = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            "--artifacts-dir" => {
                b.artifacts_dir = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?));
            }
            "--secret-key" => {
                b.secret_key_file = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?));
            }
            "--secret-key-env" => {
                b.secret_key_env = Some(next_flag_value(args, &mut idx, arg)?.to_owned());
            }
            other => {
                return Err(ReleaseError::InvalidArgument(format!(
                    "unknown {command} flag '{other}'"
                )));
            }
        }
        idx += 1;
    }

    finish_build_manifest(command, b)
}

fn finish_build_manifest(
    command: &str,
    b: BuildManifestBuilder,
) -> Result<ParsedCommand, ReleaseError> {
    let Some(spec_path) = b.spec_path else {
        return Err(ReleaseError::InvalidArgument(format!(
            "{command} requires --spec <spec.json>"
        )));
    };
    let Some(channel) = b.channel else {
        return Err(ReleaseError::InvalidArgument(format!(
            "{command} requires --channel <stable|nightly>"
        )));
    };
    let Some(out_dir) = b.out_dir else {
        return Err(ReleaseError::InvalidArgument(format!(
            "{command} requires --out-dir <dir>"
        )));
    };
    if command == "prepare-release" && b.artifacts_dir.is_none() {
        return Err(ReleaseError::InvalidArgument(String::from(
            "prepare-release requires --artifacts-dir <dir>",
        )));
    }
    let secret_key = resolve_secret_key(command, b.secret_key_file, b.secret_key_env)?;
    Ok(ParsedCommand::BuildManifest {
        options: BuildManifestOptions {
            spec_path,
            channel,
            out_dir,
            artifacts_dir: b.artifacts_dir,
            secret_key,
            allow_loopback_http: b.allow_loopback_http,
            require_production_pubkey: b.require_production_pubkey,
        },
        json: b.json,
    })
}

#[derive(Default)]
struct VerifyFlags {
    allow_loopback_http: bool,
    verify_binary_format: bool,
    require_static_linux: bool,
}

fn parse_verify_release(args: &[String]) -> Result<ParsedCommand, ReleaseError> {
    let mut dir: Option<PathBuf> = None;
    let mut channel: Option<Channel> = None;
    let mut pubkey: Option<String> = None;
    let mut use_production_pubkey = false;
    let mut flags = VerifyFlags::default();
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => return Ok(ParsedCommand::Help),
            "--use-production-pubkey" => use_production_pubkey = true,
            "--allow-loopback-http" => flags.allow_loopback_http = true,
            "--verify-binary-format" => flags.verify_binary_format = true,
            "--require-static-linux" => flags.require_static_linux = true,
            "--json" => json = true,
            "--dir" => dir = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            "--channel" => channel = Some(parse_channel(next_flag_value(args, &mut idx, arg)?)?),
            "--pubkey" => pubkey = Some(next_flag_value(args, &mut idx, arg)?.to_owned()),
            other => {
                return Err(ReleaseError::InvalidArgument(format!(
                    "unknown verify-release flag '{other}'"
                )));
            }
        }
        idx += 1;
    }

    finish_verify_release(
        dir,
        channel,
        resolve_verify_pubkey("verify-release", pubkey, use_production_pubkey)?,
        &flags,
        json,
    )
}

fn parse_verify_manifest(args: &[String]) -> Result<ParsedCommand, ReleaseError> {
    let mut dir: Option<PathBuf> = None;
    let mut channel: Option<Channel> = None;
    let mut pubkey: Option<String> = None;
    let mut use_production_pubkey = false;
    let mut allow_loopback_http = false;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => return Ok(ParsedCommand::Help),
            "--use-production-pubkey" => use_production_pubkey = true,
            "--allow-loopback-http" => allow_loopback_http = true,
            "--json" => json = true,
            "--dir" => dir = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            "--channel" => channel = Some(parse_channel(next_flag_value(args, &mut idx, arg)?)?),
            "--pubkey" => pubkey = Some(next_flag_value(args, &mut idx, arg)?.to_owned()),
            other => {
                return Err(ReleaseError::InvalidArgument(format!(
                    "unknown verify-manifest flag '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let Some(dir) = dir else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "verify-manifest requires --dir <manifest-dir>",
        )));
    };
    let Some(channel) = channel else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "verify-manifest requires --channel <stable|nightly>",
        )));
    };
    let resolved_pubkey = resolve_verify_pubkey("verify-manifest", pubkey, use_production_pubkey)?;
    Ok(ParsedCommand::VerifyManifest {
        options: VerifyManifestOptions {
            dir,
            channel,
            pubkey: resolved_pubkey,
            allow_loopback_http,
        },
        json,
    })
}

#[derive(Default)]
struct SignDesktopFlags {
    artifacts_dir: Option<PathBuf>,
    out_dir: Option<PathBuf>,
    version: Option<String>,
    secret_key_file: Option<PathBuf>,
    secret_key_env: Option<String>,
    require_production_pubkey: bool,
    require_all_targets: bool,
    json: bool,
}

fn parse_sign_desktop(args: &[String]) -> Result<ParsedCommand, ReleaseError> {
    let mut b = SignDesktopFlags::default();
    let mut idx = 0;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => return Ok(ParsedCommand::Help),
            "--require-production-pubkey" => b.require_production_pubkey = true,
            "--require-all-targets" => b.require_all_targets = true,
            "--json" => b.json = true,
            "--artifacts-dir" => {
                b.artifacts_dir = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?));
            }
            "--out-dir" => b.out_dir = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            "--version" => b.version = Some(next_flag_value(args, &mut idx, arg)?.to_owned()),
            "--secret-key" => {
                b.secret_key_file = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?));
            }
            "--secret-key-env" => {
                b.secret_key_env = Some(next_flag_value(args, &mut idx, arg)?.to_owned());
            }
            other => {
                return Err(ReleaseError::InvalidArgument(format!(
                    "unknown sign-desktop flag '{other}'"
                )));
            }
        }
        idx += 1;
    }
    finish_sign_desktop(b)
}

fn finish_sign_desktop(b: SignDesktopFlags) -> Result<ParsedCommand, ReleaseError> {
    let Some(artifacts_dir) = b.artifacts_dir else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "sign-desktop requires --artifacts-dir <dir>",
        )));
    };
    let Some(out_dir) = b.out_dir else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "sign-desktop requires --out-dir <dir>",
        )));
    };
    let Some(version) = b.version else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "sign-desktop requires --version <semver>",
        )));
    };
    let secret_key = resolve_secret_key("sign-desktop", b.secret_key_file, b.secret_key_env)?;
    Ok(ParsedCommand::SignDesktop {
        options: SignDesktopOptions {
            artifacts_dir,
            out_dir,
            version,
            secret_key,
            require_production_pubkey: b.require_production_pubkey,
            require_all_targets: b.require_all_targets,
        },
        json: b.json,
    })
}

fn parse_verify_desktop(args: &[String]) -> Result<ParsedCommand, ReleaseError> {
    let mut dir: Option<PathBuf> = None;
    let mut expected_version: Option<String> = None;
    let mut pubkey: Option<String> = None;
    let mut use_production_pubkey = false;
    let mut require_all_targets = false;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => return Ok(ParsedCommand::Help),
            "--use-production-pubkey" => use_production_pubkey = true,
            "--require-all-targets" => require_all_targets = true,
            "--json" => json = true,
            "--dir" => dir = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            "--expected-version" => {
                expected_version = Some(next_flag_value(args, &mut idx, arg)?.to_owned());
            }
            "--pubkey" => pubkey = Some(next_flag_value(args, &mut idx, arg)?.to_owned()),
            other => {
                return Err(ReleaseError::InvalidArgument(format!(
                    "unknown verify-desktop flag '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let Some(dir) = dir else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "verify-desktop requires --dir <desktop-dir>",
        )));
    };
    let Some(expected_version) = expected_version else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "verify-desktop requires --expected-version <semver>",
        )));
    };
    let resolved_pubkey = resolve_verify_pubkey("verify-desktop", pubkey, use_production_pubkey)?;
    Ok(ParsedCommand::VerifyDesktop {
        options: VerifyDesktopOptions {
            dir,
            expected_version,
            pubkey: resolved_pubkey,
            require_all_targets,
        },
        json,
    })
}

fn resolve_secret_key(
    command: &str,
    file: Option<PathBuf>,
    env_var: Option<String>,
) -> Result<SecretKeySource, ReleaseError> {
    match (file, env_var) {
        (Some(path), None) => Ok(SecretKeySource::File(path)),
        (None, Some(var)) => Ok(SecretKeySource::EnvVar(var)),
        (Some(_), Some(_)) => Err(ReleaseError::InvalidArgument(String::from(
            "pass either --secret-key or --secret-key-env, not both",
        ))),
        (None, None) => Err(ReleaseError::InvalidArgument(format!(
            "{command} requires --secret-key <path> or --secret-key-env <VAR>"
        ))),
    }
}

fn resolve_verify_pubkey(
    command: &str,
    explicit: Option<String>,
    use_production: bool,
) -> Result<String, ReleaseError> {
    match (explicit, use_production) {
        (Some(key), false) => Ok(key),
        (None, true) => Ok(String::from(PRODUCTION_MINISIGN_PUBKEY)),
        (Some(_), true) => Err(ReleaseError::InvalidArgument(String::from(
            "pass either --pubkey or --use-production-pubkey, not both",
        ))),
        (None, false) => Err(ReleaseError::InvalidArgument(format!(
            "{command} requires --pubkey <base64> or --use-production-pubkey"
        ))),
    }
}

fn finish_verify_release(
    dir: Option<PathBuf>,
    channel: Option<Channel>,
    pubkey: String,
    flags: &VerifyFlags,
    json: bool,
) -> Result<ParsedCommand, ReleaseError> {
    let Some(dir) = dir else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "verify-release requires --dir <release-dir>",
        )));
    };
    let Some(channel) = channel else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "verify-release requires --channel <stable|nightly>",
        )));
    };
    Ok(ParsedCommand::VerifyRelease {
        options: VerifyReleaseOptions {
            dir,
            channel,
            pubkey,
            allow_loopback_http: flags.allow_loopback_http,
            verify_binary_format: flags.verify_binary_format,
            require_static_linux: flags.require_static_linux,
        },
        json,
    })
}

#[derive(Default)]
struct PromoteFlags {
    from_dir: Option<PathBuf>,
    out_dir: Option<PathBuf>,
    pubkey: Option<String>,
    use_production_pubkey: bool,
    secret_key_file: Option<PathBuf>,
    secret_key_env: Option<String>,
    published_at: Option<String>,
    verify: VerifyFlags,
    require_production_pubkey: bool,
    json: bool,
}

fn parse_promote(args: &[String]) -> Result<ParsedCommand, ReleaseError> {
    let mut b = PromoteFlags::default();
    let mut idx = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => return Ok(ParsedCommand::Help),
            "--use-production-pubkey" => b.use_production_pubkey = true,
            "--allow-loopback-http" => b.verify.allow_loopback_http = true,
            "--require-production-pubkey" => b.require_production_pubkey = true,
            "--verify-binary-format" => b.verify.verify_binary_format = true,
            "--require-static-linux" => b.verify.require_static_linux = true,
            "--json" => b.json = true,
            "--from-dir" => {
                b.from_dir = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?));
            }
            "--out-dir" => {
                b.out_dir = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?));
            }
            "--pubkey" => b.pubkey = Some(next_flag_value(args, &mut idx, arg)?.to_owned()),
            "--secret-key" => {
                b.secret_key_file = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?));
            }
            "--secret-key-env" => {
                b.secret_key_env = Some(next_flag_value(args, &mut idx, arg)?.to_owned());
            }
            "--published-at" => {
                b.published_at = Some(next_flag_value(args, &mut idx, arg)?.to_owned());
            }
            other => {
                return Err(ReleaseError::InvalidArgument(format!(
                    "unknown promote flag '{other}'"
                )));
            }
        }
        idx += 1;
    }

    finish_promote(b)
}

fn parse_compat_check(args: &[String]) -> Result<ParsedCommand, ReleaseError> {
    let mut file: Option<PathBuf> = None;
    let mut require_embedded_match = false;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => return Ok(ParsedCommand::Help),
            "--require-embedded-match" => require_embedded_match = true,
            "--json" => json = true,
            "--file" => file = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            other => {
                return Err(ReleaseError::InvalidArgument(format!(
                    "unknown compat-check flag '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let Some(file) = file else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "compat-check requires --file <path>",
        )));
    };
    Ok(ParsedCommand::CompatCheck {
        options: CompatCheckOptions {
            file,
            require_embedded_match,
        },
        json,
    })
}

fn parse_compat_verify_index(args: &[String]) -> Result<ParsedCommand, ReleaseError> {
    let mut file = None;
    let mut index = None;
    let mut json = false;
    let mut idx = 0;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => return Ok(ParsedCommand::Help),
            "--json" => json = true,
            "--file" => file = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            "--index" => index = Some(PathBuf::from(next_flag_value(args, &mut idx, arg)?)),
            other => {
                return Err(ReleaseError::InvalidArgument(format!(
                    "unknown compat-verify-index flag '{other}'"
                )));
            }
        }
        idx += 1;
    }
    let (Some(file), Some(index)) = (file, index) else {
        return Err(ReleaseError::InvalidArgument(
            "compat-verify-index requires --file <compatibility.json> and --index <path>".into(),
        ));
    };
    Ok(ParsedCommand::CompatVerifyIndex {
        options: CompatVerifyIndexOptions { file, index },
        json,
    })
}

fn finish_promote(b: PromoteFlags) -> Result<ParsedCommand, ReleaseError> {
    let Some(from_dir) = b.from_dir else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "promote requires --from-dir <nightly-dir>",
        )));
    };
    let Some(out_dir) = b.out_dir else {
        return Err(ReleaseError::InvalidArgument(String::from(
            "promote requires --out-dir <stable-dir>",
        )));
    };
    let verify_pubkey = resolve_verify_pubkey("promote", b.pubkey, b.use_production_pubkey)?;
    let secret_key = resolve_secret_key("promote", b.secret_key_file, b.secret_key_env)?;
    Ok(ParsedCommand::Promote {
        options: PromoteReleaseOptions {
            from_dir,
            out_dir,
            verify_pubkey,
            secret_key,
            published_at: b.published_at,
            require_production_pubkey: b.require_production_pubkey,
            verify: PromoteVerifyOptions {
                allow_loopback_http: b.verify.allow_loopback_http,
                verify_binary_format: b.verify.verify_binary_format,
                require_static_linux: b.verify.require_static_linux,
            },
        },
        json: b.json,
    })
}

fn next_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, ReleaseError> {
    let next = idx.saturating_add(1);
    let Some(val) = args.get(next) else {
        return Err(ReleaseError::InvalidArgument(format!(
            "flag '{flag}' requires a value"
        )));
    };
    if val.starts_with("--") {
        return Err(ReleaseError::InvalidArgument(format!(
            "flag '{flag}' requires a value, got flag '{val}'"
        )));
    }
    *idx = next;
    Ok(val.as_str())
}

fn parse_channel(raw: &str) -> Result<Channel, ReleaseError> {
    Channel::parse(raw).ok_or_else(|| {
        ReleaseError::InvalidArgument(format!(
            "invalid channel '{raw}' (expected 'stable' or 'nightly')"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn run_json_ok(items: &[&str]) -> serde_json::Value {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_args(&vec_args(items), &mut out, &mut err);
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "stderr: {}",
            String::from_utf8_lossy(&err)
        );
        assert_eq!(err, [] as [u8; 0]);
        serde_json::from_slice(&out).unwrap()
    }

    #[test]
    fn cli_end_to_end_json_pipeline_and_argument_errors() {
        let dir = TempDir::new().unwrap();
        let keys_dir = dir.path().join("keys");
        let kg = run_json_ok(&["keygen", "--out-dir", keys_dir.to_str().unwrap(), "--json"]);
        let pubkey = kg["public_key_base64"].as_str().unwrap().to_owned();
        let sk_path = kg["secret_key_path"].as_str().unwrap().to_owned();

        let fake_bin = dir.path().join("xtoolbox");
        fs::write(&fake_bin, b"#!/bin/sh\necho xtoolbox 0.2.0\n").unwrap();
        let rel_dir = dir.path().join("rel");
        let tar_path = rel_dir.join("xtoolbox-linux-x86_64.tar.gz");
        let pkg = run_json_ok(&[
            "package-tarball",
            "--bin",
            fake_bin.to_str().unwrap(),
            "--out",
            tar_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(pkg["entry_path"], "bin/xtoolbox");

        let spec_path = dir.path().join("spec.json");
        let spec = serde_json::json!({
            "version": "0.2.0",
            "min_version_to_apply": "0.1.0",
            "release_base_url": "https://xtoolbox.dev/releases",
            "xtoolbox_targets": ["linux-x86_64"],
            "components": {},
            "compat": []
        });
        fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();

        let built = run_json_ok(&[
            "prepare-release",
            "--spec",
            spec_path.to_str().unwrap(),
            "--channel",
            "nightly",
            "--out-dir",
            rel_dir.to_str().unwrap(),
            "--artifacts-dir",
            rel_dir.to_str().unwrap(),
            "--secret-key",
            &sk_path,
            "--json",
        ]);
        assert_eq!(built["version"], "0.2.0");
        assert_eq!(
            built["sha256sums_signature_path"],
            serde_json::json!(rel_dir.join("SHA256SUMS.minisig"))
        );

        let vr = run_json_ok(&[
            "verify-release",
            "--dir",
            rel_dir.to_str().unwrap(),
            "--channel",
            "nightly",
            "--pubkey",
            &pubkey,
            "--json",
        ]);
        assert_eq!(vr["ok"], true);
        assert_eq!(
            vr["sha256sums_signature_path"],
            built["sha256sums_signature_path"]
        );
    }

    #[test]
    fn prepare_release_requires_artifacts_for_signed_checksums() {
        let args = vec_args(&[
            "prepare-release",
            "--spec",
            "spec.json",
            "--channel",
            "stable",
            "--out-dir",
            "release",
            "--secret-key",
            "release.key",
        ]);
        assert!(matches!(
            parse_command(&args),
            Err(ReleaseError::InvalidArgument(message)) if message.contains("--artifacts-dir")
        ));
    }

    #[test]
    fn cli_promote_subcommand_promotes_nightly_to_stable_json() {
        let dir = TempDir::new().unwrap();
        let (sk_path, pubkey, rel_dir, spec_path) = setup_cli_release_fixture(dir.path());
        run_json_ok(&[
            "build-manifest",
            "--spec",
            spec_path.to_str().unwrap(),
            "--channel",
            "nightly",
            "--out-dir",
            rel_dir.to_str().unwrap(),
            "--artifacts-dir",
            rel_dir.to_str().unwrap(),
            "--secret-key",
            &sk_path,
            "--json",
        ]);

        let stable_dir = dir.path().join("stable-out");
        let promoted = run_json_ok(&[
            "promote",
            "--from-dir",
            rel_dir.to_str().unwrap(),
            "--out-dir",
            stable_dir.to_str().unwrap(),
            "--pubkey",
            &pubkey,
            "--secret-key",
            &sk_path,
            "--json",
        ]);
        assert_eq!(promoted["ok"], true);
        assert_eq!(promoted["from_channel"], "nightly");
        assert_eq!(promoted["to_channel"], "stable");
        assert_eq!(promoted["version"], "0.2.0");
    }

    #[test]
    fn cli_rejects_conflicting_secret_flags_and_missing_args() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_args(
            &vec_args(&[
                "build-manifest",
                "--spec",
                "s.json",
                "--channel",
                "stable",
                "--out-dir",
                "out",
                "--secret-key",
                "a.key",
                "--secret-key-env",
                "KEY_ENV",
            ]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(out, [] as [u8; 0]);
        assert!(String::from_utf8(err).unwrap().contains("not both"));
    }

    #[test]
    fn cli_help_writes_to_stdout_and_rejects_flag_like_values() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_args(&vec_args(&["--help"]), &mut out, &mut err);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(err, [] as [u8; 0]);
        let stdout_text = String::from_utf8(out).unwrap();
        assert!(stdout_text.contains("--require-production-pubkey"));
        assert!(stdout_text.contains("--use-production-pubkey"));
        assert!(stdout_text.contains("--verify-binary-format"));
        assert!(stdout_text.contains("--require-static-linux"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_args(
            &vec_args(&["keygen", "--out-dir", "--force"]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(out, [] as [u8; 0]);
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("got flag '--force'")
        );
    }

    fn setup_cli_release_fixture(dir: &std::path::Path) -> (String, String, PathBuf, PathBuf) {
        let keys_dir = dir.join("keys");
        let kg = run_json_ok(&["keygen", "--out-dir", keys_dir.to_str().unwrap(), "--json"]);
        let sk_path = kg["secret_key_path"].as_str().unwrap().to_owned();
        let pubkey = kg["public_key_base64"].as_str().unwrap().to_owned();
        let fake_bin = dir.join("xtoolbox");
        fs::write(&fake_bin, b"#!/bin/sh\necho xtoolbox 0.2.0\n").unwrap();
        let rel_dir = dir.join("rel");
        run_json_ok(&[
            "package-tarball",
            "--bin",
            fake_bin.to_str().unwrap(),
            "--out",
            rel_dir
                .join("xtoolbox-linux-x86_64.tar.gz")
                .to_str()
                .unwrap(),
            "--json",
        ]);
        let spec_path = dir.join("spec.json");
        let spec = serde_json::json!({
            "version": "0.2.0",
            "min_version_to_apply": "0.1.0",
            "release_base_url": "https://xtoolbox.dev/releases",
            "xtoolbox_targets": ["linux-x86_64"],
            "components": {},
            "compat": []
        });
        fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();
        (sk_path, pubkey, rel_dir, spec_path)
    }

    #[test]
    fn cli_rejects_conflicting_pubkey_and_mismatched_production_key() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_args(
            &vec_args(&[
                "verify-release",
                "--dir",
                "rel",
                "--channel",
                "stable",
                "--pubkey",
                PRODUCTION_MINISIGN_PUBKEY,
                "--use-production-pubkey",
            ]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(String::from_utf8(err).unwrap().contains("not both"));

        let dir = TempDir::new().unwrap();
        let (sk_path, _pubkey, rel_dir, spec_path) = setup_cli_release_fixture(dir.path());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_args(
            &vec_args(&[
                "build-manifest",
                "--spec",
                spec_path.to_str().unwrap(),
                "--channel",
                "stable",
                "--out-dir",
                rel_dir.to_str().unwrap(),
                "--artifacts-dir",
                rel_dir.to_str().unwrap(),
                "--secret-key",
                &sk_path,
                "--require-production-pubkey",
            ]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("PRODUCTION_MINISIGN_PUBKEY")
        );
    }

    #[test]
    fn cli_enforces_use_production_pubkey_and_binary_format_flags() {
        let dir = TempDir::new().unwrap();
        let (sk_path, pubkey, rel_dir, spec_path) = setup_cli_release_fixture(dir.path());
        run_json_ok(&[
            "build-manifest",
            "--spec",
            spec_path.to_str().unwrap(),
            "--channel",
            "stable",
            "--out-dir",
            rel_dir.to_str().unwrap(),
            "--artifacts-dir",
            rel_dir.to_str().unwrap(),
            "--secret-key",
            &sk_path,
            "--json",
        ]);

        // --use-production-pubkey rejects release signed with throwaway key.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_args(
            &vec_args(&[
                "verify-release",
                "--dir",
                rel_dir.to_str().unwrap(),
                "--channel",
                "stable",
                "--use-production-pubkey",
            ]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::FAILURE);

        // --verify-binary-format --require-static-linux rejects shell script binary.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_args(
            &vec_args(&[
                "verify-release",
                "--dir",
                rel_dir.to_str().unwrap(),
                "--channel",
                "stable",
                "--pubkey",
                &pubkey,
                "--verify-binary-format",
                "--require-static-linux",
            ]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(String::from_utf8(err).unwrap().contains("ELF"));
    }

    #[test]
    fn cli_build_zsync_generates_control_and_rejects_apple_dmg() {
        let dir = TempDir::new().unwrap();
        let artifact = dir.path().join("xtoolbox-linux-x86_64.tar.gz");
        fs::write(&artifact, vec![0x5a; 4_096]).unwrap();
        let zsync_out = dir.path().join("xtoolbox-linux-x86_64.tar.gz.zsync");
        let parsed = run_json_ok(&[
            "build-zsync",
            "--in",
            artifact.to_str().unwrap(),
            "--out",
            zsync_out.to_str().unwrap(),
            "--blocksize",
            "1024",
            "--json",
        ]);
        assert_eq!(parsed["length"], 4_096);
        assert_eq!(parsed["blocks"], 4);
        assert!(zsync_out.is_file());

        let dmg = dir.path().join("Runtime.dmg");
        fs::write(&dmg, b"dmg").unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_args(
            &vec_args(&[
                "build-zsync",
                "--in",
                dmg.to_str().unwrap(),
                "--out",
                dir.path().join("bad.zsync").to_str().unwrap(),
            ]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::FAILURE);
    }

    #[test]
    fn cli_compat_check_validates_embedded_matrix_json() {
        let parsed = run_json_ok(&[
            "compat-check",
            "--file",
            "../../crates/xtoolbox-core/data/compatibility.json",
            "--require-embedded-match",
            "--json",
        ]);
        assert_eq!(parsed["schema"], 1);
        assert_eq!(parsed["matches_embedded"], true);
    }

    #[test]
    fn cli_compat_verify_index_checks_version_only_and_prints_drift_before_failing() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("index.plist");
        let fixture = r#"<?xml version="1.0"?><plist version="1.0"><dict>
            <key>downloadables</key><array><dict>
            <key>platform</key><string>iOS</string>
            <key>version</key><string>26.5</string>
            <key>hostRequirements</key><dict>
            <key>minHostVersion</key><string>26.2</string>
            </dict></dict></array></dict></plist>"#;
        fs::write(&path, fixture).unwrap();
        let args = [
            "compat-verify-index",
            "--file",
            "../../crates/xtoolbox-core/data/compatibility.json",
            "--index",
            path.to_str().unwrap(),
            "--json",
        ];
        let report = run_json_ok(&args);
        assert_eq!(report["ok"], true);
        assert_eq!(report["matches"][0]["version"], "26.5");
        assert_eq!(report["unmatched"][0]["source"], "matrix");

        fs::write(&path, fixture.replace("26.2", "26.3")).unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_args(&vec_args(&args), &mut out, &mut err),
            ExitCode::FAILURE
        );
        let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(report["ok"], false);
        assert_eq!(report["drifts"][0]["field"], "macos_min");
        out.clear();
        assert_eq!(
            run_args(&vec_args(&args[..5]), &mut out, &mut err),
            ExitCode::FAILURE
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("macos_min"));
        assert!(text.contains("26.3"));
        assert!(text.contains("23F77"));

        fs::write(&path, b"corrupt").unwrap();
        for input in [&args[..], &args[..3], &args[..4]] {
            let mut out = Vec::new();
            assert_eq!(
                run_args(&vec_args(input), &mut out, &mut err),
                ExitCode::FAILURE
            );
            assert_eq!(out, [] as [u8; 0]);
        }
    }

    #[test]
    fn cli_sign_and_verify_desktop_json_roundtrip() {
        let dir = TempDir::new().unwrap();
        let kg = run_json_ok(&[
            "keygen",
            "--out-dir",
            dir.path().join("keys").to_str().unwrap(),
            "--json",
        ]);
        let staged = dir.path().join("staged");
        fs::create_dir_all(&staged).unwrap();
        for target in [
            "linux-x86_64",
            "linux-aarch64",
            "macos-x86_64",
            "macos-aarch64",
        ] {
            fs::write(staged.join(format!("xtoolbox-app-{target}.tar.gz")), b"arc").unwrap();
        }
        let out_dir = dir.path().join("out");
        let signed = run_json_ok(&[
            "sign-desktop",
            "--artifacts-dir",
            staged.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--version",
            "0.1.0-nightly.1",
            "--secret-key",
            kg["secret_key_path"].as_str().unwrap(),
            "--require-all-targets",
            "--json",
        ]);
        assert_eq!(signed["ok"], true);
        assert_eq!(signed["version"], "0.1.0-nightly.1");
        let verified = run_json_ok(&[
            "verify-desktop",
            "--dir",
            out_dir.to_str().unwrap(),
            "--expected-version",
            "0.1.0-nightly.1",
            "--pubkey",
            kg["public_key_base64"].as_str().unwrap(),
            "--require-all-targets",
            "--json",
        ]);
        assert_eq!(verified["ok"], true);
        assert_eq!(verified["version"], "0.1.0-nightly.1");
        assert_eq!(verified["sha256sums_entries"], 4);

        let mut bad_out = Vec::new();
        let mut bad_err = Vec::new();
        let code = run_args(
            &vec_args(&[
                "verify-desktop",
                "--dir",
                out_dir.to_str().unwrap(),
                "--expected-version",
                "0.2.0",
                "--pubkey",
                kg["public_key_base64"].as_str().unwrap(),
            ]),
            &mut bad_out,
            &mut bad_err,
        );
        assert_eq!(code, ExitCode::FAILURE);
    }

    #[test]
    fn cli_verify_manifest_json_roundtrip() {
        let dir = TempDir::new().unwrap();
        let kg = run_json_ok(&[
            "keygen",
            "--out-dir",
            dir.path().join("keys").to_str().unwrap(),
            "--json",
        ]);
        let spec_path = dir.path().join("spec.json");
        fs::write(
            &spec_path,
            serde_json::to_vec(&serde_json::json!({
                "version": "1.0.0",
                "min_version_to_apply": "0.1.0-0",
                "release_base_url": "https://xtoolbox.dev/releases",
                "xtoolbox_assets": {
                    "linux-x86_64": {
                        "url": "https://xtoolbox.dev/releases/1.0.0/xtoolbox-linux-x86_64.tar.gz",
                        "sha256": "a".repeat(64),
                        "bytes": 4096
                    }
                },
                "components": {},
                "compat": []
            }))
            .unwrap(),
        )
        .unwrap();
        let out_dir = dir.path().join("manifest-out");
        let _built = run_json_ok(&[
            "build-manifest",
            "--spec",
            spec_path.to_str().unwrap(),
            "--channel",
            "stable",
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--secret-key",
            kg["secret_key_path"].as_str().unwrap(),
            "--json",
        ]);
        let verified = run_json_ok(&[
            "verify-manifest",
            "--dir",
            out_dir.to_str().unwrap(),
            "--channel",
            "stable",
            "--pubkey",
            kg["public_key_base64"].as_str().unwrap(),
            "--json",
        ]);
        assert_eq!(verified["ok"], true);
        assert_eq!(verified["channel"], "stable");
        assert_eq!(verified["version"], "1.0.0");
    }
}
