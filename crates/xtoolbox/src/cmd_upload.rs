//! Native App Store Connect Build Upload command.

use std::env;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use xtoolbox_core::upload::asc::{
    AscClient, AscClientConfig, ChecksumAlgorithm, DEFAULT_CONCURRENCY, DEFAULT_POLL_INTERVAL_SECS,
    DEFAULT_POLL_MAX, ExecutionMode, MAX_CONCURRENCY, MAX_POLL_INTERVAL_SECS, MAX_POLL_ITERATIONS,
    PollMode, UploadOptions, UploadReport,
};
use xtoolbox_core::upload::auth::{
    ApiMode, AscJwtGenerator, AscKey, AscKeyKind, AuthMode, IrisSession, SecretString,
};
use xtoolbox_core::upload::ipa::{SignaturePolicy, inspect_ipa};

use crate::{TOOLBOX_VERSION, write_line};

const HELP: &str = r#"Upload a signed IPA to App Store Connect.

Usage
    xtoolbox upload <PATH> [OPTIONS]
    xtoolbox upload --ipa <PATH> [OPTIONS]

Authentication
    Team API Key          Use --key-id, --private-key and --issuer-id.
    Individual API Key    Omit the issuer for sub: "user". Use --individual
                          to ignore an inherited ASC_ISSUER_ID.
    iris web cookies      Use --myacinfo-file or ASC_MYACINFO plus optional ASC_ITCTX.
                          Selected automatically when no key ID or key path is set.

Options
    --mode <v1|iris>                  Choose the public API or web session
    --key-type <auto|team|individual> Infer from the issuer by default
    --individual                      Same as --key-type individual
    --key-id <ID>                     ASC_KEY_ID
    --issuer-id <UUID>                ASC_ISSUER_ID for Team API Keys
    --private-key <PATH>              AuthKey_*.p8 file or ASC_PRIVATE_KEY_PATH
    --myacinfo-file <PATH>            File containing the myacinfo cookie
    --app-id <ID>                     Skip lookup by bundle identifier
    --base-url <URL>                  API base URL (HTTPS or loopback HTTP)
    --checksum-algo <sha256|md5>      Commit checksum (default sha256)
    --concurrency <1..=8>             Parallel chunk workers (default 4)
    --wait                            Poll build processing after commit
    --poll-max <N>                    Maximum polls (default 60)
    --poll-interval-secs <SECS>       Delay between polls (default 5)
    --dry-run                         Check IPA and credentials without HTTP
    --allow-unsigned                  Permit missing signing files
    --json                            Write a redacted JSON report to stdout
    -h, --help                        Show this help
    -V, --version                     Show the Toolbox version"#;

#[derive(Default)]
struct AuthEnvSnapshot {
    key_id: Option<String>,
    issuer_id: Option<String>,
    private_key_path: Option<PathBuf>,
    myacinfo: Option<SecretString>,
    itctx: Option<SecretString>,
}

impl AuthEnvSnapshot {
    #[expect(
        clippy::disallowed_methods,
        reason = "capture ASC credentials once at the upload command boundary"
    )]
    fn from_process() -> Self {
        let value = |name| env::var(name).ok().filter(|v| !v.trim().is_empty());
        let secret = |name| {
            env::var(name)
                .ok()
                .map(SecretString::new)
                .filter(|v| !v.expose().trim().is_empty())
        };
        Self {
            key_id: value("ASC_KEY_ID"),
            issuer_id: value("ASC_ISSUER_ID"),
            private_key_path: value("ASC_PRIVATE_KEY_PATH").map(PathBuf::from),
            myacinfo: secret("ASC_MYACINFO"),
            itctx: secret("ASC_ITCTX"),
        }
    }
}

pub(crate) fn cmd_upload(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let json = args.iter().any(|arg| arg == "--json");
    if args.is_empty()
        || args
            .iter()
            .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        if json {
            write_line(
                stdout,
                format_args!("{}", serde_json::json!({"help": HELP})),
            );
        } else {
            write_line(stdout, format_args!("{HELP}"));
        }
        return ExitCode::SUCCESS;
    }
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-V" | "--version"))
    {
        if json {
            write_line(
                stdout,
                format_args!("{}", serde_json::json!({"version": TOOLBOX_VERSION})),
            );
        } else {
            write_line(stdout, format_args!("xtoolbox {TOOLBOX_VERSION}"));
        }
        return ExitCode::SUCCESS;
    }

    let result = parse_args(args)
        .and_then(|opts| execute_upload(opts, &AuthEnvSnapshot::from_process(), stderr))
        .and_then(|report| emit_report(&report, json, stdout, stderr));
    match result {
        Ok(exit) => exit,
        Err(message) => {
            write_line(stderr, format_args!("xtoolbox upload: {message}"));
            if json {
                write_line(
                    stdout,
                    format_args!("{}", serde_json::json!({"error": message})),
                );
            }
            ExitCode::FAILURE
        }
    }
}

struct CliOptions {
    ipa_path: Option<PathBuf>,
    mode: Option<ApiMode>,
    key_kind: Option<AscKeyKind>,
    key_id: Option<String>,
    issuer_id: Option<String>,
    private_key_path: Option<PathBuf>,
    myacinfo_file: Option<PathBuf>,
    app_id: Option<String>,
    base_url: Option<String>,
    checksum_algo: ChecksumAlgorithm,
    concurrency: usize,
    wait: bool,
    poll_max: u32,
    poll_interval_secs: u64,
    execution: ExecutionMode,
    signature_policy: SignaturePolicy,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            ipa_path: None,
            mode: None,
            key_kind: None,
            key_id: None,
            issuer_id: None,
            private_key_path: None,
            myacinfo_file: None,
            app_id: None,
            base_url: None,
            checksum_algo: ChecksumAlgorithm::Sha256,
            concurrency: DEFAULT_CONCURRENCY,
            wait: false,
            poll_max: DEFAULT_POLL_MAX,
            poll_interval_secs: DEFAULT_POLL_INTERVAL_SECS,
            execution: ExecutionMode::Live,
            signature_policy: SignaturePolicy::RequireSigned,
        }
    }
}

fn parse_args(args: &[String]) -> Result<CliOptions, String> {
    let mut opts = CliOptions::default();
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .filter(|v| !v.starts_with('-') && !v.trim().is_empty())
                .ok_or_else(|| format!("{arg} requires a non-empty value"))
        };
        match arg {
            "--json" => {}
            "--wait" => opts.wait = true,
            "--dry-run" => opts.execution = ExecutionMode::DryRun,
            "--allow-unsigned" => opts.signature_policy = SignaturePolicy::AllowUnsigned,
            "--mode" => {
                opts.mode = Some(ApiMode::parse(value()?).ok_or("expected --mode v1|iris")?);
            }
            "--individual" => opts.key_kind = Some(AscKeyKind::Individual),
            "--key-type" => {
                opts.key_kind = match value()? {
                    "auto" => None,
                    "team" => Some(AscKeyKind::Team),
                    "individual" => Some(AscKeyKind::Individual),
                    _ => return Err("expected --key-type auto|team|individual".into()),
                }
            }
            "--key-id" => opts.key_id = Some(value()?.to_owned()),
            "--issuer-id" => opts.issuer_id = Some(value()?.to_owned()),
            "--private-key" => opts.private_key_path = Some(value()?.into()),
            "--myacinfo-file" => opts.myacinfo_file = Some(value()?.into()),
            "--app-id" => opts.app_id = Some(value()?.to_owned()),
            "--base-url" => opts.base_url = Some(value()?.to_owned()),
            "--checksum-algo" => {
                opts.checksum_algo = ChecksumAlgorithm::parse(value()?)
                    .ok_or("expected --checksum-algo sha256|md5")?;
            }
            "--concurrency" => opts.concurrency = bounded(value()?, arg, 1, MAX_CONCURRENCY)?,
            "--poll-max" => opts.poll_max = bounded(value()?, arg, 1, MAX_POLL_ITERATIONS)?,
            "--poll-interval-secs" => {
                opts.poll_interval_secs = bounded(value()?, arg, 0, MAX_POLL_INTERVAL_SECS)?;
            }
            _ => {
                let path = if arg == "--ipa" {
                    value()?
                } else if arg.starts_with('-') || arg.trim().is_empty() {
                    return Err("unknown argument (run xtoolbox upload --help)".into());
                } else {
                    arg
                };
                if opts.ipa_path.replace(path.into()).is_some() {
                    return Err("provide one IPA path, either positional or with --ipa".into());
                }
            }
        }
    }
    Ok(opts)
}

fn bounded<T: Copy + FromStr + Ord + std::fmt::Display>(
    raw: &str,
    flag: &str,
    min: T,
    max: T,
) -> Result<T, String> {
    raw.parse()
        .ok()
        .filter(|v| v >= &min && v <= &max)
        .ok_or_else(|| format!("{flag} must be in {min}..={max}"))
}

fn resolve_auth(opts: &CliOptions, env: &AuthEnvSnapshot) -> Result<AuthMode, String> {
    let key_id = opts.key_id.as_deref().or(env.key_id.as_deref());
    let path = opts
        .private_key_path
        .as_deref()
        .or(env.private_key_path.as_deref());
    let has_cookie = opts.myacinfo_file.is_some() || env.myacinfo.is_some();
    let mode = opts.mode.unwrap_or_else(|| {
        if has_cookie && key_id.is_none() && path.is_none() {
            ApiMode::Iris
        } else {
            ApiMode::V1
        }
    });
    let issuer = match opts.key_kind {
        Some(AscKeyKind::Individual) if opts.issuer_id.is_some() => {
            return Err(
                r#"Individual API Keys use sub: "user" without iss. Remove --issuer-id"#.into(),
            );
        }
        Some(AscKeyKind::Individual) => None,
        _ => opts.issuer_id.as_deref().or(env.issuer_id.as_deref()),
    };
    if opts.key_kind == Some(AscKeyKind::Team) && issuer.is_none() {
        return Err("Team API Key requires --issuer-id or ASC_ISSUER_ID".into());
    }
    if mode == ApiMode::Iris {
        let context = env.itctx.as_ref();
        let session = if let Some(file) = &opts.myacinfo_file {
            IrisSession::from_file(file, context)
        } else if let Some(cookie) = &env.myacinfo {
            IrisSession::new(cookie, context)
        } else {
            return Err("iris requires --myacinfo-file or ASC_MYACINFO".into());
        };
        return session.map(AuthMode::Iris).map_err(|err| err.to_string());
    }

    let (Some(id), Some(file)) = (key_id, path) else {
        return Err(
            "v1 requires --key-id (ASC_KEY_ID) and --private-key (ASC_PRIVATE_KEY_PATH). \
            Use a Team API Key with --issuer-id, an Individual API Key without --issuer-id, \
            or --mode iris with a session cookie"
                .into(),
        );
    };
    let key = AscKey::from_pem_file(id, issuer, file).map_err(|err| err.to_string())?;
    AscJwtGenerator::new(&key)
        .map(AuthMode::PublicV1)
        .map_err(|err| err.to_string())
}

fn execute_upload(
    opts: CliOptions,
    env: &AuthEnvSnapshot,
    stderr: &mut dyn Write,
) -> Result<UploadReport, String> {
    let path = opts
        .ipa_path
        .as_deref()
        .ok_or("missing IPA path (use <PATH> or --ipa <PATH>)")?;
    let ipa = inspect_ipa(path, opts.signature_policy).map_err(|err| err.to_string())?;
    write_line(
        stderr,
        format_args!(
            "xtoolbox upload: IPA preflight passed for {} ({} bytes)",
            ipa.bundle_id, ipa.file_size
        ),
    );
    let mut auth = resolve_auth(&opts, env)?;
    let client = AscClient::new(AscClientConfig {
        base_url: opts
            .base_url
            .unwrap_or_else(|| auth.api_mode().default_base_url().to_owned()),
        concurrency: opts.concurrency,
        ..AscClientConfig::default()
    })
    .map_err(|err| err.to_string())?;
    let poll = if opts.wait {
        PollMode::Enabled {
            max_attempts: opts.poll_max,
            interval_secs: opts.poll_interval_secs,
        }
    } else {
        PollMode::Disabled
    };
    let options = UploadOptions {
        app_id_override: opts.app_id,
        checksum_algo: opts.checksum_algo,
        poll,
        execution: opts.execution,
    };
    client
        .upload_ipa(path, &ipa, &mut auth, &options, stderr)
        .map_err(|err| err.to_string())
}

fn emit_report(
    report: &UploadReport,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<ExitCode, String> {
    if json {
        let rendered = serde_json::to_string_pretty(report).map_err(|err| err.to_string())?;
        write_line(stdout, format_args!("{rendered}"));
    } else {
        emit_text_report(report, stdout);
    }
    if let Some(status) = report.final_status.as_ref().filter(|s| s.failed()) {
        write_line(
            stderr,
            format_args!(
                "xtoolbox upload: buildUpload '{}' ended in state '{}'",
                status.build_upload_id, status.state
            ),
        );
        if !json {
            for err in &status.errors {
                let code = err.code.as_deref().unwrap_or("UNKNOWN");
                let desc = err.description.as_deref().unwrap_or("");
                write_line(
                    stderr,
                    format_args!("xtoolbox upload: error [{code}]: {desc}"),
                );
            }
        }
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

fn emit_text_report(report: &UploadReport, stdout: &mut dyn Write) {
    if report.dry_run {
        write_line(
            stdout,
            format_args!("Dry run succeeded (zero network requests executed)."),
        );
    } else {
        write_line(
            stdout,
            format_args!(
                "Upload committed: buildUpload={} file={} chunks={} bytes={}",
                report.build_upload_id.as_deref().unwrap_or("none"),
                report.build_upload_file_id.as_deref().unwrap_or("none"),
                report.chunks_uploaded,
                report.bytes_uploaded
            ),
        );
    }
    write_line(
        stdout,
        format_args!(
            "IPA: {} ({} bytes, bundle={}, version={} [{}], platform={})",
            report.ipa.file_name,
            report.ipa.file_size,
            report.ipa.bundle_id,
            report.ipa.short_version,
            report.ipa.bundle_version,
            report.ipa.platform.as_api_str()
        ),
    );
    write_line(
        stdout,
        format_args!("SHA-256: {}", report.ipa.checksums.sha256_hex),
    );
    write_line(
        stdout,
        format_args!("MD5:     {}", report.ipa.checksums.md5_hex),
    );
    if let Some(status) = &report.final_status {
        write_line(
            stdout,
            format_args!(
                "Final status: {} (polls={}, infos={}, warnings={}, errors={})",
                status.state,
                status.polls_executed,
                status.infos.len(),
                status.warnings.len(),
                status.errors.len()
            ),
        );
    }
}
