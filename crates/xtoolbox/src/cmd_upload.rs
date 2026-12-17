//! Native App Store Connect Build Upload command.
//!
//! Supports:
//! - App-Specific Password (`asp`) uploads using `iTMSTransporter` JSON-RPC +
//!   provider-prefixed `/iris/provider/<uuid>/v1/buildUploads`, with OS keyring
//!   storage via `xtoolbox upload login` / `logout`.
//! - Public `v1` uploads using Team or Individual `.p8` ES256 API keys.
//! - Web `iris` uploads using explicit cookies (`--myacinfo-file`, `ASC_MYACINFO`,
//!   `ASC_ITCTX`) or saved OS keyring sessions from `xtoolbox apple login`
//!   (`--account` / `XTOOLBOX_APPLE_ACCOUNT`), with optional `--provider <UUID>`.

use std::env;
use std::io::{self, IsTerminal as _, Read, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::str::FromStr;
use std::time::Instant;

use xtoolbox_core::apple_auth::{KeyringBackend, OsKeyring, read_secret_line};
use xtoolbox_core::downloader::{format_elapsed_human, format_mib_per_sec};
use xtoolbox_core::swift::{BoundedProcessOutput, run_command_bounded};
use xtoolbox_core::upload::asc::{
    AscClient, AscClientConfig, AssetDescriptionUpload, ChecksumAlgorithm, DEFAULT_CONCURRENCY,
    DEFAULT_POLL_INTERVAL_SECS, DEFAULT_POLL_MAX, ExecutionMode, MAX_CONCURRENCY,
    MAX_POLL_INTERVAL_SECS, MAX_POLL_ITERATIONS, PollMode, UploadOptions, UploadReport,
};
use xtoolbox_core::upload::auth::{
    ApiMode, AscJwtGenerator, AscKey, AscKeyKind, AspCredentialSource, AspDryRunConfig,
    AspKeyringBackend, AspSession, AuthMode, IrisSession, OsAspKeyring, SecretString,
    provider_iris_base_url,
};
use xtoolbox_core::upload::ipa::{SignaturePolicy, inspect_asset_description, inspect_ipa};
use xtoolbox_core::upload::itms::{ItmsClient, ItmsConfig, is_uuid_like, select_provider};

use crate::{TOOLBOX_VERSION, write_line};

#[cfg(unix)]
const LOGIN_TERMINAL_PATH: &str = "/dev/tty";

const HELP: &str = r#"Upload a signed IPA to App Store Connect.

Usage
    xtoolbox upload <PATH> [OPTIONS]
    xtoolbox upload --ipa <PATH> [OPTIONS]
    xtoolbox upload login [OPTIONS]
    xtoolbox upload logout [OPTIONS]

Authentication
    App-Specific Password (--mode asp)
                          Default when --apple-id, XTOOLBOX_APPLE_ID, --provider,
                          --password-stdin, or XTOOLBOX_APPLE_APP_PASSWORD is set
                          without a .p8 API Key. Authenticate via Apple ID +
                          App-Specific Password (stored securely via
                          'xtoolbox upload login', --store-password,
                          XTOOLBOX_APPLE_APP_PASSWORD, --password-stdin, or an
                          interactive hidden TTY prompt; never pass -p/--password
                          on the command line).
    Team API Key          Use --key-id, --private-key and --issuer-id.
    Individual API Key    Omit the issuer for sub: "user". Use --individual
                          to ignore an inherited ASC_ISSUER_ID.
    iris web cookies      Use --myacinfo-file or ASC_MYACINFO (with optional
                          ASC_ITCTX), or reuse a saved OS keyring session from
                          'xtoolbox apple login' via --account or
                          XTOOLBOX_APPLE_ACCOUNT. Explicit --myacinfo-file and
                          ASC_MYACINFO override keyring sessions; ASC_ITCTX
                          overrides or supplements a keyring session's itctx.
                          Selected automatically when no API key is configured.

iris & Apple Account Login Status
    Offline tests verify OS keyring session reuse, precedence, cookie framing,
    redaction, and loopback uploads. 'xtoolbox apple login' currently uses
    legacy plaintext POST /signin with trusted-device 2FA only (no SRP-6a, no
    Hashcash, and no Olympus /v1/session exchange for itctx); live Apple IDMSA
    sign-in and live iris uploads still require SRP-6a and live verification.
    For zero-API-key live uploads today, use --mode asp with an App-Specific
    Password ('xtoolbox upload login --apple-id <EMAIL>').

Options
    --mode <v1|iris|asp>              Choose ASP JSON-RPC, public API, or web session
    --apple-id <EMAIL>                Apple Account email for --mode asp (XTOOLBOX_APPLE_ID)
    --provider <SHORTNAME_OR_UUID>    App Store Connect provider shortname or UUID
    --password-stdin                  Read App-Specific Password from stdin
    --store-password                  Save verified App-Specific Password to OS keyring
    --asset-description <PATH>        Optional .plist metadata (any filename/path allowed;
                                      metadata is derived from the .ipa when omitted)
    --key-type <auto|team|individual> Infer from the issuer by default
    --individual                      Same as --key-type individual
    --key-id <ID>                     ASC_KEY_ID
    --issuer-id <UUID>                ASC_ISSUER_ID for Team API Keys
    --private-key <PATH>              AuthKey_*.p8 file or ASC_PRIVATE_KEY_PATH
    --account <EMAIL>                 Reuse saved OS keyring session (XTOOLBOX_APPLE_ACCOUNT)
    --myacinfo-file <PATH>            File containing the myacinfo cookie
    --app-id <ID>                     Skip lookup by bundle identifier
    --base-url <URL>                  API base URL (HTTPS or loopback HTTP)
    --checksum-algo <sha256|md5>      Commit checksum (default md5 in asp, else sha256)
    --concurrency <1..=8>             Parallel chunk workers (default 4)
    --wait                            Poll build processing after commit
    --poll-max <N>                    Maximum polls (default 60)
    --poll-interval-secs <SECS>       Delay between polls (default 5)
    --dry-run                         Check IPA and credentials without HTTP
    --allow-unsigned                  Permit missing signing files
    --json                            Emit redacted JSON report on stdout; NDJSON events on stderr
    -h, --help                        Show this help
    -V, --version                     Show the Toolbox version

Examples
    xtoolbox upload login --apple-id dev@example.com
    xtoolbox upload MyApp.ipa --apple-id dev@example.com --wait
    xtoolbox upload MyApp.ipa --apple-id dev@example.com --provider MyTeam \
        --asset-description ./release-meta.plist --wait
    printf '%s\n' "$ASP" | xtoolbox upload MyApp.ipa --apple-id dev@example.com --password-stdin
    xtoolbox upload MyApp.ipa --key-id ABC1234567 --issuer-id <UUID> \
        --private-key AuthKey_ABC1234567.p8 --wait"#;

const LOGIN_HELP: &str = r"Save an Apple App-Specific Password in the OS keyring for native uploads.

Usage
    xtoolbox upload login [OPTIONS]

Options
    --apple-id <EMAIL>                Apple Account email (or XTOOLBOX_APPLE_ID)
    --account <EMAIL>                 Alias for --apple-id
    --provider <SHORTNAME_OR_UUID>    Verify a specific provider shortname or UUID
    --password-stdin                  Read App-Specific Password from stdin
    --no-verify                       Store password without contacting Apple servers
    --json                            Emit redacted JSON on stdout; NDJSON events on stderr
    -h, --help                        Show this help";

const LOGOUT_HELP: &str = r"Remove a saved Apple App-Specific Password from the OS keyring.

Usage
    xtoolbox upload logout [OPTIONS]

Options
    --apple-id <EMAIL>                Apple Account email (or XTOOLBOX_APPLE_ID)
    --account <EMAIL>                 Alias for --apple-id
    --json                            Emit redacted JSON on stdout
    -h, --help                        Show this help";

#[derive(Default)]
struct AuthEnvSnapshot {
    key_id: Option<String>,
    issuer_id: Option<String>,
    private_key_path: Option<PathBuf>,
    apple_account: Option<String>,
    myacinfo: Option<SecretString>,
    itctx: Option<SecretString>,
    apple_id: Option<String>,
    apple_app_password: Option<SecretString>,
}

impl AuthEnvSnapshot {
    #[expect(
        clippy::disallowed_methods,
        reason = "capture ASC and Apple ASP credentials once at the upload command boundary"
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
            apple_account: value("XTOOLBOX_APPLE_ACCOUNT"),
            myacinfo: secret("ASC_MYACINFO"),
            itctx: secret("ASC_ITCTX"),
            apple_id: value("XTOOLBOX_APPLE_ID"),
            apple_app_password: secret("XTOOLBOX_APPLE_APP_PASSWORD"),
        }
    }
}

struct UploadIo<'a> {
    input: &'a mut dyn Read,
    env: &'a AuthEnvSnapshot,
    iris_keyring: &'a dyn KeyringBackend,
    asp_keyring: &'a dyn AspKeyringBackend,
    itms_config: ItmsConfig,
    interactive_tty: bool,
    is_stderr_tty: bool,
    stdout: &'a mut dyn Write,
    stderr: &'a mut dyn Write,
}

pub(crate) fn cmd_upload(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let iris_keyring = OsKeyring::from_process();
    let asp_keyring = OsAspKeyring::from_process();
    let env = AuthEnvSnapshot::from_process();
    let interactive_tty = io::stdin().is_terminal() && io::stderr().is_terminal();
    let is_stderr_tty = io::stderr().is_terminal();
    let mut stdin = io::stdin().lock();
    let mut ctx = UploadIo {
        input: &mut stdin,
        env: &env,
        iris_keyring: &iris_keyring,
        asp_keyring: &asp_keyring,
        itms_config: ItmsConfig::default(),
        interactive_tty,
        is_stderr_tty,
        stdout,
        stderr,
    };
    run_upload_command(args, &mut ctx)
}

fn run_upload_command(args: &[String], ctx: &mut UploadIo<'_>) -> ExitCode {
    match args.split_first() {
        Some((first, tail)) if first == "login" => return run_login_command(tail, ctx),
        Some((first, tail)) if first == "logout" => return run_logout_command(tail, ctx),
        _ => {}
    }
    let json = args.iter().any(|arg| arg == "--json");
    if args.is_empty()
        || args
            .iter()
            .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        emit_help_or_version(ctx.stdout, json, "help", HELP);
        return ExitCode::SUCCESS;
    }
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-V" | "--version"))
    {
        let text = format!("xtoolbox {TOOLBOX_VERSION}");
        if json {
            write_line(
                ctx.stdout,
                format_args!("{}", serde_json::json!({"version": TOOLBOX_VERSION})),
            );
        } else {
            write_line(ctx.stdout, format_args!("{text}"));
        }
        return ExitCode::SUCCESS;
    }

    let result = parse_args(args)
        .and_then(|opts| execute_upload(&opts, json, ctx))
        .and_then(|report| emit_report(&report, json, ctx.stdout, ctx.stderr));
    match result {
        Ok(exit) => exit,
        Err(message) => {
            emit_cli_event(ctx.stderr, json, "error", format_args!("{message}"));
            if json {
                write_line(
                    ctx.stdout,
                    format_args!("{}", serde_json::json!({"error": message})),
                );
            }
            ExitCode::FAILURE
        }
    }
}

fn emit_help_or_version(stdout: &mut dyn Write, json: bool, key: &str, text: &str) {
    if json {
        write_line(stdout, format_args!("{}", serde_json::json!({ key: text })));
    } else {
        write_line(stdout, format_args!("{text}"));
    }
}

#[derive(Debug)]
struct CliOptions {
    ipa_path: Option<PathBuf>,
    asset_description: Option<PathBuf>,
    mode: Option<ApiMode>,
    key_kind: Option<AscKeyKind>,
    key_id: Option<String>,
    issuer_id: Option<String>,
    private_key_path: Option<PathBuf>,
    account: Option<String>,
    apple_id: Option<String>,
    provider: Option<String>,
    password_stdin: bool,
    store_password: bool,
    myacinfo_file: Option<PathBuf>,
    app_id: Option<String>,
    base_url: Option<String>,
    checksum_algo: Option<ChecksumAlgorithm>,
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
            asset_description: None,
            mode: None,
            key_kind: None,
            key_id: None,
            issuer_id: None,
            private_key_path: None,
            account: None,
            apple_id: None,
            provider: None,
            password_stdin: false,
            store_password: false,
            myacinfo_file: None,
            app_id: None,
            base_url: None,
            checksum_algo: None,
            concurrency: DEFAULT_CONCURRENCY,
            wait: false,
            poll_max: DEFAULT_POLL_MAX,
            poll_interval_secs: DEFAULT_POLL_INTERVAL_SECS,
            execution: ExecutionMode::Live,
            signature_policy: SignaturePolicy::RequireSigned,
        }
    }
}

fn check_forbidden_password_flag(arg: &str) -> Result<(), String> {
    let forbidden = matches!(arg, "-p" | "--password" | "--app-password")
        || arg.starts_with("--password=")
        || arg.starts_with("--app-password=")
        || arg.starts_with("-p=");
    if forbidden {
        return Err(
            "passing passwords on the command line is disabled (exposed in process lists); \
             use 'xtoolbox upload login' (OS keyring), --password-stdin, \
             XTOOLBOX_APPLE_APP_PASSWORD, or an interactive prompt"
                .into(),
        );
    }
    Ok(())
}

fn parse_args(args: &[String]) -> Result<CliOptions, String> {
    let mut opts = CliOptions::default();
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        check_forbidden_password_flag(arg)?;
        if handle_simple_flag(arg, &mut opts) {
            continue;
        }
        apply_arg_or_positional(arg, &mut iter, &mut opts)?;
    }
    Ok(opts)
}

fn next_flag_value<'a>(
    flag: &str,
    iter: &mut impl Iterator<Item = &'a str>,
) -> Result<&'a str, String> {
    iter.next()
        .filter(|v| !v.starts_with('-') && !v.trim().is_empty())
        .ok_or_else(|| format!("{flag} requires a non-empty value"))
}

fn handle_simple_flag(arg: &str, opts: &mut CliOptions) -> bool {
    match arg {
        "--json" => {}
        "--wait" => opts.wait = true,
        "--dry-run" => opts.execution = ExecutionMode::DryRun,
        "--allow-unsigned" => opts.signature_policy = SignaturePolicy::AllowUnsigned,
        "--individual" => opts.key_kind = Some(AscKeyKind::Individual),
        "--password-stdin" => opts.password_stdin = true,
        "--store-password" => opts.store_password = true,
        _ => return false,
    }
    true
}

fn apply_arg_or_positional<'a>(
    arg: &str,
    iter: &mut impl Iterator<Item = &'a str>,
    opts: &mut CliOptions,
) -> Result<(), String> {
    match arg {
        "--mode" => {
            let v = next_flag_value(arg, iter)?;
            opts.mode = Some(ApiMode::parse(v).ok_or("expected --mode v1|iris|asp")?);
        }
        "--apple-id" => opts.apple_id = Some(next_flag_value(arg, iter)?.to_owned()),
        "--provider" => opts.provider = Some(next_flag_value(arg, iter)?.to_owned()),
        "--asset-description" => opts.asset_description = Some(next_flag_value(arg, iter)?.into()),
        "--key-type" => opts.key_kind = parse_key_type(next_flag_value(arg, iter)?)?,
        "--key-id" => opts.key_id = Some(next_flag_value(arg, iter)?.to_owned()),
        "--issuer-id" => opts.issuer_id = Some(next_flag_value(arg, iter)?.to_owned()),
        "--private-key" => opts.private_key_path = Some(next_flag_value(arg, iter)?.into()),
        "--account" => opts.account = Some(next_flag_value(arg, iter)?.to_owned()),
        "--myacinfo-file" => opts.myacinfo_file = Some(next_flag_value(arg, iter)?.into()),
        "--app-id" => opts.app_id = Some(next_flag_value(arg, iter)?.to_owned()),
        "--base-url" => opts.base_url = Some(next_flag_value(arg, iter)?.to_owned()),
        "--checksum-algo" => {
            let v = next_flag_value(arg, iter)?;
            opts.checksum_algo =
                Some(ChecksumAlgorithm::parse(v).ok_or("expected --checksum-algo sha256|md5")?);
        }
        "--concurrency" => {
            opts.concurrency = bounded(next_flag_value(arg, iter)?, arg, 1, MAX_CONCURRENCY)?;
        }
        "--poll-max" => {
            opts.poll_max = bounded(next_flag_value(arg, iter)?, arg, 1, MAX_POLL_ITERATIONS)?;
        }
        "--poll-interval-secs" => {
            opts.poll_interval_secs =
                bounded(next_flag_value(arg, iter)?, arg, 0, MAX_POLL_INTERVAL_SECS)?;
        }
        "--ipa" => set_unique_ipa_path(opts, next_flag_value(arg, iter)?)?,
        _ if arg.starts_with("--concurrency=") => {
            let val = arg.strip_prefix("--concurrency=").unwrap_or("");
            opts.concurrency = bounded(val, "--concurrency", 1, MAX_CONCURRENCY)?;
        }
        _ if arg.starts_with('-') || arg.trim().is_empty() => {
            return Err("unknown argument (run xtoolbox upload --help)".into());
        }
        _ => set_unique_ipa_path(opts, arg)?,
    }
    Ok(())
}

fn parse_key_type(raw: &str) -> Result<Option<AscKeyKind>, String> {
    match raw {
        "auto" => Ok(None),
        "team" => Ok(Some(AscKeyKind::Team)),
        "individual" => Ok(Some(AscKeyKind::Individual)),
        _ => Err("expected --key-type auto|team|individual".into()),
    }
}

fn set_unique_ipa_path(opts: &mut CliOptions, path: &str) -> Result<(), String> {
    if opts.ipa_path.replace(path.into()).is_some() {
        return Err("provide one IPA path, either positional or with --ipa".into());
    }
    Ok(())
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

fn resolve_mode(opts: &CliOptions, env: &AuthEnvSnapshot) -> ApiMode {
    if let Some(explicit) = opts.mode {
        return explicit;
    }
    let key_id = opts.key_id.as_deref().or(env.key_id.as_deref());
    let key_path = opts
        .private_key_path
        .as_deref()
        .or(env.private_key_path.as_deref());
    if key_id.is_some() || key_path.is_some() || opts.key_kind.is_some() {
        return ApiMode::V1;
    }
    if opts.myacinfo_file.is_some() || env.myacinfo.is_some() {
        return ApiMode::Iris;
    }
    let has_asp_input = opts.apple_id.is_some()
        || env.apple_id.is_some()
        || opts.password_stdin
        || env.apple_app_password.is_some()
        || opts.store_password
        || opts.provider.is_some();
    if has_asp_input {
        return ApiMode::Asp;
    }
    if opts.account.is_some() || env.apple_account.is_some() {
        return ApiMode::Iris;
    }
    ApiMode::V1
}

fn resolve_auth(opts: &CliOptions, json: bool, ctx: &mut UploadIo<'_>) -> Result<AuthMode, String> {
    let mode = resolve_mode(opts, ctx.env);
    match mode {
        ApiMode::Asp => resolve_asp_auth(opts, json, ctx),
        ApiMode::Iris => resolve_iris_auth_checked(opts, ctx),
        ApiMode::V1 => resolve_v1_auth(opts, ctx.env),
    }
}

fn resolve_v1_auth(opts: &CliOptions, env: &AuthEnvSnapshot) -> Result<AuthMode, String> {
    if opts.provider.is_some() {
        return Err("--provider is only supported with --mode asp or --mode iris".into());
    }
    let key_id = opts.key_id.as_deref().or(env.key_id.as_deref());
    let path = opts
        .private_key_path
        .as_deref()
        .or(env.private_key_path.as_deref());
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
    let (Some(id), Some(file)) = (key_id, path) else {
        return Err(
            "v1 requires --key-id (ASC_KEY_ID) and --private-key (ASC_PRIVATE_KEY_PATH). \
            Use an App-Specific Password with --apple-id, a Team API Key with --issuer-id, \
            an Individual API Key without --issuer-id, or --mode iris with --account \
            (saved keyring session) or a session cookie"
                .into(),
        );
    };
    let key = AscKey::from_pem_file(id, issuer, file).map_err(|err| err.to_string())?;
    AscJwtGenerator::new(&key)
        .map(AuthMode::PublicV1)
        .map_err(|err| err.to_string())
}

fn resolve_iris_auth_checked(opts: &CliOptions, ctx: &UploadIo<'_>) -> Result<AuthMode, String> {
    if let Some(provider) = opts.provider.as_deref()
        && !is_uuid_like(provider)
    {
        return Err(format!(
            "--mode iris requires a provider UUID for --provider (got '{provider}'); \
             use --mode asp --apple-id <EMAIL> --provider {provider} to resolve shortnames automatically"
        ));
    }
    let account = opts.account.as_deref().or(ctx.env.apple_account.as_deref());
    resolve_iris_auth(opts, ctx.env, account, ctx.iris_keyring)
}

fn resolve_iris_auth(
    opts: &CliOptions,
    env: &AuthEnvSnapshot,
    account: Option<&str>,
    keyring: &dyn KeyringBackend,
) -> Result<AuthMode, String> {
    let context = env.itctx.as_ref();
    let session = if let Some(file) = &opts.myacinfo_file {
        IrisSession::from_file(file, context)
    } else if let Some(cookie) = &env.myacinfo {
        IrisSession::new(cookie, context)
    } else if let Some(account) = account {
        IrisSession::from_keyring(keyring, account, context)
    } else {
        return Err(
            "iris requires --myacinfo-file, ASC_MYACINFO, or --account (XTOOLBOX_APPLE_ACCOUNT) \
             with a saved session from 'xtoolbox apple login'"
                .into(),
        );
    };
    session.map(AuthMode::Iris).map_err(|err| err.to_string())
}

fn resolve_asp_auth(
    opts: &CliOptions,
    json: bool,
    ctx: &mut UploadIo<'_>,
) -> Result<AuthMode, String> {
    let apple_id = opts
        .apple_id
        .as_deref()
        .or(ctx.env.apple_id.as_deref())
        .or(opts.account.as_deref())
        .or(ctx.env.apple_account.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| String::from("asp mode requires --apple-id <EMAIL> or XTOOLBOX_APPLE_ID"))?
        .to_owned();

    if opts.execution == ExecutionMode::DryRun {
        let source = resolve_asp_dry_run_source(&apple_id, opts, ctx)?;
        return Ok(AuthMode::AspDryRun(AspDryRunConfig {
            apple_id,
            provider_hint: opts.provider.clone(),
            credential_source: source,
        }));
    }

    let (password, source) = acquire_asp_password(&apple_id, opts.password_stdin, ctx)?;
    if source == AspCredentialSource::Keyring {
        emit_cli_event(
            ctx.stderr,
            json,
            "reuse_asp_keyring",
            format_args!("reusing saved OS keyring App-Specific Password for {apple_id}"),
        );
    }
    emit_cli_event(
        ctx.stderr,
        json,
        "itms_auth",
        format_args!("Authenticating App-Specific Password session for {apple_id}..."),
    );
    let client = ItmsClient::new(&ctx.itms_config).map_err(|err| err.to_string())?;
    let (session, token) = client
        .authenticate_provider_session(&apple_id, &password, opts.provider.as_deref())
        .map_err(|err| err.to_string())?;
    if opts.store_password {
        ctx.asp_keyring
            .store_password(&apple_id, &password)
            .map_err(|err| err.to_string())?;
        emit_cli_event(
            ctx.stderr,
            json,
            "store_asp_keyring",
            format_args!("saved App-Specific Password in OS keyring for {apple_id}"),
        );
    }
    drop(password);
    emit_cli_event(
        ctx.stderr,
        json,
        "itms_provider",
        format_args!(
            "Authenticated provider '{}' ({})",
            token.provider.shortname, token.provider.public_id
        ),
    );
    AspSession::from_token(&apple_id, &token, session.session_expiration, source)
        .map(AuthMode::Asp)
        .map_err(|err| err.to_string())
}

fn resolve_asp_dry_run_source(
    apple_id: &str,
    opts: &CliOptions,
    ctx: &mut UploadIo<'_>,
) -> Result<AspCredentialSource, String> {
    if opts.password_stdin {
        let _ = read_stdin_password(ctx.input)?;
        return Ok(AspCredentialSource::Stdin);
    }
    if ctx.env.apple_app_password.is_some() {
        return Ok(AspCredentialSource::Env);
    }
    if let Ok(Some(_)) = ctx.asp_keyring.load_password(apple_id) {
        return Ok(AspCredentialSource::Keyring);
    }
    Ok(AspCredentialSource::DryRun)
}

fn acquire_asp_password(
    apple_id: &str,
    password_stdin: bool,
    ctx: &mut UploadIo<'_>,
) -> Result<(SecretString, AspCredentialSource), String> {
    if password_stdin {
        let secret = read_stdin_password(ctx.input)?;
        return Ok((secret, AspCredentialSource::Stdin));
    }
    if let Some(secret) = &ctx.env.apple_app_password {
        return Ok((secret.clone(), AspCredentialSource::Env));
    }
    match ctx.asp_keyring.load_password(apple_id) {
        Ok(Some(secret)) => return Ok((secret, AspCredentialSource::Keyring)),
        Err(err) if !ctx.interactive_tty => return Err(err.to_string()),
        Ok(None) | Err(_) => {}
    }
    if ctx.interactive_tty {
        let msg = format!("Apple App-Specific Password for {apple_id}: ");
        let secret = read_hidden_tty_secret(ctx.stderr, &msg)?;
        return Ok((secret, AspCredentialSource::Prompt));
    }
    Err(format!(
        "missing App-Specific Password for '{apple_id}'; run 'xtoolbox upload login --apple-id {apple_id}', \
         pass --password-stdin, or set XTOOLBOX_APPLE_APP_PASSWORD"
    ))
}

struct DynRead<'a>(&'a mut dyn Read);

impl Read for DynRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

fn read_stdin_password(input: &mut dyn Read) -> Result<SecretString, String> {
    let mut wrapped = DynRead(input);
    let secret = read_secret_line(&mut wrapped).map_err(|err| err.to_string())?;
    let trimmed = secret.expose().trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err("empty App-Specific Password on stdin".into());
    }
    Ok(SecretString::new(trimmed))
}

fn execute_upload(
    opts: &CliOptions,
    json: bool,
    ctx: &mut UploadIo<'_>,
) -> Result<UploadReport, String> {
    let started = Instant::now();
    let path = opts
        .ipa_path
        .as_deref()
        .ok_or("missing IPA path (use <PATH> or --ipa <PATH>)")?;
    let ipa = inspect_ipa(path, opts.signature_policy).map_err(|err| err.to_string())?;
    emit_cli_event(
        ctx.stderr,
        json,
        "ipa_preflight",
        format_args!(
            "IPA preflight passed for {} ({} bytes)",
            ipa.bundle_id, ipa.file_size
        ),
    );
    let asset_description =
        load_asset_description(opts.asset_description.as_deref(), json, ctx.stderr)?;
    let mut auth = resolve_auth(opts, json, ctx)?;
    emit_iris_reuse_notice(&auth, json, ctx.stderr);
    let report = invoke_asc_client(opts, &ipa, path, &mut auth, asset_description, json, ctx)?;
    if opts.execution == ExecutionMode::Live {
        let elapsed = started.elapsed();
        emit_cli_event(
            ctx.stderr,
            json,
            "upload_finished",
            format_args!(
                "Upload finished in {} ({})",
                format_elapsed_human(elapsed),
                format_mib_per_sec(report.bytes_uploaded, elapsed)
            ),
        );
    }
    Ok(report)
}

fn emit_iris_reuse_notice(auth: &AuthMode, json: bool, stderr: &mut dyn Write) {
    if let AuthMode::Iris(session) = auth
        && let Some(account) = session.account_name()
    {
        emit_cli_event(
            stderr,
            json,
            "reuse_iris_session",
            format_args!("reusing saved OS keyring iris session for {account}"),
        );
    }
}

fn invoke_asc_client(
    opts: &CliOptions,
    ipa: &xtoolbox_core::upload::ipa::IpaMetadata,
    path: &std::path::Path,
    auth: &mut AuthMode,
    asset_description: Option<AssetDescriptionUpload>,
    json: bool,
    ctx: &mut UploadIo<'_>,
) -> Result<UploadReport, String> {
    let iris_provider = opts
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|_| auth.api_mode() == ApiMode::Iris);
    let base_url = effective_base_url(opts.base_url.as_deref(), auth, iris_provider);
    let client = AscClient::new(AscClientConfig {
        base_url,
        concurrency: opts.concurrency,
        ..AscClientConfig::default()
    })
    .map_err(|err| err.to_string())?;
    let checksum_algo = opts.checksum_algo.unwrap_or_else(|| match auth.api_mode() {
        ApiMode::Asp => ChecksumAlgorithm::Md5,
        ApiMode::V1 | ApiMode::Iris => ChecksumAlgorithm::Sha256,
    });
    let poll = if opts.wait {
        PollMode::Enabled {
            max_attempts: opts.poll_max,
            interval_secs: opts.poll_interval_secs,
        }
    } else {
        PollMode::Disabled
    };
    let options = UploadOptions {
        app_id_override: opts.app_id.clone(),
        checksum_algo,
        poll,
        execution: opts.execution,
        asset_description,
        emit_json_events: json,
        is_stderr_tty: ctx.is_stderr_tty,
    };
    client
        .upload_ipa(path, ipa, auth, &options, ctx.stderr)
        .map_err(|err| err.to_string())
}

fn load_asset_description(
    path: Option<&std::path::Path>,
    json: bool,
    stderr: &mut dyn Write,
) -> Result<Option<AssetDescriptionUpload>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    let metadata = inspect_asset_description(path).map_err(|err| err.to_string())?;
    emit_cli_event(
        stderr,
        json,
        "asset_description_preflight",
        format_args!(
            "Loaded asset description {} ({} bytes)",
            metadata.file_name, metadata.file_size
        ),
    );
    Ok(Some(AssetDescriptionUpload {
        path: path.to_path_buf(),
        metadata,
    }))
}

fn effective_base_url(
    cli_base_url: Option<&str>,
    auth: &AuthMode,
    iris_provider_uuid: Option<&str>,
) -> String {
    match auth {
        AuthMode::Asp(session) => match cli_base_url {
            Some(base) => rewrite_provider_base_url(base, session.provider_id()),
            None => session.provider_base_url(),
        },
        AuthMode::AspDryRun(cfg) => match cli_base_url {
            Some(base) => base.to_owned(),
            None => match cfg.provider_hint.as_deref().filter(|p| is_uuid_like(p)) {
                Some(uuid) => provider_iris_base_url(uuid.trim()),
                None => provider_iris_base_url("<provider-uuid>"),
            },
        },
        AuthMode::Iris(_) => match (cli_base_url, iris_provider_uuid) {
            (Some(base), Some(uuid)) => rewrite_provider_base_url(base, uuid),
            (Some(base), None) => base.to_owned(),
            (None, Some(uuid)) => provider_iris_base_url(uuid),
            (None, None) => ApiMode::Iris.default_base_url().to_owned(),
        },
        AuthMode::PublicV1(_) => cli_base_url
            .unwrap_or_else(|| ApiMode::V1.default_base_url())
            .to_owned(),
    }
}

fn rewrite_provider_base_url(base: &str, provider_id: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.contains("/iris/provider/") {
        return trimmed.to_owned();
    }
    if let Some(prefix) = trimmed.strip_suffix("/iris/v1") {
        return format!("{prefix}/iris/provider/{provider_id}/v1");
    }
    if is_origin_only_url(trimmed) {
        return format!("{trimmed}/iris/provider/{provider_id}/v1");
    }
    trimmed.to_owned()
}

fn is_origin_only_url(url: &str) -> bool {
    url.split_once("://")
        .is_some_and(|(_, rest)| !rest.contains('/'))
}

fn run_login_command(args: &[String], ctx: &mut UploadIo<'_>) -> ExitCode {
    let json = args.iter().any(|arg| arg == "--json");
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        emit_help_or_version(ctx.stdout, json, "help", LOGIN_HELP);
        return ExitCode::SUCCESS;
    }
    match execute_login(args, json, ctx) {
        Ok(value) => {
            if json {
                write_line(ctx.stdout, format_args!("{value}"));
            } else {
                let acct = value
                    .get("account")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let verified = value
                    .get("verified")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                write_line(
                    ctx.stdout,
                    format_args!(
                        "Saved App-Specific Password in OS keyring for '{acct}' (verified={verified})."
                    ),
                );
            }
            ExitCode::SUCCESS
        }
        Err(msg) => {
            emit_cli_event(ctx.stderr, json, "error", format_args!("{msg}"));
            if json {
                write_line(
                    ctx.stdout,
                    format_args!("{}", serde_json::json!({"error": msg})),
                );
            }
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug)]
struct LoginOptions {
    apple_id: Option<String>,
    provider: Option<String>,
    password_stdin: bool,
    no_verify: bool,
}

fn parse_login_args(args: &[String]) -> Result<LoginOptions, String> {
    let mut opts = LoginOptions {
        apple_id: None,
        provider: None,
        password_stdin: false,
        no_verify: false,
    };
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        check_forbidden_password_flag(arg)?;
        match arg {
            "--json" => {}
            "--password-stdin" => opts.password_stdin = true,
            "--no-verify" => opts.no_verify = true,
            "--apple-id" | "--account" => {
                let val = iter
                    .next()
                    .filter(|v| !v.starts_with('-') && !v.trim().is_empty())
                    .ok_or_else(|| format!("{arg} requires a non-empty value"))?;
                opts.apple_id = Some(val.to_owned());
            }
            "--provider" => {
                let val = iter
                    .next()
                    .filter(|v| !v.starts_with('-') && !v.trim().is_empty())
                    .ok_or("--provider requires a non-empty value")?;
                opts.provider = Some(val.to_owned());
            }
            _ => {
                return Err(format!(
                    "unknown login argument '{arg}' (run xtoolbox upload login --help)"
                ));
            }
        }
    }
    Ok(opts)
}

fn execute_login(
    args: &[String],
    json: bool,
    ctx: &mut UploadIo<'_>,
) -> Result<serde_json::Value, String> {
    let opts = parse_login_args(args)?;
    let apple_id = opts
        .apple_id
        .as_deref()
        .or(ctx.env.apple_id.as_deref())
        .or(ctx.env.apple_account.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .ok_or("login requires --apple-id <EMAIL> (or XTOOLBOX_APPLE_ID)")?;
    validate_apple_id_syntax(&apple_id)?;

    let password = if opts.password_stdin {
        read_stdin_password(ctx.input)?
    } else if let Some(secret) = &ctx.env.apple_app_password {
        secret.clone()
    } else if ctx.interactive_tty {
        let msg = format!("Apple App-Specific Password for {apple_id}: ");
        read_hidden_tty_secret(ctx.stderr, &msg)?
    } else {
        return Err(
            "non-interactive upload login requires --password-stdin or XTOOLBOX_APPLE_APP_PASSWORD"
                .into(),
        );
    };

    let (verified, provider_name, provider_id, providers) =
        verify_login_session(&apple_id, &password, &opts, json, ctx)?;
    ctx.asp_keyring
        .store_password(&apple_id, &password)
        .map_err(|err| err.to_string())?;
    drop(password);

    Ok(serde_json::json!({
        "stored": true,
        "verified": verified,
        "account": apple_id,
        "provider_name": provider_name,
        "provider_id": provider_id,
        "providers": providers,
    }))
}

type VerifiedLoginInfo = (bool, Option<String>, Option<String>, Vec<String>);

fn verify_login_session(
    apple_id: &str,
    password: &SecretString,
    opts: &LoginOptions,
    json: bool,
    ctx: &mut UploadIo<'_>,
) -> Result<VerifiedLoginInfo, String> {
    if opts.no_verify {
        return Ok((false, None, None, Vec::new()));
    }
    emit_cli_event(
        ctx.stderr,
        json,
        "itms_verify",
        format_args!("Verifying App-Specific Password with Apple iTunes Producer service..."),
    );
    let client = ItmsClient::new(&ctx.itms_config).map_err(|err| err.to_string())?;
    let session = client
        .authenticate_for_session(apple_id, password, opts.provider.as_deref())
        .map_err(|err| err.to_string())?;
    let providers: Vec<String> = session.provider_public_ids.keys().cloned().collect();
    if opts.provider.is_some() || providers.len() <= 1 {
        let selected = select_provider(&session.provider_public_ids, opts.provider.as_deref())
            .map_err(|err| err.to_string())?;
        let token = client
            .generate_apple_connect_token(apple_id, &selected, &session)
            .map_err(|err| err.to_string())?;
        return Ok((
            true,
            Some(token.provider.shortname),
            Some(token.provider.public_id),
            providers,
        ));
    }
    emit_cli_event(
        ctx.stderr,
        json,
        "multi_provider_hint",
        format_args!(
            "Account belongs to {} providers ({}); pass --provider <name> during upload",
            providers.len(),
            providers.join(", ")
        ),
    );
    Ok((true, None, None, providers))
}

fn run_logout_command(args: &[String], ctx: &mut UploadIo<'_>) -> ExitCode {
    let json = args.iter().any(|arg| arg == "--json");
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        emit_help_or_version(ctx.stdout, json, "help", LOGOUT_HELP);
        return ExitCode::SUCCESS;
    }
    match execute_logout(args, ctx) {
        Ok(apple_id) => {
            if json {
                write_line(
                    ctx.stdout,
                    format_args!(
                        "{}",
                        serde_json::json!({"cleared": true, "account": apple_id})
                    ),
                );
            } else {
                write_line(
                    ctx.stdout,
                    format_args!("Cleared saved App-Specific Password for '{apple_id}'."),
                );
            }
            ExitCode::SUCCESS
        }
        Err(msg) => {
            emit_cli_event(ctx.stderr, json, "error", format_args!("{msg}"));
            if json {
                write_line(
                    ctx.stdout,
                    format_args!("{}", serde_json::json!({"error": msg})),
                );
            }
            ExitCode::FAILURE
        }
    }
}

fn execute_logout(args: &[String], ctx: &UploadIo<'_>) -> Result<String, String> {
    let mut apple_id: Option<String> = None;
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        check_forbidden_password_flag(arg)?;
        match arg {
            "--json" => {}
            "--apple-id" | "--account" => {
                let val = iter
                    .next()
                    .filter(|v| !v.starts_with('-') && !v.trim().is_empty())
                    .ok_or_else(|| format!("{arg} requires a non-empty value"))?;
                apple_id = Some(val.to_owned());
            }
            _ => {
                return Err(format!(
                    "unknown logout argument '{arg}' (run xtoolbox upload logout --help)"
                ));
            }
        }
    }
    let resolved = apple_id
        .as_deref()
        .or(ctx.env.apple_id.as_deref())
        .or(ctx.env.apple_account.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .ok_or("logout requires --apple-id <EMAIL> (or XTOOLBOX_APPLE_ID)")?;
    validate_apple_id_syntax(&resolved)?;
    ctx.asp_keyring
        .clear_password(&resolved)
        .map_err(|err| err.to_string())?;
    Ok(resolved)
}

fn validate_apple_id_syntax(account: &str) -> Result<(), String> {
    if account.is_empty()
        || account.len() > 256
        || account
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '"' | '\\'))
    {
        return Err("invalid Apple Account email".into());
    }
    Ok(())
}

#[cfg(unix)]
fn read_hidden_tty_secret(
    stderr: &mut dyn Write,
    prompt_msg: &str,
) -> Result<SecretString, String> {
    let mut tty = std::fs::File::open(LOGIN_TERMINAL_PATH).map_err(|_| {
        "could not open /dev/tty; use --password-stdin or XTOOLBOX_APPLE_APP_PASSWORD".to_owned()
    })?;
    let guard = TerminalEchoGuard::disable()?;
    write!(stderr, "{prompt_msg}")
        .and_then(|()| stderr.flush())
        .map_err(|_| "could not write password prompt".to_owned())?;
    let secret = read_secret_line(&mut tty);
    drop(guard);
    write_line(stderr, format_args!(""));
    let secret = secret.map_err(|err| err.to_string())?;
    if secret.expose().trim().is_empty() {
        return Err("empty App-Specific Password entered".into());
    }
    Ok(secret)
}

#[cfg(not(unix))]
fn read_hidden_tty_secret(
    _stderr: &mut dyn Write,
    _prompt_msg: &str,
) -> Result<SecretString, String> {
    Err("hidden TTY password prompt is only supported on Unix; use --password-stdin or XTOOLBOX_APPLE_APP_PASSWORD".into())
}

#[cfg(unix)]
struct TerminalEchoGuard(String);

#[cfg(unix)]
impl TerminalEchoGuard {
    fn disable() -> Result<Self, String> {
        const ERROR: &str =
            "could not disable terminal echo; use --password-stdin or XTOOLBOX_APPLE_APP_PASSWORD";
        let saved = stty(&["-g"]).ok_or(ERROR)?;
        let mode = saved.stdout.trim().to_owned();
        if mode.is_empty() {
            return Err(ERROR.into());
        }
        let guard = Self(mode);
        if stty(&["-echo"]).is_none() {
            return Err(ERROR.into());
        }
        Ok(guard)
    }
}

#[cfg(unix)]
impl Drop for TerminalEchoGuard {
    fn drop(&mut self) {
        if stty(&[&self.0]).is_none() {}
    }
}

#[cfg(unix)]
fn stty(args: &[&str]) -> Option<BoundedProcessOutput> {
    const STTY_TIMEOUT_SECS: u64 = 2;
    let device_flag = if cfg!(target_os = "linux") {
        "-F"
    } else {
        "-f"
    };
    let mut command = Command::new("stty");
    command.args([device_flag, LOGIN_TERMINAL_PATH]).args(args);
    run_command_bounded(&mut command, STTY_TIMEOUT_SECS)
        .ok()
        .filter(|output| output.success)
}

fn emit_cli_event(stderr: &mut dyn Write, json: bool, event: &str, args: std::fmt::Arguments<'_>) {
    if json {
        let obj = serde_json::json!({
            "event": event,
            "message": format!("xtoolbox upload: {args}"),
        });
        if let Err(_err) = writeln!(stderr, "{obj}") {}
    } else {
        write_line(stderr, format_args!("xtoolbox upload: {args}"));
    }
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
        emit_cli_event(
            stderr,
            json,
            "build_upload_failed",
            format_args!(
                "buildUpload '{}' ended in state '{}'",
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
    if let Some(desc_id) = &report.asset_description_file_id {
        write_line(stdout, format_args!("Asset description file: {desc_id}"));
    }
    if let (Some(name), Some(id)) = (&report.auth.provider_name, &report.auth.provider_id) {
        write_line(stdout, format_args!("Provider: {name} ({id})"));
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
    if !report.ipa.checksums.composite_md5.is_empty() {
        write_line(
            stdout,
            format_args!("Composite MD5: {}", report.ipa.checksums.composite_md5),
        );
    }
    if let Some(desc) = &report.asset_description {
        write_line(
            stdout,
            format_args!("Asset desc: {} ({} bytes)", desc.file_name, desc.file_size),
        );
    }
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

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::io::{BufRead, BufReader, Cursor};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tempfile::TempDir;
    use xtoolbox_core::CoreError;
    use xtoolbox_core::apple_auth::{AppleSessionCookies, KeyringAvailability};
    use xtoolbox_core::upload::auth::IrisSessionSource;

    use super::*;

    #[derive(Debug, Default)]
    struct CountingKeyring {
        available: bool,
        entries: HashMap<String, AppleSessionCookies>,
        load_calls: AtomicUsize,
    }

    impl KeyringBackend for CountingKeyring {
        fn availability(&self) -> KeyringAvailability {
            KeyringAvailability {
                available: self.available,
                backend: if self.available { "mock" } else { "none" },
                reason: String::from("mock iris keyring"),
            }
        }

        fn store_session(
            &self,
            _account: &str,
            _cookies: &AppleSessionCookies,
        ) -> Result<(), CoreError> {
            Ok(())
        }

        fn load_session(&self, account: &str) -> Result<Option<AppleSessionCookies>, CoreError> {
            self.load_calls.fetch_add(1, Ordering::Relaxed);
            if !self.available {
                return Err(CoreError::KeyringUnavailable {
                    reason: self.availability().reason,
                });
            }
            Ok(self.entries.get(account).cloned())
        }

        fn clear_session(&self, _account: &str) -> Result<(), CoreError> {
            Ok(())
        }
    }

    #[derive(Debug, Default)]
    struct MockAspKeyring {
        available: bool,
        passwords: Mutex<HashMap<String, String>>,
    }

    impl AspKeyringBackend for MockAspKeyring {
        fn availability(&self) -> KeyringAvailability {
            KeyringAvailability {
                available: self.available,
                backend: if self.available { "mock-asp" } else { "none" },
                reason: String::from("mock asp keyring"),
            }
        }

        fn store_password(&self, account: &str, password: &SecretString) -> Result<(), CoreError> {
            if !self.available {
                return Err(CoreError::KeyringUnavailable {
                    reason: String::from("mock keyring unavailable"),
                });
            }
            self.passwords
                .lock()
                .unwrap()
                .insert(account.to_owned(), password.expose().to_owned());
            Ok(())
        }

        fn load_password(&self, account: &str) -> Result<Option<SecretString>, CoreError> {
            if !self.available {
                return Err(CoreError::KeyringUnavailable {
                    reason: String::from("mock keyring unavailable"),
                });
            }
            Ok(self
                .passwords
                .lock()
                .unwrap()
                .get(account)
                .map(SecretString::new))
        }

        fn clear_password(&self, account: &str) -> Result<(), CoreError> {
            self.passwords.lock().unwrap().remove(account);
            Ok(())
        }
    }

    fn keyring_with_two_accounts() -> CountingKeyring {
        let mut keyring = CountingKeyring {
            available: true,
            ..CountingKeyring::default()
        };
        keyring.entries.insert(
            String::from("cli@example.test"),
            AppleSessionCookies {
                myacinfo: Some(SecretString::new("cli_keyring_myac")),
                itctx: Some(SecretString::new("cli_keyring_itctx")),
                adc_download_auth: None,
            },
        );
        keyring.entries.insert(
            String::from("env@example.test"),
            AppleSessionCookies {
                myacinfo: Some(SecretString::new("env_keyring_myac")),
                itctx: None,
                adc_download_auth: None,
            },
        );
        keyring
    }

    fn build_signed_test_ipa(dir: &TempDir) -> PathBuf {
        let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>dev.stackflip.Sample</string>
<key>CFBundleShortVersionString</key><string>1.2.3</string>
<key>CFBundleVersion</key><string>45</string>
<key>CFBundleExecutable</key><string>Sample</string>
<key>DTPlatformName</key><string>iphoneos</string>
<key>UIDeviceFamily</key><array><integer>1</integer></array>
</dict></plist>"#;
        let entries = [
            ("Info.plist", plist.as_bytes()),
            ("Sample", b"macho"),
            ("embedded.mobileprovision", b"prov"),
            ("_CodeSignature/CodeResources", b"<plist/>"),
        ];
        let count = u16::try_from(entries.len()).unwrap().to_le_bytes();
        let (mut zip, mut central) = (Vec::new(), Vec::new());
        for (entry, body) in entries {
            let name = format!("Payload/Sample.app/{entry}");
            let offset = u32::try_from(zip.len()).unwrap();
            let size = u32::try_from(body.len()).unwrap().to_le_bytes();
            let mut crc = flate2::Crc::new();
            crc.update(body);
            let mut hdr = vec![20, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            hdr.extend(crc.sum().to_le_bytes());
            hdr.extend(size);
            hdr.extend(size);
            hdr.extend(u16::try_from(name.len()).unwrap().to_le_bytes());
            hdr.extend([0; 2]);
            zip.extend(b"PK\x03\x04");
            zip.extend(&hdr);
            zip.extend(name.as_bytes());
            zip.extend(body);
            central.extend(b"PK\x01\x02\x14\0");
            central.extend(hdr);
            central.extend([0; 10]);
            central.extend(offset.to_le_bytes());
            central.extend(name.as_bytes());
        }
        let (cd_off, cd_len) = (
            u32::try_from(zip.len()).unwrap(),
            u32::try_from(central.len()).unwrap(),
        );
        zip.extend(central);
        zip.extend(b"PK\x05\x06\0\0\0\0");
        zip.extend(count);
        zip.extend(count);
        zip.extend(cd_len.to_le_bytes());
        zip.extend(cd_off.to_le_bytes());
        zip.extend([0; 2]);
        let path = dir.path().join("Sample.ipa");
        fs::write(&path, zip).unwrap();
        path
    }

    fn read_http_req(
        stream: &mut std::net::TcpStream,
    ) -> (String, HashMap<String, String>, Vec<u8>) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        reader.read_line(&mut req_line).unwrap();
        let mut headers = HashMap::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let low = k.trim().to_ascii_lowercase();
                if low == "content-length" {
                    content_len = v.trim().parse().unwrap_or(0);
                }
                headers.insert(low, v.trim().to_owned());
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body).unwrap();
        }
        (req_line.trim().to_owned(), headers, body)
    }

    fn write_http_resp(
        stream: &mut std::net::TcpStream,
        status: u16,
        headers: &[(&str, &str)],
        body: &[u8],
    ) {
        let mut head = format!(
            "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in headers {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.flush().unwrap();
    }

    fn gzip_json(val: &serde_json::Value) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&serde_json::to_vec(val).unwrap()).unwrap();
        enc.finish().unwrap()
    }

    fn spawn_asp_e2e_server(
        ipa_size: u64,
        desc_size: u64,
        requests_count: usize,
    ) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = Arc::clone(&seen);
        let handle = thread::spawn(move || {
            for _ in 0..requests_count {
                let (mut stream, _) = listener.accept().unwrap();
                let (req_line, hdrs, _body) = read_http_req(&mut stream);
                seen_bg.lock().unwrap().push(req_line.clone());
                let host = hdrs
                    .get("host")
                    .cloned()
                    .unwrap_or_else(|| addr.to_string());
                respond_asp_e2e(&mut stream, &req_line, &host, ipa_size, desc_size);
            }
        });
        (format!("http://{addr}"), seen, handle)
    }

    fn respond_asp_e2e(
        stream: &mut std::net::TcpStream,
        req_line: &str,
        host: &str,
        ipa_size: u64,
        desc_size: u64,
    ) {
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        match (method, target) {
            ("POST", "/MZITunesProducerService") => {
                let gz = gzip_json(&serde_json::json!({
                    "jsonrpc": "2.0", "id": "1",
                    "result": {
                        "SessionId": "sess-cli-secret",
                        "SharedSecret": "shared-cli-secret",
                        "ProviderPublicIds": {"MyTeam": "prov-cli-uuid"}
                    }
                }));
                write_http_resp(stream, 200, &[("Content-Type", "application/json")], &gz);
            }
            ("POST", "/MZITunesSoftwareService") => {
                let body = serde_json::to_vec(&serde_json::json!({
                    "jsonrpc": "2.0", "id": "2",
                    "result": {"DSToken": "ds-cli-secret", "DSTokenCookieName": "myacinfo"}
                }))
                .unwrap();
                write_http_resp(stream, 200, &[("Content-Type", "application/json")], &body);
            }
            ("GET", t) if t.starts_with("/iris/provider/prov-cli-uuid/v1/apps?") => {
                let body = serde_json::to_vec(&serde_json::json!({
                    "data": [{"type": "apps", "id": "app-1", "attributes": {"bundleId": "dev.stackflip.Sample"}}]
                })).unwrap();
                write_http_resp(stream, 200, &[("Content-Type", "application/json")], &body);
            }
            ("GET", t)
                if t.starts_with("/iris/provider/prov-cli-uuid/v1/apps/app-1/buildUploads?") =>
            {
                let body = serde_json::to_vec(&serde_json::json!({
                    "data": [{"type": "buildUploads", "id": "bu-1", "attributes": {"cfBundleVersion": "45", "cfBundleShortVersionString": "1.2.3", "platform": "IOS", "state": "AWAITING_UPLOAD"}}]
                })).unwrap();
                write_http_resp(stream, 200, &[("Content-Type", "application/json")], &body);
            }
            ("GET", "/iris/provider/prov-cli-uuid/v1/buildUploads/bu-1/buildUploadFiles") => {
                let gz = gzip_json(&serde_json::json!({
                    "data": [{
                        "type": "buildUploadFiles", "id": "buf-asset",
                        "attributes": {
                            "assetType": "ASSET", "fileSize": ipa_size, "uploaded": false,
                            "uploadOperations": [{"method": "PUT", "url": format!("http://{host}/put/ipa"), "offset": 0, "length": ipa_size, "requestHeaders": []}]
                        }
                    }]
                }));
                write_http_resp(stream, 200, &[("Content-Type", "application/json")], &gz);
            }
            ("POST", "/iris/provider/prov-cli-uuid/v1/buildUploadFiles") => {
                let body = serde_json::to_vec(&serde_json::json!({
                    "data": {"type": "buildUploadFiles", "id": "buf-desc", "attributes": {"uploadOperations": [{"method": "PUT", "url": format!("http://{host}/put/desc"), "offset": 0, "length": desc_size, "requestHeaders": []}]}}
                })).unwrap();
                write_http_resp(stream, 201, &[("Content-Type", "application/json")], &body);
            }
            ("PUT" | "PATCH", _) => {
                let body = serde_json::to_vec(&serde_json::json!({"data": {"id": "ok"}})).unwrap();
                write_http_resp(stream, 200, &[("Content-Type", "application/json")], &body);
            }
            (
                "GET",
                "/iris/provider/prov-cli-uuid/v1/buildUploads/bu-1?include=assetFile,assetDescriptionFile",
            ) => {
                let body = serde_json::to_vec(&serde_json::json!({
                    "data": {"id": "bu-1", "attributes": {"state": {"state": "COMPLETE", "infos": [], "warnings": [], "errors": []}}}
                })).unwrap();
                write_http_resp(stream, 200, &[("Content-Type", "application/json")], &body);
            }
            _ => write_http_resp(stream, 404, &[], b"{}"),
        }
    }

    #[test]
    fn explicit_file_and_env_cookies_win_without_touching_keyring() {
        let dir = TempDir::new().unwrap();
        let cookie_file = dir.path().join("myac.txt");
        fs::write(&cookie_file, "file_myac_secret").unwrap();
        let failing_keyring = CountingKeyring {
            available: false,
            ..CountingKeyring::default()
        };
        let file_opts = CliOptions {
            account: Some(String::from("cli@example.test")),
            myacinfo_file: Some(cookie_file),
            ..CliOptions::default()
        };
        let env_with_all = AuthEnvSnapshot {
            apple_account: Some(String::from("env@example.test")),
            myacinfo: Some(SecretString::new("env_myac_secret")),
            itctx: Some(SecretString::new("env_itctx_secret")),
            ..AuthEnvSnapshot::default()
        };
        let file_auth = resolve_iris_auth_checked(
            &file_opts,
            &UploadIo {
                input: &mut io::empty(),
                env: &env_with_all,
                iris_keyring: &failing_keyring,
                asp_keyring: &MockAspKeyring::default(),
                itms_config: ItmsConfig::default(),
                interactive_tty: false,
                is_stderr_tty: false,
                stdout: &mut Vec::new(),
                stderr: &mut Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(failing_keyring.load_calls.load(Ordering::Relaxed), 0);
        let AuthMode::Iris(file_session) = file_auth else {
            panic!("expected iris session");
        };
        assert_eq!(file_session.source(), IrisSessionSource::File);
        assert_eq!(
            file_session.cookie_header_value().expose(),
            "myacinfo=file_myac_secret; itctx=env_itctx_secret"
        );
    }

    #[test]
    fn cli_account_overrides_env_account_and_itctx_overrides_keyring() {
        let keyring = keyring_with_two_accounts();
        let opts = CliOptions {
            account: Some(String::from("cli@example.test")),
            ..CliOptions::default()
        };
        let env = AuthEnvSnapshot {
            apple_account: Some(String::from("env@example.test")),
            ..AuthEnvSnapshot::default()
        };
        let auth = resolve_iris_auth(
            &opts,
            &env,
            opts.account.as_deref().or(env.apple_account.as_deref()),
            &keyring,
        )
        .unwrap();
        assert_eq!(keyring.load_calls.load(Ordering::Relaxed), 1);
        let AuthMode::Iris(session) = auth else {
            panic!("expected iris session");
        };
        assert_eq!(session.source(), IrisSessionSource::Keyring);
        assert_eq!(session.account_name(), Some("cli@example.test"));
    }

    #[test]
    fn key_type_flag_and_partial_api_keys_do_not_fallback_to_keyring() {
        let keyring = keyring_with_two_accounts();
        let asp_kr = MockAspKeyring::default();
        let env = AuthEnvSnapshot {
            apple_account: Some(String::from("env@example.test")),
            ..AuthEnvSnapshot::default()
        };
        for opts in [
            CliOptions {
                key_kind: Some(AscKeyKind::Team),
                ..CliOptions::default()
            },
            CliOptions {
                key_kind: Some(AscKeyKind::Individual),
                ..CliOptions::default()
            },
            CliOptions {
                key_id: Some(String::from("TEST123456")),
                ..CliOptions::default()
            },
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let mut ctx = UploadIo {
                input: &mut io::empty(),
                env: &env,
                iris_keyring: &keyring,
                asp_keyring: &asp_kr,
                itms_config: ItmsConfig::default(),
                interactive_tty: false,
                is_stderr_tty: false,
                stdout: &mut out,
                stderr: &mut err,
            };
            assert!(resolve_auth(&opts, false, &mut ctx).is_err());
        }
        assert_eq!(keyring.load_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn explicit_iris_mode_without_cookie_or_account_mentions_keyring_option() {
        let keyring = keyring_with_two_accounts();
        let opts = CliOptions {
            mode: Some(ApiMode::Iris),
            ..CliOptions::default()
        };
        let env = AuthEnvSnapshot::default();
        let err = resolve_iris_auth(&opts, &env, None, &keyring).unwrap_err();
        assert!(err.contains("--account"));
        assert!(err.contains("xtoolbox apple login"));
        assert_eq!(keyring.load_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn forbidden_password_flags_are_rejected_everywhere() {
        for flag in [
            "-p",
            "--password",
            "--app-password",
            "--password=abc",
            "-p=abc",
        ] {
            let args = vec![String::from(flag), String::from("secret")];
            let err = parse_args(&args).unwrap_err();
            assert!(err.contains("process lists"), "{flag}: {err}");
            assert!(
                parse_login_args(&args)
                    .unwrap_err()
                    .contains("process lists")
            );
        }
    }

    fn run_test_upload_cmd(
        args: &[&str],
        input: &mut dyn Read,
        env: &AuthEnvSnapshot,
        asp_kr: &MockAspKeyring,
        itms_config: ItmsConfig,
    ) -> (ExitCode, Vec<u8>, Vec<u8>) {
        let vec_args: Vec<String> = args.iter().map(|s| String::from(*s)).collect();
        let iris_kr = CountingKeyring::default();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_upload_command(
            &vec_args,
            &mut UploadIo {
                input,
                env,
                iris_keyring: &iris_kr,
                asp_keyring: asp_kr,
                itms_config,
                interactive_tty: false,
                is_stderr_tty: false,
                stdout: &mut out,
                stderr: &mut err,
            },
        );
        (code, out, err)
    }

    fn assert_asp_e2e_report_and_logs(up_out: &[u8], up_err: &[u8]) {
        let report: serde_json::Value = serde_json::from_slice(up_out).unwrap();
        assert_eq!(report["mode"], "asp");
        assert_eq!(report["checksum_algo"], "MD5");
        assert_eq!(report["build_upload_id"], "bu-1");
        assert_eq!(report["build_upload_file_id"], "buf-asset");
        assert_eq!(report["asset_description_file_id"], "buf-desc");
        assert_eq!(report["auth"]["credential_source"], "keyring");
        let err_str = String::from_utf8_lossy(up_err);
        for line in err_str.lines().filter(|l| !l.is_empty()) {
            let _: serde_json::Value = serde_json::from_str(line).unwrap();
        }
        assert!(!err_str.contains("ds-cli-secret") && !err_str.contains("app-pw-secret-99"));
    }

    fn test_itms_cfg(srv: &str) -> ItmsConfig {
        ItmsConfig {
            producer_url: format!("{srv}/MZITunesProducerService"),
            software_url: format!("{srv}/MZITunesSoftwareService"),
            allow_loopback_http: true,
            ..ItmsConfig::default()
        }
    }

    fn verify_login_step(asp_kr: &MockAspKeyring, itms_cfg: ItmsConfig) {
        let env = AuthEnvSnapshot::default();
        let mut login_in = Cursor::new(b"app-pw-secret-99\n".to_vec());
        let args = [
            "login",
            "--apple-id",
            "dev@stackflip.dev",
            "--password-stdin",
            "--json",
        ];
        let (code, out, _) = run_test_upload_cmd(&args, &mut login_in, &env, asp_kr, itms_cfg);
        assert_eq!(code, ExitCode::SUCCESS);
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(json["provider_id"], "prov-cli-uuid");
        assert!(!String::from_utf8_lossy(&out).contains("app-pw-secret-99"));
    }

    #[test]
    fn login_logout_and_asp_upload_end_to_end_work_with_keyring_gzip_and_custom_plist() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_signed_test_ipa(&dir);
        let desc_path = dir.path().join("custom-notes.plist");
        fs::write(
            &desc_path,
            b"<plist version=\"1.0\"><dict><key>K</key><string>V</string></dict></plist>",
        )
        .unwrap();
        let (srv, seen, handle) = spawn_asp_e2e_server(
            fs::metadata(&ipa_path).unwrap().len(),
            fs::metadata(&desc_path).unwrap().len(),
            13,
        );
        let asp_kr = MockAspKeyring {
            available: true,
            ..MockAspKeyring::default()
        };
        let itms_cfg = test_itms_cfg(&srv);
        verify_login_step(&asp_kr, itms_cfg.clone());

        let env = AuthEnvSnapshot::default();
        let args = [
            ipa_path.to_str().unwrap(),
            "--apple-id",
            "dev@stackflip.dev",
            "--asset-description",
            desc_path.to_str().unwrap(),
            "--base-url",
            &srv,
            "--wait",
            "--poll-interval-secs",
            "0",
            "--json",
        ];
        let (up_code, up_out, up_err) =
            run_test_upload_cmd(&args, &mut io::empty(), &env, &asp_kr, itms_cfg);
        assert_eq!(
            up_code,
            ExitCode::SUCCESS,
            "stderr={}",
            String::from_utf8_lossy(&up_err)
        );
        handle.join().unwrap();
        assert_asp_e2e_report_and_logs(&up_out, &up_err);
        assert_eq!(seen.lock().unwrap().len(), 13);

        let (lo_code, _, _) = run_test_upload_cmd(
            &["logout", "--apple-id", "dev@stackflip.dev", "--json"],
            &mut io::empty(),
            &env,
            &asp_kr,
            ItmsConfig::default(),
        );
        assert_eq!(lo_code, ExitCode::SUCCESS);
        assert!(asp_kr.load_password("dev@stackflip.dev").unwrap().is_none());
    }

    #[test]
    fn mode_iris_accepts_uuid_provider_and_rejects_shortname() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_signed_test_ipa(&dir);
        let ipa = ipa_path.to_str().unwrap();
        let env = AuthEnvSnapshot {
            myacinfo: Some(SecretString::new("cookie_val")),
            ..AuthEnvSnapshot::default()
        };
        let asp_kr = MockAspKeyring::default();

        let (bad_code, bad_out, _) = run_test_upload_cmd(
            &[
                ipa,
                "--mode",
                "iris",
                "--provider",
                "MyShort",
                "--dry-run",
                "--json",
            ],
            &mut io::empty(),
            &env,
            &asp_kr,
            ItmsConfig::default(),
        );
        assert_eq!(bad_code, ExitCode::FAILURE);
        assert!(String::from_utf8_lossy(&bad_out).contains("--mode asp"));

        let uuid = "11111111-2222-3333-4444-555555555555";
        let (ok_code, ok_out, _) = run_test_upload_cmd(
            &[
                ipa,
                "--mode",
                "iris",
                "--provider",
                uuid,
                "--dry-run",
                "--json",
            ],
            &mut io::empty(),
            &env,
            &asp_kr,
            ItmsConfig::default(),
        );
        assert_eq!(ok_code, ExitCode::SUCCESS);
        let report: serde_json::Value = serde_json::from_slice(&ok_out).unwrap();
        assert_eq!(
            report["base_url"],
            format!("https://appstoreconnect.apple.com/iris/provider/{uuid}/v1")
        );
    }

    #[test]
    fn asp_dry_run_and_store_password_from_env_work_without_leaks() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_signed_test_ipa(&dir);
        let ipa = ipa_path.to_str().unwrap();
        let asp_kr = MockAspKeyring {
            available: true,
            ..MockAspKeyring::default()
        };

        let (dry_code, dry_out, _) = run_test_upload_cmd(
            &[
                ipa,
                "--apple-id",
                "dev@stackflip.dev",
                "--dry-run",
                "--json",
            ],
            &mut io::empty(),
            &AuthEnvSnapshot::default(),
            &asp_kr,
            ItmsConfig::default(),
        );
        assert_eq!(dry_code, ExitCode::SUCCESS);
        let dry_json: serde_json::Value = serde_json::from_slice(&dry_out).unwrap();
        assert_eq!(dry_json["mode"], "asp");
        assert_eq!(dry_json["auth"]["credential_source"], "dry_run");

        let (srv, _, handle) = spawn_asp_e2e_server(fs::metadata(&ipa_path).unwrap().len(), 0, 7);
        let itms_cfg = ItmsConfig {
            producer_url: format!("{srv}/MZITunesProducerService"),
            software_url: format!("{srv}/MZITunesSoftwareService"),
            allow_loopback_http: true,
            ..ItmsConfig::default()
        };
        let env = AuthEnvSnapshot {
            apple_id: Some(String::from("env-asp@stackflip.dev")),
            apple_app_password: Some(SecretString::new("env-pw-secret-42")),
            ..AuthEnvSnapshot::default()
        };
        let (live_code, live_out, _) = run_test_upload_cmd(
            &[ipa, "--store-password", "--base-url", &srv, "--json"],
            &mut io::empty(),
            &env,
            &asp_kr,
            itms_cfg,
        );
        assert_eq!(live_code, ExitCode::SUCCESS);
        handle.join().unwrap();
        assert!(!String::from_utf8_lossy(&live_out).contains("env-pw-secret-42"));
        assert_eq!(
            asp_kr
                .load_password("env-asp@stackflip.dev")
                .unwrap()
                .unwrap()
                .expose(),
            "env-pw-secret-42"
        );
    }

    #[test]
    fn multi_provider_upload_lists_shortnames_until_provider_flag_given() {
        let dir = TempDir::new().unwrap();
        let ipa_path = build_signed_test_ipa(&dir);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut stream);
            let body = serde_json::to_vec(&serde_json::json!({
                "jsonrpc": "2.0", "id": "1",
                "result": {
                    "SessionId": "s", "SharedSecret": "k",
                    "ProviderPublicIds": {"AlphaTeam": "uuid-a", "BetaTeam": "uuid-b"}
                }
            }))
            .unwrap();
            write_http_resp(
                &mut stream,
                200,
                &[("Content-Type", "application/json")],
                &body,
            );
        });
        let itms_cfg = ItmsConfig {
            producer_url: format!("http://{addr}/MZITunesProducerService"),
            software_url: format!("http://{addr}/MZITunesSoftwareService"),
            allow_loopback_http: true,
            ..ItmsConfig::default()
        };
        let args: Vec<String> = [
            ipa_path.to_str().unwrap(),
            "--apple-id",
            "multi@stackflip.dev",
            "--password-stdin",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let mut out = Vec::new();
        let mut pw = Cursor::new(b"pw-123\n".to_vec());
        let code = run_upload_command(
            &args,
            &mut UploadIo {
                input: &mut pw,
                env: &AuthEnvSnapshot::default(),
                iris_keyring: &CountingKeyring::default(),
                asp_keyring: &MockAspKeyring::default(),
                itms_config: itms_cfg,
                interactive_tty: false,
                is_stderr_tty: false,
                stdout: &mut out,
                stderr: &mut Vec::new(),
            },
        );
        handle.join().unwrap();
        assert_eq!(code, ExitCode::FAILURE);
        let msg = String::from_utf8_lossy(&out);
        assert!(
            msg.contains("AlphaTeam") && msg.contains("BetaTeam") && msg.contains("--provider"),
            "{msg}"
        );
    }

    #[test]
    fn concurrency_flag_validates_bounds_including_equals_syntax() {
        for (raw_args, expected) in [
            (vec!["app.ipa"], DEFAULT_CONCURRENCY),
            (vec!["app.ipa", "--concurrency", "1"], 1),
            (vec!["app.ipa", "--concurrency", "4"], 4),
            (vec!["app.ipa", "--concurrency", "8"], 8),
            (vec!["app.ipa", "--concurrency=4"], 4),
        ] {
            let owned: Vec<String> = raw_args.into_iter().map(String::from).collect();
            let parsed = parse_args(&owned).unwrap();
            assert_eq!(parsed.concurrency, expected);
        }

        for bad_args in [
            vec!["app.ipa", "--concurrency", "0"],
            vec!["app.ipa", "--concurrency", "9"],
            vec!["app.ipa", "--concurrency", "-1"],
            vec!["app.ipa", "--concurrency", "abc"],
            vec!["app.ipa", "--concurrency"],
            vec!["app.ipa", "--concurrency=0"],
            vec!["app.ipa", "--concurrency=9"],
            vec!["app.ipa", "--concurrency=abc"],
        ] {
            let owned: Vec<String> = bad_args.into_iter().map(String::from).collect();
            let err = parse_args(&owned).unwrap_err();
            assert!(
                err.contains("--concurrency"),
                "unexpected error message: {err}"
            );
        }
    }
}
