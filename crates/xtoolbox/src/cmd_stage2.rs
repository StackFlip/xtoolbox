//! Stage 2.1 CLI subcommands: `apple`, `doctor`, and `setup`.
//!
//! All `--json` invocations emit exclusively valid JSON on stdout; diagnostics
//! and errors write to stderr.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use serde::Serialize;

use xtoolbox_core::apple_auth::{
    AppleCredentials, AppleSessionCookies, AuthSessionSummary, CookiePresence,
    DEFAULT_IDMSA_BASE_URL, IdmsaAuthState, IdmsaAuthStateKind, IdmsaClient, IdmsaConfig,
    KeyringAvailability, KeyringBackend, OsKeyring, SecretString, read_secret_line,
};
use xtoolbox_core::apple_catalog::{
    ArchFilter, CatalogDownloadMethod, CatalogDownloadOutcome, CatalogEntry,
    DEFAULT_APPLE_DOWNLOADS_URL, DEFAULT_SIMULATOR_INDEX_URL, download_and_import_catalog_entry,
    fetch_simulator_catalog, fetch_xcode_catalog_with_session,
    install_xtool_sdk_from_store_with_options, normalize_catalog_platform,
    select_catalog_entry_for_arch,
};
use xtoolbox_core::apple_store::{
    AppleArtifactKind, AppleArtifactRecord, CleanupMode, ImportMode, ImportOptions, ImportOutcome,
    ImportProgressPhase, PrunePartialsReport, available_disk_space_bytes,
    import_artifact_with_wait_progress, list_artifacts, prune_apple_partials,
    remove_artifact_with_wait,
};
use xtoolbox_core::artifact_downloader::{
    DownloadEvent, PARALLEL_CONNECTIONS_MAX, redact_url_for_diagnostics,
};
use xtoolbox_core::config::ToolboxConfig;
use xtoolbox_core::doctor::{CheckStatus, DoctorContext, DoctorReport, run_doctor};
use xtoolbox_core::downloader::{
    format_bytes_human, format_elapsed_human, format_eta_secs, format_mib_per_sec,
    format_speed_human,
};
use xtoolbox_core::manifest::ComponentId;
use xtoolbox_core::mobile_asset::{
    DEFAULT_PALLAS_ASSETS_URL, MOBILE_ASSET_DISK_FLOOR_BYTES, MobileAssetDownloadOptions,
    PallasQuery, download_and_import_mobile_asset_with_probe,
    download_and_import_resolved_asset_with_probe, resolve_mobile_assets_from_pallas,
    select_resolved_mobile_asset,
};
use xtoolbox_core::paths::ToolboxPaths;
use xtoolbox_core::setup::{
    SetupDryRunOptions, SetupDryRunReport, SetupEvent, SetupInstallMode, SetupOptions, SetupReport,
    SetupStep, plan_setup_dry_run, reject_if_macos_live_setup, reject_if_root, run_setup,
};
use xtoolbox_core::store::ComponentStore;
use xtoolbox_core::{PRODUCT_NAME, validate_version_str};

use xtoolbox_core::swift::{BoundedProcessOutput, run_command_bounded};
use xtoolbox_core::xsim::{
    ContainerEngine, PreparedRuntimeInfo, discover_ios_runtimes, ios_runtime_choices_for_arch,
    is_unneeded_runtime_dmg, normalize_ios_runtime_preference, recommended_ios_runtime_for_arch,
    stage_runtime_from_apple_store,
};

use crate::dispatch::EXIT_UNAVAILABLE;
use crate::{write_line, write_raw};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum LockWaitPolicy {
    #[default]
    Wait,
    NoWait,
}

#[derive(Debug, Default)]
struct AppleImportFlags {
    path: Option<PathBuf>,
    copy: bool,
    yes: bool,
    json: bool,
    wait: LockWaitPolicy,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum SetupRunMode {
    #[default]
    Execute,
    DryRun,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum LoopbackPolicy {
    #[default]
    HttpsOnly,
    AllowLoopback,
}

#[derive(Debug, Default)]
struct SetupFlags {
    mode: SetupRunMode,
    redo: Option<SetupStep>,
    engine: Option<ContainerEngine>,
    ios_runtime: Option<String>,
    raw_ios_runtime: Option<String>,
    xcode: Option<String>,
    install_mode: SetupInstallMode,
    manifest_url: Option<String>,
    manifest_pubkey: Option<String>,
    loopback: LoopbackPolicy,
    from_installer: bool,
    allow_unverified: bool,
    json: bool,
}

#[derive(Debug, Serialize)]
struct AppleListOutput {
    artifacts: Vec<AppleArtifactRecord>,
}

/// Executes the Apple Account and Apple Artifact Store commands.
pub fn cmd_apple(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return fail_msg(
            stderr,
            "usage: xtoolbox apple <command> [options]; see xtoolbox apple --help",
        );
    };
    let tail = args.get(1..).unwrap_or(&[]);
    match subcommand {
        "import" => cmd_apple_import(tail, paths, stdout, stderr),
        "list" => cmd_apple_list(tail, paths, stdout, stderr),
        "remove" => cmd_apple_remove(tail, paths, stdout, stderr),
        "prune" => cmd_apple_prune(tail, paths, stdout, stderr),
        "stage-runtime" => cmd_apple_stage_runtime(tail, paths, stdout, stderr),
        "sdk-mode" => crate::cmd_stage4_2::cmd_apple_sdk_mode(tail, paths, stdout, stderr),
        "login" | "logout" | "status" | "catalog" | "download" | "install-sdk" => {
            cmd_apple_online(subcommand, tail, paths, stdout, stderr)
        }
        "-h" | "--help" | "help" => {
            write_raw(stdout, format_args!("{APPLE_HELP}"));
            ExitCode::SUCCESS
        }
        other => fail_msg(stderr, &format!("unknown apple subcommand '{other}'")),
    }
}

const APPLE_HELP: &str = "\
usage: xtoolbox apple <command> [options]
  import <path> [--copy] [--yes] [--no-wait]
  list
  remove <hash> [--no-wait]
  prune --partials [--dry-run] [-y|--yes] [--no-wait]
  login [--account <email>] [--password-stdin] [--code-stdin] [--ephemeral]
  logout [--account <email>]
  status [--account <email>]
  catalog [--kind simulator|xip|all] [--arch universal|arm64|x86_64|all] [--platform ios|ipados|tvos|watchos|visionos|all] [--account <email>]
  download <version-or-id|latest> [--kind simulator|xip] [--arch universal|arm64|x86_64|all] [--platform ios|ipados|tvos|watchos|visionos] [--account <email>] [--connections <N>] [--no-wait]
  install-sdk [<hash-prefix>] [--no-wait]
  stage-runtime <hash> <version>
  sdk-mode [<full|no-xcode>] [--sysroot <dir>]

All commands accept --json.
";

struct AppleEndpoints<'a> {
    simulator_index: &'a str,
    developer_downloads: &'a str,
    idmsa: &'a str,
    pallas_assets: &'a str,
    mobile_asset_disk_floor_bytes: u64,
    mobile_asset_available_bytes_override: Option<u64>,
    allow_loopback_http: bool,
}

impl Default for AppleEndpoints<'_> {
    fn default() -> Self {
        Self {
            simulator_index: DEFAULT_SIMULATOR_INDEX_URL,
            developer_downloads: DEFAULT_APPLE_DOWNLOADS_URL,
            idmsa: DEFAULT_IDMSA_BASE_URL,
            pallas_assets: DEFAULT_PALLAS_ASSETS_URL,
            mobile_asset_disk_floor_bytes: MOBILE_ASSET_DISK_FLOOR_BYTES,
            mobile_asset_available_bytes_override: None,
            allow_loopback_http: false,
        }
    }
}

#[derive(Debug, Default)]
struct AppleOnlineFlags {
    account: Option<String>,
    query: Option<String>,
    kind: Option<CatalogKind>,
    arch: ArchFilter,
    platform: Option<String>,
    connections: Option<u32>,
    login: AppleLoginFlags,
    json: bool,
    no_wait: bool,
}

#[derive(Debug, Default)]
struct AppleLoginFlags {
    password_stdin: bool,
    code_stdin: bool,
    ephemeral: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CatalogKind {
    Simulator,
    Xip,
    All,
}

#[derive(Serialize)]
struct AppleStatusOutput {
    keyring: KeyringAvailability,
    account: Option<String>,
    has_session: bool,
    cookies: Option<CookiePresence>,
}

#[derive(Serialize)]
struct CatalogOutput {
    entries: Vec<CatalogEntry>,
    direct_downloadable_count: usize,
    mobile_asset_count: usize,
}

fn parse_apple_online_flags(command: &str, args: &[String]) -> Result<AppleOnlineFlags, String> {
    let mut flags = AppleOnlineFlags::default();
    let catalog = matches!(command, "catalog" | "download");
    let login = command == "login";
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        match arg {
            "--json" => flags.json = true,
            "--no-wait" if matches!(command, "download" | "install-sdk") => flags.no_wait = true,
            "--account" if command != "install-sdk" => {
                flags.account = Some(flag_value(arg, args.next())?.into());
            }
            "--password-stdin" if login => flags.login.password_stdin = true,
            "--code-stdin" if login => flags.login.code_stdin = true,
            "--ephemeral" if login => flags.login.ephemeral = true,
            "--kind" if catalog => {
                flags.kind = Some(match flag_value(arg, args.next())? {
                    "simulator" => CatalogKind::Simulator,
                    "xip" => CatalogKind::Xip,
                    "all" if command == "catalog" => CatalogKind::All,
                    _ => return Err("invalid catalog kind; see 'xtoolbox apple --help'".into()),
                });
            }
            "--arch" if catalog => {
                let raw = flag_value(arg, args.next())?;
                flags.arch = ArchFilter::parse(raw).ok_or_else(|| {
                    format!("invalid --arch '{raw}' (expected universal, arm64, x86_64, or all)")
                })?;
            }
            "--platform" if catalog => {
                let raw = flag_value(arg, args.next())?;
                flags.platform = Some(parse_platform_filter(raw)?);
            }
            "--connections" if command == "download" => {
                flags.connections = Some(flag_value(arg, args.next())?.parse::<u32>().ok()
                    .filter(|n| (1..=PARALLEL_CONNECTIONS_MAX).contains(n))
                    .ok_or_else(|| format!("--connections requires an integer from 1 to {PARALLEL_CONNECTIONS_MAX}"))?);
            }
            value
                if !value.starts_with('-')
                    && flags.query.is_none()
                    && matches!(command, "download" | "install-sdk") =>
            {
                flags.query = Some(value.into());
            }
            _ => {
                if !parse_catalog_eq_flag(arg, command, &mut flags)? {
                    return Err(format!(
                        "invalid argument for 'xtoolbox apple {command}'; see 'xtoolbox apple --help'"
                    ));
                }
            }
        }
    }
    Ok(flags)
}

fn parse_catalog_eq_flag(
    arg: &str,
    command: &str,
    flags: &mut AppleOnlineFlags,
) -> Result<bool, String> {
    if !matches!(command, "catalog" | "download") {
        return Ok(false);
    }
    if let Some(raw) = arg.strip_prefix("--arch=") {
        flags.arch = ArchFilter::parse(raw).ok_or_else(|| {
            format!("invalid --arch '{raw}' (expected universal, arm64, x86_64, or all)")
        })?;
        return Ok(true);
    }
    if let Some(raw) = arg.strip_prefix("--platform=") {
        flags.platform = Some(parse_platform_filter(raw)?);
        return Ok(true);
    }
    Ok(false)
}

fn parse_platform_filter(raw: &str) -> Result<String, String> {
    if raw.trim().eq_ignore_ascii_case("all") {
        return Ok(String::from("all"));
    }
    normalize_catalog_platform(raw)
        .map(str::to_owned)
        .ok_or_else(|| {
            format!(
                "invalid --platform '{raw}' (expected ios, ipados, tvos, watchos, visionos, or all)"
            )
        })
}

fn flag_value<'a>(name: &str, value: Option<&'a str>) -> Result<&'a str, String> {
    value
        .filter(|value| !value.is_empty() && !value.starts_with("--"))
        .ok_or_else(|| format!("{name} requires a value"))
}

fn cmd_apple_online(
    command: &str,
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_apple_online_flags(command, args) {
        Ok(flags) => flags,
        Err(err) => return fail_msg(stderr, &err),
    };
    run_apple_online(
        command,
        &flags,
        paths,
        &OsKeyring::from_process(),
        &AppleEndpoints::default(),
        stdout,
        stderr,
    )
}

fn run_apple_online(
    command: &str,
    flags: &AppleOnlineFlags,
    paths: &ToolboxPaths,
    keyring: &OsKeyring,
    endpoints: &AppleEndpoints<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = match command {
        "login" => apple_login(flags, keyring, endpoints, stderr).and_then(|summary| {
            if summary.persisted_in_keyring {
                ToolboxConfig::set_apple_account(paths, Some(&summary.account_name))
                    .map_err(|err| err.to_string())?;
            }
            let mode = if summary.persisted_in_keyring {
                "stored in OS keyring"
            } else {
                "ephemeral"
            };
            Ok(emit_apple_result(
                &summary,
                flags.json,
                stdout,
                stderr,
                &format!("Signed in as {} ({mode})", summary.account_name),
            ))
        }),
        "logout" => apple_logout(flags, paths, keyring).map(|summary| {
            emit_apple_result(
                &summary,
                flags.json,
                stdout,
                stderr,
                "Apple Account session cleared",
            )
        }),
        "status" => apple_status(flags, paths, keyring).map(|status| {
            let session = if status.has_session {
                "stored session present"
            } else {
                "no stored session"
            };
            let message = format!("{} ({session})", status.keyring.reason);
            emit_apple_result(&status, flags.json, stdout, stderr, &message)
        }),
        "catalog" => load_apple_catalog(flags, paths, keyring, endpoints, CatalogKind::All, stderr)
            .map(|(entries, _)| {
                let filtered = filter_catalog_entries_for_listing(entries, flags);
                emit_catalog(filtered, flags.json, stdout, stderr)
            }),
        "download" => run_apple_download_action(flags, keyring, endpoints, paths, stdout, stderr),
        "install-sdk" => run_apple_install_sdk_action(flags, paths, stdout, stderr),
        _ => return fail_msg(stderr, "unknown Apple Account command"),
    };
    result.unwrap_or_else(|err| fail_msg(stderr, &err))
}

fn run_apple_download_action(
    flags: &AppleOnlineFlags,
    keyring: &OsKeyring,
    endpoints: &AppleEndpoints<'_>,
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<ExitCode, String> {
    let started = Instant::now();
    let outcome = apple_download(flags, keyring, endpoints, paths, stderr)?;
    if flags.json {
        return Ok(emit_json(&outcome, stdout, stderr));
    }
    let code = emit_apple_import(&outcome.import, false, stdout, stderr);
    let elapsed = started.elapsed();
    write_line(
        stderr,
        format_args!(
            "Completed apple download of {} ({}) in {} ({})",
            outcome.import.record.original_filename,
            format_bytes_human(outcome.import.record.bytes),
            format_elapsed_human(elapsed),
            format_mib_per_sec(outcome.import.record.bytes, elapsed),
        ),
    );
    Ok(code)
}

fn run_apple_install_sdk_action(
    flags: &AppleOnlineFlags,
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<ExitCode, String> {
    let started = Instant::now();
    let outcome = install_xtool_sdk_from_store_with_options(
        paths,
        flags.query.as_deref(),
        !flags.no_wait,
        !flags.json,
        stderr,
    )
    .map_err(|err| err.to_string())?;
    let code = emit_apple_result(
        &outcome,
        flags.json,
        stdout,
        stderr,
        &outcome.output_summary,
    );
    if !flags.json {
        write_line(
            stderr,
            format_args!(
                "Completed apple install-sdk in {}",
                format_elapsed_human(started.elapsed()),
            ),
        );
    }
    Ok(code)
}

fn emit_apple_result<T: Serialize>(
    result: &T,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    message: &str,
) -> ExitCode {
    if json {
        return emit_json(result, stdout, stderr);
    }
    write_line(stdout, format_args!("{message}"));
    ExitCode::SUCCESS
}

struct AuthenticatedAppleSession {
    summary: AuthSessionSummary,
    cookies: AppleSessionCookies,
}

fn apple_login(
    flags: &AppleOnlineFlags,
    keyring: &OsKeyring,
    endpoints: &AppleEndpoints<'_>,
    stderr: &mut dyn Write,
) -> Result<AuthSessionSummary, String> {
    let tty = io::stdin().is_terminal();
    apple_login_with_input(flags, keyring, endpoints, tty, || login_input(tty), stderr)
}

fn apple_login_with_input<R: Read>(
    flags: &AppleOnlineFlags,
    keyring: &OsKeyring,
    endpoints: &AppleEndpoints<'_>,
    tty: bool,
    open_input: impl FnOnce() -> Result<R, String>,
    stderr: &mut dyn Write,
) -> Result<AuthSessionSummary, String> {
    let session =
        authenticate_apple_session_with_input(flags, keyring, endpoints, tty, open_input, stderr)?;
    if session.cookies.is_empty() {
        return Err("Apple Account login returned no session cookies".into());
    }
    Ok(session.summary)
}

fn authenticate_apple_session_with_input<R: Read>(
    flags: &AppleOnlineFlags,
    keyring: &OsKeyring,
    endpoints: &AppleEndpoints<'_>,
    tty: bool,
    open_input: impl FnOnce() -> Result<R, String>,
    stderr: &mut dyn Write,
) -> Result<AuthenticatedAppleSession, String> {
    if tty && (flags.login.password_stdin || flags.login.code_stdin) {
        return Err("--password-stdin and --code-stdin require piped input; omit them when using a terminal".into());
    }
    if !tty && !flags.login.password_stdin {
        return Err("non-interactive login requires --password-stdin".into());
    }
    if !flags.login.ephemeral {
        let availability = keyring.availability();
        if !availability.available {
            return Err(format!(
                "{}; pass --ephemeral for a session held only during login",
                availability.reason
            ));
        }
    }
    let config = IdmsaConfig {
        base_url: endpoints.idmsa.into(),
        allow_loopback_http: endpoints.allow_loopback_http,
        ..IdmsaConfig::default()
    };
    let client = IdmsaClient::new(config).map_err(|err| err.to_string())?;
    let mut input = open_input()?;
    let account_name = read_login_account(flags.account.as_ref(), tty, &mut input, stderr)?;
    let credentials = AppleCredentials {
        account_name,
        password: read_login_secret(&mut input, stderr, "Apple Account password: ", tty)?,
    };
    let mut state = client
        .sign_in(&credentials)
        .map_err(|err| err.to_string())?;
    drop(credentials);
    if matches!(state, IdmsaAuthState::AwaitingTwoFactor { .. }) {
        let code = read_login_secret(&mut input, stderr, "Apple Account security code: ", tty)?;
        state = client
            .submit_two_factor_code(&state, &code)
            .map_err(|err| err.to_string())?;
    }
    let IdmsaAuthState::Authenticated {
        account_name,
        cookies,
    } = &state
    else {
        return Err("Apple Account login did not complete".into());
    };
    if cookies.is_empty() {
        return Err("Apple Account login returned no session cookies".into());
    }
    if !flags.login.ephemeral {
        keyring
            .store_session(account_name, cookies)
            .map_err(|err| err.to_string())?;
    }
    Ok(AuthenticatedAppleSession {
        summary: state.summary(!flags.login.ephemeral),
        cookies: cookies.clone(),
    })
}

const LOGIN_TERMINAL_PATH: &str = "/dev/tty";

#[cfg(unix)]
fn login_input(tty: bool) -> Result<impl Read, String> {
    use std::os::fd::AsFd as _;
    if tty {
        // Read from the same terminal on which stty controls echo.
        return std::fs::File::open(LOGIN_TERMINAL_PATH)
            .map_err(|_| "could not open the controlling terminal for Apple Account input".into());
    }
    let fd = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| "could not open Apple Account input")?;
    Ok(std::fs::File::from(fd))
}

#[cfg(not(unix))]
fn login_input(_tty: bool) -> Result<impl Read, String> {
    Ok(io::stdin().lock())
}

fn read_login_account(
    account: Option<&String>,
    tty: bool,
    input: &mut impl Read,
    stderr: &mut dyn Write,
) -> Result<String, String> {
    let account_name = if let Some(account) = account {
        account.clone()
    } else if tty {
        prompt(stderr, "Apple Account email: ")?;
        read_secret_line(input)
            .map_err(|err| err.to_string())?
            .expose()
            .trim()
            .into()
    } else {
        return Err("non-interactive login requires --account".into());
    };
    if account_name.is_empty()
        || account_name.len() > 256
        || account_name
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '"' | '\\'))
    {
        return Err("invalid Apple Account email".into());
    }
    Ok(account_name)
}

fn prompt(stderr: &mut dyn Write, message: &str) -> Result<(), String> {
    write!(stderr, "{message}")
        .and_then(|()| stderr.flush())
        .map_err(|_| "could not write the Apple Account prompt".into())
}

fn read_login_secret(
    input: &mut impl Read,
    stderr: &mut dyn Write,
    message: &str,
    interactive: bool,
) -> Result<SecretString, String> {
    if !interactive {
        return read_secret_line(input).map_err(|err| err.to_string());
    }
    let guard = TerminalEchoGuard::disable()?;
    prompt(stderr, message)?;
    let secret = read_secret_line(input);
    drop(guard);
    write_line(stderr, format_args!(""));
    secret.map_err(|err| err.to_string())
}

struct TerminalEchoGuard(String);

impl TerminalEchoGuard {
    fn disable() -> Result<Self, String> {
        const ERROR: &str = "could not disable terminal echo; use --password-stdin with a pipe";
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

impl Drop for TerminalEchoGuard {
    fn drop(&mut self) {
        let _ = stty(&[&self.0]);
    }
}

fn stty(args: &[&str]) -> Option<BoundedProcessOutput> {
    const STTY_TIMEOUT_SECS: u64 = 2;
    // The bounded runner gives the child null stdin, so open the terminal explicitly.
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

fn resolve_apple_account(explicit: Option<&String>, paths: &ToolboxPaths) -> Option<String> {
    explicit.cloned().or_else(|| {
        ToolboxConfig::load(paths)
            .ok()
            .and_then(|cfg| cfg.apple_account)
    })
}

fn apple_logout(
    flags: &AppleOnlineFlags,
    paths: &ToolboxPaths,
    keyring: &OsKeyring,
) -> Result<AuthSessionSummary, String> {
    let resolved = resolve_apple_account(flags.account.as_ref(), paths);
    let account = resolved
        .as_deref()
        .ok_or("apple logout requires --account (or a prior 'xtoolbox apple login')")?;
    keyring
        .clear_session(account)
        .map_err(|err| err.to_string())?;
    ToolboxConfig::set_apple_account(paths, None).map_err(|err| err.to_string())?;
    Ok(AuthSessionSummary {
        account_name: account.into(),
        state: IdmsaAuthStateKind::Unauthenticated,
        cookies: CookiePresence::default(),
        persisted_in_keyring: false,
    })
}

fn apple_status(
    flags: &AppleOnlineFlags,
    paths: &ToolboxPaths,
    keyring: &OsKeyring,
) -> Result<AppleStatusOutput, String> {
    let availability = keyring.availability();
    let account = resolve_apple_account(flags.account.as_ref(), paths);
    let mut cookies = None;
    if availability.available
        && let Some(account_name) = &account
    {
        cookies = keyring
            .load_session(account_name)
            .map_err(|err| err.to_string())?
            .map(|cookies| cookies.presence());
    }
    Ok(AppleStatusOutput {
        keyring: availability,
        account,
        has_session: cookies.is_some(),
        cookies,
    })
}

fn load_apple_catalog(
    flags: &AppleOnlineFlags,
    paths: &ToolboxPaths,
    keyring: &OsKeyring,
    endpoints: &AppleEndpoints<'_>,
    default_kind: CatalogKind,
    stderr: &mut dyn Write,
) -> Result<(Vec<CatalogEntry>, Option<AppleSessionCookies>), String> {
    load_apple_catalog_with_session(flags, paths, keyring, endpoints, default_kind, None, stderr)
}

fn load_apple_catalog_with_session(
    flags: &AppleOnlineFlags,
    paths: &ToolboxPaths,
    keyring: &OsKeyring,
    endpoints: &AppleEndpoints<'_>,
    default_kind: CatalogKind,
    initial_session: Option<AppleSessionCookies>,
    stderr: &mut dyn Write,
) -> Result<(Vec<CatalogEntry>, Option<AppleSessionCookies>), String> {
    let kind = flags.kind.unwrap_or(default_kind);
    let account = resolve_apple_account(flags.account.as_ref(), paths);
    let mut cookies = if let Some(in_memory) = initial_session {
        (kind != CatalogKind::Simulator).then_some(in_memory)
    } else if kind != CatalogKind::Simulator
        && let Some(account) = &account
    {
        if kind == CatalogKind::Xip || keyring.availability().available {
            keyring
                .load_session(account)
                .map_err(|err| err.to_string())?
        } else {
            if default_kind == CatalogKind::All && !flags.json {
                write_line(
                    stderr,
                    format_args!("Skipping Xcode entries because the OS keyring is unavailable."),
                );
            }
            None
        }
    } else {
        None
    };
    if kind == CatalogKind::Xip && cookies.is_none() {
        return Err(
            "Xcode catalog requires --account with a saved session from 'xtoolbox apple login'"
                .into(),
        );
    }
    let mut entries = Vec::new();
    if kind != CatalogKind::Xip {
        entries = fetch_simulator_catalog(endpoints.simulator_index, endpoints.allow_loopback_http)
            .map_err(|err| err.to_string())?;
    }
    if let Some(session) = &mut cookies {
        entries.extend(
            fetch_xcode_catalog_with_session(
                endpoints.developer_downloads,
                session,
                endpoints.allow_loopback_http,
            )
            .map_err(|err| err.to_string())?,
        );
    }
    if let Some(platform) = flags.platform.as_deref() {
        entries.retain(|entry| entry.matches_platform(platform));
    }
    Ok((entries, cookies))
}

fn filter_catalog_entries_for_listing(
    mut entries: Vec<CatalogEntry>,
    flags: &AppleOnlineFlags,
) -> Vec<CatalogEntry> {
    if flags.arch != ArchFilter::All {
        entries.retain(|entry| entry.matches_arch(flags.arch));
    }
    entries
}

fn apple_download(
    flags: &AppleOnlineFlags,
    keyring: &OsKeyring,
    endpoints: &AppleEndpoints<'_>,
    paths: &ToolboxPaths,
    stderr: &mut dyn Write,
) -> Result<CatalogDownloadOutcome, String> {
    apple_download_with_session(flags, keyring, endpoints, paths, None, stderr)
}

fn apple_download_with_session(
    flags: &AppleOnlineFlags,
    keyring: &OsKeyring,
    endpoints: &AppleEndpoints<'_>,
    paths: &ToolboxPaths,
    initial_session: Option<AppleSessionCookies>,
    stderr: &mut dyn Write,
) -> Result<CatalogDownloadOutcome, String> {
    let query = flags
        .query
        .as_deref()
        .ok_or("apple download requires a version, ID, or latest")?;
    let (entries, mut session) = load_apple_catalog_with_session(
        flags,
        paths,
        keyring,
        endpoints,
        CatalogKind::Simulator,
        initial_session,
        stderr,
    )?;
    let selected = select_catalog_entry_for_arch(&entries, query, flags.arch);
    let entry = match selected {
        Ok(entry) => entry,
        Err(err) => {
            let pallas_custom = endpoints.pallas_assets != DEFAULT_PALLAS_ASSETS_URL
                || endpoints.simulator_index == DEFAULT_SIMULATOR_INDEX_URL;
            if flags.kind != Some(CatalogKind::Xip) && query.trim() != "latest" && pallas_custom {
                return download_mobile_asset_direct_pallas(paths, query, flags, endpoints, stderr);
            }
            return Err(err.to_string());
        }
    };
    if entry.download_method == CatalogDownloadMethod::MobileAsset {
        return download_mobile_asset_entry(paths, entry, flags, endpoints, stderr);
    }
    if !flags.json
        && query.trim() == "latest"
        && entries
            .iter()
            .take_while(|candidate| *candidate != entry)
            .any(|candidate| candidate.download_method == CatalogDownloadMethod::MobileAsset)
    {
        write_line(
            stderr,
            format_args!(
                "Selecting {} for direct download. The catalog lists newer MobileAsset runtimes.",
                entry.name
            ),
        );
    }
    if session.is_none()
        && entry.requires_auth
        && let Some(account) = resolve_apple_account(flags.account.as_ref(), paths)
    {
        session = keyring
            .load_session(&account)
            .map_err(|err| err.to_string())?;
    }
    let mut ui = DownloadProgressUi::new(&entry.filename, flags.json, io::stderr().is_terminal());
    download_and_import_catalog_entry(
        paths,
        entry,
        session.as_ref(),
        flags.connections,
        endpoints.allow_loopback_http,
        &mut |event| ui.on_download_event(event, stderr),
    )
    .map_err(|err| {
        ui.finish_tty(stderr);
        err.to_string()
    })
}

fn download_mobile_asset_entry(
    paths: &ToolboxPaths,
    entry: &CatalogEntry,
    flags: &AppleOnlineFlags,
    endpoints: &AppleEndpoints<'_>,
    stderr: &mut dyn Write,
) -> Result<CatalogDownloadOutcome, String> {
    let opts = MobileAssetDownloadOptions {
        pallas_url: endpoints.pallas_assets.to_owned(),
        connections: flags.connections,
        disk_space_floor_bytes: endpoints.mobile_asset_disk_floor_bytes,
        allow_loopback_http: endpoints.allow_loopback_http,
    };
    let enforce_inner = endpoints.mobile_asset_available_bytes_override.is_none();
    let probe = |path: &Path| {
        endpoints
            .mobile_asset_available_bytes_override
            .map_or_else(|| available_disk_space_bytes(path), Ok)
    };
    let label = if entry.filename.is_empty() {
        format!("{}_{}.dmg", entry.platform, entry.version)
    } else {
        entry.filename.clone()
    };
    let mut ui = DownloadProgressUi::new(&label, flags.json, io::stderr().is_terminal());
    download_and_import_mobile_asset_with_probe(
        paths,
        entry,
        flags.arch,
        &opts,
        probe,
        enforce_inner,
        &mut |event| ui.on_download_event(event, stderr),
    )
    .map_err(|err| {
        ui.finish_tty(stderr);
        err.to_string()
    })
}

fn download_mobile_asset_direct_pallas(
    paths: &ToolboxPaths,
    version_query: &str,
    flags: &AppleOnlineFlags,
    endpoints: &AppleEndpoints<'_>,
    stderr: &mut dyn Write,
) -> Result<CatalogDownloadOutcome, String> {
    let platform = flags
        .platform
        .as_deref()
        .filter(|p| !p.eq_ignore_ascii_case("all"))
        .unwrap_or("iOS");
    let query = PallasQuery::for_simulator_runtime(platform, Some(version_query), None, flags.arch)
        .map_err(|err| err.to_string())?;
    let assets = resolve_mobile_assets_from_pallas(
        endpoints.pallas_assets,
        &query,
        endpoints.allow_loopback_http,
    )
    .map_err(|err| err.to_string())?;
    let resolved = select_resolved_mobile_asset(&assets, Some(version_query), None, flags.arch)
        .map_err(|err| err.to_string())?;
    let opts = MobileAssetDownloadOptions {
        pallas_url: endpoints.pallas_assets.to_owned(),
        connections: flags.connections,
        disk_space_floor_bytes: endpoints.mobile_asset_disk_floor_bytes,
        allow_loopback_http: endpoints.allow_loopback_http,
    };
    let enforce_inner = endpoints.mobile_asset_available_bytes_override.is_none();
    let probe = |path: &Path| {
        endpoints
            .mobile_asset_available_bytes_override
            .map_or_else(|| available_disk_space_bytes(path), Ok)
    };
    let mut ui =
        DownloadProgressUi::new(&resolved.filename, flags.json, io::stderr().is_terminal());
    download_and_import_resolved_asset_with_probe(
        paths,
        resolved,
        &opts,
        probe,
        enforce_inner,
        &mut |event| ui.on_download_event(event, stderr),
    )
    .map_err(|err| {
        ui.finish_tty(stderr);
        err.to_string()
    })
}

struct DownloadProgressUi<'a> {
    filename: &'a str,
    json: bool,
    tty: bool,
    started_at: Instant,
    last_emit: Option<Instant>,
    last_milestone_pct: u64,
    last_import_phase: Option<ImportProgressPhase>,
    total_bytes: u64,
    spinner_idx: usize,
    inline_active: bool,
}

impl<'a> DownloadProgressUi<'a> {
    fn new(filename: &'a str, json: bool, tty: bool) -> Self {
        Self {
            filename,
            json,
            tty,
            started_at: Instant::now(),
            last_emit: None,
            last_milestone_pct: 0,
            last_import_phase: None,
            total_bytes: 0,
            spinner_idx: 0,
            inline_active: false,
        }
    }

    fn finish_tty(&mut self, stderr: &mut dyn Write) {
        if self.inline_active {
            write_line(stderr, format_args!(""));
            drop(stderr.flush());
            self.inline_active = false;
        }
    }

    fn emit_json_event<T: Serialize>(payload: &T, stderr: &mut dyn Write) {
        if let Ok(line) = serde_json::to_string(payload) {
            write_line(stderr, format_args!("{line}"));
            drop(stderr.flush());
        }
    }

    fn on_download_event(&mut self, event: &DownloadEvent, stderr: &mut dyn Write) {
        match event {
            DownloadEvent::MirrorProbeStarted { candidate_count } => {
                self.emit_probe_started(*candidate_count, stderr);
            }
            DownloadEvent::MirrorSelected { url, latency_ms } => {
                self.emit_mirror_selected(url, *latency_ms, stderr);
            }
            DownloadEvent::DownloadStarted {
                expected_bytes,
                connections,
                ..
            } => self.emit_download_started(*expected_bytes, *connections, stderr),
            DownloadEvent::Progress {
                bytes_downloaded,
                total_bytes,
            } => self.emit_transfer_progress(*bytes_downloaded, *total_bytes, stderr),
            DownloadEvent::Extracting {
                extracted_bytes,
                total_bytes,
            } => self.emit_extraction(*extracted_bytes, *total_bytes, stderr),
            DownloadEvent::VerifyingSha256 { .. } => self.emit_verifying(stderr),
            DownloadEvent::Completed { bytes, .. } => self.emit_completed(*bytes, stderr),
        }
    }

    fn emit_probe_started(&mut self, candidate_count: usize, stderr: &mut dyn Write) {
        self.finish_tty(stderr);
        if self.json {
            Self::emit_json_event(
                &serde_json::json!({
                    "event": "mirror_probe_started",
                    "filename": self.filename,
                    "candidate_count": candidate_count,
                }),
                stderr,
            );
        } else {
            write_line(
                stderr,
                format_args!(
                    "Probing {candidate_count} Apple CDN mirror(s) for {}...",
                    self.filename
                ),
            );
        }
    }

    fn emit_mirror_selected(&self, url: &str, latency_ms: u64, stderr: &mut dyn Write) {
        let clean_url = redact_url_for_diagnostics(url);
        if self.json {
            Self::emit_json_event(
                &serde_json::json!({
                    "event": "mirror_selected",
                    "filename": self.filename,
                    "url": clean_url,
                    "latency_ms": latency_ms,
                }),
                stderr,
            );
        } else {
            write_line(
                stderr,
                format_args!("Selected mirror {clean_url} ({latency_ms} ms)"),
            );
        }
    }

    fn emit_download_started(
        &mut self,
        expected_bytes: u64,
        connections: u32,
        stderr: &mut dyn Write,
    ) {
        self.started_at = Instant::now();
        self.last_emit = None;
        self.last_milestone_pct = 0;
        self.total_bytes = expected_bytes;
        if self.json {
            Self::emit_json_event(
                &serde_json::json!({
                    "event": "download_started",
                    "filename": self.filename,
                    "expected_bytes": expected_bytes,
                    "connections": connections,
                }),
                stderr,
            );
        } else {
            write_line(
                stderr,
                format_args!(
                    "Downloading {} ({}, {connections} connections)",
                    self.filename,
                    format_bytes_human(expected_bytes)
                ),
            );
        }
    }

    fn emit_verifying(&mut self, stderr: &mut dyn Write) {
        self.finish_tty(stderr);
        if self.json {
            Self::emit_json_event(
                &serde_json::json!({ "event": "verifying_sha256", "filename": self.filename }),
                stderr,
            );
        } else {
            write_line(
                stderr,
                format_args!("Verifying SHA-256 checksum for {}...", self.filename),
            );
        }
    }

    fn emit_completed(&mut self, bytes: u64, stderr: &mut dyn Write) {
        self.finish_tty(stderr);
        let elapsed = self.started_at.elapsed();
        let throughput = format_mib_per_sec(bytes, elapsed);
        if self.json {
            Self::emit_json_event(
                &serde_json::json!({
                    "event": "completed",
                    "filename": self.filename,
                    "bytes": bytes,
                    "elapsed_ms": u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                    "throughput": throughput,
                }),
                stderr,
            );
        } else {
            write_line(
                stderr,
                format_args!(
                    "Verified {} ({}) in {} ({throughput})",
                    self.filename,
                    format_bytes_human(bytes),
                    format_elapsed_human(elapsed),
                ),
            );
        }
    }

    fn emit_extraction(&mut self, done: u64, total: u64, stderr: &mut dyn Write) {
        let pct = done.saturating_mul(100).checked_div(total).unwrap_or(0);
        if self.json {
            Self::emit_json_event(
                &serde_json::json!({
                    "event": "extracting",
                    "extracted_bytes": done,
                    "total_bytes": total,
                    "percent": pct,
                }),
                stderr,
            );
            return;
        }
        if done == 0 {
            self.finish_tty(stderr);
            self.last_milestone_pct = 0;
        }
        let milestone = pct / 25;
        if !self.tty && done != 0 && milestone <= self.last_milestone_pct {
            return;
        }
        self.last_milestone_pct = milestone;
        let size = format_bytes_human(total);
        let written = format_bytes_human(done);
        if self.tty {
            let bar = render_ascii_bar(pct);
            write_raw(
                stderr,
                format_args!("\r\x1b[2KExtracting [{bar}] {pct:>3}%  {written} / {size}"),
            );
            self.inline_active = true;
            if done == total {
                self.finish_tty(stderr);
            }
        } else {
            write_line(
                stderr,
                format_args!("Extracting {}: {pct}% ({written} / {size})", self.filename),
            );
        }
        drop(stderr.flush());
    }

    fn emit_transfer_progress(&mut self, done: u64, total: u64, stderr: &mut dyn Write) {
        let effective_total = total.max(self.total_bytes).max(done);
        let pct = done
            .saturating_mul(100)
            .checked_div(effective_total)
            .unwrap_or(0)
            .min(100);
        let milestone = pct / 25;
        let min_gap = Duration::from_millis(if self.json { 250 } else { 150 });
        let elapsed_ok = self.last_emit.is_none_or(|t| t.elapsed() >= min_gap);
        let should_emit = if self.json || self.tty {
            done >= effective_total || elapsed_ok
        } else {
            done >= effective_total
                || milestone > self.last_milestone_pct
                || self.last_emit.is_none()
        };
        if !should_emit {
            return;
        }
        self.last_emit = Some(Instant::now());
        self.last_milestone_pct = self.last_milestone_pct.max(milestone);
        let elapsed_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let speed = done
            .saturating_mul(1_000)
            .checked_div(elapsed_ms.max(1))
            .unwrap_or(0);
        let eta = effective_total
            .saturating_sub(done)
            .checked_div(speed.max(1))
            .unwrap_or(0);
        if self.json {
            Self::emit_json_event(
                &serde_json::json!({
                    "event": "progress",
                    "filename": self.filename,
                    "bytes_downloaded": done,
                    "total_bytes": effective_total,
                    "percent": pct,
                    "bytes_per_sec": speed,
                    "eta_secs": eta,
                }),
                stderr,
            );
            return;
        }
        self.render_progress_line(pct, done, effective_total, speed, eta, stderr);
    }

    fn render_progress_line(
        &mut self,
        pct: u64,
        done: u64,
        effective_total: u64,
        speed: u64,
        eta: u64,
        stderr: &mut dyn Write,
    ) {
        if self.tty {
            let bar = render_ascii_bar(pct);
            write_raw(
                stderr,
                format_args!(
                    "\r\x1b[2K[{bar}] {pct:>3}%  {} / {}  {}  ETA {}",
                    format_bytes_human(done),
                    format_bytes_human(effective_total),
                    format_speed_human(speed),
                    format_eta_secs(eta)
                ),
            );
            drop(stderr.flush());
            self.inline_active = true;
        } else {
            write_line(
                stderr,
                format_args!(
                    "Downloading {}: {pct}% ({} / {}, {}, ETA {})",
                    self.filename,
                    format_bytes_human(done),
                    format_bytes_human(effective_total),
                    format_speed_human(speed),
                    format_eta_secs(eta)
                ),
            );
            drop(stderr.flush());
        }
    }

    fn on_import_progress(
        &mut self,
        phase: ImportProgressPhase,
        done: u64,
        total: u64,
        stderr: &mut dyn Write,
    ) {
        if self.json {
            return;
        }
        let phase_changed = self.last_import_phase != Some(phase);
        if phase_changed {
            self.finish_tty(stderr);
            self.started_at = Instant::now();
            self.last_emit = None;
            self.last_milestone_pct = 0;
            self.last_import_phase = Some(phase);
        }
        let effective_total = total.max(done);
        let pct = done
            .saturating_mul(100)
            .checked_div(effective_total)
            .unwrap_or(0)
            .min(100);
        let milestone = pct / 25;
        let should_emit = if self.tty {
            phase_changed
                || done >= effective_total
                || self
                    .last_emit
                    .is_some_and(|t| t.elapsed() >= Duration::from_millis(150))
        } else {
            phase_changed
                || (effective_total > 0 && done >= effective_total)
                || milestone > self.last_milestone_pct
        };
        if !should_emit {
            return;
        }
        self.last_emit = Some(Instant::now());
        self.last_milestone_pct = self.last_milestone_pct.max(milestone);
        self.render_import_line(phase, pct, done, effective_total, stderr);
    }

    fn render_import_line(
        &mut self,
        phase: ImportProgressPhase,
        pct: u64,
        done: u64,
        effective_total: u64,
        stderr: &mut dyn Write,
    ) {
        const SPINNER: [char; 4] = ['|', '/', '-', '\\'];
        let elapsed_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let speed = done
            .saturating_mul(1_000)
            .checked_div(elapsed_ms.max(1))
            .unwrap_or(0);
        let label = match phase {
            ImportProgressPhase::Hashing => "Verifying SHA-256",
            ImportProgressPhase::Copying => "Copying",
            ImportProgressPhase::VerifyingStagedBlob => "Verifying staged blob",
        };
        let spin = SPINNER
            .get(self.spinner_idx % SPINNER.len())
            .copied()
            .unwrap_or('|');
        self.spinner_idx = self.spinner_idx.saturating_add(1);
        if self.tty {
            let bar = render_ascii_bar(pct);
            write_raw(
                stderr,
                format_args!(
                    "\r\x1b[2K{spin} {label} {} [{bar}] {pct:>3}%  {} / {}  {}",
                    self.filename,
                    format_bytes_human(done),
                    format_bytes_human(effective_total),
                    format_speed_human(speed)
                ),
            );
            drop(stderr.flush());
            self.inline_active = true;
        } else {
            write_line(
                stderr,
                format_args!(
                    "{label} {}: {pct}% ({} / {}, {})",
                    self.filename,
                    format_bytes_human(done),
                    format_bytes_human(effective_total),
                    format_speed_human(speed)
                ),
            );
            drop(stderr.flush());
        }
    }
}

fn render_ascii_bar(pct: u64) -> String {
    const WIDTH: usize = 20;
    let filled = usize::try_from(pct.min(100).saturating_mul(WIDTH as u64) / 100)
        .unwrap_or(WIDTH)
        .min(WIDTH);
    let mut bar = String::with_capacity(WIDTH);
    for idx in 0..WIDTH {
        bar.push(if idx < filled { '#' } else { '-' });
    }
    bar
}

#[cfg(test)]
fn log_download_event(event: &DownloadEvent, filename: &str, json: bool, stderr: &mut dyn Write) {
    let mut ui = DownloadProgressUi::new(filename, json, false);
    ui.on_download_event(event, stderr);
}

fn emit_catalog(
    entries: Vec<CatalogEntry>,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        let direct_downloadable_count = entries
            .iter()
            .filter(|entry| entry.download_method == CatalogDownloadMethod::DirectUrl)
            .count();
        let mobile_asset_count = entries.len().saturating_sub(direct_downloadable_count);
        return emit_json(
            &CatalogOutput {
                entries,
                direct_downloadable_count,
                mobile_asset_count,
            },
            stdout,
            stderr,
        );
    }
    for entry in entries {
        let delivery = match entry.download_method {
            CatalogDownloadMethod::DirectUrl => format_bytes_human(entry.bytes),
            CatalogDownloadMethod::MobileAsset => String::from("MobileAsset"),
        };
        let archs = if entry.architectures.is_empty() {
            String::new()
        } else {
            format!(" [{}]", entry.architectures.join(","))
        };
        write_line(
            stdout,
            format_args!(
                "{}  {}  {}  {}{archs} ({delivery})",
                entry.id, entry.platform, entry.version, entry.name
            ),
        );
    }
    ExitCode::SUCCESS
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
            "usage: xtoolbox apple import <path> [--copy] [--yes] [--no-wait] [--json]",
        );
    };

    let options = ImportOptions {
        copy: flags.copy,
        yes: flags.yes,
        ..ImportOptions::default()
    };
    let label = source_path.file_name().map_or_else(
        || String::from("artifact"),
        |n| n.to_string_lossy().into_owned(),
    );
    let tty = io::stderr().is_terminal();
    let started_at = Instant::now();
    let prompt_paused = std::cell::Cell::new(Duration::ZERO);
    let import_ui = std::cell::RefCell::new((
        DownloadProgressUi::new(&label, flags.json, tty),
        &mut *stderr,
    ));
    let outcome = import_artifact_with_wait_progress(
        paths,
        source_path,
        &options,
        flags.wait == LockWaitPolicy::Wait,
        |src| {
            if flags.json {
                return false;
            }
            let pause_started = Instant::now();
            let mut guard = import_ui.borrow_mut();
            let (ui, err_writer) = &mut *guard;
            ui.finish_tty(*err_writer);
            let answer = prompt_source_delete(src, *err_writer);
            prompt_paused.set(prompt_paused.get().saturating_add(pause_started.elapsed()));
            answer
        },
        |phase, done, total| {
            let mut guard = import_ui.borrow_mut();
            let (ui, err_writer) = &mut *guard;
            ui.on_import_progress(phase, done, total, *err_writer);
        },
    );
    {
        let mut guard = import_ui.borrow_mut();
        let (ui, err_writer) = &mut *guard;
        ui.finish_tty(*err_writer);
    }
    let elapsed = started_at.elapsed().saturating_sub(prompt_paused.get());
    match outcome {
        Ok(result) => {
            let code = emit_apple_import(&result, flags.json, stdout, stderr);
            if !flags.json {
                emit_apple_import_timing(&result, elapsed, stderr);
            }
            code
        }
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

fn emit_apple_import_timing(outcome: &ImportOutcome, elapsed: Duration, stderr: &mut dyn Write) {
    match outcome.mode {
        ImportMode::Copy | ImportMode::CrossFsCopy => write_line(
            stderr,
            format_args!(
                "Completed apple import of {} ({}) in {} ({})",
                outcome.record.original_filename,
                format_bytes_human(outcome.record.bytes),
                format_elapsed_human(elapsed),
                format_mib_per_sec(outcome.record.bytes, elapsed),
            ),
        ),
        ImportMode::SameFsMove | ImportMode::Deduplicated => write_line(
            stderr,
            format_args!(
                "Completed apple import of {} ({}) in {}",
                outcome.record.original_filename,
                format_bytes_human(outcome.record.bytes),
                format_elapsed_human(elapsed),
            ),
        ),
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
        Ok(artifacts) => {
            // Only a hint: the list itself must not fail when a runtime directory is unreadable.
            let prepared = discover_ios_runtimes(paths).unwrap_or_default();
            emit_apple_list(&artifacts, &prepared, json, stdout, stderr)
        }
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

fn cmd_apple_remove(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let mut json = false;
    let mut no_wait = false;
    let mut hash: Option<String> = None;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            "--no-wait" => no_wait = true,
            other if other.starts_with('-') => {
                return fail_msg(
                    stderr,
                    &format!(
                        "unknown option '{other}'; usage: {PRODUCT_NAME} apple remove <hash> [--no-wait] [--json]"
                    ),
                );
            }
            other if hash.is_none() => hash = Some(other.to_owned()),
            extra => {
                return fail_msg(
                    stderr,
                    &format!(
                        "unexpected extra argument '{extra}'; usage: {PRODUCT_NAME} apple remove <hash> [--no-wait] [--json]"
                    ),
                );
            }
        }
    }
    let Some(hash_or_prefix) = hash else {
        return fail_msg(
            stderr,
            &format!("usage: {PRODUCT_NAME} apple remove <hash> [--no-wait] [--json]"),
        );
    };
    match remove_artifact_with_wait(paths, &hash_or_prefix, !no_wait) {
        Ok(removed) => {
            if json {
                return emit_json(&removed, stdout, stderr);
            }
            let prefix = removed.sha256.get(..12).unwrap_or(&removed.sha256);
            write_line(
                stdout,
                format_args!(
                    "Removed Apple artifact {prefix} ({})",
                    removed.original_filename
                ),
            );
            ExitCode::SUCCESS
        }
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

fn cmd_apple_stage_runtime(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let (hash_or_prefix, version, json) = match parse_stage_runtime_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    match stage_runtime_from_apple_store(paths, &hash_or_prefix, &version) {
        Ok(staged) => {
            if json {
                return emit_json(&staged, stdout, stderr);
            }
            let prefix = staged
                .artifact_sha256
                .get(..12)
                .unwrap_or(&staged.artifact_sha256);
            write_line(
                stdout,
                format_args!(
                    "Staged iOS {} runtime dir {} (ref {} -> {prefix})",
                    staged.runtime_version,
                    staged.runtime_dir.display(),
                    staged.reference_id,
                ),
            );
            write_line(
                stdout,
                format_args!(
                    "Note: '{PRODUCT_NAME} simctl runtime add <path-to-dmg>' is the primary interface for preparing and registering simulator runtimes."
                ),
            );
            ExitCode::SUCCESS
        }
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

fn parse_stage_runtime_args(args: &[String]) -> Result<(String, String, bool), String> {
    let mut json = false;
    let mut hash: Option<String> = None;
    let mut version: Option<String> = None;
    for arg in args {
        if arg == "--json" {
            json = true;
        } else if arg.starts_with('-') {
            return Err(format!(
                "unknown option '{arg}'; usage: {PRODUCT_NAME} apple stage-runtime <hash> <version> [--json]"
            ));
        } else if hash.is_none() {
            hash = Some(arg.clone());
        } else if version.is_none() {
            version = Some(arg.clone());
        } else {
            return Err(format!(
                "unexpected extra argument '{arg}'; usage: {PRODUCT_NAME} apple stage-runtime <hash> <version> [--json]"
            ));
        }
    }
    let (Some(dmg_hash), Some(runtime_version)) = (hash, version) else {
        return Err(format!(
            "usage: {PRODUCT_NAME} apple stage-runtime <hash> <version> [--json]"
        ));
    };
    Ok((dmg_hash, runtime_version, json))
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

/// Executes `xtoolbox setup [--engine podman|docker] [--ios-runtime <ver>] [--xcode <ver>] [--dry-run] [--allow-unverified] [--redo <step>] [--from-installer] [--json]`.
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
    if let Err(err) = reject_if_root(None) {
        return fail_msg(stderr, &err.to_string());
    }
    if flags.mode == SetupRunMode::DryRun {
        return run_setup_dry_run_cli(&flags, paths, stdout, stderr);
    }
    if let Err(err) = reject_if_macos_live_setup(None) {
        return fail_msg(stderr, &err.to_string());
    }
    if flags.xcode.is_some() || flags.allow_unverified {
        return fail_msg(
            stderr,
            "setup --xcode and --allow-unverified currently require --dry-run until live macOS provisioning lands",
        );
    }
    let mut ios_runtime = flags.ios_runtime;
    if !flags.json
        && ios_runtime.is_none()
        && io::stdin().is_terminal()
        && ToolboxConfig::load(paths)
            .ok()
            .and_then(|cfg| cfg.preferred_ios_runtime)
            .is_none()
    {
        ios_runtime =
            prompt_ios_runtime_choice(std::env::consts::ARCH, &mut io::stdin().lock(), stderr);
    }
    let mut install_mode = flags.install_mode;
    if !flags.json
        && install_mode == SetupInstallMode::VerifyOnly
        && io::stdin().is_terminal()
        && missing_recommended_setup_tools(paths)
        && prompt_install_setup_tools(&mut io::stdin().lock(), stderr)
    {
        install_mode = SetupInstallMode::InstallAndPull;
    }
    let user_home = DoctorContext::from_process(paths.clone()).user_home;
    let options = SetupOptions {
        redo: flags.redo,
        from_installer: flags.from_installer,
        install_mode,
        manifest_url: flags.manifest_url,
        manifest_pubkey: flags.manifest_pubkey,
        allow_loopback_http: flags.loopback == LoopbackPolicy::AllowLoopback,
        engine: flags.engine,
        ios_runtime,
        user_home,
        ..SetupOptions::default()
    };

    let result = if flags.json {
        run_setup(paths, &options, |_| {}).map_err(|err| err.to_string())
    } else {
        run_setup_with_progress(paths, &options, stderr)
    };
    match result {
        Ok(report) => emit_setup(&report, flags.json, stdout, stderr),
        Err(err) => fail_msg(stderr, &err),
    }
}

fn run_setup_dry_run_cli(
    flags: &SetupFlags,
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let ios_runtime = if cfg!(target_os = "macos") {
        flags.raw_ios_runtime.clone()
    } else {
        flags.ios_runtime.clone()
    };
    let options = SetupDryRunOptions {
        xcode_version: flags.xcode.clone(),
        ios_runtime,
        engine: flags.engine,
        allow_unverified: flags.allow_unverified,
        ..SetupDryRunOptions::default()
    };
    match plan_setup_dry_run(paths, &options) {
        Ok(report) => emit_setup_dry_run(&report, flags.json, stdout, stderr),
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
            "--no-wait" => flags.wait = LockWaitPolicy::NoWait,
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

fn parse_engine_value(raw: &str) -> Result<ContainerEngine, String> {
    ContainerEngine::parse(raw).ok_or_else(|| {
        format!("unknown container engine '{raw}' for --engine (expected podman or docker)")
    })
}

fn parse_xcode_version_value(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    validate_version_str(trimmed)
        .map_err(|err| format!("invalid Xcode version '{raw}' for --xcode: {err}"))?;
    Ok(trimmed.to_owned())
}

fn apply_setup_equals_flag(flags: &mut SetupFlags, arg: &str) -> Result<(), String> {
    if let Some(raw) = arg.strip_prefix("--engine=") {
        flags.engine = Some(parse_engine_value(raw)?);
    } else if let Some(raw) = arg.strip_prefix("--ios-runtime=") {
        flags.ios_runtime = Some(parse_ios_runtime_value(raw)?);
        flags.raw_ios_runtime = Some(raw.trim().to_owned());
    } else if let Some(raw) = arg.strip_prefix("--xcode=") {
        flags.xcode = Some(parse_xcode_version_value(raw)?);
    } else {
        return Err(format!("unknown option '{arg}' for setup"));
    }
    Ok(())
}

/// Allow room for a version, platform prefix and surrounding whitespace at the prompt.
const RUNTIME_CHOICE_BYTES_MAX: u64 = 128;

/// Renders arch-aware iOS Simulator runtime choices on `stderr` and reads one selection.
fn prompt_ios_runtime_choice(
    host_arch: &str,
    input: &mut dyn BufRead,
    stderr: &mut dyn Write,
) -> Option<String> {
    let choices = ios_runtime_choices_for_arch(host_arch);
    write_line(
        stderr,
        format_args!("[setup] select default iOS Simulator runtime for {host_arch}:"),
    );
    for (idx, choice) in choices.iter().enumerate() {
        let num = idx.saturating_add(1);
        let tag = if choice.recommended {
            " (Recommended)"
        } else {
            ""
        };
        write_line(
            stderr,
            format_args!("  [{num}] {}{tag} - {}", choice.label, choice.summary),
        );
    }
    write_raw(stderr, format_args!("Choice [1]: "));
    if let Err(_err) = stderr.flush() {}
    let mut line = Vec::new();
    input
        .take(RUNTIME_CHOICE_BYTES_MAX + 1)
        .read_until(b'\n', &mut line)
        .ok()?;
    if line.len() as u64 <= RUNTIME_CHOICE_BYTES_MAX
        && let Ok(text) = std::str::from_utf8(&line)
        && let Some(choice) = parse_runtime_choice(host_arch, text.trim(), &choices)
    {
        return Some(choice);
    }
    let default = recommended_ios_runtime_for_arch(host_arch).version;
    write_line(
        stderr,
        format_args!("[setup] warning: unrecognized choice, using recommended iOS {default}"),
    );
    Some(default)
}

fn parse_runtime_choice(
    host_arch: &str,
    picked: &str,
    choices: &[xtoolbox_core::xsim::IosRuntimeChoice],
) -> Option<String> {
    if picked.is_empty() {
        return Some(recommended_ios_runtime_for_arch(host_arch).version);
    }
    if let Ok(num) = picked.parse::<usize>()
        && let Some(choice) = num.checked_sub(1).and_then(|idx| choices.get(idx))
    {
        return Some(choice.version.clone());
    }
    if let Ok(normalized) = normalize_ios_runtime_preference(picked)
        && choices.iter().any(|choice| choice.version == normalized)
    {
        return Some(normalized);
    }
    None
}

fn parse_ios_runtime_value(raw: &str) -> Result<String, String> {
    normalize_ios_runtime_preference(raw)
        .map_err(|err| format!("invalid iOS runtime '{raw}' for --ios-runtime: {err}"))
}

fn parse_setup_args(args: &[String]) -> Result<SetupFlags, String> {
    let mut flags = SetupFlags::default();
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "--json" => flags.json = true,
            "--from-installer" => flags.from_installer = true,
            "--dry-run" => flags.mode = SetupRunMode::DryRun,
            "--allow-unverified" => flags.allow_unverified = true,
            "--install" => {
                if flags.install_mode == SetupInstallMode::VerifyOnly {
                    flags.install_mode = SetupInstallMode::InstallAndPull;
                }
            }
            "--no-pull" => {
                flags.install_mode = SetupInstallMode::InstallOnly;
            }
            "--allow-loopback-http" => flags.loopback = LoopbackPolicy::AllowLoopback,
            "--manifest-url" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--manifest-url requires a URL"))?;
                flags.manifest_url = Some(val.clone());
            }
            "--manifest-pubkey" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--manifest-pubkey requires a base64 key"))?;
                flags.manifest_pubkey = Some(val.clone());
            }
            "--engine" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--engine requires 'podman' or 'docker'"))?;
                flags.engine = Some(parse_engine_value(val)?);
            }
            "--ios-runtime" => {
                idx = idx.saturating_add(1);
                let val = args.get(idx).ok_or_else(|| {
                    String::from("--ios-runtime requires a version such as 26.5 or 27.x")
                })?;
                flags.ios_runtime = Some(parse_ios_runtime_value(val)?);
                flags.raw_ios_runtime = Some(val.trim().to_owned());
            }
            "--xcode" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--xcode requires a version such as 26.6"))?;
                flags.xcode = Some(parse_xcode_version_value(val)?);
            }
            "--redo" => {
                idx = idx.saturating_add(1);
                let val = args.get(idx).ok_or_else(|| {
                    String::from(
                        "--redo requires a step (doctor|components|container_engine|shell|apple|apple_login|verify)",
                    )
                })?;
                flags.redo = Some(
                    SetupStep::parse(val)
                        .ok_or_else(|| format!("unknown setup step '{val}' for --redo"))?,
                );
            }
            _ => apply_setup_equals_flag(&mut flags, arg)?,
        }
        idx = idx.saturating_add(1);
    }
    Ok(flags)
}

fn missing_recommended_setup_tools(paths: &ToolboxPaths) -> bool {
    let store = ComponentStore::new(paths);
    [
        ComponentId::Xtool,
        ComponentId::Swift,
        ComponentId::Xdev,
        ComponentId::Xsim,
    ]
    .into_iter()
    .any(|id| !matches!(store.active_version(id), Ok(Some(_))))
}

fn prompt_install_setup_tools(input: &mut dyn BufRead, stderr: &mut dyn Write) -> bool {
    write_raw(
        stderr,
        format_args!(
            "[setup] Install/update xtool, swift, xdev, xsim and pull xsim runtime image? [Y/n]: "
        ),
    );
    drop(stderr.flush());
    let mut line = Vec::new();
    if input
        .take(RUNTIME_CHOICE_BYTES_MAX + 1)
        .read_until(b'\n', &mut line)
        .is_err()
    {
        return false;
    }
    let trimmed = String::from_utf8_lossy(&line).trim().to_ascii_lowercase();
    trimmed.is_empty() || matches!(trimmed.as_str(), "y" | "yes")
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

fn prompt_source_delete(source_path: &Path, stderr: &mut dyn Write) -> bool {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return false;
    }
    write_raw(
        stderr,
        format_args!(
            "{PRODUCT_NAME}: verified cross-FS copy complete; delete source '{}'? [y/N]: ",
            source_path.display()
        ),
    );
    if let Err(_err) = stderr.flush() {}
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
    write_line(
        stdout,
        format_args!(
            "Imported {} ({}, version {ver}, {}) -> {prefix}",
            outcome.record.original_filename,
            outcome.record.kind.as_str(),
            format_bytes_human(outcome.record.bytes),
        ),
    );
    let next_step = match outcome.record.kind {
        AppleArtifactKind::XcodeXip => {
            format!("{PRODUCT_NAME} apple install-sdk {prefix}")
        }
        AppleArtifactKind::SimulatorRuntimeDmg => {
            format!(
                "{PRODUCT_NAME} simctl runtime add {}",
                outcome.blob_path.display()
            )
        }
    };
    write_line(stdout, format_args!("Next step: {next_step}"));
    if outcome.source_deletion_pending {
        write_line(
            stderr,
            format_args!(
                "{PRODUCT_NAME}: source file was preserved after cross-FS verification (pass --yes to delete automatically)"
            ),
        );
    }
    ExitCode::SUCCESS
}

fn emit_apple_list(
    artifacts: &[AppleArtifactRecord],
    prepared: &[PreparedRuntimeInfo],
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
        write_line(stdout, format_args!("No Apple artifacts in store."));
        return ExitCode::SUCCESS;
    }
    for rec in artifacts {
        let prefix = rec.sha256.get(..12).unwrap_or(&rec.sha256);
        let ver = rec.version.as_deref().unwrap_or("unknown");
        write_line(
            stdout,
            format_args!(
                "{prefix}  {:<21}  {ver:<10}  {:>10}  refs={}  {}",
                rec.kind.as_str(),
                format_bytes_human(rec.bytes),
                rec.references.len(),
                rec.original_filename
            ),
        );
    }
    for rec in artifacts {
        if is_unneeded_runtime_dmg(rec, prepared) {
            write_line(
                stdout,
                format_args!(
                    "Recommended: delete {} to free {} with '{PRODUCT_NAME} apple remove {}'. The simulator and later xsim updates work without it.",
                    rec.original_filename,
                    format_bytes_human(rec.bytes),
                    rec.sha256.get(..12).unwrap_or(&rec.sha256)
                ),
            );
        }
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
    write_line(
        stdout,
        format_args!("{PRODUCT_NAME} doctor ({}-{})", report.os, report.arch),
    );
    for check in &report.checks {
        let tag = match check.status {
            CheckStatus::Ok => "OK",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        };
        write_line(
            stdout,
            format_args!("  [{tag:<4}] {:<22} {}", check.id, check.summary),
        );
        if matches!(check.status, CheckStatus::Warn | CheckStatus::Fail)
            && !check.detail.trim().is_empty()
        {
            write_line(stdout, format_args!("  -> {}", check.detail.trim()));
        }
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
    write_line(
        stdout,
        format_args!(
            "{PRODUCT_NAME} setup {state_label} ({} steps recorded)",
            report.state.steps.len()
        ),
    );
    status
}

fn emit_setup_dry_run(
    report: &SetupDryRunReport,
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
    if !report.ok {
        if let Some(err) = &report.macos_error {
            write_line(
                stderr,
                format_args!("{PRODUCT_NAME} setup --dry-run: {}", err.message),
            );
            for step in &err.remediation {
                write_line(stderr, format_args!("  remediation: {step}"));
            }
        } else {
            write_line(
                stderr,
                format_args!("{PRODUCT_NAME} setup --dry-run failed"),
            );
        }
        return status;
    }
    write_line(
        stdout,
        format_args!(
            "{PRODUCT_NAME} setup --dry-run ({}-{}, matrix seq {}):",
            report.os, report.arch, report.matrix_sequence
        ),
    );
    for (idx, step) in report.planned_steps.iter().enumerate() {
        let num = idx.saturating_add(1);
        write_line(stdout, format_args!("  [{num}] {step}"));
    }
    if let Some(plan) = &report.macos_plan {
        for warn in &plan.warnings {
            write_line(
                stderr,
                format_args!("{PRODUCT_NAME} warning: {}", warn.message),
            );
        }
    }
    status
}

fn run_setup_with_progress(
    paths: &ToolboxPaths,
    options: &SetupOptions,
    stderr: &mut dyn Write,
) -> Result<SetupReport, String> {
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};
    // Bound queued events and heartbeat work even if a child stops producing output.
    const INTERVAL: Duration = Duration::from_secs(10);
    const UPDATES_MAX: usize = 8_640; // One day at ten-second intervals.
    std::thread::scope(|scope| {
        let (send, receive) = sync_channel(1);
        let worker = std::thread::Builder::new()
            .spawn_scoped(scope, move || {
                run_setup(paths, options, |event| drop(send.send(event.clone())))
            })
            .map_err(|err| err.to_string())?;
        let mut current = None;
        for _ in 0..UPDATES_MAX {
            match receive.recv_timeout(INTERVAL) {
                Ok(event) => {
                    print_setup_event(&event, stderr);
                    current = Some((event, Instant::now()));
                }
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    if let Some((task, since)) = &current {
                        print_setup_wait(task, since.elapsed(), stderr);
                    }
                }
            }
        }
        drop(receive);
        worker
            .join()
            .map_err(|_| String::from("Setup worker stopped unexpectedly"))?
            .map_err(|err| err.to_string())
    })
}

fn print_setup_wait(task: &SetupEvent, elapsed: Duration, stderr: &mut dyn Write) {
    let label = match task {
        SetupEvent::StepStarted { step } => step.as_str(),
        SetupEvent::Progress { detail } => detail,
        _ => "Checking setup state",
    };
    write_line(
        stderr,
        format_args!("[setup] {label} · {}s elapsed", elapsed.as_secs()),
    );
}

fn print_setup_event(event: &SetupEvent, stderr: &mut dyn Write) {
    match event {
        SetupEvent::Progress { detail } => write_line(stderr, format_args!("[setup] {detail}")),
        SetupEvent::StepStarted { step } => {
            write_line(stderr, format_args!("[setup] running {}", step.as_str()));
        }
        SetupEvent::StepSkipped { step, reason } => {
            write_line(
                stderr,
                format_args!("[setup] skipped {}: {reason}", step.as_str()),
            );
        }
        SetupEvent::StepCompleted { step, detail } => {
            write_line(
                stderr,
                format_args!("[setup] completed {}: {detail}", step.as_str()),
            );
        }
        SetupEvent::StepFailed { step, message } => {
            write_line(
                stderr,
                format_args!("[setup] failed {}: {message}", step.as_str()),
            );
        }
        SetupEvent::ActionRequired { step, instruction } => {
            write_line(
                stderr,
                format_args!(
                    "[setup] action required for {}: {instruction}",
                    step.as_str()
                ),
            );
        }
    }
}

fn emit_json<T: Serialize>(value: &T, stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(rendered) => {
            write_line(stdout, format_args!("{rendered}"));
            ExitCode::SUCCESS
        }
        Err(err) => fail_msg(stderr, &format!("failed to serialize JSON output: {err}")),
    }
}

fn fail_msg(stderr: &mut dyn Write, message: &str) -> ExitCode {
    write_line(stderr, format_args!("{PRODUCT_NAME}: {message}"));
    ExitCode::from(EXIT_UNAVAILABLE)
}

fn cmd_apple_prune(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    use crate::commands::{CleanupScope, confirm_cleanup_action, parse_cleanup_options};

    let Some(opts) = (match parse_cleanup_options(args, CleanupScope::ApplePrune) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    }) else {
        write_line(
            stdout,
            format_args!(
                "usage: {PRODUCT_NAME} apple prune --partials [--dry-run] [-y|--yes] [--no-wait] [--json]"
            ),
        );
        return ExitCode::SUCCESS;
    };
    let preview = match prune_apple_partials(paths, CleanupMode::DryRun) {
        Ok(report) => report,
        Err(err) => return fail_msg(stderr, &err.to_string()),
    };
    if opts.mode == CleanupMode::DryRun {
        return emit_apple_prune_report(&preview, opts.json, stdout, stderr);
    }
    if preview.removed_count > 0 {
        match confirm_cleanup_action(
            "apple prune",
            preview.removed_count,
            &preview.reclaimed_human,
            opts.confirm,
            opts.json,
            stderr,
        ) {
            Ok(true) => {}
            Ok(false) => {
                write_line(
                    stderr,
                    format_args!("{PRODUCT_NAME}: apple prune aborted; no partial files deleted."),
                );
                return ExitCode::SUCCESS;
            }
            Err(msg) => return fail_msg(stderr, &msg),
        }
    }
    match prune_apple_partials(paths, CleanupMode::Apply) {
        Ok(report) => emit_apple_prune_report(&report, opts.json, stdout, stderr),
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

fn emit_apple_prune_report(
    report: &PrunePartialsReport,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(report, stdout, stderr);
    }
    let verb = if report.dry_run {
        "Would prune"
    } else {
        "Pruned"
    };
    write_line(
        stdout,
        format_args!(
            "{verb} {} partial transfer(s) ({}).",
            report.removed_count, report.reclaimed_human
        ),
    );
    for entry in &report.entries {
        write_line(
            stdout,
            format_args!(
                "  {:>10}  {} ({})",
                entry.human,
                entry.path.display(),
                entry.reason
            ),
        );
    }
    if report.skipped_active_count > 0 {
        write_line(
            stderr,
            format_args!(
                "{PRODUCT_NAME}: skipped {} active locked download(s)",
                report.skipped_active_count
            ),
        );
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;
    use xtoolbox_core::apple_auth::KeyringProbeEnv;
    use xtoolbox_core::paths::EnvSnapshot;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).into()).collect()
    }

    fn fixture_paths(dir: &TempDir) -> ToolboxPaths {
        ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap()
    }

    fn keyring_for_fixture(dir: &TempDir, address: Option<String>) -> OsKeyring {
        OsKeyring::new(
            KeyringProbeEnv {
                os: "linux".into(),
                dbus_session_bus_address: address,
                xdg_runtime_dir: None,
            },
            Some(dir.path().as_os_str().to_os_string()),
        )
    }

    fn loopback_endpoints(url: &str) -> AppleEndpoints<'_> {
        AppleEndpoints {
            simulator_index: url,
            developer_downloads: url,
            idmsa: url,
            allow_loopback_http: true,
            ..AppleEndpoints::default()
        }
    }

    fn run_fixture_online(
        command: &str,
        args: &[&str],
        paths: &ToolboxPaths,
        keyring: &OsKeyring,
        endpoints: &AppleEndpoints<'_>,
    ) -> (serde_json::Value, String) {
        let mut args = strings(args);
        args.push("--json".into());
        let flags = parse_apple_online_flags(command, &args).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let status = run_apple_online(
            command,
            &flags,
            paths,
            keyring,
            endpoints,
            &mut stdout,
            &mut stderr,
        );
        let stderr = String::from_utf8(stderr).unwrap();
        assert_eq!(status, ExitCode::SUCCESS, "{stderr}");
        assert!(!stderr.contains("mock-private"));
        assert!(!String::from_utf8_lossy(&stdout).contains("mock-private"));
        (serde_json::from_slice(&stdout).unwrap(), stderr)
    }

    #[test]
    fn login_rejects_stdin_secret_flags_when_input_is_a_terminal() {
        for flag in ["--password-stdin", "--code-stdin"] {
            let flags =
                parse_apple_online_flags("login", &strings(&[flag, "--ephemeral"])).unwrap();
            let dir = TempDir::new().unwrap();
            let keyring = keyring_for_fixture(&dir, None);
            let mut stdin = b"test-private\n".as_slice();
            let mut stderr = Vec::new();
            let err = apple_login_with_input(
                &flags,
                &keyring,
                &AppleEndpoints::default(),
                true,
                || Ok(&mut stdin),
                &mut stderr,
            )
            .unwrap_err();
            assert!(err.contains("terminal"));
            assert_eq!(stdin, b"test-private\n");
            assert_eq!(stderr, [] as [u8; 0]);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn loopback_login_status_and_logout_via_secret_service() {
        use std::os::unix::net::UnixListener;
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("bus");
        let _bus = UnixListener::bind(&socket).unwrap();
        let paths = fixture_paths(&dir);
        let keyring = keyring_for_fixture(&dir, Some(format!("unix:path={}", socket.display())));
        let script = format!(
            r#"#!/bin/sh
cd '{}'
case "$1:$5" in
    lookup:__xtoolbox_probe__) exit 1 ;;
    store:*) /bin/cat > session ;;
    lookup:*) test -f session && /bin/cat session ;;
    clear:*) /bin/rm -f session ;;
esac
"#,
            dir.path().display()
        );
        mock_executable(&dir.path().join("secret-tool"), &script);
        let (url, server) = idmsa_fixture_server();
        let endpoints = loopback_endpoints(&url);
        let account = ["--account", "dev@example.test"];
        let flags = parse_apple_online_flags(
            "login",
            &strings(&[account[0], account[1], "--password-stdin"]),
        )
        .unwrap();
        let mut input = b"test-private\n123456\n".as_slice();
        let mut stderr = Vec::new();
        let login = apple_login_with_input(
            &flags,
            &keyring,
            &endpoints,
            false,
            || Ok(&mut input),
            &mut stderr,
        )
        .unwrap();
        let json = serde_json::to_value(&login).unwrap();
        assert_eq!(json["persisted_in_keyring"], true);
        assert_eq!(json["cookies"]["myacinfo"], true);
        assert_eq!(stderr, [] as [u8; 0]);
        assert!(
            !serde_json::to_string(&login)
                .unwrap()
                .contains("mock-private")
        );
        server.join().unwrap();

        let status = || run_fixture_online("status", &account, &paths, &keyring, &endpoints).0;
        assert_eq!(status()["has_session"], true);
        run_fixture_online("logout", &account, &paths, &keyring, &endpoints);
        assert_eq!(status()["has_session"], false);
    }

    fn synthetic_dmg(version: &str, body: &[u8]) -> Vec<u8> {
        let plist = format!(
            "<plist><dict><key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>"
        );
        let mut trailer = [0u8; 512];
        trailer[0..4].copy_from_slice(b"koly");
        trailer[4..8].copy_from_slice(&4u32.to_be_bytes());
        trailer[8..12].copy_from_slice(&512u32.to_be_bytes());
        trailer[216..224].copy_from_slice(&(body.len() as u64).to_be_bytes());
        trailer[224..232].copy_from_slice(&(plist.len() as u64).to_be_bytes());

        let mut out = Vec::with_capacity(body.len() + plist.len() + 512);
        out.extend_from_slice(body);
        out.extend_from_slice(plist.as_bytes());
        out.extend_from_slice(&trailer);
        out
    }

    #[cfg(target_os = "linux")]
    fn mock_executable(path: &Path, script: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn accept_fixture_stream(
        listener: &std::net::TcpListener,
        deadline: Instant,
    ) -> std::net::TcpStream {
        loop {
            match listener.accept() {
                Ok((stream, _)) => return stream,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "fixture request timed out");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("{err}"),
            }
        }
    }

    fn read_fixture_request(stream: &mut std::net::TcpStream) -> (String, Vec<u8>) {
        use std::io::{BufRead as _, BufReader, Read as _};
        // macOS can pass the listener's nonblocking mode to the accepted socket.
        stream.set_nonblocking(false).unwrap();
        let mut reader = BufReader::new(stream);
        let mut headers = String::new();
        let mut length = 0;
        for _ in 0..64 {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
            headers.push_str(&line);
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        (headers, body)
    }

    fn fixture_server(
        requests: usize,
        mut respond: impl FnMut(&str, &[u8]) -> (String, Vec<u8>) + Send + 'static,
    ) -> (String, std::thread::JoinHandle<()>) {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let thread = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            for _ in 0..requests {
                let mut stream = accept_fixture_stream(&listener, deadline);
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let (headers, body) = read_fixture_request(&mut stream);
                let (response, body) = respond(&headers, &body);
                write!(stream, "{response}\r\nConnection: close\r\n\r\n").unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        (url, thread)
    }

    #[cfg(target_os = "linux")]
    fn idmsa_fixture_server() -> (String, std::thread::JoinHandle<()>) {
        fixture_server(3, |headers, body| {
            if headers.starts_with("POST /signin ") {
                assert!(body.windows(12).any(|window| window == b"test-private"));
                return ("HTTP/1.1 409 Conflict\r\nX-Apple-ID-Session-Id: mock-id\r\nscnt: mock-scnt\r\nContent-Length: 0".into(), vec![]);
            }
            if headers.starts_with("POST /verify/trusteddevice/securitycode ") {
                assert!(body.windows(6).any(|window| window == b"123456"));
                return (
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0".into(),
                    vec![],
                );
            }
            assert!(headers.starts_with("GET /2sv/trust "));
            ("HTTP/1.1 200 OK\r\nSet-Cookie: myacinfo=mock-private-cookie; Path=/\r\nContent-Length: 0".into(), vec![])
        })
    }

    fn spawn_digestless_runtime_server(dmg: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
        let bytes = dmg.len();
        fixture_server(8, move |headers, _| {
            let body = if headers.starts_with("GET /index ") {
                let host = headers
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("Host: ")
                            .or_else(|| line.strip_prefix("host: "))
                    })
                    .unwrap();
                format!(
                    "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>downloadables</key><array><dict>\
                    <key>name</key><string>iOS 18.2 Simulator Runtime</string><key>platform</key><string>com.apple.platform.iphoneos</string>\
                    <key>identifier</key><string>ios-18.2</string><key>source</key><string>http://{host}/runtime.dmg?ticket=mock-private</string>\
                    <key>fileSize</key><integer>{bytes}</integer><key>version</key><string>18.2</string></dict>\
                    <dict><key>name</key><string>iOS 19.0 Simulator Runtime</string><key>platform</key><string>iOS</string>\
                    <key>identifier</key><string>ios-19.0</string><key>downloadMethod</key><string>mobileAsset</string>\
                    <key>version</key><string>19.0</string></dict></array></dict></plist>"
                )
                .into_bytes()
            } else {
                assert!(headers.contains("/runtime.dmg?ticket=mock-private "));
                dmg.clone()
            };
            let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}", body.len());
            (
                response,
                if headers.starts_with("HEAD ") {
                    Vec::new()
                } else {
                    body
                },
            )
        })
    }

    #[test]
    fn cli_apple_catalog_and_download_commits_a_digestless_runtime() {
        use sha2::{Digest as _, Sha256};
        let dir = TempDir::new().unwrap();
        let dmg = synthetic_dmg("18.2", b"test-dmg");
        let sha = format!("{:x}", Sha256::digest(&dmg));
        let (url, server) = spawn_digestless_runtime_server(dmg);
        let paths = fixture_paths(&dir);
        let keyring = keyring_for_fixture(&dir, None);
        let index = format!("{url}/index");
        let endpoints = loopback_endpoints(&index);
        let (listed, stderr) = run_fixture_online(
            "catalog",
            &["--account", "dev@example.test"],
            &paths,
            &keyring,
            &endpoints,
        );
        assert_eq!(listed["entries"][0]["id"], "ios-19.0");
        assert_eq!(listed["mobile_asset_count"], 1);
        assert_eq!(listed["direct_downloadable_count"], 1);
        assert!(!stderr.contains("Skipping Xcode"));
        let (downloaded, _) =
            run_fixture_online("download", &["latest"], &paths, &keyring, &endpoints);
        assert_eq!(downloaded["import"]["record"]["sha256"], sha);
        assert!(Path::new(downloaded["import"]["blob_path"].as_str().unwrap()).is_file());
        assert_eq!(fs::read_dir(paths.downloads_dir()).unwrap().count(), 0);

        let account_args = strings(&["--account", "dev@example.test"]);
        let flags = parse_apple_online_flags("catalog", &account_args).unwrap();
        let mut stderr = Vec::new();
        load_apple_catalog(
            &flags,
            &paths,
            &keyring,
            &endpoints,
            CatalogKind::All,
            &mut stderr,
        )
        .unwrap();
        assert!(String::from_utf8_lossy(&stderr).contains("Skipping Xcode"));
        stderr.clear();
        let flags = parse_apple_online_flags("download", &strings(&["latest"])).unwrap();
        apple_download(&flags, &keyring, &endpoints, &paths, &mut stderr).unwrap();
        assert!(
            String::from_utf8(stderr)
                .unwrap()
                .contains("newer MobileAsset")
        );
        server.join().unwrap();
    }

    fn b64url_encode(data: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            }
        }
        out
    }

    fn jws_pallas_body(base_url: &str, dmg_len: usize, universal_sha: &str) -> Vec<u8> {
        let arm64_sha = "1".repeat(64);
        let payload = serde_json::json!({
            "Assets": [
                {
                    "__BaseURL": format!("{base_url}/cdn/"),
                    "__RelativePath": "iOS_26.2_arm64.dmg",
                    "OSVersion": "26.2",
                    "Build": "23C50",
                    "SupportedArchitectures": ["arm64"],
                    "_DownloadSize": dmg_len,
                    "_Measurement": arm64_sha,
                    "_MeasurementAlgorithm": "SHA-256"
                },
                {
                    "__BaseURL": format!("{base_url}/cdn/"),
                    "__RelativePath": "iOS_26.2_universal.dmg",
                    "OSVersion": "26.2",
                    "Build": "23C51",
                    "SupportedArchitectures": ["arm64", "x86_64"],
                    "_DownloadSize": dmg_len,
                    "_Measurement": universal_sha,
                    "_MeasurementAlgorithm": "SHA-256"
                }
            ]
        });
        let hdr = b64url_encode(br#"{"alg":"ES256"}"#);
        let body = b64url_encode(&serde_json::to_vec(&payload).unwrap());
        format!("{hdr}.{body}.mock-sig").into_bytes()
    }

    fn pallas_simulator_plist() -> &'static [u8] {
        br#"<?xml version="1.0"?><plist version="1.0"><dict><key>downloadables</key><array><dict>
            <key>name</key><string>iOS 26.2 Simulator Runtime</string>
            <key>platform</key><string>iOS</string>
            <key>identifier</key><string>ios-26.2</string>
            <key>downloadMethod</key><string>mobileAsset</string>
            <key>architectures</key><array><string>arm64</string><string>x86_64</string></array>
            <key>version</key><string>26.2</string>
        </dict></array></dict></plist>"#
    }

    #[test]
    fn cli_apple_catalog_filters_by_arch_and_platform() {
        let dir = TempDir::new().unwrap();
        let paths = fixture_paths(&dir);
        let keyring = keyring_for_fixture(&dir, None);
        let plist = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>downloadables</key><array>
            <dict><key>name</key><string>iOS 26.2 Universal</string><key>platform</key><string>iOS</string><key>identifier</key><string>ios-univ</string><key>downloadMethod</key><string>mobileAsset</string><key>architectures</key><array><string>arm64</string><string>x86_64</string></array><key>version</key><string>26.2</string></dict>
            <dict><key>name</key><string>iOS 26.2 Arm64 Only</string><key>platform</key><string>iOS</string><key>identifier</key><string>ios-arm64</string><key>downloadMethod</key><string>mobileAsset</string><key>architectures</key><array><string>arm64</string></array><key>version</key><string>26.2</string></dict>
            <dict><key>name</key><string>tvOS 26.2</string><key>platform</key><string>tvOS</string><key>identifier</key><string>tvos-univ</string><key>downloadMethod</key><string>mobileAsset</string><key>architectures</key><array><string>arm64</string><string>x86_64</string></array><key>version</key><string>26.2</string></dict>
        </array></dict></plist>"#.to_vec();
        let (url, server) = fixture_server(2, move |_, _| {
            (
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}", plist.len()),
                plist.clone(),
            )
        });
        let index_url = format!("{url}/index");
        let endpoints = loopback_endpoints(&index_url);
        let (univ_ios, _) = run_fixture_online(
            "catalog",
            &["--arch", "universal", "--platform", "ios"],
            &paths,
            &keyring,
            &endpoints,
        );
        assert_eq!(univ_ios["entries"].as_array().unwrap().len(), 1);
        assert_eq!(univ_ios["entries"][0]["id"], "ios-univ");

        let (all_arm64, _) = run_fixture_online(
            "catalog",
            &["--arch", "arm64"],
            &paths,
            &keyring,
            &endpoints,
        );
        assert_eq!(all_arm64["entries"].as_array().unwrap().len(), 3);
        server.join().unwrap();
    }

    const ARCHIVE_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    fn archive_fixture(
        key: &'static str,
        corrupt_digest: bool,
    ) -> (String, std::thread::JoinHandle<()>) {
        use sha2::{Digest as _, Sha256};

        let archive = include_bytes!("../../xtoolbox-core/src/apple_archive/fixtures/nested.bin");
        let sha = if corrupt_digest {
            "f".repeat(64)
        } else {
            format!("{:x}", Sha256::digest(archive))
        };
        fixture_server(4, move |headers, _| {
            if headers.starts_with("GET /index ") {
                let body = pallas_simulator_plist().to_vec();
                return (
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}", body.len()),
                    body,
                );
            }
            if headers.starts_with("POST /v2/assets ") {
                let host = headers
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("Host: ")
                            .or_else(|| l.strip_prefix("host: "))
                    })
                    .unwrap();
                let payload = serde_json::json!({"Assets": [{
                    "url": format!("http://{host}/runtime.aar"),
                    "AssetFormat": "AppleArchive",
                    "ArchiveDecryptionKey": key,
                    "SimulatorVersion": "26.2",
                    "Build": "23C51",
                    "Architectures": ["x86_64", "arm64"],
                    "_DownloadSize": archive.len(),
                    "_MeasurementAlgorithm": "SHA-1",
                    "_Measurement-SHA256": sha,
                    "_UnarchivedSize": 30_512
                }]});
                let body = serde_json::to_vec(&payload).unwrap();
                return (
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}", body.len()),
                    body,
                );
            }
            assert!(headers.contains("/runtime.aar "));
            let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}", archive.len());
            let body = if headers.starts_with("HEAD ") {
                Vec::new()
            } else {
                archive.to_vec()
            };
            (hdr, body)
        })
    }

    #[test]
    fn cli_apple_download_archive_commits_only_the_dmg_and_redacts_the_key() {
        use sha2::{Digest as _, Sha256};
        let dir = TempDir::new().unwrap();
        let paths = fixture_paths(&dir);
        let keyring = keyring_for_fixture(&dir, None);
        let (url, server) = archive_fixture(ARCHIVE_KEY, false);
        let index_url = format!("{url}/index");
        let pallas_url = format!("{url}/v2/assets");
        let mut endpoints = loopback_endpoints(&index_url);
        endpoints.pallas_assets = &pallas_url;
        endpoints.mobile_asset_available_bytes_override = Some(25 * 1024 * 1024 * 1024);

        let (dl, stderr) = run_fixture_online(
            "download",
            &["26.2", "--arch", "universal"],
            &paths,
            &keyring,
            &endpoints,
        );
        assert!(!dl.to_string().contains(ARCHIVE_KEY));
        assert!(!stderr.contains(ARCHIVE_KEY));
        let events = stderr
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|item| item["event"] == "extracting")
            .collect::<Vec<_>>();
        assert_eq!(events.first().unwrap()["extracted_bytes"], 0);
        assert_eq!(events.last().unwrap()["extracted_bytes"], 30512);
        assert!(events.iter().all(|event| event["total_bytes"] == 30512));
        let mut expected = b"abc123".repeat(5000);
        expected.extend(b"koly\0\0\0\x04\0\0\x02\0");
        expected.extend([0; 500]);
        assert_eq!(
            dl["import"]["record"]["sha256"],
            format!("{:x}", Sha256::digest(&expected))
        );
        assert_eq!(
            fs::read(dl["import"]["blob_path"].as_str().unwrap()).unwrap(),
            expected
        );
        assert_eq!(
            fs::read_dir(paths.apple_downloads_dir()).unwrap().count(),
            0
        );
        server.join().unwrap();
    }

    #[test]
    fn cli_archive_rejects_wrong_key_and_corrupt_measurement_before_commit() {
        let wrong_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        for (key, bad_digest, reason) in [
            (wrong_key, false, "authentication failed"),
            (ARCHIVE_KEY, true, "SHA-256 mismatch"),
        ] {
            let dir = TempDir::new().unwrap();
            let paths = fixture_paths(&dir);
            let keyring = keyring_for_fixture(&dir, None);
            let (url, server) = archive_fixture(key, bad_digest);
            let index_url = format!("{url}/index");
            let pallas_url = format!("{url}/v2/assets");
            let mut endpoints = loopback_endpoints(&index_url);
            endpoints.pallas_assets = &pallas_url;
            endpoints.mobile_asset_available_bytes_override = Some(25 * 1024 * 1024 * 1024);
            let flags = parse_apple_online_flags(
                "download",
                &strings(&["26.2", "--arch", "universal", "--json"]),
            )
            .unwrap();
            let mut stderr = Vec::new();
            let mut stdout = Vec::new();
            let status = run_apple_online(
                "download",
                &flags,
                &paths,
                &keyring,
                &endpoints,
                &mut stdout,
                &mut stderr,
            );
            assert_ne!(status, ExitCode::SUCCESS);
            assert_eq!(stdout.len(), 0);
            let message = String::from_utf8(stderr).unwrap();
            assert!(!message.contains(key));
            assert!(message.contains(reason), "{message}");
            assert_eq!(list_artifacts(&paths).unwrap().len(), 0);
            server.join().unwrap();
        }
    }

    #[test]
    fn cli_apple_download_mobile_asset_jws_succeeds_without_apple_id() {
        use sha2::{Digest as _, Sha256};
        let dir = TempDir::new().unwrap();
        let paths = fixture_paths(&dir);
        let keyring = keyring_for_fixture(&dir, None);
        let dmg = synthetic_dmg("26.2", b"universal-mobileasset-dmg");
        let sha = format!("{:x}", Sha256::digest(&dmg));
        let dmg_len = dmg.len();
        let (url, server) = fixture_server(4, move |headers, _| {
            if headers.starts_with("GET /index ") {
                let body = pallas_simulator_plist().to_vec();
                return (
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}", body.len()),
                    body,
                );
            }
            if headers.starts_with("POST /v2/assets ") {
                let host = headers
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("Host: ")
                            .or_else(|| l.strip_prefix("host: "))
                    })
                    .unwrap();
                let jws = jws_pallas_body(&format!("http://{host}"), dmg_len, &sha);
                return (
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}", jws.len()),
                    jws,
                );
            }
            assert!(headers.contains("/cdn/iOS_26.2_universal.dmg "));
            let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}", dmg.len());
            let body = if headers.starts_with("HEAD ") {
                Vec::new()
            } else {
                dmg.clone()
            };
            (hdr, body)
        });
        let index_url = format!("{url}/index");
        let pallas_url = format!("{url}/v2/assets");
        let mut endpoints = loopback_endpoints(&index_url);
        endpoints.pallas_assets = &pallas_url;
        endpoints.mobile_asset_available_bytes_override = Some(25 * 1024 * 1024 * 1024);

        let (dl, _) = run_fixture_online(
            "download",
            &["26.2", "--arch", "universal"],
            &paths,
            &keyring,
            &endpoints,
        );
        assert_eq!(
            dl["import"]["record"]["sha256"],
            format!(
                "{:x}",
                Sha256::digest(synthetic_dmg("26.2", b"universal-mobileasset-dmg"))
            )
        );
        assert!(Path::new(dl["import"]["blob_path"].as_str().unwrap()).is_file());
        server.join().unwrap();
    }

    #[test]
    fn cli_apple_download_mobile_asset_refuses_low_disk_and_tampered_digest() {
        let dir = TempDir::new().unwrap();
        let paths = fixture_paths(&dir);
        let keyring = keyring_for_fixture(&dir, None);
        let dmg = synthetic_dmg("26.2", b"tamper-check");
        let bad_sha = "f".repeat(64);
        let dmg_len = dmg.len();
        let (url, server) = fixture_server(6, move |headers, _| {
            if headers.starts_with("GET /index ") {
                let body = pallas_simulator_plist().to_vec();
                return (
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}", body.len()),
                    body,
                );
            }
            if headers.starts_with("POST /v2/assets ") {
                let host = headers
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("Host: ")
                            .or_else(|| l.strip_prefix("host: "))
                    })
                    .unwrap();
                let jws = jws_pallas_body(&format!("http://{host}"), dmg_len, &bad_sha);
                return (
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}", jws.len()),
                    jws,
                );
            }
            let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}", dmg.len());
            let body = if headers.starts_with("HEAD ") {
                Vec::new()
            } else {
                dmg.clone()
            };
            (hdr, body)
        });
        let index_url = format!("{url}/index");
        let pallas_url = format!("{url}/v2/assets");
        let mut endpoints = loopback_endpoints(&index_url);
        endpoints.pallas_assets = &pallas_url;
        endpoints.mobile_asset_available_bytes_override = Some(19 * 1024 * 1024 * 1024);

        let flags =
            parse_apple_online_flags("download", &strings(&["26.2", "--arch", "universal"]))
                .unwrap();
        let low_err =
            apple_download(&flags, &keyring, &endpoints, &paths, &mut Vec::new()).unwrap_err();
        assert!(low_err.contains("insufficient disk space"));
        assert_eq!(list_artifacts(&paths).unwrap().len(), 0);

        endpoints.mobile_asset_available_bytes_override = Some(25 * 1024 * 1024 * 1024);
        let bad_err =
            apple_download(&flags, &keyring, &endpoints, &paths, &mut Vec::new()).unwrap_err();
        assert!(
            bad_err.contains("SHA-256 mismatch"),
            "unexpected err: {bad_err}"
        );
        assert_eq!(list_artifacts(&paths).unwrap().len(), 0);
        server.join().unwrap();
    }

    #[test]
    fn setup_progress_names_the_task_and_elapsed_time() {
        let mut stderr = Vec::new();
        let task = SetupEvent::Progress {
            detail: String::from("Installing swift"),
        };
        print_setup_event(&task, &mut stderr);
        print_setup_wait(&task, Duration::from_secs(30), &mut stderr);
        let text = String::from_utf8(stderr).unwrap();
        assert!(text.contains("Installing swift"));
        assert!(text.contains("30s"));
        assert!(!text.contains("completed"));
    }

    #[test]
    fn parse_setup_args_and_interactive_ios_runtime_prompt() {
        let parsed = parse_setup_args(&strings(&["--ios-runtime", "26.5", "--json"])).unwrap();
        assert_eq!(parsed.ios_runtime.as_deref(), Some("26.5"));
        assert!(parsed.json);

        let eq_parsed = parse_setup_args(&strings(&["--ios-runtime=27.x"])).unwrap();
        assert_eq!(eq_parsed.ios_runtime.as_deref(), Some("27.0"));
        assert_eq!(eq_parsed.raw_ios_runtime.as_deref(), Some("27.x"));

        let mac_flags = parse_setup_args(&strings(&[
            "--dry-run",
            "--xcode",
            "26.6",
            "--allow-unverified",
            "--ios-runtime=26.5",
        ]))
        .unwrap();
        assert_eq!(mac_flags.mode, SetupRunMode::DryRun);
        assert_eq!(mac_flags.xcode.as_deref(), Some("26.6"));
        assert!(mac_flags.allow_unverified);
        assert_eq!(mac_flags.raw_ios_runtime.as_deref(), Some("26.5"));

        assert!(parse_setup_args(&strings(&["--xcode=../bad"])).is_err());
        assert!(parse_setup_args(&strings(&["--ios-runtime"])).is_err());
        assert!(parse_setup_args(&strings(&["--ios-runtime", "../bad"])).is_err());

        let mut stderr = Vec::new();
        let mut enter_x86 = io::Cursor::new(b"\n".as_slice());
        assert_eq!(
            prompt_ios_runtime_choice("x86_64", &mut enter_x86, &mut stderr).as_deref(),
            Some("26.5")
        );
        let rendered = String::from_utf8(stderr).unwrap();
        assert!(rendered.contains("iOS 26.5 (Recommended)"));
        assert!(rendered.contains("iOS 27.x"));

        let mut enter_arm = io::Cursor::new(b"\n".as_slice());
        assert_eq!(
            prompt_ios_runtime_choice("aarch64", &mut enter_arm, &mut Vec::new()).as_deref(),
            Some("27.0")
        );

        let mut pick_two = io::Cursor::new(b"2\n".as_slice());
        assert_eq!(
            prompt_ios_runtime_choice("x86_64", &mut pick_two, &mut Vec::new()).as_deref(),
            Some("27.0")
        );

        let mut explicit = io::Cursor::new(b"27.x\n".as_slice());
        assert_eq!(
            prompt_ios_runtime_choice("x86_64", &mut explicit, &mut Vec::new()).as_deref(),
            Some("27.0")
        );
    }

    #[test]
    fn runtime_prompt_warns_only_for_unrecognized_choices() {
        for picked in ["garbage", "0", "3", "26.4"] {
            let mut stderr = Vec::new();
            let mut input = io::Cursor::new(format!("{picked}\n"));
            let version = prompt_ios_runtime_choice("x86_64", &mut input, &mut stderr);
            assert_eq!(version.as_deref(), Some("26.5"));
            let rendered = String::from_utf8(stderr).unwrap();
            let warning = rendered
                .lines()
                .find(|line| line.contains("warning"))
                .unwrap();
            assert!(warning.contains("26.5"));
        }
        for picked in ["", "\n", "2\n", "27.x\n"] {
            let mut stderr = Vec::new();
            let mut input = io::Cursor::new(picked);
            let version = prompt_ios_runtime_choice("x86_64", &mut input, &mut stderr);
            let expected = if picked.trim().is_empty() {
                "26.5"
            } else {
                "27.0"
            };
            assert_eq!(version.as_deref(), Some(expected));
            assert!(!String::from_utf8(stderr).unwrap().contains("warning"));
        }
    }

    fn synthetic_xip(version: &str, body: &[u8]) -> Vec<u8> {
        use flate2::{Compression, write::ZlibEncoder};

        let toc = format!("<xar><toc><version>{version}</version></toc></xar>");
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(toc.as_bytes()).unwrap();
        let comp = enc.finish().unwrap();
        let mut out = Vec::with_capacity(28 + comp.len() + body.len());
        out.extend_from_slice(b"xar!");
        out.extend_from_slice(&28u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(comp.len() as u64).to_be_bytes());
        out.extend_from_slice(&(toc.len() as u64).to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&comp);
        out.extend_from_slice(body);
        out
    }

    fn ephemeral_xip_fixture_server(
        xip: Vec<u8>,
        sha: String,
    ) -> (String, std::thread::JoinHandle<()>) {
        let len = xip.len();
        fixture_server(6, move |headers, body| {
            if headers.starts_with("POST /signin ") {
                assert!(body.windows(12).any(|w| w == b"test-private"));
                return (
                    "HTTP/1.1 409 Conflict\r\nX-Apple-ID-Session-Id: mock-id\r\nscnt: mock-scnt\r\nContent-Length: 0"
                        .into(),
                    vec![],
                );
            }
            if headers.starts_with("POST /verify/trusteddevice/securitycode ") {
                assert!(body.windows(6).any(|w| w == b"123456"));
                return (
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0".into(),
                    vec![],
                );
            }
            if headers.starts_with("GET /2sv/trust ") {
                return (
                    "HTTP/1.1 200 OK\r\nSet-Cookie: myacinfo=mock-private-myac; Path=/\r\nContent-Length: 0"
                        .into(),
                    vec![],
                );
            }
            if headers.starts_with("POST /downloads ") {
                assert!(headers.contains("myacinfo=mock-private-myac"));
                let json = serde_json::json!({
                    "downloads": [{
                        "name": "Xcode 26.6",
                        "files": [{
                            "filename": "Xcode_26.6_Apple_silicon.xip",
                            "remotePath": "/Dev/Xcode_26.6_Apple_silicon.xip",
                            "fileSize": len,
                            "sha256": sha,
                        }]
                    }]
                });
                let payload = serde_json::to_vec(&json).unwrap();
                return (
                    format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: ADCDownloadAuth=mock-private-adc; Path=/\r\nContent-Length: {}",
                        payload.len()
                    ),
                    payload,
                );
            }
            assert!(headers.contains("/Dev/Xcode_26.6_Apple_silicon.xip "));
            assert!(headers.contains("ADCDownloadAuth=mock-private-adc"));
            let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}", xip.len());
            let resp_body = if headers.starts_with("HEAD ") {
                Vec::new()
            } else {
                xip.clone()
            };
            (hdr, resp_body)
        })
    }

    #[test]
    fn ephemeral_session_authenticates_and_downloads_xcode_without_keyring() {
        use sha2::{Digest as _, Sha256};

        let dir = TempDir::new().unwrap();
        let paths = fixture_paths(&dir);
        let keyring = keyring_for_fixture(&dir, None);
        assert!(!keyring.availability().available);

        let xip = synthetic_xip("26.6", b"ephemeral-xip-payload");
        let sha = format!("{:x}", Sha256::digest(&xip));
        let (url, server) = ephemeral_xip_fixture_server(xip, sha.clone());
        let downloads_url = format!("{url}/downloads");
        let mut endpoints = loopback_endpoints(&url);
        endpoints.developer_downloads = &downloads_url;

        let login_flags = parse_apple_online_flags(
            "login",
            &strings(&[
                "--ephemeral",
                "--account",
                "dev@example.test",
                "--password-stdin",
                "--code-stdin",
            ]),
        )
        .unwrap();
        let mut input = b"test-private\n123456\n".as_slice();
        let mut stderr = Vec::new();
        let session = authenticate_apple_session_with_input(
            &login_flags,
            &keyring,
            &endpoints,
            false,
            || Ok(&mut input),
            &mut stderr,
        )
        .unwrap();
        assert!(!session.summary.persisted_in_keyring);
        assert!(session.cookies.has_download_auth());
        assert_eq!(stderr, [] as [u8; 0]);

        let dl_flags = parse_apple_online_flags(
            "download",
            &strings(&["26.6", "--kind", "xip", "--arch", "arm64"]),
        )
        .unwrap();
        let mut dl_stderr = Vec::new();
        let outcome = apple_download_with_session(
            &dl_flags,
            &keyring,
            &endpoints,
            &paths,
            Some(session.cookies),
            &mut dl_stderr,
        )
        .unwrap();
        server.join().unwrap();

        assert_eq!(outcome.import.record.sha256, sha);
        assert_eq!(outcome.entry.architectures, ["arm64"]);
        assert!(Path::new(&outcome.import.blob_path).is_file());
        let rendered_err = String::from_utf8(dl_stderr).unwrap();
        assert!(!rendered_err.contains("mock-private"));
        let json = serde_json::to_string(&outcome).unwrap();
        assert!(!json.contains("mock-private"));
    }

    #[test]
    fn download_progress_ui_renders_tty_bar_and_nontty_milestones() {
        let mut tty_err = Vec::new();
        let mut tty_ui = DownloadProgressUi::new("Xcode_16.3.xip", false, true);
        tty_ui.on_download_event(
            &DownloadEvent::MirrorProbeStarted { candidate_count: 2 },
            &mut tty_err,
        );
        tty_ui.on_download_event(
            &DownloadEvent::MirrorSelected {
                url: String::from("https://updates.cdn-apple.com/Xcode_16.3.xip?token=secret"),
                latency_ms: 12,
            },
            &mut tty_err,
        );
        tty_ui.on_download_event(
            &DownloadEvent::DownloadStarted {
                url: String::from("https://updates.cdn-apple.com/Xcode_16.3.xip"),
                expected_bytes: 2 * 1024 * 1024,
                connections: 4,
            },
            &mut tty_err,
        );
        tty_ui.on_download_event(
            &DownloadEvent::Progress {
                bytes_downloaded: 1024 * 1024,
                total_bytes: 2 * 1024 * 1024,
            },
            &mut tty_err,
        );
        tty_ui.on_download_event(
            &DownloadEvent::VerifyingSha256 {
                path: PathBuf::from("Xcode_16.3.xip"),
            },
            &mut tty_err,
        );
        tty_ui.on_download_event(
            &DownloadEvent::Completed {
                path: PathBuf::from("Xcode_16.3.xip"),
                sha256: String::from("deadbeef"),
                bytes: 2 * 1024 * 1024,
            },
            &mut tty_err,
        );
        let tty_str = String::from_utf8(tty_err).unwrap();
        assert!(tty_str.contains("Probing 2") && !tty_str.contains("token=secret"));
        assert!(tty_str.contains("2.0 MiB") && tty_str.contains("\r\x1b[2K[##########"));
        assert!(
            tty_str.contains("Verifying SHA-256") && tty_str.contains("Verified Xcode_16.3.xip")
        );
    }

    #[test]
    fn extraction_resets_download_milestones_and_closes_the_bar() {
        for tty in [false, true] {
            let mut stderr = Vec::new();
            let mut ui = DownloadProgressUi::new("runtime.dmg", false, tty);
            ui.emit_transfer_progress(200, 200, &mut stderr);
            ui.emit_completed(200, &mut stderr);
            for extracted_bytes in 0..=100 {
                ui.on_download_event(
                    &DownloadEvent::Extracting {
                        extracted_bytes,
                        total_bytes: 100,
                    },
                    &mut stderr,
                );
            }
            let text = String::from_utf8(stderr).unwrap();
            assert!(text.contains("Extracting"));
            assert!(text.ends_with('\n'));
            assert!(!ui.inline_active);
            if !tty {
                assert_eq!(text.matches("Extracting").count(), 5);
                assert!(text.contains("75%"));
            }
        }
    }

    #[test]
    fn download_progress_ui_emits_ndjson_on_stderr() {
        let mut json_err = Vec::new();
        let mut json_ui = DownloadProgressUi::new("iOS_26.5.dmg", true, false);
        json_ui.on_download_event(
            &DownloadEvent::Progress {
                bytes_downloaded: 1024,
                total_bytes: 2048,
            },
            &mut json_err,
        );
        log_download_event(
            &DownloadEvent::Completed {
                path: PathBuf::from("iOS_26.5.dmg"),
                sha256: String::from("abc"),
                bytes: 2048,
            },
            "iOS_26.5.dmg",
            true,
            &mut json_err,
        );
        let lines: Vec<serde_json::Value> = String::from_utf8(json_err)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["event"], "progress");
        assert_eq!(lines[0]["percent"], 50);
        assert_eq!(lines[1]["event"], "completed");
    }

    #[test]
    fn apple_import_timing_includes_elapsed_and_throughput_for_copies() {
        let copy_outcome = ImportOutcome {
            record: AppleArtifactRecord {
                sha256: String::from("0123456789abcdef"),
                kind: AppleArtifactKind::SimulatorRuntimeDmg,
                version: Some(String::from("26.5")),
                original_filename: String::from("iOS_26.5.dmg"),
                bytes: 4 * 1024 * 1024,
                imported_at_unix: 1_700_000_000,
                references: Vec::new(),
            },
            blob_path: PathBuf::from("/tmp/blob"),
            mode: ImportMode::CrossFsCopy,
            deduplicated: false,
            source_deleted: false,
            source_deletion_pending: true,
        };
        let mut buf = Vec::new();
        emit_apple_import_timing(&copy_outcome, Duration::from_millis(500), &mut buf);
        let msg = String::from_utf8(buf).unwrap();
        assert!(msg.contains("Completed apple import of iOS_26.5.dmg"));
        assert!(msg.contains("500ms"));
        assert!(msg.contains("8.00 MiB/s"));
    }
}
