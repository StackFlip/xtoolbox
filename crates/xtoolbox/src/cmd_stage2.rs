//! Stage 2.1 CLI subcommands: `apple`, `doctor`, and `setup`.
//!
//! All `--json` invocations emit exclusively valid JSON on stdout; diagnostics
//! and errors write to stderr.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use serde::Serialize;

use xtoolbox_core::apple_auth::{
    AppleCredentials, AppleSessionCookies, AuthSessionSummary, CookiePresence,
    DEFAULT_IDMSA_BASE_URL, IdmsaAuthState, IdmsaAuthStateKind, IdmsaClient, IdmsaConfig,
    KeyringAvailability, KeyringBackend, OsKeyring, SecretString, read_secret_line,
};
use xtoolbox_core::apple_catalog::{
    ArchFilter, CatalogDownloadMethod, CatalogDownloadOutcome, CatalogEntry,
    DEFAULT_APPLE_DOWNLOADS_URL, DEFAULT_SIMULATOR_INDEX_URL, download_and_import_catalog_entry,
    fetch_simulator_catalog, fetch_xcode_catalog_with_session, install_xtool_sdk_from_store,
    normalize_catalog_platform, select_catalog_entry_for_arch,
};
use xtoolbox_core::apple_store::{
    AppleArtifactRecord, ImportOptions, ImportOutcome, available_disk_space_bytes,
    import_artifact_with_confirm, list_artifacts, remove_artifact,
};
use xtoolbox_core::artifact_downloader::{DownloadEvent, PARALLEL_CONNECTIONS_MAX};
use xtoolbox_core::config::ToolboxConfig;
use xtoolbox_core::doctor::{CheckStatus, DoctorContext, DoctorReport, run_doctor};
use xtoolbox_core::mobile_asset::{
    DEFAULT_PALLAS_ASSETS_URL, MOBILE_ASSET_DISK_FLOOR_BYTES, MobileAssetDownloadOptions,
    PallasQuery, download_and_import_mobile_asset_with_probe,
    download_and_import_resolved_asset_with_probe, resolve_mobile_assets_from_pallas,
    select_resolved_mobile_asset,
};
use xtoolbox_core::paths::ToolboxPaths;
use xtoolbox_core::setup::{
    SetupDryRunOptions, SetupDryRunReport, SetupEvent, SetupOptions, SetupReport, SetupStep,
    plan_setup_dry_run, reject_if_macos_live_setup, reject_if_root, run_setup,
};
use xtoolbox_core::{PRODUCT_NAME, validate_version_str};

use xtoolbox_core::swift::{BoundedProcessOutput, run_command_bounded};
use xtoolbox_core::xsim::{
    ContainerEngine, ios_runtime_choices_for_arch, normalize_ios_runtime_preference,
    recommended_ios_runtime_for_arch, stage_runtime_from_apple_store,
};

use crate::dispatch::EXIT_UNAVAILABLE;
use crate::{write_line, write_raw};

#[derive(Debug, Default)]
struct AppleImportFlags {
    path: Option<PathBuf>,
    copy: bool,
    yes: bool,
    json: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum SetupRunMode {
    #[default]
    Execute,
    DryRun,
}

#[derive(Debug, Default)]
struct SetupFlags {
    mode: SetupRunMode,
    redo: Option<SetupStep>,
    engine: Option<ContainerEngine>,
    ios_runtime: Option<String>,
    raw_ios_runtime: Option<String>,
    xcode: Option<String>,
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
  import <path> [--copy] [--yes]
  list
  remove <hash>
  login [--account <email>] [--password-stdin] [--code-stdin] [--ephemeral]
  logout --account <email>
  status [--account <email>]
  catalog [--kind simulator|xip|all] [--arch universal|arm64|x86_64|all] [--platform ios|ipados|tvos|watchos|visionos|all] [--account <email>]
  download <version-or-id|latest> [--kind simulator|xip] [--arch universal|arm64|x86_64|all] [--platform ios|ipados|tvos|watchos|visionos] [--account <email>] [--connections <N>]
  install-sdk [<hash-prefix>]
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
        "login" => apple_login(flags, keyring, endpoints, stderr).map(|summary| {
            let mode = if summary.persisted_in_keyring {
                "stored in OS keyring"
            } else {
                "ephemeral"
            };
            emit_apple_result(
                &summary,
                flags.json,
                stdout,
                stderr,
                &format!("Signed in as {} ({mode})", summary.account_name),
            )
        }),
        "logout" => apple_logout(flags, keyring).map(|summary| {
            emit_apple_result(
                &summary,
                flags.json,
                stdout,
                stderr,
                "Apple Account session cleared",
            )
        }),
        "status" => apple_status(flags, keyring).map(|status| {
            let session = if status.has_session {
                "stored session present"
            } else {
                "no stored session"
            };
            let message = format!("{} ({session})", status.keyring.reason);
            emit_apple_result(&status, flags.json, stdout, stderr, &message)
        }),
        "catalog" => load_apple_catalog(flags, keyring, endpoints, CatalogKind::All, stderr).map(
            |(entries, _)| {
                let filtered = filter_catalog_entries_for_listing(entries, flags);
                emit_catalog(filtered, flags.json, stdout, stderr)
            },
        ),
        "download" => apple_download(flags, keyring, endpoints, paths, stderr).map(|outcome| {
            if flags.json {
                emit_json(&outcome, stdout, stderr)
            } else {
                emit_apple_import(&outcome.import, false, stdout, stderr)
            }
        }),
        "install-sdk" => install_xtool_sdk_from_store(paths, flags.query.as_deref())
            .map_err(|err| err.to_string())
            .map(|outcome| {
                emit_apple_result(
                    &outcome,
                    flags.json,
                    stdout,
                    stderr,
                    &outcome.output_summary,
                )
            }),
        _ => return fail_msg(stderr, "unknown Apple Account command"),
    };
    result.unwrap_or_else(|err| fail_msg(stderr, &err))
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

fn apple_logout(
    flags: &AppleOnlineFlags,
    keyring: &OsKeyring,
) -> Result<AuthSessionSummary, String> {
    let account = flags
        .account
        .as_deref()
        .ok_or("apple logout requires --account")?;
    keyring
        .clear_session(account)
        .map_err(|err| err.to_string())?;
    Ok(AuthSessionSummary {
        account_name: account.into(),
        state: IdmsaAuthStateKind::Unauthenticated,
        cookies: CookiePresence::default(),
        persisted_in_keyring: false,
    })
}

fn apple_status(
    flags: &AppleOnlineFlags,
    keyring: &OsKeyring,
) -> Result<AppleStatusOutput, String> {
    let availability = keyring.availability();
    let mut cookies = None;
    if availability.available
        && let Some(account) = &flags.account
    {
        cookies = keyring
            .load_session(account)
            .map_err(|err| err.to_string())?
            .map(|cookies| cookies.presence());
    }
    Ok(AppleStatusOutput {
        keyring: availability,
        account: flags.account.clone(),
        has_session: cookies.is_some(),
        cookies,
    })
}

fn load_apple_catalog(
    flags: &AppleOnlineFlags,
    keyring: &OsKeyring,
    endpoints: &AppleEndpoints<'_>,
    default_kind: CatalogKind,
    stderr: &mut dyn Write,
) -> Result<(Vec<CatalogEntry>, Option<AppleSessionCookies>), String> {
    load_apple_catalog_with_session(flags, keyring, endpoints, default_kind, None, stderr)
}

fn load_apple_catalog_with_session(
    flags: &AppleOnlineFlags,
    keyring: &OsKeyring,
    endpoints: &AppleEndpoints<'_>,
    default_kind: CatalogKind,
    initial_session: Option<AppleSessionCookies>,
    stderr: &mut dyn Write,
) -> Result<(Vec<CatalogEntry>, Option<AppleSessionCookies>), String> {
    let kind = flags.kind.unwrap_or(default_kind);
    let mut cookies = if let Some(in_memory) = initial_session {
        (kind != CatalogKind::Simulator).then_some(in_memory)
    } else if kind != CatalogKind::Simulator
        && let Some(account) = &flags.account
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
        && let Some(account) = &flags.account
    {
        session = keyring
            .load_session(account)
            .map_err(|err| err.to_string())?;
    }
    download_and_import_catalog_entry(
        paths,
        entry,
        session.as_ref(),
        flags.connections,
        endpoints.allow_loopback_http,
        &mut |event| log_download_event(event, &entry.filename, flags.json, stderr),
    )
    .map_err(|err| err.to_string())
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
    download_and_import_mobile_asset_with_probe(
        paths,
        entry,
        flags.arch,
        &opts,
        probe,
        enforce_inner,
        &mut |event| log_download_event(event, &label, flags.json, stderr),
    )
    .map_err(|err| err.to_string())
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
    download_and_import_resolved_asset_with_probe(
        paths,
        resolved,
        &opts,
        probe,
        enforce_inner,
        &mut |event| log_download_event(event, &resolved.filename, flags.json, stderr),
    )
    .map_err(|err| err.to_string())
}

fn log_download_event(event: &DownloadEvent, filename: &str, json: bool, stderr: &mut dyn Write) {
    if !json
        && let DownloadEvent::DownloadStarted {
            expected_bytes,
            connections,
            ..
        } = event
    {
        write_line(
            stderr,
            format_args!(
                "Downloading {filename} ({expected_bytes} bytes, {connections} connections)"
            ),
        );
    }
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
            CatalogDownloadMethod::DirectUrl => format!("{} bytes", entry.bytes),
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
    let options = SetupOptions {
        redo: flags.redo,
        from_installer: flags.from_installer,
        engine: flags.engine,
        ios_runtime,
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
            "Imported {} ({}, version {ver}, {} bytes) -> {prefix}",
            outcome.record.original_filename,
            outcome.record.kind.as_str(),
            outcome.record.bytes
        ),
    );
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
                "{prefix}  {:<21}  {ver:<10}  {:>12} B  refs={}  {}",
                rec.kind.as_str(),
                rec.bytes,
                rec.references.len(),
                rec.original_filename
            ),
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

fn print_setup_event(event: &SetupEvent, stderr: &mut dyn Write) {
    match event {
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
        deadline: std::time::Instant,
    ) -> std::net::TcpStream {
        loop {
            match listener.accept() {
                Ok((stream, _)) => return stream,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "fixture request timed out"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(err) => panic!("{err}"),
            }
        }
    }

    fn read_fixture_request(stream: &mut std::net::TcpStream) -> (String, Vec<u8>) {
        use std::io::{BufRead as _, BufReader, Read as _};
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
        use std::time::{Duration, Instant};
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

    #[test]
    fn cli_apple_catalog_and_download_commits_a_digestless_runtime() {
        use sha2::{Digest as _, Sha256};
        let dir = TempDir::new().unwrap();
        let dmg = synthetic_dmg("18.2", b"test-dmg");
        let sha = format!("{:x}", Sha256::digest(&dmg));
        let bytes = dmg.len();
        let (url, server) = fixture_server(8, move |headers, _| {
            let body = if headers.starts_with("GET /index ") {
                let host = headers
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("Host: ")
                            .or_else(|| line.strip_prefix("host: "))
                    })
                    .unwrap();
                format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>downloadables</key><array><dict>\
                    <key>name</key><string>iOS 18.2 Simulator Runtime</string><key>platform</key><string>com.apple.platform.iphoneos</string>\
                    <key>identifier</key><string>ios-18.2</string><key>source</key><string>http://{host}/runtime.dmg?ticket=mock-private</string>\
                    <key>fileSize</key><integer>{bytes}</integer><key>version</key><string>18.2</string></dict>\
                    <dict><key>name</key><string>iOS 19.0 Simulator Runtime</string><key>platform</key><string>iOS</string>\
                    <key>identifier</key><string>ios-19.0</string><key>downloadMethod</key><string>mobileAsset</string>\
                    <key>version</key><string>19.0</string></dict></array></dict></plist>").into_bytes()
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
        });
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
        load_apple_catalog(&flags, &keyring, &endpoints, CatalogKind::All, &mut stderr).unwrap();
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
}
