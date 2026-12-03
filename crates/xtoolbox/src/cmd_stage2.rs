//! Stage 2.1 CLI subcommands: `apple`, `doctor`, and `setup`.
//!
//! All `--json` invocations emit exclusively valid JSON on stdout; diagnostics
//! and errors write to stderr.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use serde::Serialize;

use xtoolbox_core::PRODUCT_NAME;
use xtoolbox_core::apple_auth::{
    AppleCredentials, AppleSessionCookies, AuthSessionSummary, CookiePresence,
    DEFAULT_IDMSA_BASE_URL, IdmsaAuthState, IdmsaAuthStateKind, IdmsaClient, IdmsaConfig,
    KeyringAvailability, KeyringBackend, OsKeyring, SecretString, read_secret_line,
};
use xtoolbox_core::apple_catalog::{
    CatalogDownloadOutcome, CatalogEntry, DEFAULT_APPLE_DOWNLOADS_URL, DEFAULT_SIMULATOR_INDEX_URL,
    download_and_import_catalog_entry, fetch_simulator_catalog, fetch_xcode_catalog_with_session,
    install_xtool_sdk_from_store, select_catalog_entry,
};
use xtoolbox_core::apple_store::{
    AppleArtifactRecord, ImportOptions, ImportOutcome, import_artifact_with_confirm,
    list_artifacts, remove_artifact,
};
use xtoolbox_core::artifact_downloader::{DownloadEvent, PARALLEL_CONNECTIONS_MAX};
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

/// Executes the Apple Account and Apple Artifact Store commands..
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
        "login" | "logout" | "status" | "catalog" | "download" | "install-sdk" => {
            cmd_apple_online(subcommand, tail, paths, stdout, stderr)
        }
        "-h" | "--help" | "help" => {
            let _ = write!(stdout, "{APPLE_HELP}");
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
  login [--account <email>] [--password-stdin] [--code-stdin] [--ephemeral] [--idmsa-url <url>]
  logout --account <email>
  status [--account <email>]
  catalog [--kind simulator|xip|all] [--account <email>]
  download <version-or-id|latest> [--kind simulator|xip] [--account <email>] [--connections <N>]
  install-sdk [<hash-prefix>]

All commands accept --json. Catalog and download also accept --index-url <url>
and --downloads-url <url>. Login, catalog, and download accept --allow-loopback-http.
";

#[derive(Debug, Default)]
struct AppleOnlineFlags {
    account: Option<String>,
    query: Option<String>,
    kind: Option<CatalogKind>,
    index_url: Option<String>,
    downloads_url: Option<String>,
    idmsa_url: Option<String>,
    connections: Option<u32>,
    login: AppleLoginFlags,
    allow_loopback_http: bool,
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
            "--index-url" if catalog => {
                flags.index_url = Some(flag_value(arg, args.next())?.into());
            }
            "--downloads-url" if catalog => {
                flags.downloads_url = Some(flag_value(arg, args.next())?.into());
            }
            "--idmsa-url" if login => flags.idmsa_url = Some(flag_value(arg, args.next())?.into()),
            "--password-stdin" if login => flags.login.password_stdin = true,
            "--code-stdin" if login => flags.login.code_stdin = true,
            "--ephemeral" if login => flags.login.ephemeral = true,
            "--allow-loopback-http" if catalog || login => flags.allow_loopback_http = true,
            "--kind" if catalog => {
                flags.kind = Some(match flag_value(arg, args.next())? {
                    "simulator" => CatalogKind::Simulator,
                    "xip" => CatalogKind::Xip,
                    "all" if command == "catalog" => CatalogKind::All,
                    _ => return Err("invalid catalog kind; see 'xtoolbox apple --help'".into()),
                });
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
                return Err(format!(
                    "invalid argument for 'xtoolbox apple {command}'; see 'xtoolbox apple --help'"
                ));
            }
        }
    }
    Ok(flags)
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
    let keyring = OsKeyring::from_process();
    let result = match command {
        "login" => apple_login(&flags, &keyring, stderr).map(|summary| {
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
        "logout" => apple_logout(&flags, &keyring).map(|summary| {
            emit_apple_result(
                &summary,
                flags.json,
                stdout,
                stderr,
                "Apple Account session cleared",
            )
        }),
        "status" => apple_status(&flags, &keyring).map(|status| {
            let session = if status.has_session {
                "stored session present"
            } else {
                "no stored session"
            };
            let message = format!("{} ({session})", status.keyring.reason);
            emit_apple_result(&status, flags.json, stdout, stderr, &message)
        }),
        "catalog" => load_apple_catalog(&flags, &keyring, CatalogKind::All)
            .map(|(entries, _)| emit_catalog(entries, flags.json, stdout, stderr)),
        "download" => apple_download(&flags, &keyring, paths, stderr).map(|outcome| {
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
    let _ = writeln!(stdout, "{message}");
    ExitCode::SUCCESS
}

fn apple_login(
    flags: &AppleOnlineFlags,
    keyring: &OsKeyring,
    stderr: &mut dyn Write,
) -> Result<AuthSessionSummary, String> {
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
        base_url: flags
            .idmsa_url
            .as_deref()
            .unwrap_or(DEFAULT_IDMSA_BASE_URL)
            .into(),
        allow_loopback_http: flags.allow_loopback_http,
        ..IdmsaConfig::default()
    };
    let client = IdmsaClient::new(config).map_err(|err| err.to_string())?;
    let stdin = io::stdin();
    let tty = stdin.is_terminal();
    let mut input = login_input()?;
    let account_name = read_login_account(flags.account.as_ref(), tty, &mut input, stderr)?;
    if !tty && !flags.login.password_stdin {
        return Err("non-interactive login requires --password-stdin".into());
    }
    let credentials = AppleCredentials {
        account_name,
        password: read_login_secret(
            &mut input,
            stderr,
            "Apple Account password: ",
            !flags.login.password_stdin,
        )?,
    };
    let mut state = client
        .sign_in(&credentials)
        .map_err(|err| err.to_string())?;
    drop(credentials);
    if matches!(state, IdmsaAuthState::AwaitingTwoFactor { .. }) {
        let code = read_login_secret(
            &mut input,
            stderr,
            "Apple Account security code: ",
            !(flags.login.password_stdin || flags.login.code_stdin),
        )?;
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
    Ok(state.summary(!flags.login.ephemeral))
}

#[cfg(unix)]
fn login_input() -> Result<impl Read, String> {
    use std::os::fd::AsFd as _;
    let fd = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| "could not open Apple Account input")?;
    Ok(std::fs::File::from(fd))
}

#[cfg(not(unix))]
fn login_input() -> Result<impl Read, String> {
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
            .any(|ch| ch.is_whitespace() || ch.is_control())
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
    let _ = writeln!(stderr);
    secret.map_err(|err| err.to_string())
}

struct TerminalEchoGuard(String);

impl TerminalEchoGuard {
    fn disable() -> Result<Self, String> {
        const ERROR: &str = "could not disable terminal echo; use --password-stdin with a pipe";
        let saved = Command::new("stty")
            .arg("-g")
            .stdin(Stdio::inherit())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| ERROR)?;
        if !saved.status.success() {
            return Err(ERROR.into());
        }
        let mode = std::str::from_utf8(&saved.stdout)
            .map_err(|_| ERROR)?
            .trim()
            .to_string();
        let guard = Self(mode);
        if !stty(&["-echo"]) {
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

fn stty(args: &[&str]) -> bool {
    Command::new("stty")
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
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
    default_kind: CatalogKind,
) -> Result<(Vec<CatalogEntry>, Option<AppleSessionCookies>), String> {
    let kind = flags.kind.unwrap_or(default_kind);
    let mut cookies = if kind != CatalogKind::Simulator
        && let Some(account) = &flags.account
    {
        if kind == CatalogKind::Xip || keyring.availability().available {
            keyring
                .load_session(account)
                .map_err(|err| err.to_string())?
        } else {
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
        entries = fetch_simulator_catalog(
            flags
                .index_url
                .as_deref()
                .unwrap_or(DEFAULT_SIMULATOR_INDEX_URL),
            flags.allow_loopback_http,
        )
        .map_err(|err| err.to_string())?;
    }
    if let Some(session) = &mut cookies {
        entries.extend(
            fetch_xcode_catalog_with_session(
                flags
                    .downloads_url
                    .as_deref()
                    .unwrap_or(DEFAULT_APPLE_DOWNLOADS_URL),
                session,
                flags.allow_loopback_http,
            )
            .map_err(|err| err.to_string())?,
        );
    }
    Ok((entries, cookies))
}

fn apple_download(
    flags: &AppleOnlineFlags,
    keyring: &OsKeyring,
    paths: &ToolboxPaths,
    stderr: &mut dyn Write,
) -> Result<CatalogDownloadOutcome, String> {
    let query = flags
        .query
        .as_deref()
        .ok_or("apple download requires a version, ID, or latest")?;
    let (entries, mut session) = load_apple_catalog(flags, keyring, CatalogKind::Simulator)?;
    let entry = select_catalog_entry(&entries, query).map_err(|err| err.to_string())?;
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
        flags.allow_loopback_http,
        &mut |event| {
            if !flags.json
                && let DownloadEvent::DownloadStarted {
                    expected_bytes,
                    connections,
                    ..
                } = event
            {
                let _ = writeln!(
                    stderr,
                    "Downloading {} ({expected_bytes} bytes, {connections} connections)",
                    entry.filename
                );
            }
        },
    )
    .map_err(|err| err.to_string())
}

fn emit_catalog(
    entries: Vec<CatalogEntry>,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(&CatalogOutput { entries }, stdout, stderr);
    }
    for entry in entries {
        let _ = writeln!(
            stdout,
            "{}  {}  {} ({} bytes)",
            entry.id, entry.version, entry.name, entry.bytes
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
