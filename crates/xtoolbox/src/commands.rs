//! Stage 1 management CLI commands (`status`, `which`, `pin`, `unpin`,
//! `rollback`, `install`, `update`), each supporting `--json` output.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;

use xtoolbox_core::config::ToolboxConfig;
use xtoolbox_core::downloader::{DownloadClient, DownloadConfig};
use xtoolbox_core::installer::{
    InstallOptions, InstallOutcome, UpdateCheckEntry, collect_compat_warnings,
    install_from_manifest, plan_updates, rollback_component,
};
use xtoolbox_core::manifest::{
    Channel, ComponentId, PRODUCTION_MINISIGN_PUBKEY, SignedManifest, load_cached_manifest,
};
use xtoolbox_core::paths::ToolboxPaths;
use xtoolbox_core::project::{ProjectPins, discover_project_pins};
use xtoolbox_core::store::{ComponentStore, ComponentStoreReport, RollbackResult};
use xtoolbox_core::swift::{IsolatedSwiftlyProvider, SwiftProvider};
use xtoolbox_core::update_check::{UpdateCheckEnv, run_background_update_check};
use xtoolbox_core::xsim::ContainerEngine;
use xtoolbox_core::{CoreError, PRODUCT_NAME, TOOLBOX_VERSION, unix_timestamp_secs};

use crate::dispatch::{EXIT_UNAVAILABLE, resolve_tool_executable};
use crate::write_line;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum UpdateMode {
    #[default]
    Apply,
    CheckOnly,
    BackgroundCheck,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ManifestSource {
    #[default]
    Network,
    Offline,
}

#[derive(Debug, Default)]
struct ManifestFlags {
    channel: Option<Channel>,
    manifest_url: Option<String>,
    pubkey: Option<String>,
    output: OutputFormat,
    update_mode: UpdateMode,
    source: ManifestSource,
    allow_loopback_http: bool,
    allow_preview: bool,
    verify_smoke: bool,
}

#[derive(Debug, Serialize)]
struct StatusOutput {
    version: &'static str,
    channel: Channel,
    bare_shims: bool,
    swift_provider: &'static str,
    container_engine: Option<ContainerEngine>,
    #[serde(skip_serializing_if = "Option::is_none")]
    project_pins: Option<ProjectPins>,
    paths: StatusPaths,
    components: Vec<ComponentStatusLine>,
    compat_warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct StatusPaths {
    data: PathBuf,
    cache: PathBuf,
    config: PathBuf,
    state: PathBuf,
}

#[derive(Debug, Serialize)]
struct ComponentStatusLine {
    #[serde(flatten)]
    store: ComponentStoreReport,
    pinned: Option<String>,
}

#[derive(Debug, Serialize)]
struct WhichOutput {
    tool: String,
    path: PathBuf,
}

#[derive(Debug, Serialize)]
struct PinOutput {
    component: ComponentId,
    pinned: Option<String>,
    compat_warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct UpdateApplyOutput {
    channel: Channel,
    manifest_version: String,
    applied: Vec<InstallOutcome>,
    skipped_pinned: Vec<ComponentId>,
}

#[derive(Debug, Serialize)]
struct UpdateCheckOutput {
    channel: Channel,
    manifest_version: String,
    entries: Vec<UpdateCheckEntry>,
}

/// Executes `xtoolbox status [--json]`.
pub fn cmd_status(
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let json = match parse_json_only_flag(args, "status") {
        Ok(flag) => flag,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    match build_status(paths, cwd) {
        Ok(report) => emit_status(&report, json, stdout, stderr),
        Err(err) => fail_err(stderr, &err),
    }
}

/// Executes `xtoolbox which <xtoolbox|xtool|swift|simctl> [--json]`.
pub fn cmd_which(
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let (tool_name, json) = match parse_single_positional(args, "which <tool> [--json]") {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };

    let resolved = match resolve_which_path(paths, cwd, &tool_name) {
        Ok(path) => path,
        Err(err) => return fail_err(stderr, &err),
    };

    if json {
        return emit_json(
            &WhichOutput {
                tool: tool_name,
                path: resolved,
            },
            stdout,
            stderr,
        );
    }
    write_line(stdout, format_args!("{}", resolved.display()));
    ExitCode::SUCCESS
}

/// Executes `xtoolbox pin <component> <version|--unset> [--json]`.
pub fn cmd_pin(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let mut json = false;
    let mut unset = false;
    let mut positionals: Vec<&str> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            "--unset" => unset = true,
            flag if flag.starts_with('-') => {
                return fail_msg(stderr, &format!("unknown option '{flag}' for pin"));
            }
            val => positionals.push(val),
        }
    }

    let Some(comp_raw) = positionals.first().copied() else {
        return fail_msg(
            stderr,
            "usage: xtoolbox pin <component> <version|--unset> [--json]",
        );
    };
    let Some(component) = ComponentId::parse(comp_raw) else {
        return fail_msg(stderr, &format!("unknown component '{comp_raw}'"));
    };

    let version_opt = if unset {
        None
    } else {
        let Some(ver) = positionals.get(1).copied() else {
            return fail_msg(
                stderr,
                "usage: xtoolbox pin <component> <version|--unset> [--json]",
            );
        };
        Some(ver)
    };
    apply_pin_change(paths, component, version_opt, json, stdout, stderr)
}

/// Executes `xtoolbox unpin <component> [--json]`.
pub fn cmd_unpin(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let (comp_raw, json) = match parse_single_positional(args, "unpin <component> [--json]") {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let Some(component) = ComponentId::parse(&comp_raw) else {
        return fail_msg(stderr, &format!("unknown component '{comp_raw}'"));
    };
    apply_pin_change(paths, component, None, json, stdout, stderr)
}

/// Executes `xtoolbox rollback <component> [--json]`.
pub fn cmd_rollback(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let (comp_raw, json) = match parse_single_positional(args, "rollback <component> [--json]") {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let Some(component) = ComponentId::parse(&comp_raw) else {
        return fail_msg(stderr, &format!("unknown component '{comp_raw}'"));
    };

    let result = run_rollback_op(paths, component);
    match result {
        Ok(rb) => emit_rollback(&rb, json, stdout, stderr),
        Err(err) => fail_err(stderr, &err),
    }
}

/// Executes `xtoolbox install <component> [version] [flags]`.
pub fn cmd_install(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let (flags, positionals) = match parse_manifest_command_args(args, "install") {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let Some(comp_raw) = positionals.first().map(String::as_str) else {
        return fail_msg(
            stderr,
            "usage: xtoolbox install <component> [version] [--json]",
        );
    };
    let Some(component) = ComponentId::parse(comp_raw) else {
        return fail_msg(stderr, &format!("unknown component '{comp_raw}'"));
    };
    let requested_version = positionals.get(1).map(String::as_str);

    match run_install_op(paths, component, requested_version, &flags) {
        Ok(outcome) => emit_install(&outcome, flags.output == OutputFormat::Json, stdout, stderr),
        Err(err) => fail_err(stderr, &err),
    }
}

/// Executes `xtoolbox update [component...] [--check] [--channel ...] [flags]`.
pub fn cmd_update(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let (flags, positionals) = match parse_manifest_command_args(args, "update") {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let mut targets = Vec::with_capacity(positionals.len());
    for raw in &positionals {
        let Some(component) = ComponentId::parse(raw) else {
            return fail_msg(stderr, &format!("unknown component '{raw}'"));
        };
        targets.push(component);
    }

    match run_update_op(paths, &targets, &flags, stdout, stderr) {
        Ok(code) => code,
        Err(err) => fail_err(stderr, &err),
    }
}

fn build_status(paths: &ToolboxPaths, cwd: Option<&Path>) -> Result<StatusOutput, CoreError> {
    let config = ToolboxConfig::load(paths)?;
    let store = ComponentStore::new(paths);
    let swift_provider = IsolatedSwiftlyProvider;
    let channel = config.effective_channel(TOOLBOX_VERSION);
    let project_pins = match cwd {
        Some(dir) => discover_project_pins(dir)?,
        None => None,
    };

    let mut components = Vec::with_capacity(5);
    for id in [
        ComponentId::Xtoolbox,
        ComponentId::Xtool,
        ComponentId::Swift,
        ComponentId::Xsim,
        ComponentId::Xdev,
    ] {
        components.push(ComponentStatusLine {
            store: store.report(id)?,
            pinned: config.pinned_version(id).map(str::to_owned),
        });
    }

    let compat_warnings = match load_cached_manifest(paths, PRODUCTION_MINISIGN_PUBKEY, false) {
        Ok(Some(manifest)) if manifest.channel == channel => {
            collect_compat_warnings(store, &manifest)?
        }
        _ => Vec::new(),
    };

    Ok(StatusOutput {
        version: TOOLBOX_VERSION,
        channel,
        bare_shims: config.bare_shims,
        swift_provider: swift_provider.provider_name(),
        container_engine: config.container_engine,
        project_pins,
        paths: StatusPaths {
            data: paths.data_dir().to_path_buf(),
            cache: paths.cache_dir().to_path_buf(),
            config: paths.config_dir().to_path_buf(),
            state: paths.state_dir().to_path_buf(),
        },
        components,
        compat_warnings,
    })
}

fn resolve_which_path(
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    tool_name: &str,
) -> Result<PathBuf, CoreError> {
    let component = match tool_name {
        #[cfg(target_os = "macos")]
        "simctl" => return Ok(PathBuf::from("/usr/bin/xcrun")),
        #[cfg(not(target_os = "macos"))]
        "simctl" => ComponentId::Xsim,
        other => ComponentId::parse(other).ok_or_else(|| CoreError::ConfigInvalid {
            message: format!("unknown tool '{tool_name}'"),
        })?,
    };
    resolve_tool_executable(paths, cwd, component)?.ok_or(CoreError::NoActiveVersion { component })
}

fn apply_pin_change(
    paths: &ToolboxPaths,
    component: ComponentId,
    version: Option<&str>,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let mut config = match ToolboxConfig::load(paths) {
        Ok(cfg) => cfg,
        Err(err) => return fail_err(stderr, &err),
    };
    if let Some(ver) = version {
        if let Err(err) = config.pin(component, ver) {
            return fail_err(stderr, &err);
        }
    } else {
        let _ = config.unpin(component);
    }
    if let Err(err) = config.save(paths) {
        return fail_err(stderr, &err);
    }

    let store = ComponentStore::new(paths);
    let compat_warnings = match load_cached_manifest(paths, PRODUCTION_MINISIGN_PUBKEY, false) {
        Ok(Some(manifest)) if manifest.channel == config.effective_channel(TOOLBOX_VERSION) => {
            collect_compat_warnings(store, &manifest).unwrap_or_default()
        }
        _ => Vec::new(),
    };

    let output = PinOutput {
        component,
        pinned: config.pinned_version(component).map(str::to_owned),
        compat_warnings,
    };
    if json {
        return emit_json(&output, stdout, stderr);
    }
    match &output.pinned {
        Some(ver) => {
            write_line(
                stdout,
                format_args!("Pinned {} to {ver}", component.as_str()),
            );
        }
        None => {
            write_line(stdout, format_args!("Unpinned {}", component.as_str()));
        }
    }
    for warning in &output.compat_warnings {
        write_line(stderr, format_args!("{PRODUCT_NAME}: warning: {warning}"));
    }
    ExitCode::SUCCESS
}

fn run_rollback_op(
    paths: &ToolboxPaths,
    component: ComponentId,
) -> Result<RollbackResult, CoreError> {
    let config = ToolboxConfig::load(paths)?;
    rollback_component(paths, &config, component)
}

fn run_install_op(
    paths: &ToolboxPaths,
    component: ComponentId,
    requested_version: Option<&str>,
    flags: &ManifestFlags,
) -> Result<InstallOutcome, CoreError> {
    let config = ToolboxConfig::load(paths)?;
    let (client, manifest) = resolve_manifest(paths, &config, flags)?;
    let options = build_install_options(flags);
    install_from_manifest(
        paths,
        &config,
        &client,
        &manifest,
        component,
        requested_version,
        &options,
    )
}

fn run_update_op(
    paths: &ToolboxPaths,
    targets: &[ComponentId],
    flags: &ManifestFlags,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<ExitCode, CoreError> {
    let config = ToolboxConfig::load(paths)?;
    if flags.update_mode == UpdateMode::BackgroundCheck {
        return run_background_update_op(paths, &config, flags, stdout, stderr);
    }

    let (client, manifest) = resolve_manifest(paths, &config, flags)?;
    let options = build_install_options(flags);
    manifest.check_min_version(&options.current_toolbox_version)?;
    let plan = plan_updates(paths, &config, &manifest, targets, flags.allow_preview)?;

    let json = flags.output == OutputFormat::Json;
    if flags.update_mode == UpdateMode::CheckOnly {
        return Ok(emit_update_check(
            manifest.channel,
            &manifest.xtoolbox.version,
            &plan,
            json,
            stdout,
            stderr,
        ));
    }

    let mut applied = Vec::new();
    let mut skipped_pinned = Vec::new();
    for entry in &plan {
        if entry.skipped_due_to_pin {
            skipped_pinned.push(entry.component);
            continue;
        }
        if !entry.update_available {
            continue;
        }
        let outcome = install_from_manifest(
            paths,
            &config,
            &client,
            &manifest,
            entry.component,
            None,
            &options,
        )?;
        applied.push(outcome);
    }

    let summary = UpdateApplyOutput {
        channel: manifest.channel,
        manifest_version: manifest.xtoolbox.version.clone(),
        applied,
        skipped_pinned,
    };
    Ok(emit_update_apply(&summary, json, stdout, stderr))
}

fn run_background_update_op(
    paths: &ToolboxPaths,
    config: &ToolboxConfig,
    flags: &ManifestFlags,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<ExitCode, CoreError> {
    let json = flags.output == OutputFormat::Json;
    if flags.source == ManifestSource::Offline {
        let record = xtoolbox_core::update_check::load_update_check_record(paths)
            .ok()
            .flatten();
        let outcome = xtoolbox_core::update_check::BackgroundCheckOutcome {
            status: xtoolbox_core::update_check::BackgroundCheckStatus::Suppressed,
            record,
        };
        if json {
            return Ok(emit_json(&outcome, stdout, stderr));
        }
        return Ok(ExitCode::SUCCESS);
    }

    let channel = flags
        .channel
        .unwrap_or_else(|| config.effective_channel(TOOLBOX_VERSION));
    let url = flags
        .manifest_url
        .clone()
        .unwrap_or_else(|| config.manifest_url_for(channel));
    let pubkey = flags
        .pubkey
        .as_deref()
        .unwrap_or(PRODUCTION_MINISIGN_PUBKEY);
    let client = DownloadClient::new(DownloadConfig {
        allow_loopback_http: flags.allow_loopback_http,
        retries_max: 1,
        ..DownloadConfig::default()
    })
    .with_manifest_channel(channel);
    let env_vars = UpdateCheckEnv::from_process();
    match run_background_update_check(
        paths,
        &client,
        channel,
        &url,
        pubkey,
        &env_vars,
        unix_timestamp_secs(),
    ) {
        Ok(outcome) => {
            if json {
                Ok(emit_json(&outcome, stdout, stderr))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Err(err) => {
            if json {
                Err(err)
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
    }
}

fn resolve_manifest(
    paths: &ToolboxPaths,
    config: &ToolboxConfig,
    flags: &ManifestFlags,
) -> Result<(DownloadClient, SignedManifest), CoreError> {
    let channel = flags
        .channel
        .unwrap_or_else(|| config.effective_channel(TOOLBOX_VERSION));
    let url = flags
        .manifest_url
        .clone()
        .unwrap_or_else(|| config.manifest_url_for(channel));
    let pubkey = flags
        .pubkey
        .as_deref()
        .unwrap_or(PRODUCTION_MINISIGN_PUBKEY);
    let client = DownloadClient::new(DownloadConfig {
        allow_loopback_http: flags.allow_loopback_http,
        ..DownloadConfig::default()
    })
    .with_manifest_channel(channel);

    if flags.source == ManifestSource::Offline {
        let Some(cached) = client.cached_manifest(paths, pubkey)? else {
            return Err(CoreError::ManifestInvalid {
                message: String::from("no verified cached manifest found for --offline"),
            });
        };
        return Ok((client, cached));
    }

    let manifest = client.fetch_and_verify_manifest(paths, &url, pubkey)?;
    Ok((client, manifest))
}

fn build_install_options(flags: &ManifestFlags) -> InstallOptions {
    InstallOptions {
        allow_preview: flags.allow_preview,
        verify_smoke: flags.verify_smoke,
        ..InstallOptions::default()
    }
}

fn parse_manifest_command_args(
    args: &[String],
    command_name: &str,
) -> Result<(ManifestFlags, Vec<String>), String> {
    let mut flags = ManifestFlags {
        verify_smoke: true,
        ..ManifestFlags::default()
    };
    let mut check = false;
    let mut background = false;
    let mut positionals = Vec::new();
    let mut idx: usize = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "--json" => flags.output = OutputFormat::Json,
            "--check" => check = true,
            "--preview" => flags.allow_preview = true,
            "--allow-loopback-http" => flags.allow_loopback_http = true,
            "--no-smoke" => flags.verify_smoke = false,
            "--offline" => flags.source = ManifestSource::Offline,
            "--background" => background = true,
            "-y" | "--yes" => {}
            "--channel" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--channel requires a value (stable|nightly)"))?;
                flags.channel =
                    Some(Channel::parse(val).ok_or_else(|| {
                        format!("invalid channel '{val}' (expected stable|nightly)")
                    })?);
            }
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
                flags.pubkey = Some(val.clone());
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for {command_name}"));
            }
            other => positionals.push(other.to_owned()),
        }
        idx = idx.saturating_add(1);
    }

    if background {
        if command_name != "update" {
            return Err(String::from("--background is only supported for update"));
        }
        if !check {
            return Err(String::from("--background requires --check"));
        }
        flags.update_mode = UpdateMode::BackgroundCheck;
    } else if check {
        flags.update_mode = UpdateMode::CheckOnly;
    }

    Ok((flags, positionals))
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

fn emit_status(
    report: &StatusOutput,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(report, stdout, stderr);
    }
    write_line(stdout, format_args!("{PRODUCT_NAME} {}", report.version));
    write_line(stdout, format_args!("channel: {}", report.channel.as_str()));
    write_line(
        stdout,
        format_args!("swift provider: {}", report.swift_provider),
    );
    write_line(
        stdout,
        format_args!(
            "container engine: {}",
            report
                .container_engine
                .map_or("default (podman)", ContainerEngine::as_str)
        ),
    );
    write_line(stdout, format_args!("bare shims: {}", report.bare_shims));
    if let Some(pins) = &report.project_pins {
        write_line(
            stdout,
            format_args!("project pins: {}", pins.source_path.display()),
        );
    }
    write_line(
        stdout,
        format_args!("data dir: {}", report.paths.data.display()),
    );
    for entry in &report.components {
        let active = entry.store.active.as_deref().unwrap_or("none");
        let pin_note = entry
            .pinned
            .as_deref()
            .map_or(String::new(), |v| format!(" (pinned {v})"));
        write_line(
            stdout,
            format_args!(
                "  {:<8} active={active}{pin_note}",
                entry.store.component.as_str()
            ),
        );
    }
    for warning in &report.compat_warnings {
        write_line(stderr, format_args!("{PRODUCT_NAME}: warning: {warning}"));
    }
    ExitCode::SUCCESS
}

fn emit_rollback(
    rb: &RollbackResult,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(rb, stdout, stderr);
    }
    write_line(
        stdout,
        format_args!(
            "Rolled back {} to {}",
            rb.component.as_str(),
            rb.restored_version
        ),
    );
    ExitCode::SUCCESS
}

fn emit_install(
    outcome: &InstallOutcome,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(outcome, stdout, stderr);
    }
    let verb = if outcome.already_installed {
        "Activated existing"
    } else {
        "Installed and activated"
    };
    write_line(
        stdout,
        format_args!("{verb} {} {}", outcome.component.as_str(), outcome.version),
    );
    for warning in &outcome.compat_warnings {
        write_line(stderr, format_args!("{PRODUCT_NAME}: warning: {warning}"));
    }
    if let Some(notice) = &outcome.sdk_status_notice {
        write_line(stderr, format_args!("{PRODUCT_NAME}: note: {notice}"));
    }
    ExitCode::SUCCESS
}

fn emit_update_check(
    channel: Channel,
    manifest_version: &str,
    entries: &[UpdateCheckEntry],
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        let payload = UpdateCheckOutput {
            channel,
            manifest_version: manifest_version.to_owned(),
            entries: entries.to_vec(),
        };
        return emit_json(&payload, stdout, stderr);
    }
    write_line(
        stdout,
        format_args!(
            "Channel {} (manifest {manifest_version}):",
            channel.as_str()
        ),
    );
    for entry in entries {
        let current = entry.installed_version.as_deref().unwrap_or("none");
        let note = if entry.skipped_due_to_pin {
            "pinned"
        } else if entry.update_available {
            "update available"
        } else {
            "up to date"
        };
        write_line(
            stdout,
            format_args!(
                "  {:<8} {current} -> {} ({note})",
                entry.component.as_str(),
                entry.manifest_version
            ),
        );
    }
    ExitCode::SUCCESS
}

fn emit_update_apply(
    summary: &UpdateApplyOutput,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(summary, stdout, stderr);
    }
    if summary.applied.is_empty() {
        write_line(
            stdout,
            format_args!(
                "All unpinned components are up to date (channel {}).",
                summary.channel.as_str()
            ),
        );
    } else {
        for item in &summary.applied {
            write_line(
                stdout,
                format_args!("Updated {} to {}", item.component.as_str(), item.version),
            );
        }
    }
    for pinned in &summary.skipped_pinned {
        write_line(
            stderr,
            format_args!(
                "{PRODUCT_NAME}: skipped pinned component '{}'",
                pinned.as_str()
            ),
        );
    }
    for item in &summary.applied {
        for warning in &item.compat_warnings {
            write_line(stderr, format_args!("{PRODUCT_NAME}: warning: {warning}"));
        }
        if let Some(notice) = &item.sdk_status_notice {
            write_line(stderr, format_args!("{PRODUCT_NAME}: note: {notice}"));
        }
    }
    ExitCode::SUCCESS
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

fn fail_err(stderr: &mut dyn Write, err: &CoreError) -> ExitCode {
    write_line(stderr, format_args!("{PRODUCT_NAME}: {err}"));
    ExitCode::from(EXIT_UNAVAILABLE)
}

fn fail_msg(stderr: &mut dyn Write, message: &str) -> ExitCode {
    write_line(stderr, format_args!("{PRODUCT_NAME}: {message}"));
    ExitCode::from(EXIT_UNAVAILABLE)
}
