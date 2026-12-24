//! Stage 1 management CLI commands (`status`, `which`, `pin`, `unpin`,
//! `rollback`, `install`, `update`), each supporting `--json` output.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::Serialize;

use xtoolbox_core::apple_store::{
    CleanupMode, DiskUsageReport, GarbageCollectReport, disk_usage_report, run_garbage_collect,
};
use xtoolbox_core::atomic::{ComponentLock, format_lock_held_error, read_lock_holder};
use xtoolbox_core::config::ToolboxConfig;
use xtoolbox_core::downloader::{
    DownloadClient, DownloadConfig, format_bytes_human, format_elapsed_human, format_eta_secs,
    format_mib_per_sec, format_speed_human,
};
use xtoolbox_core::installer::{
    InstallOptions, InstallOutcome, UpdateCheckEntry, UpstreamInstallOptions,
    collect_compat_warnings, install_from_manifest, install_from_upstream, plan_updates,
    plan_upstream_update, rollback_component,
};
use xtoolbox_core::manifest::{
    Channel, ComponentId, PRODUCTION_MINISIGN_PUBKEY, SignedManifest, load_cached_manifest,
};
use xtoolbox_core::paths::ToolboxPaths;
use xtoolbox_core::project::{ProjectPins, discover_project_pins};
use xtoolbox_core::store::{ComponentStore, ComponentStoreReport, InstallTrust, RollbackResult};
use xtoolbox_core::swift::{IsolatedSwiftlyProvider, SwiftProvider};
use xtoolbox_core::update_check::{UpdateCheckEnv, run_background_update_check};
use xtoolbox_core::upstream::{DEFAULT_XTOOL_RELEASES_API_URL, UpstreamPolicy};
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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum LockWaitPolicy {
    #[default]
    Wait,
    NoWait,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum InstallSource {
    #[default]
    Manifest,
    Upstream,
}

#[derive(Debug, Default)]
struct ManifestFlags {
    channel: Option<Channel>,
    manifest_url: Option<String>,
    pubkey: Option<String>,
    output: OutputFormat,
    update_mode: UpdateMode,
    source: ManifestSource,
    install_source: InstallSource,
    allow_loopback_http: bool,
    allow_preview: bool,
    verify_smoke: bool,
    wait: LockWaitPolicy,
    upstream_policy: UpstreamPolicy,
    upstream_url: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    disk: Option<DiskUsageReport>,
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

/// Executes `xtoolbox status [--disk] [--json]`.
pub fn cmd_status(
    args: &[String],
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let (json, include_disk) = match parse_status_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    match build_status(paths, cwd, include_disk) {
        Ok(report) => emit_status(&report, json, stdout, stderr),
        Err(err) => fail_err(stderr, &err),
    }
}

/// Executes `xtoolbox disk [--json]`.
pub fn cmd_disk(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let json = match parse_json_only_flag(args, "disk") {
        Ok(flag) => flag,
        Err(msg) => return fail_msg(stderr, &msg),
    };
    match disk_usage_report(paths) {
        Ok(report) => {
            if json {
                emit_json(&report, stdout, stderr)
            } else {
                emit_disk_usage_section(&report, stdout);
                ExitCode::SUCCESS
            }
        }
        Err(err) => fail_err(stderr, &err),
    }
}

/// Executes `xtoolbox gc [--dry-run] [-y|--yes] [--no-wait] [--json]`.
pub fn cmd_gc(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let Some(opts) = (match parse_cleanup_options(args, CleanupScope::Gc) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_msg(stderr, &msg),
    }) else {
        write_line(
            stdout,
            format_args!("usage: {PRODUCT_NAME} gc [--dry-run] [-y|--yes] [--no-wait] [--json]"),
        );
        return ExitCode::SUCCESS;
    };
    let preview = match run_garbage_collect(paths, CleanupMode::DryRun, opts.wait, Some(stderr)) {
        Ok(report) => report,
        Err(err) => return fail_err(stderr, &err),
    };
    if opts.mode == CleanupMode::DryRun {
        return emit_gc_report(&preview, opts.json, stdout, stderr);
    }
    if preview.removed_count > 0 {
        match confirm_cleanup_action(
            "gc",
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
                    format_args!("{PRODUCT_NAME}: gc aborted; no files deleted."),
                );
                return ExitCode::SUCCESS;
            }
            Err(msg) => return fail_msg(stderr, &msg),
        }
    }
    match run_garbage_collect(paths, CleanupMode::Apply, opts.wait, Some(stderr)) {
        Ok(report) => emit_gc_report(&report, opts.json, stdout, stderr),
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

    match run_install_op(paths, component, requested_version, &flags, stderr) {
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

fn build_status(
    paths: &ToolboxPaths,
    cwd: Option<&Path>,
    include_disk: bool,
) -> Result<StatusOutput, CoreError> {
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
    let disk = if include_disk {
        Some(disk_usage_report(paths)?)
    } else {
        None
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
        disk,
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

struct ComponentProgressState {
    component: ComponentId,
    started_at: Instant,
    last_emit: Option<Instant>,
    last_milestone_pct: u64,
    total_bytes: u64,
    tty: bool,
    inline_active: bool,
}

impl ComponentProgressState {
    fn new(component: ComponentId, tty: bool) -> Self {
        Self {
            component,
            started_at: Instant::now(),
            last_emit: None,
            last_milestone_pct: 0,
            total_bytes: 0,
            tty,
            inline_active: false,
        }
    }

    fn update(&mut self, done: u64, total: u64, sink: &mut dyn Write) {
        if total == 0 {
            return;
        }
        self.total_bytes = total;
        let pct = done
            .saturating_mul(100)
            .checked_div(total)
            .unwrap_or(0)
            .min(100);
        let milestone = pct / 25;
        let should_emit = if self.tty {
            done >= total
                || self.last_emit.is_none()
                || self
                    .last_emit
                    .is_some_and(|t| t.elapsed() >= std::time::Duration::from_millis(150))
        } else {
            done >= total || milestone > self.last_milestone_pct || self.last_emit.is_none()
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
        let eta = total
            .saturating_sub(done)
            .checked_div(speed.max(1))
            .unwrap_or(0);
        let name = self.component.as_str();
        if self.tty {
            drop(write!(
                sink,
                "\r\x1b[2K[{name}] {pct:>3}%  {} / {}  {}  ETA {}",
                format_bytes_human(done),
                format_bytes_human(total),
                format_speed_human(speed),
                format_eta_secs(eta)
            ));
            drop(sink.flush());
            self.inline_active = true;
        } else {
            drop(writeln!(
                sink,
                "[{name}] Downloading: {pct}% ({} / {}, {}, ETA {})",
                format_bytes_human(done),
                format_bytes_human(total),
                format_speed_human(speed),
                format_eta_secs(eta)
            ));
            drop(sink.flush());
        }
    }

    fn finish_line(&mut self, sink: &mut dyn Write) {
        if self.inline_active {
            drop(writeln!(sink));
            drop(sink.flush());
            self.inline_active = false;
        }
    }
}

fn check_component_lock_no_wait(
    paths: &ToolboxPaths,
    component: ComponentId,
) -> Result<(), CoreError> {
    if let Err(CoreError::LockContended { path, .. }) = ComponentLock::try_acquire(paths, component)
    {
        let holder = read_lock_holder(&path);
        return Err(CoreError::ConfigInvalid {
            message: format_lock_held_error(&path, &holder),
        });
    }
    Ok(())
}

fn attach_component_progress(
    client: DownloadClient,
    component: ComponentId,
    json: bool,
) -> (DownloadClient, Option<Arc<Mutex<ComponentProgressState>>>) {
    if json {
        return (client, None);
    }
    let state = Arc::new(Mutex::new(ComponentProgressState::new(
        component,
        io::stderr().is_terminal(),
    )));
    let hook_state = Arc::clone(&state);
    let wired = client.with_progress(move |done, total| {
        if let Ok(mut guard) = hook_state.lock() {
            let mut err = io::stderr();
            guard.update(done, total, &mut err);
        }
    });
    (wired, Some(state))
}

fn emit_component_completion_timing(
    verb: &str,
    component: ComponentId,
    version: &str,
    bytes: u64,
    elapsed: std::time::Duration,
    stderr: &mut dyn Write,
) {
    let elapsed_str = format_elapsed_human(elapsed);
    if bytes > 0 {
        let throughput = format_mib_per_sec(bytes, elapsed);
        write_line(
            stderr,
            format_args!(
                "[{}] {verb}: {} {version} in {elapsed_str} ({throughput})",
                component.as_str(),
                component.as_str(),
            ),
        );
    } else {
        write_line(
            stderr,
            format_args!(
                "[{}] {verb}: {} {version} in {elapsed_str}",
                component.as_str(),
                component.as_str(),
            ),
        );
    }
}

fn finish_component_tracker(
    tracker: Option<Arc<Mutex<ComponentProgressState>>>,
    stderr: &mut dyn Write,
) -> u64 {
    let Some(state) = tracker else {
        return 0;
    };
    let Ok(mut guard) = state.lock() else {
        return 0;
    };
    guard.finish_line(stderr);
    guard.total_bytes
}

fn run_install_op(
    paths: &ToolboxPaths,
    component: ComponentId,
    requested_version: Option<&str>,
    flags: &ManifestFlags,
    stderr: &mut dyn Write,
) -> Result<InstallOutcome, CoreError> {
    if flags.install_source == InstallSource::Upstream {
        return run_upstream_install_op(paths, component, requested_version, flags, stderr);
    }
    let started = Instant::now();
    let config = ToolboxConfig::load(paths)?;
    if flags.wait == LockWaitPolicy::NoWait {
        check_component_lock_no_wait(paths, component)?;
    }
    let (client, manifest) = resolve_manifest(paths, &config, flags)?;
    let options = build_install_options(flags);
    let json = flags.output == OutputFormat::Json;
    if !json {
        write_line(
            stderr,
            format_args!(
                "[{}] Checking and installing {}...",
                component.as_str(),
                component.as_str()
            ),
        );
    }
    let (client, tracker) = attach_component_progress(client, component, json);
    let outcome = install_from_manifest(
        paths,
        &config,
        &client,
        &manifest,
        component,
        requested_version,
        &options,
    );
    let total_bytes = finish_component_tracker(tracker, stderr);
    if let Ok(ref installed) = outcome
        && !json
    {
        let transferred = if installed.already_installed {
            0
        } else {
            total_bytes
        };
        emit_component_completion_timing(
            "Ready",
            component,
            &installed.version,
            transferred,
            started.elapsed(),
            stderr,
        );
    }
    outcome
}

fn apply_single_update_entry(
    paths: &ToolboxPaths,
    config: &ToolboxConfig,
    client: &DownloadClient,
    manifest: &SignedManifest,
    entry: &UpdateCheckEntry,
    flags: &ManifestFlags,
    stderr: &mut dyn Write,
) -> Result<InstallOutcome, CoreError> {
    let started = Instant::now();
    if flags.wait == LockWaitPolicy::NoWait {
        check_component_lock_no_wait(paths, entry.component)?;
    }
    let json = flags.output == OutputFormat::Json;
    if !json {
        write_line(
            stderr,
            format_args!(
                "[{}] Updating {} -> {}...",
                entry.component.as_str(),
                entry.component.as_str(),
                entry.manifest_version
            ),
        );
    }
    let (comp_client, tracker) = attach_component_progress(client.clone(), entry.component, json);
    let options = build_install_options(flags);
    let outcome = install_from_manifest(
        paths,
        config,
        &comp_client,
        manifest,
        entry.component,
        None,
        &options,
    );
    let total_bytes = finish_component_tracker(tracker, stderr);
    let outcome = outcome?;
    if !json {
        let transferred = if outcome.already_installed {
            0
        } else {
            total_bytes
        };
        emit_component_completion_timing(
            "Updated",
            entry.component,
            &outcome.version,
            transferred,
            started.elapsed(),
            stderr,
        );
    }
    Ok(outcome)
}

fn run_upstream_install_op(
    paths: &ToolboxPaths,
    component: ComponentId,
    requested_version: Option<&str>,
    flags: &ManifestFlags,
    stderr: &mut dyn Write,
) -> Result<InstallOutcome, CoreError> {
    let started = Instant::now();
    let config = ToolboxConfig::load(paths)?;
    if flags.wait == LockWaitPolicy::NoWait {
        check_component_lock_no_wait(paths, component)?;
    }
    let client = DownloadClient::new(DownloadConfig {
        allow_loopback_http: flags.allow_loopback_http,
        ..DownloadConfig::default()
    });
    let options = build_upstream_options(flags);
    let json = flags.output == OutputFormat::Json;
    if !json {
        write_line(
            stderr,
            format_args!(
                "[{}] Checking upstream GitHub release for {}...",
                component.as_str(),
                component.as_str()
            ),
        );
    }
    let (client, tracker) = attach_component_progress(client, component, json);
    let outcome = install_from_upstream(
        paths,
        &config,
        &client,
        component,
        requested_version,
        &options,
    );
    let total_bytes = finish_component_tracker(tracker, stderr);
    if let Ok(ref installed) = outcome
        && !json
    {
        let transferred = if installed.already_installed {
            0
        } else {
            total_bytes
        };
        emit_component_completion_timing(
            "Ready",
            component,
            &installed.version,
            transferred,
            started.elapsed(),
            stderr,
        );
    }
    outcome
}

fn run_upstream_update_op(
    paths: &ToolboxPaths,
    config: &ToolboxConfig,
    targets: &[ComponentId],
    flags: &ManifestFlags,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<ExitCode, CoreError> {
    if targets != [ComponentId::Xtool] {
        return Err(CoreError::ConfigInvalid {
            message: String::from(
                "--upstream requires an explicit supported component (currently: xtoolbox update xtool --upstream)",
            ),
        });
    }
    let component = ComponentId::Xtool;
    let client = DownloadClient::new(DownloadConfig {
        allow_loopback_http: flags.allow_loopback_http,
        ..DownloadConfig::default()
    });
    let options = build_upstream_options(flags);
    let entry = plan_upstream_update(paths, config, &client, component, true, &options)?;
    let json = flags.output == OutputFormat::Json;
    let channel = flags
        .channel
        .unwrap_or_else(|| config.effective_channel(TOOLBOX_VERSION));
    if flags.update_mode == UpdateMode::CheckOnly {
        return Ok(emit_update_check(
            channel,
            "upstream",
            &[entry],
            json,
            stdout,
            stderr,
        ));
    }
    let mut applied = Vec::new();
    let mut skipped_pinned = Vec::new();
    if entry.skipped_due_to_pin {
        skipped_pinned.push(component);
    } else if entry.update_available {
        let installed = run_upstream_install_op(
            paths,
            component,
            Some(&entry.manifest_version),
            flags,
            stderr,
        )?;
        applied.push(installed);
    }
    let summary = UpdateApplyOutput {
        channel,
        manifest_version: String::from("upstream"),
        applied,
        skipped_pinned,
    };
    Ok(emit_update_apply(&summary, json, stdout, stderr))
}

fn run_update_op(
    paths: &ToolboxPaths,
    targets: &[ComponentId],
    flags: &ManifestFlags,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<ExitCode, CoreError> {
    let config = ToolboxConfig::load(paths)?;
    if flags.install_source == InstallSource::Upstream {
        return run_upstream_update_op(paths, &config, targets, flags, stdout, stderr);
    }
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

    let started = Instant::now();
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
        applied.push(apply_single_update_entry(
            paths, &config, &client, &manifest, entry, flags, stderr,
        )?);
    }

    if !json {
        write_line(
            stderr,
            format_args!(
                "Completed update ({} component(s) applied) in {}",
                applied.len(),
                format_elapsed_human(started.elapsed()),
            ),
        );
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

fn build_upstream_options(flags: &ManifestFlags) -> UpstreamInstallOptions {
    UpstreamInstallOptions {
        api_url: flags
            .upstream_url
            .clone()
            .unwrap_or_else(|| DEFAULT_XTOOL_RELEASES_API_URL.to_owned()),
        policy: flags.upstream_policy,
        verify_smoke: flags.verify_smoke,
        asset_key_override: None,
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
            "--no-wait" => flags.wait = LockWaitPolicy::NoWait,
            "--offline" => flags.source = ManifestSource::Offline,
            "--background" => background = true,
            "--upstream" => flags.install_source = InstallSource::Upstream,
            "--allow-prerelease" => flags.upstream_policy.allow_prerelease = true,
            "--allow-major" => flags.upstream_policy.allow_major_upgrade = true,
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
            "--upstream-url" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .ok_or_else(|| String::from("--upstream-url requires a URL"))?;
                flags.upstream_url = Some(val.clone());
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for {command_name}"));
            }
            other => positionals.push(other.to_owned()),
        }
        idx = idx.saturating_add(1);
    }

    validate_manifest_flags(&mut flags, command_name, check, background)?;
    Ok((flags, positionals))
}

fn validate_manifest_flags(
    flags: &mut ManifestFlags,
    command_name: &str,
    check: bool,
    background: bool,
) -> Result<(), String> {
    let has_upstream_opts = flags.upstream_policy.allow_prerelease
        || flags.upstream_policy.allow_major_upgrade
        || flags.upstream_url.is_some();
    if flags.install_source != InstallSource::Upstream && has_upstream_opts {
        return Err(String::from(
            "--allow-prerelease, --allow-major, and --upstream-url require --upstream",
        ));
    }
    if flags.install_source == InstallSource::Upstream
        && (flags.source == ManifestSource::Offline || background)
    {
        return Err(String::from(
            "--upstream cannot be combined with --offline or --background",
        ));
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
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CleanupScope {
    Gc,
    ApplePrune,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfirmPolicy {
    PromptIfTty,
    Yes,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CleanupOptions {
    pub mode: CleanupMode,
    pub confirm: ConfirmPolicy,
    pub json: bool,
    pub wait: bool,
}

pub(crate) fn parse_cleanup_options(
    args: &[String],
    scope: CleanupScope,
) -> Result<Option<CleanupOptions>, String> {
    let mut mode = CleanupMode::Apply;
    let mut confirm = ConfirmPolicy::PromptIfTty;
    let mut json = false;
    let mut wait = true;
    for arg in args {
        match arg.as_str() {
            "--dry-run" => mode = CleanupMode::DryRun,
            "-y" | "--yes" => confirm = ConfirmPolicy::Yes,
            "--no-wait" => wait = false,
            "--json" => json = true,
            "--partials" if scope == CleanupScope::ApplePrune => {}
            "-h" | "--help" | "help" => return Ok(None),
            other => {
                let name = match scope {
                    CleanupScope::Gc => "gc",
                    CleanupScope::ApplePrune => "apple prune",
                };
                return Err(format!("unknown argument '{other}' for {name}"));
            }
        }
    }
    Ok(Some(CleanupOptions {
        mode,
        confirm,
        json,
        wait,
    }))
}

pub(crate) fn confirm_cleanup_action(
    command: &str,
    item_count: usize,
    reclaim_human: &str,
    confirm: ConfirmPolicy,
    json: bool,
    stderr: &mut dyn Write,
) -> Result<bool, String> {
    if confirm == ConfirmPolicy::Yes {
        return Ok(true);
    }
    let stdin = io::stdin();
    if json || !stdin.is_terminal() {
        return Err(format!(
            "{command}: would delete {item_count} item(s) ({reclaim_human}); pass -y/--yes to confirm or --dry-run to preview"
        ));
    }
    drop(write!(
        stderr,
        "{PRODUCT_NAME}: {command} will reclaim {reclaim_human} across {item_count} item(s); proceed? [y/N]: "
    ));
    drop(stderr.flush());
    let mut answer = String::new();
    let mut handle = stdin.lock().take(64);
    drop(handle.read_line(&mut answer));
    let clean = answer.trim().to_ascii_lowercase();
    Ok(matches!(clean.as_str(), "y" | "yes"))
}

fn parse_status_args(args: &[String]) -> Result<(bool, bool), String> {
    let mut json = false;
    let mut disk = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            "--disk" => disk = true,
            other => return Err(format!("unknown argument '{other}' for status")),
        }
    }
    Ok((json, disk))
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
        let trust_note = if entry.store.active_trust == Some(InstallTrust::UpstreamUnverified) {
            " [upstream-unverified]"
        } else {
            ""
        };
        write_line(
            stdout,
            format_args!(
                "  {:<8} active={active}{pin_note}{trust_note}",
                entry.store.component.as_str()
            ),
        );
    }
    if let Some(disk) = &report.disk {
        emit_disk_usage_section(disk, stdout);
    }
    for warning in &report.compat_warnings {
        write_line(stderr, format_args!("{PRODUCT_NAME}: warning: {warning}"));
    }
    ExitCode::SUCCESS
}

fn emit_disk_usage_section(disk: &DiskUsageReport, stdout: &mut dyn Write) {
    write_line(
        stdout,
        format_args!(
            "disk usage: {} total ({} free of {} available)",
            disk.total_used_human, disk.fs_available_human, disk.fs_total_human
        ),
    );
    write_line(
        stdout,
        format_args!(
            "  apple store:   {:>10}  ({} referenced: {}, {} unreferenced: {})",
            disk.apple_store.total_human,
            disk.apple_store.referenced_count,
            disk.apple_store.referenced_human,
            disk.apple_store.unreferenced_count,
            disk.apple_store.unreferenced_human,
        ),
    );
    write_line(
        stdout,
        format_args!("  components:    {:>10}", disk.components_total_human),
    );
    for comp in &disk.components {
        let active = comp.active_version.as_deref().unwrap_or("none");
        write_line(
            stdout,
            format_args!(
                "    {:<10}   {:>10}  (active={active}, versions={})",
                comp.component.as_str(),
                comp.human,
                comp.version_count,
            ),
        );
    }
    write_line(
        stdout,
        format_args!(
            "  downloads:     {:>10}  ({} partial transfer(s), {})",
            disk.downloads.total_human, disk.downloads.partial_count, disk.downloads.partial_human,
        ),
    );
    write_line(
        stdout,
        format_args!(
            "  xsim:          {:>10}  (runtimes={}, state={}, prepared={})",
            disk.xsim.total_human,
            disk.xsim.runtimes_human,
            disk.xsim.state_human,
            disk.xsim.prepared_runtime_count,
        ),
    );
    write_line(
        stdout,
        format_args!("  logs & cache:  {:>10}", disk.logs_and_caches_human),
    );
}

fn emit_gc_report(
    report: &GarbageCollectReport,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(report, stdout, stderr);
    }
    let verb = if report.dry_run {
        "Would reclaim"
    } else {
        "Reclaimed"
    };
    write_line(
        stdout,
        format_args!(
            "{verb} {} across {} item(s) (reconciled {} stale pending ref(s)).",
            report.reclaimed_human, report.removed_count, report.reconciled_pending_refs
        ),
    );
    for entry in &report.entries {
        write_line(
            stdout,
            format_args!(
                "  [{}] {:>10}  {} ({})",
                entry.category,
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
                "{PRODUCT_NAME}: skipped {} active locked item(s)",
                report.skipped_active_count
            ),
        );
    }
    if report.unreferenced_apple_count > 0 {
        write_line(
            stderr,
            format_args!(
                "{PRODUCT_NAME}: preserved {} unreferenced Apple Store archive(s) ({}); remove explicitly with 'xtoolbox apple remove <hash>'",
                report.unreferenced_apple_count, report.unreferenced_apple_human
            ),
        );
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

fn emit_upstream_trust_warning(outcome: &InstallOutcome, stderr: &mut dyn Write) {
    if outcome.trust != InstallTrust::UpstreamUnverified {
        return;
    }
    write_line(
        stderr,
        format_args!(
            "{PRODUCT_NAME}: warning: {} {} was installed from upstream GitHub (not verified by StackFlip signed manifest)",
            outcome.component.as_str(),
            outcome.version
        ),
    );
    if let Some(sha) = &outcome.sha256 {
        write_line(stderr, format_args!("{PRODUCT_NAME}: sha256: {sha}"));
    }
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
    emit_upstream_trust_warning(outcome, stderr);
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
        emit_upstream_trust_warning(item, stderr);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn component_completion_timing_formats_elapsed_and_optional_throughput() {
        let mut with_bytes = Vec::new();
        emit_component_completion_timing(
            "Ready",
            ComponentId::Xtool,
            "1.2.3",
            2 * 1024 * 1024,
            std::time::Duration::from_millis(250),
            &mut with_bytes,
        );
        let msg = String::from_utf8(with_bytes).unwrap();
        assert!(msg.contains("[xtool] Ready: xtool 1.2.3 in 250ms (8.00 MiB/s)"));

        let mut cached = Vec::new();
        emit_component_completion_timing(
            "Updated",
            ComponentId::Swift,
            "6.1",
            0,
            std::time::Duration::from_millis(40),
            &mut cached,
        );
        let cached_msg = String::from_utf8(cached).unwrap();
        assert!(cached_msg.contains("[swift] Updated: swift 6.1 in 40ms"));
        assert!(!cached_msg.contains("MiB/s"));
    }
}
