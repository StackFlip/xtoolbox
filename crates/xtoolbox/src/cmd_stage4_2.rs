//! Stage 4.2 developer onboarding CLI commands: `lldb-setup`, `symbolicate`,
//! `device`, `distro`, and `apple sdk-mode`.
//!
//! Every command supports `--json` (emitting strictly valid JSON on stdout and
//! errors/warnings on stderr).

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use serde::Serialize;

use xtoolbox_core::PRODUCT_NAME;
use xtoolbox_core::dev_onboarding::{
    DeviceWorkflowOptions, DeviceWorkflowReport, DistroOnboardingReport, IpsSymbolicationReport,
    LldbShadowOptions, LldbShadowSetup, OnboardingEnvSnapshot, SdkMode, SdkModeReport,
    SymbolicateOptions, configure_sdk_mode, inspect_distro_file, inspect_usb_readiness,
    plan_tailnet_workflow, prepare_lldb_shadow, symbolicate_ips_report_with_options,
};
use xtoolbox_core::paths::ToolboxPaths;

use crate::dispatch::EXIT_UNAVAILABLE;
use crate::{write_line, write_raw};

/// Executes `xtoolbox lldb-setup [--toolchain <dir>] [--sdk <dir>] [--python-home <dir>] [--copy] [--json]`.
pub fn cmd_lldb_setup(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_lldb_args(args) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => {
            write_raw(stdout, format_args!("{LLDB_HELP}"));
            return ExitCode::SUCCESS;
        }
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let env = OnboardingEnvSnapshot::from_process();
    let opts = LldbShadowOptions {
        toolchain_usr: flags.toolchain,
        darwin_sdk_bundle: flags.sdk,
        python_home: flags.python_home,
        user_home: env.home,
        swift_sdk_env: env.darwin_sdk,
        force_copy: flags.copy,
    };
    match prepare_lldb_shadow(paths, &opts) {
        Ok(setup) => emit_lldb_setup(&setup, flags.json, stdout, stderr),
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

/// Executes `xtoolbox symbolicate <report.ips> [--binary <path>]... [--demangler <path>] [--all-threads] [--json]`.
pub fn cmd_symbolicate(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_symbolicate_args(args) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => {
            write_raw(stdout, format_args!("{SYMBOLICATE_HELP}"));
            return ExitCode::SUCCESS;
        }
        Err(msg) => return fail_msg(stderr, &msg),
    };
    let Some(report_path) = flags.report.as_deref() else {
        return fail_msg(
            stderr,
            "usage: xtoolbox symbolicate <report.ips> [--binary <path>]... [--all-threads] [--json]",
        );
    };
    let env = OnboardingEnvSnapshot::from_process();
    let opts = SymbolicateOptions {
        demangler_bin: flags.demangler.as_deref(),
        path_env: env.path.as_deref(),
        paths: Some(paths),
        all_threads: flags.all_threads,
    };
    match symbolicate_ips_report_with_options(report_path, &flags.binaries, &opts) {
        Ok(report) => emit_symbolication(&report, flags.json, stdout, stderr),
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

/// Executes `xtoolbox device <usb|tailnet> ... [--json]`.
pub fn cmd_device(
    args: &[String],
    _paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        return fail_msg(
            stderr,
            "usage: xtoolbox device <usb|tailnet> [options] [--json]",
        );
    };
    if matches!(sub, "-h" | "--help" | "help") {
        write_raw(stdout, format_args!("{DEVICE_HELP}"));
        return ExitCode::SUCCESS;
    }
    let tail = args.get(1..).unwrap_or(&[]);
    let flags = match parse_device_args(sub, tail) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => {
            write_raw(stdout, format_args!("{DEVICE_HELP}"));
            return ExitCode::SUCCESS;
        }
        Err(msg) => return fail_msg(stderr, &msg),
    };
    run_device_subcommand(sub, flags, stdout, stderr)
}

fn run_device_subcommand(
    sub: &str,
    flags: DeviceFlags,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let env = OnboardingEnvSnapshot::from_process();
    let opts = DeviceWorkflowOptions {
        udid: flags.udid,
        ios_version: flags.ios_version,
        package_path: flags.package_path,
        bundle_id: flags.bundle_id,
        console_secs: flags.console_secs,
        symbolicate_dir: flags.symbolicate_dir,
        remote_pairing_port: flags.port,
        rsd_host: flags.rsd_host,
        rsd_port: flags.rsd_port,
        usbmuxd_socket_paths: None,
        path_env: env.path,
        distro_family: None,
    };
    match sub {
        "usb" => emit_device_report(&inspect_usb_readiness(&opts), flags.json, stdout, stderr),
        "tailnet" => {
            let Some(ip) = flags.tailnet_ip.as_deref() else {
                return fail_msg(
                    stderr,
                    "usage: xtoolbox device tailnet <tailnet-ip> [--port <49152..=49167>] [--json]",
                );
            };
            match plan_tailnet_workflow(ip, &opts) {
                Ok(report) => emit_device_report(&report, flags.json, stdout, stderr),
                Err(err) => fail_msg(stderr, &err.to_string()),
            }
        }
        other => fail_msg(stderr, &format!("unknown device subcommand '{other}'")),
    }
}

/// Executes `xtoolbox distro [--os-release <path>] [--json]`.
pub fn cmd_distro(
    args: &[String],
    _paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_distro_args(args) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => {
            write_raw(stdout, format_args!("{DISTRO_HELP}"));
            return ExitCode::SUCCESS;
        }
        Err(msg) => return fail_msg(stderr, &msg),
    };
    match inspect_distro_file(flags.os_release.as_deref()) {
        Ok(report) => emit_distro_report(&report, flags.json, stdout, stderr),
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

/// Executes `xtoolbox apple sdk-mode [<full|no-xcode>] [--sysroot <dir>] [--json]`.
pub fn cmd_apple_sdk_mode(
    args: &[String],
    paths: &ToolboxPaths,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let flags = match parse_sdk_mode_args(args) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => {
            write_raw(stdout, format_args!("{SDK_MODE_HELP}"));
            return ExitCode::SUCCESS;
        }
        Err(msg) => return fail_msg(stderr, &msg),
    };
    match configure_sdk_mode(paths, flags.mode, flags.sysroot.as_deref()) {
        Ok(report) => emit_sdk_mode_report(&report, flags.json, stdout, stderr),
        Err(err) => fail_msg(stderr, &err.to_string()),
    }
}

const LLDB_HELP: &str = "\
usage: xtoolbox lldb-setup [--toolchain <dir>] [--sdk <dir>] [--python-home <dir>] [--copy] [--json]
";

const SYMBOLICATE_HELP: &str = "\
usage: xtoolbox symbolicate <report.ips> [--binary <path>]... [--demangler <path>] [--all-threads] [--json]
Symbolicates modern JSON .ips crash reports with local Mach-O binaries and .dSYM bundles.
Pass either or both to --binary, or a folder of .dSYM bundles. A .dSYM next to the binary or its
.app is found automatically and adds source files, lines and inlined functions.
Defaults to faulting thread and lastExceptionBacktrace; pass --all-threads for every thread.
";

const DEVICE_HELP: &str = "\
usage: xtoolbox device <usb|tailnet> [options] [--json]
Checks local host readiness and prints a plan-only workflow (does not execute device commands).
  usb [--udid <id>] [--ios-version <ver>] [--package <path>] [--bundle-id <id>] [--console [SECS]] [--symbolicate [DIR]] [--json]
  tailnet <tailnet-ip> [--port <49152..=49167>] [--udid <id>] [--ios-version <ver>] [--package <path>] [--bundle-id <id>] [--rsd-host <host>] [--rsd-port <port>] [--console [SECS]] [--symbolicate [DIR]] [--json]
";

const DISTRO_HELP: &str = "\
usage: xtoolbox distro [--os-release <path>] [--json]
";

const SDK_MODE_HELP: &str = "\
usage: xtoolbox apple sdk-mode [<full|no-xcode>] [--sysroot <dir>] [--json]
";

#[derive(Default)]
struct LldbFlags {
    toolchain: Option<PathBuf>,
    sdk: Option<PathBuf>,
    python_home: Option<PathBuf>,
    copy: bool,
    json: bool,
}

fn parse_lldb_args(args: &[String]) -> Result<Option<LldbFlags>, String> {
    let mut flags = LldbFlags::default();
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        match arg {
            "-h" | "--help" => return Ok(None),
            "--json" => flags.json = true,
            "--copy" => flags.copy = true,
            "--toolchain" => flags.toolchain = Some(PathBuf::from(req_val(arg, iter.next())?)),
            "--sdk" => flags.sdk = Some(PathBuf::from(req_val(arg, iter.next())?)),
            "--python-home" => flags.python_home = Some(PathBuf::from(req_val(arg, iter.next())?)),
            _ => parse_lldb_eq_or_err(arg, &mut flags)?,
        }
    }
    Ok(Some(flags))
}

fn parse_lldb_eq_or_err(arg: &str, flags: &mut LldbFlags) -> Result<(), String> {
    if let Some(v) = arg.strip_prefix("--toolchain=") {
        flags.toolchain = Some(PathBuf::from(non_empty("--toolchain", v)?));
    } else if let Some(v) = arg.strip_prefix("--sdk=") {
        flags.sdk = Some(PathBuf::from(non_empty("--sdk", v)?));
    } else if let Some(v) = arg.strip_prefix("--python-home=") {
        flags.python_home = Some(PathBuf::from(non_empty("--python-home", v)?));
    } else {
        return Err(format!("unknown option '{arg}' for lldb-setup"));
    }
    Ok(())
}

#[derive(Default)]
struct SymbolicateFlags {
    report: Option<PathBuf>,
    binaries: Vec<PathBuf>,
    demangler: Option<PathBuf>,
    all_threads: bool,
    json: bool,
}

fn parse_symbolicate_args(args: &[String]) -> Result<Option<SymbolicateFlags>, String> {
    let mut flags = SymbolicateFlags::default();
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        match arg {
            "-h" | "--help" => return Ok(None),
            "--json" => flags.json = true,
            "--all-threads" => flags.all_threads = true,
            "--binary" => flags
                .binaries
                .push(PathBuf::from(req_val(arg, iter.next())?)),
            "--demangler" => flags.demangler = Some(PathBuf::from(req_val(arg, iter.next())?)),
            other => {
                if let Some(v) = other.strip_prefix("--binary=") {
                    flags
                        .binaries
                        .push(PathBuf::from(non_empty("--binary", v)?));
                } else if let Some(v) = other.strip_prefix("--demangler=") {
                    flags.demangler = Some(PathBuf::from(non_empty("--demangler", v)?));
                } else if other.starts_with('-') {
                    return Err(format!("unknown option '{other}' for symbolicate"));
                } else if flags.report.is_none() {
                    flags.report = Some(PathBuf::from(other));
                } else {
                    return Err(format!(
                        "unexpected extra argument '{other}' for symbolicate"
                    ));
                }
            }
        }
    }
    Ok(Some(flags))
}

#[derive(Default)]
struct DeviceFlags {
    tailnet_ip: Option<String>,
    port: Option<u16>,
    udid: Option<String>,
    ios_version: Option<String>,
    package_path: Option<PathBuf>,
    bundle_id: Option<String>,
    rsd_host: Option<String>,
    rsd_port: Option<u16>,
    console_secs: Option<u32>,
    symbolicate_dir: Option<PathBuf>,
    json: bool,
}

fn parse_device_args(sub: &str, args: &[String]) -> Result<Option<DeviceFlags>, String> {
    if !matches!(sub, "usb" | "tailnet") {
        return Err(format!("unknown device subcommand '{sub}'"));
    }
    let mut flags = DeviceFlags::default();
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        if matches!(arg, "-h" | "--help") {
            return Ok(None);
        }
        if assign_device_flag(
            sub,
            arg,
            args.get(idx + 1).map(String::as_str),
            &mut flags,
            &mut idx,
        )? {
            idx = idx.saturating_add(1);
            continue;
        }
        if sub == "tailnet" && !arg.starts_with('-') && flags.tailnet_ip.is_none() {
            flags.tailnet_ip = Some(arg.to_owned());
            idx = idx.saturating_add(1);
            continue;
        }
        return Err(format!("invalid argument '{arg}' for 'device {sub}'"));
    }
    Ok(Some(flags))
}

fn assign_device_flag(
    sub: &str,
    arg: &str,
    next: Option<&str>,
    flags: &mut DeviceFlags,
    idx: &mut usize,
) -> Result<bool, String> {
    match arg {
        "--json" => flags.json = true,
        "--udid" | "--ios-version" | "--package" | "--bundle-id" | "--port" | "--rsd-host"
        | "--rsd-port" => {
            *idx = idx.saturating_add(1);
            let val = req_val(arg, next)?;
            apply_device_kv(sub, arg, val, flags)?;
        }
        "--console" => {
            if let Some(v) = next.filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            {
                *idx = idx.saturating_add(1);
                flags.console_secs = Some(parse_pos_u32("--console", v)?);
            } else {
                flags.console_secs = Some(20);
            }
        }
        "--symbolicate" => {
            if let Some(v) = next.filter(|v| !v.is_empty() && !v.starts_with('-')) {
                *idx = idx.saturating_add(1);
                flags.symbolicate_dir = Some(PathBuf::from(v));
            } else {
                flags.symbolicate_dir = Some(PathBuf::from("./crash-reports"));
            }
        }
        _ => return assign_device_eq_flag(sub, arg, flags),
    }
    Ok(true)
}

fn assign_device_eq_flag(sub: &str, arg: &str, flags: &mut DeviceFlags) -> Result<bool, String> {
    for (prefix, key) in [
        ("--udid=", "--udid"),
        ("--ios-version=", "--ios-version"),
        ("--package=", "--package"),
        ("--bundle-id=", "--bundle-id"),
        ("--port=", "--port"),
        ("--rsd-host=", "--rsd-host"),
        ("--rsd-port=", "--rsd-port"),
    ] {
        if let Some(val) = arg.strip_prefix(prefix) {
            apply_device_kv(sub, key, non_empty(key, val)?, flags)?;
            return Ok(true);
        }
    }
    if let Some(val) = arg.strip_prefix("--console=") {
        flags.console_secs = Some(parse_pos_u32("--console", val)?);
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--symbolicate=") {
        flags.symbolicate_dir = Some(PathBuf::from(non_empty("--symbolicate", val)?));
        return Ok(true);
    }
    Ok(false)
}

fn apply_device_kv(sub: &str, key: &str, val: &str, flags: &mut DeviceFlags) -> Result<(), String> {
    match key {
        "--udid" => flags.udid = Some(val.to_owned()),
        "--ios-version" => flags.ios_version = Some(val.to_owned()),
        "--package" => flags.package_path = Some(PathBuf::from(val)),
        "--bundle-id" => flags.bundle_id = Some(val.to_owned()),
        "--port" if sub == "tailnet" => flags.port = Some(parse_port("--port", val)?),
        "--rsd-host" if sub == "tailnet" => flags.rsd_host = Some(val.to_owned()),
        "--rsd-port" if sub == "tailnet" => flags.rsd_port = Some(parse_port("--rsd-port", val)?),
        _ => {
            return Err(format!(
                "option '{key}' is not supported for 'device {sub}'"
            ));
        }
    }
    Ok(())
}

#[derive(Default)]
struct DistroFlags {
    os_release: Option<PathBuf>,
    json: bool,
}

fn parse_distro_args(args: &[String]) -> Result<Option<DistroFlags>, String> {
    let mut flags = DistroFlags::default();
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        match arg {
            "-h" | "--help" => return Ok(None),
            "--json" => flags.json = true,
            "--os-release" => flags.os_release = Some(PathBuf::from(req_val(arg, iter.next())?)),
            other => {
                if let Some(v) = other.strip_prefix("--os-release=") {
                    flags.os_release = Some(PathBuf::from(non_empty("--os-release", v)?));
                } else {
                    return Err(format!("unknown option '{other}' for distro"));
                }
            }
        }
    }
    Ok(Some(flags))
}

#[derive(Default)]
struct SdkModeFlags {
    mode: Option<SdkMode>,
    sysroot: Option<PathBuf>,
    json: bool,
}

fn parse_sdk_mode_args(args: &[String]) -> Result<Option<SdkModeFlags>, String> {
    let mut flags = SdkModeFlags::default();
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        match arg {
            "-h" | "--help" => return Ok(None),
            "--json" => flags.json = true,
            "--sysroot" => flags.sysroot = Some(PathBuf::from(req_val(arg, iter.next())?)),
            other => {
                if let Some(v) = other.strip_prefix("--sysroot=") {
                    flags.sysroot = Some(PathBuf::from(non_empty("--sysroot", v)?));
                } else if other.starts_with('-') {
                    return Err(format!("unknown option '{other}' for apple sdk-mode"));
                } else if flags.mode.is_none() {
                    let parsed = SdkMode::parse(other).ok_or_else(|| {
                        format!("invalid sdk-mode '{other}' (expected full or no-xcode)")
                    })?;
                    flags.mode = Some(parsed);
                } else {
                    return Err(format!(
                        "unexpected extra argument '{other}' for apple sdk-mode"
                    ));
                }
            }
        }
    }
    Ok(Some(flags))
}

fn req_val<'a>(flag: &str, val: Option<&'a str>) -> Result<&'a str, String> {
    val.filter(|v| !v.is_empty() && !v.starts_with("--"))
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn non_empty<'a>(flag: &str, val: &'a str) -> Result<&'a str, String> {
    if val.is_empty() {
        Err(format!("{flag} requires a non-empty value"))
    } else {
        Ok(val)
    }
}

fn parse_port(flag: &str, raw: &str) -> Result<u16, String> {
    raw.parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| format!("{flag} requires a TCP port from 1 to 65535"))
}

fn parse_pos_u32(flag: &str, raw: &str) -> Result<u32, String> {
    raw.parse::<u32>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("{flag} requires an integer >= 1"))
}

fn emit_lldb_setup(
    setup: &LldbShadowSetup,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(setup, stdout, stderr);
    }
    write_line(stdout, format_args!("lldb: {}", setup.lldb_bin.display()));
    write_line(
        stdout,
        format_args!("ios_sdk: {}", setup.ios_sdk_path.display()),
    );
    write_line(
        stdout,
        format_args!(
            "stamp: {} (mode={}, rebuilt={})",
            setup.stamp_path.display(),
            setup.placement_mode,
            setup.rebuilt
        ),
    );
    for (k, v) in &setup.env_vars {
        write_line(stdout, format_args!("{k}={v}"));
    }
    for cmd in &setup.lldb_commands {
        write_line(stdout, format_args!("lldb_command: {cmd}"));
    }
    ExitCode::SUCCESS
}

fn emit_symbolication(
    report: &IpsSymbolicationReport,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(report, stdout, stderr);
    }
    for warn in &report.warnings {
        write_line(stderr, format_args!("warning: {warn}"));
    }
    write_line(
        stdout,
        format_args!(
            "App: {} {} ({})",
            report.app_name, report.app_version, report.bundle_id
        ),
    );
    write_line(stdout, format_args!("OS: {}", report.os_version));
    if let Some(id) = &report.incident_id {
        write_line(stdout, format_args!("Incident: {id}"));
    }
    if let Some(exc) = &report.exception {
        write_line(stdout, format_args!("Exception: {}", exc.exception_type));
    }
    emit_symbolication_threads(report, stdout);
    if !report.last_exception_backtrace.is_empty() {
        write_line(stdout, format_args!("Last exception backtrace:"));
        for fr in &report.last_exception_backtrace {
            write_line(
                stdout,
                format_args!("  {}  {}", fr.frame_index, fr.rendered),
            );
        }
    }
    ExitCode::SUCCESS
}

fn emit_symbolication_threads(report: &IpsSymbolicationReport, stdout: &mut dyn Write) {
    if report.thread_scope == "all_threads" {
        for thread in &report.threads {
            let triggered_tag = if thread.triggered { " (triggered)" } else { "" };
            let name_tag = thread
                .name
                .as_deref()
                .map_or_else(String::new, |n| format!(" [{n}]"));
            write_line(
                stdout,
                format_args!("Thread {}{triggered_tag}{name_tag}:", thread.thread_index),
            );
            for fr in &thread.frames {
                write_line(
                    stdout,
                    format_args!("  {}  {}", fr.frame_index, fr.rendered),
                );
            }
        }
        return;
    }
    if let Some(idx) = report.faulting_thread_index {
        write_line(
            stdout,
            format_args!("Faulting thread: {idx} of {}", report.thread_count),
        );
        for fr in &report.faulting_thread_frames {
            write_line(
                stdout,
                format_args!("  {}  {}", fr.frame_index, fr.rendered),
            );
        }
        if report.thread_count > 1 {
            let omitted = report.thread_count.saturating_sub(1);
            write_line(
                stdout,
                format_args!(
                    "Note: {omitted} non-faulting thread(s) omitted (pass --all-threads to symbolicate all threads)."
                ),
            );
        }
    } else if report.thread_count > 0 {
        write_line(
            stdout,
            format_args!(
                "Threads: {} (no faulting thread identified; pass --all-threads to symbolicate all threads)",
                report.thread_count
            ),
        );
    }
}

fn emit_device_report(
    report: &DeviceWorkflowReport,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(report, stdout, stderr);
    }
    write_line(
        stdout,
        format_args!(
            "Device workflow plan (mode={}, no device commands executed): {} (ready={}, usbmuxd_ready={})",
            report.mode, report.transport, report.ready, report.usbmuxd_ready
        ),
    );
    if let Some(ver) = &report.ios_version {
        write_line(stdout, format_args!("iOS version: {ver}"));
    }
    if let Some(ip) = &report.tailnet_ip {
        write_line(
            stdout,
            format_args!(
                "Tailnet: {ip} (RemotePairing port {})",
                report.remote_pairing_port.unwrap_or(49_152)
            ),
        );
    }
    write_line(
        stdout,
        format_args!("iOS 26 limit: {}", report.ios26_wireless_limitation),
    );
    write_line(stdout, format_args!("Planned steps (run manually):"));
    for step in &report.steps {
        write_line(
            stdout,
            format_args!(
                "  [{}] {}: {}",
                step.step,
                step.description,
                step.argv.join(" ")
            ),
        );
    }
    for note in &report.notes {
        write_line(stdout, format_args!("note: {note}"));
    }
    ExitCode::SUCCESS
}

fn emit_distro_report(
    report: &DistroOnboardingReport,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(report, stdout, stderr);
    }
    write_line(
        stdout,
        format_args!(
            "Distro: {} (family={}, id={}, pm={})",
            report.distro_name,
            report.family.as_str(),
            report.distro_id,
            report.package_manager
        ),
    );
    if !report.packages.is_empty() {
        write_line(
            stdout,
            format_args!("packages: {}", report.packages.join(" ")),
        );
    }
    write_line(stdout, format_args!("usbmuxd: {}", report.usbmuxd_guidance));
    if !report.usbmuxd_install_argv.is_empty() {
        write_line(
            stdout,
            format_args!("usbmuxd_install: {}", report.usbmuxd_install_argv.join(" ")),
        );
    }
    if !report.engine_install_plan.cli_sudo_argv.is_empty() {
        write_line(
            stdout,
            format_args!(
                "install: {}",
                report.engine_install_plan.cli_sudo_argv.join(" ")
            ),
        );
    }
    if let Some(nix) = &report.nix_module_snippet {
        write_line(stdout, format_args!("NixOS module:\n{nix}"));
    }
    for note in &report.swift_and_linker_notes {
        write_line(stdout, format_args!("note: {note}"));
    }
    ExitCode::SUCCESS
}

fn emit_sdk_mode_report(
    report: &SdkModeReport,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if json {
        return emit_json(report, stdout, stderr);
    }
    write_line(
        stdout,
        format_args!(
            "SDK mode: {} (state={})",
            report.mode.as_str(),
            report.state_path.display()
        ),
    );
    if let Some(val) = &report.sysroot_validation {
        write_line(
            stdout,
            format_args!(
                "sysroot: {} (valid={}, tbd={}, headers={})",
                val.sysroot_path.display(),
                val.valid,
                val.tbd_stub_count,
                val.header_count
            ),
        );
    }
    for limit in &report.experimental_scope.limitations {
        write_line(stdout, format_args!("note: {limit}"));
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

fn fail_msg(stderr: &mut dyn Write, message: &str) -> ExitCode {
    write_line(stderr, format_args!("{PRODUCT_NAME}: {message}"));
    ExitCode::from(EXIT_UNAVAILABLE)
}
