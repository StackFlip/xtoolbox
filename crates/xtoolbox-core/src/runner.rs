//! One-command `xtoolbox run` device planning, `Info.plist` inspection, and launch helpers.

use std::path::{Path, PathBuf};
use std::process::Output;

use serde::{Deserialize, Serialize};

use crate::CoreError;
use crate::atomic::read_bounded;

/// Maximum `Info.plist` size accepted when extracting `CFBundleIdentifier` (1 MiB).
pub const INFO_PLIST_BYTES_MAX: u64 = 1_048_576;

/// Summary of one simulator device parsed from `simctl list devices --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimDeviceSummary {
    /// Device UDID.
    pub udid: String,
    /// Human-readable device name.
    pub name: String,
    /// Current state (`Booted`, `Standby`, `Shutdown`, etc.).
    pub state: String,
    /// Owning `CoreSimulator` runtime identifier key.
    pub runtime_id: String,
    /// Whether the device is marked available.
    pub available: bool,
}

/// One planned `simctl` subcommand invocation inside `xtoolbox run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunStepAction {
    /// Logical step label (`boot`, `bootstatus`, `install`, `launch`).
    pub step: String,
    /// Subcommand arguments starting with `"simctl"`.
    pub argv: Vec<String>,
}

/// Optional pre/post actions layered onto `xtoolbox run` planning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunStepOptions<'a> {
    /// Attempt `simctl terminate` before `install` (useful when iterating on a running app).
    pub terminate_existing: bool,
    /// Optional URL opened after launch via `simctl openurl`.
    pub open_url: Option<&'a str>,
    /// Optional screenshot output path captured after launch/`openurl` via `simctl io screenshot`.
    pub screenshot_path: Option<&'a Path>,
}

/// Machine-readable report produced by `xtoolbox run [--dry-run] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOutcome {
    /// `true` when planning or execution completed without errors.
    pub ok: bool,
    /// `true` when only dry-run step planning was performed.
    pub dry_run: bool,
    /// Path to the target `.app` bundle.
    pub app_path: PathBuf,
    /// Extracted or caller-supplied `CFBundleIdentifier`.
    pub bundle_id: String,
    /// Selected simulator device.
    pub device: SimDeviceSummary,
    /// Ordered `simctl` steps planned or executed.
    pub steps: Vec<RunStepAction>,
    /// Launched app process `PID`, if parsed from `simctl launch` output.
    pub pid: Option<u32>,
    /// Screenshot output path when `--screenshot` was supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screenshot_path: Option<PathBuf>,
    /// URL opened after launch when `--open-url` was supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opened_url: Option<String>,
}

/// Parses `simctl list devices --json` payload into normalized [`SimDeviceSummary`] records.
///
/// # Errors
///
/// Returns [`CoreError::Json`] if `bytes` is not valid JSON or misses the `devices` map.
pub fn parse_simctl_devices_json(bytes: &[u8]) -> Result<Vec<SimDeviceSummary>, CoreError> {
    let root: serde_json::Value = serde_json::from_slice(bytes).map_err(|err| CoreError::Json {
        context: "parse simctl list devices --json",
        message: err.to_string(),
    })?;
    let Some(devices_obj) = root.get("devices").and_then(serde_json::Value::as_object) else {
        return Err(CoreError::Json {
            context: "parse simctl list devices --json",
            message: String::from("missing 'devices' object"),
        });
    };

    let mut out = Vec::new();
    for (runtime_id, list_val) in devices_obj {
        let Some(entries) = list_val.as_array() else {
            continue;
        };
        for item in entries {
            if let Some(summary) = parse_device_entry(runtime_id, item) {
                out.push(summary);
            }
        }
    }
    out.sort_by(|left, right| {
        left.runtime_id
            .cmp(&right.runtime_id)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.udid.cmp(&right.udid))
    });
    Ok(out)
}

fn parse_device_entry(runtime_id: &str, item: &serde_json::Value) -> Option<SimDeviceSummary> {
    let udid = item.get("udid")?.as_str()?.trim();
    if udid.is_empty() {
        return None;
    }
    let name = item
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let state = item
        .get("state")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("Shutdown")
        .to_owned();
    let available = item
        .get("isAvailable")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    Some(SimDeviceSummary {
        udid: udid.to_owned(),
        name,
        state,
        runtime_id: runtime_id.to_owned(),
        available,
    })
}

/// Selects the target simulator device from `devices`.
///
/// With no selector or multiple name matches, prefers a booted device, then a
/// standby device, then the first available match. An exact UDID takes precedence
/// over a name match. The `"booted"` selector requires a booted device.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if no matching available device exists.
pub fn select_target_device(
    devices: &[SimDeviceSummary],
    selector: Option<&str>,
) -> Result<SimDeviceSummary, CoreError> {
    let mut available = devices.iter().filter(|dev| dev.available).peekable();
    if available.peek().is_none() {
        return Err(CoreError::ConfigInvalid {
            message: String::from(
                "no available simulator devices found; create one via 'xtoolbox simctl create ...'",
            ),
        });
    }

    let priority = |dev: &&SimDeviceSummary| match dev.state.as_str() {
        "Booted" => 0,
        "Standby" => 1,
        _ => 2,
    };
    match selector.map(str::trim).filter(|s| !s.is_empty()) {
        None => available
            .min_by_key(priority)
            .cloned()
            .ok_or_else(|| CoreError::ConfigInvalid {
                message: String::from("no available simulator devices found"),
            }),
        Some("booted") => available
            .find(|dev| dev.state == "Booted")
            .cloned()
            .ok_or_else(|| CoreError::ConfigInvalid {
                message: String::from("no booted simulator device is currently running"),
            }),
        Some(target) => {
            if let Some(by_udid) = available.clone().find(|dev| dev.udid == target) {
                return Ok(by_udid.clone());
            }
            available
                .filter(|dev| dev.name == target)
                .min_by_key(priority)
                .cloned()
                .ok_or_else(|| CoreError::ConfigInvalid {
                    message: format!("no available simulator device matched '{target}'"),
                })
        }
    }
}

/// Reads `CFBundleIdentifier` from `<app_dir>/Info.plist` (XML or binary plist).
///
/// # Errors
///
/// Returns [`CoreError::Io`], [`CoreError::FileTooLarge`], or [`CoreError::ConfigInvalid`]
/// if `Info.plist` cannot be parsed or lacks `CFBundleIdentifier`.
pub fn read_app_bundle_id(app_dir: &Path) -> Result<String, CoreError> {
    let plist_path = app_dir.join("Info.plist");
    let raw = read_bounded(&plist_path, INFO_PLIST_BYTES_MAX)?;
    let value: plist::Value = plist::from_bytes(&raw).map_err(|err| CoreError::ConfigInvalid {
        message: format!("invalid Info.plist '{}': {err}", plist_path.display()),
    })?;
    let Some(dict) = value.as_dictionary() else {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "Info.plist '{}' root must be a dictionary",
                plist_path.display()
            ),
        });
    };
    let Some(bundle_id) = dict
        .get("CFBundleIdentifier")
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "Info.plist '{}' missing non-empty CFBundleIdentifier",
                plist_path.display()
            ),
        });
    };
    Ok(bundle_id.to_owned())
}

/// Builds the ordered `simctl` command plan for installing and launching `app_path`.
#[must_use]
pub fn build_run_steps(
    app_path: &Path,
    bundle_id: &str,
    device: &SimDeviceSummary,
    launch_args: &[String],
) -> Vec<RunStepAction> {
    build_run_steps_with_options(
        app_path,
        bundle_id,
        device,
        launch_args,
        &RunStepOptions::default(),
    )
}

/// Builds the ordered `simctl` command plan including optional pre-terminate, post-launch
/// `openurl`, and post-launch `screenshot` steps.
#[must_use]
pub fn build_run_steps_with_options(
    app_path: &Path,
    bundle_id: &str,
    device: &SimDeviceSummary,
    launch_args: &[String],
    options: &RunStepOptions<'_>,
) -> Vec<RunStepAction> {
    let mut steps = Vec::new();
    let udid = device.udid.as_str();
    if device.state != "Booted" {
        push_step(&mut steps, "boot", ["simctl", "boot", udid]);
        push_step(&mut steps, "bootstatus", ["simctl", "bootstatus", udid]);
    }
    if options.terminate_existing {
        push_step(
            &mut steps,
            "terminate",
            ["simctl", "terminate", udid, bundle_id],
        );
    }
    let app_str = app_path.display().to_string();
    push_step(&mut steps, "install", ["simctl", "install", udid, &app_str]);

    let mut cmd_tokens = vec![
        String::from("simctl"),
        String::from("launch"),
        device.udid.clone(),
        bundle_id.to_owned(),
    ];
    cmd_tokens.extend(launch_args.iter().cloned());
    steps.push(RunStepAction {
        step: String::from("launch"),
        argv: cmd_tokens,
    });

    if let Some(url) = options.open_url {
        push_step(&mut steps, "openurl", ["simctl", "openurl", udid, url]);
    }
    if let Some(shot) = options.screenshot_path {
        let shot_str = shot.display().to_string();
        push_step(
            &mut steps,
            "screenshot",
            ["simctl", "io", udid, "screenshot", &shot_str],
        );
    }
    steps
}

fn push_step<const N: usize>(steps: &mut Vec<RunStepAction>, step: &str, argv: [&str; N]) {
    steps.push(RunStepAction {
        step: step.to_owned(),
        argv: argv.into_iter().map(str::to_owned).collect(),
    });
}

/// Only known verbs belong in diagnostics. Subsequent operands can include credentials.
#[must_use]
pub fn simctl_command_prefix(argv: &[&str]) -> &'static str {
    match argv {
        ["simctl", "list", ..] => "simctl list",
        ["simctl", "boot", ..] => "simctl boot",
        ["simctl", "bootstatus", ..] => "simctl bootstatus",
        ["simctl", "standby", ..] => "simctl standby",
        ["simctl", "prewarm", ..] => "simctl prewarm",
        ["simctl", "shutdown", ..] => "simctl shutdown",
        ["simctl", "terminate", ..] => "simctl terminate",
        ["simctl", "install", ..] => "simctl install",
        ["simctl", "launch", ..] => "simctl launch",
        ["simctl", "openurl", ..] => "simctl openurl",
        ["simctl", "io", ..] => "simctl io",
        ["simctl", "clone", ..] => "simctl clone",
        ["simctl", "pair", ..] => "simctl pair",
        ["simctl", "unpair", ..] => "simctl unpair",
        ["simctl", "listapps", ..] => "simctl listapps",
        ["simctl", "getenv", ..] => "simctl getenv",
        ["simctl", "keychain", ..] => "simctl keychain",
        _ => "simctl",
    }
}

/// Prefer stderr and redact operands echoed by the backend, including launch arguments.
#[must_use]
pub fn simulator_failure_detail(output: &Output, argv: &[&str]) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut detail = if stderr.trim().is_empty() {
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    } else {
        stderr.trim().to_owned()
    };
    // Redact longer operands first so a shared prefix cannot expose the rest of a URL.
    let mut operands = argv.get(2..).unwrap_or_default().to_vec();
    operands.sort_unstable_by_key(|arg| std::cmp::Reverse(arg.len()));
    for arg in operands {
        if !arg.is_empty() && detail.contains(arg) {
            detail = redact_echoed_operand(&detail, arg);
        }
    }
    detail
}

fn redact_echoed_operand(detail: &str, arg: &str) -> String {
    assert_ne!(arg, "");
    if !arg.chars().all(char::is_alphanumeric) {
        return detail.replace(arg, "…");
    }
    // A short operand like "4" or "a" must not corrupt Code=4 or ApplicationNotFound.
    let numeric = arg.bytes().all(|byte| byte.is_ascii_digit());
    let mut result = String::with_capacity(detail.len());
    let mut remaining = detail;
    while let Some((before, after)) = remaining.split_once(arg) {
        result.push_str(before);
        let code = numeric
            && result
                .get(result.len().saturating_sub("code=".len())..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case("code="));
        if code
            || result.ends_with(char::is_alphanumeric)
            || after.starts_with(char::is_alphanumeric)
        {
            result.push_str(arg);
        } else {
            result.push('…');
        }
        remaining = after;
    }
    result.push_str(remaining);
    result
}

/// Backoff delays (in seconds) between transient `FBSOpenApplicationService` cold-boot launch retries.
pub const LAUNCH_RETRY_DELAYS_SECS: [u64; 5] = [2, 5, 8, 10, 10];

/// Returns `true` when `detail` indicates a transient cold-boot launch race in `SpringBoard` / `FrontBoard`.
#[must_use]
pub fn is_transient_launch_error(detail: &str) -> bool {
    let detail = detail.to_ascii_lowercase();
    let permanent = [
        "notfound",
        "not found",
        "invalidrequest",
        "badpath",
        "security",
        "not installed",
        "invalid device",
        "invalid bundle",
        "no such file",
        "usage:",
        "unknown flag",
        "processexited",
    ];
    if permanent.iter().any(|marker| detail.contains(marker)) {
        return false;
    }
    // Match complete codes so Code=30 does not look like a readiness race.
    let mut transient_code = false;
    for field in detail.split("code=").skip(1) {
        match field.split(|c: char| !c.is_ascii_alphanumeric()).next() {
            Some("4") => return false,
            Some("1" | "3" | "5") => transient_code = true,
            _ => {}
        }
    }
    let detail = detail.replace("--timeout", "--option");
    let readiness = [
        "service not available",
        "not yet ready",
        "not ready",
        "timed out",
        "err=timeout",
        "request timeout",
        "timeout waiting",
    ];
    if readiness.iter().any(|marker| detail.contains(marker)) {
        return true;
    }
    if !detail.contains("fbsopenapplicationservice") && !detail.contains("fbssystemservice") {
        return false;
    }
    let service_signals = [
        "timeout",
        "connection",
        "interrupted",
        "invalidated",
        "unavailable",
        "bootstrap",
        "springboard",
    ];
    transient_code || service_signals.iter().any(|marker| detail.contains(marker))
}

/// Parses a launched process ID (`<bundle_id>: <pid>`) from `simctl launch` stdout.
#[must_use]
pub fn parse_launch_pid(stdout: &str, bundle_id: &str) -> Option<u32> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(bundle_id)
            && let Some(pid_part) = rest.strip_prefix(':')
            && let Ok(pid) = pid_part.trim().parse::<u32>()
        {
            return Some(pid);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::fs;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn launch_retries_require_a_readiness_signal() {
        for detail in [
            "Service NOT AVAILABLE",
            "device not yet ready",
            "not ready",
            "FBSOpenApplicationServiceErrorDomain Code=1",
            "fbssystemservice CODE=5",
            "FBSSystemService: timeout",
            "FBSOpenApplicationService connection refused",
            "FBSSystemService interrupted",
            "FBSSystemService invalidated",
            "FBSSystemService unavailable",
            "FBSSystemService bootstrap",
            "FBSSystemService SpringBoard",
            "launch timed out",
            "err=Timeout",
            "request timeout",
            "Timeout waiting for simulator",
        ] {
            assert!(is_transient_launch_error(detail), "{detail}");
        }
        for detail in [
            "FBSOpenApplicationServiceErrorDomain",
            "FBSSystemService failed",
            "FBSSystemService Code=10",
            "FBSOpenApplicationService Code=30",
            "FBSSystemService Code=50",
            "timeout",
            "--timeout=5",
            "FBSSystemService --timeout=1",
            "FBSOpenApplicationService '--timeout' waiting",
            "--timeout waiting",
            "connection interrupted",
            "SpringBoard",
            "Code=3",
        ] {
            assert!(!is_transient_launch_error(detail), "{detail}");
        }
    }

    #[test]
    fn permanent_launch_errors_override_readiness_signals() {
        for detail in [
            "FBSOpenApplicationServiceErrorDomain Code=4 ApplicationNotFound",
            "FBSSystemService Code=3 ProcessExited",
            "FBSSystemService Code=3 NotFound",
            "FBSSystemService Code=3 BadPath",
            "FBSOpenApplicationService Code=1 InvalidRequest",
            "FBSSystemService Code=5 Security",
            "FBSSystemService Code=4 SpringBoard",
            "ApplicationNotFound: service not available",
            "NOT INSTALLED: request timeout",
            "Invalid device: not ready",
            "Invalid bundle: timed out",
            "No such file: err=timeout",
            "Usage: launch (timeout waiting)",
            "unknown flag: service not available",
        ] {
            assert!(!is_transient_launch_error(detail), "{detail}");
        }
    }

    fn phone(udid: &str, state: &str) -> SimDeviceSummary {
        SimDeviceSummary {
            udid: udid.to_owned(),
            name: String::from("Phone"),
            state: state.to_owned(),
            runtime_id: String::from("iOS-26-5"),
            available: true,
        }
    }

    #[test]
    fn default_selection_prefers_first_available_standby_over_shutdown() {
        let devices = [
            phone("cold", "Shutdown"),
            SimDeviceSummary {
                available: false,
                ..phone("unavailable", "Standby")
            },
            phone("warm", "Standby"),
            phone("spare", "Standby"),
        ];
        assert_eq!(select_target_device(&devices, None).unwrap().udid, "warm");
        assert_eq!(
            select_target_device(&devices, Some("cold")).unwrap().udid,
            "cold"
        );
    }

    #[test]
    fn default_and_named_selection_prefer_booted_over_standby() {
        let devices = [phone("warm", "Standby"), phone("running", "Booted")];
        for selector in [None, Some("Phone")] {
            assert_eq!(
                select_target_device(&devices, selector).unwrap().udid,
                "running"
            );
        }
    }

    #[test]
    fn named_selection_prefers_standby_over_shutdown_among_matches() {
        let devices = [
            phone("cold", "Shutdown"),
            SimDeviceSummary {
                name: String::from("Tablet"),
                ..phone("running", "Booted")
            },
            phone("warm", "Standby"),
        ];
        assert_eq!(
            select_target_device(&devices, Some("Phone")).unwrap().udid,
            "warm"
        );
    }

    #[test]
    fn booted_selector_rejects_standby_only() {
        let devices = [phone("warm", "Standby")];
        assert!(select_target_device(&devices, Some("booted")).is_err());
    }

    #[test]
    fn standby_plan_resumes_and_waits_before_install_and_launch() {
        let device = phone("warm", "Standby");
        let steps = build_run_steps(Path::new("App.app"), "dev.stackflip.App", &device, &[]);
        assert_eq!(steps.len(), 4);
        assert_eq!(steps[0].argv, ["simctl", "boot", "warm"]);
        assert_eq!(steps[1].argv, ["simctl", "bootstatus", "warm"]);
        assert_eq!(steps[2].argv, ["simctl", "install", "warm", "App.app"]);
        assert_eq!(
            steps[3].argv,
            ["simctl", "launch", "warm", "dev.stackflip.App"]
        );
    }

    #[test]
    fn parses_simctl_devices_and_selects_booted_then_shutdown_or_named() {
        let json = br#"{
          "devices": {
            "com.apple.CoreSimulator.SimRuntime.iOS-26-5": [
              { "udid": "UDID-SHUT", "name": "iPhone 17e", "state": "Shutdown", "isAvailable": true },
              { "udid": "UDID-BOOT", "name": "iPhone 17e", "state": "Booted", "isAvailable": true },
              { "udid": "UDID-BAD", "name": "OldPhone", "state": "Shutdown", "isAvailable": false }
            ]
          }
        }"#;
        let devs = parse_simctl_devices_json(json).unwrap();
        assert_eq!(devs.len(), 3);
        assert_eq!(select_target_device(&devs, None).unwrap().udid, "UDID-BOOT");
        assert_eq!(
            select_target_device(&devs, Some("booted")).unwrap().udid,
            "UDID-BOOT"
        );
        assert_eq!(
            select_target_device(&devs, Some("UDID-SHUT")).unwrap().udid,
            "UDID-SHUT"
        );
        assert_eq!(
            select_target_device(&devs, Some("iPhone 17e"))
                .unwrap()
                .udid,
            "UDID-BOOT"
        );
        assert!(select_target_device(&devs, Some("UDID-BAD")).is_err());
    }

    #[test]
    fn reads_xml_and_binary_info_plist_bundle_id() {
        let dir = TempDir::new().unwrap();
        let xml_app = dir.path().join("Xml.app");
        let bin_app = dir.path().join("Bin.app");
        fs::create_dir_all(&xml_app).unwrap();
        fs::create_dir_all(&bin_app).unwrap();

        let mut dict = plist::Dictionary::new();
        dict.insert(
            String::from("CFBundleIdentifier"),
            plist::Value::String(String::from("dev.stackflip.Sample")),
        );
        let val = plist::Value::Dictionary(dict);
        val.to_file_xml(xml_app.join("Info.plist")).unwrap();
        val.to_file_binary(bin_app.join("Info.plist")).unwrap();

        assert_eq!(
            read_app_bundle_id(&xml_app).unwrap(),
            "dev.stackflip.Sample"
        );
        assert_eq!(
            read_app_bundle_id(&bin_app).unwrap(),
            "dev.stackflip.Sample"
        );
    }

    #[test]
    fn plans_steps_for_shutdown_vs_booted_and_parses_launch_pid() {
        let shutdown = phone("U1", "Shutdown");
        let s_steps = build_run_steps(
            Path::new("/tmp/App.app"),
            "dev.stackflip.App",
            &shutdown,
            &[String::from("--flag")],
        );
        assert_eq!(s_steps.len(), 4);
        assert_eq!(s_steps[0].step, "boot");
        assert_eq!(s_steps[1].step, "bootstatus");
        assert_eq!(s_steps[2].step, "install");
        assert_eq!(s_steps[3].step, "launch");
        assert_eq!(s_steps[3].argv.last().unwrap(), "--flag");

        let booted = SimDeviceSummary {
            state: String::from("Booted"),
            ..shutdown
        };
        let b_steps = build_run_steps(Path::new("/tmp/App.app"), "dev.stackflip.App", &booted, &[]);
        assert_eq!(b_steps.len(), 2);
        assert_eq!(b_steps[0].step, "install");
        assert_eq!(b_steps[1].step, "launch");

        assert_eq!(
            parse_launch_pid("dev.stackflip.App: 4219\n", "dev.stackflip.App"),
            Some(4219)
        );
        assert_eq!(parse_launch_pid("other: 123\n", "dev.stackflip.App"), None);

        assert!(is_transient_launch_error(
            "FBSOpenApplicationService err=timeout"
        ));
        assert!(is_transient_launch_error(
            "FBSSystemService openApplication err=Code=3"
        ));
        assert!(is_transient_launch_error("Service not available yet"));
        assert!(is_transient_launch_error("request Timeout waiting"));
        assert!(!is_transient_launch_error("binary not found in bundle"));

        let ext_steps = build_run_steps_with_options(
            Path::new("/tmp/App.app"),
            "dev.stackflip.App",
            &booted,
            &[],
            &RunStepOptions {
                terminate_existing: true,
                open_url: Some("https://stackflip.dev"),
                screenshot_path: Some(Path::new("/tmp/shot.png")),
            },
        );
        let labels: Vec<&str> = ext_steps.iter().map(|s| s.step.as_str()).collect();
        assert_eq!(
            labels,
            vec!["terminate", "install", "launch", "openurl", "screenshot"]
        );
        assert_eq!(ext_steps[3].argv[3], "https://stackflip.dev");
        assert_eq!(ext_steps[4].argv[4], "/tmp/shot.png");
    }
}
