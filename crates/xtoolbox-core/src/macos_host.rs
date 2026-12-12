//! Strictly read-only `macOS` host, `Xcode.app`, and `CoreSimulator` discovery (ADR-0006).
//!
//! Probes `SystemVersion.plist`, `sysctl`, `xcode-select -p`, `/Applications`
//! Xcode bundles, and `simctl runtime list -j` without mutating host state or
//! triggering GUI Command Line Tools install prompts on fresh Macs.

use std::collections::BTreeSet;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;

use plist::Value;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::CoreError;
use crate::apple_catalog::normalize_catalog_platform;
use crate::apple_compat::{
    AppleVersion, InstalledRuntimeSummary, InstalledXcodeSummary, MacHostFacts,
};
use crate::apple_store::available_disk_space_bytes;
use crate::atomic::read_bounded;
use crate::swift::run_command_bounded;

/// Maximum byte size accepted when reading `macOS` or `Xcode.app` plist metadata (64 KiB).
pub const MACOS_PLIST_BYTES_MAX: u64 = 64 * 1024;

/// Maximum directory entries inspected per Applications folder when scanning for `Xcode.app`.
pub const MACOS_APPLICATIONS_SCAN_MAX: usize = 64;

/// Maximum `.sdk` bundles inspected inside an Xcode platform SDKs directory.
pub const MACOS_SDKS_SCAN_MAX: usize = 16;

/// Bounded timeout in seconds for read-only `macOS` discovery subprocesses.
pub const MACOS_PROBE_TIMEOUT_SECS: u64 = 5;

/// Canonical `macOS` system version property list path.
pub const SYSTEM_VERSION_PLIST_PATH: &str = "/System/Library/CoreServices/SystemVersion.plist";

/// Path reported by `xcode-select -p` when only standalone `CommandLineTools` are active.
pub const COMMAND_LINE_TOOLS_DEV_DIR: &str = "/Library/Developer/CommandLineTools";

const SIMCTL_RUNTIME_JSON_BYTES_MAX: usize = 2 * 1024 * 1024;

/// Read-only snapshot of `macOS` host capabilities, installed `Xcode.app`s, and runtimes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacHostSnapshot {
    /// Probed `macOS` `ProductVersion` (for example `"15.6.1"` or `"26.4"`).
    pub macos_version: Option<String>,
    /// Probed `macOS` `ProductBuildVersion` (for example `"24G90"`).
    pub macos_build: Option<String>,
    /// Probed `ProductName` (for example `"macOS"`).
    pub product_name: Option<String>,
    /// True physical CPU architecture (`"arm64"` or `"x86_64"`).
    pub physical_arch: String,
    /// Process-reported CPU architecture (`"aarch64"` or `"x86_64"`).
    pub process_arch: String,
    /// Whether this binary is running under Rosetta 2 translation on Apple Silicon.
    pub running_under_rosetta: bool,
    /// Active developer directory reported by `xcode-select -p`, if configured.
    pub active_developer_dir: Option<PathBuf>,
    /// `true` when `xcode-select -p` points to `CommandLineTools` rather than an `Xcode.app`.
    pub command_line_tools_only: bool,
    /// Valid `Xcode.app` bundles found under Applications or `active_developer_dir`.
    pub installed_xcodes: Vec<InstalledXcodeSummary>,
    /// Registered `CoreSimulator` runtimes reported by `simctl runtime list -j`.
    pub installed_runtimes: Vec<InstalledRuntimeSummary>,
    /// Available disk bytes on the destination volume, when readable.
    pub available_disk_bytes: Option<u64>,
    /// Non-fatal read-only probe diagnostics.
    pub probe_notes: Vec<String>,
}

impl MacHostSnapshot {
    /// Converts this snapshot into [`MacHostFacts`] for offline matrix planning.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::SetupStepFailed`] if `macos_version` could not be probed.
    pub fn to_host_facts(&self) -> Result<MacHostFacts, CoreError> {
        let version = self
            .macos_version
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| CoreError::SetupStepFailed {
                step: "macos_probe",
                message: String::from(
                    "could not determine host macOS version from SystemVersion.plist or sw_vers",
                ),
            })?;
        Ok(MacHostFacts {
            macos_version: version.to_owned(),
            macos_build: self.macos_build.clone().unwrap_or_default(),
            physical_arch: self.physical_arch.clone(),
            running_under_rosetta: self.running_under_rosetta,
            available_disk_bytes: self.available_disk_bytes,
        })
    }

    /// Returns the active [`InstalledXcodeSummary`] selected via `xcode-select -p`, if any.
    #[must_use]
    pub fn active_xcode(&self) -> Option<&InstalledXcodeSummary> {
        self.installed_xcodes.iter().find(|xc| xc.active)
    }

    /// Counts registered `iOS` simulator runtimes currently marked `Ready`.
    #[must_use]
    pub fn ready_ios_runtime_count(&self) -> usize {
        self.installed_runtimes
            .iter()
            .filter(|rt| rt.ready && rt.platform.eq_ignore_ascii_case("iOS"))
            .count()
    }
}

/// Parses raw XML or binary `SystemVersion.plist` bytes into `(version, build, product_name)`.
///
/// # Errors
///
/// Returns [`CoreError::SetupStepFailed`] if the plist exceeds [`MACOS_PLIST_BYTES_MAX`],
/// is invalid, or omits `ProductVersion` / `ProductBuildVersion`.
pub fn parse_system_version_plist(
    bytes: &[u8],
) -> Result<(String, String, Option<String>), CoreError> {
    if bytes.is_empty() || !u64::try_from(bytes.len()).is_ok_and(|len| len <= MACOS_PLIST_BYTES_MAX)
    {
        return Err(probe_err("SystemVersion.plist is empty or exceeds 64 KiB"));
    }
    let root = Value::from_reader(Cursor::new(bytes))
        .map_err(|err| probe_err(format!("invalid SystemVersion.plist: {err}")))?;
    let dict = root
        .as_dictionary()
        .ok_or_else(|| probe_err("SystemVersion.plist root must be a dictionary"))?;
    let version = dict_non_empty_str(dict, "ProductVersion")
        .filter(|v| AppleVersion::parse(v).is_some())
        .ok_or_else(|| probe_err("SystemVersion.plist lacks valid ProductVersion"))?;
    let build = dict_non_empty_str(dict, "ProductBuildVersion")
        .ok_or_else(|| probe_err("SystemVersion.plist lacks ProductBuildVersion"))?;
    let product_name = dict_non_empty_str(dict, "ProductName");
    Ok((version, build, product_name))
}

/// Parses stdout emitted by `/usr/bin/sw_vers` into `(version, build, product_name)`.
#[must_use]
pub fn parse_sw_vers_output(stdout: &str) -> Option<(String, String, Option<String>)> {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut build: Option<String> = None;
    for line in stdout.lines() {
        let Some((key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        match key.trim() {
            "ProductName" => name = Some(val.to_owned()),
            "ProductVersion" if AppleVersion::parse(val).is_some() => {
                version = Some(val.to_owned());
            }
            "BuildVersion" => build = Some(val.to_owned()),
            _ => {}
        }
    }
    Some((version?, build?, name))
}

/// Resolves the physical CPU architecture (`arm64` or `x86_64`) and Rosetta translation flag.
#[must_use]
pub fn resolve_physical_arch(
    process_arch: &str,
    hw_optional_arm64: Option<bool>,
    proc_translated: Option<bool>,
) -> (String, bool) {
    let norm = match process_arch.trim().to_ascii_lowercase().as_str() {
        "aarch64" | "arm64" => "arm64",
        "x86_64" | "amd64" => "x86_64",
        other => return (other.to_owned(), false),
    };
    if norm == "arm64" {
        return (String::from("arm64"), false);
    }
    if hw_optional_arm64 == Some(true) || proc_translated == Some(true) {
        return (String::from("arm64"), true);
    }
    (String::from("x86_64"), false)
}

/// Inspects an `Xcode.app` bundle strictly via its plist files without running `/usr/bin/xcrun`.
///
/// # Errors
///
/// Returns [`CoreError::Io`], [`CoreError::FileTooLarge`], or [`CoreError::SetupStepFailed`]
/// if the bundle does not represent `com.apple.dt.Xcode` or lacks required version metadata.
pub fn inspect_xcode_bundle(
    app_path: &Path,
    active_developer_dir: Option<&Path>,
) -> Result<InstalledXcodeSummary, CoreError> {
    let info_path = app_path.join("Contents/Info.plist");
    let info_bytes = read_bounded(&info_path, MACOS_PLIST_BYTES_MAX)?;
    let info = parse_plist_dict(&info_bytes, &info_path)?;

    if dict_non_empty_str(&info, "CFBundleIdentifier").as_deref() != Some("com.apple.dt.Xcode") {
        return Err(probe_err(format!(
            "{} is not a com.apple.dt.Xcode bundle",
            app_path.display()
        )));
    }
    let min_macos = dict_non_empty_str(&info, "LSMinimumSystemVersion")
        .filter(|v| AppleVersion::parse(v).is_some())
        .ok_or_else(|| {
            probe_err(format!(
                "{} lacks LSMinimumSystemVersion",
                info_path.display()
            ))
        })?;

    let (ver_from_plist, build_from_plist) = read_xcode_version_plist(app_path);
    let version = dict_non_empty_str(&info, "CFBundleShortVersionString")
        .or(ver_from_plist)
        .filter(|v| AppleVersion::parse(v).is_some())
        .ok_or_else(|| {
            probe_err(format!(
                "{} lacks CFBundleShortVersionString",
                info_path.display()
            ))
        })?;
    let build = build_from_plist
        .or_else(|| dict_non_empty_str(&info, "DTXcodeBuild"))
        .unwrap_or_else(|| String::from("unknown"));
    let bundled_ios_sdk =
        extract_bundled_ios_sdk(app_path).unwrap_or_else(|| String::from("unknown"));
    let active = is_active_xcode(app_path, active_developer_dir);

    Ok(InstalledXcodeSummary {
        path: app_path.to_path_buf(),
        version,
        build,
        min_macos,
        bundled_ios_sdk,
        active,
    })
}

/// Scans `app_dirs` (bounded to [`MACOS_APPLICATIONS_SCAN_MAX`] entries each) and any ancestor
/// `Xcode.app` referenced by `active_developer_dir` for valid Xcode installations.
#[must_use]
pub fn scan_xcode_applications(
    app_dirs: &[PathBuf],
    active_developer_dir: Option<&Path>,
) -> (Vec<InstalledXcodeSummary>, Vec<String>) {
    let mut candidates = collect_xcode_candidate_paths(app_dirs);
    if let Some(active_app) = active_developer_dir.and_then(xcode_app_from_developer_dir) {
        candidates.push(active_app);
    }

    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    let mut notes = Vec::new();
    for app_path in candidates {
        let dedup_key = fs::canonicalize(&app_path).unwrap_or_else(|_| app_path.clone());
        if !seen.insert(dedup_key) {
            continue;
        }
        if !looks_like_xcode_candidate(&app_path) {
            continue;
        }
        match inspect_xcode_bundle(&app_path, active_developer_dir) {
            Ok(summary) => found.push(summary),
            Err(err) => notes.push(format!("{}: {err}", app_path.display())),
        }
    }
    sort_installed_xcodes(&mut found);
    (found, notes)
}

/// Parses `xcrun simctl runtime list -j` output into sorted [`InstalledRuntimeSummary`] rows.
///
/// Accepts both Apple's UUID-keyed top-level map and wrapped `{"runtimes": [...]}` payloads.
///
/// # Errors
///
/// Returns [`CoreError::Json`] when input exceeds size bounds or fails JSON/object decoding.
pub fn parse_simctl_runtime_list_json(
    stdout: &str,
) -> Result<Vec<InstalledRuntimeSummary>, CoreError> {
    if stdout.len() > SIMCTL_RUNTIME_JSON_BYTES_MAX {
        return Err(CoreError::Json {
            context: "parse xcrun simctl runtime list JSON",
            message: String::from("runtime list JSON exceeds 2 MiB"),
        });
    }
    let root: Json = serde_json::from_str(stdout).map_err(|err| CoreError::Json {
        context: "parse xcrun simctl runtime list JSON",
        message: err.to_string(),
    })?;
    let items: Vec<&Json> = if let Some(arr) = root.get("runtimes").and_then(Json::as_array) {
        arr.iter().collect()
    } else if let Some(obj) = root.as_object() {
        obj.values().collect()
    } else {
        return Err(CoreError::Json {
            context: "parse xcrun simctl runtime list JSON",
            message: String::from("expected top-level JSON object"),
        });
    };

    let mut parsed: Vec<InstalledRuntimeSummary> = items
        .into_iter()
        .filter_map(parse_simctl_runtime_item)
        .collect();
    sort_installed_runtimes(&mut parsed);
    Ok(parsed)
}

/// Executes a read-only `macOS` host probe using standard system paths and bounded timeouts.
#[must_use]
pub fn probe_macos_host(user_home: Option<&Path>, disk_probe_dir: &Path) -> MacHostSnapshot {
    let mut notes = Vec::new();
    let (macos_version, macos_build, product_name) = probe_macos_version_info(&mut notes);
    let process_arch = std::env::consts::ARCH.to_owned();
    let (physical_arch, running_under_rosetta) = resolve_physical_arch(
        &process_arch,
        probe_sysctl_flag("hw.optional.arm64"),
        probe_sysctl_flag("sysctl.proc_translated"),
    );

    let active_developer_dir = probe_active_developer_dir(&mut notes);
    let command_line_tools_only = active_developer_dir
        .as_deref()
        .is_some_and(|dir| dir.starts_with(COMMAND_LINE_TOOLS_DEV_DIR));

    let mut app_dirs = vec![PathBuf::from("/Applications")];
    if let Some(home) = user_home {
        app_dirs.push(home.join("Applications"));
    }
    let (installed_xcodes, scan_notes) =
        scan_xcode_applications(&app_dirs, active_developer_dir.as_deref());
    notes.extend(scan_notes);

    let active_xc = installed_xcodes.iter().find(|xc| xc.active);
    let installed_runtimes = probe_installed_runtimes(active_xc, &mut notes);
    let disk_target = if disk_probe_dir.exists() {
        disk_probe_dir
    } else {
        Path::new("/Applications")
    };
    let available_disk_bytes = available_disk_space_bytes(disk_target).ok();

    MacHostSnapshot {
        macos_version,
        macos_build,
        product_name,
        physical_arch,
        process_arch,
        running_under_rosetta,
        active_developer_dir,
        command_line_tools_only,
        installed_xcodes,
        installed_runtimes,
        available_disk_bytes,
        probe_notes: notes,
    }
}

fn probe_err(message: impl Into<String>) -> CoreError {
    CoreError::SetupStepFailed {
        step: "macos_probe",
        message: message.into(),
    }
}

fn dict_non_empty_str(dict: &plist::Dictionary, key: &str) -> Option<String> {
    dict.get(key)
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(str::to_owned)
}

fn parse_plist_dict(bytes: &[u8], path: &Path) -> Result<plist::Dictionary, CoreError> {
    let value = Value::from_reader(Cursor::new(bytes))
        .map_err(|err| probe_err(format!("invalid plist '{}': {err}", path.display())))?;
    value.into_dictionary().ok_or_else(|| {
        probe_err(format!(
            "plist '{}' root is not a dictionary",
            path.display()
        ))
    })
}

fn read_xcode_version_plist(app_path: &Path) -> (Option<String>, Option<String>) {
    let ver_path = app_path.join("Contents/version.plist");
    let Ok(bytes) = read_bounded(&ver_path, MACOS_PLIST_BYTES_MAX) else {
        return (None, None);
    };
    let Ok(dict) = parse_plist_dict(&bytes, &ver_path) else {
        return (None, None);
    };
    (
        dict_non_empty_str(&dict, "CFBundleShortVersionString"),
        dict_non_empty_str(&dict, "ProductBuildVersion"),
    )
}

fn extract_bundled_ios_sdk(app_path: &Path) -> Option<String> {
    for rel in [
        "Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/SDKs",
        "Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs",
    ] {
        let sdk_dir = app_path.join(rel);
        let Ok(entries) = fs::read_dir(sdk_dir) else {
            continue;
        };
        for entry in entries.take(MACOS_SDKS_SCAN_MAX).flatten() {
            let path = entry.path();
            let is_sdk = path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sdk"));
            if !is_sdk {
                continue;
            }
            if let Some(ver) = read_sdk_settings_version(&path.join("SDKSettings.plist")) {
                return Some(ver);
            }
        }
    }
    None
}

fn read_sdk_settings_version(plist_path: &Path) -> Option<String> {
    let bytes = read_bounded(plist_path, MACOS_PLIST_BYTES_MAX).ok()?;
    let dict = parse_plist_dict(&bytes, plist_path).ok()?;
    dict_non_empty_str(&dict, "Version")
        .or_else(|| {
            dict_non_empty_str(&dict, "CanonicalName").and_then(|canonical| {
                canonical
                    .strip_prefix("iphonesimulator")
                    .or_else(|| canonical.strip_prefix("iphoneos"))
                    .filter(|v| AppleVersion::parse(v).is_some())
                    .map(str::to_owned)
            })
        })
        .filter(|v| AppleVersion::parse(v).is_some())
}

fn is_active_xcode(app_path: &Path, active_developer_dir: Option<&Path>) -> bool {
    let Some(active_dir) = active_developer_dir else {
        return false;
    };
    let dev_dir = app_path.join("Contents/Developer");
    if active_dir == dev_dir {
        return true;
    }
    match (fs::canonicalize(active_dir), fs::canonicalize(&dev_dir)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn xcode_app_from_developer_dir(dev_dir: &Path) -> Option<PathBuf> {
    let contents = dev_dir.parent()?;
    if contents.file_name().and_then(|n| n.to_str()) != Some("Contents") {
        return None;
    }
    let app = contents.parent()?;
    let is_app = app
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
    is_app.then(|| app.to_path_buf())
}

fn collect_xcode_candidate_paths(app_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    for dir in app_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.take(MACOS_APPLICATIONS_SCAN_MAX).flatten() {
            let path = entry.path();
            let is_app = path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
            if is_app {
                candidates.push(path);
            }
        }
    }
    candidates
}

fn looks_like_xcode_candidate(app_path: &Path) -> bool {
    let name_matches = app_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().starts_with("xcode"));
    if name_matches {
        return true;
    }
    let info_path = app_path.join("Contents/Info.plist");
    let Ok(bytes) = read_bounded(&info_path, MACOS_PLIST_BYTES_MAX) else {
        return false;
    };
    parse_plist_dict(&bytes, &info_path)
        .ok()
        .and_then(|dict| dict_non_empty_str(&dict, "CFBundleIdentifier"))
        .is_some_and(|id| id == "com.apple.dt.Xcode")
}

fn sort_installed_xcodes(xcodes: &mut [InstalledXcodeSummary]) {
    xcodes.sort_by(|left, right| {
        let left_ver = AppleVersion::parse(&left.version).map(AppleVersion::triple);
        let right_ver = AppleVersion::parse(&right.version).map(AppleVersion::triple);
        right
            .active
            .cmp(&left.active)
            .then_with(|| right_ver.cmp(&left_ver))
            .then_with(|| left.path.cmp(&right.path))
    });
}

fn parse_simctl_runtime_item(item: &Json) -> Option<InstalledRuntimeSummary> {
    let obj = item.as_object()?;
    let raw_platform = obj
        .get("platformIdentifier")
        .or_else(|| obj.get("platform"))
        .and_then(Json::as_str)?;
    let platform = normalize_catalog_platform(raw_platform)?.to_owned();
    let version = obj
        .get("version")
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())?
        .to_owned();
    let build = obj
        .get("build")
        .or_else(|| obj.get("buildVersion"))
        .and_then(Json::as_str)
        .map_or_default(str::trim)
        .to_owned();
    let available_flag = obj.get("isAvailable").and_then(Json::as_bool);
    let ready = if let Some(state) = obj.get("state").and_then(Json::as_str) {
        state.eq_ignore_ascii_case("ready") && available_flag != Some(false)
    } else {
        available_flag == Some(true)
    };
    Some(InstalledRuntimeSummary {
        platform,
        version,
        build,
        ready,
    })
}

fn sort_installed_runtimes(runtimes: &mut [InstalledRuntimeSummary]) {
    runtimes.sort_by(|left, right| {
        let left_ver = AppleVersion::parse(&left.version).map(AppleVersion::triple);
        let right_ver = AppleVersion::parse(&right.version).map(AppleVersion::triple);
        right_ver
            .cmp(&left_ver)
            .then_with(|| left.platform.cmp(&right.platform))
            .then_with(|| left.build.cmp(&right.build))
    });
}

fn probe_macos_version_info(
    notes: &mut Vec<String>,
) -> (Option<String>, Option<String>, Option<String>) {
    let plist_path = Path::new(SYSTEM_VERSION_PLIST_PATH);
    match read_bounded(plist_path, MACOS_PLIST_BYTES_MAX)
        .and_then(|bytes| parse_system_version_plist(&bytes))
    {
        Ok((ver, build, name)) => return (Some(ver), Some(build), name),
        Err(err) => notes.push(err.to_string()),
    }
    let mut cmd = Command::new("/usr/bin/sw_vers");
    match run_command_bounded(&mut cmd, MACOS_PROBE_TIMEOUT_SECS) {
        Ok(out) if out.success => {
            if let Some((ver, build, name)) = parse_sw_vers_output(&out.stdout) {
                return (Some(ver), Some(build), name);
            }
            notes.push(String::from(
                "sw_vers output missing ProductVersion or BuildVersion",
            ));
        }
        Ok(out) => notes.push(format!("sw_vers exited with {:?}", out.exit_code)),
        Err(err) => notes.push(format!("sw_vers failed: {err}")),
    }
    (None, None, None)
}

fn probe_sysctl_flag(key: &str) -> Option<bool> {
    let mut cmd = Command::new("/usr/sbin/sysctl");
    cmd.args(["-in", key]);
    let out = run_command_bounded(&mut cmd, MACOS_PROBE_TIMEOUT_SECS).ok()?;
    if !out.success {
        return None;
    }
    match out.stdout.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

fn probe_active_developer_dir(notes: &mut Vec<String>) -> Option<PathBuf> {
    let mut cmd = Command::new("/usr/bin/xcode-select");
    cmd.arg("-p");
    match run_command_bounded(&mut cmd, MACOS_PROBE_TIMEOUT_SECS) {
        Ok(out) if out.success => {
            let trimmed = out.stdout.trim();
            (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
        }
        Ok(out) => {
            notes.push(format!("xcode-select -p exited with {:?}", out.exit_code));
            None
        }
        Err(err) => {
            notes.push(format!("xcode-select -p failed: {err}"));
            None
        }
    }
}

fn probe_installed_runtimes(
    active_xcode: Option<&InstalledXcodeSummary>,
    notes: &mut Vec<String>,
) -> Vec<InstalledRuntimeSummary> {
    let Some(xcode) = active_xcode else {
        return Vec::new();
    };
    let direct_simctl = xcode.path.join("Contents/Developer/usr/bin/simctl");
    let mut cmd = if direct_simctl.is_file() {
        let mut c = Command::new(&direct_simctl);
        c.args(["runtime", "list", "-j"]);
        c
    } else {
        let mut c = Command::new("/usr/bin/xcrun");
        c.args(["simctl", "runtime", "list", "-j"])
            .env("DEVELOPER_DIR", xcode.path.join("Contents/Developer"));
        c
    };
    match run_command_bounded(&mut cmd, MACOS_PROBE_TIMEOUT_SECS) {
        Ok(out) if out.success => match parse_simctl_runtime_list_json(&out.stdout) {
            Ok(list) => list,
            Err(err) => {
                notes.push(err.to_string());
                Vec::new()
            }
        },
        Ok(out) => {
            notes.push(format!(
                "simctl runtime list -j exited with {:?}",
                out.exit_code
            ));
            Vec::new()
        }
        Err(err) => {
            notes.push(format!("simctl runtime list -j failed: {err}"));
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::apple_compat::{
        MacSetupRequest, ProvisionArtifactAction, bundled_compat_matrix, resolve_macos_plan,
    };

    fn create_synthetic_xcode(
        parent: &Path,
        dir_name: &str,
        bundle_id: &str,
        version: &str,
        build: &str,
        min_macos: &str,
        ios_sdk: &str,
    ) -> PathBuf {
        let app_dir = parent.join(dir_name);
        let sdk_dir = app_dir.join(format!(
            "Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator{ios_sdk}.sdk"
        ));
        fs::create_dir_all(&sdk_dir).unwrap();
        let info = format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>\
            <key>CFBundleIdentifier</key><string>{bundle_id}</string>\
            <key>CFBundleShortVersionString</key><string>{version}</string>\
            <key>LSMinimumSystemVersion</key><string>{min_macos}</string>\
            </dict></plist>"
        );
        let ver_plist = format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>\
            <key>CFBundleShortVersionString</key><string>{version}</string>\
            <key>ProductBuildVersion</key><string>{build}</string>\
            </dict></plist>"
        );
        let sdk_plist = format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>\
            <key>Version</key><string>{ios_sdk}</string>\
            </dict></plist>"
        );
        fs::write(app_dir.join("Contents/Info.plist"), info).unwrap();
        fs::write(app_dir.join("Contents/version.plist"), ver_plist).unwrap();
        fs::write(sdk_dir.join("SDKSettings.plist"), sdk_plist).unwrap();
        app_dir
    }

    #[test]
    fn system_version_plist_parses_xml_and_binary_and_rejects_malformed() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>ProductName</key><string>macOS</string>
  <key>ProductVersion</key><string>15.6.1</string>
  <key>ProductBuildVersion</key><string>24G90</string>
</dict></plist>"#;
        let (ver, build, name) = parse_system_version_plist(xml).unwrap();
        assert_eq!(ver, "15.6.1");
        assert_eq!(build, "24G90");
        assert_eq!(name.as_deref(), Some("macOS"));

        let parsed_val = Value::from_reader(Cursor::new(xml)).unwrap();
        let mut bin_bytes = Vec::new();
        plist::to_writer_binary(&mut bin_bytes, &parsed_val).unwrap();
        let (b_ver, b_build, b_name) = parse_system_version_plist(&bin_bytes).unwrap();
        assert_eq!(b_ver, "15.6.1");
        assert_eq!(b_build, "24G90");
        assert_eq!(b_name.as_deref(), Some("macOS"));

        assert!(parse_system_version_plist(b"").is_err());
        assert!(parse_system_version_plist(b"not-a-plist").is_err());
        let missing_build =
            br"<plist><dict><key>ProductVersion</key><string>26.4</string></dict></plist>";
        assert!(parse_system_version_plist(missing_build).is_err());
    }

    #[test]
    fn sw_vers_and_rosetta_physical_arch_resolution_handle_all_cases() {
        let parsed = parse_sw_vers_output(
            "ProductName:\t\tmacOS\nProductVersion:\t\t26.4\nBuildVersion:\t\t25E210\n",
        )
        .unwrap();
        assert_eq!(
            parsed,
            (
                String::from("26.4"),
                String::from("25E210"),
                Some(String::from("macOS"))
            )
        );
        assert!(parse_sw_vers_output("ProductName:\tmacOS\n").is_none());

        assert_eq!(
            resolve_physical_arch("aarch64", Some(true), Some(false)),
            (String::from("arm64"), false)
        );
        assert_eq!(
            resolve_physical_arch("x86_64", Some(true), Some(true)),
            (String::from("arm64"), true)
        );
        assert_eq!(
            resolve_physical_arch("x86_64", Some(false), Some(false)),
            (String::from("x86_64"), false)
        );
    }

    #[test]
    fn scan_xcode_applications_sorts_ignores_non_xcode_and_records_corrupt_plists() {
        let dir = TempDir::new().unwrap();
        let apps = dir.path().join("Applications");
        fs::create_dir_all(&apps).unwrap();

        let _safari = create_synthetic_xcode(
            &apps,
            "Safari.app",
            "com.apple.Safari",
            "18.0",
            "18A1",
            "15.0",
            "18.0",
        );
        let xc16 = create_synthetic_xcode(
            &apps,
            "Xcode-16.4.app",
            "com.apple.dt.Xcode",
            "16.4",
            "16F6",
            "15.3",
            "18.5",
        );
        let xc26 = create_synthetic_xcode(
            &apps,
            "Xcode-26.6.app",
            "com.apple.dt.Xcode",
            "26.6",
            "17F113",
            "26.2",
            "26.5",
        );
        let broken = apps.join("Xcode-Broken.app/Contents");
        fs::create_dir_all(&broken).unwrap();
        fs::write(broken.join("Info.plist"), b"corrupt-plist").unwrap();

        let active_dir = xc16.join("Contents/Developer");
        let (found, notes) = scan_xcode_applications(&[apps], Some(&active_dir));
        assert_eq!(found.len(), 2);
        assert!(found[0].active);
        assert_eq!(found[0].version, "16.4");
        assert_eq!(found[0].bundled_ios_sdk, "18.5");
        assert!(!found[1].active);
        assert_eq!(found[1].version, "26.6");
        assert_eq!(found[1].path, xc26);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("Xcode-Broken.app"));
        assert!(inspect_xcode_bundle(&dir.path().join("Applications/Safari.app"), None).is_err());
    }

    #[test]
    fn simctl_runtime_list_json_parses_uuid_map_and_runtimes_array() {
        let uuid_map = r#"{
          "11111111-1111-1111-1111-111111111111": {
            "platformIdentifier": "com.apple.platform.iphonesimulator",
            "version": "18.5",
            "build": "22F77",
            "state": "Unusable",
            "isAvailable": false
          },
          "22222222-2222-2222-2222-222222222222": {
            "platformIdentifier": "com.apple.platform.iphonesimulator",
            "version": "26.5",
            "build": "23F77",
            "state": "Ready",
            "isAvailable": true
          }
        }"#;
        let runtimes = parse_simctl_runtime_list_json(uuid_map).unwrap();
        assert_eq!(runtimes.len(), 2);
        assert_eq!(runtimes[0].version, "26.5");
        assert!(runtimes[0].ready);
        assert_eq!(runtimes[1].version, "18.5");
        assert!(!runtimes[1].ready);

        let wrapped = r#"{"runtimes":[{"platform":"iOS","version":"27.0","build":"24A100","isAvailable":true}]}"#;
        let wrapped_res = parse_simctl_runtime_list_json(wrapped).unwrap();
        assert_eq!(wrapped_res.len(), 1);
        assert_eq!(wrapped_res[0].version, "27.0");
        assert!(wrapped_res[0].ready);

        assert!(parse_simctl_runtime_list_json("not-json").is_err());
        assert!(parse_simctl_runtime_list_json("[1, 2]").is_err());
    }

    #[test]
    fn snapshot_clt_sequoia_bridges_to_offline_compat_planner() {
        let matrix = bundled_compat_matrix().unwrap();
        let clt_sequoia = MacHostSnapshot {
            macos_version: Some(String::from("15.6.1")),
            macos_build: Some(String::from("24G90")),
            product_name: Some(String::from("macOS")),
            physical_arch: String::from("arm64"),
            process_arch: String::from("x86_64"),
            running_under_rosetta: true,
            active_developer_dir: Some(PathBuf::from(COMMAND_LINE_TOOLS_DEV_DIR)),
            command_line_tools_only: true,
            installed_xcodes: Vec::new(),
            installed_runtimes: Vec::new(),
            available_disk_bytes: Some(80 * 1024 * 1024 * 1024),
            probe_notes: Vec::new(),
        };
        let plan = resolve_macos_plan(
            &matrix,
            &clt_sequoia.to_host_facts().unwrap(),
            &clt_sequoia.installed_xcodes,
            &clt_sequoia.installed_runtimes,
            &MacSetupRequest::default(),
        )
        .unwrap();
        assert_eq!(plan.selected_xcode_version, "26.3");
        assert_eq!(
            plan.xcode_action,
            ProvisionArtifactAction::DownloadAndInstall
        );
    }

    #[test]
    fn snapshot_tahoe_ready_reuses_xcode_without_apple_auth() {
        let matrix = bundled_compat_matrix().unwrap();
        let tahoe_ready = MacHostSnapshot {
            macos_version: Some(String::from("26.4")),
            macos_build: Some(String::from("25E210")),
            product_name: Some(String::from("macOS")),
            physical_arch: String::from("arm64"),
            process_arch: String::from("aarch64"),
            running_under_rosetta: false,
            active_developer_dir: Some(PathBuf::from(
                "/Applications/Xcode-26.6.app/Contents/Developer",
            )),
            command_line_tools_only: false,
            installed_xcodes: vec![InstalledXcodeSummary {
                path: PathBuf::from("/Applications/Xcode-26.6.app"),
                version: String::from("26.6"),
                build: String::from("17F113"),
                min_macos: String::from("26.2"),
                bundled_ios_sdk: String::from("26.5"),
                active: true,
            }],
            installed_runtimes: vec![InstalledRuntimeSummary {
                platform: String::from("iOS"),
                version: String::from("26.5"),
                build: String::from("23F77"),
                ready: true,
            }],
            available_disk_bytes: Some(80 * 1024 * 1024 * 1024),
            probe_notes: Vec::new(),
        };
        let reused_plan = resolve_macos_plan(
            &matrix,
            &tahoe_ready.to_host_facts().unwrap(),
            &tahoe_ready.installed_xcodes,
            &tahoe_ready.installed_runtimes,
            &MacSetupRequest::default(),
        )
        .unwrap();
        assert_eq!(
            reused_plan.xcode_action,
            ProvisionArtifactAction::ReuseInstalled
        );
        assert_eq!(
            reused_plan.runtime_action,
            ProvisionArtifactAction::ReuseInstalled
        );
        assert!(!reused_plan.need_apple_auth);
    }
}
