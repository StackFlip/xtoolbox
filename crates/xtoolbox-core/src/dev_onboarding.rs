//! Linux Swift/LLDB shadow setup, pure-Rust `.ips` crash symbolication,
//! USB and iOS 27 `Tailnet` device planning, multi-distro onboarding, and
//! experimental `no-xcode` (`sdk-free`) mode management (Stage 4.2).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::atomic::{ensure_dir, read_bounded, remove_dir_best_effort, write_atomic};
use crate::doctor::{DEFAULT_USBMUXD_SOCKETS, find_executable_in_os_path};
use crate::manifest::ComponentId;
use crate::paths::ToolboxPaths;
pub use crate::source_lines::SourceFrame;
use crate::source_lines::{DwarfSections, SourceLines};
use crate::store::ComponentStore;
use crate::swift::{IsolatedSwiftlyProvider, SwiftProvider as _, run_command_bounded};
use crate::xsim::{
    DistroFamily, EngineInstallPlan, install_plan_for_distro, parse_os_release,
    usbmuxd_install_argv_for_distro,
};
use crate::{CoreError, unix_timestamp_secs};

/// Default `RemotePairing` port advertised by iOS 27+ over routed `Tailnet` addresses.
pub const REMOTE_PAIRING_PORT_DEFAULT: u16 = 49_152;

/// Upper bound of the `RemotePairing` port scan window (`49152..=49167`).
pub const REMOTE_PAIRING_PORT_MAX: u16 = 49_167;

/// Maximum `.ips` crash report size read into memory (16 MiB).
pub const IPS_REPORT_BYTES_MAX: u64 = 16 * 1024 * 1024;

/// Maximum Mach-O binary size read into memory for symbolication (256 MiB).
pub const MACHO_BINARY_BYTES_MAX: u64 = 256 * 1024 * 1024;

/// Maximum size of one debug file in a `.dSYM` bundle read into memory (2 GiB).
pub const DSYM_BYTES_MAX: u64 = 2 * 1024 * 1024 * 1024;

const DSYM_FILES_MAX: usize = 64;

/// Maximum `/etc/os-release` bytes read into memory (64 KiB).
pub const OS_RELEASE_BYTES_MAX: u64 = 65_536;

/// Maximum `.tbd` stub or toolset stamp file bytes read during `no-xcode` validation (1 MiB).
pub const SYSROOT_TEXT_BYTES_MAX: u64 = 1_048_576;

/// Documented limitation explaining why iOS 26 cannot use direct Linux wireless tunnels.
pub const IOS_26_WIRELESS_LIMITATION: &str = "iOS 26 and earlier bind per-host encrypted `_rp-tunnel._tcp` tunnels with no device-side pairing screen for Linux hosts; use USB or a Mac `tunneld` bridge on iOS 26, or iOS 27+ for direct Tailnet RemotePairing on port 49152.";

const LLDB_SHADOW_STAMP_VERSION: u32 = 2;
const DIR_SCAN_MAX: usize = 2_048;
const LIBLLDB_SYMLINK_DEPTH_MAX: usize = 8;
const SWIFTLY_LOCATE_TIMEOUT_SECS: u64 = 5;
const STREAM_COPY_BUF_BYTES: usize = 65_536;
const MACHO_LOAD_COMMANDS_MAX: u32 = 4_096;
const MACHO_FAT_ARCH_MAX: u32 = 32;
const MACHO_SECTIONS_MAX: usize = 4_096;
const MACHO_SYMBOLS_MAX: usize = 2_000_000;
const DEMANGLE_SYMBOLS_MAX: usize = 256;
const DEMANGLE_BATCH_SIZE: usize = 64;
const DEMANGLE_TIMEOUT_SECS: u64 = 5;
const IPS_THREADS_MAX: usize = 256;
const SDK_MODE_SCHEMA_VERSION: u32 = 1;

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const FAT_MAGIC: u32 = 0xCAFE_BABE;
const LC_SYMTAB: u32 = 0x0000_0002;
const LC_SEGMENT_64: u32 = 0x0000_0019;
const LC_UUID: u32 = 0x0000_001B;
const N_STAB: u8 = 0xE0;
const N_TYPE_MASK: u8 = 0x0E;
const N_SECT: u8 = 0x0E;
const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
const EXE_SECTION_FLAGS: u32 = S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS;

static SHADOW_NONCE: AtomicU64 = AtomicU64::new(0);

/// Explicit process-environment inputs captured once at CLI boundaries.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OnboardingEnvSnapshot {
    /// Host `HOME` path.
    pub home: Option<PathBuf>,
    /// Host `PATH` variable.
    pub path: Option<OsString>,
    /// Optional `XTOOLBOX_DARWIN_SDK` path override.
    pub darwin_sdk: Option<PathBuf>,
}

impl OnboardingEnvSnapshot {
    /// Captures process environment variables at an explicit CLI seam.
    #[expect(
        clippy::disallowed_methods,
        reason = "process-environment capture seam for onboarding commands"
    )]
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            home: std::env::var_os("HOME").map(PathBuf::from),
            path: std::env::var_os("PATH"),
            darwin_sdk: std::env::var_os("XTOOLBOX_DARWIN_SDK").map(PathBuf::from),
        }
    }
}

/// Options controlling [`prepare_lldb_shadow`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LldbShadowOptions {
    /// Explicit path to toolchain `usr` (or parent containing `usr/bin/lldb`).
    pub toolchain_usr: Option<PathBuf>,
    /// Explicit path to Darwin SDK (`darwin.artifactbundle` or SDK root with `usr/lib/swift`).
    pub darwin_sdk_bundle: Option<PathBuf>,
    /// Explicit private Python home containing `lib/libpython*` (defaults under `DATA/tools/python/`).
    pub python_home: Option<PathBuf>,
    /// Explicit user home directory for `~/.swiftpm/swift-sdks/darwin.artifactbundle` discovery.
    pub user_home: Option<PathBuf>,
    /// Explicit `XTOOLBOX_DARWIN_SDK` override path.
    pub swift_sdk_env: Option<PathBuf>,
    /// Force file copy instead of hard-linking `lldb` and `liblldb.so`.
    pub force_copy: bool,
}

/// Result returned by [`prepare_lldb_shadow`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LldbShadowSetup {
    /// Shadow root under `CACHE/lldb-ios/<hash>`.
    pub shadow_root: PathBuf,
    /// Shadow `usr` directory (`CACHE/lldb-ios/<hash>/usr`).
    pub usr_dir: PathBuf,
    /// Isolated `lldb` binary inside `usr/bin/lldb`.
    pub lldb_bin: PathBuf,
    /// Isolated `liblldb.so.*` binary inside `usr/lib/`.
    pub liblldb_path: PathBuf,
    /// Resolved `iPhoneOS.sdk` path for `settings set target.sdk-path`.
    pub ios_sdk_path: PathBuf,
    /// iOS SDK Swift resource directory mirrored into `usr/lib/swift`.
    pub darwin_swift_resource_dir: PathBuf,
    /// Private `PYTHONHOME` directory when detected or explicitly passed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub python_home: Option<PathBuf>,
    /// Private `LD_LIBRARY_PATH` (`<python_home>/lib`) when `python_home` is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ld_library_path: Option<PathBuf>,
    /// Environment variables required when launching the shadow `lldb`.
    pub env_vars: BTreeMap<String, String>,
    /// Deterministic `.stamp` file path inside `shadow_root`.
    pub stamp_path: PathBuf,
    /// Whether `lldb` and `liblldb.so` were placed via `"hardlink"` or `"copy"`.
    pub placement_mode: String,
    /// `true` if the shadow tree was built/rebuilt; `false` when reused idempotently via `.stamp`.
    pub rebuilt: bool,
    /// Recommended LLDB startup commands (`target.sdk-path`).
    pub lldb_commands: Vec<String>,
}

/// Builds or reuses an isolated Linux Swift/LLDB shadow toolchain under `CACHE/lldb-ios/<hash>/usr`.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] or [`CoreError::Io`] if the toolchain `lldb`,
/// `liblldb.so.*`, iOS SDK `usr/lib/swift`, or explicit `--python-home` is missing or invalid.
pub fn prepare_lldb_shadow(
    paths: &ToolboxPaths,
    options: &LldbShadowOptions,
) -> Result<LldbShadowSetup, CoreError> {
    let toolchain_usr = resolve_toolchain_usr(paths, options.toolchain_usr.as_deref())?;
    let liblldb_name = find_liblldb_filename(&toolchain_usr)?;
    let (darwin_swift_dir, ios_sdk_path) = resolve_darwin_sdk_dirs(paths, options)?;
    let python_resolved = resolve_python_home(paths, options.python_home.as_deref())?;
    let python_home = python_resolved.as_ref().map(|(home, _)| home.clone());
    let ld_library_path = python_resolved.as_ref().map(|(_, lib_dir)| lib_dir.clone());

    let canon_toolchain = fs::canonicalize(&toolchain_usr).unwrap_or(toolchain_usr);
    let canon_darwin = fs::canonicalize(&darwin_swift_dir).unwrap_or(darwin_swift_dir);
    let canon_ios_sdk = fs::canonicalize(&ios_sdk_path).unwrap_or(ios_sdk_path);

    let key = short_path_hash(&canon_toolchain);
    let cache_root = paths.cache_dir().join("lldb-ios");
    let shadow_root = cache_root.join(&key);
    let stamp_path = shadow_root.join(".stamp");
    let stamp_text = compute_lldb_stamp(
        &canon_toolchain,
        &canon_darwin,
        &canon_ios_sdk,
        python_home.as_deref(),
        ld_library_path.as_deref(),
        options.force_copy,
        &liblldb_name,
    )?;

    let usr_dir = shadow_root.join("usr");
    let lldb_bin = usr_dir.join("bin").join("lldb");
    let liblldb_path = usr_dir.join("lib").join(&liblldb_name);
    let mut rebuilt = true;
    let mut placement_mode = String::from(if options.force_copy {
        "copy"
    } else {
        "hardlink"
    });

    if is_shadow_stamp_current(&stamp_path, &lldb_bin, &liblldb_path, &stamp_text) {
        rebuilt = false;
    } else {
        placement_mode = rebuild_lldb_shadow_tree(
            &cache_root,
            &shadow_root,
            &canon_toolchain,
            &canon_darwin,
            &liblldb_name,
            &stamp_text,
            options.force_copy,
        )?;
    }

    let env_vars = build_lldb_env_vars(python_home.as_deref(), ld_library_path.as_deref());
    let lldb_commands = vec![format!(
        "settings set target.sdk-path \"{}\"",
        canon_ios_sdk.display()
    )];
    Ok(LldbShadowSetup {
        shadow_root,
        usr_dir,
        lldb_bin,
        liblldb_path,
        ios_sdk_path: canon_ios_sdk,
        darwin_swift_resource_dir: canon_darwin,
        python_home,
        ld_library_path,
        env_vars,
        stamp_path,
        placement_mode,
        rebuilt,
        lldb_commands,
    })
}

fn resolve_toolchain_usr(
    paths: &ToolboxPaths,
    explicit: Option<&Path>,
) -> Result<PathBuf, CoreError> {
    if let Some(dir) = explicit {
        return normalize_toolchain_usr_dir_for_tool(dir, "lldb");
    }
    if let Some(found) = discover_managed_swift_toolchain_usr(paths, "lldb") {
        return Ok(found);
    }
    Err(CoreError::ConfigInvalid {
        message: String::from(
            "could not locate Swift toolchain usr/bin/lldb; pass --toolchain <dir> or install Swift",
        ),
    })
}

fn discover_managed_swift_toolchain_usr(paths: &ToolboxPaths, tool_name: &str) -> Option<PathBuf> {
    for name in managed_swift_toolchain_candidates(paths) {
        if let Some(found) = resolve_named_swift_toolchain(paths, &name, tool_name) {
            return Some(found);
        }
    }
    if let Some(found) = query_swiftly_active_toolchain_usr(paths, tool_name) {
        return Some(found);
    }
    if let Some(found) = scan_swiftly_toolchains_dir(paths, tool_name) {
        return Some(found);
    }
    resolve_direct_swift_symlink_usr(paths, tool_name)
}

fn managed_swift_toolchain_candidates(paths: &ToolboxPaths) -> Vec<String> {
    let mut out = Vec::new();
    let config_path = IsolatedSwiftlyProvider::swiftly_config_path(paths);
    if config_path.is_file()
        && let Ok(bytes) = read_bounded(&config_path, SYSROOT_TEXT_BYTES_MAX)
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
    {
        if let Some(in_use) = extract_swiftly_toolchain_name(val.get("inUse")) {
            out.push(in_use);
        }
        if let Some(installed) = val
            .get("installedToolchains")
            .and_then(serde_json::Value::as_array)
        {
            let mut names: Vec<String> = installed
                .iter()
                .filter_map(|item| extract_swiftly_toolchain_name(Some(item)))
                .collect();
            names.sort_by(|left, right| compare_version_labels(right, left));
            out.extend(names);
        }
    }
    if let Ok(Some(active)) = ComponentStore::new(paths).active_version(ComponentId::Swift)
        && !out.contains(&active)
    {
        out.push(active);
    }
    out
}

fn extract_swiftly_toolchain_name(value: Option<&serde_json::Value>) -> Option<String> {
    let val = value?;
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_owned());
    }
    val.get("name")
        .or_else(|| val.get("version"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn resolve_named_swift_toolchain(
    paths: &ToolboxPaths,
    name: &str,
    tool_name: &str,
) -> Option<PathBuf> {
    if !is_safe_single_component(name) {
        return None;
    }
    let tc_root = paths.swiftly_home_dir().join("toolchains");
    let direct_candidates = [
        tc_root.join(name),
        tc_root.join(format!("swift-{name}-RELEASE")),
        tc_root.join(format!("{name}.xctoolchain")),
    ];
    for candidate in direct_candidates {
        if let Ok(found) = normalize_toolchain_usr_dir_for_tool(&candidate, tool_name) {
            return Some(found);
        }
    }
    if let Ok(entries) = fs::read_dir(&tc_root) {
        let swift_prefix = format!("swift-{name}");
        for (idx, item) in entries.enumerate() {
            if idx >= DIR_SCAN_MAX {
                break;
            }
            let Ok(entry) = item else { continue };
            let entry_name = entry.file_name();
            let Some(label) = entry_name.to_str() else {
                continue;
            };
            if (label == name || label.starts_with(&swift_prefix))
                && let Ok(found) = normalize_toolchain_usr_dir_for_tool(&entry.path(), tool_name)
            {
                return Some(found);
            }
        }
    }
    if let Ok(ver_dir) = paths.component_version_dir(ComponentId::Swift, name)
        && let Ok(found) = normalize_toolchain_usr_dir_for_tool(&ver_dir, tool_name)
    {
        return Some(found);
    }
    None
}

fn query_swiftly_active_toolchain_usr(paths: &ToolboxPaths, tool_name: &str) -> Option<PathBuf> {
    let swiftly_bin = IsolatedSwiftlyProvider::swiftly_binary_path(paths);
    if !swiftly_bin.is_file() {
        return None;
    }
    let mut cmd = Command::new(&swiftly_bin);
    cmd.args(["use", "--print-location"]);
    if paths.swiftly_home_dir().is_dir() {
        cmd.current_dir(paths.swiftly_home_dir());
    }
    for (key, value) in IsolatedSwiftlyProvider.env_pairs(paths) {
        cmd.env(key, value);
    }
    let out = run_command_bounded(&mut cmd, SWIFTLY_LOCATE_TIMEOUT_SECS).ok()?;
    if !out.success || out.timed_out {
        return None;
    }
    let line = out.stdout.lines().map(str::trim).find(|l| !l.is_empty())?;
    normalize_toolchain_usr_dir_for_tool(Path::new(line), tool_name).ok()
}

fn scan_swiftly_toolchains_dir(paths: &ToolboxPaths, tool_name: &str) -> Option<PathBuf> {
    let tc_root = paths.swiftly_home_dir().join("toolchains");
    let entries = fs::read_dir(&tc_root).ok()?;
    let mut dirs = Vec::new();
    for (idx, item) in entries.enumerate() {
        if idx >= DIR_SCAN_MAX {
            break;
        }
        let Ok(entry) = item else { continue };
        let path = entry.path();
        if path.is_dir() {
            dirs.push(path);
        }
    }
    dirs.sort_by(|left, right| compare_path_versions(right, left));
    for dir in dirs {
        if let Ok(found) = normalize_toolchain_usr_dir_for_tool(&dir, tool_name) {
            return Some(found);
        }
    }
    None
}

fn resolve_direct_swift_symlink_usr(paths: &ToolboxPaths, tool_name: &str) -> Option<PathBuf> {
    let swift_bin = IsolatedSwiftlyProvider.swift_binary_path(paths);
    if !swift_bin.exists() {
        return None;
    }
    let real_swift = fs::canonicalize(&swift_bin).ok()?;
    let swiftly_bin_dir =
        fs::canonicalize(paths.swiftly_bin_dir()).unwrap_or_else(|_| paths.swiftly_bin_dir());
    if real_swift.parent() == Some(swiftly_bin_dir.as_path()) {
        return None;
    }
    let usr_dir = real_swift.parent().and_then(Path::parent)?;
    normalize_toolchain_usr_dir_for_tool(usr_dir, tool_name).ok()
}

fn is_safe_single_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

fn normalize_toolchain_usr_dir_for_tool(dir: &Path, tool_name: &str) -> Result<PathBuf, CoreError> {
    if dir.join("bin").join(tool_name).is_file() {
        return Ok(dir.to_path_buf());
    }
    let nested = dir.join("usr");
    if nested.join("bin").join(tool_name).is_file() {
        return Ok(nested);
    }
    Err(CoreError::ConfigInvalid {
        message: format!(
            "toolchain directory '{}' does not contain bin/{tool_name} or usr/bin/{tool_name}",
            dir.display()
        ),
    })
}

fn find_liblldb_filename(toolchain_usr: &Path) -> Result<String, CoreError> {
    let lib_dir = toolchain_usr.join("lib");
    let entries = fs::read_dir(&lib_dir)
        .map_err(|err| CoreError::io("read toolchain lib dir", &lib_dir, &err))?;
    let mut best: Option<String> = None;
    for (idx, item) in entries.enumerate() {
        if idx >= DIR_SCAN_MAX {
            break;
        }
        let Ok(entry) = item else { continue };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if is_valid_liblldb_name(&name)
            && best.as_ref().is_none_or(|cur| {
                name.len() > cur.len() || (name.len() == cur.len() && name > *cur)
            })
        {
            best = Some(name);
        }
    }
    best.ok_or_else(|| CoreError::ConfigInvalid {
        message: format!(
            "no liblldb.so* found inside '{}'",
            toolchain_usr.join("lib").display()
        ),
    })
}

fn is_valid_liblldb_name(name: &str) -> bool {
    if name == "liblldb.so" {
        return true;
    }
    let Some(suffix) = name.strip_prefix("liblldb.so.") else {
        return false;
    };
    let is_debug_ext = Path::new(suffix)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("debug") || ext.eq_ignore_ascii_case("dwp"));
    suffix.bytes().next().is_some_and(|b| b.is_ascii_digit()) && !is_debug_ext
}

fn resolve_darwin_sdk_dirs(
    paths: &ToolboxPaths,
    options: &LldbShadowOptions,
) -> Result<(PathBuf, PathBuf), CoreError> {
    if let Some(sdk) = &options.darwin_sdk_bundle {
        return probe_darwin_sdk_root(sdk).ok_or_else(|| CoreError::ConfigInvalid {
            message: format!(
                "explicit --sdk '{}' does not contain an iOS SDK Swift resource dir (usr/lib/swift)",
                sdk.display()
            ),
        });
    }
    for root in collect_darwin_sdk_candidates(paths, options) {
        if let Some(resolved) = probe_darwin_sdk_root(&root) {
            return Ok(resolved);
        }
    }
    Err(CoreError::ConfigInvalid {
        message: String::from(
            "could not locate iOS SDK Swift resource dir (usr/lib/swift); pass --sdk <dir>",
        ),
    })
}

fn collect_darwin_sdk_candidates(
    paths: &ToolboxPaths,
    options: &LldbShadowOptions,
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(env_sdk) = &options.swift_sdk_env {
        candidates.push(env_sdk.clone());
    }
    if let Some(home) = &options.user_home {
        for base in [
            home.join(".swiftpm/swift-sdks"),
            home.join(".config/swiftpm/swift-sdks"),
        ] {
            candidates.push(base.join("darwin.artifactbundle"));
            collect_artifactbundles_under(&base, &mut candidates);
        }
    }
    candidates.push(paths.data_dir().join("darwin.artifactbundle"));
    candidates.push(paths.data_dir().join("sdk/darwin.artifactbundle"));
    if let Ok(state) = load_sdk_mode_state(paths)
        && let Some(sysroot) = state.sysroot
    {
        candidates.push(sysroot);
    }
    candidates.push(paths.data_dir().join("sdk-free/iPhoneOS.sdk"));
    candidates
}

fn collect_artifactbundles_under(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut bundles = Vec::new();
    for (idx, item) in entries.enumerate() {
        if idx >= DIR_SCAN_MAX {
            break;
        }
        let Ok(entry) = item else { continue };
        let path = entry.path();
        if path.is_dir()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(".artifactbundle") && n != "darwin.artifactbundle")
        {
            bundles.push(path);
        }
    }
    bundles.sort_by(|left, right| compare_path_versions(right, left));
    out.extend(bundles);
}

fn probe_darwin_sdk_root(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let toolchain_layouts = [
        (
            "Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift",
            "Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk",
        ),
        (
            "Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift",
            "Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk",
        ),
        (
            "darwin.artifactbundle/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift",
            "darwin.artifactbundle/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk",
        ),
        ("swift.xctoolchain/usr/lib/swift", "sdks/iPhoneOS.sdk"),
    ];
    for (rd_rel, sdk_rel) in toolchain_layouts {
        let rd = root.join(rd_rel);
        if rd.is_dir() {
            let sdk = root.join(sdk_rel);
            let resolved_sdk = if sdk.is_dir() {
                sdk
            } else if root.join("iPhoneOS.sdk").is_dir() {
                root.join("iPhoneOS.sdk")
            } else {
                root.to_path_buf()
            };
            return Some((rd, resolved_sdk));
        }
    }
    for nested_sdk in [root.join("iPhoneOS.sdk"), root.join("sdks/iPhoneOS.sdk")] {
        let nested_rd = nested_sdk.join("usr/lib/swift");
        if nested_rd.is_dir() {
            return Some((nested_rd, nested_sdk));
        }
    }
    let direct_rd = root.join("usr/lib/swift");
    if direct_rd.is_dir() {
        return Some((direct_rd, root.to_path_buf()));
    }
    None
}

fn resolve_python_home(
    paths: &ToolboxPaths,
    explicit: Option<&Path>,
) -> Result<Option<(PathBuf, PathBuf)>, CoreError> {
    if let Some(dir) = explicit {
        return inspect_python_home(dir)
            .map(|(home, lib_dir, _)| Some((home, lib_dir)))
            .ok_or_else(|| CoreError::ConfigInvalid {
                message: format!(
                    "explicit --python-home '{}' lacks a lib/ or lib64/ directory",
                    dir.display()
                ),
            });
    }
    let root = paths.data_dir().join("tools").join("python");
    if !root.is_dir() {
        return Ok(None);
    }
    for priority in [root.join("current"), root.join("active")] {
        if let Some((home, lib_dir, _)) = inspect_python_home(&priority) {
            return Ok(Some((home, lib_dir)));
        }
    }
    if (root.join("lib").is_dir() || root.join("lib64").is_dir())
        && let Some((home, lib_dir, _)) = inspect_python_home(&root)
    {
        return Ok(Some((home, lib_dir)));
    }
    let mut candidates = Vec::new();
    collect_python_subdirs(&root.join("versions"), &mut candidates);
    collect_python_subdirs(&root, &mut candidates);
    candidates.sort_by(|left, right| {
        left.2
            .cmp(&right.2)
            .then_with(|| compare_path_versions(&left.0, &right.0))
    });
    Ok(candidates.pop().map(|(home, lib_dir, _)| (home, lib_dir)))
}

fn collect_python_subdirs(dir: &Path, out: &mut Vec<(PathBuf, PathBuf, bool)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for (idx, item) in entries.enumerate() {
        if idx >= DIR_SCAN_MAX {
            break;
        }
        let Ok(entry) = item else { continue };
        let name_os = entry.file_name();
        if matches!(
            name_os.to_str(),
            Some("versions" | "current" | "active" | "lib" | "lib64")
        ) {
            continue;
        }
        let p = entry.path();
        if p.is_dir()
            && let Some(found) = inspect_python_home(&p)
        {
            out.push(found);
        }
    }
}

fn inspect_python_home(dir: &Path) -> Option<(PathBuf, PathBuf, bool)> {
    let mut fallback: Option<(PathBuf, PathBuf, bool)> = None;
    for candidate_home in [dir.to_path_buf(), dir.join("usr")] {
        for lib_name in ["lib", "lib64"] {
            let lib_dir = candidate_home.join(lib_name);
            if !lib_dir.is_dir() {
                continue;
            }
            if dir_contains_libpython(&lib_dir) {
                return Some((candidate_home, lib_dir, true));
            }
            if fallback.is_none() {
                fallback = Some((candidate_home.clone(), lib_dir, false));
            }
        }
    }
    fallback
}

fn dir_contains_libpython(lib_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(lib_dir) else {
        return false;
    };
    for (idx, item) in entries.enumerate() {
        if idx >= DIR_SCAN_MAX {
            break;
        }
        let Ok(entry) = item else { continue };
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("libpython"))
        {
            return true;
        }
    }
    false
}

fn compare_path_versions(left: &Path, right: &Path) -> std::cmp::Ordering {
    let left_label = left.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let right_label = right.file_name().and_then(|s| s.to_str()).unwrap_or("");
    compare_version_labels(left_label, right_label).then_with(|| left.cmp(right))
}

fn compare_version_labels(left: &str, right: &str) -> std::cmp::Ordering {
    parse_version_numbers(left)
        .cmp(&parse_version_numbers(right))
        .then_with(|| left.cmp(right))
}

fn parse_version_numbers(label: &str) -> Vec<u64> {
    label
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse::<u64>().ok())
        .collect()
}

fn compute_lldb_stamp(
    toolchain_usr: &Path,
    darwin_rd: &Path,
    ios_sdk: &Path,
    python_home: Option<&Path>,
    ld_library_path: Option<&Path>,
    force_copy: bool,
    liblldb_name: &str,
) -> Result<String, CoreError> {
    let lldb_stat = file_size_and_mtime(&toolchain_usr.join("bin/lldb"))?;
    let lib_stat = file_size_and_mtime(&toolchain_usr.join("lib").join(liblldb_name))?;
    let py = python_home.map_or_else(|| String::from("none"), |p| p.display().to_string());
    let ld = ld_library_path.map_or_else(|| String::from("none"), |p| p.display().to_string());
    Ok(format!(
        "version {LLDB_SHADOW_STAMP_VERSION}\ntoolchain {}\nresources {}\nios_sdk {}\npython {py}\npython_lib {ld}\ncopy {}\nlldb {lldb_stat}\n{liblldb_name} {lib_stat}\n",
        toolchain_usr.display(),
        darwin_rd.display(),
        ios_sdk.display(),
        u8::from(force_copy),
    ))
}

fn file_size_and_mtime(path: &Path) -> Result<String, CoreError> {
    let meta = fs::metadata(path).map_err(|err| CoreError::io("stat file", path, &err))?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    Ok(format!("{} {mtime}", meta.len()))
}

fn is_shadow_stamp_current(
    stamp_path: &Path,
    lldb_bin: &Path,
    liblldb_path: &Path,
    expected_stamp: &str,
) -> bool {
    if !stamp_path.is_file() || !lldb_bin.is_file() || !liblldb_path.is_file() {
        return false;
    }
    read_bounded(stamp_path, SYSROOT_TEXT_BYTES_MAX)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .is_some_and(|existing| existing == expected_stamp)
}

fn rebuild_lldb_shadow_tree(
    cache_root: &Path,
    shadow_root: &Path,
    toolchain_usr: &Path,
    darwin_rd: &Path,
    liblldb_name: &str,
    stamp_text: &str,
    force_copy: bool,
) -> Result<String, CoreError> {
    ensure_dir(cache_root)?;
    let nonce = SHADOW_NONCE.fetch_add(1, Ordering::Relaxed);
    let stage = cache_root.join(format!(".build-{}-{nonce}", std::process::id()));
    let res = populate_lldb_shadow_stage(
        &stage,
        toolchain_usr,
        darwin_rd,
        liblldb_name,
        stamp_text,
        force_copy,
    );
    let mode = match res {
        Ok(mode) => mode,
        Err(err) => {
            remove_dir_best_effort(&stage);
            return Err(err);
        }
    };
    swap_shadow_dir(cache_root, &stage, shadow_root)?;
    Ok(mode)
}

fn populate_lldb_shadow_stage(
    stage: &Path,
    toolchain_usr: &Path,
    darwin_rd: &Path,
    liblldb_name: &str,
    stamp_text: &str,
    force_copy: bool,
) -> Result<String, CoreError> {
    let usr = stage.join("usr");
    ensure_dir(&usr.join("bin"))?;
    ensure_dir(&usr.join("lib/swift"))?;

    let m1 = place_file_link_or_copy(
        &toolchain_usr.join("bin/lldb"),
        &usr.join("bin/lldb"),
        force_copy,
        true,
    )?;
    let m2 = place_file_link_or_copy(
        &toolchain_usr.join("lib").join(liblldb_name),
        &usr.join("lib").join(liblldb_name),
        force_copy,
        false,
    )?;
    create_liblldb_symlinks(&usr.join("lib"), liblldb_name)?;
    mirror_dir_excluding(&toolchain_usr.join("bin"), &usr.join("bin"), &["lldb"])?;
    mirror_dir_excluding(&toolchain_usr.join("lib"), &usr.join("lib"), &["swift"])?;
    mirror_swift_resource_dir(toolchain_usr, darwin_rd, &usr.join("lib/swift"))?;
    mirror_dir_excluding(toolchain_usr, &usr, &["bin", "lib"])?;
    write_atomic(&stage.join(".stamp"), stamp_text.as_bytes())?;
    Ok(if m1 == "copy" || m2 == "copy" {
        String::from("copy")
    } else {
        String::from("hardlink")
    })
}

fn place_file_link_or_copy(
    src: &Path,
    dst: &Path,
    force_copy: bool,
    executable: bool,
) -> Result<&'static str, CoreError> {
    let real_src = fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());
    if !force_copy && fs::hard_link(&real_src, dst).is_ok() {
        return Ok("hardlink");
    }
    let mut reader =
        File::open(&real_src).map_err(|err| CoreError::io("open source", &real_src, &err))?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|err| CoreError::io("create shadow file", dst, &err))?;
    let mut buf = vec![0u8; STREAM_COPY_BUF_BYTES];
    loop {
        let count = reader
            .read(&mut buf)
            .map_err(|err| CoreError::io("read source", &real_src, &err))?;
        if count == 0 {
            break;
        }
        let slice = buf.get(..count).unwrap_or(&[]);
        writer
            .write_all(slice)
            .map_err(|err| CoreError::io("write shadow file", dst, &err))?;
    }
    writer
        .sync_all()
        .map_err(|err| CoreError::io("sync shadow file", dst, &err))?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o755))
            .map_err(|err| CoreError::io("chmod shadow lldb", dst, &err))?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    Ok("copy")
}

fn create_liblldb_symlinks(lib_dir: &Path, liblldb_name: &str) -> Result<(), CoreError> {
    if liblldb_name == "liblldb.so" {
        return Ok(());
    }
    #[cfg(unix)]
    {
        let mut current = liblldb_name;
        for _ in 0..LIBLLDB_SYMLINK_DEPTH_MAX {
            let Some((prefix, _)) = current.rsplit_once('.') else {
                break;
            };
            if !prefix.starts_with("liblldb.so") {
                break;
            }
            ensure_liblldb_symlink(lib_dir, liblldb_name, prefix)?;
            if prefix == "liblldb.so" {
                break;
            }
            current = prefix;
        }
        ensure_liblldb_symlink(lib_dir, liblldb_name, "liblldb.so")?;
    }
    #[cfg(not(unix))]
    let _ = lib_dir;
    Ok(())
}

#[cfg(unix)]
fn ensure_liblldb_symlink(
    lib_dir: &Path,
    target_name: &str,
    link_name: &str,
) -> Result<(), CoreError> {
    let link_path = lib_dir.join(link_name);
    if !link_path.exists() && fs::symlink_metadata(&link_path).is_err() {
        std::os::unix::fs::symlink(target_name, &link_path)
            .map_err(|err| CoreError::io("symlink liblldb", &link_path, &err))?;
    }
    Ok(())
}

fn mirror_swift_resource_dir(
    toolchain_usr: &Path,
    darwin_rd: &Path,
    dst_swift: &Path,
) -> Result<(), CoreError> {
    mirror_dir_excluding(darwin_rd, dst_swift, &["host", "linux"])?;
    for sub in ["linux", "host"] {
        let tc_sub = toolchain_usr.join("lib/swift").join(sub);
        let dst_sub = dst_swift.join(sub);
        if tc_sub.exists() && !dst_sub.exists() {
            create_symlink(&tc_sub, &dst_sub)?;
        }
    }
    Ok(())
}

fn mirror_dir_excluding(
    src_dir: &Path,
    dst_dir: &Path,
    excluded: &[&str],
) -> Result<(), CoreError> {
    if !src_dir.is_dir() {
        return Ok(());
    }
    let entries =
        fs::read_dir(src_dir).map_err(|err| CoreError::io("read mirror dir", src_dir, &err))?;
    for (idx, item) in entries.enumerate() {
        if idx >= DIR_SCAN_MAX {
            break;
        }
        let Ok(entry) = item else { continue };
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if excluded.contains(&name) || name.starts_with("liblldb.so") {
            continue;
        }
        let dst = dst_dir.join(name);
        if !dst.exists() && fs::symlink_metadata(&dst).is_err() {
            create_symlink(&entry.path(), &dst)?;
        }
    }
    Ok(())
}

fn create_symlink(src: &Path, dst: &Path) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst)
            .map_err(|err| CoreError::io("create shadow symlink", dst, &err))
    }
    #[cfg(not(unix))]
    {
        let _ = src;
        Err(CoreError::Io {
            operation: "create shadow symlink",
            path: dst.to_path_buf(),
            message: String::from("symlinks require Unix host"),
        })
    }
}

fn swap_shadow_dir(cache_root: &Path, stage: &Path, target: &Path) -> Result<(), CoreError> {
    let mut old_dir: Option<PathBuf> = None;
    if target.exists() {
        let nonce = SHADOW_NONCE.fetch_add(1, Ordering::Relaxed);
        let backup = cache_root.join(format!(".old-{}-{nonce}", std::process::id()));
        fs::rename(target, &backup)
            .map_err(|err| CoreError::io("move previous lldb shadow", target, &err))?;
        old_dir = Some(backup);
    }
    if let Err(err) = fs::rename(stage, target) {
        if let Some(backup) = old_dir
            && fs::rename(&backup, target).is_err()
        {}
        return Err(CoreError::io("commit lldb shadow", target, &err));
    }
    if let Some(backup) = old_dir {
        remove_dir_best_effort(&backup);
    }
    Ok(())
}

fn build_lldb_env_vars(
    python_home: Option<&Path>,
    ld_library_path: Option<&Path>,
) -> BTreeMap<String, String> {
    let mut env_vars = BTreeMap::new();
    if let Some(home) = python_home {
        env_vars.insert(String::from("PYTHONHOME"), home.display().to_string());
    }
    if let Some(ld) = ld_library_path {
        env_vars.insert(String::from("LD_LIBRARY_PATH"), ld.display().to_string());
    }
    env_vars
}

fn short_path_hash(path: &Path) -> String {
    let digest = format!("{:x}", Sha256::digest(path.to_string_lossy().as_bytes()));
    digest.get(..12).unwrap_or(&digest).to_owned()
}

// ============================================================================
// Pure-Rust .ips crash symbolication & Mach-O parser
// ============================================================================

/// Mach-O symbol resolved to an executable section offset relative to `__TEXT`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MachOSymbol {
    offset: u64,
    name: String,
}

/// Extracted `LC_UUID`, `__TEXT` `vmsize`, and executable `LC_SYMTAB` symbols for one 64-bit Mach-O slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachOSliceSymbols {
    /// Normalized 32-char lowercase hex `LC_UUID`.
    pub uuid: String,
    /// `__TEXT` segment virtual memory size (`vmsize`) used to bound executable symbol offsets.
    pub text_vmsize: u64,
    text_vm: u64,
    symbols: Vec<MachOSymbol>,
    dwarf: DwarfSections,
}

/// Source explaining how a crash frame was symbolicated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameSymbolSource {
    /// Frame already carried a symbol name from the device `.ips` payload.
    AlreadySymbolicated,
    /// Frame `imageOffset` was resolved against a matching local Mach-O `--binary`.
    ResolvedLocally,
    /// No local `--binary` matched the image `LC_UUID`.
    MissingBinary,
    /// Matching local binary existed, but no preceding executable symbol covered `imageOffset`.
    NoLocalSymbol,
    /// Frame dictionary was malformed or missing `imageOffset`.
    Unreadable,
}

/// One rendered and structured frame in a symbolicated `.ips` crash report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolicatedFrame {
    /// Zero-based frame index in the backtrace.
    pub frame_index: usize,
    /// Image name from `usedImages` (`"?"` if absent).
    pub image_name: String,
    /// Image UUID string if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_uuid: Option<String>,
    /// Offset within image (`imageOffset`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_offset: Option<u64>,
    /// Resolved or preserved symbol name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Offset past the resolved symbol start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_offset: Option<u64>,
    /// Source positions from a `.dSYM`: the innermost inlined function first, the function that
    /// contains the frame last.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_frames: Vec<SourceFrame>,
    /// Resolution source classification.
    pub source: FrameSymbolSource,
    /// Formatted single-line backtrace rendering.
    pub rendered: String,
}

/// Exception summary parsed from `.ips` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsExceptionInfo {
    /// Exception type (for example `EXC_BAD_ACCESS`).
    pub exception_type: String,
    /// Optional POSIX signal (for example `SIGSEGV`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    /// Optional exception subtype.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtype: Option<String>,
}

/// Termination summary parsed from `.ips` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsTerminationInfo {
    /// Termination namespace.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Termination code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Optional indicator string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub indicator: Option<String>,
}

/// Symbolicated backtrace for one thread in an `.ips` crash report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolicatedThread {
    /// Zero-based thread index in the `.ips` `threads` array.
    pub thread_index: usize,
    /// Optional thread or dispatch queue name from the `.ips` thread entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `true` when this thread was identified as the faulting or triggered thread.
    pub triggered: bool,
    /// Symbolicated frames for this thread.
    pub frames: Vec<SymbolicatedFrame>,
}

/// Options controlling [`symbolicate_ips_report_with_options`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SymbolicateOptions<'a> {
    /// Explicit `--demangler` executable override.
    pub demangler_bin: Option<&'a Path>,
    /// Host `PATH` fallback for locating `swift-demangle`.
    pub path_env: Option<&'a std::ffi::OsStr>,
    /// Optional managed `xtoolbox` paths for locating managed `swift-demangle`.
    pub paths: Option<&'a ToolboxPaths>,
    /// When `true`, symbolicate every thread in the report rather than only the faulting thread.
    pub all_threads: bool,
}

fn default_thread_scope() -> String {
    String::from("faulting_only")
}

/// Structured output emitted by [`symbolicate_ips_report`] and [`symbolicate_ips_report_with_options`].
///
/// Frames resolve against Mach-O `LC_SYMTAB` executable symbols, and against the DWARF line tables
/// of a `.dSYM` bundle when one matches the image `LC_UUID`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsSymbolicationReport {
    /// App executable name from `.ips` header.
    pub app_name: String,
    /// App version string from `.ips` header.
    pub app_version: String,
    /// Bundle identifier from `.ips` header.
    pub bundle_id: String,
    /// OS version string from `.ips` header.
    pub os_version: String,
    /// Optional incident identifier UUID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    /// Exception info if present in `.ips` body.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception: Option<IpsExceptionInfo>,
    /// Termination info if present in `.ips` body.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub termination: Option<IpsTerminationInfo>,
    /// Total threads listed in the report.
    pub thread_count: usize,
    /// Thread symbolication scope (`"faulting_only"` or `"all_threads"`).
    #[serde(default = "default_thread_scope")]
    pub thread_scope: String,
    /// Zero-based index of the faulting thread, if identified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub faulting_thread_index: Option<usize>,
    /// Symbolicated frames of the faulting thread.
    pub faulting_thread_frames: Vec<SymbolicatedFrame>,
    /// Symbolicated backtraces for all threads when `thread_scope == "all_threads"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub threads: Vec<SymbolicatedThread>,
    /// Symbolicated frames of `lastExceptionBacktrace`, if present.
    pub last_exception_backtrace: Vec<SymbolicatedFrame>,
    /// Normalized lowercase hex `LC_UUID` values loaded from `--binary` inputs.
    pub loaded_binary_uuids: Vec<String>,
    /// Non-fatal warnings (for example duplicate `LC_UUID` binaries or missing faulting thread).
    pub warnings: Vec<String>,
}

/// Parses one thin (`MH_MAGIC_64`) or fat (`FAT_MAGIC`) Mach-O binary, or every debug file of a
/// `.dSYM` bundle or of a folder of `.dSYM` bundles, in pure safe Rust.
///
/// Extracts `LC_UUID`, `__TEXT`-bounded `LC_SYMTAB` symbols and DWARF sections.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`], [`CoreError::Io`], [`CoreError::FileTooLarge`], or
/// [`CoreError::ArtifactInvalid`] if the path is another kind of directory or a bundle without
/// debug files, or a file is truncated, exceeds bounds, has an unknown magic header, or lacks
/// `LC_UUID`.
pub fn parse_macho_file(path: &Path) -> Result<Vec<MachOSliceSymbols>, CoreError> {
    if !path.is_dir() {
        let data = read_bounded(path, MACHO_BINARY_BYTES_MAX)?;
        return parse_macho_bytes(&data, path);
    }
    let mut slices = Vec::new();
    for bundle in dsym_bundles(path)? {
        for file in dsym_debug_files(&bundle)? {
            let data = read_bounded(&file, DSYM_BYTES_MAX)?;
            slices.extend(parse_macho_bytes(&data, &file)?);
        }
    }
    Ok(slices)
}

fn is_dsym(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dsym"))
}

/// `dir` itself when it is a `.dSYM` bundle, otherwise the bundles directly inside it, as in the
/// `dSYMs` folder of an Xcode archive or beside an `.ipa` from `xdev build --release`.
fn dsym_bundles(dir: &Path) -> Result<Vec<PathBuf>, CoreError> {
    if is_dsym(dir) {
        return Ok(vec![dir.to_path_buf()]);
    }
    let mut bundles: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| CoreError::io("read directory", dir, &err))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| is_dsym(path) && path.is_dir())
        .take(DSYM_FILES_MAX)
        .collect();
    if bundles.is_empty() {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "'{}' is a directory without .dSYM bundles; pass a Mach-O binary, a .dSYM bundle or a folder of them to --binary",
                dir.display()
            ),
        });
    }
    bundles.sort();
    Ok(bundles)
}

fn dsym_debug_files(bundle: &Path) -> Result<Vec<PathBuf>, CoreError> {
    // macOS leaves `._name` metadata files on other filesystems.
    let is_metadata = |entry: &fs::DirEntry| {
        let name = entry.file_name();
        name.as_encoded_bytes().starts_with(b"._")
    };
    let dir = bundle.join("Contents/Resources/DWARF");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir).map_or_default(|entries| {
        entries
            .filter_map(Result::ok)
            .filter(|entry| !is_metadata(entry))
            .map(|entry| entry.path())
            .filter(|file| file.is_file())
            .take(DSYM_FILES_MAX)
            .collect()
    });
    if files.is_empty() {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "'{}' has no debug files in Contents/Resources/DWARF",
                bundle.display()
            ),
        });
    }
    files.sort();
    Ok(files)
}

/// The `.dSYM` bundle that Xcode and `dsymutil` write next to `binary` or its `.app` directory.
fn neighboring_dsym(binary: &Path) -> Option<PathBuf> {
    let bundle = binary.parent().filter(|dir| dir.extension().is_some());
    [Some(binary), bundle]
        .into_iter()
        .flatten()
        .filter_map(|base| {
            let mut name = base.file_name()?.to_os_string();
            name.push(".dSYM");
            Some(base.with_file_name(name))
        })
        .find(|dsym| dsym.is_dir())
}

/// Parses Mach-O bytes (`MH_MAGIC_64` thin or `FAT_MAGIC` universal) in pure safe Rust.
///
/// # Errors
///
/// Returns [`CoreError::ArtifactInvalid`] for truncated headers, malformed load commands,
/// out-of-bounds symbol/string tables, or missing `LC_UUID`.
pub fn parse_macho_bytes(data: &[u8], path: &Path) -> Result<Vec<MachOSliceSymbols>, CoreError> {
    let magic_be = read_be_u32(data, 0)
        .ok_or_else(|| macho_invalid(path, "truncated Mach-O binary (fewer than 4 bytes)"))?;
    if magic_be == FAT_MAGIC {
        return parse_fat_macho(data, path);
    }
    let slice = parse_thin_macho_64(data, path)?;
    Ok(vec![slice])
}

fn parse_fat_macho(data: &[u8], path: &Path) -> Result<Vec<MachOSliceSymbols>, CoreError> {
    let narch =
        read_be_u32(data, 4).ok_or_else(|| macho_invalid(path, "truncated FAT Mach-O header"))?;
    if narch == 0 || narch > MACHO_FAT_ARCH_MAX {
        return Err(macho_invalid(
            path,
            format!("FAT Mach-O arch count {narch} out of bounds"),
        ));
    }
    let table_bytes = usize::try_from(narch)
        .ok()
        .and_then(|n| n.checked_mul(20))
        .and_then(|n| n.checked_add(8))
        .ok_or_else(|| macho_invalid(path, "FAT Mach-O arch table overflow"))?;
    if table_bytes > data.len() {
        return Err(macho_invalid(path, "truncated FAT Mach-O arch table"));
    }
    let mut slices = Vec::new();
    for idx in 0..usize::try_from(narch).unwrap_or(0) {
        let entry_off = 8usize.saturating_add(idx.saturating_mul(20));
        let aoff = usize::try_from(read_be_u32(data, entry_off.saturating_add(8)).unwrap_or(0))
            .unwrap_or(usize::MAX);
        let asize = usize::try_from(read_be_u32(data, entry_off.saturating_add(12)).unwrap_or(0))
            .unwrap_or(usize::MAX);
        let Some(end) = aoff.checked_add(asize) else {
            return Err(macho_invalid(path, "FAT Mach-O slice offset overflow"));
        };
        let Some(slice_bytes) = data.get(aoff..end) else {
            return Err(macho_invalid(path, "truncated FAT Mach-O slice"));
        };
        if read_le_u32(slice_bytes, 0) == Some(MH_MAGIC_64) {
            slices.push(parse_thin_macho_64(slice_bytes, path)?);
        }
    }
    if slices.is_empty() {
        return Err(macho_invalid(
            path,
            "FAT Mach-O contains no 64-bit Mach-O slices",
        ));
    }
    Ok(slices)
}

#[derive(Default)]
struct ThinMachoCommands {
    uuid: Option<String>,
    text_vm: Option<u64>,
    text_vmsize: Option<u64>,
    symtab: Option<(u32, u32, u32, u32)>,
    section_flags: Vec<u32>,
    dwarf: DwarfSections,
}

struct MachoSymtabSpec<'a> {
    symoff: u32,
    nsyms: u32,
    stroff: u32,
    strsize: u32,
    text_vm: Option<u64>,
    text_vmsize: u64,
    section_flags: &'a [u32],
}

fn parse_thin_macho_64(data: &[u8], path: &Path) -> Result<MachOSliceSymbols, CoreError> {
    if data.len() < 32 {
        return Err(macho_invalid(path, "truncated 64-bit Mach-O header"));
    }
    let magic = read_le_u32(data, 0).unwrap_or(0);
    if magic != MH_MAGIC_64 {
        return Err(macho_invalid(path, "expected MH_MAGIC_64 Mach-O header"));
    }
    let ncmds = read_le_u32(data, 16).unwrap_or(0);
    let sizeofcmds = read_le_u32(data, 20).unwrap_or(0);
    if ncmds > MACHO_LOAD_COMMANDS_MAX {
        return Err(macho_invalid(path, "Mach-O load command count exceeds cap"));
    }
    let cmds_end = usize::try_from(sizeofcmds)
        .ok()
        .and_then(|s| s.checked_add(32))
        .ok_or_else(|| macho_invalid(path, "Mach-O sizeofcmds overflow"))?;
    if cmds_end > data.len() {
        return Err(macho_invalid(path, "truncated Mach-O load commands"));
    }

    let parsed = parse_macho_load_commands(data, path, ncmds, cmds_end)?;
    let uuid = parsed
        .uuid
        .ok_or_else(|| macho_invalid(path, "Mach-O binary missing LC_UUID"))?;
    let text_vmsize = parsed.text_vmsize.unwrap_or(0);
    let symbols = match parsed.symtab {
        Some((symoff, nsyms, stroff, strsize)) => extract_macho_symbols(
            data,
            path,
            &MachoSymtabSpec {
                symoff,
                nsyms,
                stroff,
                strsize,
                text_vm: parsed.text_vm,
                text_vmsize,
                section_flags: &parsed.section_flags,
            },
        )?,
        None => Vec::new(),
    };
    Ok(MachOSliceSymbols {
        uuid,
        text_vmsize,
        text_vm: parsed.text_vm.unwrap_or(0),
        symbols,
        dwarf: parsed.dwarf,
    })
}

fn parse_macho_load_commands(
    data: &[u8],
    path: &Path,
    ncmds: u32,
    cmds_end: usize,
) -> Result<ThinMachoCommands, CoreError> {
    let mut state = ThinMachoCommands::default();
    let mut off = 32usize;
    for _ in 0..ncmds {
        if off.saturating_add(8) > cmds_end {
            return Err(macho_invalid(path, "truncated Mach-O load command header"));
        }
        let cmd = read_le_u32(data, off).unwrap_or(0);
        let cmdsize =
            usize::try_from(read_le_u32(data, off.saturating_add(4)).unwrap_or(0)).unwrap_or(0);
        let Some(next_off) = off.checked_add(cmdsize) else {
            return Err(macho_invalid(path, "Mach-O load command size overflow"));
        };
        if cmdsize < 8 || next_off > cmds_end {
            return Err(macho_invalid(path, "truncated Mach-O load command body"));
        }
        handle_load_command(data, path, cmd, off, cmdsize, &mut state)?;
        off = next_off;
    }
    Ok(state)
}

fn handle_load_command(
    data: &[u8],
    path: &Path,
    cmd: u32,
    off: usize,
    cmdsize: usize,
    state: &mut ThinMachoCommands,
) -> Result<(), CoreError> {
    match cmd {
        LC_UUID => {
            if cmdsize < 24 {
                return Err(macho_invalid(path, "truncated LC_UUID command"));
            }
            let raw = data
                .get(off.saturating_add(8)..off.saturating_add(24))
                .ok_or_else(|| macho_invalid(path, "truncated LC_UUID payload"))?;
            state.uuid = Some(encode_hex_lower(raw));
        }
        LC_SYMTAB => {
            if cmdsize < 24 {
                return Err(macho_invalid(path, "truncated LC_SYMTAB command"));
            }
            state.symtab = Some((
                read_le_u32(data, off.saturating_add(8)).unwrap_or(0),
                read_le_u32(data, off.saturating_add(12)).unwrap_or(0),
                read_le_u32(data, off.saturating_add(16)).unwrap_or(0),
                read_le_u32(data, off.saturating_add(20)).unwrap_or(0),
            ));
        }
        LC_SEGMENT_64 => parse_segment_64(data, path, off, cmdsize, state)?,
        _ => {}
    }
    Ok(())
}

fn parse_segment_64(
    data: &[u8],
    path: &Path,
    off: usize,
    cmdsize: usize,
    state: &mut ThinMachoCommands,
) -> Result<(), CoreError> {
    if cmdsize < 72 {
        return Err(macho_invalid(path, "truncated LC_SEGMENT_64 command"));
    }
    let segname = data
        .get(off.saturating_add(8)..off.saturating_add(24))
        .unwrap_or(&[]);
    if segname.split(|b| *b == 0).next() == Some(b"__TEXT") {
        state.text_vm = read_le_u64(data, off.saturating_add(24));
        state.text_vmsize = read_le_u64(data, off.saturating_add(32));
    }
    let nsects = usize::try_from(read_le_u32(data, off.saturating_add(64)).unwrap_or(0))
        .unwrap_or(usize::MAX);
    let needed = nsects
        .checked_mul(80)
        .and_then(|n| n.checked_add(72))
        .ok_or_else(|| macho_invalid(path, "LC_SEGMENT_64 section table overflow"))?;
    if needed > cmdsize || state.section_flags.len().saturating_add(nsects) > MACHO_SECTIONS_MAX {
        return Err(macho_invalid(
            path,
            "truncated or oversized LC_SEGMENT_64 sections",
        ));
    }
    for s in 0..nsects {
        let sec_off = off.saturating_add(72).saturating_add(s.saturating_mul(80));
        let flags = read_le_u32(data, sec_off.saturating_add(64))
            .ok_or_else(|| macho_invalid(path, "truncated section_64 header"))?;
        state.section_flags.push(flags);
        read_dwarf_section(data, path, sec_off, &mut state.dwarf)?;
    }
    Ok(())
}

fn read_dwarf_section(
    data: &[u8],
    path: &Path,
    header: usize,
    dwarf: &mut DwarfSections,
) -> Result<(), CoreError> {
    let name_at = |start: usize| {
        let raw = data
            .get(header.saturating_add(start)..header.saturating_add(start).saturating_add(16))
            .unwrap_or(&[]);
        let len = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
        raw.get(..len).unwrap_or(&[])
    };
    if name_at(16) != b"__DWARF" {
        return Ok(());
    }
    let size = read_le_u64(data, header.saturating_add(40)).and_then(|n| usize::try_from(n).ok());
    let start = read_le_u32(data, header.saturating_add(48)).and_then(|n| usize::try_from(n).ok());
    let bytes = start
        .zip(size)
        .and_then(|(start, size)| data.get(start..start.checked_add(size)?))
        .ok_or_else(|| macho_invalid(path, "truncated DWARF section"))?;
    dwarf.insert(
        String::from_utf8_lossy(name_at(0)).into_owned(),
        bytes.to_vec(),
    );
    Ok(())
}

fn extract_macho_symbols(
    data: &[u8],
    path: &Path,
    spec: &MachoSymtabSpec<'_>,
) -> Result<Vec<MachOSymbol>, CoreError> {
    let sym_count = usize::try_from(spec.nsyms).unwrap_or(usize::MAX);
    if sym_count > MACHO_SYMBOLS_MAX {
        return Err(macho_invalid(path, "Mach-O LC_SYMTAB exceeds symbol cap"));
    }
    let sym_start = usize::try_from(spec.symoff).unwrap_or(usize::MAX);
    let sym_end = sym_count
        .checked_mul(16)
        .and_then(|n| n.checked_add(sym_start))
        .ok_or_else(|| macho_invalid(path, "Mach-O symbol table overflow"))?;
    let str_start = usize::try_from(spec.stroff).unwrap_or(usize::MAX);
    let str_end = usize::try_from(spec.strsize)
        .ok()
        .and_then(|n| n.checked_add(str_start))
        .ok_or_else(|| macho_invalid(path, "Mach-O string table overflow"))?;
    if sym_end > data.len() || str_end > data.len() {
        return Err(macho_invalid(
            path,
            "truncated Mach-O LC_SYMTAB or string table",
        ));
    }
    let Some(text_vm) = spec.text_vm else {
        return Ok(Vec::new());
    };
    if spec.text_vmsize == 0 {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for idx in 0..sym_count {
        let off = sym_start.saturating_add(idx.saturating_mul(16));
        if let Some(sym) = decode_macho_nlist_entry(
            data,
            off,
            str_start,
            str_end,
            text_vm,
            spec.text_vmsize,
            spec.section_flags,
        ) {
            out.push(sym);
        }
    }
    out.sort_by(|left, right| {
        left.offset
            .cmp(&right.offset)
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(out)
}

fn decode_macho_nlist_entry(
    data: &[u8],
    off: usize,
    str_start: usize,
    str_end: usize,
    text_vm: u64,
    text_vmsize: u64,
    section_flags: &[u32],
) -> Option<MachOSymbol> {
    let n_strx = usize::try_from(read_le_u32(data, off).unwrap_or(0)).unwrap_or(usize::MAX);
    let n_type = data.get(off.saturating_add(4)).copied().unwrap_or(0);
    let n_sect = usize::from(data.get(off.saturating_add(5)).copied().unwrap_or(0));
    let n_value = read_le_u64(data, off.saturating_add(8)).unwrap_or(0);
    if (n_type & N_STAB) != 0 || (n_type & N_TYPE_MASK) != N_SECT {
        return None;
    }
    let flags = n_sect.checked_sub(1).and_then(|i| section_flags.get(i))?;
    if (*flags & EXE_SECTION_FLAGS) == 0 {
        return None;
    }
    let sym_rel_off = n_value.checked_sub(text_vm)?;
    if sym_rel_off >= text_vmsize {
        return None;
    }
    let name_start = str_start.checked_add(n_strx)?;
    let str_slice = data.get(name_start..str_end)?;
    let name_len = str_slice
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(str_slice.len());
    let raw_name = String::from_utf8_lossy(str_slice.get(..name_len).unwrap_or(&[]));
    let clean = raw_name.strip_prefix('_').unwrap_or(&raw_name).to_owned();
    (!clean.is_empty()).then_some(MachOSymbol {
        offset: sym_rel_off,
        name: clean,
    })
}

/// Symbolicates a modern JSON `.ips` crash report against optional local Mach-O `--binary` files.
///
/// Rejects legacy plain-text `.crash` reports whose first line is not a JSON object.
/// Defaults to faulting-thread + `lastExceptionBacktrace` symbolication using Mach-O `LC_SYMTAB`
/// symbols and the source lines of matching `.dSYM` bundles.
///
/// # Errors
///
/// Returns [`CoreError::Io`], [`CoreError::FileTooLarge`], [`CoreError::Json`],
/// [`CoreError::ConfigInvalid`], or [`CoreError::ArtifactInvalid`].
pub fn symbolicate_ips_report(
    report_path: &Path,
    binary_paths: &[PathBuf],
    demangler_bin: Option<&Path>,
    path_env: Option<&std::ffi::OsStr>,
) -> Result<IpsSymbolicationReport, CoreError> {
    symbolicate_ips_report_with_options(
        report_path,
        binary_paths,
        &SymbolicateOptions {
            demangler_bin,
            path_env,
            paths: None,
            all_threads: false,
        },
    )
}

/// Symbolicates a modern JSON `.ips` crash report with full [`SymbolicateOptions`] control
/// (managed `swift-demangle` discovery under `XTOOLBOX_HOME` and optional `--all-threads`).
///
/// Frames resolve against Mach-O `LC_SYMTAB` executable symbols bounded by `__TEXT` `vmsize`. A
/// `.dSYM` bundle in `binary_paths`, or next to one of them, adds source files and lines.
///
/// # Errors
///
/// Returns [`CoreError::Io`], [`CoreError::FileTooLarge`], [`CoreError::Json`],
/// [`CoreError::ConfigInvalid`], or [`CoreError::ArtifactInvalid`].
pub fn symbolicate_ips_report_with_options(
    report_path: &Path,
    binary_paths: &[PathBuf],
    options: &SymbolicateOptions<'_>,
) -> Result<IpsSymbolicationReport, CoreError> {
    let raw = read_bounded(report_path, IPS_REPORT_BYTES_MAX)?;
    let text = String::from_utf8(raw).map_err(|_| CoreError::ConfigInvalid {
        message: format!("'{}' is not valid UTF-8 .ips text", report_path.display()),
    })?;
    let (hdr, body) = parse_ips_header_and_body(report_path, &text)?;

    let (slices, loaded_binary_uuids, mut warnings) = load_macho_lookup_map(binary_paths)?;
    let bins = local_images(&slices, &mut warnings);
    let demangler =
        resolve_swift_demangle_bin(options.demangler_bin, options.paths, options.path_env);

    let images: Vec<&serde_json::Map<String, serde_json::Value>> = body
        .get("usedImages")
        .and_then(serde_json::Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_object)
                .collect()
        });
    let raw_threads = body
        .get("threads")
        .and_then(serde_json::Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let faulting_thread_index = find_faulting_thread_index(&body, raw_threads, &mut warnings);

    let (mut faulting_thread_frames, mut all_threads) = resolve_thread_frames_raw(
        options.all_threads,
        faulting_thread_index,
        raw_threads,
        &images,
        &bins,
        &mut warnings,
    );
    let mut last_exception_backtrace = resolve_backtrace_array_raw(
        body.get("lastExceptionBacktrace")
            .and_then(serde_json::Value::as_array)
            .map_or(&[][..], Vec::as_slice),
        &images,
        &bins,
    );

    demangle_resolved_frames(
        demangler.as_deref(),
        &mut faulting_thread_frames,
        &mut all_threads,
        &mut last_exception_backtrace,
    );

    let thread_scope = if options.all_threads {
        String::from("all_threads")
    } else {
        String::from("faulting_only")
    };
    Ok(IpsSymbolicationReport {
        app_name: json_str_or(&hdr, "app_name", "?"),
        app_version: json_str_or(&hdr, "app_version", "?"),
        bundle_id: json_str_or(&hdr, "bundleID", "?"),
        os_version: json_str_or(&hdr, "os_version", "?"),
        incident_id: json_opt_str(&hdr, "incident_id"),
        exception: parse_ips_exception(&body),
        termination: parse_ips_termination(&body),
        thread_count: raw_threads.len(),
        thread_scope,
        faulting_thread_index,
        faulting_thread_frames,
        threads: all_threads,
        last_exception_backtrace,
        loaded_binary_uuids,
        warnings,
    })
}

fn resolve_swift_demangle_bin(
    explicit: Option<&Path>,
    paths: Option<&ToolboxPaths>,
    path_env: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    if let Some(bin) = explicit {
        return Some(bin.to_path_buf());
    }
    if let Some(tb_paths) = paths {
        if let Some(usr_dir) = discover_managed_swift_toolchain_usr(tb_paths, "swift-demangle") {
            let candidate = usr_dir.join("bin").join("swift-demangle");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        for fallback in [
            tb_paths.swiftly_bin_dir().join("swift-demangle"),
            tb_paths.bin_dir().join("swift-demangle"),
        ] {
            if fallback.is_file() {
                return Some(fallback);
            }
        }
    }
    find_executable_in_os_path("swift-demangle", path_env)
}

fn parse_ips_header_and_body(
    report_path: &Path,
    text: &str,
) -> Result<(serde_json::Value, serde_json::Value), CoreError> {
    let Some((first_line, rest)) = text.split_once('\n') else {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "'{}': expected line 1 JSON header followed by JSON body (legacy plain-text crash reports are rejected)",
                report_path.display()
            ),
        });
    };
    let hdr: serde_json::Value =
        serde_json::from_str(first_line.trim()).map_err(|_| CoreError::ConfigInvalid {
            message: format!(
                "'{}': line 1 is not JSON; legacy plain-text crash reports are rejected",
                report_path.display()
            ),
        })?;
    if !hdr.is_object() {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "'{}': line 1 JSON header must be an object",
                report_path.display()
            ),
        });
    }
    let body: serde_json::Value =
        serde_json::from_str(rest.trim()).map_err(|err| CoreError::Json {
            context: "parse .ips JSON body",
            message: err.to_string(),
        })?;
    if !body.is_object() {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "'{}': .ips body must be a JSON object",
                report_path.display()
            ),
        });
    }
    Ok((hdr, body))
}

type MachoLookupResult = (
    BTreeMap<String, MachOSliceSymbols>,
    Vec<String>,
    Vec<String>,
);

fn load_macho_lookup_map(binary_paths: &[PathBuf]) -> Result<MachoLookupResult, CoreError> {
    let mut bins = BTreeMap::new();
    let mut uuids = Vec::new();
    let mut warnings = Vec::new();
    for path in binary_paths {
        for slice in parse_macho_file(path)? {
            let uuid = slice.uuid.clone();
            if !bins.contains_key(&uuid) {
                uuids.push(uuid);
                bins.insert(slice.uuid.clone(), slice);
            } else if !add_missing_parts(&mut bins, slice) {
                warnings.push(format!(
                    "{}: LC_UUID {uuid} already covered by an earlier --binary; keeping first",
                    path.display()
                ));
            }
        }
    }
    for path in binary_paths {
        let Some(dsym) = neighboring_dsym(path).filter(|dsym| !binary_paths.contains(dsym)) else {
            continue;
        };
        match parse_macho_file(&dsym) {
            Ok(slices) if slices.iter().any(|slice| bins.contains_key(&slice.uuid)) => {
                for slice in slices {
                    add_missing_parts(&mut bins, slice);
                }
            }
            Ok(_) => warnings.push(format!(
                "{} belongs to another build of {}, so source lines are missing",
                dsym.display(),
                path.display()
            )),
            Err(err) => warnings.push(format!("cannot use {}: {err}", dsym.display())),
        }
    }
    Ok((bins, uuids, warnings))
}

/// Complete a loaded image with the symbols or debug information of its other file.
fn add_missing_parts(
    bins: &mut BTreeMap<String, MachOSliceSymbols>,
    slice: MachOSliceSymbols,
) -> bool {
    let Some(known) = bins.get_mut(&slice.uuid) else {
        return false;
    };
    let takes_lines = !known.dwarf.has_lines() && slice.dwarf.has_lines();
    if takes_lines {
        known.dwarf = slice.dwarf;
    }
    let takes_symbols = known.symbols.is_empty() && !slice.symbols.is_empty();
    if takes_symbols {
        known.symbols = slice.symbols;
    }
    takes_lines || takes_symbols
}

struct LocalImage<'a> {
    slice: &'a MachOSliceSymbols,
    lines: Option<SourceLines<'a>>,
}

type LocalImages<'a> = BTreeMap<&'a str, LocalImage<'a>>;

fn local_images<'a>(
    slices: &'a BTreeMap<String, MachOSliceSymbols>,
    warnings: &mut Vec<String>,
) -> LocalImages<'a> {
    let mut images = BTreeMap::new();
    for (uuid, slice) in slices {
        let lines = if slice.dwarf.has_lines() {
            SourceLines::new(&slice.dwarf)
                .inspect_err(|err| {
                    warnings.push(format!(
                        "cannot read the debug information of {uuid}: {err}"
                    ));
                })
                .ok()
        } else {
            None
        };
        images.insert(uuid.as_str(), LocalImage { slice, lines });
    }
    images
}

impl LocalImage<'_> {
    /// Unreadable debug information only costs the source lines, never the symbol.
    fn source_frames(&self, offset: u64) -> Vec<SourceFrame> {
        self.lines
            .as_ref()
            .zip(self.slice.text_vm.checked_add(offset))
            .and_then(|(lines, address)| lines.find(address).ok())
            .unwrap_or_default()
    }
}

fn find_faulting_thread_index(
    body: &serde_json::Value,
    threads: &[serde_json::Value],
    warnings: &mut Vec<String>,
) -> Option<usize> {
    if let Some(raw_idx) = body
        .get("faultingThread")
        .and_then(serde_json::Value::as_u64)
    {
        if let Ok(idx) = usize::try_from(raw_idx)
            && idx < threads.len()
        {
            return Some(idx);
        }
        warnings.push(format!(
            "faultingThread index {raw_idx} is out of bounds for {} thread(s)",
            threads.len()
        ));
    }
    threads.iter().position(|t| {
        t.get("triggered")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    })
}

fn resolve_thread_frames_raw(
    all_threads: bool,
    faulting_idx: Option<usize>,
    raw_threads: &[serde_json::Value],
    images: &[&serde_json::Map<String, serde_json::Value>],
    bins: &LocalImages<'_>,
    warnings: &mut Vec<String>,
) -> (Vec<SymbolicatedFrame>, Vec<SymbolicatedThread>) {
    if !all_threads {
        if !raw_threads.is_empty() && faulting_idx.is_none() {
            warnings.push(format!(
                "no faulting or triggered thread identified among {} thread(s); re-run with --all-threads to symbolicate every thread",
                raw_threads.len()
            ));
        }
        let faulting_frames = faulting_idx.map_or_else(Vec::new, |idx| {
            let frames = raw_threads
                .get(idx)
                .and_then(|t| t.get("frames"))
                .and_then(serde_json::Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            resolve_backtrace_array_raw(frames, images, bins)
        });
        return (faulting_frames, Vec::new());
    }
    if raw_threads.len() > IPS_THREADS_MAX {
        warnings.push(format!(
            "report contains {} threads; truncated --all-threads output to first {IPS_THREADS_MAX}",
            raw_threads.len()
        ));
    }
    let mut resolved_threads = Vec::new();
    let mut faulting_frames = Vec::new();
    for (thread_index, thread) in raw_threads.iter().take(IPS_THREADS_MAX).enumerate() {
        let frames_slice = thread
            .get("frames")
            .and_then(serde_json::Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        let frames = resolve_backtrace_array_raw(frames_slice, images, bins);
        let triggered = faulting_idx == Some(thread_index)
            || thread
                .get("triggered")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
        let name = thread
            .get("name")
            .or_else(|| thread.get("queue"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if faulting_idx == Some(thread_index) {
            faulting_frames.clone_from(&frames);
        }
        resolved_threads.push(SymbolicatedThread {
            thread_index,
            name,
            triggered,
            frames,
        });
    }
    (faulting_frames, resolved_threads)
}

fn resolve_backtrace_array_raw(
    frames: &[serde_json::Value],
    images: &[&serde_json::Map<String, serde_json::Value>],
    bins: &LocalImages<'_>,
) -> Vec<SymbolicatedFrame> {
    frames
        .iter()
        .enumerate()
        .map(|(frame_index, frame)| resolve_single_frame_raw(frame_index, frame, images, bins))
        .collect()
}

fn resolve_single_frame_raw(
    frame_index: usize,
    frame: &serde_json::Value,
    images: &[&serde_json::Map<String, serde_json::Value>],
    bins: &LocalImages<'_>,
) -> SymbolicatedFrame {
    let Some(obj) = frame.as_object() else {
        return unreadable_frame(frame_index, "?", None);
    };
    let img = obj
        .get("imageIndex")
        .and_then(serde_json::Value::as_u64)
        .and_then(|i| usize::try_from(i).ok())
        .and_then(|i| images.get(i).copied());
    let image_name = img
        .and_then(|m| m.get("name").and_then(serde_json::Value::as_str))
        .unwrap_or("?")
        .to_owned();
    let image_uuid = img
        .and_then(|m| m.get("uuid").and_then(serde_json::Value::as_str))
        .map(str::to_owned);
    let image_offset = obj.get("imageOffset").and_then(serde_json::Value::as_u64);

    let image = image_uuid
        .as_deref()
        .and_then(|uuid| bins.get(normalize_uuid_hex(uuid).as_str()));
    // Every frame but the first holds the address after a call. That can already belong to the
    // next line or, after a call that never returns, to the next function.
    let code_offset = image_offset.map(|off| off.saturating_sub(u64::from(frame_index > 0)));

    if let Some(existing_sym) = obj.get("symbol").and_then(serde_json::Value::as_str) {
        return rendered_frame(SymbolicatedFrame {
            frame_index,
            image_name,
            image_uuid,
            image_offset,
            symbol: Some(existing_sym.to_owned()),
            symbol_offset: obj
                .get("symbolLocation")
                .and_then(serde_json::Value::as_u64),
            source_frames: image
                .zip(code_offset)
                .map_or_else(Vec::new, |(image, off)| image.source_frames(off)),
            source: FrameSymbolSource::AlreadySymbolicated,
            rendered: String::new(),
        });
    }
    let Some((off, code_offset)) = image_offset.zip(code_offset) else {
        return unreadable_frame(frame_index, &image_name, image_uuid);
    };
    let Some(image) = image else {
        return missing_binary_frame(frame_index, &image_name, image_uuid, off);
    };
    let slice = image.slice;
    if slice.text_vmsize == 0 || code_offset >= slice.text_vmsize {
        return no_local_symbol_frame(frame_index, &image_name, image_uuid, off);
    }
    let source_frames = image.source_frames(code_offset);
    let pos = slice
        .symbols
        .partition_point(|sym| sym.offset <= code_offset);
    let best = pos.checked_sub(1).and_then(|idx| slice.symbols.get(idx));
    let symbol = best
        .map(|sym| sym.name.clone())
        .or_else(|| source_frames.last()?.function.clone());
    if symbol.is_none() {
        return no_local_symbol_frame(frame_index, &image_name, image_uuid, off);
    }
    rendered_frame(SymbolicatedFrame {
        frame_index,
        image_name,
        image_uuid,
        image_offset: Some(off),
        symbol,
        symbol_offset: best.map(|sym| off.saturating_sub(sym.offset)),
        source_frames,
        source: FrameSymbolSource::ResolvedLocally,
        rendered: String::new(),
    })
}

fn rendered_frame(mut frame: SymbolicatedFrame) -> SymbolicatedFrame {
    let is_local = frame.source == FrameSymbolSource::ResolvedLocally;
    let offset = match frame.symbol_offset {
        Some(offset) if is_local => format!("+{offset:#x}"),
        Some(offset) => format!("+{offset}"),
        None if is_local => String::new(),
        None => String::from("+?"),
    };
    let positions: Vec<String> = frame
        .source_frames
        .iter()
        .rev()
        .enumerate()
        .map(|(depth, source)| {
            let file = source.file.rsplit('/').next().unwrap_or(&source.file);
            let line = source.line.map_or_else(String::new, |n| format!(":{n}"));
            // The symbol already names the containing function.
            if depth == 0 {
                return format!(" at {file}{line}");
            }
            let function = source.function.as_deref().unwrap_or("?");
            format!(" > {function} at {file}{line}")
        })
        .collect();
    let suffix = if is_local { " [resolved locally]" } else { "" };
    let symbol = frame.symbol.as_deref().unwrap_or("?");
    frame.rendered = format!(
        "{}  {symbol}{offset}{}{suffix}",
        frame.image_name,
        positions.concat()
    );
    frame
}

fn missing_binary_frame(
    frame_index: usize,
    image_name: &str,
    image_uuid: Option<String>,
    off: u64,
) -> SymbolicatedFrame {
    let uuid_label = image_uuid.as_deref().unwrap_or("?");
    let rendered = format!("{image_name}  [no local binary for {image_name} {uuid_label}]");
    SymbolicatedFrame {
        frame_index,
        image_name: image_name.to_owned(),
        image_uuid,
        image_offset: Some(off),
        symbol: None,
        symbol_offset: None,
        source_frames: Vec::new(),
        source: FrameSymbolSource::MissingBinary,
        rendered,
    }
}

fn no_local_symbol_frame(
    frame_index: usize,
    image_name: &str,
    image_uuid: Option<String>,
    off: u64,
) -> SymbolicatedFrame {
    SymbolicatedFrame {
        frame_index,
        image_name: image_name.to_owned(),
        image_uuid,
        image_offset: Some(off),
        symbol: None,
        symbol_offset: None,
        source_frames: Vec::new(),
        source: FrameSymbolSource::NoLocalSymbol,
        rendered: format!("{image_name}  {off:#x} [no local symbol]"),
    }
}

fn unreadable_frame(
    frame_index: usize,
    image_name: &str,
    image_uuid: Option<String>,
) -> SymbolicatedFrame {
    SymbolicatedFrame {
        frame_index,
        image_name: image_name.to_owned(),
        image_uuid,
        image_offset: None,
        symbol: None,
        symbol_offset: None,
        source_frames: Vec::new(),
        source: FrameSymbolSource::Unreadable,
        rendered: format!("{image_name}  [unreadable frame]"),
    }
}

fn demangle_resolved_frames(
    demangler: Option<&Path>,
    faulting_frames: &mut [SymbolicatedFrame],
    threads: &mut [SymbolicatedThread],
    last_exception: &mut [SymbolicatedFrame],
) {
    let Some(bin) = demangler else {
        return;
    };
    let mut seen = BTreeSet::new();
    let mut queue = Vec::new();
    collect_mangled_symbols(faulting_frames, &mut seen, &mut queue);
    collect_mangled_symbols(last_exception, &mut seen, &mut queue);
    for thread in threads.iter() {
        collect_mangled_symbols(&thread.frames, &mut seen, &mut queue);
    }
    if queue.is_empty() {
        return;
    }
    let cache = batch_demangle_symbols(bin, &queue);
    if cache.is_empty() {
        return;
    }
    apply_demangled_symbols(faulting_frames, &cache);
    apply_demangled_symbols(last_exception, &cache);
    for thread in threads {
        apply_demangled_symbols(&mut thread.frames, &cache);
    }
}

fn is_swift_mangled_symbol(sym: &str) -> bool {
    !sym.starts_with('-') && (sym.contains("$s") || sym.contains("$S") || sym.starts_with("_T"))
}

fn collect_mangled_symbols(
    frames: &[SymbolicatedFrame],
    seen: &mut BTreeSet<String>,
    queue: &mut Vec<String>,
) {
    for frame in frames {
        if queue.len() >= DEMANGLE_SYMBOLS_MAX {
            break;
        }
        let symbol = frame
            .symbol
            .as_ref()
            .filter(|_| frame.source == FrameSymbolSource::ResolvedLocally);
        let inlined = frame
            .source_frames
            .iter()
            .filter_map(|f| f.function.as_ref());
        for name in symbol.into_iter().chain(inlined) {
            if is_swift_mangled_symbol(name) && seen.insert(name.clone()) {
                queue.push(name.clone());
            }
        }
    }
}

fn batch_demangle_symbols(bin: &Path, symbols: &[String]) -> BTreeMap<String, String> {
    let mut cache = BTreeMap::new();
    for chunk in symbols.chunks(DEMANGLE_BATCH_SIZE) {
        let mut cmd = Command::new(bin);
        cmd.args(chunk);
        let Ok(out) = run_command_bounded(&mut cmd, DEMANGLE_TIMEOUT_SECS) else {
            continue;
        };
        if !out.success || out.timed_out {
            continue;
        }
        let lines: Vec<&str> = out.stdout.lines().collect();
        if lines.len() != chunk.len() {
            continue;
        }
        for (raw, line) in chunk.iter().zip(lines) {
            let trimmed = line.trim();
            let arrow_prefix = format!("{raw} ---> ");
            let cleaned = trimmed.strip_prefix(&arrow_prefix).unwrap_or(trimmed);
            if !cleaned.is_empty() {
                cache.insert(raw.clone(), cleaned.to_owned());
            }
        }
    }
    cache
}

fn apply_demangled_symbols(frames: &mut [SymbolicatedFrame], cache: &BTreeMap<String, String>) {
    for frame in frames {
        let is_local = frame.source == FrameSymbolSource::ResolvedLocally;
        if !is_local && frame.source_frames.is_empty() {
            continue;
        }
        let symbol = frame.symbol.as_mut().filter(|_| is_local);
        let inlined = frame
            .source_frames
            .iter_mut()
            .filter_map(|f| f.function.as_mut());
        for name in symbol.into_iter().chain(inlined) {
            if let Some(demangled) = cache.get(name) {
                name.clone_from(demangled);
            }
        }
        *frame = rendered_frame(frame.clone());
    }
}

fn parse_ips_exception(body: &serde_json::Value) -> Option<IpsExceptionInfo> {
    let exc = body.get("exception")?.as_object()?;
    Some(IpsExceptionInfo {
        exception_type: exc
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?")
            .to_owned(),
        signal: exc
            .get("signal")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        subtype: exc
            .get("subtype")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    })
}

fn parse_ips_termination(body: &serde_json::Value) -> Option<IpsTerminationInfo> {
    let term = body.get("termination")?.as_object()?;
    Some(IpsTerminationInfo {
        namespace: term
            .get("namespace")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        code: term.get("code").and_then(|v| match v {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        }),
        indicator: term
            .get("indicator")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    })
}

fn normalize_uuid_hex(raw: &str) -> String {
    raw.chars()
        .filter(char::is_ascii_hexdigit)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn json_str_or(obj: &serde_json::Value, key: &str, fallback: &str) -> String {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or(fallback)
        .to_owned()
}

fn json_opt_str(obj: &serde_json::Value, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn macho_invalid(path: &Path, msg: impl Into<String>) -> CoreError {
    CoreError::ArtifactInvalid {
        path: path.to_path_buf(),
        message: msg.into(),
    }
}

fn read_le_u32(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    <[u8; 4]>::try_from(slice).ok().map(u32::from_le_bytes)
}

fn read_be_u32(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    <[u8; 4]>::try_from(slice).ok().map(u32::from_be_bytes)
}

fn read_le_u64(buf: &[u8], off: usize) -> Option<u64> {
    let slice = buf.get(off..off.checked_add(8)?)?;
    <[u8; 8]>::try_from(slice).ok().map(u64::from_le_bytes)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            out.push(hi);
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0f)) {
            out.push(lo);
        }
    }
    out
}

// ============================================================================
// USB & iOS 27 Tailnet device onboarding / planning
// ============================================================================

/// Options for USB or iOS 27+ `Tailnet` device readiness & deployment planning.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DeviceWorkflowOptions {
    /// Target device UDID when filtering USB or `RemotePairing` records.
    pub udid: Option<String>,
    /// Target iOS version string (used to check iOS 26 vs 27+ wireless limits).
    pub ios_version: Option<String>,
    /// Optional `.app` or `.ipa` package path for install/launch planning.
    pub package_path: Option<PathBuf>,
    /// Optional `CFBundleIdentifier` for launch/console planning.
    pub bundle_id: Option<String>,
    /// Optional console stream duration in seconds (`--console`).
    pub console_secs: Option<u32>,
    /// Optional crash pull directory for post-launch symbolication (`--symbolicate`).
    pub symbolicate_dir: Option<PathBuf>,
    /// Explicit `RemotePairing` port (`49152..=49167`, default `49152`).
    pub remote_pairing_port: Option<u16>,
    /// Explicit RSD host override (`--rsd-host`) when already established.
    pub rsd_host: Option<String>,
    /// Explicit RSD port override (`--rsd-port`) when already established.
    pub rsd_port: Option<u16>,
    /// Injectable `usbmuxd` socket paths for deterministic offline tests.
    pub usbmuxd_socket_paths: Option<Vec<PathBuf>>,
    /// Injectable `PATH` for discovering `usbmuxd` / `xtool` / `pymobiledevice3`.
    pub path_env: Option<OsString>,
    /// Optional distro family override for `usbmuxd` remediation hints.
    pub distro_family: Option<DistroFamily>,
}

/// One planned step in a USB or `Tailnet` device deployment/debug workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePlanStep {
    /// Step identifier (`pair`, `tunnel`, `install`, `launch`, `console`, `symbolicate`).
    pub step: String,
    /// Human-readable description of what this step does.
    pub description: String,
    /// Command invocation arguments (`argv`).
    pub argv: Vec<String>,
}

fn default_device_workflow_mode() -> String {
    String::from("plan_only")
}

/// Structured readiness & plan-only workflow report returned by `xtoolbox device <usb|tailnet>`.
///
/// Always operates in `"plan_only"` mode: checks local host readiness and emits recommended
/// commands without executing device operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceWorkflowReport {
    /// Execution scope (`"plan_only"`: probes readiness and emits planned steps without executing them).
    #[serde(default = "default_device_workflow_mode")]
    pub mode: String,
    /// Transport mode (`"usb"` or `"tailnet"`).
    pub transport: String,
    /// `true` when preconditions are satisfied for the requested transport & iOS version.
    pub ready: bool,
    /// Whether `usbmuxd` socket or executable was detected on Linux.
    pub usbmuxd_ready: bool,
    /// Active `usbmuxd` UNIX socket path if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usbmuxd_socket: Option<PathBuf>,
    /// Validated `Tailnet` IP address (`100.64.0.0/10` or `fd7a:115c:a1e0::/48`) for `tailnet`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tailnet_ip: Option<String>,
    /// `RemotePairing` port (`49152` default, scan `49152..=49167`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_pairing_port: Option<u16>,
    /// Reported `ios_version` when provided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ios_version: Option<String>,
    /// Clear summary of the iOS 26 wireless limitation vs iOS 27+ `Tailnet` flow.
    pub ios26_wireless_limitation: String,
    /// Ordered workflow steps (`pair`, `tunnel`, `install`, `launch`, `console`, `symbolicate`).
    pub steps: Vec<DevicePlanStep>,
    /// Actionable notes or warnings (for example missing `usbmuxd` or iOS 26 limitation).
    pub notes: Vec<String>,
}

/// Validates that `raw` is a `Tailscale` / `Tailnet` address in `100.64.0.0/10`
/// (CGNAT IPv4) or `fd7a:115c:a1e0::/48` (`Tailscale` IPv6 ULA).
///
/// Rejects loopback (`127.0.0.1`, `::1`), RFC1918 LAN addresses, public IPs, and invalid strings.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if `raw` is not a valid `Tailnet` IP address.
pub fn validate_tailnet_ip(raw: &str) -> Result<IpAddr, CoreError> {
    let trimmed = raw.trim();
    let addr: IpAddr = trimmed.parse().map_err(|_| CoreError::ConfigInvalid {
        message: format!("invalid Tailnet IP address '{raw}'"),
    })?;
    let valid = match addr {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0b1100_0000) == 64
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xFD7A && s[1] == 0x115C && s[2] == 0xA1E0
        }
    };
    if !valid {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "refusing non-Tailnet address '{addr}' (expected CGNAT 100.64.0.0/10 or Tailscale ULA fd7a:115c:a1e0::/48)"
            ),
        });
    }
    Ok(addr)
}

/// Evaluates USB `usbmuxd` readiness and builds a USB device workflow plan.
#[must_use]
pub fn inspect_usb_readiness(options: &DeviceWorkflowOptions) -> DeviceWorkflowReport {
    let (usbmuxd_ready, usbmuxd_socket, has_bin) = probe_usbmuxd_state(options);
    let mut notes = Vec::new();
    if !usbmuxd_ready {
        let distro = options
            .distro_family
            .unwrap_or_else(crate::xsim::detect_host_distro);
        let argv = usbmuxd_install_argv_for_distro(distro);
        if argv.is_empty() {
            notes.push(String::from(
                "usbmuxd socket/binary missing; enable usbmuxd via your distribution or NixOS `services.usbmuxd.enable = true`",
            ));
        } else {
            notes.push(format!(
                "usbmuxd socket/binary missing; install with '{}'",
                argv.join(" ")
            ));
        }
    } else if usbmuxd_socket.is_none() && has_bin {
        notes.push(String::from(
            "usbmuxd binary found on PATH but socket is inactive; connect unlocked iPhone over USB or start usbmuxd",
        ));
    }
    if let Some(ver) = options.ios_version.as_deref()
        && !is_ios_27_or_newer(Some(ver))
    {
        notes.push(format!(
            "iOS {ver} uses USB directly (not affected by the iOS 26 wireless Tailnet limitation)"
        ));
    }
    let steps = build_usb_steps(options);
    DeviceWorkflowReport {
        mode: default_device_workflow_mode(),
        transport: String::from("usb"),
        ready: usbmuxd_ready && usbmuxd_socket.is_some(),
        usbmuxd_ready,
        usbmuxd_socket,
        tailnet_ip: None,
        remote_pairing_port: None,
        ios_version: options.ios_version.clone(),
        ios26_wireless_limitation: String::from(IOS_26_WIRELESS_LIMITATION),
        steps,
        notes,
    }
}

/// Validates an iOS 27+ `Tailnet` IP and builds a `RemotePairing` + RSD deployment plan.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if `tailnet_ip` is invalid/non-`Tailnet` or
/// `remote_pairing_port` is zero.
pub fn plan_tailnet_workflow(
    tailnet_ip_raw: &str,
    options: &DeviceWorkflowOptions,
) -> Result<DeviceWorkflowReport, CoreError> {
    let tailnet_ip = validate_tailnet_ip(tailnet_ip_raw)?;
    let port = options
        .remote_pairing_port
        .unwrap_or(REMOTE_PAIRING_PORT_DEFAULT);
    if port == 0 {
        return Err(CoreError::ConfigInvalid {
            message: String::from("RemotePairing port must be non-zero (default 49152)"),
        });
    }
    let (usbmuxd_ready, usbmuxd_socket, _) = probe_usbmuxd_state(options);
    let mut notes = vec![format!(
        "RemotePairing port {port} (scan {REMOTE_PAIRING_PORT_DEFAULT}..={REMOTE_PAIRING_PORT_MAX}) requires Wi-Fi on the iOS 27+ device and a one-time USB pairing record"
    )];
    if !(REMOTE_PAIRING_PORT_DEFAULT..=REMOTE_PAIRING_PORT_MAX).contains(&port) {
        notes.push(format!(
            "note: standard iOS 27 RemotePairing ports fall in {REMOTE_PAIRING_PORT_DEFAULT}..={REMOTE_PAIRING_PORT_MAX}"
        ));
    }
    let ios27_compatible = is_ios_27_or_newer(options.ios_version.as_deref());
    if !ios27_compatible {
        notes.push(format!(
            "iOS {} wireless Tailnet RemotePairing is unsupported: {IOS_26_WIRELESS_LIMITATION}",
            options.ios_version.as_deref().unwrap_or("<27")
        ));
    }
    let steps = build_tailnet_steps(tailnet_ip, port, options);
    Ok(DeviceWorkflowReport {
        mode: default_device_workflow_mode(),
        transport: String::from("tailnet"),
        ready: ios27_compatible,
        usbmuxd_ready,
        usbmuxd_socket,
        tailnet_ip: Some(tailnet_ip.to_string()),
        remote_pairing_port: Some(port),
        ios_version: options.ios_version.clone(),
        ios26_wireless_limitation: String::from(IOS_26_WIRELESS_LIMITATION),
        steps,
        notes,
    })
}

fn probe_usbmuxd_state(options: &DeviceWorkflowOptions) -> (bool, Option<PathBuf>, bool) {
    let socket_candidates: Vec<PathBuf> = options
        .usbmuxd_socket_paths
        .clone()
        .unwrap_or_else(|| DEFAULT_USBMUXD_SOCKETS.iter().map(PathBuf::from).collect());
    let active_sock = socket_candidates.into_iter().find(|p| is_socket_path(p));
    let has_bin = find_executable_in_os_path("usbmuxd", options.path_env.as_deref()).is_some();
    (active_sock.is_some() || has_bin, active_sock, has_bin)
}

#[cfg(unix)]
fn is_socket_path(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
}

#[cfg(not(unix))]
fn is_socket_path(path: &Path) -> bool {
    path.exists()
}

fn is_ios_27_or_newer(version: Option<&str>) -> bool {
    let Some(raw) = version.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let major = raw
        .split('.')
        .next()
        .and_then(|part| part.parse::<u32>().ok());
    major.is_none_or(|m| m >= 27)
}

fn build_usb_steps(options: &DeviceWorkflowOptions) -> Vec<DevicePlanStep> {
    let mut pair_argv = vec![
        String::from("pymobiledevice3"),
        String::from("lockdown"),
        String::from("info"),
    ];
    push_optional_udid(&mut pair_argv, options.udid.as_deref());
    let mut steps = vec![DevicePlanStep {
        step: String::from("pair"),
        description: String::from("Verify USB trust and pairing over usbmuxd"),
        argv: pair_argv,
    }];
    let pkg = options
        .package_path
        .as_ref()
        .map_or_else(|| String::from("<App.app>"), |p| p.display().to_string());
    let mut install_argv = vec![String::from("xtool"), String::from("install")];
    push_optional_udid(&mut install_argv, options.udid.as_deref());
    install_argv.push(pkg);
    steps.push(DevicePlanStep {
        step: String::from("install"),
        description: String::from("Install signed app bundle over USB"),
        argv: install_argv,
    });
    append_usb_launch_console_symbolicate(&mut steps, options);
    steps
}

fn append_usb_launch_console_symbolicate(
    steps: &mut Vec<DevicePlanStep>,
    options: &DeviceWorkflowOptions,
) {
    let bid = options
        .bundle_id
        .as_deref()
        .unwrap_or("<bundle_id>")
        .to_owned();
    if let Some(secs) = options.console_secs {
        let mut argv = vec![
            String::from("pymobiledevice3"),
            String::from("developer"),
            String::from("dvt"),
            String::from("launch"),
            bid.clone(),
            String::from("--stream"),
        ];
        push_optional_udid(&mut argv, options.udid.as_deref());
        steps.push(DevicePlanStep {
            step: String::from("console"),
            description: format!("Launch {bid} over USB and stream stdout/stderr for {secs}s"),
            argv,
        });
    } else if options.bundle_id.is_some() {
        let mut argv = vec![
            String::from("pymobiledevice3"),
            String::from("developer"),
            String::from("dvt"),
            String::from("launch"),
            bid.clone(),
        ];
        push_optional_udid(&mut argv, options.udid.as_deref());
        steps.push(DevicePlanStep {
            step: String::from("launch"),
            description: format!("Launch {bid} over USB"),
            argv,
        });
    }
    if let Some(sym_dir) = &options.symbolicate_dir {
        let mut argv = vec![
            String::from("pymobiledevice3"),
            String::from("crash"),
            String::from("pull"),
            sym_dir.display().to_string(),
        ];
        push_optional_udid(&mut argv, options.udid.as_deref());
        steps.push(DevicePlanStep {
            step: String::from("symbolicate"),
            description: String::from("Pull .ips crash reports over USB and symbolicate locally"),
            argv,
        });
    }
}

fn push_optional_udid(argv: &mut Vec<String>, udid: Option<&str>) {
    if let Some(id) = udid {
        argv.push(String::from("--udid"));
        argv.push(id.to_owned());
    }
}

fn build_tailnet_steps(
    tailnet_ip: IpAddr,
    port: u16,
    options: &DeviceWorkflowOptions,
) -> Vec<DevicePlanStep> {
    let rsd_host = options.rsd_host.as_deref().unwrap_or("<RSD_HOST>");
    let rsd_port = options
        .rsd_port
        .map_or_else(|| String::from("<RSD_PORT>"), |p| p.to_string());
    let pkg = options
        .package_path
        .as_ref()
        .map_or_else(|| String::from("<App.ipa>"), |p| p.display().to_string());
    let bid = options
        .bundle_id
        .as_deref()
        .unwrap_or("<bundle_id>")
        .to_owned();

    let mut pair_argv = vec![
        String::from("pymobiledevice3"),
        String::from("lockdown"),
        String::from("remotepairing"),
        String::from("--pair"),
    ];
    push_optional_udid(&mut pair_argv, options.udid.as_deref());

    let mut tunnel_argv = vec![
        String::from("sudo"),
        String::from("pymobiledevice3"),
        String::from("remote"),
        String::from("start-tunnel"),
    ];
    push_optional_udid(&mut tunnel_argv, options.udid.as_deref());

    let mut steps = vec![
        DevicePlanStep {
            step: String::from("pair"),
            description: String::from(
                "One-time USB RemotePairing setup writing mode-0600 remote_<udid>.plist",
            ),
            argv: pair_argv,
        },
        DevicePlanStep {
            step: String::from("tunnel"),
            description: format!(
                "Start RemotePairing CoreDevice tunnel for {tailnet_ip}:{port} (ports {REMOTE_PAIRING_PORT_DEFAULT}..={REMOTE_PAIRING_PORT_MAX}) and capture printed RSD host/port"
            ),
            argv: tunnel_argv,
        },
        DevicePlanStep {
            step: String::from("install"),
            description: String::from("Install signed .app/.ipa over RSD tunnel"),
            argv: vec![
                String::from("pymobiledevice3"),
                String::from("apps"),
                String::from("install"),
                pkg,
                String::from("--rsd"),
                rsd_host.to_owned(),
                rsd_port.clone(),
            ],
        },
    ];
    append_rsd_launch_console_symbolicate(&mut steps, &bid, rsd_host, &rsd_port, options);
    steps
}

fn append_rsd_launch_console_symbolicate(
    steps: &mut Vec<DevicePlanStep>,
    bid: &str,
    rsd_host: &str,
    rsd_port: &str,
    options: &DeviceWorkflowOptions,
) {
    if let Some(secs) = options.console_secs {
        steps.push(DevicePlanStep {
            step: String::from("console"),
            description: format!("Launch {bid} and stream stdout/stderr for {secs}s"),
            argv: vec![
                String::from("pymobiledevice3"),
                String::from("developer"),
                String::from("dvt"),
                String::from("launch"),
                bid.to_owned(),
                String::from("--stream"),
                String::from("--rsd"),
                rsd_host.to_owned(),
                rsd_port.to_owned(),
            ],
        });
    } else {
        steps.push(DevicePlanStep {
            step: String::from("launch"),
            description: format!("Launch {bid} via CoreDevice over RSD"),
            argv: vec![
                String::from("pymobiledevice3"),
                String::from("developer"),
                String::from("core-device"),
                String::from("launch-application"),
                bid.to_owned(),
                String::from("--rsd"),
                rsd_host.to_owned(),
                rsd_port.to_owned(),
            ],
        });
    }
    if let Some(sym_dir) = &options.symbolicate_dir {
        steps.push(DevicePlanStep {
            step: String::from("symbolicate"),
            description: String::from("Pull .ips crash reports over RSD and symbolicate locally"),
            argv: vec![
                String::from("pymobiledevice3"),
                String::from("crash"),
                String::from("pull"),
                sym_dir.display().to_string(),
                String::from("--rsd"),
                rsd_host.to_owned(),
                rsd_port.to_owned(),
            ],
        });
    }
}

// ============================================================================
// Multi-distro onboarding classification & guidance
// ============================================================================

/// Detailed Linux distribution onboarding guidance returned by `xtoolbox distro`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroOnboardingReport {
    /// Classified distribution family from `xsim`.
    pub family: DistroFamily,
    /// Raw `ID` field from `os-release` (lowercased, or `"unknown"`).
    pub distro_id: String,
    /// Human-readable `PRETTY_NAME` or `NAME` from `os-release`.
    pub distro_name: String,
    /// `true` when `Omarchy` (Arch-based) is detected.
    pub is_omarchy: bool,
    /// `true` when `NixOS` is detected.
    pub is_nixos: bool,
    /// Package manager identifier (`pacman`, `apt-get`, `dnf`, `zypper`, `nix`, `manual`).
    pub package_manager: String,
    /// Recommended host packages for iOS/simulator/USB workflows.
    pub packages: Vec<String>,
    /// Distro-specific `usbmuxd` setup guidance.
    pub usbmuxd_guidance: String,
    /// Distro-specific Swift, linker (`lld`), FUSE, and library compatibility notes.
    pub swift_and_linker_notes: Vec<String>,
    /// Declarative `NixOS` flake / `usbmuxd` module snippet when `is_nixos` is `true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nix_module_snippet: Option<String>,
    /// Unified OCI container engine install plan (`sudo` / `pkexec`).
    pub engine_install_plan: EngineInstallPlan,
    /// `sudo` command to install `usbmuxd` alone (empty on `NixOS` / unknown).
    pub usbmuxd_install_argv: Vec<String>,
}

/// Inspects an `os-release` file (default `/etc/os-release`) and builds [`DistroOnboardingReport`].
///
/// # Errors
///
/// Returns [`CoreError::Io`] or [`CoreError::FileTooLarge`] when an explicit
/// `os_release_path` cannot be read.
pub fn inspect_distro_file(
    os_release_path: Option<&Path>,
) -> Result<DistroOnboardingReport, CoreError> {
    let content = if let Some(path) = os_release_path {
        let bytes = read_bounded(path, OS_RELEASE_BYTES_MAX)?;
        String::from_utf8_lossy(&bytes).into_owned()
    } else if let Ok(bytes) = read_bounded(Path::new("/etc/os-release"), OS_RELEASE_BYTES_MAX) {
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        String::new()
    };
    Ok(inspect_distro_from_os_release(&content))
}

/// Parses `os-release` text and produces distro-specific onboarding guidance.
#[must_use]
pub fn inspect_distro_from_os_release(content: &str) -> DistroOnboardingReport {
    let family = parse_os_release(content);
    let id = extract_os_release_field(content, "ID=").to_ascii_lowercase();
    let name = extract_os_release_field(content, "PRETTY_NAME=");
    let fallback_name = extract_os_release_field(content, "NAME=");
    let distro_name = if !name.is_empty() {
        name
    } else if !fallback_name.is_empty() {
        fallback_name
    } else {
        String::from(family.as_str())
    };
    let is_omarchy = id == "omarchy" || distro_name.to_ascii_lowercase().contains("omarchy");
    let is_nixos = family == DistroFamily::NixOs || id == "nixos";
    let engine_install_plan = install_plan_for_distro(family);
    let usbmuxd_install_argv = usbmuxd_install_argv_for_distro(family);
    let (packages, usbmuxd_guidance, swift_and_linker_notes, nix_module_snippet) =
        build_distro_guidance(family, is_omarchy);

    DistroOnboardingReport {
        family,
        distro_id: if id.is_empty() {
            String::from("unknown")
        } else {
            id
        },
        distro_name,
        is_omarchy,
        is_nixos,
        package_manager: engine_install_plan.package_manager.clone(),
        packages,
        usbmuxd_guidance,
        swift_and_linker_notes,
        nix_module_snippet,
        engine_install_plan,
        usbmuxd_install_argv,
    }
}

fn extract_os_release_field(content: &str, prefix: &str) -> String {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(raw) = trimmed.strip_prefix(prefix) {
            let unquoted = raw
                .trim()
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| {
                    raw.trim()
                        .strip_prefix('\'')
                        .and_then(|s| s.strip_suffix('\''))
                })
                .unwrap_or_else(|| raw.trim());
            return unquoted.to_owned();
        }
    }
    String::new()
}

struct DistroGuidanceSpec {
    packages: &'static [&'static str],
    usbmuxd: &'static str,
    notes: &'static [&'static str],
    nix_snippet: Option<&'static str>,
}

const FEDORA_NOTES: &[&str] = &[
    "Fedora 44/45: SwiftBuild requires `/usr/sbin/ld` to report LLD or hyphenated GNU ld (`sudo alternatives --install /usr/bin/ld ld /usr/bin/ld.lld 100`).",
    "Fedora 45: install `libxml2_2.13` compat if UBI 9 Swift/LLDB expects `libxml2.so.2`.",
];
const DEBIAN_NOTES: &[&str] = &[
    "Ubuntu 26.04: Swift also asks for `binutils-gold`. `xtoolbox install swift` prints the exact command when packages are missing.",
    "Ubuntu 24.04+: `xtoolbox install swift` avoids manual `--strip-components` usr/ tarball mistakes.",
    "Ubuntu 24.04 libimobiledevice 1.3.0 lacks `idevice_events_subscribe` for building xtool from source; managed `xtoolbox install xtool` avoids this.",
];
const NIXOS_NOTES: &[&str] = &[
    "NixOS: run SwiftBuild inside an FHS environment (`pkgs.buildFHSEnv`) if tools invoke `/usr/bin/touch`.",
    "NixOS: self-update refuses cleanly when `xtoolbox` is store-managed; upgrade via flake input update.",
];
const ARCH_NOTES: &[&str] = &[
    "Arch: use `xtoolbox install swift` (isolated swiftly) or `swift-bin`; `xtool` AppImage uses /dev/fuse or APPIMAGE_EXTRACT_AND_RUN=1.",
];

const SPEC_ARCH: DistroGuidanceSpec = DistroGuidanceSpec {
    packages: &[
        "podman",
        "usbmuxd",
        "libimobiledevice",
        "zip",
        "unzip",
        "openssl",
        "poppler",
        "libheif",
        "llvm",
    ],
    usbmuxd: "Arch: install `usbmuxd` via pacman; udev activates usbmuxd automatically on USB attach.",
    notes: ARCH_NOTES,
    nix_snippet: None,
};
const SPEC_DEBIAN: DistroGuidanceSpec = DistroGuidanceSpec {
    packages: &[
        "podman",
        "usbmuxd",
        "libfuse3-dev",
        "libimobiledevice-dev",
        "libxml2-dev",
        "llvm",
        "python3",
        "zip",
        "gnupg2",
        "libcurl4-openssl-dev",
        "libpython3-dev",
        "libz3-dev",
    ],
    usbmuxd: "Ubuntu/Debian: install `usbmuxd` via apt-get and ensure `systemctl status usbmuxd` activates on USB connect.",
    notes: DEBIAN_NOTES,
    nix_snippet: None,
};
const SPEC_FEDORA: DistroGuidanceSpec = DistroGuidanceSpec {
    packages: &[
        "podman",
        "usbmuxd",
        "fuse3-devel",
        "xz-devel",
        "libxml2-devel",
        "libheif-tools",
        "lld",
        "llvm",
        "python3-devel",
    ],
    usbmuxd: "Fedora/RHEL: install `usbmuxd` via dnf; in distrobox symlink `/run/host/run/usbmuxd` to `/run/usbmuxd`.",
    notes: FEDORA_NOTES,
    nix_snippet: None,
};
const SPEC_NIXOS: DistroGuidanceSpec = DistroGuidanceSpec {
    packages: &["podman", "usbmuxd", "libimobiledevice", "llvm", "lld"],
    usbmuxd: "NixOS: enable `services.usbmuxd.enable = true;` declaratively (or run `sudo nix run github:m9tdev/nix-apple-dev#usbmuxd`).",
    notes: NIXOS_NOTES,
    nix_snippet: Some(
        "{\n  virtualisation.podman.enable = true;\n  services.usbmuxd.enable = true;\n}\n",
    ),
};
const SPEC_SUSE: DistroGuidanceSpec = DistroGuidanceSpec {
    packages: &[
        "podman",
        "usbmuxd",
        "libimobiledevice-devel",
        "libxml2-devel",
        "llvm",
        "lld",
        "zip",
    ],
    usbmuxd: "openSUSE: install `usbmuxd` via `zypper --non-interactive install usbmuxd`.",
    notes: &["openSUSE: use `xtoolbox install swift` for isolated toolchain management."],
    nix_snippet: None,
};
const SPEC_UNKNOWN: DistroGuidanceSpec = DistroGuidanceSpec {
    packages: &["podman", "usbmuxd"],
    usbmuxd: "Install `usbmuxd` and `podman` using your system package manager.",
    notes: &["Use `xtoolbox install swift` and `xtoolbox doctor --json` to verify prerequisites."],
    nix_snippet: None,
};

const fn distro_guidance_spec(family: DistroFamily) -> DistroGuidanceSpec {
    match family {
        DistroFamily::Arch => SPEC_ARCH,
        DistroFamily::DebianUbuntu => SPEC_DEBIAN,
        DistroFamily::FedoraRhel => SPEC_FEDORA,
        DistroFamily::NixOs => SPEC_NIXOS,
        DistroFamily::OpenSuse => SPEC_SUSE,
        DistroFamily::Unknown => SPEC_UNKNOWN,
    }
}

fn build_distro_guidance(
    family: DistroFamily,
    is_omarchy: bool,
) -> (Vec<String>, String, Vec<String>, Option<String>) {
    let spec = distro_guidance_spec(family);
    let label = if is_omarchy { "Arch / Omarchy" } else { "Arch" };
    let usbmuxd = if family == DistroFamily::Arch {
        spec.usbmuxd.replacen("Arch", label, 1)
    } else {
        String::from(spec.usbmuxd)
    };
    let notes = spec
        .notes
        .iter()
        .map(|note| {
            if family == DistroFamily::Arch {
                note.replacen("Arch", label, 1)
            } else {
                String::from(*note)
            }
        })
        .collect();
    (
        vec_str(spec.packages),
        usbmuxd,
        notes,
        spec.nix_snippet.map(String::from),
    )
}

fn vec_str(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

// ============================================================================
// Experimental no-xcode (sdk-free) mode
// ============================================================================

/// Darwin SDK provisioning mode persisted in `CONFIG/sdk-mode.json`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SdkMode {
    /// Standard full SDK mode extracted from user-supplied `Xcode.xip` (default).
    #[default]
    #[serde(rename = "full")]
    FullXcode,
    /// Experimental `no-xcode` (`sdk-free`) clean-room link-stub sysroot mode.
    #[serde(rename = "no-xcode")]
    ExperimentalNoXcode,
}

impl SdkMode {
    /// Parses `full` or `no-xcode` (`sdk-free`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full" | "full-xcode" | "xcode" => Some(Self::FullXcode),
            "no-xcode" | "sdk-free" | "experimental-no-xcode" => Some(Self::ExperimentalNoXcode),
            _ => None,
        }
    }

    /// Canonical CLI name (`"full"` or `"no-xcode"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullXcode => "full",
            Self::ExperimentalNoXcode => "no-xcode",
        }
    }
}

/// Persistent `CONFIG/sdk-mode.json` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkModeState {
    /// Schema version (`1`).
    pub schema: u32,
    /// Active SDK mode (`full` or `no-xcode`).
    pub mode: SdkMode,
    /// Optional explicit custom `sdk-free` `iPhoneOS.sdk` sysroot path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sysroot: Option<PathBuf>,
    /// UNIX timestamp in seconds when updated.
    pub updated_at_unix: u64,
}

/// Validation status of a `no-xcode` (`sdk-free`) clean-room link-stub sysroot layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoXcodeSysrootValidation {
    /// `true` when required `.tbd` stubs, headers, and toolset stamp are all valid.
    pub valid: bool,
    /// Inspected `iPhoneOS.sdk` sysroot path.
    pub sysroot_path: PathBuf,
    /// Count of valid `.tbd` stub files discovered.
    pub tbd_stub_count: usize,
    /// Count of `.h` / `.modulemap` header files discovered under `usr/include`.
    pub header_count: usize,
    /// Path to the validated toolset stamp file, if found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toolset_stamp_path: Option<PathBuf>,
    /// Parsed toolset version/stamp string, if valid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toolset_version: Option<String>,
    /// Concrete list of missing or corrupt sysroot components when `valid == false`.
    pub issues: Vec<String>,
}

/// Documented capabilities and limitations of experimental `no-xcode` mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentalScopeInfo {
    /// Whether this mode is experimental.
    pub experimental: bool,
    /// Summary of supported workloads.
    pub supported_workloads: Vec<String>,
    /// Known gaps compared to full `Xcode.xip` mode.
    pub limitations: Vec<String>,
    /// Clean-room stub acquisition routes (never redistributing Apple files).
    pub stub_sources: Vec<String>,
}

/// Combined report returned by `xtoolbox apple sdk-mode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkModeReport {
    /// Currently persisted SDK mode.
    pub mode: SdkMode,
    /// Canonical path to `CONFIG/sdk-mode.json`.
    pub state_path: PathBuf,
    /// Sysroot validation result (populated for `no-xcode` or when `--sysroot` is supplied).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sysroot_validation: Option<NoXcodeSysrootValidation>,
    /// Experimental scope documentation for `no-xcode` mode.
    pub experimental_scope: ExperimentalScopeInfo,
}

/// Returns the default `DATA/sdk-free/iPhoneOS.sdk` sysroot directory.
#[must_use]
pub fn default_no_xcode_sysroot(paths: &ToolboxPaths) -> PathBuf {
    paths.data_dir().join("sdk-free").join("iPhoneOS.sdk")
}

/// Returns the `CONFIG/sdk-mode.json` path.
#[must_use]
pub fn sdk_mode_state_path(paths: &ToolboxPaths) -> PathBuf {
    paths.config_dir().join("sdk-mode.json")
}

/// Loads persisted `CONFIG/sdk-mode.json`, defaulting to [`SdkMode::FullXcode`] when absent.
///
/// # Errors
///
/// Returns [`CoreError::FileTooLarge`], [`CoreError::Json`], [`CoreError::ConfigInvalid`],
/// or [`CoreError::Io`] if the existing state file is corrupt.
pub fn load_sdk_mode_state(paths: &ToolboxPaths) -> Result<SdkModeState, CoreError> {
    let path = sdk_mode_state_path(paths);
    if !path.is_file() {
        return Ok(SdkModeState {
            schema: SDK_MODE_SCHEMA_VERSION,
            mode: SdkMode::FullXcode,
            sysroot: None,
            updated_at_unix: 0,
        });
    }
    let bytes = read_bounded(&path, SYSROOT_TEXT_BYTES_MAX)?;
    let state: SdkModeState = serde_json::from_slice(&bytes).map_err(|err| CoreError::Json {
        context: "parse CONFIG/sdk-mode.json",
        message: err.to_string(),
    })?;
    if state.schema != SDK_MODE_SCHEMA_VERSION {
        return Err(CoreError::ConfigInvalid {
            message: format!("unsupported sdk-mode schema {}", state.schema),
        });
    }
    Ok(state)
}

/// Validates a clean-room `no-xcode` (`sdk-free`) link-stub sysroot layout.
///
/// Requires `iPhoneOS.sdk`, core `.tbd` stubs (`libSystem.tbd`, `libobjc.tbd`,
/// `Foundation.tbd`, `UIKit.tbd`), headers under `usr/include`, and a valid
/// toolset stamp without modifying or writing any Apple files.
#[must_use]
pub fn validate_no_xcode_sysroot(sysroot: &Path) -> NoXcodeSysrootValidation {
    let mut issues = Vec::new();
    if !sysroot.is_dir() {
        issues.push(format!(
            "no-xcode sysroot directory '{}' does not exist",
            sysroot.display()
        ));
        return NoXcodeSysrootValidation {
            valid: false,
            sysroot_path: sysroot.to_path_buf(),
            tbd_stub_count: 0,
            header_count: 0,
            toolset_stamp_path: None,
            toolset_version: None,
            issues,
        };
    }

    let required_tbds = [
        "usr/lib/libSystem.tbd",
        "usr/lib/libobjc.tbd",
        "System/Library/Frameworks/Foundation.framework/Foundation.tbd",
        "System/Library/Frameworks/UIKit.framework/UIKit.tbd",
    ];
    let mut tbd_stub_count = 0usize;
    for rel in required_tbds {
        let p = sysroot.join(rel);
        match validate_tbd_stub(&p) {
            Ok(()) => tbd_stub_count = tbd_stub_count.saturating_add(1),
            Err(msg) => issues.push(format!("{rel}: {msg}")),
        }
    }
    tbd_stub_count =
        tbd_stub_count.saturating_add(count_extra_tbd_stubs(&sysroot.join("usr/lib/swift")));

    let header_count = count_headers_under(&sysroot.join("usr/include"));
    if header_count == 0 {
        issues.push(String::from(
            "usr/include lacks .h/.modulemap clean-room Objective-C/runtime headers",
        ));
    }

    let (toolset_stamp_path, toolset_version) = validate_toolset_stamp(sysroot, &mut issues);
    NoXcodeSysrootValidation {
        valid: issues.is_empty(),
        sysroot_path: sysroot.to_path_buf(),
        tbd_stub_count,
        header_count,
        toolset_stamp_path,
        toolset_version,
        issues,
    }
}

fn validate_tbd_stub(path: &Path) -> Result<(), String> {
    if !path.is_file() {
        return Err(String::from("missing required .tbd stub"));
    }
    let bytes = read_bounded(path, SYSROOT_TEXT_BYTES_MAX).map_err(|e| e.to_string())?;
    if bytes.is_empty() {
        return Err(String::from("empty .tbd stub"));
    }
    let text = String::from_utf8(bytes).map_err(|_| String::from("non-UTF-8 .tbd stub"))?;
    if !text.contains("tapi-tbd") && !text.contains("install-name:") && !text.contains("archs:") {
        return Err(String::from(
            "corrupt .tbd stub (expected tapi-tbd / install-name / archs metadata)",
        ));
    }
    Ok(())
}

fn count_extra_tbd_stubs(swift_dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(swift_dir) else {
        return 0;
    };
    entries
        .take(DIR_SCAN_MAX)
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tbd"))
        .count()
}

fn count_headers_under(include_dir: &Path) -> usize {
    if !include_dir.is_dir() {
        return 0;
    }
    let mut count = 0usize;
    let mut stack = vec![include_dir.to_path_buf()];
    let mut visited = BTreeSet::new();
    for _ in 0..64 {
        let Some(dir) = stack.pop() else { break };
        if !visited.insert(dir.clone()) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for (idx, item) in entries.enumerate() {
            if idx >= DIR_SCAN_MAX {
                break;
            }
            let Ok(entry) = item else { continue };
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| matches!(ext, "h" | "modulemap"))
            {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

fn validate_toolset_stamp(
    sysroot: &Path,
    issues: &mut Vec<String>,
) -> (Option<PathBuf>, Option<String>) {
    let mut candidates = vec![
        sysroot.join(".toolset-stamp"),
        sysroot.join("toolset.stamp"),
        sysroot.join("darwin-sdk-version.txt"),
    ];
    if let Some(parent) = sysroot.parent() {
        candidates.push(parent.join("toolset/.stamp"));
        candidates.push(parent.join("toolset/version.txt"));
    }
    let Some(found) = candidates.into_iter().find(|p| p.is_file()) else {
        issues.push(String::from(
            "missing toolset stamp (expected toolset/.stamp or .toolset-stamp)",
        ));
        return (None, None);
    };
    let Ok(bytes) = read_bounded(&found, SYSROOT_TEXT_BYTES_MAX) else {
        issues.push(format!("cannot read toolset stamp '{}'", found.display()));
        return (Some(found), None);
    };
    let Ok(raw) = String::from_utf8(bytes) else {
        issues.push(format!("toolset stamp '{}' is not UTF-8", found.display()));
        return (Some(found), None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() && c != '\n') {
        issues.push(format!(
            "corrupt empty/binary toolset stamp '{}'",
            found.display()
        ));
        return (Some(found), None);
    }
    if trimmed.starts_with('{') {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            issues.push(format!("invalid JSON toolset stamp '{}'", found.display()));
            return (Some(found), None);
        };
        let ver = val
            .get("toolset_version")
            .or_else(|| val.get("version"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if ver.is_none() {
            issues.push(format!(
                "JSON toolset stamp '{}' missing toolset_version",
                found.display()
            ));
        }
        return (Some(found), ver);
    }
    (
        Some(found),
        Some(trimmed.lines().next().unwrap_or(trimmed).to_owned()),
    )
}

/// Switches or inspects [`SdkMode`] in `CONFIG/sdk-mode.json`.
///
/// Switching to [`SdkMode::ExperimentalNoXcode`] validates the sysroot first and
/// refuses with an error (without mutating `CONFIG/sdk-mode.json`) if invalid.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] or persistence errors if state loading,
/// sysroot validation, or atomic config persistence fails.
pub fn configure_sdk_mode(
    paths: &ToolboxPaths,
    requested_mode: Option<SdkMode>,
    custom_sysroot: Option<&Path>,
) -> Result<SdkModeReport, CoreError> {
    let mut state = load_sdk_mode_state(paths)?;
    let target_mode = requested_mode.unwrap_or(state.mode);
    let effective_sysroot = custom_sysroot
        .map(Path::to_path_buf)
        .or_else(|| state.sysroot.clone())
        .unwrap_or_else(|| default_no_xcode_sysroot(paths));

    let sysroot_validation =
        if target_mode == SdkMode::ExperimentalNoXcode || custom_sysroot.is_some() {
            Some(validate_no_xcode_sysroot(&effective_sysroot))
        } else {
            None
        };

    if let Some(new_mode) = requested_mode {
        if new_mode == SdkMode::ExperimentalNoXcode
            && let Some(val) = &sysroot_validation
            && !val.valid
        {
            return Err(CoreError::ConfigInvalid {
                message: format!(
                    "refusing experimental no-xcode mode; invalid sysroot '{}': {}",
                    val.sysroot_path.display(),
                    val.issues.join("; ")
                ),
            });
        }
        state.mode = new_mode;
        if let Some(sr) = custom_sysroot {
            state.sysroot = Some(sr.to_path_buf());
        } else if new_mode == SdkMode::FullXcode {
            state.sysroot = None;
        }
        state.updated_at_unix = unix_timestamp_secs();
        let bytes = serde_json::to_vec_pretty(&state).map_err(|err| CoreError::Json {
            context: "encode CONFIG/sdk-mode.json",
            message: err.to_string(),
        })?;
        write_atomic(&sdk_mode_state_path(paths), &bytes)?;
    }

    Ok(SdkModeReport {
        mode: state.mode,
        state_path: sdk_mode_state_path(paths),
        sysroot_validation,
        experimental_scope: experimental_scope_info(),
    })
}

fn experimental_scope_info() -> ExperimentalScopeInfo {
    ExperimentalScopeInfo {
        experimental: true,
        supported_workloads: vec![
            String::from(
                "C/Objective-C UIKit apps linked via ld64.lld against link-stub .tbd files",
            ),
            String::from("Swift Foundation CLI/app binaries and small SwiftUI subset"),
            String::from("Flutter iOS apps with supported Objective-C/Swift plugins"),
        ],
        limitations: vec![
            String::from(
                "Experimental: excludes full Xcode SwiftUI surface and un-stubbed frameworks (for example Combine/WebKit)",
            ),
            String::from("Excludes app extensions, widgets, and macOS desktop targets"),
            String::from(
                "Sysroot stubs cover core frameworks only (Foundation, UIKit, CoreGraphics, QuartzCore, CoreFoundation, libSystem, libobjc)",
            ),
        ],
        stub_sources: vec![
            String::from(
                "Cut locally from your own connected iPhone dyld shared cache without modifying Apple files",
            ),
            String::from(
                "Or extracted locally from Apple public iOS IPSW updates into DATA/sdk-free/iPhoneOS.sdk",
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::EnvSnapshot;
    use tempfile::TempDir;

    fn test_paths(dir: &TempDir) -> ToolboxPaths {
        ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap()
    }

    fn build_synthetic_macho_64(uuid: [u8; 16], syms: &[(&str, u64, bool)]) -> Vec<u8> {
        build_synthetic_macho_64_with_vmsize(uuid, 0x1_0000, syms)
    }

    fn build_synthetic_macho_64_with_vmsize(
        uuid: [u8; 16],
        text_vmsize: u64,
        syms: &[(&str, u64, bool)],
    ) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut nlists = Vec::new();
        for (name, addr, is_exec) in syms {
            let strx = u32::try_from(strtab.len()).unwrap();
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            nlists.extend_from_slice(&strx.to_le_bytes());
            nlists.push(N_SECT);
            nlists.push(if *is_exec { 1 } else { 2 });
            nlists.extend_from_slice(&0u16.to_le_bytes());
            nlists.extend_from_slice(&addr.to_le_bytes());
        }
        let seg_size = 72u32 + 2 * 80;
        let sizeofcmds = 24u32 + seg_size + 24u32;
        let symoff = 32u32 + sizeofcmds;
        let stroff = symoff + u32::try_from(nlists.len()).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        out.extend_from_slice(&0x0100_000Cu32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&sizeofcmds.to_le_bytes());
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&LC_UUID.to_le_bytes());
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&uuid);
        append_segment_64_fixture(&mut out, seg_size, text_vmsize);
        out.extend_from_slice(&LC_SYMTAB.to_le_bytes());
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&symoff.to_le_bytes());
        out.extend_from_slice(&u32::try_from(syms.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&stroff.to_le_bytes());
        out.extend_from_slice(&u32::try_from(strtab.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&nlists);
        out.extend_from_slice(&strtab);
        out
    }

    fn append_segment_64_fixture(out: &mut Vec<u8>, seg_size: u32, text_vmsize: u64) {
        out.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        out.extend_from_slice(&seg_size.to_le_bytes());
        out.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
        out.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
        out.extend_from_slice(&text_vmsize.to_le_bytes());
        out.extend_from_slice(&[0u8; 24]);
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        let mut sec1 = [0u8; 80];
        sec1[64..68].copy_from_slice(&S_ATTR_PURE_INSTRUCTIONS.to_le_bytes());
        let sec2 = [0u8; 80];
        out.extend_from_slice(&sec1);
        out.extend_from_slice(&sec2);
    }

    #[test]
    fn prepares_lldb_shadow_idempotently_with_private_python_and_stamp() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let tc = dir.path().join("swift-tc/usr");
        let sdk = dir.path().join("darwin.artifactbundle");
        let py = paths.data_dir().join("tools/python/3.12");
        let rd = sdk.join("Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift");
        let ios_sdk = sdk.join("Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk");
        fs::create_dir_all(tc.join("bin")).unwrap();
        fs::create_dir_all(tc.join("lib/swift/linux")).unwrap();
        fs::create_dir_all(tc.join("lib/swift/host")).unwrap();
        fs::create_dir_all(rd.join("iphonesimulator")).unwrap();
        fs::create_dir_all(rd.join("linux")).unwrap();
        fs::create_dir_all(&ios_sdk).unwrap();
        fs::create_dir_all(py.join("lib")).unwrap();
        fs::write(tc.join("bin/lldb"), b"lldb-bin").unwrap();
        fs::write(tc.join("lib/liblldb.so.21.0.0"), b"liblldb-bytes").unwrap();
        fs::write(rd.join("iphonesimulator/Swift.swiftmodule"), b"sdk").unwrap();

        let opts = LldbShadowOptions {
            toolchain_usr: Some(tc),
            darwin_sdk_bundle: Some(sdk),
            ..LldbShadowOptions::default()
        };
        let first = prepare_lldb_shadow(&paths, &opts).unwrap();
        assert!(first.rebuilt);
        assert!(first.lldb_bin.is_file());
        assert!(first.usr_dir.join("lib/swift/iphonesimulator").exists());
        assert!(first.usr_dir.join("lib/swift/linux").exists());
        assert_eq!(
            first.env_vars.get("PYTHONHOME"),
            Some(&py.display().to_string())
        );

        let second = prepare_lldb_shadow(&paths, &opts).unwrap();
        assert!(!second.rebuilt);
        assert_eq!(first.stamp_path, second.stamp_path);
    }

    #[test]
    fn symbolicates_ips_thin_and_fat_macho_and_rejects_legacy_or_truncated() {
        let dir = TempDir::new().unwrap();
        let uuid = [0x11u8; 16];
        let thin = build_synthetic_macho_64(
            uuid,
            &[
                ("_myFunc", 0x1_0000_1000, true),
                ("_dataSym", 0x1_0000_1020, false),
            ],
        );
        let bin_path = dir.path().join("App");
        fs::write(&bin_path, &thin).unwrap();
        let fat_path = dir.path().join("AppFat");
        let mut fat = Vec::new();
        fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        fat.extend_from_slice(&1u32.to_be_bytes());
        fat.extend_from_slice(&0x0100_000Cu32.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fat.extend_from_slice(&40u32.to_be_bytes());
        fat.extend_from_slice(&u32::try_from(thin.len()).unwrap().to_be_bytes());
        fat.extend_from_slice(&14u32.to_be_bytes());
        fat.extend_from_slice(&[0u8; 12]);
        fat.extend_from_slice(&thin);
        fs::write(&fat_path, &fat).unwrap();
        assert_eq!(parse_macho_file(&fat_path).unwrap().len(), 1);

        let ips_path = dir.path().join("crash.ips");
        let ips_body = serde_json::json!({
            "faultingThread": 0,
            "usedImages": [{ "name": "App", "uuid": "11111111-1111-1111-1111-111111111111" }],
            "threads": [{ "triggered": true, "frames": [
                { "imageIndex": 0, "imageOffset": 0x1040 },
                { "imageIndex": 0, "imageOffset": 0x2000, "symbol": "keptSym", "symbolLocation": 8 }
            ]}],
            "lastExceptionBacktrace": [{ "imageIndex": 0, "imageOffset": 0x1010 }]
        });
        fs::write(
            &ips_path,
            format!(
                "{{\"app_name\":\"App\",\"bundleID\":\"dev.test.App\",\"os_version\":\"iOS 27.0\"}}\n{ips_body}"
            ),
        )
        .unwrap();
        let report = symbolicate_ips_report(&ips_path, &[bin_path], None, None).unwrap();
        assert_eq!(
            report.faulting_thread_frames[0].symbol.as_deref(),
            Some("myFunc")
        );
        assert_eq!(report.faulting_thread_frames[0].symbol_offset, Some(0x40));
        assert_eq!(
            report.faulting_thread_frames[1].source,
            FrameSymbolSource::AlreadySymbolicated
        );
        assert_eq!(
            report.last_exception_backtrace[0].symbol.as_deref(),
            Some("myFunc")
        );

        let legacy_path = dir.path().join("legacy.crash");
        fs::write(&legacy_path, "Incident Identifier: ABC\nProcess: App\n").unwrap();
        assert!(symbolicate_ips_report(&legacy_path, &[], None, None).is_err());

        let trunc_path = dir.path().join("trunc.macho");
        fs::write(&trunc_path, &thin[..20]).unwrap();
        assert!(parse_macho_file(&trunc_path).is_err());
    }

    #[test]
    fn validates_tailnet_ips_distros_and_no_xcode_sysroot() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        assert!(validate_tailnet_ip("100.64.12.34").is_ok());
        assert!(validate_tailnet_ip("fd7a:115c:a1e0::42").is_ok());
        assert!(validate_tailnet_ip("127.0.0.1").is_err());
        assert!(validate_tailnet_ip("192.168.1.10").is_err());
        assert!(validate_tailnet_ip("::1").is_err());

        let plan26 = plan_tailnet_workflow(
            "100.100.1.2",
            &DeviceWorkflowOptions {
                ios_version: Some(String::from("26.6")),
                ..DeviceWorkflowOptions::default()
            },
        )
        .unwrap();
        assert!(!plan26.ready);
        assert!(plan26.ios26_wireless_limitation.contains("iOS 26"));

        let nix = inspect_distro_from_os_release("ID=nixos\nPRETTY_NAME=\"NixOS 26.05\"\n");
        assert!(nix.is_nixos);
        assert!(
            nix.nix_module_snippet
                .unwrap()
                .contains("services.usbmuxd.enable")
        );

        let sr = default_no_xcode_sysroot(&paths);
        assert!(configure_sdk_mode(&paths, Some(SdkMode::ExperimentalNoXcode), Some(&sr)).is_err());
        assert_eq!(
            load_sdk_mode_state(&paths).unwrap().mode,
            SdkMode::FullXcode
        );

        for rel in [
            "usr/lib/libSystem.tbd",
            "usr/lib/libobjc.tbd",
            "System/Library/Frameworks/Foundation.framework/Foundation.tbd",
            "System/Library/Frameworks/UIKit.framework/UIKit.tbd",
        ] {
            write_atomic(&sr.join(rel), b"--- !tapi-tbd\narchs: [ arm64-ios ]\n").unwrap();
        }
        write_atomic(&sr.join("usr/include/objc/objc.h"), b"typedef void* id;\n").unwrap();
        write_atomic(&sr.parent().unwrap().join("toolset/.stamp"), b"v1.1.0\n").unwrap();
        let ok = configure_sdk_mode(&paths, Some(SdkMode::ExperimentalNoXcode), None).unwrap();
        assert_eq!(ok.mode, SdkMode::ExperimentalNoXcode);
        assert!(ok.sysroot_validation.unwrap().valid);
    }

    fn seed_swift_toolchain(usr_dir: &Path, liblldb_name: &str) {
        fs::create_dir_all(usr_dir.join("bin")).unwrap();
        fs::create_dir_all(usr_dir.join("lib/swift/linux")).unwrap();
        fs::create_dir_all(usr_dir.join("lib/swift/host")).unwrap();
        fs::write(usr_dir.join("bin/lldb"), b"lldb-bin").unwrap();
        fs::write(usr_dir.join("lib").join(liblldb_name), b"liblldb-bytes").unwrap();
    }

    fn seed_minimal_sdk(sdk_root: &Path) {
        fs::create_dir_all(sdk_root.join("usr/lib/swift/iphonesimulator")).unwrap();
        fs::write(
            sdk_root.join("usr/lib/swift/iphonesimulator/Swift.swiftmodule"),
            b"sdk",
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn lldb_setup_creates_full_soname_chain_and_ignores_debug_suffix() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let tc = dir.path().join("tc/usr");
        let sdk = dir.path().join("iPhoneOS.sdk");
        seed_swift_toolchain(&tc, "liblldb.so.21.0.0");
        fs::write(tc.join("lib/liblldb.so.21.0.0.debug"), b"debug").unwrap();
        seed_minimal_sdk(&sdk);

        let setup = prepare_lldb_shadow(
            &paths,
            &LldbShadowOptions {
                toolchain_usr: Some(tc),
                darwin_sdk_bundle: Some(sdk),
                ..LldbShadowOptions::default()
            },
        )
        .unwrap();

        let lib_dir = setup.usr_dir.join("lib");
        assert_eq!(setup.liblldb_path, lib_dir.join("liblldb.so.21.0.0"));
        for link in ["liblldb.so.21.0", "liblldb.so.21", "liblldb.so"] {
            assert_eq!(
                fs::read_link(lib_dir.join(link)).unwrap(),
                PathBuf::from("liblldb.so.21.0.0"),
                "missing or wrong symlink for {link}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn lldb_setup_discovers_swiftly_proxy_active_toolchain_and_rejects_empty_proxy() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let sdk = dir.path().join("iPhoneOS.sdk");
        seed_minimal_sdk(&sdk);

        let swiftly_bin = IsolatedSwiftlyProvider::swiftly_binary_path(&paths);
        fs::create_dir_all(swiftly_bin.parent().unwrap()).unwrap();
        fs::write(&swiftly_bin, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&swiftly_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let swift_proxy = IsolatedSwiftlyProvider.swift_binary_path(&paths);
        std::os::unix::fs::symlink(&swiftly_bin, &swift_proxy).unwrap();

        let opts = LldbShadowOptions {
            darwin_sdk_bundle: Some(sdk),
            ..LldbShadowOptions::default()
        };
        assert!(prepare_lldb_shadow(&paths, &opts).is_err());

        let tc_usr = paths.swiftly_home_dir().join("toolchains/6.1.2/usr");
        seed_swift_toolchain(&tc_usr, "liblldb.so.21.0.0");
        write_atomic(
            &IsolatedSwiftlyProvider::swiftly_config_path(&paths),
            br#"{"inUse":"6.1.2","installedToolchains":["6.0.0","6.1.2"]}"#,
        )
        .unwrap();

        let setup = prepare_lldb_shadow(&paths, &opts).unwrap();
        assert!(setup.lldb_bin.is_file());
        assert!(
            fs::read_to_string(&setup.stamp_path)
                .unwrap()
                .contains("6.1.2/usr")
        );
    }

    #[cfg(unix)]
    #[test]
    fn lldb_setup_discovers_toolchain_via_swiftly_print_location() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let external_tc = dir.path().join("external-swift-6.2");
        seed_swift_toolchain(&external_tc.join("usr"), "liblldb.so.21.0.0");
        let sdk = dir.path().join("iPhoneOS.sdk");
        seed_minimal_sdk(&sdk);

        let swiftly_bin = IsolatedSwiftlyProvider::swiftly_binary_path(&paths);
        fs::create_dir_all(swiftly_bin.parent().unwrap()).unwrap();
        fs::write(
            &swiftly_bin,
            format!("#!/bin/sh\necho '{}'\n", external_tc.display()),
        )
        .unwrap();
        fs::set_permissions(&swiftly_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let setup = prepare_lldb_shadow(
            &paths,
            &LldbShadowOptions {
                darwin_sdk_bundle: Some(sdk),
                ..LldbShadowOptions::default()
            },
        )
        .unwrap();
        assert!(
            fs::read_to_string(&setup.stamp_path)
                .unwrap()
                .contains("external-swift-6.2/usr")
        );
    }

    #[test]
    fn lldb_setup_handles_python_home_and_sdk_lookup_variants() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let tc = dir.path().join("tc/usr");
        seed_swift_toolchain(&tc, "liblldb.so.21.0.0");

        let fake_home = dir.path().join("fake-home");
        let bundle = fake_home.join(".swiftpm/swift-sdks/darwin-26.2.artifactbundle");
        fs::create_dir_all(bundle.join("iPhoneOS.sdk/usr/lib/swift")).unwrap();

        let no_py = prepare_lldb_shadow(
            &paths,
            &LldbShadowOptions {
                toolchain_usr: Some(tc.clone()),
                user_home: Some(fake_home.clone()),
                ..LldbShadowOptions::default()
            },
        )
        .unwrap();
        assert_eq!(no_py.python_home, None);
        assert!(no_py.env_vars.is_empty());
        assert!(no_py.ios_sdk_path.ends_with("iPhoneOS.sdk"));

        let py_root = paths.data_dir().join("tools/python");
        fs::create_dir_all(py_root.join("zzz-empty/lib")).unwrap();
        fs::create_dir_all(py_root.join("3.9/lib")).unwrap();
        fs::write(py_root.join("3.9/lib/libpython3.9.so"), b"py39").unwrap();
        fs::create_dir_all(py_root.join("versions/3.12.4/lib64")).unwrap();
        fs::write(
            py_root.join("versions/3.12.4/lib64/libpython3.12.so.1.0"),
            b"py312",
        )
        .unwrap();

        let with_py = prepare_lldb_shadow(
            &paths,
            &LldbShadowOptions {
                toolchain_usr: Some(tc.clone()),
                user_home: Some(fake_home),
                ..LldbShadowOptions::default()
            },
        )
        .unwrap();
        assert_eq!(with_py.python_home, Some(py_root.join("versions/3.12.4")));
        assert_eq!(
            with_py.ld_library_path,
            Some(py_root.join("versions/3.12.4/lib64"))
        );

        let bad_py = dir.path().join("bad-py");
        fs::create_dir_all(&bad_py).unwrap();
        assert!(
            prepare_lldb_shadow(
                &paths,
                &LldbShadowOptions {
                    toolchain_usr: Some(tc.clone()),
                    darwin_sdk_bundle: Some(bundle),
                    python_home: Some(bad_py),
                    ..LldbShadowOptions::default()
                }
            )
            .is_err()
        );
        let bad_sdk = dir.path().join("empty-sdk");
        fs::create_dir_all(&bad_sdk).unwrap();
        assert!(
            prepare_lldb_shadow(
                &paths,
                &LldbShadowOptions {
                    toolchain_usr: Some(tc),
                    darwin_sdk_bundle: Some(bad_sdk),
                    ..LldbShadowOptions::default()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn symbolicate_bounds_symtab_and_frame_offsets_by_text_vmsize_and_rejects_other_directories() {
        let dir = TempDir::new().unwrap();
        let uuid = [0x33u8; 16];
        let macho = build_synthetic_macho_64_with_vmsize(
            uuid,
            0x2000,
            &[
                ("_belowText", 0x0_FFFF_F000, true),
                ("_inBounds", 0x1_0000_1000, true),
                ("_atExactEnd", 0x1_0000_2000, true),
                ("_pastEnd", 0x1_0000_5000, true),
            ],
        );
        let bin_path = dir.path().join("BoundedApp");
        fs::write(&bin_path, &macho).unwrap();
        let slices = parse_macho_file(&bin_path).unwrap();
        assert_eq!(slices[0].text_vmsize, 0x2000);
        assert_eq!(slices[0].symbols.len(), 1);
        assert_eq!(slices[0].symbols[0].name, "inBounds");

        let zero_bin = dir.path().join("ZeroTextApp");
        fs::write(
            &zero_bin,
            build_synthetic_macho_64_with_vmsize(uuid, 0, &[("_ignored", 0x1_0000_0000, true)]),
        )
        .unwrap();
        assert_eq!(parse_macho_file(&zero_bin).unwrap()[0].symbols.len(), 0);

        let ips = dir.path().join("bounds.ips");
        let body = serde_json::json!({
            "faultingThread": 0,
            "usedImages": [{ "name": "App", "uuid": "33333333-3333-3333-3333-333333333333" }],
            "threads": [{ "triggered": true, "frames": [
                { "imageIndex": 0, "imageOffset": 0x1040 },
                { "imageIndex": 0, "imageOffset": 0x2001 },
                { "imageIndex": 0, "imageOffset": 0x5040 },
                { "imageIndex": 0, "imageOffset": 0x2000 }
            ]}]
        });
        fs::write(&ips, format!("{{\"app_name\":\"App\"}}\n{body}")).unwrap();
        let rep = symbolicate_ips_report(&ips, &[bin_path], None, None).unwrap();
        assert_eq!(
            rep.faulting_thread_frames[0].symbol.as_deref(),
            Some("inBounds")
        );
        assert_eq!(
            rep.faulting_thread_frames[1].source,
            FrameSymbolSource::NoLocalSymbol
        );
        assert_eq!(
            rep.faulting_thread_frames[2].source,
            FrameSymbolSource::NoLocalSymbol
        );
        // The return address of a call that ends the code lies just past it.
        assert_eq!(
            rep.faulting_thread_frames[3].symbol.as_deref(),
            Some("inBounds")
        );

        for (name, expected) in [
            ("App.app.dSYM", "no debug files"),
            ("App.app", ".dSYM bundle"),
        ] {
            let bundle = dir.path().join(name);
            fs::create_dir_all(&bundle).unwrap();
            let err = parse_macho_file(&bundle).unwrap_err().to_string();
            assert!(err.contains(expected), "unexpected error for {name}: {err}");
        }
    }

    // The expected lines come from `llvm-symbolizer` for the same addresses.
    const TEST_DSYM: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dsym/Crash.app.dSYM"
    );
    const TEST_DSYM_UUID: &str = "4C4C4479-5555-3144-A19D-239E114F2602";

    fn test_dsym_bytes() -> Vec<u8> {
        fs::read(Path::new(TEST_DSYM).join("Contents/Resources/DWARF/Crash")).unwrap()
    }

    fn crash_report(dir: &TempDir) -> PathBuf {
        let path = dir.path().join("crash.ips");
        let body = serde_json::json!({
            "faultingThread": 0,
            "usedImages": [{ "name": "Crash", "uuid": TEST_DSYM_UUID }],
            "threads": [{ "frames": [
                { "imageIndex": 0, "imageOffset": 0x4030 },
                { "imageIndex": 0, "imageOffset": 0x4020 },
                { "imageIndex": 0, "imageOffset": 0x402c },
                { "imageIndex": 0, "imageOffset": 0x4050, "symbol": "main", "symbolLocation": 24 },
                { "imageIndex": 0, "imageOffset": 0xffff_ffff_ffff_ffff_u64 },
            ]}],
        });
        fs::write(&path, format!("{{\"app_name\":\"Crash\"}}\n{body}")).unwrap();
        path
    }

    fn rendered_lines(report: &IpsSymbolicationReport) -> Vec<&str> {
        report
            .faulting_thread_frames
            .iter()
            .map(|frame| frame.rendered.as_str())
            .collect()
    }

    #[test]
    fn dsym_adds_source_lines_and_inlined_functions() {
        let dir = TempDir::new().unwrap();
        let ips = crash_report(&dir);
        let report = symbolicate_ips_report(&ips, &[TEST_DSYM.into()], None, None).unwrap();
        assert_eq!(report.warnings, Vec::<String>::new());
        assert_eq!(
            rendered_lines(&report),
            [
                "Crash  stop+0x4 at crash.c:21 [resolved locally]",
                // The address after the call is the first one of the next function, `fail`.
                "Crash  load+0x20 at crash.c:12 > checked at crash.c:6 [resolved locally]",
                "Crash  fail+0xc at crash.c:16 [resolved locally]",
                "Crash  main+24 at crash.c:28",
                "Crash  0xffffffffffffffff [no local symbol]",
            ]
        );
        let source = |function: &str, line, column| SourceFrame {
            function: Some(function.to_owned()),
            file: String::from("/src/crash.c"),
            line: Some(line),
            column: Some(column),
        };
        assert_eq!(
            report.faulting_thread_frames[1].source_frames,
            [source("checked", 6, 9), source("load", 12, 12)]
        );
    }

    #[test]
    fn dsym_next_to_the_app_is_found_and_must_match_the_build() {
        let dir = TempDir::new().unwrap();
        let ips = crash_report(&dir);
        let app = dir.path().join("Crash.app");
        let debug = dir.path().join("Crash.app.dSYM/Contents/Resources/DWARF");
        fs::create_dir_all(&app).unwrap();
        fs::create_dir_all(&debug).unwrap();
        fs::write(debug.join("Crash"), test_dsym_bytes()).unwrap();
        fs::write(debug.join("._Crash"), b"metadata").unwrap();
        let binary = app.join("Crash");
        let uuid = 0x4C4C_4479_5555_3144_A19D_239E_114F_2602_u128.to_be_bytes();
        for (uuid, warnings) in [(uuid, 0), ([9; 16], 1)] {
            // A stripped binary has no symbols of its own.
            fs::write(&binary, build_synthetic_macho_64(uuid, &[])).unwrap();
            let report =
                symbolicate_ips_report(&ips, std::slice::from_ref(&binary), None, None).unwrap();
            assert_eq!(report.warnings.len(), warnings, "{:?}", report.warnings);
            assert_eq!(report.loaded_binary_uuids.len(), 1);
            let top = &report.faulting_thread_frames[0];
            assert_eq!(top.source_frames.len(), 1 - warnings, "{}", top.rendered);
        }
        // Naming both files of one build is not a duplicate. Naming one twice is.
        fs::write(&binary, build_synthetic_macho_64(uuid, &[])).unwrap();
        let pair = [binary, dir.path().join("Crash.app.dSYM")];
        let report = symbolicate_ips_report(&ips, &pair, None, None).unwrap();
        assert_eq!(report.warnings, Vec::<String>::new());
        let twice = [TEST_DSYM.into(), TEST_DSYM.into()];
        let report = symbolicate_ips_report(&ips, &twice, None, None).unwrap();
        assert_eq!(report.warnings.len(), 1);
    }

    #[test]
    fn a_folder_of_dsym_bundles_is_read_as_a_whole() {
        let dir = TempDir::new().unwrap();
        let ips = crash_report(&dir);
        let folder = dir.path().join("Crash-1.dSYMs");
        let debug = folder.join("Crash.app.dSYM/Contents/Resources/DWARF");
        let other = folder.join("Kit.framework.dSYM/Contents/Resources/DWARF");
        for (path, name) in [(&debug, "Crash"), (&other, "Kit")] {
            fs::create_dir_all(path).unwrap();
            fs::write(path.join(name), build_synthetic_macho_64([7; 16], &[])).unwrap();
        }
        fs::write(debug.join("Crash"), test_dsym_bytes()).unwrap();
        fs::write(folder.join("notes.txt"), b"ignored").unwrap();
        let input = std::slice::from_ref(&folder);
        let report = symbolicate_ips_report(&ips, input, None, None).unwrap();
        assert_eq!(report.loaded_binary_uuids.len(), 2);
        assert_eq!(report.faulting_thread_frames[1].source_frames.len(), 2);

        let empty = dir.path().join("empty");
        fs::create_dir(&empty).unwrap();
        let message = parse_macho_file(&empty).unwrap_err().to_string();
        assert!(message.contains("without .dSYM bundles"), "{message}");
    }

    #[test]
    fn damaged_debug_information_never_panics() {
        let dir = TempDir::new().unwrap();
        let ips = crash_report(&dir);
        let file = dir.path().join("Crash");
        let good = test_dsym_bytes();
        for step in 0..600 {
            let mut bytes = good.clone();
            let at = step * 7919 % bytes.len();
            let end = (at + 1 + step % 16).min(bytes.len());
            bytes[at..end].fill(if step % 2 == 0 { 0xff } else { 0 });
            fs::write(&file, bytes).unwrap();
            // Damage may be refused or cost lines, but every accepted report keeps its frames.
            if let Ok(report) =
                symbolicate_ips_report(&ips, std::slice::from_ref(&file), None, None)
            {
                assert_eq!(report.faulting_thread_frames.len(), 5);
            }
        }
        fs::write(&file, &good[..good.len() - 1]).unwrap();
        assert!(parse_macho_file(&file).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symbolicate_discovers_managed_demangler_and_batches_all_threads() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let tc_bin = paths.swiftly_home_dir().join("toolchains/6.1.2/usr/bin");
        fs::create_dir_all(&tc_bin).unwrap();
        write_atomic(
            &IsolatedSwiftlyProvider::swiftly_config_path(&paths),
            br#"{"inUse":"6.1.2"}"#,
        )
        .unwrap();
        let calls_log = dir.path().join("demangle.calls");
        let demangler = tc_bin.join("swift-demangle");
        fs::write(
            &demangler,
            format!(
                "#!/bin/sh\necho call >> '{}'\nfor s in \"$@\"; do echo \"$s ---> demangled($s)\"; done\n",
                calls_log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&demangler, fs::Permissions::from_mode(0o755)).unwrap();

        let macho = build_synthetic_macho_64(
            [0x44u8; 16],
            &[
                ("_$s3App1fyyF", 0x1_0000_1000, true),
                ("_$s3App1gyyF", 0x1_0000_2000, true),
                ("_$s3App1hyyF", 0x1_0000_3000, true),
            ],
        );
        let bin = dir.path().join("MultiApp");
        fs::write(&bin, &macho).unwrap();
        let ips = dir.path().join("multi.ips");
        let body = serde_json::json!({
            "faultingThread": 1,
            "usedImages": [{ "name": "App", "uuid": "44444444-4444-4444-4444-444444444444" }],
            "threads": [
                { "name": "worker", "frames": [{ "imageIndex": 0, "imageOffset": 0x1010 }] },
                { "triggered": true, "frames": [
                    { "imageIndex": 0, "imageOffset": 0x2010 },
                    { "imageIndex": 0, "imageOffset": 0x3010 }
                ]}
            ]
        });
        fs::write(&ips, format!("{{\"app_name\":\"App\"}}\n{body}")).unwrap();

        let opts_all = SymbolicateOptions {
            paths: Some(&paths),
            all_threads: true,
            ..SymbolicateOptions::default()
        };
        let rep = symbolicate_ips_report_with_options(&ips, std::slice::from_ref(&bin), &opts_all)
            .unwrap();
        assert_eq!(rep.thread_scope, "all_threads");
        assert_eq!(rep.threads.len(), 2);
        assert_eq!(
            rep.threads[0].frames[0].symbol.as_deref(),
            Some("demangled($s3App1fyyF)")
        );
        assert_eq!(
            rep.faulting_thread_frames[0].symbol.as_deref(),
            Some("demangled($s3App1gyyF)")
        );
        assert_eq!(fs::read_to_string(&calls_log).unwrap().lines().count(), 1);
    }

    #[test]
    fn symbolicate_warns_on_missing_or_out_of_bounds_faulting_thread() {
        let dir = TempDir::new().unwrap();
        let bin = dir.path().join("NoFaultApp");
        fs::write(
            &bin,
            build_synthetic_macho_64([0x44u8; 16], &[("_worker", 0x1_0000_1000, true)]),
        )
        .unwrap();
        let no_fault_ips = dir.path().join("nofault.ips");
        let no_fault_body = serde_json::json!({
            "faultingThread": 9,
            "usedImages": [{ "name": "App", "uuid": "44444444-4444-4444-4444-444444444444" }],
            "threads": [{ "frames": [{ "imageIndex": 0, "imageOffset": 0x1010 }] }]
        });
        fs::write(
            &no_fault_ips,
            format!("{{\"app_name\":\"App\"}}\n{no_fault_body}"),
        )
        .unwrap();
        let def_rep = symbolicate_ips_report(&no_fault_ips, &[bin], None, None).unwrap();
        assert_eq!(def_rep.thread_scope, "faulting_only");
        assert!(def_rep.faulting_thread_index.is_none());
        assert!(def_rep.warnings.iter().any(|w| w.contains("out of bounds")));
        assert!(def_rep.warnings.iter().any(|w| w.contains("--all-threads")));
    }

    #[test]
    fn device_plans_are_plan_only_non_self_referential_and_honor_usb_flags() {
        let tailnet = plan_tailnet_workflow(
            "100.64.5.6",
            &DeviceWorkflowOptions {
                udid: Some(String::from("UDID-99")),
                package_path: Some(PathBuf::from("App.ipa")),
                bundle_id: Some(String::from("com.test.App")),
                ..DeviceWorkflowOptions::default()
            },
        )
        .unwrap();
        assert_eq!(tailnet.mode, "plan_only");
        let tunnel = tailnet.steps.iter().find(|s| s.step == "tunnel").unwrap();
        assert!(!tunnel.argv.iter().any(|a| a == "xtoolbox"));
        assert_eq!(
            tunnel.argv,
            vec![
                "sudo",
                "pymobiledevice3",
                "remote",
                "start-tunnel",
                "--udid",
                "UDID-99"
            ]
        );
        let launch = tailnet.steps.iter().find(|s| s.step == "launch").unwrap();
        assert!(launch.argv.iter().all(|a| !a.is_empty()));
        for step in &tailnet.steps {
            assert!(step.argv.iter().all(|a| !a.is_empty()));
        }

        let usb = inspect_usb_readiness(&DeviceWorkflowOptions {
            udid: Some(String::from("USB-1")),
            ios_version: Some(String::from("26.4")),
            package_path: Some(PathBuf::from("Build.app")),
            bundle_id: Some(String::from("com.test.UsbApp")),
            symbolicate_dir: Some(PathBuf::from("crashes")),
            usbmuxd_socket_paths: Some(Vec::new()),
            path_env: Some(OsString::new()),
            distro_family: Some(DistroFamily::Arch),
            ..DeviceWorkflowOptions::default()
        });
        assert_eq!(usb.mode, "plan_only");
        let names: Vec<&str> = usb.steps.iter().map(|s| s.step.as_str()).collect();
        assert_eq!(names, vec!["pair", "install", "launch", "symbolicate"]);
        assert!(usb.steps[0].argv.contains(&String::from("USB-1")));
        assert!(usb.steps[2].argv.contains(&String::from("com.test.UsbApp")));
        assert!(usb.notes.iter().any(|n| n.contains("iOS 26.4 uses USB")));
        for step in &usb.steps {
            assert!(step.argv.iter().all(|a| !a.is_empty()));
        }
    }
}
