//! Resumable native macOS provisioning for a resolved compatibility plan (ADR-0006).
//!
//! Re-probe and resolve the plan on each run. A placed app survives any later
//! interruption. Its verified identity and current activation state determine
//! which steps remain, so a stale report can never authorize a privileged action.
//! Live acquisition, expansion and activation await the rented-Mac spike.

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use rustix::fs::{CWD, RenameFlags, renameat_with};
use serde::Serialize;

use crate::CoreError;
use crate::apple_compat::{
    AppleVersion, InstalledXcodeSummary, MacProvisionPlan, ProvisionArtifactAction,
};
use crate::atomic::remove_dir_best_effort;
use crate::macos_host::{MACOS_PROBE_TIMEOUT_SECS, inspect_xcode_bundle};
use crate::setup::reject_if_root;
use crate::swift::run_command_bounded;

/// Only a confirmed TTY prompt or `--accept-xcode-license` grants consent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LicenseConsent {
    #[default]
    RequireExplicit,
    Accepted,
}

/// Inputs supplied by the caller after offline compatibility resolution.
#[derive(Debug)]
pub struct MacProvisionOptions {
    /// Absolute destination on the same volume as the private staging directory.
    pub applications_dir: PathBuf,
    /// Use `None` for the process UID. An explicit UID is for isolated tests.
    pub effective_uid: Option<u32>,
    /// Only true for a TTY where prompting is permitted. Always false for JSON.
    pub interactive: bool,
    /// Permission to change the system developer directory.
    pub switch_consent: bool,
    pub license_consent: LicenseConsent,
    /// Local verified image, or `None` to use `xcodebuild -downloadPlatform iOS`.
    pub runtime_dmg: Option<PathBuf>,
}

/// Read-only observations for this exact app, refreshed after placement or reuse.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MacActivationState {
    pub selected: bool,
    pub license_accepted: bool,
    pub first_launch_complete: bool,
}

/// Outcome of this run or of one recorded step. Blocking failures return errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MacProvisionStatus {
    Completed,
    ActionRequired,
}

/// Stable step identifiers in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MacProvisionStep {
    AcquireXip,
    ExpandXip,
    InspectBundle,
    VerifySignature,
    PlaceXcode,
    SelectXcode,
    AcceptLicense,
    FirstLaunch,
    RegisterRuntime,
}

/// A completed or blocked step. Skipped work is omitted.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct MacProvisionStepRecord {
    pub step: MacProvisionStep,
    pub status: MacProvisionStatus,
    /// Exact interactive remediation argv. Never includes child output or acquisition inputs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
}

/// Ordered progress with at most one record per step.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct MacProvisionReport {
    pub status: MacProvisionStatus,
    pub steps: Vec<MacProvisionStepRecord>,
}

impl MacProvisionReport {
    fn completed(&mut self, step: MacProvisionStep) {
        self.steps.push(MacProvisionStepRecord {
            step,
            status: MacProvisionStatus::Completed,
            command: None,
        });
    }

    fn require(&mut self, action: MacAdminAction<'_>) -> Result<(), CoreError> {
        let command = MacProvisionCommand::Elevated {
            action,
            non_interactive: false,
        };
        self.status = MacProvisionStatus::ActionRequired;
        self.steps.push(MacProvisionStepRecord {
            step: command.step(),
            status: self.status,
            command: Some(command.argv()?),
        });
        Ok(())
    }
}

/// The complete set of actions eligible for elevation.
#[derive(Debug, Clone, Copy)]
pub enum MacAdminAction<'a> {
    Switch(&'a Path),
    AcceptLicense,
    FirstLaunch,
}

/// Commands are passed directly as argv. No shell or caller-selected executable.
#[derive(Debug, Clone, Copy)]
pub enum MacProvisionCommand<'a> {
    /// Run as the regular user with `staging` as the working directory.
    Expand {
        archive: &'a Path,
        staging: &'a Path,
    },
    Verify(&'a Path),
    Elevated {
        action: MacAdminAction<'a>,
        non_interactive: bool,
    },
    AddRuntime(&'a Path),
    DownloadPlatform,
}

impl MacProvisionCommand<'_> {
    fn step(self) -> MacProvisionStep {
        match self {
            Self::Expand { .. } => MacProvisionStep::ExpandXip,
            Self::Verify(_) => MacProvisionStep::VerifySignature,
            Self::Elevated { action, .. } => match action {
                MacAdminAction::Switch(_) => MacProvisionStep::SelectXcode,
                MacAdminAction::AcceptLicense => MacProvisionStep::AcceptLicense,
                MacAdminAction::FirstLaunch => MacProvisionStep::FirstLaunch,
            },
            Self::AddRuntime(_) | Self::DownloadPlatform => MacProvisionStep::RegisterRuntime,
        }
    }

    /// Builds absolute executable and argument tokens, preserving spaces in paths.
    ///
    /// # Errors
    ///
    /// Rejects ambiguous paths before passing them to Apple tools or reporting them.
    pub fn argv(self) -> Result<Vec<String>, CoreError> {
        let args = match self {
            Self::Expand { archive, .. } => vec!["/usr/bin/xip", "--expand", absolute(archive)?],
            Self::Verify(app) => vec!["/usr/bin/codesign", "--verify", absolute(app)?],
            Self::AddRuntime(dmg) => {
                vec!["/usr/bin/xcrun", "simctl", "runtime", "add", absolute(dmg)?]
            }
            Self::DownloadPlatform => vec!["/usr/bin/xcodebuild", "-downloadPlatform", "iOS"],
            Self::Elevated {
                action,
                non_interactive,
            } => {
                let mut args = vec!["/usr/bin/sudo"];
                if non_interactive {
                    args.push("-n");
                }
                match action {
                    MacAdminAction::Switch(dir) => {
                        args.extend(["/usr/bin/xcode-select", "--switch", absolute(dir)?]);
                    }
                    MacAdminAction::AcceptLicense => {
                        args.extend(["/usr/bin/xcodebuild", "-license", "accept"]);
                    }
                    MacAdminAction::FirstLaunch => {
                        args.extend(["/usr/bin/xcodebuild", "-runFirstLaunch"]);
                    }
                }
                args
            }
        };
        Ok(args.into_iter().map(str::to_owned).collect())
    }
}

/// Exclusive ownership of one staging directory. Implementations clean up on drop,
/// including after a failed expansion, inspection, signature check or rename.
pub trait MacStaging {
    fn path(&self) -> &Path;

    /// Atomically place the verified `Xcode.app` on the same volume.
    ///
    /// # Errors
    ///
    /// Refuses any existing target, including an empty directory or a symlink.
    fn place(&self, target: &Path) -> Result<(), CoreError>;
}

/// Host-dependent operations. Acquisition owns any authentication, and only
/// returns a local verified Apple Artifact Store path.
pub trait MacProvisionOps {
    /// # Errors
    ///
    /// Fails when the selected archive cannot be acquired or verified.
    fn acquire_xip(&mut self, plan: &MacProvisionPlan) -> Result<PathBuf, CoreError>;

    /// Create a private sibling of the destination bundle without reusing stale paths.
    ///
    /// # Errors
    ///
    /// Fails on invalid input, collision or insufficient permissions.
    fn create_staging(
        &mut self,
        parent: &Path,
        version: &str,
    ) -> Result<Box<dyn MacStaging>, CoreError> {
        absolute(parent)?;
        validate_xcode_version(version)?;
        Ok(Box::new(StagingDir::create(parent, version)?))
    }

    /// Inspect the bundle identity and version metadata without launching Xcode.
    ///
    /// # Errors
    ///
    /// Rejects redirected directories and invalid `com.apple.dt.Xcode` bundles.
    fn inspect_bundle(&mut self, app: &Path) -> Result<InstalledXcodeSummary, CoreError> {
        for path in [
            app.to_path_buf(),
            app.join("Contents"),
            app.join("Contents/Developer"),
        ] {
            if !fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
                return Err(failure(
                    "inspect_bundle",
                    "expected an Xcode directory without symlinks",
                ));
            }
        }
        inspect_xcode_bundle(app, None)
    }

    /// # Errors
    ///
    /// Fails if the activation state for this verified app cannot be determined.
    fn activation_state(&mut self, app: &Path) -> Result<MacActivationState, CoreError>;

    /// Probe `sudo -n` with a timeout. Any uncertainty means unavailable.
    fn sudo_available(&mut self) -> bool;

    /// Execute the fixed argv and honor the working directory for expansion.
    ///
    /// # Errors
    ///
    /// Fails if the command is unavailable, times out or exits unsuccessfully.
    fn run(&mut self, command: MacProvisionCommand<'_>) -> Result<(), CoreError>;
}

/// Read-only adapter until the native provisioning spike in ADR-0006 is complete.
#[derive(Debug)]
pub struct SystemMacProvisionOps;

impl MacProvisionOps for SystemMacProvisionOps {
    fn acquire_xip(&mut self, _plan: &MacProvisionPlan) -> Result<PathBuf, CoreError> {
        Err(spike_required())
    }

    fn create_staging(
        &mut self,
        _parent: &Path,
        _version: &str,
    ) -> Result<Box<dyn MacStaging>, CoreError> {
        Err(spike_required())
    }

    fn activation_state(&mut self, _app: &Path) -> Result<MacActivationState, CoreError> {
        Err(spike_required())
    }

    fn sudo_available(&mut self) -> bool {
        let mut probe = Command::new("/usr/bin/sudo");
        probe.args(["-n", "/usr/bin/true"]);
        run_command_bounded(&mut probe, MACOS_PROBE_TIMEOUT_SECS).is_ok_and(|out| out.success)
    }

    fn run(&mut self, command: MacProvisionCommand<'_>) -> Result<(), CoreError> {
        // A full Xcode bundle can take much longer to verify than a host probe.
        const VERIFY_TIMEOUT_SECS: u64 = 300;
        if !matches!(command, MacProvisionCommand::Verify(_)) {
            return Err(spike_required());
        }
        let mut argv = command.argv()?.into_iter();
        let mut verify = Command::new(argv.next().ok_or_else(spike_required)?);
        verify.args(argv);
        if run_command_bounded(&mut verify, VERIFY_TIMEOUT_SECS).is_ok_and(|out| out.success) {
            Ok(())
        } else {
            Err(failure("codesign", "Xcode signature verification failed"))
        }
    }
}

fn spike_required() -> CoreError {
    failure(
        "macos_provision",
        "live provisioning is gated on the rented-Mac spike",
    )
}

fn failure(step: &'static str, message: &'static str) -> CoreError {
    CoreError::SetupStepFailed {
        step,
        message: message.into(),
    }
}

fn absolute(path: &Path) -> Result<&str, CoreError> {
    path.to_str()
        .filter(|s| !s.chars().any(char::is_control))
        .filter(|_| path.is_absolute())
        .filter(|_| !path.components().any(|c| c == Component::ParentDir))
        .ok_or_else(|| {
            failure(
                "macos_provision",
                "expected an absolute local path without traversal",
            )
        })
}

fn validate_xcode_version(version: &str) -> Result<(), CoreError> {
    if version.len() > crate::VERSION_LEN_MAX
        || AppleVersion::parse(version).is_none()
        || version.trim() != version
    {
        return Err(failure("macos_provision", "invalid Xcode version"));
    }
    Ok(())
}

/// Executes a resolved plan, stopping before any dependent work on a blocked step.
///
/// # Errors
///
/// Refuses root before touching host state. Invalid plans, acquisition failures,
/// unsafe staging, failed verification and failed commands stop the run immediately.
pub fn provision_macos(
    plan: &MacProvisionPlan,
    options: &MacProvisionOptions,
    ops: &mut dyn MacProvisionOps,
) -> Result<MacProvisionReport, CoreError> {
    reject_if_root(options.effective_uid)?;
    let host = AppleVersion::parse(&plan.host_macos)
        .ok_or_else(|| failure("macos_provision", "invalid host macOS version"))?;
    validate_xcode_version(&plan.selected_xcode_version)?;
    if plan.runtime_action == ProvisionArtifactAction::DownloadAndInstall
        && let Some(dmg) = &options.runtime_dmg
    {
        absolute(dmg)?;
    }
    let mut report = MacProvisionReport {
        status: MacProvisionStatus::Completed,
        steps: Vec::new(),
    };
    let app = match (plan.xcode_action, plan.reused_xcode_path.as_deref()) {
        (ProvisionArtifactAction::ReuseInstalled, Some(app)) => {
            verify_xcode(plan, host, app, ops, &mut report)?;
            app.to_path_buf()
        }
        (ProvisionArtifactAction::DownloadAndInstall, None) => {
            install_xcode(plan, host, &options.applications_dir, ops, &mut report)?
        }
        _ => return Err(failure("macos_provision", "inconsistent Xcode reuse plan")),
    };
    configure_xcode(&app, options, ops, &mut report)?;
    if report.status == MacProvisionStatus::Completed
        && plan.runtime_action == ProvisionArtifactAction::DownloadAndInstall
    {
        let command = options.runtime_dmg.as_deref().map_or(
            MacProvisionCommand::DownloadPlatform,
            MacProvisionCommand::AddRuntime,
        );
        execute(command, ops, &mut report)?;
    }
    Ok(report)
}

/// Ownership starts only after an exclusive mkdir. A colliding path is never removed.
struct StagingDir(PathBuf);

impl StagingDir {
    fn create(parent: &Path, version: &str) -> Result<Self, CoreError> {
        let pid = std::process::id();
        let path = parent.join(format!(".xtoolbox-staging-{version}-{pid}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|err| CoreError::io("create private Xcode staging directory", &path, &err))?;
        Ok(Self(path))
    }
}

impl MacStaging for StagingDir {
    fn path(&self) -> &Path {
        &self.0
    }

    fn place(&self, target: &Path) -> Result<(), CoreError> {
        let source = self.path().join("Xcode.app");
        renameat_with(CWD, &source, CWD, target, RenameFlags::NOREPLACE).map_err(|err| {
            CoreError::io(
                "place Xcode without replacing an existing app",
                target,
                &err.into(),
            )
        })
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        remove_dir_best_effort(&self.0);
    }
}

fn install_xcode(
    plan: &MacProvisionPlan,
    host: AppleVersion,
    parent: &Path,
    ops: &mut dyn MacProvisionOps,
    report: &mut MacProvisionReport,
) -> Result<PathBuf, CoreError> {
    absolute(parent)?;
    let archive = ops.acquire_xip(plan).map_err(|_| {
        failure(
            "acquire_xip",
            "could not acquire the selected Xcode archive",
        )
    })?;
    absolute(&archive)?;
    report.completed(MacProvisionStep::AcquireXip);
    let version = &plan.selected_xcode_version;
    let staging = ops.create_staging(parent, version)?;
    execute(
        MacProvisionCommand::Expand {
            archive: &archive,
            staging: staging.path(),
        },
        ops,
        report,
    )?;
    let source = staging.path().join("Xcode.app");
    verify_xcode(plan, host, &source, ops, report)?;
    let target = parent.join(format!("Xcode-{version}.app"));
    staging.place(&target)?;
    report.completed(MacProvisionStep::PlaceXcode);
    Ok(target)
}

fn verify_xcode(
    plan: &MacProvisionPlan,
    host: AppleVersion,
    app: &Path,
    ops: &mut dyn MacProvisionOps,
    report: &mut MacProvisionReport,
) -> Result<(), CoreError> {
    absolute(app)?;
    let bundle = ops.inspect_bundle(app)?;
    let minimum = AppleVersion::parse(&bundle.min_macos)
        .ok_or_else(|| failure("inspect_bundle", "invalid LSMinimumSystemVersion"))?;
    if minimum.triple() > host.triple() {
        return Err(failure(
            "inspect_bundle",
            "Xcode LSMinimumSystemVersion exceeds host macOS",
        ));
    }
    if bundle.version != plan.selected_xcode_version
        || (plan.selected_xcode_build != "unverified" && bundle.build != plan.selected_xcode_build)
    {
        return Err(failure(
            "inspect_bundle",
            "Xcode version or build differs from the plan",
        ));
    }
    report.completed(MacProvisionStep::InspectBundle);
    execute(MacProvisionCommand::Verify(app), ops, report)
}

fn configure_xcode(
    app: &Path,
    options: &MacProvisionOptions,
    ops: &mut dyn MacProvisionOps,
    report: &mut MacProvisionReport,
) -> Result<(), CoreError> {
    let state = ops.activation_state(app).map_err(|_| {
        failure(
            "activation_state",
            "could not determine Xcode activation state",
        )
    })?;
    let developer = app.join("Contents/Developer");
    let pending = [
        (!state.selected).then_some(MacAdminAction::Switch(&developer)),
        (!state.license_accepted).then_some(MacAdminAction::AcceptLicense),
        (!state.first_launch_complete).then_some(MacAdminAction::FirstLaunch),
    ];
    let mut sudo_available = None;
    for action in pending.into_iter().flatten() {
        let consent = match action {
            MacAdminAction::Switch(_) => options.switch_consent,
            MacAdminAction::AcceptLicense => options.license_consent == LicenseConsent::Accepted,
            MacAdminAction::FirstLaunch => true,
        };
        if !options.interactive && !*sudo_available.get_or_insert_with(|| ops.sudo_available()) {
            report.require(action)?;
            continue;
        }
        if !consent {
            return report.require(action);
        }
        let command = MacProvisionCommand::Elevated {
            action,
            non_interactive: !options.interactive,
        };
        execute(command, ops, report)?;
    }
    Ok(())
}

fn execute(
    command: MacProvisionCommand<'_>,
    ops: &mut dyn MacProvisionOps,
    report: &mut MacProvisionReport,
) -> Result<(), CoreError> {
    // Child errors may contain private paths, URLs or authentication diagnostics.
    ops.run(command).map_err(|_| match command {
        MacProvisionCommand::Expand { .. } => failure("expand_xip", "Xcode expansion failed"),
        MacProvisionCommand::Verify(_) => {
            failure("codesign", "Xcode signature verification failed")
        }
        MacProvisionCommand::Elevated { .. } => {
            failure("activate_xcode", "Xcode activation failed")
        }
        MacProvisionCommand::AddRuntime(_) | MacProvisionCommand::DownloadPlatform => failure(
            "register_runtime",
            "iOS Simulator runtime installation failed",
        ),
    })?;
    report.completed(command.step());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apple_compat::{
        CompatEvidence, InstalledRuntimeSummary, MacHostFacts, MacSetupRequest,
        bundled_compat_matrix, resolve_macos_plan,
    };
    use tempfile::TempDir;

    const LICENSE: [&str; 4] = ["/usr/bin/sudo", "/usr/bin/xcodebuild", "-license", "accept"];
    const LAUNCH: [&str; 3] = ["/usr/bin/sudo", "/usr/bin/xcodebuild", "-runFirstLaunch"];

    fn plan(version: &str, installed: &[InstalledXcodeSummary], ready: bool) -> MacProvisionPlan {
        let host = MacHostFacts {
            macos_version: "26.4".into(),
            macos_build: "25E210".into(),
            physical_arch: "arm64".into(),
            running_under_rosetta: false,
            available_disk_bytes: None,
        };
        let runtime = InstalledRuntimeSummary {
            platform: "iOS".into(),
            version: "26.5".into(),
            build: "23F77".into(),
            ready,
        };
        let request = MacSetupRequest {
            xcode_version: Some(version.into()),
            ios_runtime: Some("26.5".into()),
            allow_unverified: version == "26.9",
        };
        resolve_macos_plan(
            &bundled_compat_matrix().unwrap(),
            &host,
            installed,
            &[runtime],
            &request,
        )
        .unwrap()
    }

    fn options(dir: &TempDir) -> MacProvisionOptions {
        MacProvisionOptions {
            applications_dir: dir.path().to_path_buf(),
            effective_uid: Some(501),
            interactive: false,
            switch_consent: true,
            license_consent: LicenseConsent::Accepted,
            runtime_dmg: Some(dir.path().join("private runtime.dmg")),
        }
    }

    struct MockMacProvisionOps {
        calls: Vec<Vec<String>>,
        state: MacActivationState,
        sudo: bool,
        fail: Option<MacProvisionStep>,
        bundle_id: &'static str,
        minimum: &'static str,
        version: String,
    }

    impl Default for MockMacProvisionOps {
        fn default() -> Self {
            Self {
                calls: Vec::new(),
                state: MacActivationState::default(),
                sudo: true,
                fail: None,
                bundle_id: "com.apple.dt.Xcode",
                minimum: "26.4.0",
                version: "26.6".into(),
            }
        }
    }

    impl MockMacProvisionOps {
        fn write_bundle(&self, app: &Path) {
            let contents = app.join("Contents");
            let sdk = contents.join(
                "Developer/Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator26.5.sdk",
            );
            fs::create_dir_all(&sdk).unwrap();
            fs::write(
                sdk.join("SDKSettings.plist"),
                "<plist><dict><key>Version</key><string>26.5</string></dict></plist>",
            )
            .unwrap();
            let plist = format!(
                "<plist><dict>\
                 <key>CFBundleIdentifier</key><string>{}</string>\
                 <key>LSMinimumSystemVersion</key><string>{}</string>\
                 <key>CFBundleShortVersionString</key><string>{}</string>\
                 <key>DTXcodeBuild</key><string>17F113</string></dict></plist>",
                self.bundle_id, self.minimum, self.version
            );
            fs::write(contents.join("Info.plist"), plist).unwrap();
        }

        fn check(&self, step: MacProvisionStep) -> Result<(), CoreError> {
            if self.fail == Some(step) {
                return Err(CoreError::SetupStepFailed {
                    step: "mock",
                    message: "secret child diagnostic".into(),
                });
            }
            Ok(())
        }
    }

    impl MacProvisionOps for MockMacProvisionOps {
        fn acquire_xip(&mut self, plan: &MacProvisionPlan) -> Result<PathBuf, CoreError> {
            self.calls.push(vec!["acquire".into()]);
            self.version.clone_from(&plan.selected_xcode_version);
            self.check(MacProvisionStep::AcquireXip)?;
            Ok("/store/private.xip".into())
        }

        fn activation_state(&mut self, _app: &Path) -> Result<MacActivationState, CoreError> {
            self.calls.push(vec!["state".into()]);
            Ok(self.state)
        }

        fn sudo_available(&mut self) -> bool {
            self.calls.push(vec!["probe".into()]);
            self.sudo
        }

        fn run(&mut self, command: MacProvisionCommand<'_>) -> Result<(), CoreError> {
            self.calls.push(command.argv()?);
            if let MacProvisionCommand::Expand { staging, .. } = command {
                self.write_bundle(&staging.join("Xcode.app"));
            }
            self.check(command.step())?;
            if let MacProvisionCommand::Elevated { action, .. } = command {
                match action {
                    MacAdminAction::Switch(_) => self.state.selected = true,
                    MacAdminAction::AcceptLicense => self.state.license_accepted = true,
                    MacAdminAction::FirstLaunch => self.state.first_launch_complete = true,
                }
            }
            Ok(())
        }
    }

    fn staging(dir: &TempDir, version: &str) -> PathBuf {
        dir.path().join(format!(
            ".xtoolbox-staging-{version}-{}",
            std::process::id()
        ))
    }

    fn switch(dir: &TempDir) -> Vec<String> {
        vec![
            "/usr/bin/sudo".into(),
            "/usr/bin/xcode-select".into(),
            "--switch".into(),
            dir.path()
                .join("Xcode-26.6.app/Contents/Developer")
                .display()
                .to_string(),
        ]
    }

    fn assert_activation_and_runtime(ops: &MockMacProvisionOps, dir: &TempDir) {
        assert_eq!(ops.calls[3], ["state"]);
        assert_eq!(ops.calls[4], ["probe"]);
        let mut selection = switch(dir);
        selection.insert(1, "-n".into());
        assert_eq!(ops.calls[5], selection);
        assert_eq!(
            ops.calls[6],
            [
                "/usr/bin/sudo",
                "-n",
                "/usr/bin/xcodebuild",
                "-license",
                "accept"
            ]
        );
        assert_eq!(
            ops.calls[7],
            [
                "/usr/bin/sudo",
                "-n",
                "/usr/bin/xcodebuild",
                "-runFirstLaunch"
            ]
        );
        assert_eq!(
            ops.calls[8],
            [
                "/usr/bin/xcrun",
                "simctl",
                "runtime",
                "add",
                dir.path().join("private runtime.dmg").to_str().unwrap()
            ]
        );
        assert_eq!(ops.calls.len(), 9);
    }

    #[test]
    fn fresh_mac_expands_verifies_places_then_configures_and_adds_runtime() {
        let dir = TempDir::new().unwrap();
        let mut ops = MockMacProvisionOps::default();
        let report = provision_macos(&plan("26.6", &[], false), &options(&dir), &mut ops).unwrap();
        assert_eq!(report.status, MacProvisionStatus::Completed);
        assert_eq!(
            report.steps.iter().map(|r| r.step).collect::<Vec<_>>(),
            [
                MacProvisionStep::AcquireXip,
                MacProvisionStep::ExpandXip,
                MacProvisionStep::InspectBundle,
                MacProvisionStep::VerifySignature,
                MacProvisionStep::PlaceXcode,
                MacProvisionStep::SelectXcode,
                MacProvisionStep::AcceptLicense,
                MacProvisionStep::FirstLaunch,
                MacProvisionStep::RegisterRuntime,
            ]
        );
        assert_eq!(ops.calls[0], ["acquire"]);
        assert_eq!(
            ops.calls[1],
            ["/usr/bin/xip", "--expand", "/store/private.xip"]
        );
        let staged = staging(&dir, "26.6");
        assert_eq!(
            ops.calls[2],
            [
                "/usr/bin/codesign",
                "--verify",
                staged.join("Xcode.app").to_str().unwrap()
            ]
        );
        assert!(!staged.exists());
        assert!(
            dir.path()
                .join("Xcode-26.6.app/Contents/Info.plist")
                .is_file()
        );
        assert_activation_and_runtime(&ops, &dir);
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("private"));
        assert!(json.contains("register_runtime"));
    }

    #[test]
    fn installed_and_ready_skips_acquisition_elevation_and_runtime() {
        let dir = TempDir::new().unwrap();
        let mut ops = MockMacProvisionOps::default();
        let app = dir.path().join("Xcode.app");
        ops.write_bundle(&app);
        ops.state = MacActivationState {
            selected: true,
            license_accepted: true,
            first_launch_complete: true,
        };
        let installed = inspect_xcode_bundle(&app, None).unwrap();
        let reuse = plan("26.6", &[installed], true);
        assert!(!reuse.need_apple_auth);
        let mut settings = options(&dir);
        settings.license_consent = LicenseConsent::RequireExplicit;
        let report = provision_macos(&reuse, &settings, &mut ops).unwrap();
        assert_eq!(report.status, MacProvisionStatus::Completed);
        assert_eq!(
            ops.calls[0],
            ["/usr/bin/codesign", "--verify", app.to_str().unwrap()]
        );
        assert_eq!(ops.calls[1], ["state"]);
        assert_eq!(ops.calls.len(), 2);
        assert!(!dir.path().join("Xcode-26.6.app").exists());
    }

    #[test]
    fn root_guard_precedes_validation_and_every_operation() {
        let dir = TempDir::new().unwrap();
        let mut settings = options(&dir);
        settings.effective_uid = Some(0);
        let mut ops = MockMacProvisionOps::default();
        let mut fresh = plan("26.6", &[], false);
        fresh.selected_xcode_version = "../escape".into();
        let err = provision_macos(&fresh, &settings, &mut ops).unwrap_err();
        assert!(matches!(
            err,
            CoreError::SetupStepFailed {
                step: "root_guard",
                ..
            }
        ));
        settings.effective_uid = Some(501);
        assert!(provision_macos(&fresh, &settings, &mut ops).is_err());
        assert_eq!(ops.calls.len(), 0);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn placement_never_replaces_an_existing_empty_directory() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("Xcode-26.6.app");
        fs::create_dir(&target).unwrap();
        let mut ops = MockMacProvisionOps::default();
        let err = provision_macos(&plan("26.6", &[], false), &options(&dir), &mut ops).unwrap_err();
        assert!(err.to_string().contains("place"));
        assert_eq!(fs::read_dir(target).unwrap().count(), 0);
        assert!(!staging(&dir, "26.6").exists());
        assert_eq!(ops.calls.len(), 3);
    }

    #[test]
    fn foreign_staging_directory_is_never_claimed_or_cleaned() {
        let dir = TempDir::new().unwrap();
        let marker = staging(&dir, "26.6").join("owned-by-another-run");
        fs::create_dir_all(&marker).unwrap();
        let mut ops = MockMacProvisionOps::default();
        assert!(provision_macos(&plan("26.6", &[], false), &options(&dir), &mut ops).is_err());
        assert!(marker.exists());
        assert_eq!(ops.calls.len(), 1);
    }

    #[test]
    fn unverified_plan_still_enforces_bundle_identity_and_minimum() {
        let dir = TempDir::new().unwrap();
        let unverified = plan("26.9", &[], false);
        assert_eq!(unverified.evidence, CompatEvidence::Unverified);
        for (bundle_id, minimum) in [
            ("com.apple.dt.Xcode", "26.4.1"),
            ("com.apple.dt.Xcode", "invalid"),
            ("com.example.Other", "26.2"),
        ] {
            let mut ops = MockMacProvisionOps {
                bundle_id,
                minimum,
                ..Default::default()
            };
            assert!(provision_macos(&unverified, &options(&dir), &mut ops).is_err());
            assert_eq!(ops.calls.len(), 2);
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn failed_expansion_or_signature_check_cleans_staging_and_redacts_output() {
        let dir = TempDir::new().unwrap();
        for step in [
            MacProvisionStep::ExpandXip,
            MacProvisionStep::VerifySignature,
        ] {
            let mut ops = MockMacProvisionOps {
                fail: Some(step),
                ..Default::default()
            };
            let err =
                provision_macos(&plan("26.6", &[], false), &options(&dir), &mut ops).unwrap_err();
            assert!(!err.to_string().contains("secret"));
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
            assert!(ops.calls.len() <= 3);
        }
    }

    #[test]
    fn explicit_consent_is_required_and_rerun_resumes_without_reexpanding() {
        let dir = TempDir::new().unwrap();
        let mut settings = options(&dir);
        settings.license_consent = LicenseConsent::RequireExplicit;
        let mut ops = MockMacProvisionOps::default();
        let first = provision_macos(&plan("26.6", &[], false), &settings, &mut ops).unwrap();
        assert_eq!(first.status, MacProvisionStatus::ActionRequired);
        assert_eq!(
            first.steps.last().unwrap().command.as_ref().unwrap(),
            &LICENSE
        );
        assert!(ops.state.selected);
        assert!(!ops.state.license_accepted);
        assert_eq!(ops.calls.len(), 6);
        let installed = inspect_xcode_bundle(&dir.path().join("Xcode-26.6.app"), None).unwrap();
        ops.calls.clear();
        settings.license_consent = LicenseConsent::Accepted;
        settings.runtime_dmg = None;
        let resumed =
            provision_macos(&plan("26.6", &[installed], false), &settings, &mut ops).unwrap();
        assert_eq!(resumed.status, MacProvisionStatus::Completed);
        assert_eq!(ops.calls.len(), 6);
        assert_eq!(
            ops.calls[3],
            [
                "/usr/bin/sudo",
                "-n",
                "/usr/bin/xcodebuild",
                "-license",
                "accept"
            ]
        );
        assert_eq!(
            ops.calls[5],
            ["/usr/bin/xcodebuild", "-downloadPlatform", "iOS"]
        );
    }

    #[test]
    fn unavailable_passwordless_sudo_reports_exact_outstanding_commands() {
        let dir = TempDir::new().unwrap();
        let mut ops = MockMacProvisionOps {
            sudo: false,
            ..Default::default()
        };
        let report = provision_macos(&plan("26.6", &[], false), &options(&dir), &mut ops).unwrap();
        assert_eq!(report.status, MacProvisionStatus::ActionRequired);
        assert_eq!(ops.calls.len(), 5);
        assert_eq!(ops.calls.last().unwrap(), &["probe"]);
        let commands: Vec<_> = report
            .steps
            .iter()
            .filter_map(|r| r.command.as_ref())
            .collect();
        assert_eq!(commands.len(), 3);
        assert_eq!(commands[0], &switch(&dir));
        assert_eq!(commands[1], &LICENSE);
        assert_eq!(commands[2], &LAUNCH);
        assert!(
            serde_json::to_string(&report)
                .unwrap()
                .contains("action_required")
        );
    }

    #[test]
    fn interactive_mode_does_not_imply_switch_or_license_consent() {
        let dir = TempDir::new().unwrap();
        let mut settings = options(&dir);
        settings.interactive = true;
        settings.switch_consent = false;
        let mut ops = MockMacProvisionOps::default();
        let report = provision_macos(&plan("26.6", &[], false), &settings, &mut ops).unwrap();
        assert_eq!(report.status, MacProvisionStatus::ActionRequired);
        assert_eq!(report.steps.last().unwrap().command, Some(switch(&dir)));
        assert_eq!(ops.calls.len(), 4);
        assert!(!ops.state.selected);
    }

    #[test]
    fn rejects_invalid_runtime_path_before_acquisition_but_ignores_it_on_reuse() {
        let dir = TempDir::new().unwrap();
        let mut settings = options(&dir);
        settings.runtime_dmg = Some("../private.dmg".into());
        let mut ops = MockMacProvisionOps::default();
        assert!(provision_macos(&plan("26.6", &[], false), &settings, &mut ops).is_err());
        assert_eq!(ops.calls.len(), 0);
        let report = provision_macos(&plan("26.6", &[], true), &settings, &mut ops).unwrap();
        assert_eq!(report.status, MacProvisionStatus::Completed);
        assert_eq!(
            report.steps.last().unwrap().step,
            MacProvisionStep::FirstLaunch
        );
    }

    #[test]
    fn reused_bundle_changed_since_planning_never_reaches_activation() {
        let dir = TempDir::new().unwrap();
        let mut ops = MockMacProvisionOps::default();
        let app = dir.path().join("Xcode.app");
        ops.write_bundle(&app);
        let installed = inspect_xcode_bundle(&app, None).unwrap();
        let reuse = plan("26.6", &[installed], false);
        ops.version = "26.3".into();
        ops.write_bundle(&app);
        assert!(provision_macos(&reuse, &options(&dir), &mut ops).is_err());
        assert_eq!(ops.calls.len(), 0);
    }

    #[test]
    fn interactive_switch_does_not_grant_license_consent() {
        let dir = TempDir::new().unwrap();
        let mut settings = options(&dir);
        settings.interactive = true;
        settings.license_consent = LicenseConsent::RequireExplicit;
        let mut ops = MockMacProvisionOps::default();
        let report = provision_macos(&plan("26.6", &[], false), &settings, &mut ops).unwrap();
        assert_eq!(report.status, MacProvisionStatus::ActionRequired);
        assert_eq!(
            report.steps.last().unwrap().command.as_ref().unwrap(),
            &LICENSE
        );
        assert_eq!(ops.calls.len(), 5);
        assert_eq!(ops.calls[4], switch(&dir));
        assert!(!ops.state.license_accepted);
    }

    #[test]
    fn system_adapter_does_not_stage_or_run_mutations() {
        let dir = TempDir::new().unwrap();
        let mut ops = SystemMacProvisionOps;
        assert!(provision_macos(&plan("26.6", &[], false), &options(&dir), &mut ops).is_err());
        assert!(ops.create_staging(dir.path(), "26.6").is_err());
        assert!(ops.run(MacProvisionCommand::DownloadPlatform).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
