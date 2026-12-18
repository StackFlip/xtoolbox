//! RPC operations shared by the socket, MCP and Hub transports.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::apple_auth::{CookiePresence, KeyringProbeEnv, probe_keyring_availability};
use crate::apple_store::{ImportOptions, import_artifact, inspect_artifact, remove_artifact};
use crate::codesign::verify_app_distribution_signature;
use crate::command_schema::{SchemaFieldType, SchemaObject, find_by_rpc_method};
use crate::config::ToolboxConfig;
use crate::dev_onboarding::{
    DeviceWorkflowOptions, OnboardingEnvSnapshot, inspect_usb_readiness, symbolicate_ips_report,
};
use crate::installer::{plan_updates, rollback_component};
use crate::manifest::{
    ComponentId, PRODUCTION_MINISIGN_PUBKEY, is_valid_sha256_hex, load_cached_manifest,
};
use crate::paths::{
    ENV_XTOOLBOX_CACHE_DIR, ENV_XTOOLBOX_CONFIG_DIR, ENV_XTOOLBOX_DATA_DIR, ENV_XTOOLBOX_HOME,
    ENV_XTOOLBOX_STATE_DIR, ToolboxPaths,
};
use crate::rpc::{
    RPC_COMMAND_TIMEOUT, RPC_RESPONSE_BYTES_MAX, components_summary, require_str_param,
    rpc_command_output, run_simctl_checked,
};
use crate::update_check::load_update_check_record;
use crate::upload::ipa::{IpaError, SignaturePolicy, inspect_ipa};
use crate::xsim::build_xsim_command;
use crate::{CoreError, TOOLBOX_VERSION, validate_version_str};

type Failure = (&'static str, String);
type Reply = Result<Value, Failure>;

// Limit each operand to a Linux pathname and bound the number of Mach-O files opened per call.
const ARG_BYTES_MAX: usize = 4096;
const BINARIES_MAX: usize = 64;

fn invalid(message: &str) -> Failure {
    ("invalid_request", message.to_owned())
}

fn failed(message: &str) -> Failure {
    ("internal_error", message.to_owned())
}

fn encode(value: impl Serialize) -> Reply {
    serde_json::to_value(value).map_err(|_| failed("cannot encode command result"))
}

pub(crate) fn safe_id(id: &Value) -> bool {
    id.is_null() || id.is_number() || id.as_str().is_some_and(|s| !credential_text(s))
}

pub(crate) fn credential_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "password",
        "private_key",
        "token",
        "secret",
        "jwt",
        "myacinfo",
        "itctx",
        "adcdownloadauth",
        "authorization",
        "bearer",
        "cookie",
        "pem",
    ]
    .iter()
    .any(|key| lower == *key || lower.strip_suffix(key).is_some_and(|s| s.ends_with('_')))
}

pub(crate) fn credential_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "-----begin ",
        "bearer ",
        "bearer\t",
        "myacinfo=",
        "itctx=",
        "adcdownloadauth=",
        "password=",
        "x-amz-signature=",
        "x-goog-signature=",
        "token=",
        "authorization:",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
        || text.split_once("://").is_some_and(|(_, rest)| {
            rest.split(['/', '?', '#'])
                .next()
                .is_some_and(|authority| authority.contains('@'))
        })
        || text
            .split("eyJ")
            .skip(1)
            .any(|part| part.matches('.').take(2).count() == 2)
}

// Inspect decoded strings, including escaped JSON and nested values returned by external tools.
pub(crate) fn contains_credentials(value: &Value) -> bool {
    let mut remaining = vec![value];
    for _ in 0..RPC_RESPONSE_BYTES_MAX {
        let Some(item) = remaining.pop() else {
            return false;
        };
        match item {
            Value::String(text) if credential_text(text) => return true,
            Value::Array(items) => remaining.extend(items),
            Value::Object(fields) => {
                for (key, field) in fields {
                    if credential_name(key) || credential_text(key) {
                        return true;
                    }
                    remaining.push(field);
                }
            }
            _ => {}
        }
    }
    true
}

fn safe_operand(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= ARG_BYTES_MAX
        && text.trim() == text
        && !text.starts_with('-')
        && !text.chars().any(char::is_control)
}

fn validate_params(schema: SchemaObject, params: &Value) -> Result<(), Failure> {
    if !params.is_null() {
        let fields = params
            .as_object()
            .ok_or_else(|| invalid("params must be an object"))?;
        if fields
            .keys()
            .any(|key| !schema.properties.iter().any(|prop| prop.name == key))
        {
            return Err(invalid("unknown command parameter"));
        }
    }
    for prop in schema.properties {
        let Some(value) = params.get(prop.name) else {
            if prop.required {
                return Err(invalid(&format!(
                    "missing required parameter '{}'",
                    prop.name
                )));
            }
            continue;
        };
        let valid = match prop.field_type {
            SchemaFieldType::String => value.as_str().is_some_and(|s| {
                safe_operand(s) && (prop.enum_values.is_empty() || prop.enum_values.contains(&s))
            }),
            SchemaFieldType::Boolean => value.is_boolean(),
            SchemaFieldType::StringArray => value.as_array().is_some_and(|items| {
                items.len() <= BINARIES_MAX
                    && items.iter().all(|v| v.as_str().is_some_and(safe_operand))
            }),
            _ => false,
        };
        if !valid {
            return Err(invalid(&format!("invalid parameter '{}'", prop.name)));
        }
    }
    if let Some(version) = string(params, "version") {
        validate_version_str(version).map_err(|_| invalid("invalid version"))?;
    }
    Ok(())
}

fn string<'a>(params: &'a Value, key: &str) -> Option<&'a str> {
    params.get(key).and_then(Value::as_str)
}

fn flag(params: &Value, key: &str) -> bool {
    params.get(key).and_then(Value::as_bool).unwrap_or(false)
}

pub(crate) fn dispatch(paths: &ToolboxPaths, method: &str, params: &Value) -> Reply {
    let unknown = || ("method_not_found", String::from("unknown RPC method"));
    let desc = find_by_rpc_method(method).ok_or_else(unknown)?;
    validate_params(desc.params_schema, params)?;
    match method {
        "components.rollback" => rollback(paths, component(params)?),
        "components.pin" => pin(paths, component(params)?, params),
        "components.update_check" => update_check(paths),
        "components.install" | "components.update" | "sim.run" => {
            run_toolbox(&mut toolbox_command(paths, method, params)?)
        }
        "sim.list_devicetypes" => crate::rpc::list_device_types(paths),
        "sim.create" => create(paths, params),
        "sim.delete" | "sim.erase" | "sim.screenshot" => sim_action(paths, method, params),
        "sim.viewer" => viewer(paths, require_str_param(params, "device")?),
        "apple.status" => apple_status(string(params, "account")),
        "apple.import" => import(paths, params),
        "apple.remove" => remove(paths, require_str_param(params, "sha256")?),
        "device.usb" => encode(inspect_usb_readiness(&DeviceWorkflowOptions {
            path_env: OnboardingEnvSnapshot::from_process().path,
            ..DeviceWorkflowOptions::default()
        })),
        "symbolicate" => symbolicate(params),
        "sign.verify" => verify(Path::new(require_str_param(params, "path")?)),
        "upload.preflight" => preflight(params),
        _ => Err(unknown()),
    }
}

fn component(params: &Value) -> Result<ComponentId, Failure> {
    ComponentId::parse(require_str_param(params, "component")?)
        .ok_or_else(|| invalid("invalid component"))
}

fn config(paths: &ToolboxPaths) -> Result<ToolboxConfig, Failure> {
    ToolboxConfig::load(paths).map_err(|_| failed("cannot read Toolbox configuration"))
}

fn rollback(paths: &ToolboxPaths, component: ComponentId) -> Reply {
    // Use the same locked store rollback and Swift selection as the CLI.
    let outcome =
        rollback_component(paths, &config(paths)?, component).map_err(|err| match err {
            CoreError::NoRollbackTarget { .. } => failed("no previous version recorded"),
            _ => failed("cannot restore the previous component version"),
        })?;
    Ok(json!({
        "component": component,
        "rolled_back": true,
        "restored_version": outcome.restored_version,
        "displaced_version": outcome.displaced_version,
    }))
}

fn pin(paths: &ToolboxPaths, component: ComponentId, params: &Value) -> Reply {
    let version = string(params, "version");
    if flag(params, "unset") == version.is_some() {
        return Err(invalid("supply either version or unset=true"));
    }
    let mut config = config(paths)?;
    if let Some(version) = version {
        config
            .pin(component, version)
            .map_err(|_| invalid("invalid version"))?;
    } else {
        config.unpin(component);
    }
    config
        .save(paths)
        .map_err(|_| failed("cannot save component pin"))?;
    Ok(json!({"component": component, "pinned": config.pinned_version(component)}))
}

fn update_check(paths: &ToolboxPaths) -> Reply {
    let config = config(paths)?;
    let mut summary =
        components_summary(paths, &config).map_err(|_| failed("cannot inspect component store"))?;
    let record =
        load_update_check_record(paths).map_err(|_| failed("cannot read cached update check"))?;
    let manifest = load_cached_manifest(paths, PRODUCTION_MINISIGN_PUBKEY, false)
        .map_err(|_| failed("cannot verify cached manifest"))?;
    let updates = manifest
        .filter(|m| m.channel == config.effective_channel(TOOLBOX_VERSION))
        .map(|m| plan_updates(paths, &config, &m, &[], false))
        .transpose()
        .map_err(|_| failed("cannot plan cached updates"))?;
    let fields = summary
        .as_object_mut()
        .ok_or_else(|| failed("invalid component summary"))?;
    fields.insert("cached_update_check".into(), encode(record)?);
    fields.insert("updates".into(), encode(updates)?);
    Ok(summary)
}

// Only upload preflight needs to know whether ASC credentials exist.
pub(crate) fn strip_upload_credentials(cmd: &mut Command) {
    for key in [
        "ASC_KEY_ID",
        "ASC_ISSUER_ID",
        "ASC_PRIVATE_KEY_PATH",
        "ASC_MYACINFO",
        "ASC_ITCTX",
    ] {
        cmd.env_remove(key);
    }
}

fn toolbox_command(paths: &ToolboxPaths, method: &str, params: &Value) -> Result<Command, Failure> {
    let exe = std::env::current_exe().map_err(|_| failed("cannot locate Toolbox executable"))?;
    let mut cmd = Command::new(exe);
    strip_upload_credentials(&mut cmd);
    match method {
        "components.install" => {
            cmd.args(["install", require_str_param(params, "component")?]);
            cmd.args(string(params, "version"));
        }
        "components.update" => {
            cmd.arg("update").args(string(params, "component"));
            if flag(params, "check") {
                cmd.arg("--check");
            }
        }
        "sim.run" => {
            cmd.args(run_args(params)?);
        }
        _ => return Err(invalid("unknown Toolbox command")),
    }
    cmd.arg("--json");
    // Resolved overrides are authoritative even when the process inherited a different home.
    cmd.env_remove(ENV_XTOOLBOX_HOME);
    let home = [
        (paths.data_dir(), "data"),
        (paths.state_dir(), "state"),
        (paths.config_dir(), "config"),
        (paths.cache_dir(), "cache"),
    ]
    .into_iter()
    .find_map(|(path, name)| path.parent().filter(|_| path.ends_with(name)));
    if let Some(root) = home {
        cmd.env(ENV_XTOOLBOX_HOME, root);
    }
    cmd.env(ENV_XTOOLBOX_DATA_DIR, paths.data_dir())
        .env(ENV_XTOOLBOX_CONFIG_DIR, paths.config_dir())
        .env(ENV_XTOOLBOX_CACHE_DIR, paths.cache_dir())
        .env(ENV_XTOOLBOX_STATE_DIR, paths.state_dir());
    Ok(cmd)
}

fn run_toolbox(cmd: &mut Command) -> Reply {
    let output = rpc_command_output(cmd, RPC_COMMAND_TIMEOUT)
        .map_err(|_| failed("Toolbox subprocess failed or exceeded its limits"))?;
    if !output.status.success() {
        return Err(failed("Toolbox command failed"));
    }
    serde_json::from_slice(&output.stdout).map_err(|_| failed("invalid Toolbox JSON response"))
}

fn run_args(params: &Value) -> Result<Vec<&str>, Failure> {
    let mut args = vec!["run", "--app", require_str_param(params, "app_path")?];
    if let Some(device) = string(params, "device") {
        args.extend(["--device", device]);
    }
    if flag(params, "terminate_existing") {
        args.push("--terminate-existing");
    }
    if let Some(url) = string(params, "open_url") {
        args.extend(["--open-url", url]);
    }
    if let Some(path) = string(params, "screenshot_path") {
        args.extend(["--screenshot", path]);
    }
    if flag(params, "dry_run") {
        args.push("--dry-run");
    }
    Ok(args)
}

fn create(paths: &ToolboxPaths, params: &Value) -> Reply {
    let name = require_str_param(params, "name")?;
    let device_type =
        string(params, "device_type").unwrap_or(crate::rpc::DEFAULT_SIM_DEVICE_TYPE_ID);
    let runtime = string(params, "runtime");
    let mut args = vec!["create", name, device_type];
    args.extend(runtime);
    let output = run_simctl_checked(paths, &args).map_err(|_| failed("simctl create failed"))?;
    let udid = std::str::from_utf8(&output)
        .ok()
        .and_then(|text| {
            text.lines()
                .rev()
                .map(str::trim)
                .find(|line| !line.is_empty())
        })
        .filter(|line| safe_operand(line) && !line.contains(char::is_whitespace))
        .ok_or_else(|| failed("simctl create returned no device identifier"))?;
    Ok(json!({"name": name, "device_type": device_type, "runtime": runtime, "udid": udid}))
}

fn sim_action(paths: &ToolboxPaths, method: &str, params: &Value) -> Reply {
    let device = require_str_param(params, "device")?;
    match method {
        "sim.delete" => {
            run_simctl_checked(paths, &["delete", device])
                .map_err(|_| failed("simctl delete failed"))?;
            Ok(json!({"device": device, "deleted": true}))
        }
        "sim.erase" => {
            run_simctl_checked(paths, &["erase", device])
                .map_err(|_| failed("simctl erase failed"))?;
            Ok(json!({"device": device, "erased": true}))
        }
        _ => {
            let path = require_str_param(params, "output_path")?;
            run_simctl_checked(paths, &["io", device, "screenshot", path])
                .map_err(|_| failed("simctl screenshot failed"))?;
            Ok(json!({"device": device, "output_path": path, "captured": true}))
        }
    }
}

fn viewer(paths: &ToolboxPaths, device: &str) -> Reply {
    let mut cmd = build_xsim_command(paths, None).map_err(|_| failed("cannot locate xsim"))?;
    strip_upload_credentials(&mut cmd);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    let mut child = cmd
        .args(["viewer", device])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed("cannot start xsim viewer"))?;
    let pid = child.id();
    // A long-running RPC server must reap the viewer without delaying the caller.
    std::thread::Builder::new()
        .spawn(move || child.wait())
        .map_err(|_| failed("cannot start viewer wait thread"))?;
    Ok(json!({"device": device, "launched": true, "pid": pid}))
}

fn apple_status(account: Option<&str>) -> Reply {
    if let Some(account) = account
        && (account.len() > 256
            || account.contains(['"', '\\'])
            || account.contains(char::is_whitespace))
    {
        return Err(invalid("invalid Apple Account identifier"));
    }
    // Sessions live exclusively in the keyring. Loading one just to test its presence
    // could prompt for access and would expose cookies to this process.
    let probe = probe_keyring_availability(&KeyringProbeEnv::from_process());
    Ok(json!({
        "keyring_available": probe.available,
        "macos_keychain": probe.backend == "macos-keychain",
        "dbus_secret_service": probe.backend == "dbus-secret-service",
        "account_supplied": account.is_some(),
    }))
}

fn import(paths: &ToolboxPaths, params: &Value) -> Reply {
    let path = Path::new(require_str_param(params, "path")?);
    let kind = string(params, "kind");
    let version = string(params, "version");
    if kind.is_some() || version.is_some() {
        let detected =
            inspect_artifact(path).map_err(|_| failed("cannot inspect Apple Artifact"))?;
        if kind.is_some_and(|k| k != detected.kind.as_str())
            || version.is_some_and(|v| Some(v) != detected.version_hint.as_deref())
        {
            return Err(invalid(
                "Apple Artifact does not match the requested kind or version",
            ));
        }
    }
    let move_source = flag(params, "move_source");
    let options = ImportOptions {
        copy: !move_source,
        yes: move_source,
        ..ImportOptions::default()
    };
    encode(
        import_artifact(paths, path, &options)
            .map_err(|_| failed("cannot import Apple Artifact"))?,
    )
}

fn remove(paths: &ToolboxPaths, digest: &str) -> Reply {
    let digest = digest.to_ascii_lowercase();
    if !is_valid_sha256_hex(&digest) {
        return Err(invalid("sha256 must contain 64 hexadecimal characters"));
    }
    encode(remove_artifact(paths, &digest).map_err(|err| match err {
        CoreError::ArtifactReferenced { .. } => failed("cannot remove a referenced Apple Artifact"),
        CoreError::ArtifactNotFound { .. } => failed("Apple Artifact not found"),
        _ => failed("cannot remove Apple Artifact"),
    })?)
}

fn symbolicate(params: &Value) -> Reply {
    let report = Path::new(require_str_param(params, "report_path")?);
    let mut binaries = Vec::new();
    if let Some(items) = params.get("binaries").and_then(Value::as_array) {
        for item in items {
            binaries.push(PathBuf::from(
                item.as_str()
                    .ok_or_else(|| invalid("invalid binary path"))?,
            ));
        }
    }
    let env = OnboardingEnvSnapshot::from_process();
    encode(
        symbolicate_ips_report(report, &binaries, None, env.path.as_deref())
            .map_err(|_| failed("cannot symbolicate crash report"))?,
    )
}

fn verify(path: &Path) -> Reply {
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("ipa"))
    {
        // Presence of archive entries does not establish cryptographic validity.
        let ipa =
            inspect_ipa(path, SignaturePolicy::RequireSigned).map_err(|err| ipa_error(&err))?;
        return Ok(json!({"mode": "archive_inspection", "verified": false, "ipa": ipa}));
    }
    encode(
        verify_app_distribution_signature(path, None, None)
            .map_err(|_| failed("app distribution signature verification failed"))?,
    )
}

fn ipa_error(error: &IpaError) -> Failure {
    match error {
        IpaError::UnsignedArchive { .. } => failed("unsigned IPA or missing provisioning profile"),
        _ => failed("cannot inspect IPA archive"),
    }
}

struct AuthEnvSnapshot {
    key_id_present: bool,
    issuer_id_present: bool,
    private_key_path_present: bool,
    cookies: CookiePresence,
}

impl AuthEnvSnapshot {
    #[expect(
        clippy::disallowed_methods,
        reason = "capture only ASC variable presence at the RPC process boundary"
    )]
    fn from_process() -> Self {
        let present = |name| {
            std::env::var(name)
                .ok()
                .map(Zeroizing::new)
                .is_some_and(|value| !value.trim().is_empty())
        };
        Self {
            key_id_present: present("ASC_KEY_ID"),
            issuer_id_present: present("ASC_ISSUER_ID"),
            private_key_path_present: present("ASC_PRIVATE_KEY_PATH"),
            cookies: CookiePresence {
                myacinfo: present("ASC_MYACINFO"),
                itctx: present("ASC_ITCTX"),
                ..CookiePresence::default()
            },
        }
    }

    fn readiness(&self) -> Value {
        let individual_ready = self.key_id_present && self.private_key_path_present;
        json!({
            "v1_team_ready": individual_ready && self.issuer_id_present,
            "v1_individual_ready": individual_ready,
            "iris_ready": self.cookies.myacinfo,
            "key_id_present": self.key_id_present,
            "issuer_id_present": self.issuer_id_present,
            "private_key_path_present": self.private_key_path_present,
            "myacinfo_present": self.cookies.myacinfo,
            "itctx_present": self.cookies.itctx,
        })
    }
}

fn preflight(params: &Value) -> Reply {
    let path = Path::new(require_str_param(params, "ipa_path")?);
    let policy = if flag(params, "allow_unsigned") {
        SignaturePolicy::AllowUnsigned
    } else {
        SignaturePolicy::RequireSigned
    };
    let ipa = inspect_ipa(path, policy).map_err(|err| ipa_error(&err))?;
    Ok(json!({"ipa": ipa, "auth": AuthEnvSnapshot::from_process().readiness()}))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write as _;

    use tempfile::TempDir;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::paths::EnvSnapshot;

    #[test]
    fn component_subprocesses_receive_exact_args_and_resolved_paths() {
        let dir = TempDir::new().unwrap();
        let home = dir.path();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(home.to_path_buf()),
            xtoolbox_config_dir: Some(home.join("custom-config")),
            ..EnvSnapshot::default()
        })
        .unwrap();
        for (method, params, expected) in [
            (
                "components.install",
                json!({"component":"xtool","version":"1.0"}),
                vec!["install", "xtool", "1.0", "--json"],
            ),
            (
                "components.install",
                json!({"component":"swift"}),
                vec!["install", "swift", "--json"],
            ),
            (
                "components.update",
                json!({"component":"xdev","check":true}),
                vec!["update", "xdev", "--check", "--json"],
            ),
            ("components.update", json!({}), vec!["update", "--json"]),
        ] {
            let cmd = toolbox_command(&paths, method, &params).unwrap();
            assert!(
                cmd.get_envs()
                    .any(|(key, value)| key == "ASC_MYACINFO" && value.is_none())
            );
            assert!(cmd.get_args().eq(expected));
            for (name, path) in [
                (ENV_XTOOLBOX_HOME, home),
                (ENV_XTOOLBOX_CONFIG_DIR, paths.config_dir()),
                (ENV_XTOOLBOX_DATA_DIR, paths.data_dir()),
                (ENV_XTOOLBOX_STATE_DIR, paths.state_dir()),
                (ENV_XTOOLBOX_CACHE_DIR, paths.cache_dir()),
            ] {
                assert!(
                    cmd.get_envs()
                        .any(|(key, val)| key == name && val == Some(path.as_os_str()))
                );
            }
        }
    }

    #[test]
    fn archive_inspection_never_reports_signature_files_as_cryptographic_verification() {
        let dir = TempDir::new().unwrap();
        let ipa = dir.path().join("Example.ipa");
        let mut zip = ZipWriter::new(fs::File::create(&ipa).unwrap());
        let plist = "<plist><dict><key>CFBundleIdentifier</key><string>dev.example</string>
            <key>CFBundleShortVersionString</key><string>1.0</string>
            <key>CFBundleVersion</key><string>1</string>
            <key>DTPlatformName</key><string>iphoneos</string></dict></plist>";
        for (name, body) in [
            ("Info.plist", plist),
            ("_CodeSignature/CodeResources", "stub"),
            ("embedded.mobileprovision", "stub"),
        ] {
            zip.start_file(
                format!("Payload/Example.app/{name}"),
                SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        zip.finish().unwrap();
        let before = fs::read(&ipa).unwrap();
        let report = verify(&ipa).unwrap();
        assert_eq!(report["verified"], false);
        assert_eq!(report["ipa"]["has_code_signature"], true);
        assert_eq!(fs::read(&ipa).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn toolbox_subprocess_failures_do_not_relay_either_stream() {
        for script in [
            "printf 'private diagnostic' >&2; printf 'private output'; exit 1",
            "printf 'private malformed output'",
        ] {
            let err = run_toolbox(Command::new("sh").args(["-c", script])).unwrap_err();
            assert_eq!(err.0, "internal_error");
            assert!(!err.1.contains("private"));
        }
    }

    #[test]
    fn credentials_are_blocked_in_nested_output_and_ids() {
        for marker in [
            "Bearer private",
            "Bearer\tprivate",
            "https://example.invalid/?token=private",
            "itctx=private",
            "myacinfo=private",
            "ADCDownloadAuth=private",
            "-----BEGIN PRIVATE KEY-----",
            "eyJhbGciOi.private.signature",
            "https://user:private@example.invalid",
            "https://example.invalid/?X-Amz-Signature=private",
        ] {
            assert!(!safe_id(&json!(marker)));
            assert!(contains_credentials(&json!({"nested":[{"data":marker}]})));
        }
        assert!(!contains_credentials(
            &json!({"myacinfo_present":true,"itctx_present":false})
        ));
    }
}
