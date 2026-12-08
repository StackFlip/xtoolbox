#![forbid(unsafe_code)]

//! CLI entry point for the Stage 2.2 App Store Connect `ASSET`-only upload spike.

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use asc_upload_spike::asc::{
    AscClient, AscClientConfig, BuildUploadStatus, ChecksumAlgorithm, DEFAULT_CONCURRENCY,
    DEFAULT_POLL_INTERVAL_SECS, DEFAULT_POLL_MAX, ExecutionMode, MAX_CONCURRENCY,
    MAX_POLL_INTERVAL_SECS, MAX_POLL_ITERATIONS, PollMode, UploadOptions, UploadReport,
};
use asc_upload_spike::auth::{
    ApiMode, AscJwtGenerator, AscKey, AuthEnvSnapshot, AuthError, AuthMode, ENV_ASC_ISSUER_ID,
    ENV_ASC_KEY_ID, ENV_ASC_MYACINFO, ENV_ASC_PRIVATE_KEY_PATH, IrisSession,
};
use asc_upload_spike::ipa::{SignaturePolicy, inspect_ipa};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug)]
struct CliOptions {
    ipa_path: PathBuf,
    mode: ApiMode,
    key_id: Option<String>,
    issuer_id: Option<String>,
    private_key_path: Option<PathBuf>,
    myacinfo_file: Option<PathBuf>,
    app_id: Option<String>,
    base_url: Option<String>,
    checksum_algo: ChecksumAlgorithm,
    concurrency: usize,
    wait: bool,
    poll_max: u32,
    poll_interval_secs: u64,
    execution: ExecutionMode,
    signature_policy: SignaturePolicy,
    output: OutputFormat,
}

enum ParseOutcome {
    Help,
    Version,
    Run(CliOptions),
}

#[expect(
    clippy::disallowed_methods,
    reason = "CLI entry point captures process argv"
)]
fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let env_snapshot = AuthEnvSnapshot::from_process();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run(&args, &env_snapshot, &mut stdout, &mut stderr)
}

fn write_line(writer: &mut dyn Write, args: std::fmt::Arguments<'_>) {
    if let Err(_err) = writeln!(writer, "{args}") {}
}

fn write_raw(writer: &mut dyn Write, args: std::fmt::Arguments<'_>) {
    if let Err(_err) = write!(writer, "{args}") {}
}

fn run(
    args: &[String],
    env_snapshot: &AuthEnvSnapshot,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let opts = match parse_args(args) {
        Ok(ParseOutcome::Help) => {
            write_raw(stdout, format_args!("{}", help_text()));
            return ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Version) => {
            write_line(
                stdout,
                format_args!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
            );
            return ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Run(parsed)) => parsed,
        Err(msg) => {
            write_line(stderr, format_args!("asc-upload-spike: {msg}"));
            return ExitCode::FAILURE;
        }
    };

    match execute_upload(&opts, env_snapshot, stderr) {
        Ok(report) => emit_report(&report, opts.output, stdout, stderr),
        Err(msg) => {
            write_line(stderr, format_args!("asc-upload-spike: {msg}"));
            ExitCode::FAILURE
        }
    }
}

fn execute_upload(
    opts: &CliOptions,
    env_snapshot: &AuthEnvSnapshot,
    stderr: &mut dyn Write,
) -> Result<UploadReport, String> {
    let ipa = inspect_ipa(&opts.ipa_path, opts.signature_policy).map_err(|e| e.to_string())?;
    write_line(
        stderr,
        format_args!(
            "IPA preflight ok: bundle={} version={} ({}) platform={} size={} signed={} prov={}",
            ipa.bundle_id,
            ipa.short_version,
            ipa.bundle_version,
            ipa.platform.as_api_str(),
            ipa.file_size,
            ipa.has_code_signature,
            ipa.has_mobileprovision
        ),
    );

    let mut auth = resolve_auth(opts, env_snapshot).map_err(|e| e.to_string())?;
    let base_url = opts
        .base_url
        .clone()
        .unwrap_or_else(|| opts.mode.default_base_url().to_owned());
    let client = AscClient::new(AscClientConfig {
        base_url,
        concurrency: opts.concurrency,
        ..AscClientConfig::default()
    })
    .map_err(|e| e.to_string())?;

    let poll = if opts.wait {
        PollMode::Enabled {
            max_attempts: opts.poll_max,
            interval_secs: opts.poll_interval_secs,
        }
    } else {
        PollMode::Disabled
    };
    let upload_opts = UploadOptions {
        app_id_override: opts.app_id.clone(),
        checksum_algo: opts.checksum_algo,
        poll,
        execution: opts.execution,
    };

    client
        .upload_ipa(&opts.ipa_path, &ipa, &mut auth, &upload_opts, stderr)
        .map_err(|e| e.to_string())
}

fn resolve_auth(opts: &CliOptions, env_snapshot: &AuthEnvSnapshot) -> Result<AuthMode, AuthError> {
    match opts.mode {
        ApiMode::V1 => {
            let key_id = opts
                .key_id
                .clone()
                .or_else(|| env_snapshot.key_id.clone())
                .ok_or_else(|| AuthError::MissingCredential {
                    message: format!("missing ASC Key ID (pass --key-id or set {ENV_ASC_KEY_ID})"),
                })?;
            let issuer_id = opts
                .issuer_id
                .clone()
                .or_else(|| env_snapshot.issuer_id.clone())
                .ok_or_else(|| AuthError::MissingCredential {
                    message: format!(
                        "missing ASC Issuer ID (pass --issuer-id or set {ENV_ASC_ISSUER_ID})"
                    ),
                })?;
            let key_path = opts
                .private_key_path
                .clone()
                .or_else(|| env_snapshot.private_key_path.clone())
                .ok_or_else(|| AuthError::MissingCredential {
                    message: format!(
                        "missing .p8 key path (pass --private-key or set {ENV_ASC_PRIVATE_KEY_PATH})"
                    ),
                })?;
            let asc_key = AscKey::from_pem_file(&key_id, &issuer_id, &key_path)?;
            let jwt_gen = AscJwtGenerator::new(&asc_key)?;
            Ok(AuthMode::PublicV1(jwt_gen))
        }
        ApiMode::Iris => {
            let itctx = env_snapshot.itctx.as_ref();
            if let Some(path) = opts.myacinfo_file.as_deref() {
                return Ok(AuthMode::Iris(IrisSession::from_file(path, itctx)?));
            }
            if let Some(env_cookie) = env_snapshot.myacinfo.as_ref() {
                return Ok(AuthMode::Iris(IrisSession::new(env_cookie, itctx)?));
            }
            Err(AuthError::MissingCredential {
                message: format!(
                    "missing myacinfo cookie for iris mode (pass --myacinfo-file or set {ENV_ASC_MYACINFO})"
                ),
            })
        }
    }
}

fn emit_report(
    report: &UploadReport,
    output: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let failed_status = report
        .final_status
        .as_ref()
        .filter(|s| s.state == "FAILED" || s.state == "INVALID" || s.state == "AWAITING_UPLOAD");

    match output {
        OutputFormat::Json => {
            match serde_json::to_string_pretty(report) {
                Ok(rendered) => {
                    write_line(stdout, format_args!("{rendered}"));
                }
                Err(err) => {
                    write_line(
                        stderr,
                        format_args!("asc-upload-spike: JSON serialization error: {err}"),
                    );
                    return ExitCode::FAILURE;
                }
            }
            if let Some(status) = failed_status {
                write_line(
                    stderr,
                    format_args!(
                        "asc-upload-spike: buildUpload '{}' ended in state '{}' ({} error(s))",
                        status.build_upload_id,
                        status.state,
                        status.errors.len()
                    ),
                );
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        OutputFormat::Text => {
            emit_text_report(report, stdout);
            if let Some(status) = failed_status {
                emit_failed_details(status, stderr);
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}

fn emit_text_report(report: &UploadReport, stdout: &mut dyn Write) {
    if report.dry_run {
        write_line(
            stdout,
            format_args!("Dry run succeeded (zero network requests executed)."),
        );
    } else {
        write_line(
            stdout,
            format_args!(
                "Upload committed: buildUpload={} file={} chunks={} bytes={}",
                report.build_upload_id.as_deref().unwrap_or("none"),
                report.build_upload_file_id.as_deref().unwrap_or("none"),
                report.chunks_uploaded,
                report.bytes_uploaded
            ),
        );
    }
    write_line(
        stdout,
        format_args!(
            "IPA: {} ({} bytes, bundle={}, version={} [{}], platform={})",
            report.ipa.file_name,
            report.ipa.file_size,
            report.ipa.bundle_id,
            report.ipa.short_version,
            report.ipa.bundle_version,
            report.ipa.platform.as_api_str()
        ),
    );
    write_line(
        stdout,
        format_args!("SHA-256: {}", report.ipa.checksums.sha256_hex),
    );
    write_line(
        stdout,
        format_args!("MD5:     {}", report.ipa.checksums.md5_hex),
    );
    if let Some(status) = &report.final_status {
        write_line(
            stdout,
            format_args!(
                "Final status: {} (polls={}, infos={}, warnings={}, errors={})",
                status.state,
                status.polls_executed,
                status.infos.len(),
                status.warnings.len(),
                status.errors.len()
            ),
        );
    }
}

fn emit_failed_details(status: &BuildUploadStatus, stderr: &mut dyn Write) {
    write_line(
        stderr,
        format_args!(
            "asc-upload-spike: buildUpload '{}' failed with state '{}'",
            status.build_upload_id, status.state
        ),
    );
    for err in &status.errors {
        let code = err.code.as_deref().unwrap_or("UNKNOWN");
        let desc = err.description.as_deref().unwrap_or("");
        write_line(stderr, format_args!("  error [{code}]: {desc}"));
    }
}

struct FlagBuilder {
    ipa_path: Option<PathBuf>,
    mode: ApiMode,
    key_id: Option<String>,
    issuer_id: Option<String>,
    private_key_path: Option<PathBuf>,
    myacinfo_file: Option<PathBuf>,
    app_id: Option<String>,
    base_url: Option<String>,
    checksum_algo: ChecksumAlgorithm,
    concurrency: usize,
    wait: bool,
    poll_max: u32,
    poll_interval_secs: u64,
    execution: ExecutionMode,
    signature_policy: SignaturePolicy,
    output: OutputFormat,
}

impl Default for FlagBuilder {
    fn default() -> Self {
        Self {
            ipa_path: None,
            mode: ApiMode::V1,
            key_id: None,
            issuer_id: None,
            private_key_path: None,
            myacinfo_file: None,
            app_id: None,
            base_url: None,
            checksum_algo: ChecksumAlgorithm::Sha256,
            concurrency: DEFAULT_CONCURRENCY,
            wait: false,
            poll_max: DEFAULT_POLL_MAX,
            poll_interval_secs: DEFAULT_POLL_INTERVAL_SECS,
            execution: ExecutionMode::Live,
            signature_policy: SignaturePolicy::RequireSigned,
            output: OutputFormat::Text,
        }
    }
}

fn parse_args(args: &[String]) -> Result<ParseOutcome, String> {
    if args.is_empty() {
        return Ok(ParseOutcome::Help);
    }
    let mut b = FlagBuilder::default();
    let mut idx: usize = 0;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            "-V" | "--version" => return Ok(ParseOutcome::Version),
            "--wait" => b.wait = true,
            "--dry-run" => b.execution = ExecutionMode::DryRun,
            "--allow-unsigned" => b.signature_policy = SignaturePolicy::AllowUnsigned,
            "--json" => b.output = OutputFormat::Json,
            _ => parse_value_flag(args, &mut idx, arg, &mut b)?,
        }
        idx = idx.saturating_add(1);
    }
    let Some(ipa_path) = b.ipa_path else {
        return Err(String::from("missing required --ipa <path>"));
    };
    Ok(ParseOutcome::Run(CliOptions {
        ipa_path,
        mode: b.mode,
        key_id: b.key_id,
        issuer_id: b.issuer_id,
        private_key_path: b.private_key_path,
        myacinfo_file: b.myacinfo_file,
        app_id: b.app_id,
        base_url: b.base_url,
        checksum_algo: b.checksum_algo,
        concurrency: b.concurrency,
        wait: b.wait,
        poll_max: b.poll_max,
        poll_interval_secs: b.poll_interval_secs,
        execution: b.execution,
        signature_policy: b.signature_policy,
        output: b.output,
    }))
}

fn parse_value_flag(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    b: &mut FlagBuilder,
) -> Result<(), String> {
    match flag {
        "--ipa" => b.ipa_path = Some(PathBuf::from(next_val(args, idx, flag)?)),
        "--mode" => {
            let v = next_val(args, idx, flag)?;
            b.mode = ApiMode::parse(&v)
                .ok_or_else(|| format!("invalid --mode '{v}' (expected v1|iris)"))?;
        }
        "--key-id" => b.key_id = Some(next_val(args, idx, flag)?),
        "--issuer-id" => b.issuer_id = Some(next_val(args, idx, flag)?),
        "--private-key" => b.private_key_path = Some(PathBuf::from(next_val(args, idx, flag)?)),
        "--myacinfo-file" => b.myacinfo_file = Some(PathBuf::from(next_val(args, idx, flag)?)),
        "--app-id" => b.app_id = Some(next_val(args, idx, flag)?),
        "--base-url" => b.base_url = Some(next_val(args, idx, flag)?),
        "--checksum-algo" => {
            let v = next_val(args, idx, flag)?;
            b.checksum_algo = ChecksumAlgorithm::parse(&v)
                .ok_or_else(|| format!("invalid --checksum-algo '{v}' (expected sha256|md5)"))?;
        }
        "--concurrency" => {
            b.concurrency =
                parse_bounded_usize(&next_val(args, idx, flag)?, flag, 1, MAX_CONCURRENCY)?;
        }
        "--poll-max" => {
            b.poll_max =
                parse_bounded_u32(&next_val(args, idx, flag)?, flag, 1, MAX_POLL_ITERATIONS)?;
        }
        "--poll-interval-secs" => {
            b.poll_interval_secs =
                parse_bounded_u64(&next_val(args, idx, flag)?, flag, 0, MAX_POLL_INTERVAL_SECS)?;
        }
        _ => return Err(format!("unknown argument '{flag}' (run with --help)")),
    }
    Ok(())
}

fn next_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx = idx.saturating_add(1);
    args.get(*idx)
        .filter(|s| !s.is_empty())
        .cloned()
        .ok_or_else(|| format!("{flag} requires a non-empty value"))
}

fn parse_bounded_usize(raw: &str, flag: &str, min: usize, max: usize) -> Result<usize, String> {
    let val: usize = raw
        .parse()
        .map_err(|_| format!("invalid integer '{raw}' for {flag}"))?;
    if val < min || val > max {
        return Err(format!("{flag} must be in {min}..={max}, got {val}"));
    }
    Ok(val)
}

fn parse_bounded_u32(raw: &str, flag: &str, min: u32, max: u32) -> Result<u32, String> {
    let val: u32 = raw
        .parse()
        .map_err(|_| format!("invalid integer '{raw}' for {flag}"))?;
    if val < min || val > max {
        return Err(format!("{flag} must be in {min}..={max}, got {val}"));
    }
    Ok(val)
}

fn parse_bounded_u64(raw: &str, flag: &str, min: u64, max: u64) -> Result<u64, String> {
    let val: u64 = raw
        .parse()
        .map_err(|_| format!("invalid integer '{raw}' for {flag}"))?;
    if val < min || val > max {
        return Err(format!("{flag} must be in {min}..={max}, got {val}"));
    }
    Ok(val)
}

fn help_text() -> String {
    format!(
        "{} {} — Stage 2.2 App Store Connect ASSET-only upload spike\n\
         \n\
         USAGE:\n\
         \x20   asc-upload-spike --ipa <PATH> [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \x20   --ipa <PATH>                  Path to signed .ipa archive (required)\n\
         \x20   --mode <v1|iris>              Endpoint mode (default: v1)\n\
         \x20   --key-id <ID>                 ASC API Key ID (or ASC_KEY_ID)\n\
         \x20   --issuer-id <UUID>            ASC Issuer ID (or ASC_ISSUER_ID)\n\
         \x20   --private-key <PATH>          Path to AuthKey_*.p8 (or ASC_PRIVATE_KEY_PATH)\n\
         \x20   --myacinfo-file <PATH>        File containing myacinfo cookie (or ASC_MYACINFO)\n\
         \x20   --app-id <ID>                 Skip bundleId lookup using explicit App ID\n\
         \x20   --base-url <URL>              Override API base URL (HTTPS or loopback HTTP)\n\
         \x20   --checksum-algo <sha256|md5>  Checksum algorithm for commit (default: sha256)\n\
         \x20   --concurrency <1..=8>         Parallel chunk PUT workers (default: 4)\n\
         \x20   --wait                        Poll GET /buildUploads/{{id}} until terminal state\n\
         \x20   --poll-max <N>                Max poll iterations (default: 60)\n\
         \x20   --poll-interval-secs <SECS>   Delay between polls in seconds (default: 5)\n\
         \x20   --dry-run                     Validate .ipa + auth and print plan without HTTP\n\
         \x20   --allow-unsigned              Allow .ipa missing _CodeSignature/mobileprovision\n\
         \x20   --json                        Emit only valid JSON on stdout\n\
         \x20   -h, --help                    Show help\n\
         \x20   -V, --version                 Show version\n",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};

    use asc_upload_spike::auth::SecretString;
    use p256::SecretKey;
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    use tempfile::TempDir;
    use zip::CompressionMethod;
    use zip::write::{SimpleFileOptions, ZipWriter};

    use super::*;

    fn create_signed_fixture_ipa(dir: &TempDir) -> PathBuf {
        let ipa_path = dir.path().join("Fixture.ipa");
        let file = File::create(&ipa_path).unwrap();
        let mut writer = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        let mut dict = plist::Dictionary::new();
        dict.insert(
            String::from("CFBundleIdentifier"),
            plist::Value::String(String::from("dev.stackflip.Fixture")),
        );
        dict.insert(
            String::from("CFBundleShortVersionString"),
            plist::Value::String(String::from("2.0.0")),
        );
        dict.insert(
            String::from("CFBundleVersion"),
            plist::Value::String(String::from("7")),
        );
        dict.insert(
            String::from("DTPlatformName"),
            plist::Value::String(String::from("iphoneos")),
        );
        let mut plist_bytes = Vec::new();
        plist::to_writer_xml(&mut plist_bytes, &dict).unwrap();

        writer
            .start_file("Payload/Fixture.app/Info.plist", opts)
            .unwrap();
        writer.write_all(&plist_bytes).unwrap();
        writer
            .start_file("Payload/Fixture.app/_CodeSignature/CodeResources", opts)
            .unwrap();
        writer.write_all(b"<plist/>").unwrap();
        writer
            .start_file("Payload/Fixture.app/embedded.mobileprovision", opts)
            .unwrap();
        writer.write_all(b"prov").unwrap();
        writer.finish().unwrap();
        ipa_path
    }

    #[test]
    fn cli_dry_run_json_works_for_v1_and_iris_without_leaking_secrets() {
        let dir = TempDir::new().unwrap();
        let ipa_path = create_signed_fixture_ipa(&dir);
        let secret = SecretKey::from_slice(&[0x55u8; 32]).unwrap();
        let pem = secret.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let pem_path = dir.path().join("AuthKey_TEST123456.p8");
        fs::write(&pem_path, &pem).unwrap();

        let args = vec![
            String::from("--ipa"),
            ipa_path.display().to_string(),
            String::from("--mode"),
            String::from("v1"),
            String::from("--key-id"),
            String::from("TEST123456"),
            String::from("--issuer-id"),
            String::from("00000000-0000-0000-0000-000000000001"),
            String::from("--private-key"),
            pem_path.display().to_string(),
            String::from("--dry-run"),
            String::from("--json"),
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run(&args, &AuthEnvSnapshot::default(), &mut stdout, &mut stderr);
        assert_eq!(code, ExitCode::SUCCESS);

        let out_str = String::from_utf8(stdout).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&out_str).unwrap();
        assert_eq!(parsed["dry_run"], true);
        assert_eq!(parsed["mode"], "v1");
        assert!(!out_str.contains(&pem));
        assert!(!out_str.contains("eyJ"));

        let cookie_file = dir.path().join("myacinfo.txt");
        fs::write(&cookie_file, "super_secret_myacinfo_cookie").unwrap();
        let iris_args = vec![
            String::from("--ipa"),
            ipa_path.display().to_string(),
            String::from("--mode"),
            String::from("iris"),
            String::from("--myacinfo-file"),
            cookie_file.display().to_string(),
            String::from("--checksum-algo"),
            String::from("md5"),
            String::from("--dry-run"),
            String::from("--json"),
        ];
        let mut stdout2 = Vec::new();
        let mut stderr2 = Vec::new();
        let code2 = run(
            &iris_args,
            &AuthEnvSnapshot::default(),
            &mut stdout2,
            &mut stderr2,
        );
        assert_eq!(code2, ExitCode::SUCCESS);
        let out2 = String::from_utf8(stdout2).unwrap();
        assert!(!out2.contains("super_secret_myacinfo_cookie"));
    }

    #[test]
    fn cli_rejects_invalid_flags_and_missing_credentials() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run(
            &[String::from("--concurrency"), String::from("99")],
            &AuthEnvSnapshot::default(),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(stdout, [] as [u8; 0]);
        assert!(String::from_utf8(stderr).unwrap().contains("1..=8"));
    }

    #[test]
    fn emit_report_returns_failure_for_failed_build_upload_status() {
        let dir = TempDir::new().unwrap();
        let ipa_path = create_signed_fixture_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let tok = SecretString::new(String::from("tok"));
        let iris = IrisSession::new(&tok, None).unwrap();
        let report = UploadReport {
            dry_run: false,
            mode: ApiMode::Iris,
            base_url: String::from("https://appstoreconnect.apple.com/iris/v1"),
            auth: AuthMode::Iris(iris).redacted_summary(),
            ipa,
            checksum_algo: ChecksumAlgorithm::Sha256,
            app_id: Some(String::from("123")),
            build_upload_id: Some(String::from("bu-fail")),
            build_upload_file_id: Some(String::from("buf-fail")),
            chunks_uploaded: 1,
            bytes_uploaded: 100,
            final_status: Some(BuildUploadStatus {
                build_upload_id: String::from("bu-fail"),
                state: String::from("FAILED"),
                infos: Vec::new(),
                warnings: Vec::new(),
                errors: vec![asc_upload_spike::asc::StateDetail {
                    code: Some(String::from("BAD_SIG")),
                    description: Some(String::from("invalid signature")),
                }],
                polls_executed: 1,
            }),
            planned_requests: Vec::new(),
        };

        let mut stdout_json = Vec::new();
        let mut stderr_json = Vec::new();
        let code_json = emit_report(
            &report,
            OutputFormat::Json,
            &mut stdout_json,
            &mut stderr_json,
        );
        assert_eq!(code_json, ExitCode::FAILURE);
        let parsed: serde_json::Value = serde_json::from_slice(&stdout_json).unwrap();
        assert_eq!(parsed["final_status"]["state"], "FAILED");
        assert!(String::from_utf8(stderr_json).unwrap().contains("FAILED"));

        let mut stdout_text = Vec::new();
        let mut stderr_text = Vec::new();
        let code_text = emit_report(
            &report,
            OutputFormat::Text,
            &mut stdout_text,
            &mut stderr_text,
        );
        assert_eq!(code_text, ExitCode::FAILURE);
        assert!(
            String::from_utf8(stdout_text)
                .unwrap()
                .contains("Final status: FAILED")
        );
        assert!(String::from_utf8(stderr_text).unwrap().contains("BAD_SIG"));
    }

    #[test]
    fn emit_report_returns_failure_for_awaiting_upload_after_wait() {
        let dir = TempDir::new().unwrap();
        let ipa_path = create_signed_fixture_ipa(&dir);
        let ipa = inspect_ipa(&ipa_path, SignaturePolicy::RequireSigned).unwrap();
        let tok = SecretString::new(String::from("tok"));
        let iris = IrisSession::new(&tok, None).unwrap();
        let report = UploadReport {
            dry_run: false,
            mode: ApiMode::Iris,
            base_url: String::from("https://appstoreconnect.apple.com/iris/v1"),
            auth: AuthMode::Iris(iris).redacted_summary(),
            ipa,
            checksum_algo: ChecksumAlgorithm::Sha256,
            app_id: Some(String::from("123")),
            build_upload_id: Some(String::from("bu-wait")),
            build_upload_file_id: Some(String::from("buf-wait")),
            chunks_uploaded: 1,
            bytes_uploaded: 100,
            final_status: Some(BuildUploadStatus {
                build_upload_id: String::from("bu-wait"),
                state: String::from("AWAITING_UPLOAD"),
                infos: Vec::new(),
                warnings: Vec::new(),
                errors: Vec::new(),
                polls_executed: 1,
            }),
            planned_requests: Vec::new(),
        };

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = emit_report(&report, OutputFormat::Json, &mut stdout, &mut stderr);
        assert_eq!(code, ExitCode::FAILURE);
    }
}
