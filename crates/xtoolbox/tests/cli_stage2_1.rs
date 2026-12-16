#![forbid(unsafe_code)]

#[cfg(test)]
mod stage2_cli_tests {
    use std::fs;
    use std::io::Write as _;
    use std::path::Path;
    use std::process::{Command, Output};

    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use tempfile::TempDir;
    use xtoolbox_core::apple_store::{add_reference, remove_reference};
    use xtoolbox_core::paths::{EnvSnapshot, ToolboxPaths};

    fn bin_path() -> &'static str {
        env!("CARGO_BIN_EXE_xtoolbox")
    }

    fn run_cli_isolated(toolbox_home: &Path, fake_home: &Path, args: &[&str]) -> Output {
        Command::new(bin_path())
            .env("XTOOLBOX_HOME", toolbox_home)
            .env("HOME", fake_home)
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("XDG_RUNTIME_DIR")
            .args(args)
            .output()
            .unwrap()
    }

    fn synthetic_xip(version: &str, body: &[u8]) -> Vec<u8> {
        let toc = format!("<xar><toc><version>{version}</version></toc></xar>");
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(toc.as_bytes()).unwrap();
        let comp = enc.finish().unwrap();

        let mut out = Vec::with_capacity(28 + comp.len() + body.len());
        out.extend_from_slice(b"xar!");
        out.extend_from_slice(&28u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(comp.len() as u64).to_be_bytes());
        out.extend_from_slice(&(toc.len() as u64).to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&comp);
        out.extend_from_slice(body);
        out
    }

    fn synthetic_dmg(version: &str, body: &[u8]) -> Vec<u8> {
        let plist = format!(
            "<plist><dict><key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>"
        );
        let mut trailer = [0u8; 512];
        trailer[0..4].copy_from_slice(b"koly");
        trailer[4..8].copy_from_slice(&4u32.to_be_bytes());
        trailer[8..12].copy_from_slice(&512u32.to_be_bytes());
        trailer[216..224].copy_from_slice(&(body.len() as u64).to_be_bytes());
        trailer[224..232].copy_from_slice(&(plist.len() as u64).to_be_bytes());

        let mut out = Vec::with_capacity(body.len() + plist.len() + 512);
        out.extend_from_slice(body);
        out.extend_from_slice(plist.as_bytes());
        out.extend_from_slice(&trailer);
        out
    }

    #[test]
    fn cli_apple_import_copy_move_list_and_remove() {
        let dir = TempDir::new().unwrap();
        let tb_home = dir.path().join("tb");
        let fake_home = dir.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();

        let xip = dir.path().join("Xcode_16.2.xip");
        let dmg = dir.path().join("iOS_18.2_Simulator_Runtime.dmg");
        let bad = dir.path().join("broken.bin");
        fs::write(&xip, synthetic_xip("16.2", b"cli-xip-body")).unwrap();
        fs::write(&dmg, synthetic_dmg("18.2", b"cli-dmg-body")).unwrap();
        fs::write(&bad, b"not-an-apple-artifact").unwrap();

        let copy_out = run_cli_isolated(
            &tb_home,
            &fake_home,
            &["apple", "import", xip.to_str().unwrap(), "--copy", "--json"],
        );
        assert!(copy_out.status.success());
        assert_eq!(copy_out.stderr, [] as [u8; 0]);
        assert!(xip.exists());
        let copy_json: serde_json::Value = serde_json::from_slice(&copy_out.stdout).unwrap();
        assert_eq!(copy_json["mode"], "copy");

        let move_out = run_cli_isolated(
            &tb_home,
            &fake_home,
            &["apple", "import", dmg.to_str().unwrap(), "--json"],
        );
        assert!(move_out.status.success());
        assert!(!dmg.exists());
        let move_json: serde_json::Value = serde_json::from_slice(&move_out.stdout).unwrap();
        let dmg_sha = move_json["record"]["sha256"].as_str().unwrap();

        let bad_out = run_cli_isolated(
            &tb_home,
            &fake_home,
            &["apple", "import", bad.to_str().unwrap(), "--json"],
        );
        assert!(!bad_out.status.success());
        assert_eq!(bad_out.stdout, [] as [u8; 0]);

        let list_out = run_cli_isolated(&tb_home, &fake_home, &["apple", "list", "--json"]);
        assert!(list_out.status.success());
        let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
        assert_eq!(list_json["artifacts"].as_array().unwrap().len(), 2);

        let rm_out = run_cli_isolated(
            &tb_home,
            &fake_home,
            &["apple", "remove", dmg_sha.get(..10).unwrap(), "--json"],
        );
        assert!(rm_out.status.success());
        let list_after = run_cli_isolated(&tb_home, &fake_home, &["apple", "list", "--json"]);
        let after_json: serde_json::Value = serde_json::from_slice(&list_after.stdout).unwrap();
        assert_eq!(after_json["artifacts"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn cli_apple_remove_refuses_referenced_artifact() {
        let dir = TempDir::new().unwrap();
        let tb_home = dir.path().join("tb");
        let fake_home = dir.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();

        let xip = dir.path().join("Xcode_16.3.xip");
        fs::write(&xip, synthetic_xip("16.3", b"ref-protected")).unwrap();
        let imp = run_cli_isolated(
            &tb_home,
            &fake_home,
            &["apple", "import", xip.to_str().unwrap(), "--json"],
        );
        assert!(imp.status.success());
        let imp_json: serde_json::Value = serde_json::from_slice(&imp.stdout).unwrap();
        let prefix = imp_json["record"]["sha256"]
            .as_str()
            .unwrap()
            .get(..8)
            .unwrap();

        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(tb_home.clone()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        add_reference(&paths, prefix, "xtool-sdk-16.3").unwrap();

        let refused =
            run_cli_isolated(&tb_home, &fake_home, &["apple", "remove", prefix, "--json"]);
        assert!(!refused.status.success());
        assert_eq!(refused.stdout, [] as [u8; 0]);
        assert!(
            String::from_utf8(refused.stderr)
                .unwrap()
                .contains("xtool-sdk-16.3")
        );

        remove_reference(&paths, prefix, "xtool-sdk-16.3").unwrap();
        let ok = run_cli_isolated(&tb_home, &fake_home, &["apple", "remove", prefix, "--json"]);
        assert!(ok.status.success());
    }

    #[test]
    fn cli_doctor_json_enforces_hard_boundary_and_stays_read_only() {
        let dir = TempDir::new().unwrap();
        let tb_home = dir.path().join("tb");
        let fake_home = dir.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();

        let out = run_cli_isolated(&tb_home, &fake_home, &["doctor", "--json"]);
        assert!(out.status.success());
        assert_eq!(out.stderr, [] as [u8; 0]);

        let raw = String::from_utf8(out.stdout.clone()).unwrap();
        let lower = raw.to_ascii_lowercase();
        for forbidden in ["vulkan", "lavapipe", "darling"] {
            assert!(
                !lower.contains(forbidden),
                "unexpected {forbidden} in doctor output"
            );
        }

        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["ok"], true);
        let checks = parsed["checks"].as_array().unwrap();
        let expected_checks = if cfg!(target_os = "macos") { 16 } else { 11 };
        assert_eq!(checks.len(), expected_checks);
        assert!(checks.iter().any(|c| c["id"] == "container_engine"));
        assert!(checks.iter().any(|c| c["id"] == "xsim_runtime"));
        if cfg!(target_os = "macos") {
            assert!(checks.iter().any(|c| c["id"] == "macos_host"));
            assert!(checks.iter().any(|c| c["id"] == "rosetta"));
            assert!(checks.iter().any(|c| c["id"] == "xcode_installation"));
            assert!(checks.iter().any(|c| c["id"] == "macos_sim_runtimes"));
            assert!(checks.iter().any(|c| c["id"] == "macos_compat_plan"));
        }
        assert!(!fake_home.join(".config/xtool").exists());
        assert!(!fake_home.join(".swiftpm").exists());
    }

    #[test]
    fn cli_setup_dry_run_json_is_read_only_and_emits_valid_json() {
        let dir = TempDir::new().unwrap();
        let tb_home = dir.path().join("tb");
        let fake_home = dir.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();

        let out = run_cli_isolated(&tb_home, &fake_home, &["setup", "--dry-run", "--json"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stderr, [] as [u8; 0]);

        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["dry_run"], true);
        assert!(parsed["matrix_sequence"].as_u64().unwrap() > 0);
        assert_ne!(parsed["planned_steps"].as_array().unwrap().len(), 0);
        assert!(!tb_home.exists());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn cli_setup_from_installer_resumes_idempotently_and_redoes_step() {
        let dir = TempDir::new().unwrap();
        let tb_home = dir.path().join("tb");
        let fake_home = dir.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();

        let first = run_cli_isolated(
            &tb_home,
            &fake_home,
            &["setup", "--from-installer", "--json"],
        );
        assert!(first.status.success());
        assert_eq!(first.stderr, [] as [u8; 0]);
        let first_json: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
        assert_eq!(first_json["ok"], true);
        assert_eq!(first_json["ready"], false);
        assert_eq!(first_json["from_installer"], true);
        assert!(tb_home.join("config/env").is_file());
        assert!(tb_home.join("config/env.fish").is_file());
        assert!(tb_home.join("state/setup.json").is_file());

        let second = run_cli_isolated(&tb_home, &fake_home, &["setup", "--json"]);
        assert!(second.status.success());
        let second_json: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
        let skipped_doctor = second_json["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["event"] == "step_skipped" && e["step"] == "doctor");
        assert!(skipped_doctor);

        let redo = run_cli_isolated(
            &tb_home,
            &fake_home,
            &["setup", "--redo", "shell", "--json"],
        );
        assert!(redo.status.success());
        let redo_json: serde_json::Value = serde_json::from_slice(&redo.stdout).unwrap();
        let completed_shell = redo_json["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["event"] == "step_completed" && e["step"] == "shell");
        assert!(completed_shell);

        let bad_redo = run_cli_isolated(&tb_home, &fake_home, &["setup", "--redo", "bogus"]);
        assert!(!bad_redo.status.success());
        assert_eq!(bad_redo.stdout, [] as [u8; 0]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cli_setup_blocks_live_run_on_macos_without_touching_disk() {
        let dir = TempDir::new().unwrap();
        let tb_home = dir.path().join("tb");
        let fake_home = dir.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();

        for args in [vec!["setup"], vec!["setup", "--from-installer", "--json"]] {
            let out = run_cli_isolated(&tb_home, &fake_home, &args);
            assert!(!out.status.success(), "expected failure for {args:?}");
            assert_eq!(out.stdout, [] as [u8; 0]);
            let stderr_text = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr_text.contains("not yet enabled on macOS"),
                "unexpected stderr for {args:?}: {stderr_text}"
            );
            assert!(!tb_home.exists());
        }

        let dry = run_cli_isolated(&tb_home, &fake_home, &["setup", "--dry-run", "--json"]);
        assert!(
            dry.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&dry.stderr)
        );
        assert!(!tb_home.exists());
    }

    #[test]
    fn cli_apple_import_accepts_double_dash_for_leading_hyphen_filename() {
        let dir = TempDir::new().unwrap();
        let tb_home = dir.path().join("tb");
        let fake_home = dir.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();
        let dash_xip = dir.path().join("-Xcode_16.4.xip");
        fs::write(&dash_xip, synthetic_xip("16.4", b"dash-xip")).unwrap();

        let out = run_cli_isolated(
            &tb_home,
            &fake_home,
            &[
                "apple",
                "import",
                "--copy",
                "--json",
                "--",
                dash_xip.to_str().unwrap(),
            ],
        );
        assert!(out.status.success());
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["record"]["original_filename"], "-Xcode_16.4.xip");
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn cli_apple_status_reports_headless_without_reading_a_session() {
        let dir = TempDir::new().unwrap();
        let out = run_cli_isolated(
            &dir.path().join("tb"),
            dir.path(),
            &[
                "apple",
                "status",
                "--account",
                "developer@example.test",
                "--json",
            ],
        );
        assert!(out.status.success());
        let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        if cfg!(target_os = "linux") {
            assert_eq!(result["keyring"]["available"], false);
            assert_eq!(result["has_session"], false);
        }
    }
    #[cfg(unix)]
    fn mock_executable(path: &Path, script: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn successful_json(output: Output) -> serde_json::Value {
        let err = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{err}");
        assert!(!err.contains("mock-private"));
        let json = String::from_utf8(output.stdout).unwrap();
        assert!(!json.contains("mock-private"));
        serde_json::from_str(&json).unwrap()
    }

    #[test]
    fn cli_rejects_transport_endpoint_overrides() {
        let dir = TempDir::new().unwrap();
        for (subcommand, flag, value) in [
            ("login", "--idmsa-url", Some("http://127.0.0.1:1234/auth")),
            (
                "catalog",
                "--index-url",
                Some("http://127.0.0.1:1234/index"),
            ),
            (
                "download",
                "--downloads-url",
                Some("http://127.0.0.1:1234/downloads"),
            ),
            ("login", "--allow-loopback-http", None),
            ("catalog", "--allow-loopback-http", None),
            ("download", "--allow-loopback-http", None),
        ] {
            let mut args = vec!["apple", subcommand, flag, "--json"];
            args.extend(value);
            let output = run_cli_isolated(dir.path(), dir.path(), &args);
            assert!(!output.status.success(), "{flag}");
            assert_eq!(output.stdout, [] as [u8; 0]);
            assert!(
                String::from_utf8(output.stderr)
                    .unwrap()
                    .contains("invalid argument")
            );
        }
        let help = run_cli_isolated(dir.path(), dir.path(), &["apple", "--help"]);
        assert!(help.status.success());
        let help = String::from_utf8(help.stdout).unwrap();
        for flag in [
            "--idmsa-url",
            "--index-url",
            "--downloads-url",
            "--allow-loopback-http",
        ] {
            assert!(!help.contains(flag));
        }
    }

    #[cfg(unix)]
    #[test]
    fn cli_apple_install_sdk_protects_its_source_blob() {
        use xtoolbox_core::manifest::ComponentId;
        let dir = TempDir::new().unwrap();
        let tb_home = dir.path().join("tb");
        let xip = dir.path().join("Xcode_16.2.xip");
        fs::write(&xip, synthetic_xip("16.2", b"test-xip")).unwrap();
        let run = |args: &[&str]| run_cli_isolated(&tb_home, dir.path(), args);
        let imported = successful_json(run(&["apple", "import", xip.to_str().unwrap(), "--json"]));
        let hash = imported["record"]["sha256"].as_str().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(tb_home.clone()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let version_dir = paths
            .component_version_dir(ComponentId::Xtool, "1.2.3")
            .unwrap();
        fs::create_dir_all(&version_dir).unwrap();
        fs::write(
            paths.component_active_path(ComponentId::Xtool),
            r#"{"version":"1.2.3"}"#,
        )
        .unwrap();
        mock_executable(
            &version_dir.join("xtool"),
            r#"#!/bin/sh
test "$1" = sdk && test "$2" = install && test -f "$3" && test -n "$SWIFTLY_HOME_DIR"
"#,
        );
        let installed = successful_json(run(&[
            "apple",
            "install-sdk",
            hash.get(..8).unwrap(),
            "--json",
        ]));
        assert_eq!(installed["blob_sha256"], hash);
        let refused = run(&["apple", "remove", hash, "--json"]);
        assert!(!refused.status.success());
        assert!(
            String::from_utf8(refused.stderr)
                .unwrap()
                .contains("xtool-sdk")
        );
    }
}
