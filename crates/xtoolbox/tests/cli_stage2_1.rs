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
        assert!(copy_out.stderr.is_empty());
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
        assert!(bad_out.stdout.is_empty());

        let list_out = run_cli_isolated(&tb_home, &fake_home, &["apple", "list", "--json"]);
        assert!(list_out.status.success());
        let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
        assert_eq!(list_json["artifacts"].as_array().unwrap().len(), 2);

        let rm_out = run_cli_isolated(
            &tb_home,
            &fake_home,
            &["apple", "remove", &dmg_sha[..10], "--json"],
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
        let prefix = &imp_json["record"]["sha256"].as_str().unwrap()[..8];

        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(tb_home.clone()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        add_reference(&paths, prefix, "xtool-sdk-16.3").unwrap();

        let refused =
            run_cli_isolated(&tb_home, &fake_home, &["apple", "remove", prefix, "--json"]);
        assert!(!refused.status.success());
        assert!(refused.stdout.is_empty());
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
        assert!(out.stderr.is_empty());

        let raw = String::from_utf8(out.stdout.clone()).unwrap();
        let lower = raw.to_ascii_lowercase();
        for forbidden in [
            "podman",
            "docker",
            "vulkan",
            "lavapipe",
            "darling",
            "/mnt/data",
        ] {
            assert!(
                !lower.contains(forbidden),
                "unexpected {forbidden} in doctor output"
            );
        }

        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["checks"].as_array().unwrap().len(), 9);
        assert!(!fake_home.join(".config/xtool").exists());
        assert!(!fake_home.join(".swiftpm").exists());
    }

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
        assert!(first.stderr.is_empty());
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
        assert!(bad_redo.stdout.is_empty());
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

    fn fixture_server(
        requests: usize,
        mut respond: impl FnMut(&str, &[u8]) -> (String, Vec<u8>) + Send + 'static,
    ) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{BufRead as _, BufReader, Read as _};
        use std::net::TcpListener;
        use std::time::{Duration, Instant};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let thread = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            for _ in 0..requests {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "fixture request timed out");
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(err) => panic!("{err}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut headers = String::new();
                let mut length = 0;
                for _ in 0..64 {
                    let mut line = String::new();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    headers.push_str(&line);
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let (response, body) = respond(&headers, &body);
                write!(stream, "{response}\r\nConnection: close\r\n\r\n").unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        (url, thread)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cli_apple_login_status_and_logout_via_secret_service() {
        use std::os::unix::net::UnixListener;
        use std::process::Stdio;
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("bus");
        let _bus = UnixListener::bind(&socket).unwrap();
        let tb_home = dir.path().join("tb");
        mock_executable(
            &dir.path().join("secret-tool"),
            r#"#!/bin/sh
case "$1" in
    store) /bin/cat > "$HOME/session" ;;
    lookup) test -f "$HOME/session" && /bin/cat "$HOME/session" ;;
    clear) /bin/rm "$HOME/session" ;;
esac
"#,
        );
        let (url, server) = idmsa_fixture_server();
        let command = || {
            let mut cmd = Command::new(bin_path());
            cmd.env_clear()
                .env("PATH", dir.path())
                .env("HOME", dir.path())
                .env("XTOOLBOX_HOME", &tb_home)
                .env(
                    "DBUS_SESSION_BUS_ADDRESS",
                    format!("unix:path={}", socket.display()),
                );
            cmd
        };
        let child = command()
            .args([
                "apple",
                "login",
                "--account",
                "dev@example.test",
                "--password-stdin",
                "--idmsa-url",
                &url,
                "--allow-loopback-http",
                "--json",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let result = complete_fixture_login(child);
        assert_eq!(result["persisted_in_keyring"], true);
        assert_eq!(result["cookies"]["myacinfo"], true);
        server.join().unwrap();
        let status = || {
            successful_json(
                command()
                    .args(["apple", "status", "--account", "dev@example.test", "--json"])
                    .output()
                    .unwrap(),
            )
        };
        assert_eq!(status()["has_session"], true);
        successful_json(
            command()
                .args(["apple", "logout", "--account", "dev@example.test", "--json"])
                .output()
                .unwrap(),
        );
        assert_eq!(status()["has_session"], false);
    }

    #[cfg(target_os = "linux")]
    fn idmsa_fixture_server() -> (String, std::thread::JoinHandle<()>) {
        fixture_server(3, |headers, body| {
            if headers.starts_with("POST /signin ") {
                assert!(body.windows(12).any(|window| window == b"test-private"));
                return ("HTTP/1.1 409 Conflict\r\nX-Apple-ID-Session-Id: mock-id\r\nscnt: mock-scnt\r\nContent-Length: 0".into(), vec![]);
            }
            if headers.starts_with("POST /verify/trusteddevice/securitycode ") {
                assert!(body.windows(6).any(|window| window == b"123456"));
                return (
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0".into(),
                    vec![],
                );
            }
            assert!(headers.starts_with("GET /2sv/trust "));
            ("HTTP/1.1 200 OK\r\nSet-Cookie: myacinfo=mock-private-cookie; Path=/\r\nContent-Length: 0".into(), vec![])
        })
    }

    #[cfg(target_os = "linux")]
    fn complete_fixture_login(mut child: std::process::Child) -> serde_json::Value {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"test-private\n123456\n")
            .unwrap();
        let login = child.wait_with_output().unwrap();
        successful_json(login)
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
    fn cli_apple_catalog_and_download_commits_a_digestless_runtime() {
        use sha2::{Digest as _, Sha256};
        let dir = TempDir::new().unwrap();
        let dmg = synthetic_dmg("18.2", b"test-dmg");
        let sha = format!("{:x}", Sha256::digest(&dmg));
        let bytes = dmg.len();
        let (url, server) = fixture_server(4, move |headers, _| {
            let body = if headers.starts_with("GET /index ") {
                let host = headers
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("Host: ")
                            .or_else(|| line.strip_prefix("host: "))
                    })
                    .unwrap();
                format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>downloadables</key><array><dict>\
                    <key>name</key><string>iOS 18.2 Simulator Runtime</string><key>platform</key><string>com.apple.platform.iphoneos</string>\
                    <key>identifier</key><string>ios-18.2</string><key>source</key><string>http://{host}/runtime.dmg?ticket=mock-private</string>\
                    <key>fileSize</key><integer>{bytes}</integer><key>version</key><string>18.2</string></dict></array></dict></plist>").into_bytes()
            } else {
                assert!(headers.contains("/runtime.dmg?ticket=mock-private "));
                dmg.clone()
            };
            let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}", body.len());
            (
                response,
                if headers.starts_with("HEAD ") {
                    Vec::new()
                } else {
                    body
                },
            )
        });
        let index = format!("{url}/index");
        let run = |args: &[&str]| {
            successful_json(
                Command::new(bin_path())
                    .env_clear()
                    .env("XTOOLBOX_HOME", dir.path())
                    .env("HOME", dir.path())
                    .env("PATH", dir.path())
                    .args(args)
                    .args(["--index-url", &index, "--allow-loopback-http", "--json"])
                    .output()
                    .unwrap(),
            )
        };
        let listed = run(&["apple", "catalog", "--kind", "simulator"]);
        assert_eq!(listed["entries"][0]["id"], "ios-18.2");
        let downloaded = run(&["apple", "download", "latest", "--kind", "simulator"]);
        assert_eq!(downloaded["import"]["record"]["sha256"], sha);
        assert!(Path::new(downloaded["import"]["blob_path"].as_str().unwrap()).is_file());
        server.join().unwrap();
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
        let installed = successful_json(run(&["apple", "install-sdk", &hash[..8], "--json"]));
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
