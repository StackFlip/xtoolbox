#![forbid(unsafe_code)]

#[cfg(test)]
mod stage4_3_cli_tests {
    use std::fs;
    #[cfg(all(unix, not(target_os = "macos")))]
    use std::io::{BufRead, BufReader, Read, Write as _};
    #[cfg(all(unix, not(target_os = "macos")))]
    use std::net::TcpStream;
    #[cfg(all(unix, not(target_os = "macos")))]
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    #[cfg(all(unix, not(target_os = "macos")))]
    use std::process::Stdio;
    use std::process::{Command, Output};
    #[cfg(all(unix, not(target_os = "macos")))]
    use std::time::Duration;

    use tempfile::TempDir;
    #[cfg(all(unix, not(target_os = "macos")))]
    use xtoolbox_core::manifest::ComponentId;
    #[cfg(all(unix, not(target_os = "macos")))]
    use xtoolbox_core::paths::{EnvSnapshot, ToolboxPaths};
    #[cfg(all(unix, not(target_os = "macos")))]
    use xtoolbox_core::store::{ComponentStore, InstallSentinel};

    fn bin_path() -> &'static str {
        env!("CARGO_BIN_EXE_xtoolbox")
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn resolve_home_paths(home: &Path) -> ToolboxPaths {
        ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(home.to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap()
    }

    fn isolated_bin(home: &Path) -> Command {
        let mut cmd = Command::new(bin_path());
        cmd.env("XTOOLBOX_HOME", home)
            .env("HOME", home.join(".test-home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME");
        cmd
    }

    fn run_cli(home: &Path, args: &[&str]) -> Output {
        isolated_bin(home)
            .env_remove("CI")
            .env_remove("XTOOLBOX_NO_UPDATE_CHECK")
            .args(args)
            .output()
            .unwrap()
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn seed_mock_xsim(paths: &ToolboxPaths, log_path: &Path) {
        let store = ComponentStore::new(paths);
        let lock = store.acquire_lock(ComponentId::Xsim).unwrap();
        let staging = paths.component_dir(ComponentId::Xsim).join(".stage-dev");
        let exe = staging.join("bin/xsim");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = simctl ] && [ \"$2\" = openurl ]; then\n\
               printf 'cannot open %s on %s\\n' \"$4\" \"$3\" >&2\n\
               exit 9\n\
             fi\n\
             if [ \"$1\" = simctl ] && [ \"$2\" = prewarm ]; then\n\
               printf 'backend unavailable\\n'\n\
               exit 2\n\
             fi\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             if [ \"$*\" = 'simctl list devicetypes --json' ]; then\n\
               printf '{{\"devicetypes\":[{{\"identifier\":\"com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro\",\"name\":\"iPhone 16 Pro\"}},{{\"identifier\":\"com.apple.CoreSimulator.SimDeviceType.iPad-mini-A17-Pro\",\"name\":\"iPad mini\"}}]}}\\n'\n\
             elif [ \"$1\" = simctl ] && [ \"$2\" = create ]; then\n\
               printf 'U-NEW\\n'\n\
             elif [ \"$1\" = simctl ] && [ \"$2\" = list ]; then\n\
               printf '{{\"devices\":{{\"iOS\":[{{\"udid\":\"U1\",\"name\":\"Phone\",\"state\":\"Booted\",\"isAvailable\":true}}]}}}}\\n'\n\
             elif [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"clone\" ]; then\n\
               printf 'U-CLONE-99\\n'\n\
             elif [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"getenv\" ]; then\n\
               printf 'staging\\n'\n\
             elif [ \"$1\" = \"pool\" ] && [ \"$2\" = \"status\" ]; then\n\
               printf '{{\"pool\":\"default\",\"available\":3,\"leased\":0,\"slots\":[]}}\\n'\n\
             fi\n",
            log_path.display()
        );
        fs::write(&exe, &script).unwrap();
        let mut perms = fs::metadata(&exe).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&exe, perms).unwrap();
        store
            .commit_staged_dir(
                &lock,
                ComponentId::Xsim,
                &staging,
                &InstallSentinel {
                    version: String::from("0.1.0-dev"),
                    sha256: "a".repeat(64),
                    bytes: script.len() as u64,
                    source_url: String::from("https://example.invalid/xsim"),
                    installed_at_unix: 1_700_000_000,
                    trust: xtoolbox_core::store::InstallTrust::ManifestVerified,
                },
            )
            .unwrap();
        store
            .activate(&lock, ComponentId::Xsim, "0.1.0-dev", 2, false)
            .unwrap();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn send_http(addr: &str, raw_request: &str) -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(raw_request.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).unwrap();
        String::from_utf8(resp).unwrap()
    }

    #[test]
    fn mcp_print_config_is_pure_json_and_documented() {
        let dir = TempDir::new().unwrap();
        let out = run_cli(dir.path(), &["mcp", "--print-config"]);
        assert!(out.status.success());
        assert_eq!(out.stderr, [] as [u8; 0]);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
            serde_json::json!({"mcpServers":{"xtoolbox":{"command":"xtoolbox","args":["mcp"]}}})
        );
        for args in [&["mcp", "--help"][..], &["--help"]] {
            let help = run_cli(dir.path(), args);
            assert!(help.status.success());
            assert!(
                [help.stdout, help.stderr]
                    .iter()
                    .any(|s| String::from_utf8_lossy(s).contains("--print-config"))
            );
        }
    }

    #[test]
    fn cli_stage4_3_schema_exports_formats_and_rejects_unknown_format() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");

        let all = run_cli(&home, &["schema", "--json"]);
        assert!(
            all.status.success(),
            "{}",
            String::from_utf8_lossy(&all.stderr)
        );
        let all_json: serde_json::Value = serde_json::from_slice(&all.stdout).unwrap();
        assert_eq!(all_json["count"], 49);
        assert_eq!(all_json["commands"].as_array().unwrap().len(), 49);

        let mcp = run_cli(&home, &["schema", "--format", "mcp", "--json"]);
        assert!(mcp.status.success());
        let mcp_json: serde_json::Value = serde_json::from_slice(&mcp.stdout).unwrap();
        assert_eq!(mcp_json["format"], "mcp");
        assert_eq!(mcp_json["tools"].as_array().unwrap().len(), 49);

        let tools = mcp_json["tools"].as_array().unwrap();
        let discovery = tools
            .iter()
            .find(|t| t["name"] == "xtoolbox_sim_list_devicetypes")
            .unwrap();
        assert_eq!(discovery["annotations"]["readOnlyHint"], true);
        let create = tools
            .iter()
            .find(|t| t["name"] == "xtoolbox_sim_create")
            .unwrap();
        assert_eq!(
            create["inputSchema"]["required"],
            serde_json::json!(["name"])
        );

        let plan = mcp_json["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "xtoolbox_setup_plan")
            .unwrap();
        assert_eq!(plan["annotations"]["readOnlyHint"], true);
        assert_eq!(plan["annotations"]["destructiveHint"], false);
        assert_eq!(
            plan["inputSchema"]["properties"]["engine"]["enum"],
            serde_json::json!(["podman", "docker"])
        );
        assert!(plan["inputSchema"].get("required").is_none());

        let cli = run_cli(&home, &["schema", "--format=cli", "--json"]);
        assert!(cli.status.success());
        let cli_json: serde_json::Value = serde_json::from_slice(&cli.stdout).unwrap();
        assert_eq!(cli_json["format"], "cli");
        assert!(cli_json["commands"][0]["cli_command"].is_string());

        let rpc = run_cli(&home, &["schema", "--format", "rpc", "--json"]);
        assert!(rpc.status.success());
        let rpc_json: serde_json::Value = serde_json::from_slice(&rpc.stdout).unwrap();
        assert_eq!(rpc_json["format"], "rpc");
        assert!(rpc_json["commands"][0]["params_schema"].is_object());

        let bad = run_cli(&home, &["schema", "--format", "xml", "--json"]);
        assert!(!bad.status.success());
        assert_eq!(bad.stdout, [] as [u8; 0]);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn cli_stage4_3_rpc_errors_keep_verbs_and_hide_devices_and_urls() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let paths = resolve_home_paths(&home);
        seed_mock_xsim(&paths, &dir.path().join("rpc.log"));
        let child = isolated_bin(&home)
            .args(["serve", "--max-requests", "2", "--json"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if paths.rpc_socket_path().exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(paths.rpc_socket_path().exists());
        let cases = [
            (
                "sim.prewarm",
                r#"{"device":"U-PRIVATE"}"#,
                "xsim simctl prewarm exited with 2: backend unavailable",
            ),
            (
                "sim.openurl",
                r#"{"device":"U-PRIVATE","url":"https://example.invalid/?q=secret"}"#,
                "xsim simctl openurl exited with 9: cannot open",
            ),
        ];
        let responses = cases.map(|(method, params, expected)| {
            let output = run_cli(&home, &["rpc", method, "--json", "--params", params]);
            (output, expected)
        });
        assert!(child.wait_with_output().unwrap().status.success());
        for (out, expected) in responses {
            assert!(!out.status.success());
            let frame: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(frame["error"]["code"], "internal_error");
            assert!(
                frame["error"]["message"]
                    .as_str()
                    .unwrap()
                    .starts_with(expected)
            );
            for stream in [&out.stdout, &out.stderr] {
                let text = String::from_utf8_lossy(stream);
                assert!(!text.contains("U-PRIVATE"));
                assert!(!text.contains("example.invalid"));
                assert!(!text.contains("secret"));
            }
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn mcp_discovers_models_and_creates_with_optional_operands() {
        use serde_json::{Value, json};
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let log = dir.path().join("sim.log");
        seed_mock_xsim(&resolve_home_paths(&home), &log);
        let mut child = isolated_bin(&home)
            .args(["mcp", "--max-requests", "5"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let tablet = "com.apple.CoreSimulator.SimDeviceType.iPad-mini-A17-Pro";
        let default = "com.apple.CoreSimulator.SimDeviceType.iPhone-17e";
        let runtime = "com.apple.CoreSimulator.SimRuntime.iOS-26-5";
        let mut stdin = child.stdin.take().unwrap();
        for (id, (name, arguments)) in [
            ("xtoolbox_sim_list_devicetypes", json!({})),
            (
                "xtoolbox_sim_create",
                json!({"name":"Test Tablet","device_type":tablet,"runtime":runtime}),
            ),
            ("xtoolbox_sim_create", json!({"name":"Phone"})),
            (
                "xtoolbox_sim_create",
                json!({"name":"Tablet","device_type":tablet}),
            ),
            (
                "xtoolbox_sim_create",
                json!({"name":"Pinned","runtime":runtime}),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let request = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}});
            writeln!(stdin, "{request}").unwrap();
        }
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let frames: Vec<Value> = std::str::from_utf8(&output.stdout)
            .unwrap()
            .lines()
            .map(|line| {
                serde_json::from_str::<Value>(line).unwrap()["result"]["structuredContent"].clone()
            })
            .collect();
        assert_eq!(frames.len(), 5);
        assert_eq!(frames[0]["devicetypes"][1]["identifier"], tablet);
        assert_eq!(frames[1]["udid"], "U-NEW");
        assert_eq!(frames[1]["runtime"], runtime);
        assert_eq!(frames[2]["device_type"], default);
        assert!(frames[2]["runtime"].is_null());
        assert_eq!(
            fs::read_to_string(log).unwrap(),
            format!(
                "simctl list devicetypes --json\nsimctl create Test Tablet {tablet} {runtime}\nsimctl create Phone {default}\nsimctl create Tablet {tablet}\nsimctl create Pinned {default} {runtime}\n"
            )
        );
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn cli_stage4_3_mcp_serves_stdio_ndjson_with_mock_xsim() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let paths = resolve_home_paths(&home);
        let log_path = dir.path().join("mcp-sim.log");
        seed_mock_xsim(&paths, &log_path);

        let mut child = isolated_bin(&home)
            .env_remove("CI")
            .args(["mcp", "--max-requests", "6"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let payload = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"xtoolbox_policykit_plan","arguments":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"xtoolbox_sim_pool_status","arguments":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"xtoolbox_sim_clone","arguments":{"device":"U1","new_name":"Clone99"}}}"#,
            "\n",
        );
        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(payload.as_bytes()).unwrap();
            stdin.flush().unwrap();
        }

        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        let frames: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(frames.len(), 5);
        let tools = frames[1]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 49);
        for tool in tools {
            for hint in [
                "readOnlyHint",
                "destructiveHint",
                "idempotentHint",
                "openWorldHint",
            ] {
                assert!(tool["annotations"][hint].is_boolean());
            }
        }
        assert_eq!(
            frames[2]["result"]["structuredContent"]["polkit_action"],
            "dev.stackflip.xsim.install-engine"
        );
        assert_eq!(frames[3]["result"]["structuredContent"]["available"], 3);
        assert_eq!(
            frames[4]["result"]["structuredContent"]["udid"],
            "U-CLONE-99"
        );
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn spawn_test_hub(
        home: &Path,
        token: &str,
        max_reqs: &str,
    ) -> (
        std::process::Child,
        BufReader<std::process::ChildStderr>,
        String,
    ) {
        let mut child = isolated_bin(home)
            .env("XTOOLBOX_TEST_HUB_TOKEN", token)
            .env_remove("CI")
            .args([
                "hub",
                "--bind",
                "127.0.0.1:0",
                "--token-env",
                "XTOOLBOX_TEST_HUB_TOKEN",
                "--max-requests",
                max_reqs,
                "--json",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr_pipe = child.stderr.take().unwrap();
        let mut stderr_reader = BufReader::new(stderr_pipe);
        let mut first_line = String::new();
        stderr_reader.read_line(&mut first_line).unwrap();
        let addr = first_line
            .trim()
            .strip_prefix("xtoolbox: hub listening on http://")
            .expect("expected listening address on stderr")
            .to_owned();
        (child, stderr_reader, addr)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn cli_stage4_3_hub_serves_loopback_enforces_token_and_keeps_secret_out_of_logs() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let paths = resolve_home_paths(&home);
        let log_path = dir.path().join("hub-sim.log");
        seed_mock_xsim(&paths, &log_path);

        let token = "super-secret-hub-token-99";
        let (child, mut stderr_reader, addr) = spawn_test_hub(&home, token, "6");

        let ui = send_http(&addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(ui.starts_with("HTTP/1.1 200 OK"));
        assert!(!ui.contains("http://"));
        assert!(!ui.contains("https://"));

        let health = send_http(&addr, "GET /api/health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(health.contains("\"auth_required\":true"));

        let unauth = send_http(&addr, "GET /api/schema HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

        let schema = send_http(
            &addr,
            &format!(
                "GET /api/schema?format=rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        );
        assert!(schema.contains("\"count\":49"));

        let rpc_body =
            r#"{"id":1,"method":"sim.getenv","params":{"device":"U1","variable":"APP_ENV"}}"#;
        let rpc_resp = send_http(
            &addr,
            &format!(
                "POST /api/rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{rpc_body}",
                rpc_body.len()
            ),
        );
        assert!(rpc_resp.contains("\"value\":\"staging\""));

        let mcp_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"xtoolbox_ping","arguments":{}}}"#;
        let mcp_resp = send_http(
            &addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{mcp_body}",
                mcp_body.len()
            ),
        );
        assert!(mcp_resp.contains("\"pong\":true"));

        let mut rest_stderr = String::new();
        stderr_reader.read_to_string(&mut rest_stderr).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{rest_stderr}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["requests_served"], 6);
        assert_eq!(report["auth_enabled"], true);

        let stdout_str = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout_str.contains(token));
        assert!(!rest_stderr.contains(token));
    }

    #[test]
    fn cli_stage4_3_hub_rejects_non_loopback_and_missing_token_env() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");

        let non_loopback = run_cli(&home, &["hub", "--bind", "0.0.0.0:7878", "--json"]);
        assert!(!non_loopback.status.success());
        assert_eq!(non_loopback.stdout, [] as [u8; 0]);

        let missing_env = run_cli(
            &home,
            &[
                "hub",
                "--bind",
                "127.0.0.1:0",
                "--token-env",
                "XTOOLBOX_ABSENT_SECRET_VAR_1234",
                "--json",
            ],
        );
        assert!(!missing_env.status.success());
        assert_eq!(missing_env.stdout, [] as [u8; 0]);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn mcp_sim_run_uses_isolated_toolbox_and_forwards_dry_run_options() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let app = dir.path().join("Demo.app");
        fs::create_dir(&app).unwrap();
        fs::write(
            app.join("Info.plist"),
            "<plist><dict><key>CFBundleIdentifier</key><string>dev.demo</string></dict></plist>",
        )
        .unwrap();
        let log = dir.path().join("sim.log");
        seed_mock_xsim(&resolve_home_paths(&home), &log);
        let mut child = Command::new(bin_path())
            .env_clear()
            .env("HOME", dir.path())
            .env("XTOOLBOX_HOME", home)
            .env("XTOOLBOX_NO_UPDATE_CHECK", "1")
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let request = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"xtoolbox_sim_run","arguments":{"app_path":app,"device":"U1",
                "open_url":"demo://start","screenshot_path":"sample.png","terminate_existing":true,"dry_run":true}}});
        writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        let frame: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let result = &frame["result"]["structuredContent"];
        assert_eq!(result["dry_run"], true, "{frame}");
        assert_eq!(result["opened_url"], "demo://start");
        assert_eq!(result["screenshot_path"], "sample.png");
        assert!(
            result["steps"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["step"] == "terminate")
        );
        assert_eq!(
            fs::read_to_string(log).unwrap(),
            "simctl list devices --json\n"
        );
    }
    // Store tiny uncompressed entries so the CLI tests need no external ZIP tool.
    fn unsigned_ipa() -> Vec<u8> {
        let plist = r#"<plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>dev.stackflip.Fixture</string>
            <key>CFBundleShortVersionString</key><string>2.0.0</string>
            <key>CFBundleVersion</key><string>7</string>
            <key>DTPlatformName</key><string>iphoneos</string>
        </dict></plist>"#;
        let entries = [("Info.plist", plist)];
        let count = 1_u16.to_le_bytes();
        let mut zip = Vec::new();
        let mut directory = Vec::new();
        for (name, body) in entries {
            let name = format!("Payload/Fixture.app/{name}");
            let offset = u32::try_from(zip.len()).unwrap();
            let size = u32::try_from(body.len()).unwrap().to_le_bytes();
            let mut crc = flate2::Crc::new();
            crc.update(body.as_bytes());
            let mut fields = vec![20, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            fields.extend(crc.sum().to_le_bytes());
            fields.extend(size);
            fields.extend(size);
            fields.extend(u16::try_from(name.len()).unwrap().to_le_bytes());
            fields.extend([0; 2]);
            zip.extend(b"PK\x03\x04");
            zip.extend(&fields);
            zip.extend(name.as_bytes());
            zip.extend(body.as_bytes());
            directory.extend(b"PK\x01\x02\x14\0");
            directory.extend(fields);
            directory.extend([0; 10]);
            directory.extend(offset.to_le_bytes());
            directory.extend(name.as_bytes());
        }
        let start = u32::try_from(zip.len()).unwrap();
        let size = u32::try_from(directory.len()).unwrap();
        zip.extend(directory);
        zip.extend(b"PK\x05\x06\0\0\0\0");
        zip.extend(count);
        zip.extend(count);
        zip.extend(size.to_le_bytes());
        zip.extend(start.to_le_bytes());
        zip.extend([0; 2]);
        zip
    }

    #[test]
    fn mcp_upload_preflight_reports_presence_only_and_requires_unsigned_opt_in() {
        use serde_json::{Value, json};
        use std::io::Write as _;
        use std::process::Stdio;
        let dir = TempDir::new().unwrap();
        let ipa = dir.path().join("Demo.ipa");
        fs::write(&ipa, unsigned_ipa()).unwrap();
        let mut child = Command::new(bin_path())
            .env_clear()
            .env("HOME", dir.path())
            .env("XTOOLBOX_HOME", dir.path())
            .env("ASC_KEY_ID", "private-id")
            .env("ASC_ISSUER_ID", "private-issuer")
            .env("ASC_PRIVATE_KEY_PATH", "private-path.p8")
            .env("ASC_MYACINFO", "private-session")
            .env("ASC_ITCTX", "private-context")
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        for (id, args) in [
            (1, json!({"ipa_path":ipa})),
            (2, json!({"ipa_path":ipa,"allow_unsigned":true})),
        ] {
            let req = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
                "name":"xtoolbox_upload_preflight","arguments":args}});
            writeln!(input, "{req}").unwrap();
        }
        drop(input);
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        for stream in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains("private-"));
        }
        let frames: Vec<Value> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(frames[0]["result"]["isError"], true);
        let result = &frames[1]["result"]["structuredContent"];
        assert_eq!(result["ipa"]["has_code_signature"], false);
        for key in [
            "v1_team_ready",
            "v1_individual_ready",
            "iris_ready",
            "key_id_present",
            "issuer_id_present",
            "private_key_path_present",
            "myacinfo_present",
            "itctx_present",
        ] {
            assert_eq!(result["auth"][key], true, "{key}");
        }
        assert_eq!(result["auth"].as_object().unwrap().len(), 8);
    }
}
