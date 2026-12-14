#![forbid(unsafe_code)]

#[cfg(test)]
mod stage4_3_cli_tests {
    #[cfg(all(unix, not(target_os = "macos")))]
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

    fn run_cli(home: &Path, args: &[&str]) -> Output {
        Command::new(bin_path())
            .env("XTOOLBOX_HOME", home)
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
             if [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"clone\" ]; then\n\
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
        assert_eq!(all_json["count"], 30);
        assert_eq!(all_json["commands"].as_array().unwrap().len(), 30);

        let mcp = run_cli(&home, &["schema", "--format", "mcp", "--json"]);
        assert!(mcp.status.success());
        let mcp_json: serde_json::Value = serde_json::from_slice(&mcp.stdout).unwrap();
        assert_eq!(mcp_json["format"], "mcp");
        assert_eq!(mcp_json["tools"].as_array().unwrap().len(), 30);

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
        let child = Command::new(bin_path())
            .env("XTOOLBOX_HOME", &home)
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
                r#"{"device":"U-PRIVATE","url":"https://example.invalid/?token=secret"}"#,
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
    fn cli_stage4_3_mcp_serves_stdio_ndjson_with_mock_xsim() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let paths = resolve_home_paths(&home);
        let log_path = dir.path().join("mcp-sim.log");
        seed_mock_xsim(&paths, &log_path);

        let mut child = Command::new(bin_path())
            .env("XTOOLBOX_HOME", &home)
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
        assert_eq!(frames[1]["result"]["tools"].as_array().unwrap().len(), 30);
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
        let mut child = Command::new(bin_path())
            .env("XTOOLBOX_HOME", home)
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
        assert!(schema.contains("\"count\":30"));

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
}
