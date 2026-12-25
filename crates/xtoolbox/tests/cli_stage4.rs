#![forbid(unsafe_code)]

#[cfg(test)]
mod stage4_cli_tests {
    use std::fs;
    use std::io::{BufRead, BufReader, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::process::{Command, Output, Stdio};
    use std::thread;
    use std::time::Duration;

    use tempfile::TempDir;
    use xtoolbox_core::manifest::ComponentId;
    use xtoolbox_core::paths::{EnvSnapshot, ToolboxPaths};
    use xtoolbox_core::store::{ComponentStore, InstallSentinel};

    fn bin_path() -> &'static str {
        env!("CARGO_BIN_EXE_xtoolbox")
    }

    fn resolve_home_paths(home: &Path) -> ToolboxPaths {
        ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(home.to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap()
    }

    fn seed_tool_script(
        paths: &ToolboxPaths,
        component: ComponentId,
        version: &str,
        rel_bin: &str,
        body: &str,
        activate: bool,
    ) {
        let store = ComponentStore::new(paths);
        let lock = store.acquire_lock(component).unwrap();
        let staging = paths
            .component_dir(component)
            .join(format!(".stage-{version}"));
        let exe = staging.join(rel_bin);
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, body).unwrap();
        let mut perms = fs::metadata(&exe).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&exe, perms).unwrap();
        let sentinel = InstallSentinel {
            version: version.to_owned(),
            sha256: "a".repeat(64),
            bytes: body.len() as u64,
            source_url: format!("https://example.invalid/{version}"),
            installed_at_unix: 1_700_000_000,
            trust: xtoolbox_core::store::InstallTrust::ManifestVerified,
        };
        store
            .commit_staged_dir(&lock, component, &staging, &sentinel)
            .unwrap();
        if activate {
            store.activate(&lock, component, version, 4, false).unwrap();
        }
    }

    fn run_cli_in(home: &Path, cwd: &Path, args: &[&str]) -> Output {
        Command::new(bin_path())
            .current_dir(cwd)
            .env("XTOOLBOX_HOME", home)
            .env("HOME", home.join(".test-home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME")
            .env("XTOOLBOX_SCREENSHOT_DELAY_MS", "0")
            .env_remove("CI")
            .env_remove("XTOOLBOX_NO_UPDATE_CHECK")
            .args(args)
            .output()
            .unwrap()
    }

    #[cfg(not(target_os = "macos"))]
    fn write_sample_app(dir: &Path, bundle_id: &str) -> std::path::PathBuf {
        let app = dir.join("Sample.app");
        fs::create_dir_all(&app).unwrap();
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
             \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\"><dict>\n\
             <key>CFBundleIdentifier</key><string>{bundle_id}</string>\n\
             </dict></plist>\n"
        );
        fs::write(app.join("Info.plist"), xml).unwrap();
        app
    }

    #[cfg(not(target_os = "macos"))]
    fn build_mock_xsim_script(calls_log: &Path, initial_state: &str) -> String {
        format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             if [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"list\" ] && [ \"$3\" = \"devices\" ]; then\n\
               printf '{{\"devices\":{{\"iOS-26-5\":[{{\"udid\":\"U-MOCK-1\",\"name\":\"iPhone 17e\",\"state\":\"{initial_state}\",\"isAvailable\":true}}]}}}}\\n'\n\
               exit 0\n\
             fi\n\
             if [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"launch\" ]; then\n\
               printf '%s: 4242\\n' \"$4\"\n\
               exit 0\n\
             fi\n\
             exit 0\n",
            calls_log.display()
        )
    }

    #[test]
    fn cli_stage4_project_pins_switch_versions_and_surface_in_status() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let paths = resolve_home_paths(&home);
        seed_tool_script(
            &paths,
            ComponentId::Xtool,
            "1.23.0",
            "xtool",
            "#!/bin/sh\necho xtool-1.23.0\n",
            false,
        );
        seed_tool_script(
            &paths,
            ComponentId::Xtool,
            "1.24.0",
            "xtool",
            "#!/bin/sh\necho xtool-1.24.0\n",
            true,
        );

        let proj = dir.path().join("workspace/sub");
        fs::create_dir_all(&proj).unwrap();
        fs::write(dir.path().join("workspace/.xtool-version"), "1.23.0\n").unwrap();

        let status: serde_json::Value =
            serde_json::from_slice(&run_cli_in(&home, &proj, &["status", "--json"]).stdout)
                .unwrap();
        assert_eq!(status["project_pins"]["pins"]["xtool"], "1.23.0");

        let which = run_cli_in(&home, &proj, &["which", "xtool"]);
        assert!(which.status.success());
        assert!(
            String::from_utf8(which.stdout)
                .unwrap()
                .contains("1.23.0/xtool")
        );

        let exec_pinned = run_cli_in(&home, &proj, &["xtool"]);
        assert_eq!(
            String::from_utf8(exec_pinned.stdout).unwrap().trim(),
            "xtool-1.23.0"
        );

        let unpinned_dir = dir.path().join("other");
        fs::create_dir_all(&unpinned_dir).unwrap();
        let exec_active = run_cli_in(&home, &unpinned_dir, &["xtool"]);
        assert_eq!(
            String::from_utf8(exec_active.stdout).unwrap().trim(),
            "xtool-1.24.0"
        );

        let missing_proj = dir.path().join("missing");
        fs::create_dir_all(&missing_proj).unwrap();
        fs::write(missing_proj.join(".xtool-version"), "xtool = 9.9.9\n").unwrap();
        let err_out = run_cli_in(&home, &missing_proj, &["which", "xtool"]);
        assert!(!err_out.status.success());
        assert!(String::from_utf8(err_out.stderr).unwrap().contains("9.9.9"));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn cli_stage4_run_plans_dry_run_and_executes_boot_install_launch() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let paths = resolve_home_paths(&home);
        let calls_log = dir.path().join("calls.log");
        seed_tool_script(
            &paths,
            ComponentId::Xsim,
            "0.1.0-dev",
            "bin/xsim",
            &build_mock_xsim_script(&calls_log, "Shutdown"),
            true,
        );
        let app = write_sample_app(dir.path(), "dev.stackflip.Sample");

        let dry = run_cli_in(
            &home,
            dir.path(),
            &["run", "--app", app.to_str().unwrap(), "--dry-run", "--json"],
        );
        assert!(
            dry.status.success(),
            "{}",
            String::from_utf8_lossy(&dry.stderr)
        );
        let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
        assert_eq!(dry_json["dry_run"], true);
        assert_eq!(dry_json["bundle_id"], "dev.stackflip.Sample");
        assert_eq!(dry_json["steps"].as_array().unwrap().len(), 4);

        fs::write(&calls_log, "").unwrap();
        let live = run_cli_in(
            &home,
            dir.path(),
            &[
                "run",
                "--app",
                app.to_str().unwrap(),
                "--json",
                "--",
                "--demo",
            ],
        );
        assert!(
            live.status.success(),
            "{}",
            String::from_utf8_lossy(&live.stderr)
        );
        let live_json: serde_json::Value = serde_json::from_slice(&live.stdout).unwrap();
        assert_eq!(live_json["dry_run"], false);
        assert_eq!(live_json["pid"], 4242);

        let recorded = fs::read_to_string(&calls_log).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(lines[1].starts_with("simctl boot U-MOCK-1"));
        assert!(lines[2].starts_with("simctl bootstatus U-MOCK-1"));
        assert!(lines[3].starts_with("simctl install U-MOCK-1"));
        assert!(lines[4].contains("simctl launch U-MOCK-1 dev.stackflip.Sample --demo"));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn cli_stage4_dry_run_prefers_standby_and_only_lists_devices() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let paths = resolve_home_paths(&home);
        let log = dir.path().join("calls.log");
        let devices = serde_json::json!({"devices": {"iOS-26-5": [
            {"udid": "U-COLD", "name": "Phone", "state": "Shutdown", "isAvailable": true},
            {"udid": "U-WARM", "name": "Phone", "state": "Standby", "isAvailable": true}
        ]}});
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nprintf '%s\\n' '{devices}'\n",
            log.display()
        );
        seed_tool_script(
            &paths,
            ComponentId::Xsim,
            "0.1.0-dev",
            "bin/xsim",
            &script,
            true,
        );
        let app = write_sample_app(dir.path(), "dev.stackflip.Sample");
        let dry = run_cli_in(
            &home,
            dir.path(),
            &["run", "--app", app.to_str().unwrap(), "--dry-run", "--json"],
        );
        assert!(
            dry.status.success(),
            "{}",
            String::from_utf8_lossy(&dry.stderr)
        );
        let plan: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
        assert_eq!(plan["dry_run"], true);
        assert_eq!(plan["device"]["udid"], "U-WARM");
        assert_eq!(plan["device"]["state"], "Standby");
        assert_eq!(plan["steps"][0]["step"], "boot");
        assert_eq!(plan["steps"][1]["step"], "bootstatus");
        assert_eq!(
            fs::read_to_string(log).unwrap(),
            "simctl list devices --json\n"
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn cli_stage4_run_does_not_retry_permanent_errors_or_echo_launch_arguments() {
        for detail in [
            "FBSOpenApplicationServiceErrorDomain Code=4 ApplicationNotFound",
            "FBSSystemService Code=4 SpringBoard",
            "launch failed",
        ] {
            let dir = TempDir::new().unwrap();
            let home = dir.path().join("tb");
            let attempts = dir.path().join("attempts");
            let script = format!(
                "#!/bin/sh\n\
                 if [ \"$2\" = list ]; then\n\
                   echo '{{\"devices\":{{\"iOS\":[{{\"udid\":\"U-FAIL\",\"name\":\"Phone\",\"state\":\"Booted\",\"isAvailable\":true}}]}}}}'\n\
                 elif [ \"$2\" = launch ]; then\n\
                   echo launch >> '{0}'\n\
                   if [ \"$(wc -l < '{0}')\" -eq 1 ]; then\n\
                     printf '%s: %s %s\\n' '{detail}' \"$5\" \"$6\" >&2\n\
                     exit 7\n\
                   fi\n\
                 fi\n",
                attempts.display()
            );
            seed_tool_script(
                &resolve_home_paths(&home),
                ComponentId::Xsim,
                "0.1.0-dev",
                "bin/xsim",
                &script,
                true,
            );
            let app = write_sample_app(dir.path(), "dev.stackflip.FailApp");
            let out = run_cli_in(
                &home,
                dir.path(),
                &[
                    "run",
                    "--app",
                    app.to_str().unwrap(),
                    "--json",
                    "--",
                    "--token=super-secret-value",
                    "--timeout=1",
                    "4",
                    "a",
                ],
            );
            assert_eq!(fs::read_to_string(attempts).unwrap(), "launch\n");
            assert!(!out.status.success());
            assert_eq!(out.stdout, [] as [u8; 0]);
            let error = String::from_utf8(out.stderr).unwrap();
            assert!(error.contains(&format!("simctl launch exited with 7: {detail}")));
            assert!(!error.contains("super-secret-value"));
            assert!(!error.contains("--timeout"));
            assert!(!error.contains("U-FAIL"));
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn cli_stage4_run_retries_transient_cold_boot_fbs_launch_error() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let paths = resolve_home_paths(&home);
        let state_flag = dir.path().join("retried");
        let retry_script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"list\" ]; then\n\
               printf '{{\"devices\":{{\"iOS-26-5\":[{{\"udid\":\"U-RETRY\",\"name\":\"iPhone 17e\",\"state\":\"Booted\",\"isAvailable\":true}}]}}}}\\n'\n\
               exit 0\n\
             fi\n\
             if [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"launch\" ]; then\n\
               if [ ! -f '{}' ]; then\n\
                 : > '{}'\n\
                 printf 'FBSOpenApplicationService err=timeout\\n' >&2\n\
                 exit 1\n\
               fi\n\
               printf '%s: 5151\\n' \"$4\"\n\
               exit 0\n\
             fi\n\
             exit 0\n",
            state_flag.display(),
            state_flag.display()
        );
        seed_tool_script(
            &paths,
            ComponentId::Xsim,
            "0.1.0-dev",
            "bin/xsim",
            &retry_script,
            true,
        );
        let app = write_sample_app(dir.path(), "dev.stackflip.RetryApp");

        let out = run_cli_in(
            &home,
            dir.path(),
            &["run", "--app", app.to_str().unwrap(), "--json"],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(json["pid"], 5151);
        assert!(state_flag.is_file());
    }

    #[cfg(unix)]
    #[test]
    fn cli_stage4_serve_exposes_0600_rpc_socket_and_cleanly_shuts_down() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let sock = dir.path().join("custom/rpc.sock");

        let child = Command::new(bin_path())
            .env("XTOOLBOX_HOME", &home)
            .env("HOME", home.join(".test-home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("CI")
            .args([
                "serve",
                "--socket",
                sock.to_str().unwrap(),
                "--max-requests",
                "4",
                "--json",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        for _ in 0..100 {
            if sock.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(sock.exists());
        let mode = fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let rpc = |line: &str| -> serde_json::Value {
            let mut stream = UnixStream::connect(&sock).unwrap();
            stream.write_all(line.as_bytes()).unwrap();
            stream.flush().unwrap();
            let mut resp = String::new();
            BufReader::new(stream).read_line(&mut resp).unwrap();
            serde_json::from_str(&resp).unwrap()
        };

        assert_eq!(
            rpc("{\"id\":1,\"method\":\"ping\"}\n")["result"]["pong"],
            true
        );
        assert_eq!(rpc("{\"id\":2,\"method\":\"status\"}\n")["ok"], true);
        assert_eq!(
            rpc("{\"id\":3,\"method\":\"engine.plan\"}\n")["result"]["polkit_action"],
            "dev.stackflip.xsim.install-engine"
        );
        assert_eq!(
            rpc("{\"id\":4,\"method\":\"shutdown\"}\n")["result"]["shutting_down"],
            true
        );

        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["requests_served"], 4);
        assert_eq!(report["shutdown_requested"], true);
        assert!(!sock.exists());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn cli_stage4_run_supports_terminate_openurl_and_screenshot_tolerating_unrunning_terminate() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let paths = resolve_home_paths(&home);
        let calls_log = dir.path().join("calls.log");
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             if [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"list\" ]; then\n\
               printf '{{\"devices\":{{\"iOS-26-5\":[{{\"udid\":\"U-EXT\",\"name\":\"iPhone 17e\",\"state\":\"Booted\",\"isAvailable\":true}}]}}}}\\n'\n\
               exit 0\n\
             fi\n\
             if [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"terminate\" ]; then\n\
               exit 1\n\
             fi\n\
             if [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"launch\" ]; then\n\
               printf '%s: 6161\\n' \"$4\"\n\
               exit 0\n\
             fi\n\
             if [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"io\" ] && [ \"$4\" = \"screenshot\" ]; then\n\
               printf 'png-placeholder' > \"$5\"\n\
               exit 0\n\
             fi\n\
             exit 0\n",
            calls_log.display()
        );
        seed_tool_script(
            &paths,
            ComponentId::Xsim,
            "0.1.0-dev",
            "bin/xsim",
            &script,
            true,
        );
        let app = write_sample_app(dir.path(), "dev.stackflip.ExtApp");
        let shot = dir.path().join("out/shot.png");
        fs::create_dir_all(shot.parent().unwrap()).unwrap();

        let start = std::time::Instant::now();
        let out = run_cli_in(
            &home,
            dir.path(),
            &[
                "run",
                "--app",
                app.to_str().unwrap(),
                "--terminate-existing",
                "--open-url",
                "https://stackflip.dev",
                "--screenshot",
                shot.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(start.elapsed() < Duration::from_millis(1500));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(json["pid"], 6161);
        assert_eq!(json["opened_url"], "https://stackflip.dev");
        assert_eq!(json["screenshot_path"], shot.to_str().unwrap());
        assert!(shot.is_file());

        let logged = fs::read_to_string(&calls_log).unwrap();
        assert!(logged.contains("simctl terminate U-EXT dev.stackflip.ExtApp"));
        assert!(logged.contains("simctl install U-EXT"));
        assert!(logged.contains("simctl launch U-EXT dev.stackflip.ExtApp"));
        assert!(logged.contains("simctl openurl U-EXT https://stackflip.dev"));
        assert!(logged.contains("simctl io U-EXT screenshot"));
    }

    #[cfg(unix)]
    #[cfg(not(target_os = "macos"))]
    fn setup_rpc_mock_server(
        dir: &Path,
        max_reqs: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf, std::process::Child) {
        let home = dir.join("tb");
        let paths = resolve_home_paths(&home);
        let calls_log = dir.join("rpc-sim.log");
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             if [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"list\" ] && [ \"$3\" = \"devices\" ]; then\n\
               printf '{{\"devices\":{{\"iOS-26-5\":[{{\"udid\":\"U-RPC\",\"name\":\"Phone\",\"state\":\"Shutdown\",\"isAvailable\":true}}]}}}}\\n'\n\
             elif [ \"$1\" = \"simctl\" ] && [ \"$2\" = \"list\" ] && [ \"$3\" = \"runtimes\" ]; then\n\
               printf '{{\"runtimes\":[{{\"version\":\"26.5\",\"name\":\"iOS 26.5\"}}]}}\\n'\n\
             fi\n",
            calls_log.display()
        );
        seed_tool_script(
            &paths,
            ComponentId::Xsim,
            "0.1.0-dev",
            "bin/xsim",
            &script,
            true,
        );
        let sock = paths.rpc_socket_path();
        let child = Command::new(bin_path())
            .env("XTOOLBOX_HOME", &home)
            .env("HOME", home.join(".test-home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("CI")
            .args(["serve", "--max-requests", max_reqs, "--json"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if sock.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(sock.exists());
        (home, calls_log, child)
    }

    #[cfg(unix)]
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn cli_stage4_rpc_sends_warm_standby_commands_over_default_socket() {
        let dir = TempDir::new().unwrap();
        let (home, log, child) = setup_rpc_mock_server(dir.path(), "2");
        let call = |method: &str, params: &str| {
            run_cli_in(
                &home,
                dir.path(),
                &["rpc", method, "--json", "--params", params],
            )
        };
        let standby = call("sim.standby", r#"{"device":"U1"}"#);
        let prewarm = call("sim.prewarm", r#"{"device":"U2"}"#);
        let server = child.wait_with_output().unwrap();
        assert!(
            server.status.success(),
            "{}",
            String::from_utf8_lossy(&server.stderr)
        );
        assert!(
            standby.status.success(),
            "{}",
            String::from_utf8_lossy(&standby.stderr)
        );
        assert!(
            prewarm.status.success(),
            "{}",
            String::from_utf8_lossy(&prewarm.stderr)
        );
        let frozen: serde_json::Value = serde_json::from_slice(&standby.stdout).unwrap();
        let warmed: serde_json::Value = serde_json::from_slice(&prewarm.stdout).unwrap();
        assert_eq!(
            frozen["result"],
            serde_json::json!({"device": "U1", "standby": true})
        );
        assert_eq!(
            warmed["result"],
            serde_json::json!({"device": "U2", "prewarmed": true})
        );
        assert_eq!(
            fs::read_to_string(log).unwrap(),
            "simctl standby U1\nsimctl prewarm U2\n"
        );
    }

    #[cfg(unix)]
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn cli_stage4_rpc_drives_live_serve_simulator_control_methods() {
        let dir = TempDir::new().unwrap();
        let (home, calls_log, child) = setup_rpc_mock_server(dir.path(), "9");

        let call_rpc = |method: &str, params: Option<&str>| -> serde_json::Value {
            let mut args = vec!["rpc", method, "--json"];
            if let Some(p) = params {
                args.push("--params");
                args.push(p);
            }
            let out = run_cli_in(&home, dir.path(), &args);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            serde_json::from_slice(&out.stdout).unwrap()
        };

        assert_eq!(call_rpc("ping", None)["result"]["pong"], true);
        let eng = call_rpc("engine.set", Some(r#"{"engine":"podman"}"#));
        assert_eq!(eng["result"]["container_engine"], "podman");
        let devs = call_rpc("sim.devices", None);
        assert_eq!(devs["result"]["devices"]["iOS-26-5"][0]["udid"], "U-RPC");
        let rts = call_rpc("sim.runtimes", None);
        assert_eq!(rts["result"]["runtimes"][0]["version"], "26.5");
        assert_eq!(
            call_rpc("sim.boot", Some(r#"{"device":"U-RPC"}"#))["result"]["booted"],
            true
        );
        let open_p = r#"{"device":"U-RPC","url":"https://stackflip.dev"}"#;
        assert_eq!(
            call_rpc("sim.openurl", Some(open_p))["result"]["opened"],
            true
        );
        let term_p = r#"{"device":"U-RPC","bundle_id":"dev.stackflip.App"}"#;
        assert_eq!(
            call_rpc("sim.terminate", Some(term_p))["result"]["terminated"],
            true
        );
        assert_eq!(
            call_rpc("sim.shutdown", Some(r#"{"device":"U-RPC"}"#))["result"]["shutdown"],
            true
        );
        assert_eq!(call_rpc("shutdown", None)["result"]["shutting_down"], true);

        let srv_out = child.wait_with_output().unwrap();
        assert!(srv_out.status.success());
        let logged = fs::read_to_string(&calls_log).unwrap();
        assert!(logged.contains("simctl boot U-RPC"));
        assert!(logged.contains("simctl openurl U-RPC https://stackflip.dev"));
        assert!(logged.contains("simctl terminate U-RPC dev.stackflip.App"));
        assert!(logged.contains("simctl shutdown U-RPC"));
    }

    #[cfg(unix)]
    fn seed_xdev_sibling_env(
        dir: &Path,
    ) -> (
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
        ToolboxPaths,
    ) {
        let home = dir.join("tb");
        let fake_home = dir.join("userhome");
        let sdk = fake_home.join(".swiftpm/swift-sdks/darwin.artifactbundle");
        fs::create_dir_all(&sdk).unwrap();
        let paths = resolve_home_paths(&home);
        seed_tool_script(
            &paths,
            ComponentId::Xtool,
            "1.24.0",
            "xtool.AppImage",
            "#!/bin/sh\necho xtool\n",
            true,
        );
        let xdev_script = format!(
            "#!/bin/sh\nprintf 'XTOOLBOX_HOME=%s\\nXTOOLBOX_DATA_DIR=%s\\nXTOOLBOX_CACHE_DIR=%s\\nXTOOLBOX_XTOOL=%s\\nXTOOLBOX_DARWIN_SDK=%s\\nXTOOLBOX_SIMCTL=%s\\n' \"$XTOOLBOX_HOME\" \"$XTOOLBOX_DATA_DIR\" \"$XTOOLBOX_CACHE_DIR\" \"$XTOOLBOX_XTOOL\" \"$XTOOLBOX_DARWIN_SDK\" \"$XTOOLBOX_SIMCTL\"\n'{}' which xtool --json\n",
            bin_path()
        );
        seed_tool_script(
            &paths,
            ComponentId::Xdev,
            "0.1.0-dev",
            "bin/xdev",
            &xdev_script,
            true,
        );
        seed_tool_script(
            &paths,
            ComponentId::Xsim,
            "0.1.0-dev",
            "bin/xsim",
            "#!/bin/sh\necho xsim\n",
            true,
        );
        fs::create_dir_all(paths.bin_dir()).unwrap();
        // Omit `bin/simctl` to verify XTOOLBOX_SIMCTL works regardless of bare_shims.
        drop(fs::remove_file(paths.bin_dir().join("simctl")));
        let xtoolbox_shim = paths.bin_dir().join("xtoolbox");
        drop(fs::remove_file(&xtoolbox_shim));
        std::os::unix::fs::symlink(bin_path(), &xtoolbox_shim).unwrap();
        (home, fake_home, sdk, paths)
    }

    #[cfg(unix)]
    #[test]
    fn cli_stage4_resolves_xdev_which_and_injects_managed_sibling_env() {
        let dir = TempDir::new().unwrap();
        let (home, fake_home, sdk, paths) = seed_xdev_sibling_env(dir.path());
        let which_out = run_cli_in(&home, dir.path(), &["which", "xdev", "--json"]);
        assert!(which_out.status.success());
        let parsed: serde_json::Value = serde_json::from_slice(&which_out.stdout).unwrap();
        assert_eq!(parsed["tool"], "xdev");
        assert!(
            parsed["path"]
                .as_str()
                .unwrap()
                .ends_with("tools/xdev/0.1.0-dev/bin/xdev")
        );

        let exec_out = Command::new(bin_path())
            .current_dir(dir.path())
            .env("HOME", &fake_home)
            .env("XTOOLBOX_HOME", &home)
            .env_remove("XTOOLBOX_DARWIN_SDK")
            .env_remove("CI")
            .env_remove("XTOOLBOX_NO_UPDATE_CHECK")
            .args(["xdev", "doctor"])
            .output()
            .unwrap();
        assert!(
            exec_out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&exec_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&exec_out.stdout);
        assert!(stdout.contains(&format!("XTOOLBOX_HOME={}", home.display())));
        assert!(stdout.contains(&format!("XTOOLBOX_DATA_DIR={}", paths.data_dir().display())));
        assert!(stdout.contains(&format!(
            "XTOOLBOX_CACHE_DIR={}",
            paths.cache_dir().display()
        )));
        assert!(stdout.contains("xtool.AppImage"));
        assert!(stdout.contains(&format!("XTOOLBOX_DARWIN_SDK={}", sdk.display())));
        if cfg!(target_os = "macos") {
            assert!(stdout.contains("XTOOLBOX_SIMCTL=/usr/bin/xcrun"));
        } else {
            assert!(stdout.contains(&format!(
                "XTOOLBOX_SIMCTL={}",
                paths.bin_dir().join("xtoolbox").display()
            )));
        }
        assert!(stdout.contains("\"tool\": \"xtool\""));
    }

    #[cfg(unix)]
    fn stage_real_xtoolbox(paths: &ToolboxPaths, version: &str) {
        let store = ComponentStore::new(paths);
        let lock = store.acquire_lock(ComponentId::Xtoolbox).unwrap();
        let staging = paths
            .component_dir(ComponentId::Xtoolbox)
            .join(format!(".stage-{version}"));
        let exe = staging.join("bin/xtoolbox");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::copy(bin_path(), &exe).unwrap();
        let sentinel = InstallSentinel {
            version: version.to_owned(),
            sha256: "b".repeat(64),
            bytes: fs::metadata(&exe).unwrap().len(),
            source_url: format!("https://example.invalid/xtoolbox-{version}"),
            installed_at_unix: 1_700_000_000,
            trust: xtoolbox_core::store::InstallTrust::ManifestVerified,
        };
        store
            .commit_staged_dir(&lock, ComponentId::Xtoolbox, &staging, &sentinel)
            .unwrap();
        store
            .activate(&lock, ComponentId::Xtoolbox, version, 4, false)
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cli_stage4_default_bare_xdev_and_xsim_shims_dispatch_and_respect_bypass() {
        let dir = TempDir::new().unwrap();
        let fake_home = dir.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();
        let home = dir.path().join("xtoolbox_home");
        let paths = resolve_home_paths(&home);

        stage_real_xtoolbox(&paths, "0.1.0-dev");
        seed_tool_script(
            &paths,
            ComponentId::Xdev,
            "0.1.0-dev",
            "bin/xdev",
            "#!/bin/sh\nprintf 'XDEV_ARGS=%s\\nXTOOLBOX_DATA_DIR=%s\\nXTOOLBOX_CACHE_DIR=%s\\n' \"$*\" \"$XTOOLBOX_DATA_DIR\" \"$XTOOLBOX_CACHE_DIR\"\n",
            true,
        );
        seed_tool_script(
            &paths,
            ComponentId::Xsim,
            "0.1.0-dev",
            "bin/xsim",
            "#!/bin/sh\nprintf 'XSIM_ARGS=%s\\nXSIM_APPLE_STORE=%s\\nXSIM_RUNTIMES_DIR=%s\\nXSIM_STATE_DIR=%s\\n' \"$*\" \"$XSIM_APPLE_STORE\" \"$XSIM_RUNTIMES_DIR\" \"$XSIM_STATE_DIR\"\n",
            true,
        );

        assert!(paths.shim_path("xtoolbox").is_symlink());
        assert!(paths.shim_path("xdev").is_symlink());
        assert!(paths.shim_path("xsim").is_symlink());
        assert!(!paths.shim_path("xtool").exists());
        assert!(!paths.shim_path("swift").exists());
        assert!(!paths.shim_path("simctl").exists());

        assert_bare_xdev_and_xsim_dispatch(&home, &fake_home, &paths);
        assert_bare_shim_bypass(dir.path(), &home, &fake_home, &paths);
    }

    #[cfg(unix)]
    fn assert_bare_xdev_and_xsim_dispatch(home: &Path, fake_home: &Path, paths: &ToolboxPaths) {
        let xdev_out = Command::new(paths.shim_path("xdev"))
            .env("HOME", fake_home)
            .env("XTOOLBOX_HOME", home)
            .env_remove("CI")
            .env_remove("XTOOLBOX_NO_UPDATE_CHECK")
            .args(["doctor", "--json"])
            .output()
            .unwrap();
        assert!(xdev_out.status.success());
        let xdev_stdout = String::from_utf8(xdev_out.stdout).unwrap();
        assert!(xdev_stdout.contains("XDEV_ARGS=doctor --json"));
        assert!(xdev_stdout.contains(&format!("XTOOLBOX_DATA_DIR={}", paths.data_dir().display())));
        assert!(xdev_stdout.contains(&format!(
            "XTOOLBOX_CACHE_DIR={}",
            paths.cache_dir().display()
        )));

        let xsim_out = Command::new(paths.shim_path("xsim"))
            .env("HOME", fake_home)
            .env("XTOOLBOX_HOME", home)
            .env_remove("XSIM_APPLE_STORE")
            .env_remove("XSIM_RUNTIMES_DIR")
            .env_remove("XSIM_STATE_DIR")
            .env_remove("CI")
            .env_remove("XTOOLBOX_NO_UPDATE_CHECK")
            .args(["version", "--json"])
            .output()
            .unwrap();
        assert!(xsim_out.status.success());
        let xsim_stdout = String::from_utf8(xsim_out.stdout).unwrap();
        assert!(xsim_stdout.contains("XSIM_ARGS=version --json"));
        let xsim_contract = paths.xsim_env_contract();
        assert!(xsim_stdout.contains(&format!(
            "XSIM_APPLE_STORE={}",
            xsim_contract.apple_store_dir().display()
        )));
        assert!(xsim_stdout.contains(&format!(
            "XSIM_RUNTIMES_DIR={}",
            xsim_contract.runtimes_dir().display()
        )));
        assert!(xsim_stdout.contains(&format!(
            "XSIM_STATE_DIR={}",
            xsim_contract.state_dir().display()
        )));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cli_stage4_xcrun_shim_runs_simctl_and_tools_on_path() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("xtoolbox_home");
        let paths = resolve_home_paths(&home);
        stage_real_xtoolbox(&paths, "0.1.0-dev");
        seed_tool_script(
            &paths,
            ComponentId::Xsim,
            "0.1.0-dev",
            "bin/xsim",
            "#!/bin/sh\necho \"xsim:$*\"\nexit 149\n",
            true,
        );
        ComponentStore::new(&paths).sync_shims(true).unwrap();
        let tools = dir.path().join("tools");
        fs::create_dir_all(&tools).unwrap();
        let other = tools.join("othertool");
        fs::write(&other, "#!/bin/sh\necho \"other:$*\"\n").unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
        let xcrun = |args: &[&str]| {
            let out = Command::new(paths.shim_path("xcrun"))
                .env("HOME", dir.path())
                .env("XTOOLBOX_HOME", &home)
                .env(
                    "PATH",
                    format!("{}:{}", paths.bin_dir().display(), tools.display()),
                )
                .args(args)
                .output()
                .unwrap();
            let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
            (
                out.status.code().unwrap(),
                text(out.stdout),
                text(out.stderr),
            )
        };
        // The answer and the exit status of `simctl` come through unchanged.
        let boot = xcrun(&["--sdk", "iphonesimulator", "simctl", "boot", "--fresh", "X"]);
        assert_eq!(
            boot,
            (
                149,
                "xsim:simctl boot --fresh X\n".to_owned(),
                String::new()
            )
        );
        assert_eq!(
            xcrun(&["othertool", "-h"]),
            (0, "other:-h\n".to_owned(), String::new())
        );
        let found = |path: &Path| (0, format!("{}\n", path.display()), String::new());
        assert_eq!(
            xcrun(&["--find", "simctl"]),
            found(&paths.shim_path("simctl"))
        );
        assert_eq!(xcrun(&["-f", "othertool"]), found(&other));

        for args in [&["altool"][..], &["--find", "altool"]] {
            let (code, stdout, stderr) = xcrun(args);
            assert_eq!((code, stdout.as_str()), (72, ""));
            assert!(
                stderr.contains("unable to find utility \"altool\""),
                "{stderr}"
            );
        }
        for args in [&["--show-sdk-path"][..], &["--sdk"], &["--bogus"]] {
            let (code, stdout, stderr) = xcrun(args);
            assert_eq!((code, stdout.as_str()), (1, ""), "{args:?}");
            assert!(stderr.starts_with("xcrun: error: "), "{stderr}");
        }
    }

    #[cfg(unix)]
    fn assert_bare_shim_bypass(root: &Path, home: &Path, fake_home: &Path, paths: &ToolboxPaths) {
        let missing_bypass = Command::new(paths.shim_path("xdev"))
            .env("HOME", fake_home)
            .env("XTOOLBOX_HOME", home)
            .env("XTOOLBOX_BYPASS", "xdev")
            .env("PATH", paths.bin_dir())
            .arg("doctor")
            .output()
            .unwrap();
        assert_eq!(missing_bypass.status.code(), Some(2));
        assert_eq!(missing_bypass.stdout, [] as [u8; 0]);
        assert!(
            String::from_utf8_lossy(&missing_bypass.stderr)
                .contains("bypassed via XTOOLBOX_BYPASS")
        );

        let fallback_dir = root.join("fallback-bin");
        fs::create_dir_all(&fallback_dir).unwrap();
        for tool in ["xdev", "xsim"] {
            let bin = fallback_dir.join(tool);
            fs::write(&bin, format!("#!/bin/sh\necho \"fallback-{tool}:$*\"\n")).unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let joined_path = format!("{}:{}", paths.bin_dir().display(), fallback_dir.display());
        for tool in ["xdev", "xsim"] {
            let bypassed = Command::new(paths.shim_path(tool))
                .env("HOME", fake_home)
                .env("XTOOLBOX_HOME", home)
                .env("XTOOLBOX_BYPASS", tool)
                .env("PATH", &joined_path)
                .arg("check-arg")
                .output()
                .unwrap();
            assert!(bypassed.status.success());
            assert_eq!(
                String::from_utf8(bypassed.stdout).unwrap().trim(),
                format!("fallback-{tool}:check-arg")
            );
        }
    }
}
