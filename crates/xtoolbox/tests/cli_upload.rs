#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Output};
    use std::thread;
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use tempfile::TempDir;

    fn accept_with_timeout(listener: &TcpListener, timeout: Duration) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + timeout;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    return stream;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for HTTP client connection"
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("accept failed: {err}"),
            }
        }
    }

    const COOKIE: &str = "synthetic_session_secret";
    const CONTEXT: &str = "synthetic_context_secret";
    const KEYRING_COOKIE: &str = "synthetic_keyring_myac_secret";
    const KEYRING_CONTEXT: &str = "synthetic_keyring_itctx_secret";
    const KEYRING_ADC: &str = "synthetic_keyring_adc_secret";
    const CORRUPT_SECRET: &str = "synthetic_corrupt_keyring_secret";
    const KEY_ARGS: [&str; 4] = ["--key-id", "TEST123456", "--private-key", "key.p8"];

    // The PKCS#8 prefix and suffix enclose a synthetic 32-byte scalar of 0x42.
    fn synthetic_pem() -> String {
        let group = "QkJC";
        format!(
            "-----BEGIN PRIVATE KEY-----\n\
             ME0CAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEMzAxAgEBBCBC{}\n\
             {}QqAKBggqhkjOPQMBBw==\n\
             -----END PRIVATE KEY-----\n",
            group.repeat(4),
            group.repeat(6)
        )
    }

    // Store tiny uncompressed entries so the CLI tests need no external ZIP tool.
    fn fixture_zip(signed: bool) -> Vec<u8> {
        let plist = r#"<plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>dev.stackflip.Fixture</string>
            <key>CFBundleShortVersionString</key><string>2.0.0</string>
            <key>CFBundleVersion</key><string>7</string>
            <key>DTPlatformName</key><string>iphoneos</string>
        </dict></plist>"#;
        let mut entries = vec![("Info.plist", plist)];
        if signed {
            entries.push(("_CodeSignature/CodeResources", "signature"));
            entries.push(("embedded.mobileprovision", "profile"));
        }
        let count = u16::try_from(entries.len()).unwrap().to_le_bytes();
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

    fn fixture() -> TempDir {
        let home = TempDir::new().unwrap();
        fs::write(home.path().join("App.ipa"), fixture_zip(true)).unwrap();
        fs::write(home.path().join("key.p8"), synthetic_pem()).unwrap();
        fs::write(home.path().join("cookie"), COOKIE).unwrap();
        home
    }

    fn cli(home: &TempDir) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_xtoolbox"));
        cmd.env_clear()
            .env("HOME", home.path())
            .env("XTOOLBOX_HOME", home.path())
            .env("XTOOLBOX_NO_UPDATE_CHECK", "1")
            .current_dir(home.path());
        cmd
    }

    fn checked_output(cmd: &mut Command, success: bool) -> Output {
        let output = cmd.output().unwrap();
        for stream in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(stream);
            for secret in [
                "PRIVATE KEY",
                "ME0CAQ",
                "QkJCQk",
                "eyJ",
                COOKIE,
                CONTEXT,
                KEYRING_COOKIE,
                KEYRING_CONTEXT,
                KEYRING_ADC,
                CORRUPT_SECRET,
                "signed-url-token",
                "upload-token",
            ] {
                assert!(!text.contains(secret), "sensitive data in command output");
            }
        }
        assert_eq!(
            output.status.success(),
            success,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn dry_run(cmd: &mut Command) -> Value {
        let output = checked_output(cmd.args(["--dry-run", "--json"]), true);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["dry_run"], true);
        assert!(report["planned_requests"].is_array());
        report
    }

    #[test]
    fn help_documents_upload_and_all_authentication_modes() {
        let home = fixture();
        for args in [vec!["--help"], vec!["upload", "--help"]] {
            let output = checked_output(cli(&home).args(args), true);
            let help = String::from_utf8(output.stdout).unwrap();
            for term in ["upload", "Team API Key", "Individual API Key", "iris"] {
                assert!(help.contains(term), "missing {term}");
            }
        }
        let output = checked_output(cli(&home).args(["upload", "--help", "--json"]), true);
        let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
        let help = parsed["help"].as_str().unwrap();
        for term in [
            "--account",
            "XTOOLBOX_APPLE_ACCOUNT",
            "xtoolbox apple login",
            "POST /signin",
            "SRP-6a",
            "Hashcash",
            "Olympus /v1/session",
        ] {
            assert!(help.contains(term), "missing {term}");
        }
    }

    #[test]
    fn team_key_with_flag_path_and_explicit_or_inherited_issuer() {
        let home = fixture();
        for explicit in [true, false] {
            let mut cmd = cli(&home);
            cmd.args(["upload", "--ipa", "App.ipa", "--mode", "v1"])
                .args(KEY_ARGS);
            if explicit {
                cmd.args(["--issuer-id", "team-id"]);
            } else {
                cmd.env("ASC_ISSUER_ID", "team-id")
                    .env("ASC_MYACINFO", COOKIE);
            }
            let report = dry_run(&mut cmd);
            assert_eq!(report["mode"], "v1");
            assert_eq!(report["auth"]["key_kind"], "team");
            assert_eq!(report["auth"]["issuer_id"], "team-id");
        }
    }

    #[test]
    fn individual_key_with_positional_path_and_inherited_team_override() {
        let home = fixture();
        for args in [
            vec![],
            vec!["--individual"],
            vec!["--key-type", "individual"],
        ] {
            let mut cmd = cli(&home);
            cmd.args(["upload", "App.ipa"])
                .env("ASC_KEY_ID", "TEST123456")
                .env("ASC_PRIVATE_KEY_PATH", "key.p8")
                .env("ASC_MYACINFO", COOKIE);
            if !args.is_empty() {
                cmd.env("ASC_ISSUER_ID", "ignored-team").args(args);
            }
            let report = dry_run(&mut cmd);
            assert_eq!(report["auth"]["key_kind"], "individual");
            assert_eq!(report["auth"].get("issuer_id"), Some(&Value::Null));
        }
    }

    #[test]
    fn iris_cookie_from_file_or_environment_with_auto_detection() {
        let home = fixture();
        for args in [
            vec!["--mode", "iris", "--myacinfo-file", "cookie"],
            vec!["--myacinfo-file", "cookie"],
            vec![],
        ] {
            let mut cmd = cli(&home);
            cmd.args(["upload", "App.ipa", "--checksum-algo", "md5"])
                .env("ASC_ITCTX", CONTEXT);
            if args.is_empty() {
                cmd.env("ASC_MYACINFO", COOKIE);
            } else {
                cmd.args(args);
            }
            let report = dry_run(&mut cmd);
            assert_eq!(report["mode"], "iris");
            assert_eq!(
                report["base_url"],
                "https://appstoreconnect.apple.com/iris/v1"
            );
            assert_eq!(report["auth"].get("key_kind"), Some(&Value::Null));
            assert_eq!(report["checksum_algo"], "MD5");
        }
    }

    #[test]
    fn rejects_invalid_flags_ambiguous_paths_and_missing_credentials() {
        let home = fixture();
        for (args, hint) in [
            (vec!["--key-type", "team"], "--issuer-id"),
            (vec!["--individual", "--issuer-id", "team"], "sub"),
            (vec!["--ipa", "App.ipa"], "--ipa"),
            (vec!["App.ipa"], "--ipa"),
            (vec!["--concurrency", "99"], "1..=8"),
            (vec!["--poll-max", "0"], "--poll-max"),
            (vec!["--key-type", "invalid"], "--key-type"),
            (vec![], "Individual API Key"),
        ] {
            let output = checked_output(
                cli(&home)
                    .args(["upload", "App.ipa", "--dry-run", "--json"])
                    .args(args),
                false,
            );
            let error = String::from_utf8(output.stderr).unwrap();
            assert!(error.contains("xtoolbox upload:"));
            assert!(error.contains(hint), "{error}");
            if !output.stdout.is_empty() {
                assert!(serde_json::from_slice::<Value>(&output.stdout).is_ok());
            }
        }
    }

    #[test]
    fn unsigned_ipa_requires_explicit_override() {
        let home = fixture();
        fs::write(home.path().join("App.ipa"), fixture_zip(false)).unwrap();
        let mut cmd = cli(&home);
        cmd.args(["upload", "App.ipa", "--dry-run"]).args(KEY_ARGS);
        let out = checked_output(&mut cmd, false);
        assert!(
            String::from_utf8(out.stderr)
                .unwrap()
                .contains("--allow-unsigned")
        );
        assert_eq!(
            dry_run(cmd.arg("--allow-unsigned"))["ipa"]["has_code_signature"],
            false
        );
    }

    fn read_request(stream: &TcpStream, put: bool) -> (String, Vec<u8>) {
        let mut reader = BufReader::new(stream);
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        let mut length = 0;
        let mut bearer = false;
        let mut token = false;
        for _ in 0..64 {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
            let (name, value) = line.trim().split_once(':').unwrap();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => length = value.trim().parse().unwrap(),
                "authorization" => bearer = value.trim().starts_with("Bearer eyJ"),
                "x-upload" => token = value.trim() == "upload-token",
                "cookie" => panic!("unexpected cookie"),
                _ => {}
            }
        }
        assert_eq!(bearer, !put);
        assert_eq!(token, put);
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        (request, body)
    }

    fn upload_with_status(state: &'static str, json_output: bool) -> Output {
        let home = fixture();
        let ipa = fixture_zip(true);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let errors = if state == "FAILED" {
            json!([{"code":"BAD_SIG","description":"invalid signature"}])
        } else {
            json!([])
        };
        let server = thread::spawn(move || {
            for (prefix, response) in [
                (
                    "GET /v1/apps?",
                    json!({"data":[{"id":"42","attributes":{"bundleId":"dev.stackflip.Fixture"}}]}),
                ),
                ("POST /v1/buildUploads ", json!({"data":{"id":"build"}})),
                (
                    "POST /v1/buildUploadFiles ",
                    json!({"data":{"id":"file","attributes":{"uploadOperations":[{
                        "method":"PUT","url":format!("http://{addr}/put?sig=signed-url-token"),
                        "offset":0,"length":ipa.len(),"requestHeaders":[{"name":"X-Upload","value":"upload-token"}]
                    }]}}}),
                ),
                ("PUT /put?", json!({})),
                (
                    "PATCH /v1/buildUploadFiles/file ",
                    json!({"data":{"id":"file"}}),
                ),
                (
                    "GET /v1/buildUploads/build ",
                    json!({"data":{"attributes":{"state":state,"errors":errors}}}),
                ),
            ] {
                let mut stream = accept_with_timeout(&listener, Duration::from_secs(15));
                let put = prefix.starts_with("PUT");
                let (request, body) = read_request(&stream, put);
                assert!(request.starts_with(prefix));
                if put {
                    assert_eq!(body, ipa);
                }
                let data = response.to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
                    data.len()
                )
                .unwrap();
            }
        });
        let mut cmd = cli(&home);
        cmd.args([
            "upload",
            "App.ipa",
            "--base-url",
            &format!("http://{addr}/v1"),
        ])
        .args(KEY_ARGS)
        .args(["--wait", "--poll-max", "1", "--poll-interval-secs", "0"]);
        if json_output {
            cmd.arg("--json");
        }
        let result = checked_output(&mut cmd, state == "COMPLETE");
        assert_ne!(result.stdout, [] as [u8; 0]);
        server.join().unwrap();
        result
    }

    #[test]
    fn individual_upload_commits_and_polls_over_loopback() {
        let output = upload_with_status("COMPLETE", true);
        assert_eq!(output.status.code(), Some(0));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["auth"]["key_kind"], "individual");
        assert_eq!(report["auth"].get("issuer_id"), Some(&Value::Null));
        assert_eq!(report["final_status"]["state"], "COMPLETE");
        assert_eq!(report["chunks_uploaded"], 1);
    }

    #[test]
    fn failed_build_preserves_json_and_text_diagnostics() {
        let output = upload_with_status("FAILED", true);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["final_status"]["state"], "FAILED");
        assert!(String::from_utf8(output.stderr).unwrap().contains("FAILED"));
        let text = upload_with_status("FAILED", false);
        assert!(
            String::from_utf8(text.stdout)
                .unwrap()
                .contains("Final status: FAILED")
        );
        assert!(String::from_utf8(text.stderr).unwrap().contains("BAD_SIG"));
    }

    #[test]
    fn awaiting_upload_after_wait_fails() {
        let output = upload_with_status("AWAITING_UPLOAD", true);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["final_status"]["state"], "AWAITING_UPLOAD");
    }

    #[test]
    fn malformed_credentials_and_partial_key_configuration_fail_without_leaks() {
        let home = fixture();
        fs::write(
            home.path().join("key.p8"),
            format!("invalid {}", synthetic_pem()),
        )
        .unwrap();
        for args in [
            KEY_ARGS.as_slice(),
            &["--key-id", "TEST123456"],
            &["--private-key", "key.p8"],
            &["--mode", "iris"],
        ] {
            let output = checked_output(
                cli(&home)
                    .args(["upload", "App.ipa", "--dry-run", "--json"])
                    .args(args)
                    .env("ASC_MYACINFO", format!("{COOKIE}; injected=1"))
                    .env("ASC_ITCTX", CONTEXT),
                false,
            );
            let error: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(error["error"].is_string());
            if args.len() == 2 && args[0] != "--mode" {
                assert!(error["error"].as_str().unwrap().contains("v1 requires"));
            }
        }
    }

    #[cfg(unix)]
    struct MockKeyringFixture {
        home: TempDir,
        _bus: std::os::unix::net::UnixListener,
        keyring: xtoolbox_core::apple_auth::OsKeyring,
    }

    #[cfg(unix)]
    impl MockKeyringFixture {
        fn new() -> Self {
            use std::os::unix::{fs::PermissionsExt as _, net::UnixListener};
            use xtoolbox_core::apple_auth::{KeyringProbeEnv, OsKeyring};

            let home = fixture();
            let sessions_dir = home.path().join("sessions");
            fs::create_dir_all(&sessions_dir).unwrap();
            let bus = UnixListener::bind(home.path().join("bus")).unwrap();
            let binary = if cfg!(target_os = "macos") {
                "security"
            } else {
                "secret-tool"
            };
            let script = if cfg!(target_os = "macos") {
                format!(
                    "#!/bin/sh\ncd -- '{}'\ncase \"$1\" in\n\
                     show-keychain-info) exit 0 ;;\n\
                     -i) read -r line\n\
                         q='\"'\n\
                         rest=${{line#*-a $q}}\n\
                         acc=${{rest%%$q*}}\n\
                         printf '%s\\n' \"${{line##* }}\" > \"sessions/$acc\" ;;\n\
                     find-generic-password) test -f \"sessions/$6\" && /bin/cat \"sessions/$6\" || exit 44 ;;\n\
                     delete-generic-password) /bin/rm -f \"sessions/$5\" ;;\n\
                     esac\n",
                    home.path().display()
                )
            } else {
                format!(
                    "#!/bin/sh\ncd -- '{}'\ncase \"$1\" in\n\
                     store) /bin/cat > \"sessions/$6\" ;;\n\
                     lookup) test -f \"sessions/$5\" && /bin/cat \"sessions/$5\" || exit 1 ;;\n\
                     clear) /bin/rm -f \"sessions/$5\" ;;\n\
                     esac\n",
                    home.path().display()
                )
            };
            let bin_path = home.path().join(binary);
            fs::write(&bin_path, script).unwrap();
            fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o700)).unwrap();

            let keyring = OsKeyring::new(
                KeyringProbeEnv {
                    os: std::env::consts::OS.to_owned(),
                    dbus_session_bus_address: None,
                    xdg_runtime_dir: Some(home.path().to_path_buf()),
                },
                Some(home.path().as_os_str().to_owned()),
            );
            Self {
                home,
                _bus: bus,
                keyring,
            }
        }

        fn store_cookies(
            &self,
            account: &str,
            myacinfo: Option<&str>,
            itctx: Option<&str>,
            adc_download_auth: Option<&str>,
        ) {
            use xtoolbox_core::apple_auth::{AppleSessionCookies, KeyringBackend, SecretString};

            let cookies = AppleSessionCookies {
                myacinfo: myacinfo.map(SecretString::new),
                itctx: itctx.map(SecretString::new),
                adc_download_auth: adc_download_auth.map(SecretString::new),
            };
            self.keyring.store_session(account, &cookies).unwrap();
        }

        fn write_raw_session(&self, account: &str, raw: &str) {
            fs::write(self.home.path().join("sessions").join(account), raw).unwrap();
        }

        fn cli(&self) -> Command {
            let mut cmd = cli(&self.home);
            cmd.env("XDG_RUNTIME_DIR", self.home.path())
                .env("PATH", self.home.path());
            cmd
        }
    }

    #[cfg(unix)]
    #[test]
    fn iris_reuses_os_keyring_session_via_account_flag_and_env() {
        let env_fixture = MockKeyringFixture::new();
        env_fixture.store_cookies(
            "dev@example.test",
            Some(KEYRING_COOKIE),
            Some(KEYRING_CONTEXT),
            None,
        );
        env_fixture.store_cookies("myac-only@example.test", Some(KEYRING_COOKIE), None, None);

        let report_flag =
            dry_run(
                env_fixture
                    .cli()
                    .args(["upload", "App.ipa", "--account", "dev@example.test"]),
            );
        assert_eq!(report_flag["mode"], "iris");
        assert_eq!(report_flag["auth"]["session_source"], "keyring");
        assert_eq!(report_flag["auth"]["account_name"], "dev@example.test");
        assert_eq!(
            report_flag["auth"]["header_preview"],
            "myacinfo=[REDACTED]; itctx=[REDACTED]"
        );

        let report_env = dry_run(
            env_fixture
                .cli()
                .args(["upload", "App.ipa"])
                .env("XTOOLBOX_APPLE_ACCOUNT", "myac-only@example.test"),
        );
        assert_eq!(report_env["mode"], "iris");
        assert_eq!(report_env["auth"]["session_source"], "keyring");
        assert_eq!(report_env["auth"]["account_name"], "myac-only@example.test");
        assert_eq!(report_env["auth"]["header_preview"], "myacinfo=[REDACTED]");

        let report_supplemented = dry_run(
            env_fixture
                .cli()
                .args(["upload", "App.ipa"])
                .env("XTOOLBOX_APPLE_ACCOUNT", "myac-only@example.test")
                .env("ASC_ITCTX", CONTEXT),
        );
        assert_eq!(report_supplemented["auth"]["session_source"], "keyring");
        assert_eq!(
            report_supplemented["auth"]["header_preview"],
            "myacinfo=[REDACTED]; itctx=[REDACTED]"
        );
    }

    #[cfg(unix)]
    #[test]
    fn explicit_flags_and_env_override_keyring_sessions() {
        let env_fixture = MockKeyringFixture::new();
        env_fixture.store_cookies(
            "cli@example.test",
            Some(KEYRING_COOKIE),
            Some(KEYRING_CONTEXT),
            None,
        );
        env_fixture.write_raw_session(
            "corrupt@example.test",
            &format!("{{\"myacinfo\":\"{CORRUPT_SECRET}\""),
        );

        // --myacinfo-file wins over ASC_MYACINFO and a corrupt keyring session.
        let file_report = dry_run(
            env_fixture
                .cli()
                .args([
                    "upload",
                    "App.ipa",
                    "--myacinfo-file",
                    "cookie",
                    "--account",
                    "corrupt@example.test",
                ])
                .env("ASC_MYACINFO", KEYRING_COOKIE),
        );
        assert_eq!(file_report["auth"]["session_source"], "file");
        assert_eq!(file_report["auth"].get("account_name"), None);

        // ASC_MYACINFO wins over a corrupt keyring session.
        let env_report = dry_run(
            env_fixture
                .cli()
                .args(["upload", "App.ipa", "--account", "corrupt@example.test"])
                .env("ASC_MYACINFO", COOKIE),
        );
        assert_eq!(env_report["auth"]["session_source"], "explicit");
        assert_eq!(env_report["auth"].get("account_name"), None);

        // --account wins over XTOOLBOX_APPLE_ACCOUNT.
        let account_report = dry_run(
            env_fixture
                .cli()
                .args(["upload", "App.ipa", "--account", "cli@example.test"])
                .env("XTOOLBOX_APPLE_ACCOUNT", "corrupt@example.test"),
        );
        assert_eq!(account_report["auth"]["session_source"], "keyring");
        assert_eq!(account_report["auth"]["account_name"], "cli@example.test");

        // API key credentials win over --account unless --mode iris is explicit.
        let v1_report = dry_run(
            env_fixture
                .cli()
                .args(["upload", "App.ipa", "--account", "corrupt@example.test"])
                .args(KEY_ARGS),
        );
        assert_eq!(v1_report["mode"], "v1");
        assert_eq!(v1_report["auth"]["key_kind"], "individual");

        // Explicit --mode iris overrides inherited API key environment variables.
        let forced_iris = dry_run(
            env_fixture
                .cli()
                .args([
                    "upload",
                    "App.ipa",
                    "--mode",
                    "iris",
                    "--account",
                    "cli@example.test",
                ])
                .env("ASC_KEY_ID", "TEST123456")
                .env("ASC_PRIVATE_KEY_PATH", "key.p8"),
        );
        assert_eq!(forced_iris["mode"], "iris");
        assert_eq!(forced_iris["auth"]["session_source"], "keyring");
    }

    #[cfg(unix)]
    fn read_iris_request(
        stream: &TcpStream,
        put: bool,
        expected_cookie: &str,
    ) -> (String, Vec<u8>) {
        let mut reader = BufReader::new(stream);
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        let mut length = 0;
        let mut cookie_ok = false;
        let mut token = false;
        for _ in 0..64 {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
            let (name, value) = line.trim().split_once(':').unwrap();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => length = value.trim().parse().unwrap(),
                "cookie" => cookie_ok = value.trim() == expected_cookie,
                "x-upload" => token = value.trim() == "upload-token",
                "authorization" => panic!("unexpected authorization header in iris mode"),
                _ => {}
            }
        }
        assert_eq!(cookie_ok, !put, "cookie header mismatch on {request}");
        assert_eq!(token, put);
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        (request, body)
    }

    #[cfg(unix)]
    fn spawn_iris_upload_server(
        ipa: Vec<u8>,
        expected_cookie: String,
    ) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for (prefix, response) in [
                (
                    "GET /iris/v1/apps?",
                    json!({"data":[{"id":"42","attributes":{"bundleId":"dev.stackflip.Fixture"}}]}),
                ),
                (
                    "POST /iris/v1/buildUploads ",
                    json!({"data":{"id":"build"}}),
                ),
                (
                    "POST /iris/v1/buildUploadFiles ",
                    json!({"data":{"id":"file","attributes":{"uploadOperations":[{
                        "method":"PUT","url":format!("http://{addr}/put?sig=signed-url-token"),
                        "offset":0,"length":ipa.len(),"requestHeaders":[{"name":"X-Upload","value":"upload-token"}]
                    }]}}}),
                ),
                ("PUT /put?", json!({})),
                (
                    "PATCH /iris/v1/buildUploadFiles/file ",
                    json!({"data":{"id":"file"}}),
                ),
                (
                    "GET /iris/v1/buildUploads/build ",
                    json!({"data":{"attributes":{"state":"COMPLETE","errors":[]}}}),
                ),
            ] {
                let mut stream = accept_with_timeout(&listener, Duration::from_secs(15));
                let put = prefix.starts_with("PUT");
                let (request, body) = read_iris_request(&stream, put, &expected_cookie);
                assert!(request.starts_with(prefix), "{request}");
                if put {
                    assert_eq!(body, ipa);
                }
                let data = response.to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
                    data.len()
                )
                .unwrap();
            }
        });
        (addr, server)
    }

    #[cfg(unix)]
    #[test]
    fn keyring_iris_upload_sends_cookies_over_loopback_and_honors_itctx_override() {
        let env_fixture = MockKeyringFixture::new();
        env_fixture.store_cookies(
            "dev@example.test",
            Some(KEYRING_COOKIE),
            Some(KEYRING_CONTEXT),
            None,
        );
        let expected_cookie = format!("myacinfo={KEYRING_COOKIE}; itctx={CONTEXT}");
        let (addr, server) = spawn_iris_upload_server(fixture_zip(true), expected_cookie);

        let output = checked_output(
            env_fixture
                .cli()
                .args([
                    "upload",
                    "App.ipa",
                    "--account",
                    "dev@example.test",
                    "--base-url",
                    &format!("http://{addr}/iris/v1"),
                    "--wait",
                    "--poll-max",
                    "1",
                    "--poll-interval-secs",
                    "0",
                    "--json",
                ])
                .env("ASC_ITCTX", CONTEXT),
            true,
        );
        server.join().unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["mode"], "iris");
        assert_eq!(report["auth"]["session_source"], "keyring");
        assert_eq!(report["auth"]["account_name"], "dev@example.test");
        assert_eq!(report["final_status"]["state"], "COMPLETE");
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("reusing saved OS keyring iris session for dev@example.test")
        );
    }

    #[cfg(unix)]
    fn drain_http_headers(stream: &TcpStream) {
        let mut reader = BufReader::new(stream);
        for _ in 0..64 {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
        }
    }

    #[cfg(unix)]
    fn spawn_single_status_server(
        status_line: &'static str,
        body: String,
    ) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut stream = accept_with_timeout(&listener, Duration::from_secs(15));
            drain_http_headers(&stream);
            write!(
                stream,
                "{status_line}\r\nLocation: https://idmsa.apple.com/auth\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        (addr, server)
    }

    #[cfg(unix)]
    #[test]
    fn keyring_negative_space_missing_partial_corrupt_and_headless_sessions() {
        let env_fixture = MockKeyringFixture::new();
        env_fixture.store_cookies("adc-only@example.test", None, None, Some(KEYRING_ADC));
        env_fixture.write_raw_session(
            "corrupt@example.test",
            &format!("{{\"myacinfo\":\"{CORRUPT_SECRET}\""),
        );

        for (account, expected_hint) in [
            ("missing@example.test", "no saved Apple Account session"),
            ("adc-only@example.test", "missing required 'myacinfo'"),
            (
                "corrupt@example.test",
                "failed to load iris session from OS keyring",
            ),
        ] {
            let output = checked_output(
                env_fixture.cli().args([
                    "upload",
                    "App.ipa",
                    "--account",
                    account,
                    "--dry-run",
                    "--json",
                ]),
                false,
            );
            let error: Value = serde_json::from_slice(&output.stdout).unwrap();
            let msg = error["error"].as_str().unwrap();
            assert!(msg.contains(expected_hint), "{account}: {msg}");
        }

        if cfg!(target_os = "linux") {
            let headless = fixture();
            let output = checked_output(
                cli(&headless).args([
                    "upload",
                    "App.ipa",
                    "--account",
                    "dev@example.test",
                    "--dry-run",
                    "--json",
                ]),
                false,
            );
            let error: Value = serde_json::from_slice(&output.stdout).unwrap();
            let msg = error["error"].as_str().unwrap();
            assert!(msg.contains("headless"), "{msg}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn expired_keyring_session_returns_relogin_hint_without_leaks() {
        let env_fixture = MockKeyringFixture::new();
        env_fixture.store_cookies(
            "expired@example.test",
            Some(KEYRING_COOKIE),
            Some(KEYRING_CONTEXT),
            None,
        );

        for (status_line, body) in [
            (
                "HTTP/1.1 401 Unauthorized",
                json!({"errors":[{"code":"UNAUTHORIZED","detail":format!("bad {KEYRING_COOKIE}")}]})
                    .to_string(),
            ),
            ("HTTP/1.1 302 Found", String::new()),
        ] {
            let (addr, server) = spawn_single_status_server(status_line, body);
            let output = checked_output(
                env_fixture.cli().args([
                    "upload",
                    "App.ipa",
                    "--account",
                    "expired@example.test",
                    "--base-url",
                    &format!("http://{addr}/iris/v1"),
                    "--json",
                ]),
                false,
            );
            server.join().unwrap();
            let error: Value = serde_json::from_slice(&output.stdout).unwrap();
            let msg = error["error"].as_str().unwrap();
            assert!(
                msg.contains("xtoolbox apple login --account expired@example.test"),
                "{status_line}: {msg}"
            );
        }
    }
}
