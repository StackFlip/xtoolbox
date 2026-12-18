#![forbid(unsafe_code)]

#[cfg(test)]
mod stage3_cli_tests {
    use std::fs;
    #[cfg(not(target_os = "macos"))]
    use std::io::{BufRead, BufReader, Cursor, Write};
    #[cfg(not(target_os = "macos"))]
    use std::net::TcpListener;
    #[cfg(not(target_os = "macos"))]
    use std::os::unix::fs::{PermissionsExt, symlink};
    #[cfg(not(target_os = "macos"))]
    use std::path::Path;
    use std::process::Command;
    #[cfg(not(target_os = "macos"))]
    use std::process::Output;
    #[cfg(not(target_os = "macos"))]
    use std::thread;

    #[cfg(not(target_os = "macos"))]
    use flate2::Compression;
    #[cfg(not(target_os = "macos"))]
    use flate2::write::GzEncoder;
    #[cfg(not(target_os = "macos"))]
    use sha2::{Digest, Sha256};
    #[cfg(not(target_os = "macos"))]
    use tar::{Builder, Header};
    use tempfile::TempDir;

    fn bin_path() -> &'static str {
        env!("CARGO_BIN_EXE_xtoolbox")
    }

    #[cfg(not(target_os = "macos"))]
    fn sha256_hex(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    #[cfg(not(target_os = "macos"))]
    fn build_tar_gz_script(rel_path: &str, script_body: &str) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let mut builder = Builder::new(encoder);
        let mut header = Header::new_gnu();
        header.set_size(script_body.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, rel_path, script_body.as_bytes())
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[cfg(not(target_os = "macos"))]
    fn build_mock_xsim_tar(version: &str) -> Vec<u8> {
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"version\" ] && [ \"$2\" = \"--json\" ]; then\n\
               printf '{{\"name\":\"xsim\",\"version\":\"{version}\"}}\\n'\n\
               exit 0\n\
             fi\n\
             printf 'VER={version}|ARGS=%s|STORE=%s|RUNTIMES=%s|STATE=%s|CONFIG=%s|ENGINE=%s\\n' \\\n\
               \"$*\" \"${{XSIM_APPLE_STORE:-}}\" \"${{XSIM_RUNTIMES_DIR:-}}\" \\\n\
               \"${{XSIM_STATE_DIR:-}}\" \"${{XSIM_CONFIG_DIR:-}}\" \"${{XSIM_ENGINE:-}}\"\n"
        );
        build_tar_gz_script("bin/xsim", &script)
    }

    #[cfg(not(target_os = "macos"))]
    fn handle_http_request(mut stream: std::net::TcpStream, routes: &[(String, Vec<u8>)]) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        reader.read_line(&mut req_line).unwrap();
        let path = req_line.split_whitespace().nth(1).unwrap_or("/");
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
        }
        let body = routes
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, b)| b.as_slice());
        let res = match body {
            Some(bytes) => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                stream
                    .write_all(hdr.as_bytes())
                    .and_then(|()| stream.write_all(bytes))
            }
            None => stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
        };
        if let Err(_err) = res.and_then(|()| stream.flush()) {}
    }

    #[cfg(not(target_os = "macos"))]
    fn spawn_static_server(
        listener: TcpListener,
        routes: Vec<(String, Vec<u8>)>,
        expected_requests: usize,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for _ in 0..expected_requests {
                let (stream, _) = listener.accept().unwrap();
                handle_http_request(stream, &routes);
            }
        })
    }

    #[cfg(not(target_os = "macos"))]
    fn build_signed_xsim_manifest(
        kp: &minisign::KeyPair,
        server_url: &str,
        ver: &str,
        tar_path: &str,
        tar_bytes: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let asset_key = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        let digest = format!("sha256:{}", sha256_hex(tar_bytes));
        let json = serde_json::json!({
            "schema": 1,
            "channel": "stable",
            "published_at": "2026-12-08T00:00:00Z",
            "xtoolbox": { "version": "0.1.0", "min_version_to_apply": "0.1.0-0", "assets": {} },
            "components": {
                "xsim": {
                    "version": ver,
                    "status": "stable",
                    "assets": {
                        asset_key: {
                            "url": format!("{server_url}{tar_path}"),
                            "sha256": sha256_hex(tar_bytes),
                            "bytes": tar_bytes.len()
                        }
                    },
                    "oci": {
                        "repository": "ghcr.io/stackflip/xsim-runtime",
                        "tag": format!("test-{ver}"),
                        "digest": digest,
                        "image_id": sha256_hex(tar_bytes),
                        "platform": "linux/amd64"
                    }
                }
            },
            "compat": []
        });
        let raw = serde_json::to_vec(&json).unwrap();
        let sig = minisign::sign(Some(&kp.pk), &kp.sk, Cursor::new(&raw), None, None)
            .unwrap()
            .to_string()
            .into_bytes();
        (raw, sig)
    }

    #[cfg(not(target_os = "macos"))]
    fn run_cli(home: &Path, args: &[&str]) -> Output {
        Command::new(bin_path())
            .env("XTOOLBOX_HOME", home)
            .env("HOME", home.parent().unwrap_or(home).join("home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("XSIM_APPLE_STORE")
            .env_remove("XSIM_RUNTIMES_DIR")
            .env_remove("XSIM_STATE_DIR")
            .env_remove("XSIM_CONFIG_DIR")
            .env_remove("XSIM_ENGINE")
            .env_remove("CI")
            .env_remove("XTOOLBOX_NO_UPDATE_CHECK")
            .args(args)
            .output()
            .unwrap()
    }

    #[cfg(not(target_os = "macos"))]
    fn run_manifest_cli(home: &Path, prefix: &[&str], url: &str, pubkey: &str) -> Output {
        let mut args: Vec<&str> = prefix.to_vec();
        args.extend([
            "--channel",
            "stable",
            "--manifest-url",
            url,
            "--manifest-pubkey",
            pubkey,
            "--allow-loopback-http",
            "--json",
        ]);
        run_cli(home, &args)
    }

    #[cfg(not(target_os = "macos"))]
    fn write_mock_executable(dir: &Path, name: &str, body: &str) {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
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

    #[cfg(not(target_os = "macos"))]
    fn assert_xsim_dispatch_and_shims(dir_path: &Path, home: &Path) {
        let simctl_out = run_cli(home, &["simctl", "list", "devices", "--json"]);
        assert!(
            simctl_out.status.success(),
            "{}",
            String::from_utf8_lossy(&simctl_out.stderr)
        );
        let simctl_line = String::from_utf8(simctl_out.stdout).unwrap();
        assert!(simctl_line.contains("VER=0.1.0"));
        assert!(simctl_line.contains("ARGS=simctl list devices --json"));
        assert!(simctl_line.contains(&format!("STORE={}", home.join("data/apple").display())));
        assert!(simctl_line.contains(&format!(
            "RUNTIMES={}",
            home.join("data/runtimes").display()
        )));
        assert!(simctl_line.contains(&format!("STATE={}", home.join("state/xsim").display())));
        assert!(simctl_line.contains(&format!("CONFIG={}", home.join("config/xsim").display())));
        assert!(simctl_line.contains("ENGINE=docker"));

        let fake_home = dir_path.join("home");
        let override_out = Command::new(bin_path())
            .env("XTOOLBOX_HOME", home)
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME")
            .env("XSIM_ENGINE", "podman")
            .args(["xsim", "compat", "audit", "--strict"])
            .output()
            .unwrap();
        assert!(override_out.status.success());
        let override_line = String::from_utf8(override_out.stdout).unwrap();
        assert!(override_line.contains("ARGS=compat audit --strict"));
        assert!(override_line.contains("ENGINE=podman"));

        let shim_path = dir_path.join("simctl");
        symlink(bin_path(), &shim_path).unwrap();
        let shim_out = Command::new(&shim_path)
            .env("XTOOLBOX_HOME", home)
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("XSIM_ENGINE")
            .args(["boot", "UDID-1"])
            .output()
            .unwrap();
        assert!(shim_out.status.success());
        assert!(
            String::from_utf8(shim_out.stdout)
                .unwrap()
                .contains("ARGS=simctl boot UDID-1")
        );
    }

    #[cfg(not(target_os = "macos"))]
    fn assert_xsim_install_and_setup(
        home: &Path,
        fake_home: &Path,
        mock_bin: &Path,
        m1_url: &str,
        pubkey: &str,
    ) {
        let setup_out = Command::new(bin_path())
            .env("XTOOLBOX_HOME", home)
            .env("HOME", fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME")
            .env("PATH", mock_bin)
            .args(["setup", "--engine", "docker", "--json"])
            .output()
            .unwrap();
        assert!(
            setup_out.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&setup_out.stdout),
            String::from_utf8_lossy(&setup_out.stderr)
        );
        let bashrc = fs::read_to_string(fake_home.join(".bashrc")).unwrap();
        assert!(bashrc.contains(&home.join("config/env").display().to_string()));
        let zshrc = fs::read_to_string(fake_home.join(".zshrc")).unwrap();
        assert!(zshrc.contains(&home.join("config/env").display().to_string()));
        let fish_rc = fs::read_to_string(fake_home.join(".config/fish/config.fish")).unwrap();
        assert!(fish_rc.contains(&home.join("config/env.fish").display().to_string()));

        let inst1 = run_manifest_cli(home, &["install", "xsim"], m1_url, pubkey);
        assert!(
            inst1.status.success(),
            "{}",
            String::from_utf8_lossy(&inst1.stderr)
        );
        let inst1_json: serde_json::Value = serde_json::from_slice(&inst1.stdout).unwrap();
        assert_eq!(inst1_json["version"], "0.1.0");

        let which_simctl = run_cli(home, &["which", "simctl", "--json"]);
        assert!(which_simctl.status.success());
        let which_json: serde_json::Value = serde_json::from_slice(&which_simctl.stdout).unwrap();
        assert!(
            which_json["path"]
                .as_str()
                .unwrap()
                .ends_with("0.1.0/bin/xsim")
        );

        let which_xsim = run_cli(home, &["which", "xsim"]);
        assert!(which_xsim.status.success());
        assert!(
            String::from_utf8(which_xsim.stdout)
                .unwrap()
                .contains("0.1.0/bin/xsim")
        );

        let status_json: serde_json::Value =
            serde_json::from_slice(&run_cli(home, &["status", "--json"]).stdout).unwrap();
        assert_eq!(status_json["container_engine"], "docker");
    }

    #[cfg(not(target_os = "macos"))]
    fn assert_xsim_update_and_rollback(home: &Path, m2_url: &str, pubkey: &str) {
        let upd = run_manifest_cli(home, &["update", "xsim"], m2_url, pubkey);
        assert!(
            upd.status.success(),
            "{}",
            String::from_utf8_lossy(&upd.stderr)
        );
        assert!(
            String::from_utf8(run_cli(home, &["which", "xsim"]).stdout)
                .unwrap()
                .contains("0.2.0/bin/xsim")
        );

        let rb = run_cli(home, &["rollback", "xsim", "--json"]);
        assert!(
            rb.status.success(),
            "{}",
            String::from_utf8_lossy(&rb.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&rb.stdout).unwrap()["restored_version"],
            "0.1.0"
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn cli_stage3_install_setup_dispatch_update_and_rollback_xsim() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let fake_home = dir.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();
        let mock_bin = dir.path().join("mock-bin");
        fs::create_dir_all(&mock_bin).unwrap();
        write_mock_executable(&mock_bin, "docker", "#!/bin/sh\necho 'Docker mock ok'\n");

        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let tar1 = build_mock_xsim_tar("0.1.0");
        let tar2 = build_mock_xsim_tar("0.2.0");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_url = format!("http://{}", listener.local_addr().unwrap());
        let (m1, s1) =
            build_signed_xsim_manifest(&kp, &server_url, "0.1.0", "/xsim-1.tar.gz", &tar1);
        let (m2, s2) =
            build_signed_xsim_manifest(&kp, &server_url, "0.2.0", "/xsim-2.tar.gz", &tar2);
        let server = spawn_static_server(
            listener,
            vec![
                ("/v1/manifest.json".to_owned(), m1),
                ("/v1/manifest.json.minisig".to_owned(), s1),
                ("/xsim-1.tar.gz".to_owned(), tar1),
                ("/v2/manifest.json".to_owned(), m2),
                ("/v2/manifest.json.minisig".to_owned(), s2),
                ("/xsim-2.tar.gz".to_owned(), tar2),
            ],
            6,
        );

        let m1_url = format!("{server_url}/v1/manifest.json");
        let m2_url = format!("{server_url}/v2/manifest.json");
        assert_xsim_install_and_setup(&home, &fake_home, &mock_bin, &m1_url, &pubkey);
        assert_xsim_dispatch_and_shims(dir.path(), &home);
        assert_xsim_update_and_rollback(&home, &m2_url, &pubkey);
        server.join().unwrap();
    }

    #[test]
    fn cli_apple_stage_runtime_pins_dmg_reference_against_remove() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let fake_home = dir.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();

        let dmg = dir.path().join("iOS_26.5_Simulator_Runtime.dmg");
        fs::write(&dmg, synthetic_dmg("26.5", b"stage3-runtime-dmg")).unwrap();

        let imported = Command::new(bin_path())
            .env("XTOOLBOX_HOME", &home)
            .env("HOME", &fake_home)
            .args(["apple", "import", dmg.to_str().unwrap(), "--copy", "--json"])
            .output()
            .unwrap();
        assert!(imported.status.success());
        let import_json: serde_json::Value = serde_json::from_slice(&imported.stdout).unwrap();
        let sha = import_json["record"]["sha256"].as_str().unwrap();
        let prefix = sha.get(..12).unwrap();

        let staged = Command::new(bin_path())
            .env("XTOOLBOX_HOME", &home)
            .env("HOME", &fake_home)
            .args(["apple", "stage-runtime", prefix, "26.5", "--json"])
            .output()
            .unwrap();
        assert!(
            staged.status.success(),
            "{}",
            String::from_utf8_lossy(&staged.stderr)
        );
        let staged_json: serde_json::Value = serde_json::from_slice(&staged.stdout).unwrap();
        assert_eq!(staged_json["runtime_version"], "26.5");
        assert_eq!(staged_json["reference_id"], "xsim-runtime-26.5");
        assert!(home.join("data/runtimes/ios/26.5").is_dir());
        assert!(home.join("state/xsim/prefixes/ios-26.5").is_dir());

        let blocked_rm = Command::new(bin_path())
            .env("XTOOLBOX_HOME", &home)
            .env("HOME", &fake_home)
            .args(["apple", "remove", prefix, "--json"])
            .output()
            .unwrap();
        assert!(!blocked_rm.status.success());
        assert!(
            String::from_utf8(blocked_rm.stderr)
                .unwrap()
                .contains("xsim-runtime-26.5")
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn simctl_preserves_caller_xsim_env_overrides_and_defaults_unset() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("tb");
        let bin_dir = home.join("data/tools/xsim/0.1.0-dev/bin");
        fs::create_dir_all(&bin_dir).unwrap();
        write_mock_executable(
            &bin_dir,
            "xsim",
            "#!/bin/sh\n\
             printf 'ARGS=%s|STORE=%s|RUNTIMES=%s|STATE=%s|CONFIG=%s\\n' \\\n\
               \"$*\" \"${XSIM_APPLE_STORE:-}\" \"${XSIM_RUNTIMES_DIR:-}\" \\\n\
               \"${XSIM_STATE_DIR:-}\" \"${XSIM_CONFIG_DIR:-}\"\n",
        );
        fs::write(
            home.join("data/tools/xsim/active.json"),
            r#"{"version":"0.1.0-dev"}"#,
        )
        .unwrap();

        let default_out = run_cli(&home, &["simctl", "list"]);
        assert!(default_out.status.success());
        let default_stdout = String::from_utf8(default_out.stdout).unwrap();
        assert!(default_stdout.contains(&format!("STORE={}", home.join("data/apple").display())));
        assert!(default_stdout.contains(&format!(
            "RUNTIMES={}",
            home.join("data/runtimes").display()
        )));
        assert!(default_stdout.contains(&format!("STATE={}", home.join("state/xsim").display())));
        assert!(default_stdout.contains(&format!("CONFIG={}", home.join("config/xsim").display())));

        let custom_store = dir.path().join("custom-apple");
        let custom_runtimes = dir.path().join("custom-runtimes");
        let custom_state = dir.path().join("custom-state");
        let override_out = Command::new(bin_path())
            .env("XTOOLBOX_HOME", &home)
            .env("HOME", dir.path().join("home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME")
            .env("XSIM_APPLE_STORE", &custom_store)
            .env("XSIM_RUNTIMES_DIR", &custom_runtimes)
            .env("XSIM_STATE_DIR", &custom_state)
            .env("XSIM_CONFIG_DIR", "")
            .env_remove("XSIM_ENGINE")
            .args(["simctl", "list"])
            .output()
            .unwrap();
        assert!(override_out.status.success());
        let override_stdout = String::from_utf8(override_out.stdout).unwrap();
        assert!(override_stdout.contains("ARGS=simctl list"));
        assert!(override_stdout.contains(&format!("STORE={}", custom_store.display())));
        assert!(override_stdout.contains(&format!("RUNTIMES={}", custom_runtimes.display())));
        assert!(override_stdout.contains(&format!("STATE={}", custom_state.display())));
        assert!(
            override_stdout.contains(&format!("CONFIG={}", home.join("config/xsim").display()))
        );
    }
}
