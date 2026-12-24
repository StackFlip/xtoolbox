#![forbid(unsafe_code)]

#[cfg(test)]
mod cli_tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::io::{BufRead, BufReader, Cursor, Write};
    use std::net::TcpListener;
    use std::path::Path;
    use std::process::{Command, Output};
    use std::thread;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest, Sha256};
    use tar::{Builder, Header};
    use tempfile::TempDir;

    fn bin_path() -> &'static str {
        env!("CARGO_BIN_EXE_xtoolbox")
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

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

    fn drain_http_headers(reader: &mut BufReader<std::net::TcpStream>) {
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
        }
    }

    fn write_route_response(stream: &mut std::net::TcpStream, body: Option<&[u8]>) {
        let res = match body {
            Some(bytes) => {
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                stream
                    .write_all(header.as_bytes())
                    .and_then(|()| stream.write_all(bytes))
            }
            None => stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
        };
        if let Err(_err) = res.and_then(|()| stream.flush()) {}
    }

    fn spawn_static_server(
        listener: TcpListener,
        routes: Vec<(String, Vec<u8>)>,
        expected_requests: usize,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for _ in 0..expected_requests {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                drain_http_headers(&mut reader);
                let body = routes
                    .iter()
                    .find(|(p, _)| p == path)
                    .map(|(_, b)| b.as_slice());
                write_route_response(&mut stream, body);
            }
        })
    }

    fn sign_xtool_manifest(
        kp: &minisign::KeyPair,
        ver: &str,
        bytes: &[u8],
        file_path: &str,
        server_url: &str,
    ) -> (Vec<u8>, Vec<u8>) {
        let asset_key = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        let raw = serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "channel": "stable",
            "published_at": "2026-12-03T00:00:00Z",
            "xtoolbox": { "version": "0.1.0", "min_version_to_apply": "0.1.0-0", "assets": {} },
            "components": {
                "xtool": {
                    "version": ver,
                    "status": "stable",
                    "assets": {
                        asset_key: {
                            "url": format!("{server_url}{file_path}"),
                            "sha256": sha256_hex(bytes),
                            "bytes": bytes.len()
                        }
                    }
                }
            },
            "compat": []
        }))
        .unwrap();
        let sig = minisign::sign(Some(&kp.pk), &kp.sk, Cursor::new(&raw), None, None)
            .unwrap()
            .to_string()
            .into_bytes();
        (raw, sig)
    }

    fn isolated_cmd(program: impl AsRef<std::ffi::OsStr>, home: &Path) -> Command {
        let mut cmd = Command::new(program);
        cmd.env("XTOOLBOX_HOME", home)
            .env("HOME", home.join(".test-home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME");
        cmd
    }

    fn run_cli(home: &Path, args: &[&str]) -> Output {
        isolated_cmd(bin_path(), home)
            .env_remove("XTOOLBOX_XSIM_BIN")
            .env_remove("XSIM_BIN")
            .args(args)
            .output()
            .unwrap()
    }

    fn start_xtool_release_server(
        kp: &minisign::KeyPair,
        expected_requests: usize,
    ) -> (String, thread::JoinHandle<()>) {
        let v1_tar = build_tar_gz_script("xtool.AppImage", "#!/bin/sh\necho \"xtool 1.0.0:$*\"\n");
        let v2_tar = build_tar_gz_script("xtool.AppImage", "#!/bin/sh\necho \"xtool 1.1.0:$*\"\n");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_url = format!("http://{}", listener.local_addr().unwrap());
        let (m1, s1) =
            sign_xtool_manifest(kp, "1.0.0", &v1_tar, "/xtool-1.0.0.tar.gz", &server_url);
        let (m2, s2) =
            sign_xtool_manifest(kp, "1.1.0", &v2_tar, "/xtool-1.1.0.tar.gz", &server_url);
        let handle = spawn_static_server(
            listener,
            vec![
                ("/v1/manifest.json".to_owned(), m1),
                ("/v1/manifest.json.minisig".to_owned(), s1),
                ("/xtool-1.0.0.tar.gz".to_owned(), v1_tar),
                ("/v2/manifest.json".to_owned(), m2),
                ("/v2/manifest.json.minisig".to_owned(), s2),
                ("/xtool-1.1.0.tar.gz".to_owned(), v2_tar),
            ],
            expected_requests,
        );
        (server_url, handle)
    }

    #[test]
    fn version_and_help_exit_zero_with_clean_stderr() {
        let version = Command::new(bin_path()).arg("--version").output().unwrap();
        assert!(version.status.success());
        assert!(
            String::from_utf8(version.stdout)
                .unwrap()
                .starts_with("xtoolbox ")
        );
        assert_eq!(version.stderr, [] as [u8; 0]);

        let help = Command::new(bin_path()).arg("--help").output().unwrap();
        assert!(help.status.success());
        let help_text = String::from_utf8(help.stdout).unwrap();
        assert!(help_text.contains("simctl"));
        assert!(help_text.contains("status"));
        assert!(help_text.contains("rollback"));
        assert_eq!(help.stderr, [] as [u8; 0]);
    }

    #[test]
    fn every_listed_command_explains_itself() {
        let dir = TempDir::new().unwrap();
        let help = run_cli(dir.path(), &["--help"]);
        let help = String::from_utf8(help.stdout).unwrap();
        let commands: BTreeSet<&str> = help
            .lines()
            .skip_while(|line| *line != "MANAGEMENT COMMANDS:")
            .skip(1)
            .take_while(|line| !line.is_empty())
            .filter(|line| !line.starts_with("     "))
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        assert!(commands.len() > 20, "{commands:?}");
        for command in commands {
            let shown = run_cli(dir.path(), &[command, "--help"]);
            assert!(shown.status.success(), "{command}");
            // `mcp` keeps its standard output for the protocol.
            let text = [shown.stdout, shown.stderr].concat();
            let text = String::from_utf8(text).unwrap().to_lowercase();
            assert!(text.contains("usage"), "{command}: {text}");
            assert!(
                text.contains(&format!("xtoolbox {command}")),
                "{command}: {text}"
            );
        }
        // Help wins over the work that other options ask for.
        let shown = run_cli(dir.path(), &["setup", "--install", "-h"]);
        assert!(shown.status.success());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn unknown_subcommand_fails_cleanly_on_stderr() {
        let dir = TempDir::new().unwrap();
        let output = run_cli(dir.path(), &["nonexistent-subcommand"]);
        assert!(!output.status.success());
        assert_eq!(output.stdout, [] as [u8; 0]);
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("unknown or unimplemented subcommand")
        );
    }

    #[test]
    fn status_pin_unpin_json_work_in_isolated_xtoolbox_home() {
        let dir = TempDir::new().unwrap();

        let status = run_cli(dir.path(), &["status", "--json"]);
        assert!(status.status.success());
        assert_eq!(status.stderr, [] as [u8; 0]);
        let parsed: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
        let expected_channel = xtoolbox_core::config::ToolboxConfig::default()
            .effective_channel(env!("CARGO_PKG_VERSION"))
            .as_str();
        assert_eq!(parsed["channel"], expected_channel);
        assert_eq!(parsed["bare_shims"], false);
        assert_eq!(parsed["swift_provider"], "isolated-swiftly");

        let pin = run_cli(dir.path(), &["pin", "xtool", "1.22.2", "--json"]);
        assert!(pin.status.success());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&pin.stdout).unwrap()["pinned"],
            "1.22.2"
        );

        let unpin = run_cli(dir.path(), &["unpin", "xtool", "--json"]);
        assert!(unpin.status.success());
        assert!(
            serde_json::from_slice::<serde_json::Value>(&unpin.stdout).unwrap()["pinned"].is_null()
        );
    }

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

    #[cfg(unix)]
    #[test]
    fn end_to_end_cli_install_which_exec_update_and_rollback() {
        let dir = TempDir::new().unwrap();
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let (server_url, handle) = start_xtool_release_server(&kp, 8);
        let m1_url = format!("{server_url}/v1/manifest.json");
        let m2_url = format!("{server_url}/v2/manifest.json");

        let inst1 = run_manifest_cli(dir.path(), &["install", "xtool"], &m1_url, &pubkey);
        assert!(inst1.status.success());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&inst1.stdout).unwrap()["version"],
            "1.0.0"
        );

        let which = run_cli(dir.path(), &["which", "xtool"]);
        assert!(which.status.success());
        assert!(
            String::from_utf8(which.stdout)
                .unwrap()
                .contains("1.0.0/xtool.AppImage")
        );

        let run1 = run_cli(dir.path(), &["xtool", "hello"]);
        assert_eq!(
            String::from_utf8(run1.stdout).unwrap().trim(),
            "xtool 1.0.0:hello"
        );

        let check = run_manifest_cli(
            dir.path(),
            &["update", "xtool", "--check"],
            &m2_url,
            &pubkey,
        );
        assert!(check.status.success());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&check.stdout).unwrap()["entries"][0]["update_available"],
            true
        );

        let upd = run_manifest_cli(dir.path(), &["update", "xtool"], &m2_url, &pubkey);
        assert!(upd.status.success());
        handle.join().unwrap();

        let run2 = run_cli(dir.path(), &["xtool", "world"]);
        assert_eq!(
            String::from_utf8(run2.stdout).unwrap().trim(),
            "xtool 1.1.0:world"
        );

        let rb = run_cli(dir.path(), &["rollback", "xtool", "--json"]);
        assert!(rb.status.success());
        let after_rb = run_cli(dir.path(), &["xtool", "back"]);
        assert_eq!(
            String::from_utf8(after_rb.stdout).unwrap().trim(),
            "xtool 1.0.0:back"
        );
    }

    #[cfg(unix)]
    #[test]
    fn optional_argv0_xtool_shim_and_bypass_dispatch() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = TempDir::new().unwrap();
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let (server_url, handle) = start_xtool_release_server(&kp, 3);
        let m1_url = format!("{server_url}/v1/manifest.json");
        let inst = run_manifest_cli(dir.path(), &["install", "xtool"], &m1_url, &pubkey);
        assert!(inst.status.success());
        handle.join().unwrap();

        let shim_dir = dir.path().join("data/bin");
        fs::create_dir_all(&shim_dir).unwrap();
        let shim = shim_dir.join("xtool");
        symlink(bin_path(), &shim).unwrap();

        let shim_out = isolated_cmd(&shim, dir.path())
            .arg("via-shim")
            .output()
            .unwrap();
        assert!(shim_out.status.success());
        assert_eq!(
            String::from_utf8(shim_out.stdout).unwrap().trim(),
            "xtool 1.0.0:via-shim"
        );

        let fallback_dir = dir.path().join("fallback-bin");
        fs::create_dir_all(&fallback_dir).unwrap();
        let fallback_xtool = fallback_dir.join("xtool");
        fs::write(&fallback_xtool, "#!/bin/sh\necho \"fallback-xtool:$*\"\n").unwrap();
        fs::set_permissions(&fallback_xtool, fs::Permissions::from_mode(0o755)).unwrap();

        let path_env = format!("{}:{}", shim_dir.display(), fallback_dir.display());
        let bypassed = isolated_cmd(&shim, dir.path())
            .env("XTOOLBOX_BYPASS", "xtool")
            .env("PATH", path_env)
            .arg("bypass-arg")
            .output()
            .unwrap();
        assert!(bypassed.status.success());
        assert_eq!(
            String::from_utf8(bypassed.stdout).unwrap().trim(),
            "fallback-xtool:bypass-arg"
        );
    }

    #[cfg(unix)]
    #[test]
    fn prefixed_swift_uses_isolated_swiftly_bin_and_never_system_swift() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let missing = run_cli(dir.path(), &["swift", "--version"]);
        assert!(!missing.status.success());
        assert_eq!(missing.stdout, [] as [u8; 0]);

        let swift_bin_dir = dir.path().join("data/tools/swift/bin");
        fs::create_dir_all(&swift_bin_dir).unwrap();
        let swift_bin = swift_bin_dir.join("swift");
        fs::write(
            &swift_bin,
            "#!/bin/sh\necho \"$SWIFTLY_HOME_DIR|$SWIFTLY_BIN_DIR|$*\"\n",
        )
        .unwrap();
        fs::set_permissions(&swift_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let out = run_cli(dir.path(), &["swift", "--version"]);
        assert!(out.status.success());
        let expected = format!(
            "{}|{}|--version",
            dir.path().join("data/tools/swift/home").display(),
            swift_bin_dir.display()
        );
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), expected);
    }

    #[test]
    fn rejects_tampered_manifest_over_cli() {
        let dir = TempDir::new().unwrap();
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let sig = minisign::sign(
            Some(&kp.pk),
            &kp.sk,
            Cursor::new(b"{\"schema\":1}"),
            None,
            None,
        )
        .unwrap()
        .to_string()
        .into_bytes();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_url = format!("http://{}", listener.local_addr().unwrap());
        let handle = spawn_static_server(
            listener,
            vec![
                (
                    "/manifest.json".to_owned(),
                    b"{\"schema\":1,\"evil\":true}".to_vec(),
                ),
                ("/manifest.json.minisig".to_owned(), sig),
            ],
            2,
        );

        let url = format!("{server_url}/manifest.json");
        let out = run_cli(
            dir.path(),
            &[
                "update",
                "--check",
                "--channel",
                "stable",
                "--manifest-url",
                &url,
                "--manifest-pubkey",
                &pubkey,
                "--allow-loopback-http",
            ],
        );
        handle.join().unwrap();

        assert!(!out.status.success());
        assert_eq!(out.stdout, [] as [u8; 0]);
        assert!(
            String::from_utf8(out.stderr)
                .unwrap()
                .contains("signature verification failed")
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn simctl_and_xsim_keep_stdout_clean_on_linux() {
        let dir = TempDir::new().unwrap();
        let subcmd = run_cli(dir.path(), &["simctl", "list", "devices", "--json"]);
        assert!(!subcmd.status.success());
        assert_eq!(subcmd.stdout, [] as [u8; 0]);
        assert!(
            String::from_utf8(subcmd.stderr)
                .unwrap()
                .contains("xsim is not installed")
        );

        let xsim = run_cli(dir.path(), &["xsim", "doctor"]);
        assert!(!xsim.status.success());
        assert_eq!(xsim.stdout, [] as [u8; 0]);
        assert!(
            String::from_utf8(xsim.stderr)
                .unwrap()
                .contains("xsim is not installed")
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let shim_path = dir.path().join("simctl");
            symlink(bin_path(), &shim_path).unwrap();
            let shim_out = isolated_cmd(&shim_path, dir.path())
                .env_remove("XTOOLBOX_XSIM_BIN")
                .env_remove("XSIM_BIN")
                .args(["list", "devices", "--json"])
                .output()
                .unwrap();
            assert!(!shim_out.status.success());
            assert_eq!(shim_out.stdout, [] as [u8; 0]);
            assert!(
                String::from_utf8(shim_out.stderr)
                    .unwrap()
                    .contains("xsim is not installed")
            );
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn write_mock_xsim(dir: &Path, name: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt as _;

        let path = dir.join(name);
        let script = format!("#!/bin/sh\nprintf '{name}:%s\\n' \"$*\"\n");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn run_xsim_override_cmd(
        home: &Path,
        xtoolbox_xsim_bin: Option<&Path>,
        xsim_bin: &Path,
        args: &[&str],
    ) -> Output {
        let mut cmd = isolated_cmd(bin_path(), home);
        match xtoolbox_xsim_bin {
            Some(path) => {
                cmd.env("XTOOLBOX_XSIM_BIN", path);
            }
            None => {
                cmd.env_remove("XTOOLBOX_XSIM_BIN");
            }
        }
        cmd.env("XSIM_BIN", xsim_bin).args(args).output().unwrap()
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn simctl_xsim_and_which_honor_xsim_bin_override() {
        let dir = TempDir::new().unwrap();
        let mock_a = write_mock_xsim(dir.path(), "mock-xsim-a");
        let mock_b = write_mock_xsim(dir.path(), "mock-xsim-b");

        let simctl_out =
            run_xsim_override_cmd(dir.path(), None, &mock_a, &["simctl", "list", "--json"]);
        assert!(simctl_out.status.success());
        assert_eq!(simctl_out.stderr, [] as [u8; 0]);
        assert_eq!(
            String::from_utf8(simctl_out.stdout).unwrap().trim(),
            "mock-xsim-a:simctl list --json"
        );

        let xsim_out = run_xsim_override_cmd(dir.path(), None, &mock_a, &["xsim", "doctor"]);
        assert!(xsim_out.status.success());
        assert_eq!(
            String::from_utf8(xsim_out.stdout).unwrap().trim(),
            "mock-xsim-a:doctor"
        );

        let which_out = run_xsim_override_cmd(dir.path(), None, &mock_a, &["which", "simctl"]);
        assert!(which_out.status.success());
        assert_eq!(
            String::from_utf8(which_out.stdout).unwrap().trim(),
            mock_a.to_string_lossy()
        );

        let precedence_out =
            run_xsim_override_cmd(dir.path(), Some(&mock_b), &mock_a, &["simctl", "booted"]);
        assert!(precedence_out.status.success());
        assert_eq!(
            String::from_utf8(precedence_out.stdout).unwrap().trim(),
            "mock-xsim-b:simctl booted"
        );

        let missing = dir.path().join("nonexistent-xsim");
        let bad_out =
            run_xsim_override_cmd(dir.path(), None, &missing, &["simctl", "list", "--json"]);
        assert!(!bad_out.status.success());
        assert_eq!(bad_out.stdout, [] as [u8; 0]);
        assert!(
            String::from_utf8(bad_out.stderr)
                .unwrap()
                .contains("XSIM_BIN")
        );
    }
}
