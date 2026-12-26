#![forbid(unsafe_code)]

#[cfg(test)]
mod stage1_3_tests {
    use std::fs;
    use std::io::{BufRead, BufReader, Cursor, Write};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest, Sha256};
    use tar::{Builder, Header};
    use tempfile::TempDir;

    fn bin_path() -> &'static str {
        env!("CARGO_BIN_EXE_xtoolbox")
    }

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    fn build_tar_gz_script(rel_path: &str, script_body: &str) -> Vec<u8> {
        build_script_with_compression(rel_path, script_body, Compression::fast())
    }

    fn build_script_with_compression(
        rel_path: &str,
        script_body: &str,
        compression: Compression,
    ) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), compression);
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

    fn spawn_server(
        listener: TcpListener,
        routes: Vec<(String, Vec<u8>)>,
        expected_requests: usize,
    ) -> (Arc<AtomicUsize>, thread::JoinHandle<()>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let handle = thread::spawn(move || {
            for _ in 0..expected_requests {
                let (mut stream, _) = listener.accept().unwrap();
                hits_bg.fetch_add(1, Ordering::SeqCst);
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
        });
        (hits, handle)
    }

    fn sign_manifest_json(
        kp: &minisign::KeyPair,
        payload: &serde_json::Value,
    ) -> (Vec<u8>, Vec<u8>) {
        let raw = serde_json::to_vec(payload).unwrap();
        let sig = minisign::sign(Some(&kp.pk), &kp.sk, Cursor::new(&raw), None, None)
            .unwrap()
            .to_string()
            .into_bytes();
        (raw, sig)
    }

    fn run_cli(home: &Path, args: &[&str]) -> Output {
        Command::new(bin_path())
            .env("XTOOLBOX_HOME", home)
            .env("HOME", home.join(".test-home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("CI")
            .env_remove("XTOOLBOX_NO_UPDATE_CHECK")
            .args(args)
            .output()
            .unwrap()
    }

    fn build_swift_and_xtool_manifest(
        kp: &minisign::KeyPair,
        server_url: &str,
        swift_ver: &str,
        swift_tar: &[u8],
        swift_path: &str,
        xtool_tar: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let key = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        let json = serde_json::json!({
            "schema": 1,
            "channel": "stable",
            "published_at": "2026-12-03T00:00:00Z",
            "xtoolbox": { "version": "0.1.0", "min_version_to_apply": "0.1.0-0", "assets": {} },
            "components": {
                "xtool": {
                    "version": "1.22.2",
                    "status": "stable",
                    "assets": {
                        key.clone(): {
                            "url": format!("{server_url}/xtool.tar.gz"),
                            "sha256": sha256_hex(xtool_tar),
                            "bytes": xtool_tar.len()
                        }
                    }
                },
                "swift": {
                    "version": swift_ver,
                    "status": "stable",
                    "assets": {
                        key: {
                            "url": format!("{server_url}{swift_path}"),
                            "sha256": sha256_hex(swift_tar),
                            "bytes": swift_tar.len()
                        }
                    }
                }
            },
            "compat": []
        });
        sign_manifest_json(kp, &json)
    }

    fn run_manifest_cli(
        home: &Path,
        prefix: &[&str],
        url: &str,
        pubkey: &str,
        json: bool,
    ) -> Output {
        let mut args: Vec<&str> = prefix.to_vec();
        args.extend([
            "--channel",
            "stable",
            "--manifest-url",
            url,
            "--manifest-pubkey",
            pubkey,
            "--allow-loopback-http",
        ]);
        if json {
            args.push("--json");
        }
        run_cli(home, &args)
    }

    fn start_swift_and_xtool_server(kp: &minisign::KeyPair) -> (String, thread::JoinHandle<()>) {
        let swiftly_script = "#!/bin/sh\nset -eu\nmkdir -p \"$SWIFTLY_HOME_DIR\" \"$SWIFTLY_BIN_DIR\"\nprintf '%s|%s\\n' \"$SWIFTLY_HOME_DIR\" \"$*\" >> \"$SWIFTLY_HOME_DIR/calls.log\"\ncase \"${1:-}\" in\n  --version) if [ ! -f \"$SWIFTLY_HOME_DIR/config.json\" ]; then echo \"Could not load swiftly's configuration file\" >&2; exit 1; fi; echo 'swiftly 1.2.0' ;;\n  init) printf '{}' > \"$SWIFTLY_HOME_DIR/config.json\" ;;\n  install) : > \"$SWIFTLY_HOME_DIR/installed-$2\" ;;\n  use) ver=\"\"; for a in \"$@\"; do case \"$a\" in -*|use) ;; *) ver=\"$a\" ;; esac; done; printf '#!/bin/sh\\necho \"Swift %s:$SWIFTLY_HOME_DIR\"\\n' \"$ver\" > \"$SWIFTLY_BIN_DIR/swift\" && chmod 0755 \"$SWIFTLY_BIN_DIR/swift\" ;;\n  *) exit 1 ;;\nesac\n";
        let xtool_script = "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then echo 'xtool 1.22.2'; exit 0; fi\nif [ \"${1:-} ${2:-}\" = \"sdk status\" ]; then echo 'No Darwin SDK installed' >&2; exit 1; fi\n";
        let swift_tar = build_tar_gz_script("bin/swiftly", swiftly_script);
        let xtool_tar = build_tar_gz_script("xtool.AppImage", xtool_script);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_url = format!("http://{}", listener.local_addr().unwrap());
        let (m1, s1) = build_swift_and_xtool_manifest(
            kp,
            &server_url,
            "6.3.0",
            &swift_tar,
            "/s63.tgz",
            &xtool_tar,
        );
        let (m2, s2) = build_swift_and_xtool_manifest(
            kp,
            &server_url,
            "6.4.0",
            &swift_tar,
            "/s64.tgz",
            &xtool_tar,
        );
        let (_hits, handle) = spawn_server(
            listener,
            vec![
                ("/m1.json".into(), m1),
                ("/m1.json.minisig".into(), s1),
                ("/m2.json".into(), m2),
                ("/m2.json.minisig".into(), s2),
                ("/xtool.tar.gz".into(), xtool_tar),
                ("/s63.tgz".into(), swift_tar.clone()),
                ("/s64.tgz".into(), swift_tar),
            ],
            9,
        );
        (server_url, handle)
    }

    #[cfg(unix)]
    #[test]
    fn install_swift_xtool_hook_notice_and_swift_rollback() {
        let dir = TempDir::new().unwrap();
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let (server_url, handle) = start_swift_and_xtool_server(&kp);
        let m1_url = format!("{server_url}/m1.json");
        let m2_url = format!("{server_url}/m2.json");

        let xt = run_manifest_cli(dir.path(), &["install", "xtool"], &m1_url, &pubkey, false);
        assert!(xt.status.success());
        assert!(
            String::from_utf8(xt.stderr)
                .unwrap()
                .contains("No Darwin SDK installed")
        );

        let sw1 = run_manifest_cli(dir.path(), &["install", "swift"], &m1_url, &pubkey, true);
        assert!(sw1.status.success());
        let sw1_json: serde_json::Value = serde_json::from_slice(&sw1.stdout).unwrap();
        assert!(sw1_json["sdk_status_notice"].as_str().is_some());

        let sw2 = run_manifest_cli(dir.path(), &["install", "swift"], &m2_url, &pubkey, true);
        assert!(sw2.status.success());
        handle.join().unwrap();

        let swift_out = run_cli(dir.path(), &["swift", "--version"]);
        assert!(
            String::from_utf8(swift_out.stdout)
                .unwrap()
                .contains("Swift 6.4.0")
        );

        let rb = run_cli(dir.path(), &["rollback", "swift", "--json"]);
        assert!(rb.status.success());
        let after_rb = run_cli(dir.path(), &["swift", "--version"]);
        assert!(
            String::from_utf8(after_rb.stdout)
                .unwrap()
                .contains("Swift 6.3.0")
        );
        assert!(dir.path().join("config/env").is_file());
        assert!(dir.path().join("config/env.fish").is_file());
    }

    /// Serves half of `archive` to the first request, waits until that client is gone and serves
    /// the rest to the next one. Returns the `Range` header of that request.
    fn serve_interrupted_archive(
        listener: &TcpListener,
        manifest: &[u8],
        signature: &[u8],
        archive: &[u8],
        half_sent: &std::sync::mpsc::Sender<()>,
    ) -> String {
        let mut archive_requests = 0;
        loop {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            let mut range = String::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                if line.to_ascii_lowercase().starts_with("range:") {
                    line.trim().clone_into(&mut range);
                }
            }
            if request.contains("/m.json.minisig") {
                write_route_response(&mut stream, Some(signature));
            } else if request.contains("/m.json") {
                write_route_response(&mut stream, Some(manifest));
            } else if archive_requests == 0 {
                archive_requests += 1;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    archive.len()
                );
                stream.write_all(header.as_bytes()).unwrap();
                stream.write_all(&archive[..archive.len() / 2]).unwrap();
                half_sent.send(()).unwrap();
                // Returns once the client is gone.
                let mut rest = String::new();
                if reader.read_line(&mut rest).is_err() {}
            } else {
                let start: usize = range
                    .rsplit('=')
                    .next()
                    .and_then(|value| value.trim_end_matches('-').parse().ok())
                    .unwrap();
                let header = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{}/{}\r\nConnection: close\r\n\r\n",
                    archive.len() - start,
                    archive.len() - 1,
                    archive.len()
                );
                stream.write_all(header.as_bytes()).unwrap();
                stream.write_all(&archive[start..]).unwrap();
                return range;
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn install_killed_during_the_download_resumes_and_finishes() {
        let dir = TempDir::new().unwrap();
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        // Store the script in gzip without compression so even half spans two read buffers.
        let padding = "x".repeat(4 * xtoolbox_core::downloader::DOWNLOAD_BUFFER_BYTES);
        let archive = build_script_with_compression(
            "xtool.AppImage",
            &format!("#!/bin/sh\necho 'xtool 1.22.2'\nexit 0\n# {padding}\n"),
            Compression::none(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (manifest, signature) =
            build_swift_and_xtool_manifest(&kp, &url, "6.3.0", b"unused", "/s.tgz", &archive);
        let archive_len = archive.len() as u64;
        assert!(archive.len() / 2 >= 2 * xtoolbox_core::downloader::DOWNLOAD_BUFFER_BYTES);
        let (half_sent, wait_for_half) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            serve_interrupted_archive(&listener, &manifest, &signature, &archive, &half_sent)
        });

        let manifest_url = format!("{url}/m.json");
        let pubkey = kp.pk.to_base64();
        let args = [
            "install",
            "xtool",
            "--channel",
            "stable",
            "--manifest-url",
            &manifest_url,
            "--manifest-pubkey",
            &pubkey,
            "--allow-loopback-http",
        ];
        let mut first = Command::new(bin_path())
            .env("XTOOLBOX_HOME", dir.path())
            .env("HOME", dir.path().join(".test-home"))
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        wait_for_half
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        let part = dir.path().join("cache/downloads/xtool-1.22.2.part");
        let written = || fs::metadata(&part).map_or(0, |meta| meta.len());
        for _ in 0..1_000 {
            if written() > 0 {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        first.kill().unwrap();
        first.wait().unwrap();
        let kept = written();
        assert!(kept > 0);
        assert!(kept <= archive_len / 2);

        let second = run_cli(dir.path(), &args);
        assert!(
            second.status.success(),
            "{}",
            String::from_utf8_lossy(&second.stderr)
        );
        let range = server.join().unwrap().to_ascii_lowercase();
        assert_eq!(range, format!("range: bytes={kept}-"));
        let version = run_cli(dir.path(), &["xtool", "--version"]);
        assert!(
            String::from_utf8_lossy(&version.stdout).contains("1.22.2"),
            "{}",
            String::from_utf8_lossy(&version.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn env_setup_refresh_and_on_off_cli_commands() {
        let dir = TempDir::new().unwrap();
        let xt_home = dir.path().join("xtoolbox's dir");
        let profile = dir.path().join("profile.sh");
        fs::write(&profile, "export FOO=bar\n").unwrap();
        let profile_str = profile.to_str().unwrap();

        let setup1 = run_cli(
            &xt_home,
            &["env", "setup", "--profile", profile_str, "--json"],
        );
        assert!(setup1.status.success());
        let p1: serde_json::Value = serde_json::from_slice(&setup1.stdout).unwrap();
        assert_eq!(p1["shims_synced"], false);
        let once = fs::read_to_string(&profile).unwrap();

        let setup2 = run_cli(
            &xt_home,
            &["env", "setup", "--profile", profile_str, "--json"],
        );
        assert!(setup2.status.success());
        assert_eq!(fs::read_to_string(&profile).unwrap(), once);

        let env_sh = xt_home.join("config/env");
        let shell_out = Command::new("/bin/sh")
            .args([
                "-c",
                "PATH=/bin; . \"$1\"; . \"$1\"; printf '%s' \"$PATH\"",
                "sh",
            ])
            .arg(&env_sh)
            .output()
            .unwrap();
        assert!(shell_out.status.success());
        assert_eq!(
            String::from_utf8(shell_out.stdout).unwrap(),
            format!("{}:/bin", xt_home.join("data/bin").display())
        );

        let refresh_default = run_cli(&xt_home, &["env", "setup", "--refresh", "--json"]);
        assert!(refresh_default.status.success());
        assert!(xt_home.join("data/bin/xtoolbox").is_symlink());
        assert!(xt_home.join("data/bin/xdev").is_symlink());
        assert!(xt_home.join("data/bin/xsim").is_symlink());
        assert!(!xt_home.join("data/bin/xtool").exists());
        assert!(!xt_home.join("data/bin/swift").exists());
        assert!(!xt_home.join("data/bin/simctl").exists());

        let on = run_cli(&xt_home, &["env", "on", "--json"]);
        assert!(on.status.success());
        assert!(xt_home.join("data/bin/xdev").is_symlink());
        assert!(xt_home.join("data/bin/xsim").is_symlink());
        assert!(xt_home.join("data/bin/xtool").is_symlink());
        assert!(xt_home.join("data/bin/swift").is_symlink());
        assert!(xt_home.join("data/bin/simctl").is_symlink());

        let refresh = run_cli(&xt_home, &["env", "setup", "--refresh", "--json"]);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&refresh.stdout).unwrap()["shims_synced"],
            true
        );

        let off = run_cli(&xt_home, &["env", "off", "--json"]);
        assert!(off.status.success());
        assert!(xt_home.join("data/bin/xtoolbox").is_symlink());
        assert!(xt_home.join("data/bin/xdev").is_symlink());
        assert!(xt_home.join("data/bin/xsim").is_symlink());
        assert!(!xt_home.join("data/bin/xtool").exists());
        assert!(!xt_home.join("data/bin/swift").exists());
        assert!(!xt_home.join("data/bin/simctl").exists());
        assert!(
            String::from_utf8(off.stdout)
                .unwrap()
                .contains("\"bare_shims\": false")
        );
    }

    #[test]
    fn implode_requires_yes_and_leaves_xtool_and_swiftpm_untouched() {
        let dir = TempDir::new().unwrap();
        let fake_home = dir.path().join("home");
        let xt_home = fake_home.join("xt");
        let profile = fake_home.join(".bashrc");
        fs::create_dir_all(fake_home.join(".config/xtool")).unwrap();
        fs::create_dir_all(fake_home.join(".swiftpm")).unwrap();
        fs::write(fake_home.join(".config/xtool/auth.json"), "{}").unwrap();
        fs::write(fake_home.join(".swiftpm/prefs"), "keep").unwrap();
        fs::write(&profile, "export USER_KEEP=1\n").unwrap();

        let setup = Command::new(bin_path())
            .env("HOME", &fake_home)
            .env("XTOOLBOX_HOME", &xt_home)
            .args(["env", "setup", "--profile", profile.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(setup.status.success());
        fs::create_dir_all(xt_home.join("data")).unwrap();
        fs::create_dir_all(xt_home.join("cache")).unwrap();
        fs::create_dir_all(xt_home.join("state")).unwrap();

        let refused = Command::new(bin_path())
            .env("HOME", &fake_home)
            .env("XTOOLBOX_HOME", &xt_home)
            .env("PATH", "")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("XDG_RUNTIME_DIR")
            .args(["implode"])
            .output()
            .unwrap();
        assert!(!refused.status.success());
        assert_eq!(refused.stdout, [] as [u8; 0]);
        assert!(
            String::from_utf8(refused.stderr)
                .unwrap()
                .contains("implode refused")
        );
        assert!(xt_home.join("config").exists());

        let yes = Command::new(bin_path())
            .env("HOME", &fake_home)
            .env("XTOOLBOX_HOME", &xt_home)
            .env("PATH", "")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("XDG_RUNTIME_DIR")
            .args([
                "implode",
                "-y",
                "--profile",
                profile.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert!(yes.status.success());
        assert!(!xt_home.join("data").exists());
        assert!(!xt_home.join("config").exists());
        assert_eq!(
            fs::read_to_string(&profile).unwrap(),
            "export USER_KEEP=1\n"
        );
        assert_eq!(
            fs::read_to_string(fake_home.join(".config/xtool/auth.json")).unwrap(),
            "{}"
        );
        assert_eq!(
            fs::read_to_string(fake_home.join(".swiftpm/prefs")).unwrap(),
            "keep"
        );
    }

    #[cfg(unix)]
    struct UninstallCliFixture {
        fake_home: PathBuf,
        xt_home: PathBuf,
        xdg_data: PathBuf,
        ext_bin: PathBuf,
        mock_bin: PathBuf,
        call_log: PathBuf,
    }

    #[cfg(unix)]
    impl UninstallCliFixture {
        fn run(&self, args: &[&str]) -> Output {
            Command::new(bin_path())
                .env_clear()
                .env("HOME", &self.fake_home)
                .env("XTOOLBOX_HOME", &self.xt_home)
                .env("XDG_DATA_HOME", &self.xdg_data)
                .env("XTOOLBOX_INSTALL_BIN_DIR", &self.ext_bin)
                .env("PATH", &self.mock_bin)
                .args(args)
                .output()
                .unwrap()
        }
    }

    #[cfg(unix)]
    fn seed_uninstall_profiles(root: &Path, fake_home: &Path, xt_home: &Path) {
        let bashrc = fake_home.join(".bashrc");
        let fish_cfg = fake_home.join(".config/fish/config.fish");
        fs::create_dir_all(fish_cfg.parent().unwrap()).unwrap();
        fs::write(&bashrc, "export KEEP_BASH=1\n").unwrap();
        fs::write(&fish_cfg, "set -gx KEEP_FISH 1\n").unwrap();
        for profile in [&bashrc, &fish_cfg] {
            let out = Command::new(bin_path())
                .env("HOME", fake_home)
                .env("XTOOLBOX_HOME", xt_home)
                .args(["env", "setup", "--profile", profile.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(out.status.success());
        }
        let external_zsh = root.join("dot-zshrc");
        fs::write(
            &external_zsh,
            "# >>> xtoolbox env >>>\n# keep symlinked\n# <<< xtoolbox env <<<\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&external_zsh, fake_home.join(".zshrc")).unwrap();
    }

    #[cfg(unix)]
    fn seed_uninstall_cli_fixture(root: &Path) -> UninstallCliFixture {
        let fake_home = root.join("home");
        let xt_home = fake_home.join("xt");
        let xdg_data = root.join("xdg-data");
        let ext_bin = root.join("ext-bin");
        let mock_bin = root.join("mock-bin");
        let call_log = root.join("calls.log");
        for dir in [
            &mock_bin,
            &ext_bin,
            &fake_home.join(".config/xtool"),
            &fake_home.join(".swiftpm"),
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(fake_home.join(".config/xtool/auth.json"), "keep-xtool").unwrap();
        fs::write(fake_home.join(".swiftpm/prefs"), "keep-swiftpm").unwrap();
        seed_uninstall_profiles(root, &fake_home, &xt_home);

        let xsim_bin = xt_home.join("data/tools/xsim/current/xsim");
        fs::create_dir_all(xsim_bin.parent().unwrap()).unwrap();
        write_exec_script(
            &xsim_bin,
            &format!(
                "#!/bin/sh\nprintf 'xsim:%s:%s\\n' \"$*\" \"$XSIM_STATE_DIR\" >> '{}'\n",
                call_log.display()
            ),
        );
        for sub in [
            "data/bin",
            "data/sdk",
            "config/xsim",
            "cache/lldb-ios",
            "state/hub",
        ] {
            fs::create_dir_all(xt_home.join(sub)).unwrap();
        }
        fs::write(
            xt_home.join("config/desktop.toml"),
            "apple_account = \"dev@example.com\"\n",
        )
        .unwrap();
        fs::write(xt_home.join("state/rpc.sock"), "").unwrap();

        let desktop = xdg_data.join("applications/dev.stackflip.xtoolbox.desktop");
        let icon = xdg_data.join("icons/hicolor/scalable/apps/dev.stackflip.xtoolbox.svg");
        fs::create_dir_all(desktop.parent().unwrap()).unwrap();
        fs::create_dir_all(icon.parent().unwrap()).unwrap();
        fs::write(&desktop, "[Desktop Entry]\n").unwrap();
        fs::write(&icon, "<svg/>\n").unwrap();
        std::os::unix::fs::symlink(xt_home.join("data/bin/xtoolbox"), ext_bin.join("xtoolbox"))
            .unwrap();
        fs::write(ext_bin.join("other-tool"), "keep-other").unwrap();
        write_exec_script(
            &mock_bin.join("podman"),
            &format!(
                "#!/bin/sh\nprintf 'podman:%s\\n' \"$*\" >> '{}'\ncase \"$1\" in\n  ps) printf 'xsim-cont-1\\n' ;;\n  rm) exit 0 ;;\n  images) printf 'ghcr.io/stackflip/xsim-runtime\\tv1.0\\tsha1\\nlocalhost/xsim-runtime\\tdev\\tsha2\\ndocker.io/library/alpine\\tlatest\\tsha3\\n' ;;\n  rmi) exit 0 ;;\n  *) exit 1 ;;\nesac\n",
                call_log.display()
            ),
        );
        UninstallCliFixture {
            fake_home,
            xt_home,
            xdg_data,
            ext_bin,
            mock_bin,
            call_log,
        }
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_cli_cleans_profiles_xsim_containers_images_desktop_and_symlinks() {
        let dir = TempDir::new().unwrap();
        let fx = seed_uninstall_cli_fixture(dir.path());

        let help = run_cli(&fx.xt_home, &["--help"]);
        assert!(help.status.success());
        let help_out = String::from_utf8(help.stdout).unwrap();
        assert!(help_out.contains("uninstall [-y|--yes]"));
        assert!(help_out.contains("alias: implode"));

        let unconfirmed = fx.run(&["uninstall"]);
        assert!(!unconfirmed.status.success());
        assert_eq!(unconfirmed.stdout, [] as [u8; 0]);
        assert!(!fx.call_log.exists());

        let out = fx.run(&[
            "uninstall",
            "-y",
            "--purge-images",
            "--keep-keyring",
            "--json",
        ]);
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(json["xsim_shutdown_attempted"], true);
        assert_eq!(json["removed_container_count"], 1);
        assert_eq!(
            json["removed_containers"],
            serde_json::json!(["xsim-cont-1"])
        );
        assert_eq!(json["purge_images_requested"], true);
        assert_eq!(
            json["removed_images"],
            serde_json::json!([
                "ghcr.io/stackflip/xsim-runtime:v1.0",
                "localhost/xsim-runtime:dev"
            ])
        );
        assert_eq!(json["keyring"]["kept"], true);
        assert_eq!(json["removed_dirs"].as_array().unwrap().len(), 4);
        assert_eq!(json["cleaned_profiles"].as_array().unwrap().len(), 2);
        assert_eq!(json["removed_desktop_files"].as_array().unwrap().len(), 2);
        assert_eq!(
            json["removed_external_symlinks"].as_array().unwrap().len(),
            1
        );
        assert_uninstall_cli_filesystem_state(
            dir.path(),
            &fx.fake_home,
            &fx.xt_home,
            &fx.xdg_data,
            &fx.ext_bin,
            &fx.call_log,
        );
    }

    #[cfg(unix)]
    fn assert_uninstall_cli_filesystem_state(
        root: &Path,
        fake_home: &Path,
        xt_home: &Path,
        xdg_data: &Path,
        ext_bin: &Path,
        call_log: &Path,
    ) {
        for sub in ["data", "config", "cache", "state"] {
            assert!(!xt_home.join(sub).exists(), "{sub}");
        }
        assert!(
            !xdg_data
                .join("applications/dev.stackflip.xtoolbox.desktop")
                .exists()
        );
        assert!(
            !xdg_data
                .join("icons/hicolor/scalable/apps/dev.stackflip.xtoolbox.svg")
                .exists()
        );
        assert!(fs::symlink_metadata(ext_bin.join("xtoolbox")).is_err());
        assert!(ext_bin.join("other-tool").is_file());
        assert_eq!(
            fs::read_to_string(fake_home.join(".bashrc")).unwrap(),
            "export KEEP_BASH=1\n"
        );
        assert_eq!(
            fs::read_to_string(fake_home.join(".config/fish/config.fish")).unwrap(),
            "set -gx KEEP_FISH 1\n"
        );
        assert!(
            fs::read_to_string(root.join("dot-zshrc"))
                .unwrap()
                .contains("# keep symlinked")
        );
        assert_eq!(
            fs::read_to_string(fake_home.join(".config/xtool/auth.json")).unwrap(),
            "keep-xtool"
        );
        assert_eq!(
            fs::read_to_string(fake_home.join(".swiftpm/prefs")).unwrap(),
            "keep-swiftpm"
        );

        let log_text = fs::read_to_string(call_log).unwrap();
        assert!(log_text.contains("xsim:simctl shutdown all:"));
        assert!(log_text.contains("podman:rm -f xsim-cont-1"));
        assert!(
            log_text.contains(
                "podman:rmi ghcr.io/stackflip/xsim-runtime:v1.0 localhost/xsim-runtime:dev"
            )
        );

        let text_out = Command::new(bin_path())
            .env_clear()
            .env("HOME", fake_home)
            .env("XTOOLBOX_HOME", xt_home)
            .env("PATH", "")
            .args(["uninstall", "--yes"])
            .output()
            .unwrap();
        assert!(text_out.status.success());
        assert!(
            String::from_utf8(text_out.stdout)
                .unwrap()
                .contains("pass --purge-images")
        );
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_cli_refuses_unknown_files_before_running_podman() {
        let dir = TempDir::new().unwrap();
        let fake_home = dir.path().join("home");
        let xt_home = fake_home.join("xt");
        let mock_bin = dir.path().join("mock-bin");
        let marker = dir.path().join("podman-ran");
        fs::create_dir_all(&mock_bin).unwrap();
        fs::create_dir_all(xt_home.join("data")).unwrap();
        fs::write(xt_home.join("data/personal.txt"), "do not delete").unwrap();
        write_exec_script(
            &mock_bin.join("podman"),
            &format!("#!/bin/sh\n: > '{}'\nexit 0\n", marker.display()),
        );

        let out = Command::new(bin_path())
            .env_clear()
            .env("HOME", &fake_home)
            .env("XTOOLBOX_HOME", &xt_home)
            .env("PATH", &mock_bin)
            .args(["uninstall", "-y", "--purge-images"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(!marker.exists());
        assert!(xt_home.join("data/personal.txt").is_file());
    }

    fn run_bg_with_env(home: &Path, url: &str, pubkey: &str, key: &str, val: &str) -> String {
        let out = Command::new(bin_path())
            .env("XTOOLBOX_HOME", home)
            .env("HOME", home.join(".test-home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("CI")
            .env_remove("XTOOLBOX_NO_UPDATE_CHECK")
            .env(key, val)
            .args([
                "update",
                "--check",
                "--background",
                "--channel",
                "stable",
                "--manifest-url",
                url,
                "--manifest-pubkey",
                pubkey,
                "--allow-loopback-http",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()["status"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn background_update_check_cadence_suppression_and_non_tty_silence() {
        let dir = TempDir::new().unwrap();
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pubkey = kp.pk.to_base64();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_url = format!("http://{}", listener.local_addr().unwrap());
        let (raw, sig) = sign_manifest_json(
            &kp,
            &serde_json::json!({
                "schema": 1,
                "channel": "stable",
                "published_at": "2026-12-03T00:00:00Z",
                "xtoolbox": { "version": "9.9.9", "min_version_to_apply": "0.1.0-0", "assets": {} },
                "components": {},
                "compat": []
            }),
        );
        let (hits, handle) = spawn_server(
            listener,
            vec![
                ("/manifest.json".into(), raw),
                ("/manifest.json.minisig".into(), sig),
            ],
            2,
        );
        let url = format!("{server_url}/manifest.json");

        let checked = run_manifest_cli(
            dir.path(),
            &["update", "--check", "--background"],
            &url,
            &pubkey,
            true,
        );
        assert!(checked.status.success());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&checked.stdout).unwrap()["status"],
            "checked"
        );
        handle.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        let throttled = run_manifest_cli(
            dir.path(),
            &["update", "--check", "--background"],
            &url,
            &pubkey,
            true,
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&throttled.stdout).unwrap()["status"],
            "throttled"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        assert_eq!(
            run_bg_with_env(dir.path(), &url, &pubkey, "XTOOLBOX_NO_UPDATE_CHECK", "1"),
            "suppressed"
        );
        assert_eq!(
            run_bg_with_env(dir.path(), &url, &pubkey, "CI", "true"),
            "suppressed"
        );

        let status = run_cli(dir.path(), &["status"]);
        assert!(status.status.success());
        assert_eq!(status.stderr, [] as [u8; 0]);
    }

    #[cfg(unix)]
    fn installer_tools() -> std::io::Result<TempDir> {
        let tools = TempDir::new()?;
        // Only expose the utilities used by install.sh, even on hosts with minisign.
        let utilities = "awk basename cat chmod cp curl date dirname gzip ln mkdir mktemp mv \
                         readlink rm rmdir sha256sum shasum tar tr uname wc wget";
        for name in utilities.split_ascii_whitespace() {
            for bin in ["/usr/bin", "/bin"] {
                let source = Path::new(bin).join(name);
                if source.is_file() {
                    std::os::unix::fs::symlink(source, tools.path().join(name))?;
                    break;
                }
            }
        }
        Ok(tools)
    }

    #[cfg(unix)]
    fn run_install_sh(
        install_sh: &Path,
        home: &Path,
        tmp: &Path,
        base_url: &str,
        extra_env: &[(&str, &str)],
    ) -> std::io::Result<Output> {
        let tools = installer_tools()?;
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(install_sh)
            .env_clear()
            .env(
                "PATH",
                format!("{}:{}", home.display(), tools.path().display()),
            )
            .env("HOME", home)
            .env("XTOOLBOX_HOME", home)
            .env("XTOOLBOX_RELEASE_BASE_URL", base_url)
            .env("TMPDIR", tmp);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output()
    }

    #[cfg(unix)]
    fn start_install_sh_server() -> (String, thread::JoinHandle<()>) {
        let archive_name = format!(
            "xtoolbox-{}-{}.tar.gz",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        let t1 = build_tar_gz_script("bin/xtoolbox", "#!/bin/sh\necho 'xtoolbox 1.2.3'\n");
        let t2 = build_tar_gz_script(
            "bin/xtoolbox",
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"${XTOOLBOX_HOME}/handoff.log\"\n",
        );
        let sums1 = format!("{}  {archive_name}\n", sha256_hex(&t1));
        let sums2 = format!("{}  {archive_name}\n", sha256_hex(&t2));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let (_hits, handle) = spawn_server(
            listener,
            vec![
                ("/stable/latest".into(), b"1.2.3\n".to_vec()),
                ("/1.2.3/SHA256SUMS".into(), sums1.into_bytes()),
                (format!("/1.2.3/{archive_name}"), t1),
                ("/1.2.4/SHA256SUMS".into(), sums2.into_bytes()),
                (format!("/1.2.4/{archive_name}"), t2),
            ],
            5,
        );
        (base_url, handle)
    }

    #[cfg(unix)]
    fn signature_fixture() -> std::io::Result<TempDir> {
        let dir = TempDir::new()?;
        let home = dir.path();
        fs::create_dir(home.join("tmp"))?;
        let archive = build_tar_gz_script("bin/xtoolbox", "#!/bin/sh\nexit 0\n");
        let name = format!(
            "xtoolbox-{}.tar.gz",
            xtoolbox_core::manifest::host_asset_key()
        );
        fs::write(
            home.join("SHA256SUMS"),
            format!("{}  {name}\n", sha256_hex(&archive)),
        )?;
        fs::write(home.join(name), archive)?;
        write_exec_script(
            &home.join("curl"),
            r#"#!/bin/sh
set -eu
: > "$HOME/download-started"
case "$8" in
    https://example.invalid/1.0.0/SHA256SUMS.minisig) [ "$5" = 4096 ] ;;
    *.tar.gz) : > "$HOME/archive-requested" ;;
esac
cp "$HOME/${8##*/}" "$7"
"#,
        );
        write_exec_script(
            &home.join("minisign"),
            r#"#!/bin/sh
set -eu
[ "$#" = 8 ]
[ "$1 $2 $3 $4 $5 $7" = "-V -q -P $EXPECTED_KEY -m -x" ]
[ "$6" = "${8%.minisig}" ]
[ "$(cat "$6")" = "$(cat "$HOME/SHA256SUMS")" ]
[ ! -f "$HOME/archive-requested" ]
: > "$HOME/verification-attempted"
[ "$(cat "$8")" = valid ]
"#,
        );
        Ok(dir)
    }

    #[cfg(unix)]
    fn run_signature_fixture(home: &Path, env: &[(&str, &str)]) -> std::io::Result<Output> {
        let tmp = home.join("tmp");
        let out = run_install_sh(
            &repo_root().join("install.sh"),
            home,
            &tmp,
            "https://example.invalid",
            env,
        )?;
        assert_eq!(fs::read_dir(tmp)?.count(), 0);
        if !out.status.success() {
            assert!(!home.join("archive-requested").exists());
            assert!(!home.join("data").exists());
        }
        Ok(out)
    }

    #[test]
    fn install_sh_default_minisign_pubkey_matches_production() {
        let mut assignments = include_str!("../../../install.sh")
            .lines()
            .map(str::trim_start)
            .filter(|line| line.starts_with("pubkey="));
        let default = assignments
            .next()
            .and_then(|line| line.strip_prefix(r#"pubkey="${XTOOLBOX_MINISIGN_PUBKEY:-"#))
            .and_then(|value| value.strip_suffix(r#"}""#));
        assert_eq!(
            default,
            Some(xtoolbox_core::manifest::PRODUCTION_MINISIGN_PUBKEY)
        );
        assert_eq!(assignments.next(), None);
    }

    #[cfg(unix)]
    #[test]
    fn install_sh_checks_signature_before_downloading_archive() -> std::io::Result<()> {
        for key in [None, Some("custom-key")] {
            let dir = signature_fixture()?;
            fs::write(dir.path().join("SHA256SUMS.minisig"), "valid")?;
            let mut env = vec![
                ("XTOOLBOX_VERSION", "1.0.0"),
                (
                    "EXPECTED_KEY",
                    key.unwrap_or(xtoolbox_core::manifest::PRODUCTION_MINISIGN_PUBKEY),
                ),
            ];
            if let Some(key) = key {
                env.push(("XTOOLBOX_MINISIGN_PUBKEY", key));
                env.push(("XTOOLBOX_REQUIRE_SIGNATURE", "1"));
            }
            let out = run_signature_fixture(dir.path(), &env)?;
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(dir.path().join("verification-attempted").exists());
            assert!(dir.path().join("data/bin/xtoolbox").is_file());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn install_sh_rejects_bad_missing_or_oversized_signature() -> std::io::Result<()> {
        for signature in [Some(String::from("bad")), None, Some("x".repeat(4097))] {
            let dir = signature_fixture()?;
            let home = dir.path();
            if let Some(text) = &signature {
                fs::write(home.join("SHA256SUMS.minisig"), text)?;
            }
            let out = run_signature_fixture(
                home,
                &[
                    ("XTOOLBOX_VERSION", "1.0.0"),
                    (
                        "EXPECTED_KEY",
                        xtoolbox_core::manifest::PRODUCTION_MINISIGN_PUBKEY,
                    ),
                ],
            )?;
            assert!(!out.status.success());
            assert!(String::from_utf8_lossy(&out.stderr).contains("SHA256SUMS.minisig"));
            assert_eq!(
                home.join("verification-attempted").exists(),
                signature.as_deref() == Some("bad")
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn install_sh_requires_minisign_when_enforced() -> std::io::Result<()> {
        let dir = signature_fixture()?;
        fs::remove_file(dir.path().join("minisign"))?;
        let out = run_signature_fixture(
            dir.path(),
            &[
                ("XTOOLBOX_VERSION", "1.0.0"),
                ("XTOOLBOX_REQUIRE_SIGNATURE", "1"),
            ],
        )?;
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("minisign"));
        assert!(!dir.path().join("download-started").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn install_sh_signals_exit_after_cleaning_downloads() -> std::io::Result<()> {
        let dir = TempDir::new().unwrap();
        let tmp = dir.path().join("tmp");
        fs::create_dir(&tmp).unwrap();
        write_exec_script(
            &dir.path().join("curl"),
            "#!/bin/sh\nkill -\"$SIGNAL\" \"$PPID\"\n",
        );
        for (signal, code) in [("INT", 130), ("TERM", 143), ("HUP", 129)] {
            let out = run_install_sh(
                &repo_root().join("install.sh"),
                dir.path(),
                &tmp,
                "http://127.0.0.1:1",
                &[("SIGNAL", signal)],
            )?;
            assert_eq!(out.status.code(), Some(code), "{signal}");
            assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0);
            assert!(!dir.path().join("data").exists());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn install_sh_bsd_mv_replaces_directory_symlink_without_unlinking() -> std::io::Result<()> {
        let dir = TempDir::new().unwrap();
        let tmp = dir.path().join("tmp");
        fs::create_dir(&tmp).unwrap();
        // Emulate BSD mv on Linux. Plain mv follows current into the old version.
        write_exec_script(
            &dir.path().join("mv"),
            r#"#!/bin/sh
case "$1" in
    -T*) exit 1 ;;
    -h) shift; exec /bin/mv -T "$@" ;;
    -f) if [ "$2" = -h ]; then shift 2; exec /bin/mv -Tf "$@"; fi ;;
esac
exec /bin/mv "$@"
"#,
        );
        write_exec_script(
            &dir.path().join("ln"),
            "#!/bin/sh\n[ \"$1\" = -s ] || exit 1\nexec /bin/ln \"$@\"\n",
        );
        let (base_url, handle) = start_install_sh_server();
        for version in ["latest", "1.2.4"] {
            let out = run_install_sh(
                &repo_root().join("install.sh"),
                dir.path(),
                &tmp,
                &base_url,
                &[("XTOOLBOX_VERSION", version), ("XTOOLBOX_SKIP_SETUP", "1")],
            )?;
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        handle.join().unwrap();
        assert_eq!(
            fs::read_link(dir.path().join("data/current")).unwrap(),
            Path::new("versions/1.2.4")
        );
        assert!(dir.path().join("data/bin/xtoolbox").is_file());
        Ok(())
    }

    #[cfg(unix)]
    fn assert_default_install_shims(data_bin: &Path, extra_bin: &Path) {
        for name in ["xtoolbox", "xdev", "xsim"] {
            assert!(data_bin.join(name).is_symlink(), "{name} in data/bin");
            assert!(extra_bin.join(name).is_symlink(), "{name} in extra_bin");
        }
        assert!(!data_bin.join("xtool").exists());
        assert!(!extra_bin.join("xtool").exists());
    }

    #[cfg(unix)]
    fn assert_install_sh_handoff(home_dir: &Path, stderr: &[u8]) -> std::io::Result<()> {
        if cfg!(target_os = "macos") {
            assert!(!home_dir.join("handoff.log").exists());
            assert!(
                String::from_utf8_lossy(stderr)
                    .contains("skipping automatic 'xtoolbox setup' on macOS")
            );
        } else {
            assert_eq!(
                fs::read_to_string(home_dir.join("handoff.log"))?.trim(),
                "setup --from-installer"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn install_sh_verifies_sha256_swaps_atomically_and_hands_off_setup() -> std::io::Result<()> {
        let install_sh = repo_root().join("install.sh");
        assert!(
            Command::new("/bin/sh")
                .arg("-n")
                .arg(&install_sh)
                .status()?
                .success()
        );

        let (base_url, handle) = start_install_sh_server();
        let dir = TempDir::new()?;
        let tmp = dir.path().join("tmp");
        let extra_bin = dir.path().join("user-bin");
        fs::create_dir_all(&tmp)?;

        let first = run_install_sh(
            &install_sh,
            dir.path(),
            &tmp,
            &base_url,
            &[
                ("XTOOLBOX_INSTALL_BIN_DIR", &extra_bin.to_string_lossy()),
                ("XTOOLBOX_SKIP_SETUP", "1"),
            ],
        )?;
        assert!(first.status.success());
        let notice = String::from_utf8_lossy(&first.stderr);
        assert!(notice.contains("TLS + SHA-256"));
        assert!(notice.contains("XTOOLBOX_REQUIRE_SIGNATURE=1"));
        assert_eq!(
            fs::read_link(dir.path().join("data/current"))?,
            Path::new("versions/1.2.3")
        );
        assert!(
            dir.path()
                .join("data/versions/1.2.3/.install-complete.json")
                .is_file()
        );
        assert_default_install_shims(&dir.path().join("data/bin"), &extra_bin);
        assert_eq!(fs::read_dir(&tmp)?.count(), 0);

        let second = run_install_sh(
            &install_sh,
            dir.path(),
            &tmp,
            &base_url,
            &[
                ("XTOOLBOX_VERSION", "1.2.4"),
                ("XTOOLBOX_SKIP_SETUP", "0"),
                ("XTOOLBOX_REQUIRE_SIGNATURE", "0"),
            ],
        )?;
        assert!(second.status.success());
        assert!(String::from_utf8_lossy(&second.stderr).contains("TLS + SHA-256"));
        assert!(handle.join().is_ok());
        assert_eq!(
            fs::read_link(dir.path().join("data/current"))?,
            Path::new("versions/1.2.4")
        );
        let prev_json: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.path().join("data/versions/previous.json"))?)?;
        assert_eq!(prev_json["version"], "1.2.3");
        assert_install_sh_handoff(dir.path(), &second.stderr)?;
        assert_eq!(fs::read_dir(&tmp)?.count(), 0);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn install_sh_rejects_symlink_in_tarball_and_update_bg_honors_offline() -> std::io::Result<()> {
        let dir = TempDir::new().unwrap();
        let offline = run_cli(
            dir.path(),
            &["update", "--check", "--background", "--offline", "--json"],
        );
        assert!(offline.status.success());
        let off_json: serde_json::Value = serde_json::from_slice(&offline.stdout).unwrap();
        assert_eq!(off_json["status"], "suppressed");

        let install_sh = repo_root().join("install.sh");
        let archive_name = format!(
            "xtoolbox-{}-{}.tar.gz",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        let encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let mut builder = Builder::new(encoder);
        let mut header = Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        builder
            .append_link(&mut header, "bin/xtoolbox", "/etc/passwd")
            .unwrap();
        builder.finish().unwrap();
        let tar = builder.into_inner().unwrap().finish().unwrap();
        let sums = format!("{}  {archive_name}\n", sha256_hex(&tar));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let (_hits, handle) = spawn_server(
            listener,
            vec![
                ("/1.0.0/SHA256SUMS".into(), sums.into_bytes()),
                (format!("/1.0.0/{archive_name}"), tar),
            ],
            2,
        );
        let tmp = dir.path().join("tmp");
        fs::create_dir_all(&tmp).unwrap();
        let out = run_install_sh(
            &install_sh,
            dir.path(),
            &tmp,
            &base_url,
            &[("XTOOLBOX_VERSION", "1.0.0"), ("XTOOLBOX_SKIP_SETUP", "1")],
        )?;
        handle.join().unwrap();
        assert!(!out.status.success());
        assert!(!dir.path().join("data/current").exists());
        assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn install_sh_fails_hard_on_checksum_mismatch_and_cleans_temp_dir() -> std::io::Result<()> {
        let install_sh = repo_root().join("install.sh");
        let archive_name = format!(
            "xtoolbox-{}-{}.tar.gz",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        let tar = build_tar_gz_script("bin/xtoolbox", "#!/bin/sh\necho bad\n");
        let bad_sums = format!("{}  {archive_name}\n", "0".repeat(64));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let (_hits, handle) = spawn_server(
            listener,
            vec![
                ("/1.0.0/SHA256SUMS".into(), bad_sums.into_bytes()),
                (format!("/1.0.0/{archive_name}"), tar),
            ],
            2,
        );

        let dir = TempDir::new().unwrap();
        let tmp = dir.path().join("tmp");
        fs::create_dir_all(&tmp).unwrap();
        let out = run_install_sh(
            &install_sh,
            dir.path(),
            &tmp,
            &base_url,
            &[("XTOOLBOX_VERSION", "1.0.0"), ("XTOOLBOX_SKIP_SETUP", "1")],
        )?;
        handle.join().unwrap();

        assert!(!out.status.success());
        assert!(
            String::from_utf8(out.stderr)
                .unwrap()
                .contains("SHA-256 mismatch")
        );
        assert!(!dir.path().join("data/current").exists());
        assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0);
        Ok(())
    }

    #[cfg(unix)]
    fn write_exec_script(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt as _;

        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn install_sh_detects_apple_silicon_under_rosetta_and_keeps_intel_x86_64() -> std::io::Result<()>
    {
        let dir = TempDir::new().unwrap();
        let sysctl_arm64 = dir.path().join("sysctl-arm64");
        write_exec_script(&sysctl_arm64, "#!/bin/sh\necho 1\n");
        let sysctl_intel = dir.path().join("sysctl-intel");
        write_exec_script(&sysctl_intel, "#!/bin/sh\necho 0\n");

        let arm_tar = build_tar_gz_script("bin/xtoolbox", "#!/bin/sh\necho arm64-bin\n");
        let x86_tar = build_tar_gz_script("bin/xtoolbox", "#!/bin/sh\necho x86_64-bin\n");
        let sums = format!(
            "{}  xtoolbox-macos-aarch64.tar.gz\n{}  xtoolbox-macos-x86_64.tar.gz\n",
            sha256_hex(&arm_tar),
            sha256_hex(&x86_tar)
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let (_hits, handle) = spawn_server(
            listener,
            vec![
                ("/1.0.0/SHA256SUMS".into(), sums.clone().into_bytes()),
                ("/1.0.0/xtoolbox-macos-aarch64.tar.gz".into(), arm_tar),
                ("/1.0.0/SHA256SUMS".into(), sums.into_bytes()),
                ("/1.0.0/xtoolbox-macos-x86_64.tar.gz".into(), x86_tar),
            ],
            4,
        );

        let install_sh = repo_root().join("install.sh");
        for (tag, sysctl_bin, expected_body) in [
            ("arm64-host", &sysctl_arm64, "arm64-bin"),
            ("intel-host", &sysctl_intel, "x86_64-bin"),
        ] {
            let home = dir.path().join(tag);
            let tmp = home.join("tmp");
            fs::create_dir_all(&tmp).unwrap();
            write_exec_script(
                &home.join("uname"),
                "#!/bin/sh\ncase \"${1:-}\" in\n  -s) echo Darwin ;;\n  -m) echo x86_64 ;;\n  *) echo unknown ;;\nesac\n",
            );
            let out = run_install_sh(
                &install_sh,
                &home,
                &tmp,
                &base_url,
                &[
                    ("XTOOLBOX_SYSCTL_BIN", &sysctl_bin.to_string_lossy()),
                    ("XTOOLBOX_VERSION", "1.0.0"),
                    ("XTOOLBOX_SKIP_SETUP", "1"),
                ],
            )?;
            assert!(
                out.status.success(),
                "{tag}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let installed = fs::read_to_string(home.join("data/bin/xtoolbox")).unwrap();
            assert!(installed.contains(expected_body), "{tag}: {installed}");
        }
        handle.join().unwrap();
        Ok(())
    }

    #[test]
    fn completions_print_and_install_support_all_shells_without_touching_real_home() {
        let dir = TempDir::new().unwrap();
        let fake_home = dir.path().join("fake-home");
        fs::create_dir_all(&fake_home).unwrap();

        for (shell, marker) in [
            ("bash", "_xtoolbox_completions"),
            ("zsh", "#compdef xtoolbox"),
            ("fish", "complete -c xtoolbox"),
            ("nushell", "export extern \"xtoolbox\""),
        ] {
            let out = run_cli(dir.path(), &["completions", shell]);
            assert!(
                out.status.success(),
                "{shell}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let text = String::from_utf8(out.stdout).unwrap();
            assert!(text.contains(marker), "{shell}: {text}");
        }

        let install = Command::new(bin_path())
            .env_clear()
            .env("HOME", &fake_home)
            .env("SHELL", "/usr/bin/zsh")
            .env("XTOOLBOX_HOME", dir.path())
            .args(["completions", "install", "--json"])
            .output()
            .unwrap();
        assert!(install.status.success());
        let json: serde_json::Value = serde_json::from_slice(&install.stdout).unwrap();
        assert_eq!(json["shell"], "zsh");
        let zsh_path = fake_home.join(".local/share/zsh/site-functions/_xtoolbox");
        assert!(zsh_path.is_file());
        assert!(dir.path().join("config/completions/_xtoolbox").is_file());
    }

    #[cfg(target_os = "linux")]
    fn spawn_upstream_cli_fixture() -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let key = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        let asset_name = if key == "linux-aarch64" {
            "xtool-aarch64.AppImage"
        } else {
            "xtool-x86_64.AppImage"
        };
        let xtool_124_script = b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"xtool 1.24.0\"; exit 0; fi\nif [ \"$1\" = \"sdk\" ] && [ \"$2\" = \"--help\" ]; then echo sdk; exit 0; fi\nif [ \"$1\" = \"install\" ] && [ \"$2\" = \"--help\" ]; then echo install; exit 0; fi\nexit 1\n".to_vec();
        let xtool_126_script = b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"xtool 1.26.0\"; exit 0; fi\nif [ \"$1\" = \"sdk\" ] && [ \"$2\" = \"--help\" ]; then echo sdk; exit 0; fi\nif [ \"$1\" = \"install\" ] && [ \"$2\" = \"--help\" ]; then echo install; exit 0; fi\nexit 1\n".to_vec();
        let releases_json = serde_json::json!([
            {
                "tag_name": "2.0.0-beta.5",
                "draft": false,
                "prerelease": true,
                "assets": [{
                    "name": asset_name,
                    "browser_download_url": format!("http://{addr}/beta/{asset_name}"),
                    "size": xtool_126_script.len()
                }]
            },
            {
                "tag_name": "1.26.0",
                "draft": false,
                "prerelease": false,
                "assets": [{
                    "name": asset_name,
                    "browser_download_url": format!("http://{addr}/126/{asset_name}"),
                    "size": xtool_126_script.len(),
                    "digest": format!("sha256:{}", sha256_hex(&xtool_126_script))
                }]
            },
            {
                "tag_name": "1.24.0",
                "draft": false,
                "prerelease": false,
                "assets": [{
                    "name": asset_name,
                    "browser_download_url": format!("http://{addr}/124/{asset_name}"),
                    "size": xtool_124_script.len(),
                    "digest": format!("sha256:{}", sha256_hex(&xtool_124_script))
                }]
            }
        ])
        .to_string()
        .into_bytes();
        let routes = vec![
            ("/releases".to_owned(), releases_json),
            (format!("/124/{asset_name}"), xtool_124_script),
            (format!("/126/{asset_name}"), xtool_126_script),
        ];
        let (_hits, handle) = spawn_server(listener, routes, 6);
        (format!("http://{addr}/releases"), handle)
    }

    #[cfg(target_os = "linux")]
    fn xtool_component_from_status(home: &Path) -> serde_json::Value {
        let status_json = run_cli(home, &["status", "--json"]);
        assert!(status_json.status.success());
        let parsed: serde_json::Value = serde_json::from_slice(&status_json.stdout).unwrap();
        parsed["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["component"] == "xtool")
            .cloned()
            .unwrap()
    }

    fn run_upstream_cli(home: &Path, api_url: &str, head: &[&str]) -> Output {
        let mut args = head.to_vec();
        args.extend([
            "--upstream",
            "--upstream-url",
            api_url,
            "--allow-loopback-http",
        ]);
        run_cli(home, &args)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn upstream_cli_rejects_linux_only_appimages_on_macos() {
        let dir = TempDir::new().unwrap();
        let out = run_upstream_cli(
            dir.path(),
            "http://127.0.0.1:1/never",
            &["install", "xtool", "1.24.0"],
        );
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("no 'xtool' asset published for host platform 'macos-"),
            "{stderr}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn upstream_cli_checks_installs_tracks_provenance_enforces_gates_and_rolls_back() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("xtoolbox_home");
        let (api_url, handle) = spawn_upstream_cli_fixture();

        assert!(!run_cli(&home, &["update", "--upstream"]).status.success());
        let seed_124 = run_upstream_cli(&home, &api_url, &["install", "xtool", "1.24.0"]);
        assert!(
            seed_124.status.success(),
            "{}",
            String::from_utf8_lossy(&seed_124.stderr)
        );

        let reject_beta = run_upstream_cli(&home, &api_url, &["install", "xtool", "2.0.0-beta.5"]);
        assert!(!reject_beta.status.success());
        assert!(String::from_utf8_lossy(&reject_beta.stderr).contains("--allow-major"));

        let check = run_upstream_cli(&home, &api_url, &["update", "xtool", "--check", "--json"]);
        assert!(
            check.status.success(),
            "{}",
            String::from_utf8_lossy(&check.stderr)
        );
        let check_json: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
        assert_eq!(check_json["entries"][0]["manifest_version"], "1.26.0");
        assert_eq!(check_json["entries"][0]["trust"], "upstream_unverified");

        let install_126 = run_upstream_cli(&home, &api_url, &["install", "xtool", "1.26.0"]);
        assert!(install_126.status.success());
        let stderr = String::from_utf8_lossy(&install_126.stderr);
        assert!(stderr.contains("not verified by StackFlip signed manifest"));
        assert!(stderr.contains("sha256:"));

        let status_text = run_cli(&home, &["status"]);
        assert!(String::from_utf8_lossy(&status_text.stdout).contains("[upstream-unverified]"));
        let xtool_126 = xtool_component_from_status(&home);
        assert_eq!(xtool_126["active"], "1.26.0");
        assert_eq!(xtool_126["active_trust"], "upstream_unverified");

        assert!(run_cli(&home, &["rollback", "xtool"]).status.success());
        assert_eq!(xtool_component_from_status(&home)["active"], "1.24.0");
        handle.join().unwrap();
    }
}
