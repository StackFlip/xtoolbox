#![forbid(unsafe_code)]

#[cfg(test)]
mod stage4_2_cli_tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::process::{Command, Output};

    use serde_json::Value;
    use tempfile::TempDir;

    fn bin_path() -> &'static str {
        env!("CARGO_BIN_EXE_xtoolbox")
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
            .env_remove("APPLE_SDK")
            .args(args)
            .output()
            .unwrap()
    }

    fn assert_json_ok(home: &Path, args: &[&str]) -> Value {
        let out = run_cli(home, args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "command {args:?} failed: stderr={stderr}"
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("invalid stdout JSON ({e}): {stdout}"))
    }

    fn write_exec(path: &Path, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn create_lldb_fixtures(
        root: &Path,
    ) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let tc = root.join("toolchain/usr");
        write_exec(&tc.join("bin/lldb"), "#!/bin/sh\necho lldb-mock\n");
        fs::create_dir_all(tc.join("lib/linux")).unwrap();
        fs::write(tc.join("lib/liblldb.so.17.0"), b"elf").unwrap();
        fs::write(tc.join("lib/linux/runtime.o"), b"rt").unwrap();

        let sdk = root.join("darwin.artifactbundle");
        fs::create_dir_all(sdk.join("Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift"))
            .unwrap();
        fs::create_dir_all(
            sdk.join("Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk"),
        )
        .unwrap();

        let py = root.join("private-python");
        fs::create_dir_all(py.join("lib")).unwrap();
        fs::write(py.join("lib/libpython3.11.so.1.0"), b"py").unwrap();
        (tc, sdk, py)
    }

    fn build_macho_64_fixture(uuid: [u8; 16], sym_name: &str, sym_addr: u64) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let strx = u32::try_from(strtab.len()).unwrap();
        strtab.extend_from_slice(sym_name.as_bytes());
        strtab.push(0);
        let mut nlist = Vec::new();
        nlist.extend_from_slice(&strx.to_le_bytes());
        nlist.extend_from_slice(&[0x0e, 1, 0, 0]);
        nlist.extend_from_slice(&sym_addr.to_le_bytes());
        let seg_size = 72u32 + 80u32;
        let sizeofcmds = 24u32 + seg_size + 24u32;
        let symoff = 32u32 + sizeofcmds;
        let stroff = symoff + u32::try_from(nlist.len()).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&0xFEED_FACFu32.to_le_bytes());
        out.extend_from_slice(&0x0100_000Cu32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&sizeofcmds.to_le_bytes());
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&0x1Bu32.to_le_bytes());
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&uuid);
        append_text_segment(&mut out, seg_size);
        out.extend_from_slice(&0x2u32.to_le_bytes());
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&symoff.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&stroff.to_le_bytes());
        out.extend_from_slice(&u32::try_from(strtab.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&nlist);
        out.extend_from_slice(&strtab);
        out
    }

    fn append_text_segment(out: &mut Vec<u8>, seg_size: u32) {
        out.extend_from_slice(&0x19u32.to_le_bytes());
        out.extend_from_slice(&seg_size.to_le_bytes());
        out.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
        out.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
        out.extend_from_slice(&0x1_0000u64.to_le_bytes());
        out.extend_from_slice(&[0u8; 24]);
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(b"__text\0\0\0\0\0\0\0\0\0\0");
        out.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&0x8000_0400u32.to_le_bytes());
        out.extend_from_slice(&[0u8; 12]);
    }

    fn wrap_fat_macho(thin: &[u8]) -> Vec<u8> {
        let mut fat = Vec::new();
        fat.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        fat.extend_from_slice(&1u32.to_be_bytes());
        fat.extend_from_slice(&0x0100_000Cu32.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fat.extend_from_slice(&40u32.to_be_bytes());
        fat.extend_from_slice(&u32::try_from(thin.len()).unwrap().to_be_bytes());
        fat.extend_from_slice(&14u32.to_be_bytes());
        fat.extend_from_slice(&[0u8; 12]);
        fat.extend_from_slice(thin);
        fat
    }

    fn seed_valid_no_xcode_sysroot(sysroot: &Path) {
        let tbds = [
            "usr/lib/libSystem.tbd",
            "usr/lib/libobjc.tbd",
            "System/Library/Frameworks/Foundation.framework/Foundation.tbd",
            "System/Library/Frameworks/UIKit.framework/UIKit.tbd",
        ];
        for rel in tbds {
            let p = sysroot.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, "--- !tapi-tbd\ntbd-version: 4\narchs: [arm64]\n").unwrap();
        }
        fs::create_dir_all(sysroot.join("usr/include")).unwrap();
        fs::write(sysroot.join("usr/include/objc.h"), "typedef void *id;\n").unwrap();
        fs::write(sysroot.join(".toolset-stamp"), r#"{"version":"0.2.0"}"#).unwrap();
    }

    #[test]
    fn cli_help_and_lldb_setup_shadow_work_end_to_end() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let help = String::from_utf8(run_cli(&home, &["--help"]).stdout).unwrap();
        for cmd in ["lldb-setup", "symbolicate", "device", "distro", "apple"] {
            assert!(help.contains(cmd), "help missing {cmd}");
        }
        let (tc, sdk, py) = create_lldb_fixtures(dir.path());
        let first = assert_json_ok(
            &home,
            &[
                "lldb-setup",
                "--toolchain",
                tc.to_str().unwrap(),
                "--sdk",
                sdk.to_str().unwrap(),
                "--python-home",
                py.to_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(first["rebuilt"], true);
        assert!(Path::new(first["stamp_path"].as_str().unwrap()).is_file());
        assert_eq!(first["env_vars"]["PYTHONHOME"], py.display().to_string());

        let second = assert_json_ok(
            &home,
            &[
                "lldb-setup",
                "--toolchain",
                tc.to_str().unwrap(),
                "--sdk",
                sdk.to_str().unwrap(),
                "--python-home",
                py.to_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(second["rebuilt"], false);
        assert_eq!(second["shadow_root"], first["shadow_root"]);

        let missing = run_cli(
            &home,
            &["lldb-setup", "--toolchain", "/nonexistent", "--json"],
        );
        assert!(!missing.status.success());
    }

    #[test]
    fn cli_symbolicate_resolves_fat_macho_and_rejects_legacy_crash() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let fat = wrap_fat_macho(&build_macho_64_fixture(
            [0x22; 16],
            "_$s3App4mainyyF",
            0x1_0000_2000,
        ));
        let bin = dir.path().join("AppFat");
        fs::write(&bin, &fat).unwrap();

        let demangler = dir.path().join("swift-demangle");
        write_exec(
            &demangler,
            "#!/bin/sh\nif [ \"$1\" = '$s3App4mainyyF' ]; then echo 'App.main()'; else echo \"$1\"; fi\n",
        );

        let ips = dir.path().join("app.ips");
        let body = serde_json::json!({
            "faultingThread": 0,
            "usedImages": [{ "name": "App", "uuid": "22222222-2222-2222-2222-222222222222" }],
            "threads": [{ "triggered": true, "frames": [
                { "imageIndex": 0, "imageOffset": 0x2018 },
                { "imageIndex": 0, "imageOffset": 0x3000, "symbol": "existingFrame", "symbolLocation": 4 }
            ]}],
            "lastExceptionBacktrace": [{ "imageIndex": 0, "imageOffset": 0x2008 }]
        });
        fs::write(
            &ips,
            format!("{{\"app_name\":\"App\",\"bundleID\":\"com.test.App\"}}\n{body}"),
        )
        .unwrap();

        let json = assert_json_ok(
            &home,
            &[
                "symbolicate",
                ips.to_str().unwrap(),
                "--binary",
                bin.to_str().unwrap(),
                "--demangler",
                demangler.to_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(json["faulting_thread_frames"][0]["symbol"], "App.main()");
        assert_eq!(json["faulting_thread_frames"][0]["symbol_offset"], 0x18);
        assert_eq!(json["faulting_thread_frames"][1]["symbol"], "existingFrame");
        assert_eq!(json["last_exception_backtrace"][0]["symbol"], "App.main()");

        let legacy = dir.path().join("old.crash");
        fs::write(&legacy, "Incident Identifier: ABC\nProcess: App [1]\n").unwrap();
        assert!(
            !run_cli(&home, &["symbolicate", legacy.to_str().unwrap()])
                .status
                .success()
        );

        let trunc = dir.path().join("trunc.bin");
        fs::write(&trunc, b"not-macho").unwrap();
        assert!(
            !run_cli(
                &home,
                &[
                    "symbolicate",
                    ips.to_str().unwrap(),
                    "--binary",
                    trunc.to_str().unwrap()
                ]
            )
            .status
            .success()
        );
    }

    #[test]
    fn cli_device_usb_and_tailnet_validate_ips_and_ios_limits() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");

        let usb = assert_json_ok(&home, &["device", "usb", "--udid", "UDID-1", "--json"]);
        assert_eq!(usb["transport"], "usb");

        let v4 = assert_json_ok(
            &home,
            &[
                "device",
                "tailnet",
                "100.64.0.12",
                "--ios-version",
                "27.0",
                "--package",
                "build/App.ipa",
                "--bundle-id",
                "com.test.App",
                "--console",
                "15",
                "--symbolicate",
                "crashes",
                "--json",
            ],
        );
        assert_eq!(v4["remote_pairing_port"], 49_152);
        assert_eq!(v4["ios_version"], "27.0");
        assert!(!v4["notes"].to_string().contains("unsupported"));
        assert_eq!(v4["steps"].as_array().unwrap().len(), 5);

        let v6 = assert_json_ok(
            &home,
            &[
                "device",
                "tailnet",
                "fd7a:115c:a1e0::42",
                "--ios-version",
                "26.2",
                "--json",
            ],
        );
        assert_eq!(v6["ready"], false);
        assert!(v6["notes"].to_string().contains("unsupported"));
        assert!(v6["notes"].to_string().contains("26"));

        for bad in ["127.0.0.1", "192.168.1.10", "::1", "not-an-ip"] {
            let out = run_cli(&home, &["device", "tailnet", bad, "--json"]);
            assert!(!out.status.success(), "{bad} should fail");
            assert_eq!(out.stdout.len(), 0);
        }
    }

    #[test]
    fn cli_distro_supports_omarchy_nixos_ubuntu_fedora_opensuse() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let fixtures = [
            (
                "omarchy",
                "ID=omarchy\nID_LIKE=arch\nPRETTY_NAME=\"Omarchy\"\n",
                "arch",
                true,
            ),
            (
                "nixos",
                "ID=nixos\nPRETTY_NAME=\"NixOS 25.05\"\n",
                "nixos",
                false,
            ),
            (
                "ubuntu",
                "ID=ubuntu\nID_LIKE=debian\n",
                "debian-ubuntu",
                false,
            ),
            ("fedora", "ID=fedora\n", "fedora-rhel", false),
            (
                "opensuse",
                "ID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\"\n",
                "opensuse",
                false,
            ),
        ];
        for (name, content, expected_family, expected_omarchy) in fixtures {
            let p = dir.path().join(format!("{name}.os-release"));
            fs::write(&p, content).unwrap();
            let rep = assert_json_ok(
                &home,
                &["distro", "--os-release", p.to_str().unwrap(), "--json"],
            );
            assert_eq!(rep["family"], expected_family);
            assert_eq!(rep["is_omarchy"], expected_omarchy);
            if expected_family == "nixos" {
                assert!(
                    rep["nix_module_snippet"]
                        .as_str()
                        .unwrap()
                        .contains("usbmuxd")
                );
            }
        }
        assert!(
            !run_cli(&home, &["distro", "--os-release", "/missing/os-release"])
                .status
                .success()
        );
    }

    #[test]
    fn cli_apple_sdk_mode_switches_and_rejects_corrupt_sysroot() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let initial = assert_json_ok(&home, &["apple", "sdk-mode", "--json"]);
        assert_eq!(initial["mode"], "full");

        let bad = run_cli(&home, &["apple", "sdk-mode", "no-xcode", "--json"]);
        assert!(!bad.status.success());
        let still_full = assert_json_ok(&home, &["apple", "sdk-mode", "--json"]);
        assert_eq!(still_full["mode"], "full");

        let sysroot = home.join("data/sdk-free/iPhoneOS.sdk");
        seed_valid_no_xcode_sysroot(&sysroot);
        let switched = assert_json_ok(&home, &["apple", "sdk-mode", "no-xcode", "--json"]);
        assert_eq!(switched["mode"], "no-xcode");
        assert_eq!(switched["sysroot_validation"]["valid"], true);

        let persisted = assert_json_ok(&home, &["apple", "sdk-mode", "--json"]);
        assert_eq!(persisted["mode"], "no-xcode");

        let back = assert_json_ok(&home, &["apple", "sdk-mode", "full", "--json"]);
        assert_eq!(back["mode"], "full");
    }

    #[test]
    fn cli_apple_catalog_rejects_invalid_arch_flag() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let bad = run_cli(&home, &["apple", "catalog", "--arch", "powerpc", "--json"]);
        assert!(!bad.status.success());
        assert_eq!(bad.stdout.len(), 0);
        assert!(String::from_utf8_lossy(&bad.stderr).contains("arch"));
    }

    #[test]
    fn cli_lldb_setup_prints_commands_discovers_swiftly_proxy_and_links_soname() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let tc_usr = home.join("data/tools/swift/home/toolchains/6.1.2/usr");
        write_exec(&tc_usr.join("bin/lldb"), "#!/bin/sh\necho lldb\n");
        fs::create_dir_all(tc_usr.join("lib/swift/linux")).unwrap();
        fs::write(tc_usr.join("lib/liblldb.so.21.0.0"), b"elf").unwrap();
        let swiftly = home.join("data/tools/swift/bin/swiftly");
        write_exec(&swiftly, "#!/bin/sh\nexit 1\n");
        std::os::unix::fs::symlink(&swiftly, home.join("data/tools/swift/bin/swift")).unwrap();
        fs::write(
            home.join("data/tools/swift/home/config.json"),
            r#"{"inUse":"6.1.2"}"#,
        )
        .unwrap();

        let sdk = dir.path().join("sdk");
        fs::create_dir_all(sdk.join("usr/lib/swift")).unwrap();

        let text_out = run_cli(&home, &["lldb-setup", "--sdk", sdk.to_str().unwrap()]);
        assert!(
            text_out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&text_out.stderr)
        );
        let stdout = String::from_utf8(text_out.stdout).unwrap();
        assert!(stdout.contains("lldb_command: settings set target.sdk-path"));

        let json = assert_json_ok(
            &home,
            &["lldb-setup", "--sdk", sdk.to_str().unwrap(), "--json"],
        );
        let usr_dir = Path::new(json["usr_dir"].as_str().unwrap());
        assert_eq!(
            fs::read_link(usr_dir.join("lib/liblldb.so.21")).unwrap(),
            std::path::PathBuf::from("liblldb.so.21.0.0")
        );
        assert_eq!(
            fs::read_link(usr_dir.join("lib/liblldb.so.21.0")).unwrap(),
            std::path::PathBuf::from("liblldb.so.21.0.0")
        );
    }

    #[test]
    fn cli_symbolicate_supports_all_threads_and_managed_demangler() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let demangler = home.join("data/tools/swift/home/toolchains/6.1.2/usr/bin/swift-demangle");
        write_exec(
            &demangler,
            "#!/bin/sh\nfor s in \"$@\"; do echo \"$s ---> SwiftDemo($s)\"; done\n",
        );
        fs::write(
            home.join("data/tools/swift/home/config.json"),
            r#"{"inUse":"6.1.2"}"#,
        )
        .unwrap();

        let bin = dir.path().join("DemoBin");
        fs::write(
            &bin,
            build_macho_64_fixture([0x55; 16], "_$s4Demo3runyyF", 0x1_0000_1000),
        )
        .unwrap();
        let ips = dir.path().join("threads.ips");
        let body = serde_json::json!({
            "faultingThread": 0,
            "usedImages": [{ "name": "Demo", "uuid": "55555555-5555-5555-5555-555555555555" }],
            "threads": [
                { "triggered": true, "frames": [{ "imageIndex": 0, "imageOffset": 0x1010 }] },
                { "name": "bg", "frames": [{ "imageIndex": 0, "imageOffset": 0x1020 }] }
            ]
        });
        fs::write(&ips, format!("{{\"app_name\":\"Demo\"}}\n{body}")).unwrap();

        let default_text = run_cli(
            &home,
            &[
                "symbolicate",
                ips.to_str().unwrap(),
                "--binary",
                bin.to_str().unwrap(),
            ],
        );
        assert!(default_text.status.success());
        let def_stdout = String::from_utf8(default_text.stdout).unwrap();
        assert!(def_stdout.contains("SwiftDemo($s4Demo3runyyF)"));
        assert!(def_stdout.contains("non-faulting thread(s) omitted"));

        let all_json = assert_json_ok(
            &home,
            &[
                "symbolicate",
                ips.to_str().unwrap(),
                "--binary",
                bin.to_str().unwrap(),
                "--all-threads",
                "--json",
            ],
        );
        assert_eq!(all_json["thread_scope"], "all_threads");
        assert_eq!(all_json["threads"].as_array().unwrap().len(), 2);
        assert_eq!(
            all_json["threads"][1]["frames"][0]["symbol"],
            "SwiftDemo($s4Demo3runyyF)"
        );
    }

    #[test]
    fn cli_symbolicate_prints_source_lines_from_a_dsym_and_refuses_an_empty_one() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let help = String::from_utf8(run_cli(&home, &["symbolicate", "--help"]).stdout).unwrap();
        assert!(help.contains("--all-threads"));
        assert!(help.contains(".dSYM"));

        let ips = dir.path().join("sample.ips");
        fs::write(
            &ips,
            concat!(
                "{\"app_name\":\"Crash\"}\n",
                "{\"faultingThread\":0,\"usedImages\":[{\"name\":\"Crash\",",
                "\"uuid\":\"4C4C4479-5555-3144-A19D-239E114F2602\"}],",
                "\"threads\":[{\"frames\":[{\"imageIndex\":0,\"imageOffset\":16432}]}]}"
            ),
        )
        .unwrap();
        let dsym = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../xtoolbox-core/tests/fixtures/dsym/Crash.app.dSYM"
        );
        let args = ["symbolicate", ips.to_str().unwrap(), "--binary", dsym];
        let text = String::from_utf8(run_cli(&home, &args).stdout).unwrap();
        assert!(text.contains("stop+0x4 at crash.c:21"), "{text}");
        let json = assert_json_ok(&home, &[&args[..], &["--json"]].concat());
        let source = &json["faulting_thread_frames"][0]["source_frames"][0];
        assert_eq!(source["file"], "/src/crash.c");
        assert_eq!(source["line"], 21);

        let empty = dir.path().join("Demo.app.dSYM");
        fs::create_dir_all(&empty).unwrap();
        let refused = run_cli(
            &home,
            &[
                "symbolicate",
                ips.to_str().unwrap(),
                "--binary",
                empty.to_str().unwrap(),
            ],
        );
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("no debug files"));
    }

    #[test]
    fn cli_device_is_plan_only_fixes_tailnet_steps_and_handles_usb_flags() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let help = String::from_utf8(run_cli(&home, &["device", "--help"]).stdout).unwrap();
        assert!(help.contains("plan-only"));

        let tailnet = assert_json_ok(
            &home,
            &[
                "device",
                "tailnet",
                "100.64.2.3",
                "--bundle-id",
                "com.test.App",
                "--json",
            ],
        );
        assert_eq!(tailnet["mode"], "plan_only");
        let steps = tailnet["steps"].as_array().unwrap();
        let tunnel = steps.iter().find(|s| s["step"] == "tunnel").unwrap();
        assert!(
            !tunnel["argv"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "xtoolbox")
        );
        let launch = steps.iter().find(|s| s["step"] == "launch").unwrap();
        assert!(
            launch["argv"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| !v.as_str().unwrap().is_empty())
        );

        let usb = assert_json_ok(
            &home,
            &[
                "device",
                "usb",
                "--udid",
                "U-1",
                "--ios-version",
                "26.4",
                "--package",
                "Demo.app",
                "--bundle-id",
                "com.test.Usb",
                "--symbolicate",
                "crashes",
                "--json",
            ],
        );
        assert_eq!(usb["mode"], "plan_only");
        assert_eq!(usb["steps"].as_array().unwrap().len(), 4);

        let usb_text = run_cli(&home, &["device", "usb", "--ios-version", "26.4"]);
        assert!(usb_text.status.success());
        let usb_stdout = String::from_utf8(usb_text.stdout).unwrap();
        assert!(usb_stdout.contains("mode=plan_only"));
        assert!(usb_stdout.contains("iOS version: 26.4"));

        for bad_flag in ["--port=49152", "--rsd-host=fd00::1", "--rsd-port=9000"] {
            let err = run_cli(&home, &["device", "usb", bad_flag]);
            assert!(
                !err.status.success(),
                "{bad_flag} should fail on device usb"
            );
        }
    }

    #[test]
    fn cli_distro_text_prints_packages_usbmuxd_install_and_opensuse_family() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let suse = dir.path().join("suse.os-release");
        fs::write(
            &suse,
            "ID=opensuse-tumbleweed\nPRETTY_NAME=\"openSUSE Tumbleweed\"\n",
        )
        .unwrap();

        let text_out = run_cli(&home, &["distro", "--os-release", suse.to_str().unwrap()]);
        assert!(text_out.status.success());
        let stdout = String::from_utf8(text_out.stdout).unwrap();
        assert!(stdout.contains("family=opensuse"));
        assert!(stdout.contains("packages: "));
        assert!(stdout.contains("usbmuxd_install: sudo zypper --non-interactive install usbmuxd"));
    }
}
