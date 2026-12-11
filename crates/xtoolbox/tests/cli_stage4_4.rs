#![forbid(unsafe_code)]

#[cfg(test)]
mod stage4_4_cli_tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use tempfile::TempDir;

    const PUB65_SYNTHETIC: [u8; 65] = [
        4, 58, 211, 134, 26, 149, 98, 19, 146, 81, 107, 181, 147, 239, 5, 88, 62, 210, 229, 134,
        111, 92, 182, 38, 10, 48, 23, 35, 127, 216, 155, 144, 175, 208, 150, 28, 126, 55, 7, 90,
        103, 145, 163, 156, 97, 245, 98, 149, 176, 43, 109, 38, 86, 123, 97, 94, 96, 170, 65, 238,
        28, 142, 131, 56, 141,
    ];

    fn bin_path() -> &'static str {
        env!("CARGO_BIN_EXE_xtoolbox")
    }

    fn run_cli(home: &Path, args: &[&str]) -> Output {
        Command::new(bin_path())
            .env("XTOOLBOX_HOME", home)
            .env("CI", "1")
            .env("XTOOLBOX_NO_UPDATE_CHECK", "1")
            .args(args)
            .output()
            .unwrap()
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(u8::try_from(body.len()).unwrap());
        } else {
            let bytes = (body.len() as u64).to_be_bytes();
            let idx = bytes.iter().position(|&b| b != 0).unwrap_or(7);
            let tail = &bytes[idx..];
            out.push(0x80 | u8::try_from(tail.len()).unwrap());
            out.extend_from_slice(tail);
        }
        out.extend_from_slice(body);
        out
    }

    fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = usize::from(chunk[0]);
            let b1 = usize::from(*chunk.get(1).unwrap_or(&0));
            let b2 = usize::from(*chunk.get(2).unwrap_or(&0));
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(char::from(TABLE[(n >> 18) & 0x3f]));
            out.push(char::from(TABLE[(n >> 12) & 0x3f]));
            out.push(if chunk.len() > 1 {
                char::from(TABLE[(n >> 6) & 0x3f])
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                char::from(TABLE[n & 0x3f])
            } else {
                '='
            });
        }
        out
    }

    fn pem_wrap(label: &str, der: &[u8]) -> String {
        let b64 = base64_encode(der);
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        let mut out = format!("{begin}\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str(&end);
        out.push('\n');
        out
    }

    fn build_synthetic_pkcs8_pem() -> String {
        let oid_ec = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
        let oid_p256 = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
        let alg = der_tlv(0x30, &[oid_ec, oid_p256.clone()].concat());
        let scalar = vec![0x42u8; 32];
        let sec1 = der_tlv(
            0x30,
            &[
                vec![0x02, 0x01, 0x01],
                der_tlv(0x04, &scalar),
                der_tlv(0xa0, &oid_p256),
            ]
            .concat(),
        );
        let pkcs8 = der_tlv(
            0x30,
            &[vec![0x02, 0x01, 0x00], alg, der_tlv(0x04, &sec1)].concat(),
        );
        pem_wrap("PRIVATE KEY", &pkcs8)
    }

    fn build_synthetic_cert_der() -> Vec<u8> {
        let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let cn = der_tlv(0x30, &[oid_cn, der_tlv(0x0c, b"iPhone Dist Test")].concat());
        let name = der_tlv(0x30, &der_tlv(0x31, &cn));
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"260101000000Z"),
                der_tlv(0x17, b"350101000000Z"),
            ]
            .concat(),
        );
        let oid_ec = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
        let oid_p256 = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
        let spki_alg = der_tlv(0x30, &[oid_ec, oid_p256].concat());
        let mut pub_bits = vec![0u8];
        pub_bits.extend_from_slice(&PUB65_SYNTHETIC);
        let spki = der_tlv(0x30, &[spki_alg, der_tlv(0x03, &pub_bits)].concat());
        let sig_alg = der_tlv(
            0x30,
            &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
        );
        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xa0, &[0x02, 0x01, 0x02]),
                vec![0x02, 0x02, 0x11, 0x22],
                sig_alg.clone(),
                name.clone(),
                validity,
                name,
                spki,
            ]
            .concat(),
        );
        der_tlv(
            0x30,
            &[
                tbs,
                sig_alg,
                der_tlv(
                    0x03,
                    &[0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
                ),
            ]
            .concat(),
        )
    }

    fn build_cms_mobileprovision(
        cert_der: &[u8],
        exp_iso: &str,
        get_task_allow: bool,
        provisioned_devices: bool,
    ) -> Vec<u8> {
        let cert_b64 = base64_encode(cert_der);
        let devices_xml = if provisioned_devices {
            "<key>ProvisionedDevices</key><array><string>00008110-DEV</string></array>"
        } else {
            ""
        };
        let gta = if get_task_allow {
            "<true/>"
        } else {
            "<false/>"
        };
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <plist version=\"1.0\"><dict>\
             <key>AppIDName</key><string>CLI Dist Profile</string>\
             <key>TeamIdentifier</key><array><string>TEAM123456</string></array>\
             <key>ApplicationIdentifierPrefix</key><array><string>TEAM123456</string></array>\
             <key>ExpirationDate</key><date>{exp_iso}</date>\
             <key>DeveloperCertificates</key><array><data>{cert_b64}</data></array>\
             {devices_xml}\
             <key>Entitlements</key><dict>\
             <key>application-identifier</key><string>TEAM123456.dev.stackflip.cli</string>\
             <key>get-task-allow</key>{gta}\
             </dict></dict></plist>"
        );
        let oid_data = der_tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
        );
        let oid_sd = der_tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
        );
        let eci = der_tlv(
            0x30,
            &[oid_data, der_tlv(0xa0, &der_tlv(0x04, plist.as_bytes()))].concat(),
        );
        let alg_set = der_tlv(
            0x31,
            &der_tlv(
                0x30,
                &[
                    der_tlv(
                        0x06,
                        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
                    ),
                    vec![0x05, 0x00],
                ]
                .concat(),
            ),
        );
        let sd = der_tlv(
            0x30,
            &[vec![0x02, 0x01, 0x01], alg_set, eci, der_tlv(0x31, &[])].concat(),
        );
        der_tlv(0x30, &[oid_sd, der_tlv(0xa0, &sd)].concat())
    }

    fn write_le32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn write_le64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn build_arm64_macho() -> Vec<u8> {
        let mut out = vec![0u8; 8_192];
        write_le32(&mut out, 0, 0xfeed_facf);
        write_le32(&mut out, 4, 0x0100_000c);
        write_le32(&mut out, 12, 2);
        write_le32(&mut out, 16, 2);
        write_le32(&mut out, 20, 224);

        write_le32(&mut out, 32, 0x19);
        write_le32(&mut out, 36, 152);
        out[40..46].copy_from_slice(b"__TEXT");
        write_le64(&mut out, 32 + 24, 0x1_0000_0000);
        write_le64(&mut out, 32 + 32, 4_096);
        write_le64(&mut out, 32 + 48, 4_096);
        write_le32(&mut out, 32 + 64, 1);
        out[104..110].copy_from_slice(b"__text");
        out[120..126].copy_from_slice(b"__TEXT");
        write_le64(&mut out, 104 + 40, 1_024);
        write_le32(&mut out, 104 + 48, 1_024);
        out[1_024..2_048].copy_from_slice(&[0xd6; 1_024]);

        write_le32(&mut out, 184, 0x19);
        write_le32(&mut out, 188, 72);
        out[192..202].copy_from_slice(b"__LINKEDIT");
        write_le64(&mut out, 184 + 24, 0x1_0000_4000);
        write_le64(&mut out, 184 + 32, 16_384);
        write_le64(&mut out, 184 + 40, 4_096);
        write_le64(&mut out, 184 + 48, 4_096);
        out
    }

    struct CliSignFixture {
        dir: TempDir,
        home: PathBuf,
        app_dir: PathBuf,
        profile_path: PathBuf,
        cert_path: PathBuf,
        key_path: PathBuf,
        cert_der: Vec<u8>,
    }

    fn setup_cli_sign_fixture() -> CliSignFixture {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let app_dir = dir.path().join("DemoApp.app");
        fs::create_dir_all(app_dir.join("Assets")).unwrap();
        fs::write(
            app_dir.join("Info.plist"),
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>dev.stackflip.cli</string><key>CFBundleExecutable</key><string>DemoApp</string></dict></plist>",
        )
        .unwrap();
        fs::write(app_dir.join("DemoApp"), build_arm64_macho()).unwrap();
        fs::write(app_dir.join("Assets/logo.bin"), b"logo bytes").unwrap();

        let cert_der = build_synthetic_cert_der();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        let profile_path = dir.path().join("dist.mobileprovision");
        fs::write(&cert_path, pem_wrap("CERTIFICATE", &cert_der)).unwrap();
        fs::write(&key_path, build_synthetic_pkcs8_pem()).unwrap();
        fs::write(
            &profile_path,
            build_cms_mobileprovision(&cert_der, "2035-01-01T00:00:00Z", false, false),
        )
        .unwrap();

        CliSignFixture {
            dir,
            home,
            app_dir,
            profile_path,
            cert_path,
            key_path,
            cert_der,
        }
    }

    #[test]
    fn cli_sign_help_and_dry_run_do_not_mutate_bundle() {
        let f = setup_cli_sign_fixture();
        let help_out = run_cli(&f.home, &["--help"]);
        assert!(help_out.status.success());
        assert!(String::from_utf8_lossy(&help_out.stdout).contains("sign --app"));

        let dry = run_cli(
            &f.home,
            &[
                "sign",
                "--app",
                f.app_dir.to_str().unwrap(),
                "--profile",
                f.profile_path.to_str().unwrap(),
                "--cert",
                f.cert_path.to_str().unwrap(),
                "--dry-run",
                "--json",
            ],
        );
        assert!(dry.status.success());
        let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
        assert_eq!(dry_json["mode"], "dry-run");
        assert_eq!(dry_json["verified"], false);
        assert!(!f.app_dir.join("_CodeSignature").exists());
    }

    #[test]
    fn cli_sign_full_ipa_and_verify_only_roundtrip() {
        let f = setup_cli_sign_fixture();
        let ipa_path = f.dir.path().join("DemoApp.ipa");
        let signed = run_cli(
            &f.home,
            &[
                "sign",
                "--app",
                f.app_dir.to_str().unwrap(),
                "--profile",
                f.profile_path.to_str().unwrap(),
                "--cert",
                f.cert_path.to_str().unwrap(),
                "--key",
                f.key_path.to_str().unwrap(),
                "--output-ipa",
                ipa_path.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            signed.status.success(),
            "{}",
            String::from_utf8_lossy(&signed.stderr)
        );
        let signed_stdout = String::from_utf8(signed.stdout).unwrap();
        assert!(!signed_stdout.contains("PRIVATE KEY"));
        let signed_json: serde_json::Value = serde_json::from_str(&signed_stdout).unwrap();
        assert_eq!(signed_json["mode"], "signed");
        assert_eq!(signed_json["verified"], true);

        let verify = run_cli(
            &f.home,
            &[
                "sign",
                "--app",
                f.app_dir.to_str().unwrap(),
                "--verify-only",
                "--json",
            ],
        );
        assert!(verify.status.success());
        let verify_json: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
        assert_eq!(verify_json["mode"], "verified");
        assert_eq!(verify_json["verified"], true);

        let ipa_bytes = fs::read(&ipa_path).unwrap();
        assert!(ipa_bytes.starts_with(b"PK\x03\x04"));
        assert!(
            ipa_bytes
                .windows(b"Payload/DemoApp.app/DemoApp".len())
                .any(|w| w == b"Payload/DemoApp.app/DemoApp")
        );
        assert!(
            ipa_bytes
                .windows(b"Payload/DemoApp.app/_CodeSignature/CodeResources".len())
                .any(|w| w == b"Payload/DemoApp.app/_CodeSignature/CodeResources")
        );
    }

    #[test]
    fn cli_sign_rejects_expired_and_dev_profiles_and_flag_conflicts() {
        let f = setup_cli_sign_fixture();
        let bad_flags = run_cli(
            &f.home,
            &[
                "sign",
                "--app",
                f.app_dir.to_str().unwrap(),
                "--verify-only",
                "--dry-run",
            ],
        );
        assert!(!bad_flags.status.success());
        assert_eq!(bad_flags.stdout.len(), 0);

        let expired_prof = f.dir.path().join("expired.mobileprovision");
        fs::write(
            &expired_prof,
            build_cms_mobileprovision(&f.cert_der, "2020-01-01T00:00:00Z", false, false),
        )
        .unwrap();
        let exp_out = run_cli(
            &f.home,
            &[
                "sign",
                "--app",
                f.app_dir.to_str().unwrap(),
                "--profile",
                expired_prof.to_str().unwrap(),
                "--cert",
                f.cert_path.to_str().unwrap(),
                "--key",
                f.key_path.to_str().unwrap(),
            ],
        );
        assert!(!exp_out.status.success());
        assert!(String::from_utf8_lossy(&exp_out.stderr).contains("expired"));

        let dev_prof = f.dir.path().join("dev.mobileprovision");
        fs::write(
            &dev_prof,
            build_cms_mobileprovision(&f.cert_der, "2035-01-01T00:00:00Z", true, true),
        )
        .unwrap();
        let dev_out = run_cli(
            &f.home,
            &[
                "sign",
                "--app",
                f.app_dir.to_str().unwrap(),
                "--profile",
                dev_prof.to_str().unwrap(),
                "--cert",
                f.cert_path.to_str().unwrap(),
                "--key",
                f.key_path.to_str().unwrap(),
            ],
        );
        assert!(!dev_out.status.success());
    }

    #[test]
    fn cli_sign_detects_bundle_tamper_on_verify() {
        let f = setup_cli_sign_fixture();
        let sign_ok = run_cli(
            &f.home,
            &[
                "sign",
                "--app",
                f.app_dir.to_str().unwrap(),
                "--profile",
                f.profile_path.to_str().unwrap(),
                "--cert",
                f.cert_path.to_str().unwrap(),
                "--key",
                f.key_path.to_str().unwrap(),
            ],
        );
        assert!(sign_ok.status.success());
        fs::write(f.app_dir.join("Assets/logo.bin"), b"tampered").unwrap();
        let tampered = run_cli(
            &f.home,
            &[
                "sign",
                "--app",
                f.app_dir.to_str().unwrap(),
                "--verify-only",
                "--json",
            ],
        );
        assert!(!tampered.status.success());
        assert_eq!(tampered.stdout.len(), 0);
    }
}
