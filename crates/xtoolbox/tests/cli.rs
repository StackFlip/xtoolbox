#![forbid(unsafe_code)]

use std::fs;
use std::process::Command;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_xtoolbox")
}

#[test]
fn version_prints_product_and_exits_zero() {
    let output = Command::new(bin_path()).arg("--version").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.starts_with("xtoolbox "));
    assert!(output.stderr.is_empty());
}

#[test]
fn help_prints_usage_and_exits_zero() {
    let output = Command::new(bin_path()).arg("--help").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("simctl"));
    assert!(stdout.contains("xtoolbox.dev"));
    assert!(output.stderr.is_empty());
}

#[test]
fn unknown_subcommand_fails_cleanly_on_stderr() {
    let output = Command::new(bin_path()).arg("setup").output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("Stage 0"));
}

#[cfg(not(target_os = "macos"))]
#[test]
fn simctl_subcommand_and_symlink_keep_stdout_clean_on_linux() {
    let subcmd = Command::new(bin_path())
        .args(["simctl", "list", "devices", "--json"])
        .output()
        .unwrap();
    assert!(!subcmd.status.success());
    assert!(subcmd.stdout.is_empty());
    let subcmd_err = String::from_utf8(subcmd.stderr).unwrap();
    assert!(subcmd_err.contains("Stage 3"));
    assert!(subcmd_err.contains("ADR-001"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let temp_dir = std::env::temp_dir().join(format!(
            "xtoolbox-stage0-simctl-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        let shim_path = temp_dir.join("simctl");
        symlink(bin_path(), &shim_path).unwrap();

        let shim_out = Command::new(&shim_path)
            .args(["list", "devices", "--json"])
            .output()
            .unwrap();
        let _ = fs::remove_dir_all(&temp_dir);

        assert!(!shim_out.status.success());
        assert!(shim_out.stdout.is_empty());
        let shim_err = String::from_utf8(shim_out.stderr).unwrap();
        assert!(shim_err.contains("Stage 3"));
    }
}
