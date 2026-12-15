//! macOS Safari `WKWebView` ephemeral sign-in helper (`WebKit.framework` + `AppKit`).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{WebViewAuthResult, parse_macos_helper_output, persist_captured_cookies};
use xtoolbox_core::apple_auth::{KeyringBackend as _, OsKeyring};

const MACOS_WEBVIEW_HELPER_BIN: &str = "xtoolbox-apple-auth-wkwebview";
const APPLE_AUTH_SWIFT_SOURCE: &str = include_str!("../macos/AppleAuthWebView.swift");

fn resolve_wkwebview_helper_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let sibling = exe.parent()?.join(MACOS_WEBVIEW_HELPER_BIN);
    let meta = sibling.symlink_metadata().ok()?;
    (meta.is_file() && !meta.is_symlink()).then_some(sibling)
}

fn spawn_wkwebview_command(helper: Option<&Path>) -> Result<std::process::Output, String> {
    if let Some(binary) = helper {
        return Command::new(binary)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| format!("Failed to start macOS WKWebView helper: {err}"));
    }

    let mut child = Command::new("/usr/bin/swift")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("Failed to start /usr/bin/swift for WKWebView sign-in: {err}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(APPLE_AUTH_SWIFT_SOURCE.as_bytes())
            .map_err(|err| format!("Failed to feed macOS WKWebView script: {err}"))?;
    }
    child
        .wait_with_output()
        .map_err(|err| format!("Failed waiting for macOS WKWebView sign-in: {err}"))
}

/// Opens Apple Developer Downloads inside a non-persistent macOS `WKWebView`
/// window (`WebKit.framework` + `AppKit`), stores captured cookies solely in
/// macOS Keychain via [`OsKeyring`], and returns a non-secret result.
#[must_use]
pub fn run_apple_webview_sign_in(account: &str) -> WebViewAuthResult {
    let availability = OsKeyring::from_process().availability();
    if !availability.available {
        return WebViewAuthResult::failure(availability.reason);
    }

    let helper = resolve_wkwebview_helper_binary();
    let mut output = match spawn_wkwebview_command(helper.as_deref()) {
        Ok(out) => out,
        Err(error) => return WebViewAuthResult::failure(error),
    };

    let parsed = parse_macos_helper_output(&output.stdout);
    output.stdout.fill(0);
    output.stderr.fill(0);

    let mut cookies = match parsed {
        Ok(Some(captured)) => captured,
        Ok(None) => return WebViewAuthResult::cancelled(),
        Err(error) => return WebViewAuthResult::failure(error),
    };

    let mut redacted_presence = cookies.presence();
    let outcome = persist_captured_cookies(account, &mut cookies);
    drop(cookies);

    match outcome {
        Ok(presence) => {
            redacted_presence = presence;
            WebViewAuthResult::success(account.to_owned(), redacted_presence)
        }
        Err(error) => WebViewAuthResult::failure(error),
    }
}
