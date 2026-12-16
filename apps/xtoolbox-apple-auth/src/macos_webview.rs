//! macOS Safari `WKWebView` ephemeral sign-in helper (`WebKit.framework` + `AppKit`).

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use crate::{
    WebViewAuthResult, parse_macos_helper_output, persist_captured_cookies_cancellable,
    spawn_stdin_eof_watcher,
};
use xtoolbox_core::apple_auth::{KeyringBackend as _, OsKeyring};

const MACOS_WEBVIEW_HELPER_BIN: &str = "xtoolbox-apple-auth-wkwebview";
const APPLE_AUTH_SWIFT_SOURCE: &str = include_str!("../macos/AppleAuthWebView.swift");
const WKWEBVIEW_OUTPUT_BYTES_MAX: u64 = 64 * 1024;
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(80);
const WKWEBVIEW_MAX_WAIT_POLLS: usize = 45_000;
const READER_FINISH_TIMEOUT: Duration = Duration::from_millis(500);

type CapturedWebViewBytes = (Vec<u8>, Vec<u8>);

fn resolve_wkwebview_helper_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let sibling = exe.parent()?.join(MACOS_WEBVIEW_HELPER_BIN);
    let meta = sibling.symlink_metadata().ok()?;
    (meta.is_file() && !meta.is_symlink()).then_some(sibling)
}

fn spawn_bounded_reader<R: std::io::Read + Send + 'static>(
    stream: Option<R>,
) -> Option<mpsc::Receiver<Vec<u8>>> {
    let reader = stream?;
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(1);
    std::thread::Builder::new()
        .spawn(move || {
            let mut buf = Vec::new();
            let mut limited = reader.take(WKWEBVIEW_OUTPUT_BYTES_MAX);
            drop(limited.read_to_end(&mut buf));
            drop(tx.send(buf));
            drop(std::io::copy(
                &mut limited.into_inner(),
                &mut std::io::sink(),
            ));
        })
        .ok()
        .map(|_| rx)
}

fn wait_wkwebview_child(
    mut child: Child,
    cancel: Option<&AtomicBool>,
) -> Result<Option<CapturedWebViewBytes>, String> {
    let out_rx = spawn_bounded_reader(child.stdout.take());
    let err_rx = spawn_bounded_reader(child.stderr.take());
    let mut exited = false;
    for _ in 0..WKWEBVIEW_MAX_WAIT_POLLS {
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            drop(child.kill());
            drop(child.wait());
            drop((out_rx, err_rx));
            return Ok(None);
        }
        match child
            .try_wait()
            .map_err(|err| format!("Failed waiting for macOS WKWebView sign-in: {err}"))?
        {
            Some(_status) => {
                exited = true;
                break;
            }
            None => std::thread::sleep(CANCEL_POLL_INTERVAL),
        }
    }
    if !exited {
        drop(child.kill());
        drop(child.wait());
        drop((out_rx, err_rx));
        return Err(String::from("Apple sign-in timed out before completing."));
    }
    let stdout = out_rx
        .and_then(|rx| rx.recv_timeout(READER_FINISH_TIMEOUT).ok())
        .unwrap_or_default();
    let stderr = err_rx
        .and_then(|rx| rx.recv_timeout(READER_FINISH_TIMEOUT).ok())
        .unwrap_or_default();
    Ok(Some((stdout, stderr)))
}

fn spawn_wkwebview_command(
    helper: Option<&Path>,
    cancel: Option<&AtomicBool>,
) -> Result<Option<CapturedWebViewBytes>, String> {
    if let Some(binary) = helper {
        let child = Command::new(binary)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| format!("Failed to start macOS WKWebView helper: {err}"))?;
        return wait_wkwebview_child(child, cancel);
    }

    let mut child = Command::new("/usr/bin/swift")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("Failed to start /usr/bin/swift for WKWebView sign-in: {err}"))?;

    if let Some(mut stdin) = child.stdin.take()
        && let Err(err) = stdin.write_all(APPLE_AUTH_SWIFT_SOURCE.as_bytes())
    {
        drop(stdin);
        drop(child.kill());
        drop(child.wait());
        return Err(format!("Failed to feed macOS WKWebView script: {err}"));
    }
    wait_wkwebview_child(child, cancel)
}

/// Opens Apple Developer Downloads inside a non-persistent macOS `WKWebView`
/// window (`WebKit.framework` + `AppKit`), stores captured cookies solely in
/// macOS Keychain via [`OsKeyring`], and returns a non-secret result.
#[must_use]
pub fn run_apple_webview_sign_in(account: &str, cancel_on_stdin_eof: bool) -> WebViewAuthResult {
    let availability = OsKeyring::from_process().availability();
    if !availability.available {
        return WebViewAuthResult::failure(availability.reason);
    }

    let helper = resolve_wkwebview_helper_binary();
    let cancel = if cancel_on_stdin_eof {
        match spawn_stdin_eof_watcher() {
            Ok(flag) => Some(flag),
            Err(error) => return WebViewAuthResult::failure(error),
        }
    } else {
        None
    };
    let (mut stdout, mut stderr) =
        match spawn_wkwebview_command(helper.as_deref(), cancel.as_deref()) {
            Ok(Some(captured)) => captured,
            Ok(None) => return WebViewAuthResult::cancelled(),
            Err(error) => return WebViewAuthResult::failure(error),
        };

    let parsed = parse_macos_helper_output(&stdout);
    stdout.fill(0);
    stderr.fill(0);

    let mut cookies = match parsed {
        Ok(Some(captured)) => captured,
        Ok(None) => return WebViewAuthResult::cancelled(),
        Err(error) => return WebViewAuthResult::failure(error),
    };

    let outcome = persist_captured_cookies_cancellable(account, &mut cookies, cancel.as_deref());
    drop(cookies);

    match outcome {
        Ok(Some(presence)) => WebViewAuthResult::success(account.to_owned(), presence),
        Ok(None) => WebViewAuthResult::cancelled(),
        Err(error) => WebViewAuthResult::failure(error),
    }
}
