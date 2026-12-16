//! Linux `WebKitGTK` sign-in window (`webkit2gtk-4.0` + `gtk+-3.0`) backed by a
//! private `0700` `tmpfs` profile wiped immediately on exit.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gtk::prelude::*;
use webkit2gtk::traits::{
    CookieManagerExt, NavigationPolicyDecisionExt, PolicyDecisionExt, SettingsExt, URIRequestExt,
    WebContextExt, WebViewExt, WebsiteDataManagerExt,
};
use webkit2gtk::{
    CookieAcceptPolicy, CookieManager, CookiePersistentStorage, LoadEvent,
    NavigationPolicyDecision, PolicyDecision, PolicyDecisionType, WebContext, WebView,
    WebsiteDataManager,
};
use xtoolbox_core::apple_auth::{AppleSessionCookies, KeyringBackend as _, OsKeyring};

use crate::{
    APPLE_SIGN_IN_URL, COOKIE_PROBE_URLS, TempWebKitProfile, WebViewAuthResult,
    extract_apple_cookies, is_allowed_apple_webview_url, is_post_login_download_url,
    merge_apple_cookies, persist_captured_cookies_cancellable, spawn_stdin_eof_watcher,
};

const AUTH_WINDOW_WIDTH: i32 = 520;
const AUTH_WINDOW_HEIGHT: i32 = 680;
const COOKIE_POLL_INTERVAL: Duration = Duration::from_millis(750);
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);

enum CapturedLinuxAuth {
    Captured(AppleSessionCookies),
    Cancelled,
}

struct ProbeState {
    in_flight: bool,
    finished: bool,
    outcome: Option<CapturedLinuxAuth>,
}

impl ProbeState {
    const fn new() -> Self {
        Self {
            in_flight: false,
            finished: false,
            outcome: None,
        }
    }
}

/// Opens a floating `WebKitGTK` window pointed at Apple Developer Downloads
/// inside an isolated `0700` temporary profile, captures official session
/// cookies into [`OsKeyring`] once authenticated, wipes temporary storage, and
/// returns a non-secret [`WebViewAuthResult`].
#[must_use]
pub fn run_apple_webview_sign_in(account: &str, cancel_on_stdin_eof: bool) -> WebViewAuthResult {
    let availability = OsKeyring::from_process().availability();
    if !availability.available {
        return WebViewAuthResult::failure(availability.reason);
    }
    let cancel = if cancel_on_stdin_eof {
        match spawn_stdin_eof_watcher() {
            Ok(flag) => Some(flag),
            Err(err) => return WebViewAuthResult::failure(err),
        }
    } else {
        None
    };
    // Wayland compositors derive xdg_toplevel.app_id from GLib prgname at GTK
    // startup; set it before gtk::init() so floating rules (^float\.) apply.
    glib::set_prgname(Some("float.xtoolbox"));
    if let Err(err) = gtk::init() {
        return WebViewAuthResult::failure(format!("Failed to initialize GTK: {err}"));
    }

    let profile = match TempWebKitProfile::create_for_process() {
        Ok(profile) => profile,
        Err(err) => return WebViewAuthResult::failure(err),
    };
    let session_outcome = run_gtk_session(&profile, cancel.as_ref());
    // Wipe the transient 0700 profile before any blocking network validation or keyring writes.
    drop(profile);

    let mut cookies = match session_outcome {
        Ok(CapturedLinuxAuth::Captured(cookies)) => cookies,
        Ok(CapturedLinuxAuth::Cancelled) => return WebViewAuthResult::cancelled(),
        Err(err) => return WebViewAuthResult::failure(err),
    };
    let persist_res =
        persist_captured_cookies_cancellable(account, &mut cookies, cancel.as_deref());
    drop(cookies);
    match persist_res {
        Ok(Some(presence)) => WebViewAuthResult::success(account.to_owned(), presence),
        Ok(None) => WebViewAuthResult::cancelled(),
        Err(error) => WebViewAuthResult::failure(error),
    }
}

fn create_web_context(profile: &TempWebKitProfile) -> Result<WebContext, String> {
    let (Some(data_dir), Some(cache_dir), Some(cookies_file)) = (
        profile.data_dir().to_str(),
        profile.cache_dir().to_str(),
        profile.cookies_file().to_str(),
    ) else {
        return Err(String::from(
            "Temporary WebKit profile path is not valid UTF-8.",
        ));
    };

    let data_manager = WebsiteDataManager::builder()
        .base_data_directory(data_dir)
        .base_cache_directory(cache_dir)
        .build();
    // Apple's idmsa widget authenticates inside a cross-origin iframe on
    // developer.apple.com, so ITP and NoThirdParty would otherwise strip cookies.
    data_manager.set_itp_enabled(false);

    let context = WebContext::with_website_data_manager(&data_manager);
    if let Some(manager) = context.cookie_manager() {
        manager.set_persistent_storage(cookies_file, CookiePersistentStorage::Sqlite);
        manager.set_accept_policy(CookieAcceptPolicy::Always);
    }
    Ok(context)
}

fn run_gtk_session(
    profile: &TempWebKitProfile,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<CapturedLinuxAuth, String> {
    let context = create_web_context(profile)?;
    let window = build_auth_window();
    let web_view = WebView::with_context(&context);
    configure_webview_settings(&web_view);

    let state = Rc::new(RefCell::new(ProbeState::new()));
    attach_policy_guard(&web_view);
    wire_session_probes(&window, &web_view, context.cookie_manager(), &state);
    attach_close_handler(&window, &state);
    if let Some(flag) = cancel {
        attach_cancel_watcher(&window, &state, Arc::clone(flag));
    }

    web_view.load_uri(APPLE_SIGN_IN_URL);
    window.add(&web_view);
    window.show_all();
    gtk::main();

    Ok(state
        .borrow_mut()
        .outcome
        .take()
        .unwrap_or(CapturedLinuxAuth::Cancelled))
}

fn build_auth_window() -> gtk::Window {
    let window = gtk::Window::new(gtk::WindowType::Toplevel);
    window.set_title("Sign in with Apple \u{2014} xtoolbox");
    window.set_default_size(AUTH_WINDOW_WIDTH, AUTH_WINDOW_HEIGHT);
    window.set_position(gtk::WindowPosition::Center);
    window.set_wmclass("float.xtoolbox", "float.xtoolbox");
    window
}

fn configure_webview_settings(web_view: &WebView) {
    if let Some(settings) = WebViewExt::settings(web_view) {
        settings.set_enable_javascript(true);
        settings.set_enable_html5_local_storage(true);
        settings.set_enable_html5_database(true);
        settings.set_javascript_can_open_windows_automatically(true);
        settings.set_enable_developer_extras(false);
        settings.set_enable_write_console_messages_to_stdout(false);
    }
}

fn attach_policy_guard(web_view: &WebView) {
    web_view.connect_decide_policy(|view, decision, kind| {
        if !matches!(
            kind,
            PolicyDecisionType::NavigationAction | PolicyDecisionType::NewWindowAction
        ) {
            return false;
        }
        let Some(uri) = navigation_target_uri(decision) else {
            decision.ignore();
            return true;
        };
        if !is_allowed_apple_webview_url(&uri) {
            decision.ignore();
            return true;
        }
        if kind == PolicyDecisionType::NewWindowAction {
            decision.ignore();
            view.load_uri(&uri);
            return true;
        }
        false
    });
    web_view.connect_create(|view, action| {
        if let Some(uri) = action.request().and_then(|request| request.uri())
            && is_allowed_apple_webview_url(uri.as_str())
        {
            view.load_uri(uri.as_str());
        }
        None
    });
}

fn navigation_target_uri(decision: &PolicyDecision) -> Option<String> {
    let nav = decision.downcast_ref::<NavigationPolicyDecision>()?;
    let action = nav.navigation_action()?;
    let request = action.request()?;
    request.uri().map(|uri| uri.to_string())
}

fn attach_close_handler(window: &gtk::Window, state: &Rc<RefCell<ProbeState>>) {
    let state_ref = Rc::clone(state);
    window.connect_delete_event(move |_, _| {
        let mut guard = state_ref.borrow_mut();
        if !guard.finished {
            guard.finished = true;
            guard.outcome = Some(CapturedLinuxAuth::Cancelled);
        }
        drop(guard);
        gtk::main_quit();
        Inhibit(false)
    });
}

fn attach_cancel_watcher(
    window: &gtk::Window,
    state: &Rc<RefCell<ProbeState>>,
    cancel: Arc<AtomicBool>,
) {
    let win_ref = window.clone();
    let state_ref = Rc::clone(state);
    glib::timeout_add_local(CANCEL_POLL_INTERVAL, move || {
        let mut guard = state_ref.borrow_mut();
        if guard.finished {
            return Continue(false);
        }
        if cancel.load(Ordering::Acquire) {
            guard.finished = true;
            guard.outcome = Some(CapturedLinuxAuth::Cancelled);
            drop(guard);
            win_ref.close();
            gtk::main_quit();
            return Continue(false);
        }
        Continue(true)
    });
}

fn wire_session_probes(
    window: &gtk::Window,
    web_view: &WebView,
    cookie_manager: Option<CookieManager>,
    state: &Rc<RefCell<ProbeState>>,
) {
    let Some(manager) = cookie_manager else {
        return;
    };

    let trigger_load = make_probe_trigger(window, web_view, &manager, state);
    web_view.connect_load_changed(move |_, event| {
        if event == LoadEvent::Finished {
            trigger_load();
        }
    });

    let trigger_cookie = make_probe_trigger(window, web_view, &manager, state);
    manager.connect_changed(move |_| {
        trigger_cookie();
    });

    let trigger_poll = make_probe_trigger(window, web_view, &manager, state);
    let poll_state = Rc::clone(state);
    glib::timeout_add_local(COOKIE_POLL_INTERVAL, move || {
        if poll_state.borrow().finished {
            return Continue(false);
        }
        trigger_poll();
        Continue(!poll_state.borrow().finished)
    });
}

fn make_probe_trigger(
    window: &gtk::Window,
    web_view: &WebView,
    manager: &CookieManager,
    state: &Rc<RefCell<ProbeState>>,
) -> Rc<dyn Fn()> {
    let window = window.clone();
    let web_view = web_view.clone();
    let manager = manager.clone();
    let state = Rc::clone(state);
    Rc::new(move || {
        probe_and_finish_if_ready(&window, &web_view, &manager, &state);
    })
}

fn probe_and_finish_if_ready(
    window: &gtk::Window,
    web_view: &WebView,
    manager: &CookieManager,
    state: &Rc<RefCell<ProbeState>>,
) {
    {
        let mut guard = state.borrow_mut();
        if guard.finished || guard.in_flight {
            return;
        }
        let landed = web_view
            .uri()
            .is_some_and(|uri| is_post_login_download_url(uri.as_str()));
        if !landed {
            return;
        }
        guard.in_flight = true;
    }

    let window = window.clone();
    let manager = manager.clone();
    let state_ref = Rc::clone(state);
    glib::MainContext::default().spawn_local(async move {
        let cookies = collect_cookies_async(&manager).await;
        finish_probe_collection(&window, &state_ref, cookies);
    });
}

async fn collect_cookies_async(manager: &CookieManager) -> AppleSessionCookies {
    let mut acc = AppleSessionCookies::default();
    for url in COOKIE_PROBE_URLS {
        let Ok(list) = manager.cookies_future(url).await else {
            continue;
        };
        let owned_pairs: Vec<(String, String)> = list
            .into_iter()
            .filter_map(|mut cookie| {
                let name = cookie.name()?.to_string();
                let value = cookie.value()?.to_string();
                Some((name, value))
            })
            .collect();
        let refs = owned_pairs
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()));
        merge_apple_cookies(&mut acc, extract_apple_cookies(refs));
    }
    acc
}

fn finish_probe_collection(
    window: &gtk::Window,
    state: &Rc<RefCell<ProbeState>>,
    cookies: AppleSessionCookies,
) {
    let mut guard = state.borrow_mut();
    guard.in_flight = false;
    if guard.finished || !cookies.has_download_auth() {
        return;
    }
    guard.finished = true;
    guard.outcome = Some(CapturedLinuxAuth::Captured(cookies));
    drop(guard);
    window.close();
    gtk::main_quit();
}
