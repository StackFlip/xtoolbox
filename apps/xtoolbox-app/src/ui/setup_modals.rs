//! Native Cupertino modal dialogs layered over the Setup Assistant: the Apple
//! Developer `WebView` sign-in launcher and the guided `Xcode.xip` import dialog.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use gpui_kit::{AnyElement, Div, FontWeight, Stateful, Window, div, prelude::*, px};

use crate::daemon::{AppleWebViewAuthOutcome, run_apple_webview_sign_in};
use crate::setup_flow::{
    APPLE_DOWNLOADS_URL, AppleKeyringScope, AppleSignInIntent, AppleSignInStatus,
    DEFAULT_APPLE_ACCOUNT_LABEL, RootMode, SetupOverlay, SetupPane, execute_apple_sign_out,
    persist_webview_apple_account,
};
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, cupertino_button,
    cupertino_inline_error, cupertino_modal_backdrop, cupertino_modal_card,
};
use crate::ui::nav::NavSection;
use crate::ui::shell_view::AppShellWindow;

const TRUST_NOTE: &str = "Opens Apple's official Developer sign-in page in an isolated \
    browser window (passkeys and 2FA supported). Session cookies are saved in your OS \
    keyring, and temporary browser sign-in data is deleted when the window closes.";

impl AppShellWindow {
    /// Opens the Apple Account sign-in modal.
    pub(super) fn open_apple_sign_in(
        &mut self,
        intent: AppleSignInIntent,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.setup_ui.auth_busy {
            return;
        }
        self.setup_ui.pending_confirm_delete = None;
        self.setup_ui.overlay = SetupOverlay::AppleSignIn {
            intent,
            error: None,
        };
        self.focus_handle.focus(window, cx);
        cx.notify();
    }

    /// Opens the guided `Xcode.xip` import dialog.
    pub(super) fn open_xcode_import_overlay(&mut self, cx: &mut Context<'_, Self>) {
        if self.setup_ui.auth_busy {
            return;
        }
        self.setup_ui.pending_confirm_delete = None;
        self.setup_ui.overlay = SetupOverlay::XcodeImport;
        cx.notify();
    }

    /// Returns `true` while any Setup modal is presented.
    pub(super) const fn is_setup_overlay_open(&self) -> bool {
        !matches!(self.setup_ui.overlay, SetupOverlay::None)
    }

    /// Closes the active modal and returns keyboard focus to the window root.
    pub(super) fn close_setup_overlay(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.setup_ui.close_overlay();
        self.focus_handle.focus(window, cx);
        cx.notify();
    }

    /// Starts ephemeral `WebView` sign-in when the sign-in dialog is active.
    pub(super) fn submit_active_apple_step(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if !self.setup_ui.begin_apple_sign_in() {
            return;
        }
        let request_gen = self.setup_ui.auth_generation;
        let cancel = self
            .setup_ui
            .active_auth_cancel
            .clone()
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let paths = self.launch.paths.clone();
        let sandbox_home = self.launch.sandbox_root.clone();
        let current_exe = self.launch.current_exe.clone();
        cx.spawn_in(window, async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move {
                    run_apple_webview_sign_in(
                        &paths,
                        sandbox_home.as_deref(),
                        current_exe.as_deref(),
                        DEFAULT_APPLE_ACCOUNT_LABEL,
                        &cancel,
                    )
                    .map_err(|err| err.to_string())
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_apple_webview_sign_in(request_gen, outcome, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_apple_webview_sign_in(
        &mut self,
        request_gen: u64,
        outcome: Result<AppleWebViewAuthOutcome, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let Some(intent) = self.setup_ui.finish_apple_sign_in(request_gen) else {
            return;
        };
        let result = match outcome {
            Ok(AppleWebViewAuthOutcome::SignedIn { account }) => {
                persist_webview_apple_account(&self.launch.paths, &account)
            }
            Ok(AppleWebViewAuthOutcome::Cancelled) => {
                Err(String::from("Sign-in window was closed before completing."))
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(account) => {
                self.close_setup_overlay(window, cx);
                self.prefs.apple_account = Some(account.clone());
                self.setup_ui.host_probe.apple_status = AppleSignInStatus::SignedIn {
                    account,
                    scope: AppleKeyringScope::DownloadOnly,
                };
                self.trigger_host_probe(cx);
                if intent == AppleSignInIntent::SignInAndDownloadXcode {
                    self.setup_ui.refresh_download_space(&self.launch.paths);
                }
                let download = self.setup_ui.should_download_xcode(intent);
                let message = match intent {
                    AppleSignInIntent::SignInOnly => "Signed in to Apple Account.",
                    AppleSignInIntent::SignInAndDownloadXcode if download => {
                        "Signed in. Starting Xcode download…"
                    }
                    AppleSignInIntent::SignInAndDownloadXcode => {
                        "Signed in. Free up more disk space to download Xcode."
                    }
                };
                Self::push_status_toast(window, cx, true, "Apple Account", message.to_owned());
                if download {
                    self.trigger_xcode_download(window, cx);
                }
            }
            Err(error) => {
                self.setup_ui.overlay = SetupOverlay::AppleSignIn {
                    intent,
                    error: Some(error),
                };
            }
        }
        cx.notify();
    }

    /// Clears the Apple Account keyring session on the background executor.
    pub(super) fn trigger_apple_sign_out(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.setup_ui.auth_busy || self.is_apple_action_locked() {
            return;
        }
        let Some(account) = self
            .setup_ui
            .host_probe
            .apple_status
            .account()
            .map(str::to_owned)
        else {
            return;
        };
        self.setup_ui.auth_busy = true;
        cx.notify();
        let paths = self.launch.paths.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { execute_apple_sign_out(&paths, &account) })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.setup_ui.auth_busy = false;
                match result {
                    Ok(()) => {
                        shell.prefs.apple_account = None;
                        shell.trigger_host_probe(cx);
                        shell.setup_ui.host_probe.apple_status = AppleSignInStatus::SignedOut;
                        Self::push_status_toast(
                            window,
                            cx,
                            true,
                            "Apple Account",
                            String::from("Signed out of Apple Account."),
                        );
                    }
                    Err(error) => {
                        Self::push_status_toast(window, cx, false, "Apple Account", error);
                    }
                }
                cx.notify();
            }));
        })
        .detach();
    }

    /// Renders the active Setup modal above the window content, if any.
    pub(super) fn render_setup_overlay(
        &mut self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Option<Stateful<Div>> {
        // This layer is rendered on every section, including after sidebar navigation.
        let apple_visible = match self.root_mode {
            RootMode::Setup { pane, .. } => pane == SetupPane::Apple,
            RootMode::Workspace => self.active_section == NavSection::AppleStore,
        };
        if !apple_visible
            || matches!(
                self.daemon_state,
                crate::daemon::DaemonConnectionState::Connecting
            )
        {
            self.setup_ui.pending_confirm_delete = None;
        }
        let card = match &self.setup_ui.overlay {
            SetupOverlay::None => return None,
            SetupOverlay::AppleSignIn { intent, error } => {
                self.render_apple_sign_in_card(*intent, error.as_deref(), tokens, cx)
            }
            SetupOverlay::XcodeImport => self.render_xcode_import_card(tokens, cx),
        };
        Some(cupertino_modal_backdrop("setup-modal-backdrop", card))
    }

    fn render_modal_header(
        &self,
        icon: AppIcon,
        title: &'static str,
        tokens: &CupertinoTokens,
    ) -> Div {
        let mut fill = tokens.accent;
        fill.a = 0.14;
        let mut border = tokens.accent;
        border.a = 0.28;
        div()
            .flex()
            .flex_col()
            .items_center()
            .gap(px(10.))
            .child(
                div()
                    .flex_none()
                    .size(px(44.))
                    .rounded(px(11.))
                    .bg(fill)
                    .border_1()
                    .border_color(border)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        self.icons
                            .icon(icon, true)
                            .size(px(20.))
                            .text_color(tokens.accent_text),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .text_center()
                    .text_size(px(16.))
                    .line_height(px(21.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(tokens.label)
                    .child(title),
            )
    }

    fn render_modal_error(&self, error: Option<&str>, tokens: &CupertinoTokens) -> Option<Div> {
        error.map(|message| {
            cupertino_inline_error(
                message.to_owned(),
                self.icons.icon(AppIcon::Error, true),
                tokens,
            )
        })
    }

    fn render_apple_sign_in_card(
        &self,
        intent: AppleSignInIntent,
        error: Option<&str>,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let busy = self.setup_ui.auth_busy;
        let submit_label = if busy {
            "Waiting for Sign-In…"
        } else {
            "Continue to Apple Sign-In…"
        };
        let heading = match intent {
            AppleSignInIntent::SignInOnly => "Sign in to Apple Account",
            AppleSignInIntent::SignInAndDownloadXcode => "Sign in to Download Xcode",
        };
        cupertino_modal_card(tokens)
            .child(self.render_modal_header(AppIcon::AppleKeyring, heading, tokens))
            .child(modal_body_text(TRUST_NOTE, tokens))
            .when_some(self.render_modal_error(error, tokens), ParentElement::child)
            .child(Self::render_auth_footer(
                intent,
                submit_label,
                busy,
                tokens,
                cx,
            ))
    }

    fn render_auth_footer(
        intent: AppleSignInIntent,
        submit_label: &'static str,
        busy: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let submit = cupertino_button(
            "setup-signin-submit",
            CupertinoButtonLabel::Text(submit_label),
            CupertinoButtonVariant::Filled,
            CupertinoButtonSize::Large,
            busy,
            tokens,
        )
        .on_click(cx.listener(|shell, _, window, cx| {
            shell.submit_active_apple_step(window, cx);
        }));
        let switch_import = cupertino_button(
            "setup-signin-switch-import",
            CupertinoButtonLabel::Text("Switch to Import…"),
            CupertinoButtonVariant::Borderless,
            CupertinoButtonSize::Large,
            busy,
            tokens,
        )
        .text_color(tokens.accent_text)
        .when(!busy, |btn| {
            btn.on_click(cx.listener(|shell, _, _, cx| {
                shell.open_xcode_import_overlay(cx);
            }))
        });
        div()
            .pt_1()
            .flex()
            .items_center()
            .flex_col()
            .gap_2()
            .when(intent == AppleSignInIntent::SignInAndDownloadXcode, |row| {
                row.child(switch_import)
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(Self::render_modal_cancel("setup-auth-cancel", tokens, cx))
                    .child(submit),
            )
    }

    fn render_modal_cancel(
        id: &'static str,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Stateful<Div> {
        cupertino_button(
            id,
            CupertinoButtonLabel::Text("Cancel"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Large,
            false,
            tokens,
        )
        .on_click(cx.listener(|shell, _, window, cx| {
            shell.close_setup_overlay(window, cx);
        }))
    }

    fn render_xcode_import_card(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let open_downloads = cupertino_button(
            "setup-import-open-downloads",
            CupertinoButtonLabel::Text("Open Apple Downloads"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Large,
            false,
            tokens,
        )
        .on_click(cx.listener(|_, _, _, cx| cx.open_url(APPLE_DOWNLOADS_URL)));
        let choose_file = cupertino_button(
            "setup-import-choose-file",
            CupertinoButtonLabel::Text("Choose .xip File…"),
            CupertinoButtonVariant::Filled,
            CupertinoButtonSize::Large,
            false,
            tokens,
        )
        .on_click(cx.listener(|shell, _, window, cx| {
            shell.close_setup_overlay(window, cx);
            shell.trigger_xcode_import_picker(window, cx);
        }));

        cupertino_modal_card(tokens)
            .child(self.render_modal_header(AppIcon::ImportFile, "Import Xcode", tokens))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(10.))
                    .child(import_step(
                        "1",
                        "Download an Xcode_<version>.xip archive from Apple Developer Downloads \
                         (sign in with your Apple Account in the browser).",
                        tokens,
                    ))
                    .child(import_step(
                        "2",
                        "Select that .xip file to import it untouched into xtoolbox's \
                         content-addressed Apple Artifact Store.",
                        tokens,
                    )),
            )
            .child(
                // Three actions read best stacked, like a macOS alert.
                div()
                    .pt_1()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(choose_file.w_full())
                    .child(open_downloads.w_full())
                    .child(Self::render_modal_cancel("setup-import-cancel", tokens, cx).w_full()),
            )
    }
}

fn modal_body_text(text: &'static str, tokens: &CupertinoTokens) -> Div {
    div()
        .min_w_0()
        .text_center()
        .text_size(px(12.))
        .line_height(px(17.))
        .text_color(tokens.label_secondary)
        .child(text)
}

fn import_step(number: &'static str, text: &'static str, tokens: &CupertinoTokens) -> Div {
    let badge: AnyElement = div()
        .flex_none()
        .size(px(20.))
        .rounded_full()
        .bg(tokens.fill_tertiary)
        .flex()
        .items_center()
        .justify_center()
        .text_size(px(11.))
        .line_height(px(11.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(tokens.label_secondary)
        .child(number)
        .into_any_element();
    div().flex().items_start().gap(px(10.)).child(badge).child(
        div()
            .min_w_0()
            .flex_1()
            .pt(px(1.))
            .text_size(px(12.))
            .line_height(px(17.))
            .text_color(tokens.label)
            .child(text),
    )
}

#[cfg(test)]
mod tests {
    use crate::setup_flow::resolve_apple_account_label;

    #[test]
    fn apple_account_label_defaults_when_blank_and_validates_non_empty_inputs() {
        assert_eq!(
            resolve_apple_account_label("   "),
            Ok(String::from(crate::setup_flow::DEFAULT_APPLE_ACCOUNT_LABEL))
        );
        assert_eq!(
            resolve_apple_account_label(" dev@example.com "),
            Ok(String::from("dev@example.com"))
        );
        assert!(resolve_apple_account_label("bad account").is_err());
        assert!(resolve_apple_account_label("bad\"quote").is_err());
    }
}
