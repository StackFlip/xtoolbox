//! Native Cupertino modal dialogs layered over the Setup Assistant: the Apple
//! Account sign-in flow (credentials, then two-factor) and the guided
//! `Xcode.xip` import dialog.
//!
//! Secret hygiene: the password and verification-code inputs are cleared the
//! moment they are read, cancelled, or dismissed with `Escape`. Secrets are
//! moved straight into `SecretString` and never reach toasts, logs, or
//! view state.

use gpui_kit::component::input::Input;
use gpui_kit::{AnyElement, Div, FontWeight, Stateful, Window, div, prelude::*, px};
use xtoolbox_core::apple_auth::SecretString;

use crate::setup_flow::{
    APPLE_DOWNLOADS_URL, AppleSignInOutcome, AppleSignInStatus, AppleSignInStep, SetupOverlay,
    execute_apple_sign_in, execute_apple_sign_out, execute_apple_two_factor,
};
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, cupertino_button,
    cupertino_inline_error, cupertino_modal_backdrop, cupertino_modal_card,
};
use crate::ui::shell_view::AppShellWindow;

/// Number of digits in an Apple trusted-device verification code.
const TWO_FACTOR_CODE_LEN: usize = 6;

const TRUST_NOTE: &str = "Credentials authenticate directly with Apple. Session tokens are \
    stored only in your OS keyring and are never logged or saved to plaintext.";

/// Strips whitespace from a typed verification code and returns it only when it
/// is exactly [`TWO_FACTOR_CODE_LEN`] ASCII digits.
fn normalize_two_factor_code(raw: &str) -> Option<String> {
    let code: String = raw.chars().filter(|ch| !ch.is_whitespace()).collect();
    (code.len() == TWO_FACTOR_CODE_LEN && code.chars().all(|ch| ch.is_ascii_digit()))
        .then_some(code)
}

fn is_apple_signin_http_503(message: &str) -> bool {
    message.contains("HTTP 503") || (message.contains("503") && message.contains("IDMSA"))
}

fn format_apple_sign_in_error(raw: &str) -> String {
    if is_apple_signin_http_503(raw) {
        return String::from(
            "Apple rejected legacy direct sign-in (HTTP 503 — Apple now requires browser \
             sign-in / anti-bot verification). Use Import… → Open Apple Downloads to download \
             Xcode.xip in your browser.",
        );
    }
    raw.to_owned()
}

impl AppShellWindow {
    /// Opens the Apple Account sign-in dialog on the credentials step.
    pub(super) fn open_apple_sign_in(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.clear_apple_secret_inputs(window, cx);
        self.setup_ui.overlay =
            SetupOverlay::AppleSignIn(AppleSignInStep::Credentials { error: None });
        self.apple_email_input
            .update(cx, |input, cx| input.focus(window, cx));
        cx.notify();
    }

    /// Opens the guided `Xcode.xip` import dialog.
    pub(super) fn open_xcode_import_overlay(&mut self, cx: &mut Context<'_, Self>) {
        self.setup_ui.overlay = SetupOverlay::XcodeImport;
        cx.notify();
    }

    /// Returns `true` while any Setup modal is presented.
    pub(super) const fn is_setup_overlay_open(&self) -> bool {
        !matches!(self.setup_ui.overlay, SetupOverlay::None)
    }

    /// Closes the active modal, wiping the password and verification-code
    /// inputs and returning keyboard focus to the window root.
    pub(super) fn close_setup_overlay(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.clear_apple_secret_inputs(window, cx);
        self.setup_ui.overlay = SetupOverlay::None;
        self.focus_handle.focus(window, cx);
        cx.notify();
    }

    fn clear_apple_secret_inputs(&self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.apple_password_input
            .update(cx, |input, cx| input.set_value("", window, cx));
        self.apple_2fa_input
            .update(cx, |input, cx| input.set_value("", window, cx));
    }

    /// Submits whichever sign-in step is currently presented (bound to `Enter`).
    pub(super) fn submit_active_apple_step(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        match &self.setup_ui.overlay {
            SetupOverlay::AppleSignIn(AppleSignInStep::Credentials { .. }) => {
                self.submit_apple_credentials(window, cx);
            }
            SetupOverlay::AppleSignIn(AppleSignInStep::TwoFactor { .. }) => {
                self.submit_apple_two_factor(window, cx);
            }
            SetupOverlay::None | SetupOverlay::XcodeImport => {}
        }
    }

    fn submit_apple_credentials(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.setup_ui.auth_busy {
            return;
        }
        let email = self.apple_email_input.read(cx).value().to_string();
        let password = SecretString::new(self.apple_password_input.read(cx).value().to_string());
        self.clear_apple_secret_inputs(window, cx);
        self.setup_ui.auth_busy = true;
        self.setup_ui.overlay =
            SetupOverlay::AppleSignIn(AppleSignInStep::Credentials { error: None });
        let paths = self.launch.paths.clone();
        cx.spawn_in(window, async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move { execute_apple_sign_in(&paths, &email, password) })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_apple_credentials(outcome, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_apple_credentials(
        &mut self,
        outcome: Result<AppleSignInOutcome, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.setup_ui.auth_busy = false;
        let dialog_open = matches!(self.setup_ui.overlay, SetupOverlay::AppleSignIn(_));
        match outcome {
            Ok(AppleSignInOutcome::Authenticated { account }) => {
                self.complete_apple_sign_in(account, dialog_open, window, cx);
            }
            Ok(AppleSignInOutcome::TwoFactorRequired { account, state }) if dialog_open => {
                self.setup_ui.overlay = SetupOverlay::AppleSignIn(AppleSignInStep::TwoFactor {
                    account,
                    state,
                    error: None,
                });
                self.apple_2fa_input
                    .update(cx, |input, cx| input.focus(window, cx));
            }
            Err(error) if dialog_open => {
                let message = format_apple_sign_in_error(&error);
                self.setup_ui.overlay = SetupOverlay::AppleSignIn(AppleSignInStep::Credentials {
                    error: Some(message),
                });
            }
            // The dialog was cancelled mid-request: discard the challenge state
            // or error instead of reopening it.
            Ok(AppleSignInOutcome::TwoFactorRequired { .. }) | Err(_) => {}
        }
        cx.notify();
    }

    fn submit_apple_two_factor(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.setup_ui.auth_busy {
            return;
        }
        let SetupOverlay::AppleSignIn(AppleSignInStep::TwoFactor { account, state, .. }) =
            &self.setup_ui.overlay
        else {
            return;
        };
        let (account, state) = (account.clone(), state.clone());
        let typed = self.apple_2fa_input.read(cx).value().to_string();
        self.clear_apple_secret_inputs(window, cx);
        let Some(code) = normalize_two_factor_code(&typed).map(SecretString::new) else {
            self.setup_ui.overlay = SetupOverlay::AppleSignIn(AppleSignInStep::TwoFactor {
                account,
                state,
                error: Some(String::from("Enter the 6-digit verification code.")),
            });
            cx.notify();
            return;
        };
        self.setup_ui.auth_busy = true;
        self.setup_ui.overlay = SetupOverlay::AppleSignIn(AppleSignInStep::TwoFactor {
            account: account.clone(),
            state: state.clone(),
            error: None,
        });
        let paths = self.launch.paths.clone();
        cx.spawn_in(window, async move |this, cx| {
            let challenge = state.clone();
            let outcome = cx
                .background_executor()
                .spawn(async move { execute_apple_two_factor(&paths, &challenge, code) })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.finish_apple_two_factor(account, state, outcome, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_apple_two_factor(
        &mut self,
        account: String,
        state: Box<xtoolbox_core::apple_auth::IdmsaAuthState>,
        outcome: Result<String, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.setup_ui.auth_busy = false;
        let dialog_open = matches!(self.setup_ui.overlay, SetupOverlay::AppleSignIn(_));
        match outcome {
            Ok(signed_in) => self.complete_apple_sign_in(signed_in, dialog_open, window, cx),
            Err(error) if dialog_open => {
                self.setup_ui.overlay = SetupOverlay::AppleSignIn(AppleSignInStep::TwoFactor {
                    account,
                    state,
                    error: Some(error),
                });
                self.apple_2fa_input
                    .update(cx, |input, cx| input.focus(window, cx));
            }
            Err(_) => {}
        }
        cx.notify();
    }

    fn complete_apple_sign_in(
        &mut self,
        account: String,
        dialog_open: bool,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if dialog_open {
            self.close_setup_overlay(window, cx);
        }
        self.apple_email_input
            .update(cx, |input, cx| input.set_value("", window, cx));
        Self::push_status_toast(
            window,
            cx,
            true,
            "Apple Account",
            format!("Signed in as {account}. Click Download to fetch Xcode."),
        );
        self.setup_ui.host_probe.apple_status = AppleSignInStatus::SignedIn { account };
        self.trigger_host_probe(cx);
    }

    /// Clears the Apple Account keyring session on the background executor.
    pub(super) fn trigger_apple_sign_out(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let Some(account) = self
            .setup_ui
            .host_probe
            .apple_status
            .account()
            .map(str::to_owned)
        else {
            return;
        };
        let paths = self.launch.paths.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { execute_apple_sign_out(&paths, &account) })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                match result {
                    Ok(()) => {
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
                shell.trigger_host_probe(cx);
                cx.notify();
            }));
        })
        .detach();
    }

    /// Renders the active Setup modal above the window content, if any.
    pub(super) fn render_setup_overlay(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Option<Stateful<Div>> {
        let card = match &self.setup_ui.overlay {
            SetupOverlay::None => return None,
            SetupOverlay::AppleSignIn(AppleSignInStep::Credentials { error }) => {
                self.render_credentials_card(error.as_deref(), tokens, cx)
            }
            SetupOverlay::AppleSignIn(AppleSignInStep::TwoFactor { account, error, .. }) => {
                self.render_two_factor_card(account, error.as_deref(), tokens, cx)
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
                            .text_color(tokens.accent),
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

    fn render_credentials_card(
        &self,
        error: Option<&str>,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let busy = self.setup_ui.auth_busy;
        let submit_label = if busy { "Signing in…" } else { "Sign In" };
        let show_import_fallback = error.is_some_and(is_apple_signin_http_503);
        cupertino_modal_card(tokens)
            .child(self.render_modal_header(
                AppIcon::AppleKeyring,
                "Sign in to Download Xcode",
                tokens,
            ))
            .child(modal_body_text(TRUST_NOTE, tokens))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(Input::new(&self.apple_email_input).disabled(busy))
                    .child(
                        Input::new(&self.apple_password_input)
                            .mask_toggle()
                            .disabled(busy),
                    ),
            )
            .when_some(self.render_modal_error(error, tokens), ParentElement::child)
            .child(Self::render_auth_footer(
                "setup-signin-submit",
                submit_label,
                busy,
                show_import_fallback,
                tokens,
                cx,
            ))
    }

    fn render_two_factor_card(
        &self,
        account: &str,
        error: Option<&str>,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let busy = self.setup_ui.auth_busy;
        let submit_label = if busy { "Verifying…" } else { "Verify" };
        cupertino_modal_card(tokens)
            .child(self.render_modal_header(
                AppIcon::AppleKeyring,
                "Two-Factor Authentication",
                tokens,
            ))
            .child(
                div()
                    .min_w_0()
                    .text_center()
                    .text_size(px(12.))
                    .line_height(px(16.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(tokens.label)
                    .child(account.to_owned()),
            )
            .child(modal_body_text(
                "Enter the 6-digit verification code sent to your trusted Apple devices.",
                tokens,
            ))
            .child(Input::new(&self.apple_2fa_input).disabled(busy))
            .when_some(self.render_modal_error(error, tokens), ParentElement::child)
            .child(Self::render_auth_footer(
                "setup-2fa-submit",
                submit_label,
                busy,
                false,
                tokens,
                cx,
            ))
    }

    fn render_auth_footer(
        submit_id: &'static str,
        submit_label: &'static str,
        busy: bool,
        show_import_fallback: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let submit = cupertino_button(
            submit_id,
            CupertinoButtonLabel::Text(submit_label),
            CupertinoButtonVariant::Filled,
            CupertinoButtonSize::Large,
            busy,
            tokens,
        )
        .min_w(px(96.))
        .on_click(cx.listener(|shell, _, window, cx| {
            shell.submit_active_apple_step(window, cx);
        }));
        let switch_import = show_import_fallback.then(|| {
            cupertino_button(
                "setup-signin-switch-import",
                CupertinoButtonLabel::Text("Switch to Import…"),
                CupertinoButtonVariant::Borderless,
                CupertinoButtonSize::Large,
                false,
                tokens,
            )
            .text_color(tokens.accent)
            .on_click(cx.listener(|shell, _, window, cx| {
                shell.clear_apple_secret_inputs(window, cx);
                shell.open_xcode_import_overlay(cx);
            }))
        });
        div()
            .pt_1()
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .flex_none()
                    .when_some(switch_import, ParentElement::child),
            )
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
    use super::*;

    #[test]
    fn two_factor_code_accepts_exactly_six_digits_ignoring_whitespace() {
        assert_eq!(
            normalize_two_factor_code("123456").as_deref(),
            Some("123456")
        );
        assert_eq!(
            normalize_two_factor_code(" 123 456\n").as_deref(),
            Some("123456")
        );
    }

    #[test]
    fn two_factor_code_rejects_wrong_length_and_non_digits() {
        for bad in ["", "12345", "1234567", "12345a", "١٢٣٤٥٦", "12-456"] {
            assert_eq!(normalize_two_factor_code(bad), None, "input: {bad:?}");
        }
    }

    #[test]
    fn apple_http_503_error_gets_import_guidance_and_preserves_other_errors() {
        let raw_503 =
            "Apple authentication failed at signin: IDMSA sign-in returned unexpected HTTP 503";
        let formatted = format_apple_sign_in_error(raw_503);
        assert!(formatted.contains("HTTP 503"));
        assert!(formatted.contains("Import…"));
        assert!(formatted.contains("Open Apple Downloads"));
        assert!(is_apple_signin_http_503(raw_503));
        assert!(is_apple_signin_http_503(&formatted));

        let other = "Apple authentication failed: Invalid Apple Account or password.";
        assert_eq!(format_apple_sign_in_error(other), other);
        assert!(!is_apple_signin_http_503(other));
    }
}
