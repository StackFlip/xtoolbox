//! Cupertino **Workspace / Upload & Sign** page: local `.ipa` preflight
//! (`upload.preflight`), host credential readiness indicators, cryptographic
//! `.app` vs archive-only `.ipa` signature inspection (`sign.verify`), and
//! secret-free `xtoolbox upload` / `xtoolbox sign` CLI drawers.

use std::path::{Path, PathBuf};

use gpui_kit::{
    AnyElement, ClipboardItem, Div, FontWeight, PathPromptOptions, SharedString, Window, div,
    prelude::*, px,
};

use crate::daemon::{
    AppSignVerifyReport, CredentialReadiness, DaemonConnectionState, IpaInspectSummary,
    SignVerifyPayload, UploadAuthReadiness, UploadPreflightPayload,
    sanitize_service_error_for_user, validate_artifact_path,
};
use crate::setup_flow::{AppleKeyringScope, AppleSignInStatus, should_show_resume_setup_banner};
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, command_drawer_well,
    cupertino_button, cupertino_inline_error, cupertino_pill, cupertino_segment_button,
    cupertino_segmented_bar, cupertino_settings_group, cupertino_settings_row, metadata_row,
    mono_code_chip, section_heading,
};
use crate::ui::shell_view::{AppShellWindow, should_apply_generation};

const DIGEST_PREFIX_CHARS: usize = 16;

/// Active asynchronous operation on the **Upload & Sign** page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadSignBusy {
    Preflight,
    Verify,
}

/// Whether local preflight permits an unsigned `.ipa` archive.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadSignatureMode {
    #[default]
    RequireSigned,
    AllowUnsigned,
}

/// Selected authentication mechanism for the `xtoolbox upload` command snippet.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadAuthCliMode {
    #[default]
    TeamApiKey,
    IndividualApiKey,
    AppleAccountIris,
}

/// Whether the generated `xtoolbox upload` command waits for App Store Connect processing.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadWaitMode {
    #[default]
    SubmitOnly,
    WaitForProcessing,
}

/// Artifact target type requested from the native OS file picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadSignPickerTarget {
    IpaArchive,
    AppBundle,
}

/// Destination state field populated by a native OS file picker request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PickerSlot {
    UploadIpa,
    VerifyApp,
    VerifyIpa,
}

/// CLI template mode shown in the Distribution Signing & Verification drawer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignCliMode {
    #[default]
    Sign,
    Verify,
}

struct CopyButtonSpec {
    id: &'static str,
    label: &'static str,
    toast_title: &'static str,
    toast_message: &'static str,
    value: String,
    disabled: bool,
}

/// UI state owned by the **Workspace / Upload & Sign** view (0 bools).
#[derive(Debug, Default)]
pub(crate) struct UploadSignUiState {
    pub(super) busy: Option<UploadSignBusy>,
    pub(super) preflight_generation: u64,
    pub(super) verify_generation: u64,
    pub(super) ipa_path: Option<PathBuf>,
    pub(super) signature_mode: UploadSignatureMode,
    pub(super) auth_cli_mode: UploadAuthCliMode,
    pub(super) wait_mode: UploadWaitMode,
    pub(super) sign_cli_mode: SignCliMode,
    pub(super) preflight_outcome: Option<Result<UploadPreflightPayload, String>>,
    pub(super) verify_path: Option<PathBuf>,
    pub(super) verify_outcome: Option<Result<SignVerifyPayload, String>>,
}

impl UploadSignUiState {
    /// Cancels pending UI updates and clears daemon-derived inspection results on reconnect/offline.
    pub(super) fn invalidate_for_daemon_reconnect(&mut self) {
        self.preflight_generation = self.preflight_generation.wrapping_add(1);
        self.verify_generation = self.verify_generation.wrapping_add(1);
        self.busy = None;
        self.preflight_outcome = None;
        self.verify_outcome = None;
    }
}

/// Builds platform-safe native file picker options (`gpui_platform_linux` treats
/// `directories: true` as folder-only, so `.ipa` must request `directories: false`).
#[must_use]
pub(crate) fn path_prompt_options_for_target(
    target: UploadSignPickerTarget,
    is_macos: bool,
) -> PathPromptOptions {
    match target {
        UploadSignPickerTarget::IpaArchive => PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("Choose")),
        },
        UploadSignPickerTarget::AppBundle => PathPromptOptions {
            files: is_macos,
            directories: true,
            multiple: false,
            prompt: Some(SharedString::from("Choose")),
        },
    }
}

impl AppShellWindow {
    fn spawn_artifact_picker(
        &mut self,
        slot: PickerSlot,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.upload_ui.busy.is_some() {
            return;
        }
        let target = match slot {
            PickerSlot::UploadIpa | PickerSlot::VerifyIpa => UploadSignPickerTarget::IpaArchive,
            PickerSlot::VerifyApp => UploadSignPickerTarget::AppBundle,
        };
        let receiver = cx.prompt_for_paths(path_prompt_options_for_target(
            target,
            self.setup_ui.host_probe.is_macos,
        ));
        cx.spawn_in(window, async move |this, cx| {
            let result = receiver.await;
            drop(this.update_in(cx, |shell, window, cx| match result {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.into_iter().next() {
                        shell.apply_picked_artifact(slot, &path, window, cx);
                    }
                }
                Ok(Err(err)) => Self::push_status_toast(
                    window,
                    cx,
                    false,
                    "File Picker",
                    format!("Could not open file picker: {err}"),
                ),
                Ok(Ok(None)) | Err(_) => {}
            }));
        })
        .detach();
    }

    fn apply_picked_artifact(
        &mut self,
        slot: PickerSlot,
        path: &Path,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.upload_ui.busy.is_some() {
            Self::push_status_toast(
                window,
                cx,
                false,
                "Check In Progress",
                String::from("Finish the current check before choosing another file."),
            );
            return;
        }
        let (expected_ext, title, err_msg) = match slot {
            PickerSlot::UploadIpa => ("ipa", "Upload Preflight", "Select an .ipa archive file."),
            PickerSlot::VerifyApp => (
                "app",
                "Signature Verification",
                "Select an .app bundle directory.",
            ),
            PickerSlot::VerifyIpa => (
                "ipa",
                "Signature Verification",
                "Select an .ipa archive file.",
            ),
        };
        if !has_extension(path, &[expected_ext]) {
            Self::push_status_toast(window, cx, false, title, String::from(err_msg));
            return;
        }
        if let Err(err) = validate_artifact_path(path, &[expected_ext]) {
            Self::push_status_toast(window, cx, false, title, err.to_string());
            return;
        }
        match slot {
            PickerSlot::UploadIpa => {
                self.upload_ui.ipa_path = Some(path.to_path_buf());
                self.upload_ui.preflight_outcome = None;
                self.upload_ui.preflight_generation =
                    self.upload_ui.preflight_generation.wrapping_add(1);
            }
            PickerSlot::VerifyApp | PickerSlot::VerifyIpa => {
                self.upload_ui.verify_path = Some(path.to_path_buf());
                self.upload_ui.verify_outcome = None;
                self.upload_ui.verify_generation = self.upload_ui.verify_generation.wrapping_add(1);
            }
        }
        cx.notify();
    }

    fn trigger_upload_preflight(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.upload_ui.busy.is_some() {
            return;
        }
        let Some(path) = self.upload_ui.ipa_path.clone() else {
            return;
        };
        let allow_unsigned = matches!(
            self.upload_ui.signature_mode,
            UploadSignatureMode::AllowUnsigned
        );
        let request_gen = self.upload_ui.preflight_generation.wrapping_add(1);
        self.upload_ui.preflight_generation = request_gen;
        self.upload_ui.preflight_outcome = None;
        self.upload_ui.busy = Some(UploadSignBusy::Preflight);
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    client
                        .upload_preflight(&path, allow_unsigned)
                        .map_err(|err| sanitize_service_error_for_user(&err.to_string()))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                if !should_apply_generation(shell.upload_ui.preflight_generation, request_gen) {
                    return;
                }
                shell.finish_upload_preflight(result, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_upload_preflight(
        &mut self,
        result: Result<UploadPreflightPayload, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.upload_ui.busy = None;
        match result {
            Ok(payload) => {
                let summary =
                    format_preflight_toast(&payload, &self.setup_ui.host_probe.apple_status);
                self.upload_ui.preflight_outcome = Some(Ok(payload));
                Self::push_status_toast(window, cx, true, "Upload Preflight", summary);
            }
            Err(err) => {
                self.upload_ui.preflight_outcome = Some(Err(err.clone()));
                Self::push_status_toast(window, cx, false, "Upload Preflight", err);
            }
        }
        cx.notify();
    }

    fn trigger_sign_verify(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.upload_ui.busy.is_some() {
            return;
        }
        let Some(path) = self.upload_ui.verify_path.clone() else {
            return;
        };
        let request_gen = self.upload_ui.verify_generation.wrapping_add(1);
        self.upload_ui.verify_generation = request_gen;
        self.upload_ui.verify_outcome = None;
        self.upload_ui.busy = Some(UploadSignBusy::Verify);
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    client
                        .sign_verify(&path)
                        .map_err(|err| sanitize_service_error_for_user(&err.to_string()))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                if !should_apply_generation(shell.upload_ui.verify_generation, request_gen) {
                    return;
                }
                shell.finish_sign_verify(result, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_sign_verify(
        &mut self,
        result: Result<SignVerifyPayload, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.upload_ui.busy = None;
        match result {
            Ok(payload) => {
                let (ok, msg) = match &payload {
                    SignVerifyPayload::AppBundle(rep) if rep.verified => {
                        (true, String::from("Distribution signature verified."))
                    }
                    SignVerifyPayload::AppBundle(_) => (
                        false,
                        String::from("Signature verification completed without verified status."),
                    ),
                    SignVerifyPayload::IpaArchiveInspection(_) => (
                        true,
                        String::from(
                            "IPA archive inspected (cryptographic verification requires .app).",
                        ),
                    ),
                };
                self.upload_ui.verify_outcome = Some(Ok(payload));
                Self::push_status_toast(window, cx, ok, "Signature Verification", msg);
            }
            Err(err) => {
                self.upload_ui.verify_outcome = Some(Err(err.clone()));
                Self::push_status_toast(window, cx, false, "Signature Verification", err);
            }
        }
        cx.notify();
    }

    /// Renders the **Workspace / Upload & Sign** page.
    pub(super) fn render_upload_sign_page(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let show_resume = should_show_resume_setup_banner(
            self.daemon_snapshot(),
            &self.setup_ui.host_probe,
            self.setup_ui.banner_dismissed,
        );
        let page = div().flex().flex_col().gap_5().when(show_resume, |this| {
            this.child(self.render_resume_setup_banner(tokens, cx))
        });

        match &self.daemon_state {
            DaemonConnectionState::Connecting => {
                page.child(render_upload_service_card(false, tokens, cx))
            }
            DaemonConnectionState::Offline(_) => {
                page.child(render_upload_service_card(true, tokens, cx))
            }
            DaemonConnectionState::Connected(_) => page
                .child(render_upload_sign_intro(tokens))
                .child(self.render_upload_preflight_section(tokens, cx))
                .child(self.render_upload_command_card(tokens, cx))
                .child(self.render_sign_verify_section(tokens, cx)),
        }
    }

    fn render_upload_preflight_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let busy = self.upload_ui.busy.is_some();
        let checking = self.upload_ui.busy == Some(UploadSignBusy::Preflight);
        let has_ipa = self.upload_ui.ipa_path.is_some();
        let ipa_label = self
            .upload_ui
            .ipa_path
            .as_deref()
            .map_or_else(|| String::from("No .ipa selected"), display_filename);
        let ipa_controls = render_ipa_picker_controls(has_ipa, busy, tokens, cx);
        let policy_bar =
            render_signature_policy_bar(self.upload_ui.signature_mode, busy, tokens, cx);
        let run_disabled = !has_ipa || busy;
        let run_btn = cupertino_button(
            "upload-run-preflight",
            CupertinoButtonLabel::Text(if checking {
                "Checking…"
            } else {
                "Run Preflight"
            }),
            CupertinoButtonVariant::Filled,
            CupertinoButtonSize::Large,
            run_disabled,
            tokens,
        )
        .when(!run_disabled, |btn| {
            btn.on_click(cx.listener(|this, _, window, cx| {
                this.trigger_upload_preflight(window, cx);
            }))
        });

        let mut card = cupertino_settings_group(tokens)
            .child(cupertino_settings_row(
                "IPA archive",
                &ipa_label,
                ipa_controls.into_any_element(),
                true,
                tokens,
            ))
            .child(cupertino_settings_row(
                "Signature policy",
                "Require embedded signature files or inspect an unsigned archive",
                policy_bar.into_any_element(),
                true,
                tokens,
            ))
            .child(cupertino_settings_row(
                "Local preflight",
                "Inspects Info.plist, checksums, and host upload readiness without uploading",
                run_btn.into_any_element(),
                self.upload_ui.preflight_outcome.is_some(),
                tokens,
            ));

        if let Some(outcome) = self.upload_ui.preflight_outcome.as_ref() {
            card = card.child(self.render_preflight_outcome(outcome, tokens, cx));
        }

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("App Store Connect Preflight", tokens))
            .child(card)
    }

    fn render_preflight_outcome(
        &self,
        outcome: &Result<UploadPreflightPayload, String>,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        match outcome {
            Err(err) => div().p_4().child(cupertino_inline_error(
                err.clone(),
                self.icons.icon(AppIcon::Error, true),
                tokens,
            )),
            Ok(payload) => div()
                .flex()
                .flex_col()
                .gap_3()
                .px_4()
                .py(px(12.))
                .bg(tokens.inset)
                .child(self.render_ipa_summary_rows(&payload.ipa, tokens, cx))
                .child(self.render_auth_readiness_block(&payload.auth, tokens)),
        }
    }

    fn render_ipa_summary_rows(
        &self,
        ipa: &IpaInspectSummary,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let sha_row = div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .py(px(4.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(tokens.label_secondary)
                            .child("SHA-256"),
                    )
                    .child(mono_code_chip(
                        short_digest_prefix(&ipa.checksums.sha256_hex),
                        self.typography.mono_family.clone(),
                        tokens,
                    )),
            )
            .child(copy_clipboard_button(
                CopyButtonSpec {
                    id: "upload-copy-ipa-sha",
                    label: "Copy Digest",
                    toast_title: "Upload Preflight",
                    toast_message: "Copied IPA SHA-256 digest to clipboard.",
                    value: ipa.checksums.sha256_hex.clone(),
                    disabled: false,
                },
                tokens,
                cx,
            ));

        div()
            .flex()
            .flex_col()
            .child(metadata_row(
                "Archive",
                format!(
                    "{} ({})",
                    ipa.file_name,
                    format_artifact_bytes(ipa.file_size)
                ),
                true,
                tokens,
            ))
            .child(metadata_row(
                "Bundle ID",
                ipa.bundle_id.clone(),
                true,
                tokens,
            ))
            .child(metadata_row(
                "Version",
                format!(
                    "{} ({}) · {}",
                    ipa.short_version, ipa.bundle_version, ipa.platform
                ),
                true,
                tokens,
            ))
            .child(render_ipa_artifact_pills(ipa, true, tokens))
            .child(sha_row)
    }

    fn render_auth_readiness_block(
        &self,
        auth: &UploadAuthReadiness,
        tokens: &CupertinoTokens,
    ) -> Div {
        let apple_status = &self.setup_ui.host_probe.apple_status;
        let note = format_auth_readiness_note(auth);

        div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .pt(px(6.))
            .border_t_1()
            .border_color(tokens.separator)
            .child(
                div()
                    .text_size(px(12.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(tokens.label)
                    .child("Upload credentials"),
            )
            .child(
                render_service_credential_pills(auth, tokens)
                    .child(render_keyring_readiness_pill(apple_status, tokens)),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .line_height(px(16.))
                    .text_color(tokens.label_secondary)
                    .child(note),
            )
    }

    fn render_upload_command_card(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let allow_unsigned = matches!(
            self.upload_ui.signature_mode,
            UploadSignatureMode::AllowUnsigned
        );
        let account = self.setup_ui.host_probe.apple_status.account();
        let command = build_upload_cli_snippet(
            self.upload_ui.ipa_path.as_deref(),
            self.upload_ui.auth_cli_mode,
            self.upload_ui.wait_mode,
            allow_unsigned,
            account,
        );
        let copy_btn = copy_clipboard_button(
            CopyButtonSpec {
                id: "upload-cmd-copy",
                label: "Copy Command",
                toast_title: "Upload Command",
                toast_message: "Copied upload CLI command to clipboard.",
                value: command.clone(),
                disabled: self.upload_ui.ipa_path.is_none(),
            },
            tokens,
            cx,
        );

        cupertino_settings_group(tokens)
            .child(cupertino_settings_row(
                "Upload authentication",
                "Choose authentication flags for the CLI command",
                render_auth_cli_mode_bar(self.upload_ui.auth_cli_mode, tokens, cx)
                    .into_any_element(),
                true,
                tokens,
            ))
            .child(cupertino_settings_row(
                "Wait for App Store processing",
                "Keep the command running until App Store Connect finishes processing the build",
                render_wait_mode_bar(self.upload_ui.wait_mode, tokens, cx).into_any_element(),
                true,
                tokens,
            ))
            .child(div().px_4().py(px(12.)).child(command_drawer_well(
                command,
                self.typography.mono_family.clone(),
                copy_btn,
                tokens,
            )))
    }

    fn sign_verify_cli_drawer_spec(&self) -> (String, CopyButtonSpec) {
        let selected_is_app = self
            .upload_ui
            .verify_path
            .as_deref()
            .is_some_and(|path| has_extension(path, &["app"]));
        match self.upload_ui.sign_cli_mode {
            SignCliMode::Sign => {
                let cmd = build_sign_cli_snippet(self.upload_ui.verify_path.as_deref());
                (
                    cmd.clone(),
                    CopyButtonSpec {
                        id: "sign-cmd-copy",
                        label: "Copy Template",
                        toast_title: "Signing Template",
                        toast_message: "Copied distribution signing template to clipboard.",
                        value: cmd,
                        disabled: false,
                    },
                )
            }
            SignCliMode::Verify => {
                let cmd = build_verify_cli_snippet(self.upload_ui.verify_path.as_deref());
                (
                    cmd.clone(),
                    CopyButtonSpec {
                        id: "verify-cmd-copy",
                        label: "Copy Command",
                        toast_title: "Verification Command",
                        toast_message: "Copied signature verification command to clipboard.",
                        value: cmd,
                        disabled: !selected_is_app,
                    },
                )
            }
        }
    }

    fn render_sign_verify_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let busy = self.upload_ui.busy.is_some();
        let has_target = self.upload_ui.verify_path.is_some();
        let target_label = self.upload_ui.verify_path.as_deref().map_or_else(
            || String::from("No .app or .ipa selected"),
            display_filename,
        );
        let (drawer_cmd, copy_spec) = self.sign_verify_cli_drawer_spec();
        let target_note = sign_cli_target_note(
            self.upload_ui.verify_path.as_deref(),
            self.upload_ui.sign_cli_mode,
        );
        let sign_copy_btn = copy_clipboard_button(copy_spec, tokens, cx);
        let actions = self.render_sign_verify_actions(busy, has_target, tokens, cx);

        let mut card = cupertino_settings_group(tokens).child(cupertino_settings_row(
            "App bundle or IPA",
            &target_label,
            actions.into_any_element(),
            true,
            tokens,
        ));

        if let Some(outcome) = self.upload_ui.verify_outcome.as_ref() {
            card = card.child(self.render_verify_outcome(outcome, tokens, cx));
        }

        card = card
            .child(cupertino_settings_row(
                "CLI command",
                "Inspect signature verification or copy a distribution signing template",
                render_sign_cli_mode_bar(self.upload_ui.sign_cli_mode, tokens, cx)
                    .into_any_element(),
                true,
                tokens,
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .px_4()
                    .py(px(12.))
                    .child(command_drawer_well(
                        drawer_cmd,
                        self.typography.mono_family.clone(),
                        sign_copy_btn,
                        tokens,
                    ))
                    .when_some(target_note, |this, note| {
                        this.child(
                            div()
                                .text_size(px(11.5))
                                .line_height(px(16.))
                                .text_color(tokens.warn)
                                .child(note),
                        )
                    }),
            );

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading(
                "Distribution Signing & Verification",
                tokens,
            ))
            .child(card)
    }

    fn render_sign_verify_actions(
        &self,
        busy: bool,
        has_target: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let verifying = self.upload_ui.busy == Some(UploadSignBusy::Verify);
        div()
            .flex()
            .flex_wrap()
            .flex_none()
            .items_center()
            .gap_2()
            .when(has_target, |this| {
                this.child(
                    cupertino_button(
                        "sign-clear-target",
                        CupertinoButtonLabel::Text("Clear"),
                        CupertinoButtonVariant::Borderless,
                        CupertinoButtonSize::Medium,
                        busy,
                        tokens,
                    )
                    .when(!busy, |btn| {
                        btn.on_click(cx.listener(|this, _, _, cx| {
                            this.upload_ui.verify_path = None;
                            this.upload_ui.verify_outcome = None;
                            this.upload_ui.verify_generation =
                                this.upload_ui.verify_generation.wrapping_add(1);
                            cx.notify();
                        }))
                    }),
                )
            })
            .child(render_picker_trigger_button(
                "sign-pick-app",
                "Choose .app…",
                PickerSlot::VerifyApp,
                busy,
                tokens,
                cx,
            ))
            .child(render_picker_trigger_button(
                "sign-pick-ipa",
                "Choose .ipa…",
                PickerSlot::VerifyIpa,
                busy,
                tokens,
                cx,
            ))
            .child(
                cupertino_button(
                    "sign-run-verify",
                    CupertinoButtonLabel::Text(if verifying { "Verifying…" } else { "Verify" }),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    busy || !has_target,
                    tokens,
                )
                .when(!busy && has_target, |btn| {
                    btn.on_click(cx.listener(|this, _, window, cx| {
                        this.trigger_sign_verify(window, cx);
                    }))
                }),
            )
    }

    fn render_verify_outcome(
        &self,
        outcome: &Result<SignVerifyPayload, String>,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        match outcome {
            Err(err) => div()
                .p_4()
                .border_b_1()
                .border_color(tokens.separator)
                .child(cupertino_inline_error(
                    err.clone(),
                    self.icons.icon(AppIcon::Error, true),
                    tokens,
                )),
            Ok(SignVerifyPayload::AppBundle(report)) => {
                render_verified_app_block(report, tokens, cx)
            }
            Ok(SignVerifyPayload::IpaArchiveInspection(ipa)) => {
                render_ipa_archive_inspection_block(ipa, tokens)
            }
        }
    }
}

fn render_picker_trigger_button(
    id: &'static str,
    label: &'static str,
    slot: PickerSlot,
    busy: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> impl IntoElement {
    cupertino_button(
        id,
        CupertinoButtonLabel::Text(label),
        CupertinoButtonVariant::Bordered,
        CupertinoButtonSize::Medium,
        busy,
        tokens,
    )
    .when(!busy, |btn| {
        btn.on_click(cx.listener(move |this, _, window, cx| {
            this.spawn_artifact_picker(slot, window, cx);
        }))
    })
}

fn render_verified_app_block(
    report: &AppSignVerifyReport,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let (pill_text, pill_color) = if report.verified {
        ("Signature Verified", tokens.ok)
    } else {
        ("Unverified", tokens.warn)
    };
    let file_word = if report.sealed_resource_count == 1 {
        "file"
    } else {
        "files"
    };

    div()
        .flex()
        .flex_col()
        .gap_2()
        .px_4()
        .py(px(12.))
        .bg(tokens.inset)
        .border_b_1()
        .border_color(tokens.separator)
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .child(cupertino_pill(pill_text, pill_color, tokens))
                .child(copy_clipboard_button(
                    CopyButtonSpec {
                        id: "sign-copy-cdhash",
                        label: "Copy CDHash",
                        toast_title: "Signature Verification",
                        toast_message: "Copied CodeDirectory SHA-256 to clipboard.",
                        value: report.code_directory_sha256.clone(),
                        disabled: false,
                    },
                    tokens,
                    cx,
                )),
        )
        .child(metadata_row(
            "Bundle ID",
            report.bundle_identifier.clone(),
            true,
            tokens,
        ))
        .child(metadata_row(
            "Team & Executable",
            format!("{} · {}", report.team_identifier, report.executable_name),
            true,
            tokens,
        ))
        .child(metadata_row(
            "Sealed Resources",
            format!(
                "{} {file_word} · Code signature ({})",
                report.sealed_resource_count,
                format_artifact_bytes(report.superblob_bytes)
            ),
            true,
            tokens,
        ))
        .child(metadata_row(
            "CDHash",
            short_digest_prefix(&report.code_directory_sha256),
            false,
            tokens,
        ))
}

fn copy_clipboard_button(
    spec: CopyButtonSpec,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> AnyElement {
    let value = spec.value;
    let toast_title = spec.toast_title;
    let toast_message = spec.toast_message;
    cupertino_button(
        spec.id,
        CupertinoButtonLabel::Text(spec.label),
        CupertinoButtonVariant::Bordered,
        CupertinoButtonSize::Medium,
        spec.disabled,
        tokens,
    )
    .when(!spec.disabled, |btn| {
        btn.on_click(cx.listener(move |_this, _, window, cx| {
            cx.write_to_clipboard(ClipboardItem::new_string(value.clone()));
            AppShellWindow::push_status_toast(window, cx, true, toast_title, toast_message.into());
        }))
    })
    .into_any_element()
}

fn render_upload_service_card(
    offline: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let (title, detail) = upload_service_card_copy(offline);
    cupertino_settings_group(tokens).child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(14.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .min_w_0()
                    .flex_1()
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(tokens.label)
                            .child(title),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(tokens.label_secondary)
                            .child(detail),
                    ),
            )
            .when(offline, |this| {
                this.child(
                    cupertino_button(
                        "upload-service-retry",
                        CupertinoButtonLabel::Text("Reconnect"),
                        CupertinoButtonVariant::Bordered,
                        CupertinoButtonSize::Medium,
                        false,
                        tokens,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.trigger_daemon_connect(true, cx);
                    })),
                )
            }),
    )
}

fn render_ipa_picker_controls(
    has_ipa: bool,
    busy: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap_2()
        .when(has_ipa, |this| {
            this.child(
                cupertino_button(
                    "upload-clear-ipa",
                    CupertinoButtonLabel::Text("Clear"),
                    CupertinoButtonVariant::Borderless,
                    CupertinoButtonSize::Medium,
                    busy,
                    tokens,
                )
                .when(!busy, |btn| {
                    btn.on_click(cx.listener(|this, _, _, cx| {
                        this.upload_ui.ipa_path = None;
                        this.upload_ui.preflight_outcome = None;
                        this.upload_ui.preflight_generation =
                            this.upload_ui.preflight_generation.wrapping_add(1);
                        cx.notify();
                    }))
                }),
            )
        })
        .child(render_picker_trigger_button(
            "upload-pick-ipa",
            "Choose .ipa…",
            PickerSlot::UploadIpa,
            busy,
            tokens,
            cx,
        ))
}

fn render_signature_policy_bar(
    current: UploadSignatureMode,
    busy: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut bar = cupertino_segmented_bar(tokens);
    for (id, label, mode) in [
        (
            "upload-sig-required",
            "Require Signed",
            UploadSignatureMode::RequireSigned,
        ),
        (
            "upload-sig-unsigned",
            "Allow Unsigned",
            UploadSignatureMode::AllowUnsigned,
        ),
    ] {
        let active = current == mode;
        bar = bar.child(cupertino_segment_button(id, label, active, tokens).when(
            !busy && !active,
            |btn| {
                btn.on_click(cx.listener(move |this, _, _, cx| {
                    this.upload_ui.signature_mode = mode;
                    this.upload_ui.preflight_outcome = None;
                    this.upload_ui.preflight_generation =
                        this.upload_ui.preflight_generation.wrapping_add(1);
                    cx.notify();
                }))
            },
        ));
    }
    bar
}

fn render_auth_cli_mode_bar(
    current: UploadAuthCliMode,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut bar = cupertino_segmented_bar(tokens);
    for (id, label, mode) in [
        (
            "upload-auth-team",
            "Team Key",
            UploadAuthCliMode::TeamApiKey,
        ),
        (
            "upload-auth-ind",
            "Individual Key",
            UploadAuthCliMode::IndividualApiKey,
        ),
        (
            "upload-auth-iris",
            "Apple Account",
            UploadAuthCliMode::AppleAccountIris,
        ),
    ] {
        let active = current == mode;
        bar = bar.child(
            cupertino_segment_button(id, label, active, tokens).when(!active, |btn| {
                btn.on_click(cx.listener(move |this, _, _, cx| {
                    this.upload_ui.auth_cli_mode = mode;
                    cx.notify();
                }))
            }),
        );
    }
    bar
}

fn render_wait_mode_bar(
    current: UploadWaitMode,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut bar = cupertino_segmented_bar(tokens);
    for (id, label, mode) in [
        ("upload-wait-no", "Submit", UploadWaitMode::SubmitOnly),
        ("upload-wait-yes", "Wait", UploadWaitMode::WaitForProcessing),
    ] {
        let active = current == mode;
        bar = bar.child(
            cupertino_segment_button(id, label, active, tokens).when(!active, |btn| {
                btn.on_click(cx.listener(move |this, _, _, cx| {
                    this.upload_ui.wait_mode = mode;
                    cx.notify();
                }))
            }),
        );
    }
    bar
}

fn render_sign_cli_mode_bar(
    current: SignCliMode,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut bar = cupertino_segmented_bar(tokens);
    for (id, label, mode) in [
        ("sign-cli-mode-sign", "Sign", SignCliMode::Sign),
        ("sign-cli-mode-verify", "Verify", SignCliMode::Verify),
    ] {
        let active = current == mode;
        bar = bar.child(
            cupertino_segment_button(id, label, active, tokens).when(!active, |btn| {
                btn.on_click(cx.listener(move |this, _, _, cx| {
                    this.upload_ui.sign_cli_mode = mode;
                    cx.notify();
                }))
            }),
        );
    }
    bar
}

fn render_ipa_artifact_pills(
    ipa: &IpaInspectSummary,
    show_divider: bool,
    tokens: &CupertinoTokens,
) -> Div {
    let sig_pill = if ipa.has_code_signature {
        cupertino_pill("Code Signature Present", tokens.ok, tokens)
    } else {
        cupertino_pill("No Code Signature", tokens.warn, tokens)
    };
    let prof_pill = if ipa.has_mobileprovision {
        cupertino_pill("Provisioning Profile Present", tokens.ok, tokens)
    } else {
        cupertino_pill("No Provisioning Profile", tokens.warn, tokens)
    };
    let entry_word = if ipa.entry_count == 1 {
        "ZIP entry"
    } else {
        "ZIP entries"
    };
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_2()
        .py(px(6.))
        .when(show_divider, |this| {
            this.border_b_1().border_color(tokens.separator)
        })
        .child(sig_pill)
        .child(prof_pill)
        .child(cupertino_pill(
            format!("{} {entry_word}", ipa.entry_count),
            tokens.label_secondary,
            tokens,
        ))
}

fn render_verified_app_placeholder_note() -> &'static str {
    "IPA inspection checks archive metadata only; select an extracted .app bundle for cryptographic Mach-O and CMS verification."
}

fn render_ipa_archive_inspection_block(ipa: &IpaInspectSummary, tokens: &CupertinoTokens) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_2()
        .px_4()
        .py(px(12.))
        .bg(tokens.inset)
        .border_b_1()
        .border_color(tokens.separator)
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(cupertino_pill(
                    "Archive Inspection Only",
                    tokens.warn,
                    tokens,
                ))
                .child(
                    div()
                        .text_size(px(12.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(tokens.label)
                        .child(ipa.bundle_id.clone()),
                ),
        )
        .child(
            div()
                .text_size(px(11.5))
                .line_height(px(16.))
                .text_color(tokens.label_secondary)
                .child(render_verified_app_placeholder_note()),
        )
        .child(render_ipa_artifact_pills(ipa, false, tokens))
}

fn render_service_credential_pills(auth: &UploadAuthReadiness, tokens: &CupertinoTokens) -> Div {
    let detected = detected_service_credential_labels(auth);
    let mut row = div().flex().flex_wrap().items_center().gap_2();
    if detected.is_empty() {
        row = row.child(cupertino_pill(
            CREDENTIALS_AT_UPLOAD_PILL,
            tokens.label_secondary,
            tokens,
        ));
    }
    for label in detected {
        row = row.child(cupertino_pill(
            format!("{label} · Detected"),
            tokens.ok,
            tokens,
        ));
    }
    row
}

/// Neutral pill shown when the background service environment holds no upload credentials.
const CREDENTIALS_AT_UPLOAD_PILL: &str = "Credentials read when you run the command";

/// Returns user-facing labels for credential kinds detected in the background service environment.
#[must_use]
pub(crate) fn detected_service_credential_labels(auth: &UploadAuthReadiness) -> Vec<&'static str> {
    let mut labels = Vec::with_capacity(3);
    for (label, readiness) in [
        ("Team API Key", auth.team_api_key),
        ("Individual API Key", auth.individual_api_key),
        ("Apple Account", auth.iris_session),
    ] {
        if readiness == CredentialReadiness::Ready {
            labels.push(label);
        }
    }
    labels
}

/// Returns the title and detail of the connecting/offline card without echoing raw socket errors.
#[must_use]
pub(crate) const fn upload_service_card_copy(offline: bool) -> (&'static str, &'static str) {
    if offline {
        (
            "Background Service Unavailable",
            "Could not reach the local background service. Click Reconnect to try again.",
        )
    } else {
        (
            "Connecting to Background Service…",
            "Waiting for the local service before running upload or signing checks.",
        )
    }
}

/// Explains upfront what the desktop does itself versus the Terminal commands it prepares.
const UPLOAD_SIGN_INTRO: &str = "Check an .ipa and inspect app signatures here. \
Uploading and signing run from Terminal: copy the ready-to-run commands below.";

fn render_upload_sign_intro(tokens: &CupertinoTokens) -> Div {
    div()
        .text_size(px(12.))
        .line_height(px(17.))
        .text_color(tokens.label_secondary)
        .child(UPLOAD_SIGN_INTRO)
}

/// Explains when the signing or verification command cannot target the selected `.ipa`.
#[must_use]
pub(crate) fn sign_cli_target_note(
    selected_path: Option<&Path>,
    mode: SignCliMode,
) -> Option<&'static str> {
    let path = selected_path?;
    if !has_extension(path, &["ipa"]) {
        return None;
    }
    Some(match mode {
        SignCliMode::Sign => {
            "Signing needs an extracted .app bundle. Replace ./App.app with your app bundle path, \
             or choose a .app above."
        }
        SignCliMode::Verify => {
            "Signature verification needs an extracted .app bundle. Choose a .app above to copy \
             this command."
        }
    })
}

fn render_keyring_readiness_pill(
    apple_status: &AppleSignInStatus,
    tokens: &CupertinoTokens,
) -> Div {
    let label = format_keyring_readiness_label(apple_status);
    let color = match apple_status {
        AppleSignInStatus::SignedIn {
            scope: AppleKeyringScope::DownloadAndIris,
            ..
        } => tokens.ok,
        AppleSignInStatus::SignedIn {
            scope: AppleKeyringScope::DownloadOnly,
            ..
        } => tokens.warn,
        AppleSignInStatus::SignedOut => tokens.label_secondary,
    };
    cupertino_pill(label, color, tokens)
}

/// Formats non-secret OS keyring upload readiness without assuming Apple Account upload scope.
#[must_use]
pub(crate) fn format_keyring_readiness_label(apple_status: &AppleSignInStatus) -> &'static str {
    match apple_status {
        AppleSignInStatus::SignedIn {
            scope: AppleKeyringScope::DownloadAndIris,
            ..
        } => "OS Keyring · Apple Account Ready",
        AppleSignInStatus::SignedIn {
            scope: AppleKeyringScope::DownloadOnly,
            ..
        } => "OS Keyring · Download Only",
        AppleSignInStatus::SignedOut => "OS Keyring · Not Signed In",
    }
}

/// Formats honest readiness notes distinguishing the background service from your shell.
#[must_use]
pub(crate) fn format_auth_readiness_note(auth: &UploadAuthReadiness) -> String {
    if auth.present_env_vars.is_empty() {
        String::from(
            "Your API keys and Apple Account session stay in your shell environment and OS keyring; the desktop app does not copy them into its background service. The upload command below reads them when you run it in Terminal.",
        )
    } else {
        format!(
            "Also found in the background service environment: {} (presence only; keys are checked when you upload). The upload command below reads your shell environment, CLI flags, and OS keyring.",
            auth.present_env_vars.join(", ")
        )
    }
}

/// Formats the IPA preflight completion toast without overclaiming credential readiness.
#[must_use]
pub(crate) fn format_preflight_toast(
    payload: &UploadPreflightPayload,
    apple_status: &AppleSignInStatus,
) -> String {
    let no_service_or_keyring_auth = payload.auth.team_api_key
        == CredentialReadiness::NotConfigured
        && payload.auth.individual_api_key == CredentialReadiness::NotConfigured
        && payload.auth.iris_session == CredentialReadiness::NotConfigured
        && !apple_status.has_iris_upload_auth();
    if no_service_or_keyring_auth {
        format!(
            "IPA preflight passed for {} ({}) · pass credentials via flags, shell env, or OS keyring when uploading.",
            payload.ipa.bundle_id, payload.ipa.short_version
        )
    } else {
        format!(
            "IPA preflight passed for {} ({}).",
            payload.ipa.bundle_id, payload.ipa.short_version
        )
    }
}

fn has_extension(path: &Path, allowed: &[&str]) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| allowed.iter().any(|item| ext.eq_ignore_ascii_case(item)))
}

fn display_filename(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| path.display().to_string())
}

/// Quotes a shell token safely when it contains spaces or shell metacharacters.
#[must_use]
pub(crate) fn shell_quote_arg(raw: &str) -> String {
    let safe_bare = !raw.is_empty()
        && raw.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'/' | b'.' | b'_' | b'-' | b':' | b'@' | b'+')
        });
    if safe_bare {
        return raw.to_owned();
    }
    let escaped = raw.replace('\'', "'\\''");
    format!("'{escaped}'")
}

/// Builds a secret-free, shell-safe `xtoolbox upload` command snippet matching `crates/xtoolbox/src/cmd_upload.rs`.
#[must_use]
pub(crate) fn build_upload_cli_snippet(
    ipa_path: Option<&Path>,
    auth_mode: UploadAuthCliMode,
    wait_mode: UploadWaitMode,
    allow_unsigned: bool,
    signed_in_account: Option<&str>,
) -> String {
    let target = ipa_path
        .and_then(|path| path.to_str())
        .map_or_else(|| String::from("./App.ipa"), shell_quote_arg);
    let mut parts = vec![String::from("xtoolbox upload"), target];
    match auth_mode {
        UploadAuthCliMode::TeamApiKey => parts.push(String::from(
            r#"--key-id "$ASC_KEY_ID" --issuer-id "$ASC_ISSUER_ID" --private-key "$ASC_PRIVATE_KEY_PATH""#,
        )),
        UploadAuthCliMode::IndividualApiKey => parts.push(String::from(
            r#"--individual --key-id "$ASC_KEY_ID" --private-key "$ASC_PRIVATE_KEY_PATH""#,
        )),
        UploadAuthCliMode::AppleAccountIris => {
            let acct = signed_in_account
                .map(str::trim)
                .filter(|val| !val.is_empty());
            if let Some(email) = acct {
                parts.push(format!("--mode iris --account {}", shell_quote_arg(email)));
            } else {
                parts.push(String::from("--mode iris"));
            }
        }
    }
    if allow_unsigned {
        parts.push(String::from("--allow-unsigned"));
    }
    if wait_mode == UploadWaitMode::WaitForProcessing {
        parts.push(String::from("--wait"));
    }
    parts.join(" ")
}

/// Builds a secret-free `xtoolbox sign` command template matching `crates/xtoolbox/src/cmd_stage4_4.rs`.
#[must_use]
pub(crate) fn build_sign_cli_snippet(selected_path: Option<&Path>) -> String {
    let app_target = selected_path
        .filter(|path| has_extension(path, &["app"]))
        .and_then(|path| path.to_str())
        .map_or_else(|| String::from("./App.app"), shell_quote_arg);
    format!(
        "xtoolbox sign --app {app_target} --profile ./dist.mobileprovision --cert ./cert.pem --key ./key.pem --output-ipa ./App.ipa"
    )
}

/// Builds a secret-free `xtoolbox sign --verify-only --json` command snippet matching `crates/xtoolbox/src/cmd_stage4_4.rs`.
#[must_use]
pub(crate) fn build_verify_cli_snippet(selected_path: Option<&Path>) -> String {
    let app_target = selected_path
        .filter(|path| has_extension(path, &["app"]))
        .and_then(|path| path.to_str())
        .map_or_else(|| String::from("./App.app"), shell_quote_arg);
    format!("xtoolbox sign --app {app_target} --verify-only --json")
}

/// Formats byte counts cleanly for `.ipa` archive display.
#[must_use]
pub(crate) fn format_artifact_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    for (unit, suffix) in [(GIB, "GiB"), (MIB, "MiB"), (KIB, "KiB")] {
        if bytes >= unit {
            let tenths = u128::from(bytes).saturating_mul(10) / u128::from(unit);
            return format!("{}.{} {suffix}", tenths / 10, tenths % 10);
        }
    }
    format!("{bytes} B")
}

/// Returns up to 16 UTF-8 characters of a hex digest followed by an ellipsis when truncated.
#[must_use]
pub(crate) fn short_digest_prefix(hex: &str) -> String {
    let trimmed = hex.trim();
    if trimmed.chars().count() <= DIGEST_PREFIX_CHARS {
        trimmed.to_owned()
    } else {
        let prefix: String = trimmed.chars().take(DIGEST_PREFIX_CHARS).collect();
        format!("{prefix}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quote_arg_handles_simple_spaces_quotes_and_metacharacters() {
        assert_eq!(shell_quote_arg("/tmp/MyApp.ipa"), "/tmp/MyApp.ipa");
        assert_eq!(shell_quote_arg("/tmp/My App.ipa"), "'/tmp/My App.ipa'");
        assert_eq!(shell_quote_arg("it's/app.ipa"), "'it'\\''s/app.ipa'");
    }

    #[test]
    fn build_upload_cli_snippet_covers_auth_modes_wait_and_unsigned_without_secrets() {
        let team = build_upload_cli_snippet(
            Some(Path::new("/builds/My App.ipa")),
            UploadAuthCliMode::TeamApiKey,
            UploadWaitMode::WaitForProcessing,
            true,
            None,
        );
        assert!(team.starts_with("xtoolbox upload '/builds/My App.ipa'"));
        assert!(team.contains(r#"--issuer-id "$ASC_ISSUER_ID""#));
        assert!(team.contains("--allow-unsigned --wait"));
        assert!(!team.contains(['<', '>']));

        let ind = build_upload_cli_snippet(
            None,
            UploadAuthCliMode::IndividualApiKey,
            UploadWaitMode::SubmitOnly,
            false,
            None,
        );
        assert!(ind.starts_with("xtoolbox upload ./App.ipa"));
        assert!(ind.contains("--individual"));
        assert!(!ind.contains("--issuer-id"));
        assert!(!ind.contains(['<', '>']));

        let iris_anon = build_upload_cli_snippet(
            None,
            UploadAuthCliMode::AppleAccountIris,
            UploadWaitMode::SubmitOnly,
            false,
            None,
        );
        assert!(iris_anon.ends_with("--mode iris"));
        assert!(!iris_anon.contains(['<', '>']));

        let iris = build_upload_cli_snippet(
            None,
            UploadAuthCliMode::AppleAccountIris,
            UploadWaitMode::SubmitOnly,
            false,
            Some("dev@example.com"),
        );
        assert!(iris.contains("--mode iris --account dev@example.com"));
        assert!(!iris.contains(['<', '>']));
    }

    #[test]
    fn build_sign_and_verify_cli_snippets_are_shell_safe() {
        let sign_selected = build_sign_cli_snippet(Some(Path::new("/tmp/My App.app")));
        assert!(sign_selected.starts_with("xtoolbox sign --app '/tmp/My App.app'"));
        assert!(!sign_selected.contains(['<', '>']));

        let sign_fallback = build_sign_cli_snippet(Some(Path::new("/tmp/Sample.ipa")));
        assert!(sign_fallback.starts_with("xtoolbox sign --app ./App.app"));
        assert!(!sign_fallback.contains(['<', '>']));

        let verify_selected = build_verify_cli_snippet(Some(Path::new("/tmp/My App.app")));
        assert_eq!(
            verify_selected,
            "xtoolbox sign --app '/tmp/My App.app' --verify-only --json"
        );
        let verify_fallback = build_verify_cli_snippet(None);
        assert_eq!(
            verify_fallback,
            "xtoolbox sign --app ./App.app --verify-only --json"
        );
    }

    #[test]
    fn path_prompt_options_respect_linux_and_macos_picker_semantics() {
        let linux_ipa = path_prompt_options_for_target(UploadSignPickerTarget::IpaArchive, false);
        assert!(linux_ipa.files);
        assert!(!linux_ipa.directories);
        assert_eq!(linux_ipa.prompt.as_deref(), Some("Choose"));

        let linux_app = path_prompt_options_for_target(UploadSignPickerTarget::AppBundle, false);
        assert!(!linux_app.files);
        assert!(linux_app.directories);
        assert_eq!(linux_app.prompt.as_deref(), Some("Choose"));

        let mac_ipa = path_prompt_options_for_target(UploadSignPickerTarget::IpaArchive, true);
        assert!(mac_ipa.files);
        assert!(!mac_ipa.directories);

        let mac_app = path_prompt_options_for_target(UploadSignPickerTarget::AppBundle, true);
        assert!(mac_app.files);
        assert!(mac_app.directories);
    }

    #[test]
    fn readiness_labels_notes_and_preflight_toast_reflect_service_env_and_keyring_scope() {
        assert_eq!(
            format_keyring_readiness_label(&AppleSignInStatus::SignedOut),
            "OS Keyring · Not Signed In"
        );
        let download_only = AppleSignInStatus::SignedIn {
            account: String::from("dev@example.com"),
            scope: AppleKeyringScope::DownloadOnly,
        };
        assert_eq!(
            format_keyring_readiness_label(&download_only),
            "OS Keyring · Download Only"
        );
        let iris_ready = AppleSignInStatus::SignedIn {
            account: String::from("dev@example.com"),
            scope: AppleKeyringScope::DownloadAndIris,
        };
        assert_eq!(
            format_keyring_readiness_label(&iris_ready),
            "OS Keyring · Apple Account Ready"
        );

        let empty_auth = UploadAuthReadiness {
            team_api_key: CredentialReadiness::NotConfigured,
            individual_api_key: CredentialReadiness::NotConfigured,
            iris_session: CredentialReadiness::NotConfigured,
            present_env_vars: Vec::new(),
        };
        let empty_note = format_auth_readiness_note(&empty_auth);
        assert!(!empty_note.to_ascii_lowercase().contains("daemon"));
        assert!(empty_note.contains("stay in your shell environment and OS keyring"));
        assert_eq!(
            detected_service_credential_labels(&empty_auth),
            Vec::<&str>::new()
        );

        let env_auth = UploadAuthReadiness {
            team_api_key: CredentialReadiness::Ready,
            individual_api_key: CredentialReadiness::Ready,
            iris_session: CredentialReadiness::NotConfigured,
            present_env_vars: vec!["ASC_KEY_ID", "ASC_ISSUER_ID", "ASC_PRIVATE_KEY_PATH"],
        };
        let env_note = format_auth_readiness_note(&env_auth);
        assert!(!env_note.to_ascii_lowercase().contains("daemon"));
        assert!(env_note.contains("background service environment"));
        assert_eq!(
            detected_service_credential_labels(&env_auth),
            vec!["Team API Key", "Individual API Key"]
        );

        let payload_no_auth = dummy_preflight_payload(empty_auth);
        let toast_none = format_preflight_toast(&payload_no_auth, &download_only);
        assert!(!toast_none.contains("Preflight ready"));
        assert!(toast_none.contains("pass credentials"));

        let toast_iris = format_preflight_toast(&payload_no_auth, &iris_ready);
        assert_eq!(
            toast_iris,
            "IPA preflight passed for dev.stackflip.Sample (1.0)."
        );
    }

    #[test]
    fn upload_copy_hides_socket_errors_codenames_and_explains_app_requirement() {
        let (title, detail) = upload_service_card_copy(true);
        assert_eq!(title, "Background Service Unavailable");
        for banned in ["rpc.sock", "STATE", "/"] {
            assert!(!detail.contains(banned));
        }
        assert!(upload_service_card_copy(false).0.starts_with("Connecting"));

        for copy in [
            format_keyring_readiness_label(&AppleSignInStatus::SignedIn {
                account: String::from("dev@example.com"),
                scope: AppleKeyringScope::DownloadAndIris,
            }),
            CREDENTIALS_AT_UPLOAD_PILL,
            UPLOAD_SIGN_INTRO,
        ] {
            assert!(!copy.contains("iris"), "'{copy}' leaked codename");
            assert!(!copy.contains("Service Env"));
        }
        let iris_auth = UploadAuthReadiness {
            team_api_key: CredentialReadiness::NotConfigured,
            individual_api_key: CredentialReadiness::NotConfigured,
            iris_session: CredentialReadiness::Ready,
            present_env_vars: Vec::new(),
        };
        assert_eq!(
            detected_service_credential_labels(&iris_auth),
            vec!["Apple Account"]
        );

        let ipa = Path::new("/tmp/Sample.ipa");
        let sign_note = sign_cli_target_note(Some(ipa), SignCliMode::Sign).unwrap();
        assert!(sign_note.contains(".app bundle"));
        assert!(sign_note.contains("./App.app"));
        let verify_note = sign_cli_target_note(Some(ipa), SignCliMode::Verify).unwrap();
        assert!(verify_note.contains(".app bundle"));
        assert_eq!(
            sign_cli_target_note(Some(Path::new("/tmp/My.app")), SignCliMode::Sign),
            None
        );
        assert_eq!(sign_cli_target_note(None, SignCliMode::Verify), None);
    }

    fn dummy_preflight_payload(auth: UploadAuthReadiness) -> UploadPreflightPayload {
        UploadPreflightPayload {
            ipa: IpaInspectSummary {
                file_name: String::from("Sample.ipa"),
                file_size: 1024,
                app_bundle_dir: String::from("Payload/Sample.app"),
                bundle_id: String::from("dev.stackflip.Sample"),
                short_version: String::from("1.0"),
                bundle_version: String::from("1"),
                platform: String::from("IOS"),
                has_code_signature: true,
                has_mobileprovision: true,
                entry_count: 8,
                checksums: crate::daemon::IpaChecksumsSummary {
                    md5_hex: String::from("0"),
                    sha256_hex: String::from("a"),
                    file_size: 1024,
                },
            },
            auth,
        }
    }

    #[test]
    fn format_artifact_bytes_and_short_digest_prefix_handle_edge_cases() {
        assert_eq!(format_artifact_bytes(512), "512 B");
        assert_eq!(format_artifact_bytes(2048), "2.0 KiB");
        assert_eq!(format_artifact_bytes(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(short_digest_prefix("abcd"), "abcd");
        assert_eq!(
            short_digest_prefix("0123456789abcdef0123456789"),
            "0123456789abcdef…"
        );
    }

    #[cfg(unix)]
    #[test]
    fn build_cli_snippets_fall_back_safely_for_non_utf8_paths() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;

        let non_utf8_ipa = PathBuf::from(OsString::from_vec(vec![
            b'/', b't', b'm', b'p', b'/', 0xff, b'.', b'i', b'p', b'a',
        ]));
        let non_utf8_app = PathBuf::from(OsString::from_vec(vec![
            b'/', b't', b'm', b'p', b'/', 0xff, b'.', b'a', b'p', b'p',
        ]));

        let upload = build_upload_cli_snippet(
            Some(&non_utf8_ipa),
            UploadAuthCliMode::TeamApiKey,
            UploadWaitMode::SubmitOnly,
            false,
            None,
        );
        let sign = build_sign_cli_snippet(Some(&non_utf8_app));
        let verify = build_verify_cli_snippet(Some(&non_utf8_app));

        for snippet in [upload, sign, verify] {
            assert!(!snippet.contains('\u{FFFD}'));
            assert!(snippet.contains("./App."));
        }
    }
}
