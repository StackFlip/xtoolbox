//! Cupertino **Workspace / Apple Store** page: Apple Account session status,
//! disk headroom gauge, resumable direct Xcode & iOS Simulator downloads, and
//! content-addressed `DATA/apple` artifact inventory with safe reference-checked
//! removal.

use gpui_kit::{Div, FontWeight, Window, div, prelude::*, px};
use xtoolbox_core::apple_store::{AppleArtifactKind, AppleArtifactRecord};
use xtoolbox_core::xsim::is_unneeded_runtime_dmg;

use crate::daemon::{DaemonConnectionState, format_service_error_for_user};
use crate::setup_flow::{
    AppleSignInIntent, PendingAppleDelete, format_gigabytes, format_signed_in_label,
};
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, cupertino_button,
    cupertino_pill, cupertino_settings_group, cupertino_tinted_button, cupertino_warning_callout,
    section_heading, tabular_font,
};
use crate::ui::shell_view::{AppShellWindow, ComponentLogOrigin, should_show_component_log};

const SHA_PREFIX_CHARS: usize = 12;

impl AppShellWindow {
    /// Renders the interactive **Workspace / Apple Store** page.
    pub(super) fn render_apple_store_page(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_5()
            .when_some(self.render_task_banner(tokens), ParentElement::child)
            .when(
                should_show_component_log(
                    self.component_log_origin,
                    ComponentLogOrigin::XcodeSdk,
                    !self.component_install_log.is_empty(),
                ),
                |this| this.child(self.render_component_log_card(tokens, cx)),
            )
            .child(self.render_apple_account_section(tokens, cx))
            .when_some(
                self.render_apple_storage_card(tokens, cx),
                ParentElement::child,
            )
            .child(self.render_apple_downloads_section(tokens, cx))
            .child(self.render_stored_artifacts_section(tokens, cx))
    }

    fn render_apple_account_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let keyring_ready = self.setup_ui.host_probe.keyring_ready;
        let account = self
            .setup_ui
            .host_probe
            .apple_status
            .account()
            .map(str::to_owned);
        let busy = self.setup_ui.auth_busy || self.is_apple_action_locked();

        let mut card = cupertino_settings_group(tokens).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .px_4()
                .py(px(12.))
                .child(self.render_apple_account_summary(account.as_deref(), keyring_ready, tokens))
                .child(Self::render_apple_account_action(
                    account.is_some(),
                    keyring_ready,
                    busy,
                    tokens,
                    cx,
                )),
        );
        if account.is_none() && !keyring_ready {
            let import_action = cupertino_button(
                "apple-store-keyring-import",
                CupertinoButtonLabel::Text("Import…"),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                busy,
                tokens,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                if !busy {
                    this.open_xcode_import_overlay(cx);
                }
            }))
            .into_any_element();
            let message = if self.setup_ui.host_probe.is_macos {
                "Unlock macOS Keychain to save Apple sign-in sessions, or import a local .xip archive."
            } else {
                "Install secret-tool and enable Secret Service to save Apple sign-in sessions, or import a local .xip archive."
            };
            card = card.child(div().px_4().pb(px(12.)).child(cupertino_warning_callout(
                message,
                import_action,
                tokens,
            )));
        }

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Apple Account", tokens))
            .child(card)
    }

    fn render_apple_account_summary(
        &self,
        account: Option<&str>,
        keyring_ready: bool,
        tokens: &CupertinoTokens,
    ) -> Div {
        let (icon, icon_color, title, detail) = match account {
            Some(name) => (
                AppIcon::ReadyOk,
                tokens.ok,
                format_signed_in_label(name),
                "Session cookies remain isolated inside your OS keyring for direct Xcode downloads.",
            ),
            None => (
                AppIcon::AppleKeyring,
                if keyring_ready {
                    tokens.label_secondary
                } else {
                    tokens.warn
                },
                String::from("Not signed in"),
                "Xcode SDK downloads require signing in to your Apple Account; iOS Simulator runtimes fetch directly from Apple CDN.",
            ),
        };

        div()
            .flex()
            .items_start()
            .gap(px(10.))
            .min_w_0()
            .flex_1()
            .child(
                div().flex_none().pt(px(2.)).child(
                    self.icons
                        .icon(icon, account.is_some())
                        .size(px(15.))
                        .text_color(icon_color),
                ),
            )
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
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(tokens.label)
                            .child(title),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .text_size(px(11.5))
                            .line_height(px(16.))
                            .text_color(tokens.label_secondary)
                            .child(detail),
                    ),
            )
    }

    fn render_apple_account_action(
        signed_in: bool,
        keyring_ready: bool,
        busy: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let btn = if signed_in {
            cupertino_button(
                "apple-store-sign-out",
                CupertinoButtonLabel::Text("Sign Out"),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                busy,
                tokens,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                if !busy {
                    this.trigger_apple_sign_out(window, cx);
                }
            }))
        } else {
            let disabled = busy || !keyring_ready;
            cupertino_button(
                "apple-store-sign-in",
                CupertinoButtonLabel::Text("Sign In…"),
                CupertinoButtonVariant::Filled,
                CupertinoButtonSize::Medium,
                disabled,
                tokens,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                if !disabled {
                    this.open_apple_sign_in(AppleSignInIntent::SignInOnly, window, cx);
                }
            }))
        };
        div().flex_none().child(btn)
    }

    fn render_apple_downloads_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Direct Downloads & Import", tokens))
            .child(
                cupertino_settings_group(tokens)
                    .child(self.render_xcode_required_row(false, tokens, cx))
                    .child(self.render_ios_runtime_optional_row(tokens, cx)),
            )
    }

    fn render_stored_artifacts_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let mut group =
            cupertino_settings_group(tokens).child(self.render_artifacts_header(tokens, cx));

        match &self.daemon_state {
            DaemonConnectionState::Connecting => {
                group = group.child(render_artifact_status_row(
                    "Connecting to background service…",
                    None,
                    tokens,
                    cx,
                ));
            }
            DaemonConnectionState::Offline(_) => {
                group = group.child(render_artifact_status_row(
                    "Background service unavailable.",
                    Some("Retry"),
                    tokens,
                    cx,
                ));
            }
            DaemonConnectionState::Connected(snap) if snap.apple_artifacts_error.is_some() => {
                let error = snap.apple_artifacts_error.as_deref().unwrap_or_default();
                group = group.child(render_artifact_status_row(
                    &format!("Could not load saved downloads. {error}"),
                    Some("Retry"),
                    tokens,
                    cx,
                ));
            }
            DaemonConnectionState::Connected(snap) if snap.apple_artifacts.is_empty() => {
                group = group.child(render_artifact_status_row(
                    "No Xcode or iOS Simulator downloads saved yet. Download one above or import a local .xip archive.",
                    None,
                    tokens,
                    cx,
                ));
            }
            DaemonConnectionState::Connected(snap) => {
                let total = snap.apple_artifacts.len();
                for (idx, record) in snap.apple_artifacts.iter().enumerate() {
                    group = group.child(self.render_artifact_row(
                        record,
                        idx,
                        idx + 1 < total,
                        tokens,
                        cx,
                    ));
                }
            }
        }

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Downloaded Files", tokens))
            .child(group)
    }

    fn render_artifacts_header(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let busy = self.busy_artifact_sha.is_some() || self.is_apple_action_locked();
        let subtitle = match &self.daemon_state {
            DaemonConnectionState::Connected(snap) if snap.apple_artifacts_error.is_some() => {
                String::from("Saved downloads unavailable")
            }
            DaemonConnectionState::Connected(snap) => {
                let count = snap.apple_artifacts.len();
                let bytes = artifact_total_bytes(&snap.apple_artifacts);
                let noun = if count == 1 { "item" } else { "items" };
                format!("{count} {noun} · {} saved", format_gigabytes(bytes))
            }
            DaemonConnectionState::Connecting => String::from("Checking downloaded files…"),
            DaemonConnectionState::Offline(_) => {
                String::from("Reconnect to inspect saved downloads")
            }
        };

        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(12.))
            .border_b_1()
            .border_color(tokens.separator)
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
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(tokens.label)
                            .child("Saved Apple Downloads"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .font(tabular_font(
                                self.typography.ui_family.clone(),
                                FontWeight::NORMAL,
                            ))
                            .text_color(tokens.label_secondary)
                            .child(subtitle),
                    ),
            )
            .child(Self::render_artifacts_header_actions(busy, tokens, cx))
    }

    fn render_artifacts_header_actions(
        busy: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .child(
                cupertino_button(
                    "apple-store-artifacts-import",
                    CupertinoButtonLabel::Text("Import…"),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    busy,
                    tokens,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if !busy {
                        this.open_xcode_import_overlay(cx);
                    }
                })),
            )
            .child(
                cupertino_button(
                    "apple-store-artifacts-refresh",
                    CupertinoButtonLabel::Text("Refresh"),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    busy,
                    tokens,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if !busy {
                        this.trigger_host_probe(cx);
                        this.trigger_daemon_connect(false, cx);
                    }
                })),
            )
    }

    fn render_artifact_row(
        &self,
        record: &AppleArtifactRecord,
        idx: usize,
        show_divider: bool,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let task_busy = self.is_apple_action_locked();
        let this_removing = self.busy_artifact_sha.as_deref() == Some(record.sha256.as_str());
        let unneeded = self.is_unneeded_artifact(record);
        let removable = artifact_can_remove(
            record,
            unneeded,
            self.busy_artifact_sha.as_deref(),
            task_busy,
        );
        let (btn_label, btn_variant) = match (this_removing, unneeded) {
            (true, _) => ("Removing…", CupertinoButtonVariant::Bordered),
            (false, true) => ("Delete File", CupertinoButtonVariant::Filled),
            (false, false) => ("Remove", CupertinoButtonVariant::Bordered),
        };
        let pending = PendingAppleDelete::Artifact {
            sha256: record.sha256.clone(),
            label: record.version.as_ref().map_or_else(
                || record.original_filename.clone(),
                |version| format!("{} (version {version})", record.original_filename),
            ),
        };
        if removable && self.setup_ui.pending_confirm_delete.as_ref() == Some(&pending) {
            return div()
                .px_4()
                .py_2()
                .when(show_divider, |this| {
                    this.border_b_1().border_color(tokens.separator)
                })
                .child(Self::render_apple_delete_confirmation(pending, tokens, cx));
        }

        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(12.))
            .when(show_divider, |this| {
                this.border_b_1().border_color(tokens.separator)
            })
            .child(self.render_artifact_details_col(record, unneeded, tokens))
            .child(
                cupertino_button(
                    format!("apple-artifact-remove-{idx}"),
                    CupertinoButtonLabel::Text(btn_label),
                    btn_variant,
                    CupertinoButtonSize::Medium,
                    !removable,
                    tokens,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if removable {
                        this.setup_ui.pending_confirm_delete = Some(pending.clone());
                        cx.notify();
                    }
                })),
            )
    }

    fn is_unneeded_artifact(&self, record: &AppleArtifactRecord) -> bool {
        self.daemon_snapshot()
            .is_some_and(|snap| is_unneeded_runtime_dmg(record, &snap.prepared_runtimes))
    }

    fn render_artifact_details_col(
        &self,
        record: &AppleArtifactRecord,
        unneeded: bool,
        tokens: &CupertinoTokens,
    ) -> Div {
        let mono = tabular_font(self.typography.mono_family.clone(), FontWeight::NORMAL);
        let version_text = record.version.as_deref().unwrap_or("unversioned");
        let short_hash = format!("sha256:{}", short_sha256(&record.sha256));
        let heading = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .min_w_0()
            .child(
                div()
                    .text_size(px(13.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(tokens.label)
                    .child(artifact_kind_label(record.kind)),
            )
            .child(cupertino_pill(
                version_text.to_owned(),
                tokens.accent,
                tokens,
            ))
            .child(
                div()
                    .text_size(px(11.5))
                    .font(mono.clone())
                    .text_color(tokens.label_secondary)
                    .child(format_gigabytes(record.bytes)),
            );

        let meta_line = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .min_w_0()
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(tokens.label_secondary)
                    .child(record.original_filename.clone()),
            )
            .child(
                div()
                    .text_size(px(11.))
                    .font(mono)
                    .text_color(tokens.label_tertiary)
                    .child(short_hash),
            );

        div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .min_w_0()
            .flex_1()
            .child(heading)
            .child(meta_line)
            .when(unneeded, |this| {
                this.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(tokens.label_secondary)
                        .child(unneeded_dmg_text(record.bytes)),
                )
            })
            .when_some(
                (!unneeded)
                    .then(|| render_artifact_refs(&record.references, tokens))
                    .flatten(),
                ParentElement::child,
            )
    }

    pub(super) fn render_apple_delete_confirmation(
        pending: PendingAppleDelete,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let (message, action) = match &pending {
            PendingAppleDelete::Artifact { label, .. } => (
                format!(
                    "Remove {label}? This permanently deletes the saved file from local storage."
                ),
                "Remove Forever",
            ),
            PendingAppleDelete::PartialDownload { label, .. } => (
                format!(
                    "Discard {label}? This deletes the partial download and all saved progress."
                ),
                "Discard",
            ),
        };
        let cancel = cupertino_button(
            "apple-delete-cancel",
            CupertinoButtonLabel::Text("Cancel"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .on_click(cx.listener(|shell, _, _, cx| {
            shell.setup_ui.pending_confirm_delete = None;
            cx.notify();
        }));
        let confirm =
            cupertino_tinted_button("apple-delete-confirm", action, tokens.err, false, tokens)
                .on_click(cx.listener(move |shell, _, window, cx| {
                    if shell.setup_ui.pending_confirm_delete.as_ref() != Some(&pending) {
                        return;
                    }
                    shell.setup_ui.pending_confirm_delete = None;
                    cx.notify();
                    match &pending {
                        PendingAppleDelete::Artifact { sha256, label } => {
                            shell.trigger_apple_artifact_remove(
                                sha256.clone(),
                                label.clone(),
                                window,
                                cx,
                            );
                        }
                        PendingAppleDelete::PartialDownload { kind, .. } => {
                            shell.discard_partial_apple_download(*kind, window, cx);
                        }
                    }
                }));
        let actions = div()
            .flex()
            .flex_none()
            .gap_2()
            .child(cancel)
            .child(confirm);
        cupertino_warning_callout(message, actions.into_any_element(), tokens)
    }

    fn trigger_apple_artifact_remove(
        &mut self,
        sha256: String,
        label: String,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let Some(record) = self.daemon_snapshot().and_then(|snapshot| {
            snapshot
                .apple_artifacts
                .iter()
                .find(|item| item.sha256 == sha256)
        }) else {
            return;
        };
        if !artifact_can_remove(
            record,
            self.is_unneeded_artifact(record),
            self.busy_artifact_sha.as_deref(),
            self.is_apple_action_locked(),
        ) {
            return;
        }
        self.busy_artifact_sha = Some(sha256.clone());
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    client
                        .apple_remove(&sha256)
                        .map_err(|err| format_service_error_for_user(&err))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                shell.busy_artifact_sha = None;
                match result {
                    Ok(_) => {
                        Self::push_status_toast(
                            window,
                            cx,
                            true,
                            "Download Removed",
                            format!("Removed {label} from saved downloads."),
                        );
                        shell.trigger_daemon_connect(false, cx);
                        shell.trigger_host_probe(cx);
                    }
                    Err(err) => {
                        Self::push_status_toast(window, cx, false, "Remove Failed", err);
                    }
                }
                cx.notify();
            }));
        })
        .detach();
        cx.notify();
    }
}

fn render_artifact_status_row(
    message: &str,
    reconnect_label: Option<&'static str>,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut row = div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .px_4()
        .py(px(14.))
        .when(reconnect_label.is_some(), |row| {
            row.bg(tokens.err.opacity(0.08))
        })
        .child(
            div()
                .min_w_0()
                .flex_1()
                .text_size(px(12.))
                .line_height(px(17.))
                .text_color(tokens.label_secondary)
                .child(message.to_owned()),
        );
    if let Some(label) = reconnect_label {
        row = row.child(
            cupertino_button(
                "apple-store-reconnect",
                CupertinoButtonLabel::Text(label),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                false,
                tokens,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.setup_ui.pending_confirm_delete = None;
                this.trigger_daemon_connect(true, cx);
            })),
        );
    }
    row
}

fn render_artifact_refs(references: &[String], tokens: &CupertinoTokens) -> Option<Div> {
    if references.is_empty() {
        return None;
    }
    let mut refs_row = div().flex().flex_wrap().items_center().gap(px(6.));
    for reference in references {
        let label = humanize_artifact_reference(reference);
        refs_row = refs_row.child(cupertino_pill(label, tokens.label_secondary, tokens));
    }
    Some(refs_row)
}

fn humanize_artifact_reference(reference: &str) -> String {
    if reference.starts_with("xtool-sdk") {
        return String::from("In use by Xcode SDK");
    }
    if let Some(version) = reference.strip_prefix("xsim-runtime-")
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        return format!("In use by iOS {version} Simulator");
    }
    if reference.starts_with("xsim-") {
        return String::from("In use by iOS Simulator");
    }
    String::from("In use by another component")
}

fn short_sha256(sha256: &str) -> &str {
    let cutoff = sha256
        .char_indices()
        .nth(SHA_PREFIX_CHARS)
        .map_or(sha256.len(), |(idx, _)| idx);
    sha256.get(..cutoff).unwrap_or(sha256)
}

const fn artifact_kind_label(kind: AppleArtifactKind) -> &'static str {
    match kind {
        AppleArtifactKind::XcodeXip => "Xcode archive (.xip)",
        AppleArtifactKind::SimulatorRuntimeDmg => "iOS Simulator Runtime (.dmg)",
    }
}

fn artifact_total_bytes(artifacts: &[AppleArtifactRecord]) -> u64 {
    artifacts
        .iter()
        .fold(0_u64, |acc, item| acc.saturating_add(item.bytes))
}

fn unneeded_dmg_text(bytes: u64) -> String {
    format!(
        "Recommended: delete this file to free {}. The simulator works without it. If an xsim update needs it again, you can download it again.",
        format_gigabytes(bytes)
    )
}

fn artifact_can_remove(
    record: &AppleArtifactRecord,
    unneeded: bool,
    busy_sha: Option<&str>,
    task_busy: bool,
) -> bool {
    (unneeded || record.references.is_empty()) && busy_sha.is_none() && !task_busy
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(references: Vec<&str>, bytes: u64) -> AppleArtifactRecord {
        AppleArtifactRecord {
            sha256: "a".repeat(64),
            kind: AppleArtifactKind::XcodeXip,
            version: Some(String::from("16.3")),
            original_filename: String::from("Xcode_16.3.xip"),
            bytes,
            imported_at_unix: 1_700_000_000,
            references: references.into_iter().map(str::to_owned).collect(),
        }
    }

    #[test]
    fn humanize_artifact_reference_uses_product_names_and_hides_unknown_ids() {
        for (reference, label) in [
            ("xtool-sdk", "In use by Xcode SDK"),
            ("xtool-sdk-16.3", "In use by Xcode SDK"),
            ("xsim-runtime-26.5", "In use by iOS 26.5 Simulator"),
            ("xsim-runtime-", "In use by iOS Simulator"),
            ("xsim-other", "In use by iOS Simulator"),
            ("unrecognized-id", "In use by another component"),
        ] {
            assert_eq!(humanize_artifact_reference(reference), label);
        }
    }

    #[test]
    fn short_sha256_handles_hex_short_and_non_ascii_safely() {
        assert_eq!(short_sha256(&"abcdef0123456789".repeat(4)), "abcdef012345");
        assert_eq!(short_sha256("abc123"), "abc123");
        let utf8 = format!("a{}", "é".repeat(20));
        assert_eq!(short_sha256(&utf8).chars().count(), SHA_PREFIX_CHARS);
    }

    #[test]
    fn artifact_kind_total_and_remove_guards_behave_deterministically() {
        assert_eq!(
            artifact_kind_label(AppleArtifactKind::XcodeXip),
            "Xcode archive (.xip)"
        );
        assert_eq!(
            artifact_kind_label(AppleArtifactKind::SimulatorRuntimeDmg),
            "iOS Simulator Runtime (.dmg)"
        );

        let a = sample_record(vec![], 1_500);
        let b = sample_record(vec!["sdk:16.3"], u64::MAX);
        assert_eq!(artifact_total_bytes(&[a.clone(), b.clone()]), u64::MAX);

        assert!(artifact_can_remove(&a, false, None, false));
        assert!(!artifact_can_remove(&b, false, None, false));
        assert!(!artifact_can_remove(&a, false, Some(&a.sha256), false));
        assert!(!artifact_can_remove(&a, false, None, true));
        assert!(artifact_can_remove(&b, true, None, false));
        assert!(!artifact_can_remove(&b, true, Some(&a.sha256), false));
        assert!(!artifact_can_remove(&b, true, None, true));
    }
}
