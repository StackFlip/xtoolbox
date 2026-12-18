//! Cupertino **Settings / About** page: application identity, version & update
//! check, `Stable` / `Nightly` channel switcher, data folder, Welcome & Setup
//! re-entry, and Privacy / Open Source Licenses sheets.

use gpui_kit::component::WindowExt as _;
use gpui_kit::{ClipboardItem, Div, FontWeight, SharedString, Window, div, prelude::*, px};
use xtoolbox_core::TOOLBOX_VERSION;
use xtoolbox_core::manifest::Channel;

use crate::theme::bundled_fonts::{GEIST_MONO_OFL_TEXT, INTER_OFL_TEXT, PHOSPHOR_LICENSE_TEXT};
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::phosphor_assets::BrandIconSize;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, app_brand_icon,
    cupertino_button, cupertino_segment_button, cupertino_segmented_bar, cupertino_settings_group,
    cupertino_settings_row, section_heading,
};
use crate::ui::shell_view::AppShellWindow;

// Enable Stable here when its signed Manifest is published.
const fn channel_available(channel: Channel) -> bool {
    matches!(channel, Channel::Nightly)
}

const PRIVACY_SUMMARY: &str = "\
xtoolbox runs on your computer. It does not collect analytics, usage metrics, \
or crash reports, and StackFlip does not receive information about you or your \
projects.\n\n\
Apple Account: When you sign in, your Apple session cookies (never your password) \
are saved in your operating system's keychain or keyring and temporary browser sign-in \
data is deleted when the sign-in window closes. Your session is sent only directly to \
Apple when downloading Xcode; iOS simulator runtimes download from Apple's CDN without \
signing in.\n\n\
App Store Connect: Uploads and API key sign-in talk directly to Apple's App \
Store Connect servers. Your API keys and builds are never sent to StackFlip.\n\n\
Updates: To check for and install tool updates, xtoolbox downloads signed \
release information and tool packages. These requests never include your \
Apple credentials.";

const CORE_LICENSES_SUMMARY: &[(&str, &str, &str)] = &[
    (
        "xtoolbox",
        "MIT License · StackFlip",
        "Desktop app, command-line tool, and local background service.",
    ),
    (
        "gpui-kit & gpui-component",
        "Apache-2.0 License",
        "User interface framework: windows, controls, sheets, and notifications.",
    ),
];

const THIRD_PARTY_LICENSES_NOTE: &str = "\
xtoolbox also uses open source Rust libraries. Each library and its license is \
listed in the project's Cargo manifests and source repository.";

/// Formats the Version row summary while keeping the CLI version visible after update checks.
#[must_use]
fn format_version_description(
    summary: Option<&str>,
    channel: &str,
    live_cli_version: Option<&str>,
) -> String {
    assert_ne!(channel, "");
    let cli = live_cli_version.map_or_else(
        || format!("Built with xtoolbox core v{TOOLBOX_VERSION}"),
        |ver| format!("xtoolbox CLI v{ver}"),
    );
    match summary {
        Some(text) => format!("{} · {cli}", text.trim_end_matches('.')),
        None => format!("Ready on {channel} channel · {cli}"),
    }
}

impl AppShellWindow {
    /// Renders the Settings / About page.
    pub(super) fn render_about_page(
        &self,
        window: &Window,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(self.render_about_identity_card(window.scale_factor(), tokens))
            .child(self.render_about_app_section(tokens, cx))
            .child(Self::render_about_legal_section(tokens, cx))
    }

    fn render_about_identity_card(&self, scale_factor: f32, tokens: &CupertinoTokens) -> Div {
        div()
            .rounded(px(10.))
            .bg(tokens.panel)
            .border_1()
            .border_color(tokens.separator)
            .p_4()
            .flex()
            .items_center()
            .gap_4()
            .child(app_brand_icon(
                BrandIconSize::About56,
                true,
                scale_factor,
                self.brand_icon.as_ref(),
            ))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .text_size(px(16.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(tokens.label)
                            .child("xtoolbox"),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .line_height(px(17.))
                            .text_color(tokens.label_secondary)
                            .child(
                                "Manage xtool, Swift toolchains, Apple SDKs, and iOS runtimes on \
                                 Linux and macOS.",
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(tokens.label_tertiary)
                            .child(format!("Version {}", env!("CARGO_PKG_VERSION"))),
                    )
                    .when_some(self.launch.ephemeral_sandbox_root(), |this, root| {
                        this.child(
                            div()
                                .text_size(px(11.))
                                .font(crate::ui::cupertino_controls::tabular_font(
                                    self.typography.mono_family.clone(),
                                    FontWeight::NORMAL,
                                ))
                                .text_color(tokens.label_tertiary)
                                .child(format!("Sandbox: {}", root.display())),
                        )
                    }),
            )
    }

    fn render_about_app_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("App", tokens))
            .child(
                cupertino_settings_group(tokens)
                    .child(self.render_version_row(tokens, cx))
                    .child(self.render_channel_row(tokens, cx))
                    .child(self.render_data_folder_row(tokens, cx))
                    .child(Self::render_welcome_row(tokens, cx)),
            )
    }

    fn render_version_row(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let live_cli = self
            .daemon_snapshot()
            .map(|snap| snap.status.version.as_str());
        let desc = format_version_description(
            self.last_update_summary.as_deref(),
            self.shims.channel.as_str(),
            live_cli,
        );
        let btn_label = if self.checking_updates {
            "Checking…"
        } else {
            "Check for Updates"
        };
        let check_disabled = self.checking_updates || self.is_component_action_locked();
        let trailing = cupertino_button(
            "about-check-updates",
            CupertinoButtonLabel::Text(btn_label),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            check_disabled,
            tokens,
        )
        .when(!check_disabled, |btn| {
            btn.on_click(cx.listener(|this, _, window, cx| {
                this.trigger_update_check(window, cx);
            }))
        })
        .into_any_element();

        cupertino_settings_row("Version", &desc, trailing, true, tokens)
    }

    fn render_channel_row(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let current = self.shims.channel;
        let mut control = cupertino_segmented_bar(tokens);
        for (id, label, channel) in [
            ("channel-stable", "Stable", Channel::Stable),
            ("channel-nightly", "Nightly", Channel::Nightly),
        ] {
            if !channel_available(channel) {
                control = control.child(
                    div()
                        .px_2()
                        .text_size(px(12.))
                        .text_color(tokens.label_tertiary)
                        .child(label),
                );
                continue;
            }
            let active = current == channel;
            control = control.child(cupertino_segment_button(id, label, active, tokens).when(
                !active,
                |btn| {
                    btn.on_click(cx.listener(move |this, _, window, cx| {
                        this.switch_channel(channel, window, cx);
                    }))
                },
            ));
        }

        cupertino_settings_row(
            "Update channel",
            "Stable is not published yet. Use Nightly for preview updates.",
            control.into_any_element(),
            true,
            tokens,
        )
    }

    fn render_data_folder_row(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let data_dir = self.launch.paths.data_dir().display().to_string();
        let copy_value = data_dir.clone();
        let btn = cupertino_button(
            "about-copy-data-folder",
            CupertinoButtonLabel::Text("Copy Path"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .on_click(cx.listener(move |_this, _, window, cx| {
            cx.write_to_clipboard(ClipboardItem::new_string(copy_value.clone()));
            Self::push_status_toast(
                window,
                cx,
                true,
                "Data Folder",
                String::from("Copied data folder path to clipboard."),
            );
        }))
        .into_any_element();

        cupertino_settings_row("Data folder", &data_dir, btn, true, tokens)
    }

    fn render_welcome_row(tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let btn = cupertino_button(
            "about-open-welcome",
            CupertinoButtonLabel::Text("Open"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.open_setup_stepper(true, cx);
        }))
        .into_any_element();

        cupertino_settings_row(
            "Welcome & Setup",
            "Re-open the host readiness overview and setup workflow",
            btn,
            false,
            tokens,
        )
    }

    fn render_about_legal_section(tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let privacy_btn = cupertino_button(
            "about-view-privacy",
            CupertinoButtonLabel::Text("View privacy notice"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .on_click(cx.listener(|this, _, window, cx| {
            this.open_privacy_sheet(window, cx);
        }))
        .into_any_element();

        let licenses_btn = cupertino_button(
            "about-view-licenses",
            CupertinoButtonLabel::Text("View licenses"),
            CupertinoButtonVariant::Bordered,
            CupertinoButtonSize::Medium,
            false,
            tokens,
        )
        .on_click(cx.listener(|this, _, window, cx| {
            this.open_licenses_sheet(window, cx);
        }))
        .into_any_element();

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Legal", tokens))
            .child(
                cupertino_settings_group(tokens)
                    .child(cupertino_settings_row(
                        "Privacy",
                        "Runs locally with no analytics; Apple session cookies stay in your keychain",
                        privacy_btn,
                        true,
                        tokens,
                    ))
                    .child(cupertino_settings_row(
                        "Open source licenses",
                        "Notices for xtoolbox, Inter, Geist Mono, Phosphor Icons, and gpui-kit",
                        licenses_btn,
                        false,
                        tokens,
                    )),
            )
    }

    fn open_privacy_sheet(&self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let tokens = self.effective_tokens(window);
        window.open_sheet(cx, move |sheet, _, _| {
            sheet.title("Privacy").size(px(460.)).child(
                div()
                    .py_3()
                    .text_size(px(13.))
                    .line_height(px(20.))
                    .text_color(tokens.label)
                    .child(PRIVACY_SUMMARY),
            )
        });
    }

    fn open_licenses_sheet(&self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let tokens = self.effective_tokens(window);
        let mono_font = self.typography.mono_family.clone();
        window.open_sheet(cx, move |sheet, _, _| {
            let mut body = div().flex().flex_col().gap_4().py_3();
            for (name, license, note) in CORE_LICENSES_SUMMARY {
                body = body.child(license_block(name, license, note, None, &tokens));
            }
            body = body
                .child(license_block(
                    "Inter (v4.1)",
                    "SIL Open Font License 1.1",
                    "Bundled static text weights (Regular, Medium, SemiBold, Bold) on Linux.",
                    Some((INTER_OFL_TEXT, &mono_font)),
                    &tokens,
                ))
                .child(license_block(
                    "Geist Mono (v1.10.0)",
                    "SIL Open Font License 1.1",
                    "Bundled static monospace weights (Regular, Medium) on Linux.",
                    Some((GEIST_MONO_OFL_TEXT, &mono_font)),
                    &tokens,
                ))
                .child(license_block(
                    "Phosphor Icons",
                    "MIT License",
                    "Bundled regular & filled vector UI icons.",
                    Some((PHOSPHOR_LICENSE_TEXT, &mono_font)),
                    &tokens,
                ))
                .child(
                    div()
                        .text_size(px(12.))
                        .line_height(px(17.))
                        .text_color(tokens.label_secondary)
                        .child(THIRD_PARTY_LICENSES_NOTE),
                );
            sheet
                .title("Open Source Licenses")
                .size(px(540.))
                .child(body)
        });
    }
}

fn license_block(
    title: &str,
    subtitle: &str,
    summary: &str,
    full_text: Option<(&str, &SharedString)>,
    tokens: &CupertinoTokens,
) -> Div {
    let mut card = div()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded(px(8.))
        .bg(tokens.panel)
        .border_1()
        .border_color(tokens.separator)
        .child(
            div()
                .flex()
                .items_baseline()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(tokens.label)
                        .child(title.to_owned()),
                )
                .child(
                    div()
                        .flex_none()
                        .text_size(px(11.))
                        .text_color(tokens.label_secondary)
                        .child(subtitle.to_owned()),
                ),
        )
        .child(
            div()
                .text_size(px(12.))
                .line_height(px(17.))
                .text_color(tokens.label_secondary)
                .child(summary.to_owned()),
        );

    if let Some((text, mono)) = full_text {
        card = card.child(
            div()
                .font(crate::ui::cupertino_controls::tabular_font(
                    mono.clone(),
                    FontWeight::NORMAL,
                ))
                .text_size(px(11.))
                .line_height(px(16.))
                .text_color(tokens.label_secondary)
                .p_2()
                .rounded(px(6.))
                .bg(tokens.inset)
                .border_1()
                .border_color(tokens.separator)
                .child(text.trim().to_owned()),
        );
    }
    card
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_summary_keeps_cli_version_when_update_summary_is_present() {
        let initial = format_version_description(None, "stable", Some("0.4.2"));
        assert_eq!(initial, "Ready on stable channel · xtoolbox CLI v0.4.2");
        assert!(!initial.contains("Core CLI"));
        assert!(!initial.contains("Desktop"));
        assert_eq!(initial.matches("0.4.2").count(), 1);

        let checked = format_version_description(
            Some("Up to date on the stable channel."),
            "stable",
            Some("0.4.2"),
        );
        assert_eq!(
            checked,
            "Up to date on the stable channel · xtoolbox CLI v0.4.2"
        );
        let offline = format_version_description(None, "stable", None);
        assert!(offline.starts_with("Ready on stable channel · Built with xtoolbox core v"));
    }

    #[test]
    fn privacy_and_license_copy_is_plain_and_does_not_overclaim() {
        for banned in [
            "IDMSA",
            "rpc.sock",
            "STATE/",
            "--json",
            "XTOOLBOX_HOME",
            "ephemeral",
            "presigned",
            "never sends",
            "Zero Telemetry",
        ] {
            assert!(
                !PRIVACY_SUMMARY.contains(banned),
                "privacy leaked '{banned}'"
            );
        }
        assert!(PRIVACY_SUMMARY.contains("session cookies"));
        assert!(PRIVACY_SUMMARY.contains("keychain or keyring"));
        assert!(PRIVACY_SUMMARY.contains("directly to Apple"));
        assert!(PRIVACY_SUMMARY.contains("does not collect analytics"));
        assert!(PRIVACY_SUMMARY.contains("without signing in"));

        for (name, license, note) in CORE_LICENSES_SUMMARY {
            assert_ne!(*name, "");
            assert_ne!(*license, "");
            for banned in ["accessibility root", "0600", "RPC", "Core Rust CLI"] {
                assert!(
                    !note.contains(banned),
                    "{name} license note leaked '{banned}'"
                );
            }
        }
        assert!(THIRD_PARTY_LICENSES_NOTE.contains("Cargo manifests"));
    }

    #[test]
    fn preview_offers_only_published_channels() {
        assert!(!channel_available(Channel::Stable));
        assert!(channel_available(Channel::Nightly));
    }
}
