//! Cupertino **Settings / About** page: application version & update check,
//! `Stable` / `Nightly` channel switcher, `xdev` / `xsim` / bare shim toggles,
//! Welcome & Setup re-entry button, and Privacy / Open Source Licenses sheets.

use gpui_kit::component::{WindowExt as _, switch::Switch};
use gpui_kit::{AnyElement, Div, FontWeight, SharedString, Window, div, prelude::*, px};
use xtoolbox_core::TOOLBOX_VERSION;
use xtoolbox_core::manifest::Channel;

use crate::theme::bundled_fonts::{GEIST_MONO_OFL_TEXT, INTER_OFL_TEXT, PHOSPHOR_LICENSE_TEXT};
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::phosphor_assets::BrandIconSize;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, app_brand_icon,
    cupertino_button, cupertino_segment_button, cupertino_segmented_bar, cupertino_settings_group,
    cupertino_settings_row, cupertino_settings_row_custom, mono_code_chip, section_heading,
};
use crate::ui::shell_view::AppShellWindow;

const PRIVACY_SUMMARY: &str = "\
xtoolbox runs locally on your workstation and stores its state inside your \
configured XTOOLBOX_HOME (or XDG user directories).\n\n\
Zero Telemetry: xtoolbox never sends analytics, crash telemetry, usage metrics, \
Apple Account credentials, session cookies, App Store Connect API keys (.p8), \
or presigned upload URLs anywhere.\n\n\
Credential Isolation: Apple IDMSA tokens are held in your OS keyring (or \
zeroized in memory on ephemeral sessions) and never logged, serialized to \
--json output, or transmitted over STATE/rpc.sock.";

const CORE_LICENSES_SUMMARY: &[(&str, &str, &str)] = &[
    (
        "xtoolbox",
        "MIT License · StackFlip",
        "Core Rust CLI, local background service, component store, and desktop client.",
    ),
    (
        "gpui-kit & gpui-component",
        "Apache-2.0 License",
        "GPU-accelerated UI runtime, accessibility root, overlays, switches, sheets, \
         and notifications.",
    ),
];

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
            .child(self.render_about_shims_section(tokens, cx))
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
                            .child(format!(
                                "Desktop v{} · Core CLI v{TOOLBOX_VERSION}",
                                env!("CARGO_PKG_VERSION")
                            )),
                    )
                    .when_some(self.launch.sandbox_root.as_ref(), |this, root| {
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
                    .child(Self::render_welcome_row(tokens, cx)),
            )
    }

    fn render_version_row(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let app_ver = env!("CARGO_PKG_VERSION");
        let desc = self
            .last_update_summary
            .clone()
            .unwrap_or_else(|| format!("Desktop {app_ver} · Core CLI {TOOLBOX_VERSION}"));
        let btn_label = if self.checking_updates {
            "Checking…"
        } else {
            "Check for Updates"
        };
        let check_disabled = self.checking_updates || self.is_component_action_locked();
        let trailing = div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .child(mono_code_chip(
                format!("v{app_ver}"),
                self.typography.mono_family.clone(),
                tokens,
            ))
            .child(
                cupertino_button(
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
                }),
            )
            .into_any_element();

        cupertino_settings_row("Version", &desc, trailing, true, tokens)
    }

    fn render_channel_row(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let current = self.shims.channel;
        let control = cupertino_segmented_bar(tokens)
            .child(
                cupertino_segment_button(
                    "channel-stable",
                    "Stable",
                    current == Channel::Stable,
                    tokens,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.switch_channel(Channel::Stable, window, cx);
                })),
            )
            .child(
                cupertino_segment_button(
                    "channel-nightly",
                    "Nightly",
                    current == Channel::Nightly,
                    tokens,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.switch_channel(Channel::Nightly, window, cx);
                })),
            )
            .into_any_element();

        cupertino_settings_row(
            "Update channel",
            "Release channel used for tool updates",
            control,
            true,
            tokens,
        )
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

    fn render_about_shims_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("CLI & Shims", tokens))
            .child(
                cupertino_settings_group(tokens)
                    .child(self.render_named_shim_row(
                        NamedShimSpec {
                            name: "xdev",
                            title: "xdev shim",
                            desc_prefix: "Enable sibling xdev CLI shim in ",
                            switch_id: "toggle-xdev-shim",
                            a11y_label: "Toggle xdev shim",
                            checked: self.shims.xdev_enabled,
                        },
                        tokens,
                        cx,
                    ))
                    .child(self.render_named_shim_row(
                        NamedShimSpec {
                            name: "xsim",
                            title: "xsim shim",
                            desc_prefix: "Enable xsim simulator CLI shim in ",
                            switch_id: "toggle-xsim-shim",
                            a11y_label: "Toggle xsim shim",
                            checked: self.shims.xsim_enabled,
                        },
                        tokens,
                        cx,
                    ))
                    .child(self.render_bare_shims_row(tokens, cx)),
            )
    }

    fn render_named_shim_row(
        &self,
        spec: NamedShimSpec,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let bin_display = self.shims.bin_dir.display().to_string();
        let suffix = format!("/{}", spec.name);
        let desc = format_shim_desc(
            spec.desc_prefix,
            &bin_display,
            &suffix,
            &self.typography.mono_family,
            tokens,
        );
        let shim_name = spec.name;
        let control = Switch::new(spec.switch_id)
            .checked(spec.checked)
            .accessibility_label(spec.a11y_label)
            .on_change(cx.listener(move |this, checked: &bool, window, cx| {
                this.toggle_named_shim(shim_name, *checked, window, cx);
            }))
            .into_any_element();
        cupertino_settings_row_custom(spec.title, desc, control, true, tokens)
    }

    fn render_bare_shims_row(&self, tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let bin_display = self.shims.bin_dir.display().to_string();
        let desc = format_shim_desc(
            "Expose bare xtool, swift, and simctl symlinks in ",
            &bin_display,
            "",
            &self.typography.mono_family,
            tokens,
        );
        let control = Switch::new("toggle-bare-shims")
            .checked(self.shims.bare_shims_enabled)
            .accessibility_label("Toggle bare tool shims")
            .on_change(cx.listener(|this, checked: &bool, window, cx| {
                this.toggle_bare_shims(*checked, window, cx);
            }))
            .into_any_element();
        cupertino_settings_row_custom("Bare tool shims", desc, control, false, tokens)
    }

    fn render_about_legal_section(tokens: &CupertinoTokens, cx: &mut Context<'_, Self>) -> Div {
        let privacy_btn = cupertino_button(
            "about-view-privacy",
            CupertinoButtonLabel::Text("View policy"),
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
                        "Privacy policy",
                        "Local-first execution, zero telemetry, and strict credential isolation",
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
            sheet.title("Privacy Policy").size(px(460.)).child(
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
                ));
            sheet
                .title("Open Source Licenses")
                .size(px(540.))
                .child(body)
        });
    }
}

#[derive(Clone, Copy)]
struct NamedShimSpec {
    name: &'static str,
    title: &'static str,
    desc_prefix: &'static str,
    switch_id: &'static str,
    a11y_label: &'static str,
    checked: bool,
}

fn format_shim_desc(
    prefix: &str,
    bin_dir: &str,
    suffix: &str,
    mono_font: &SharedString,
    tokens: &CupertinoTokens,
) -> AnyElement {
    div()
        .flex()
        .items_center()
        .gap_1()
        .flex_wrap()
        .min_w_0()
        .text_size(px(12.))
        .text_color(tokens.label_secondary)
        .child(prefix.to_owned())
        .child(
            div()
                .min_w_0()
                .font(crate::ui::cupertino_controls::tabular_font(
                    mono_font.clone(),
                    FontWeight::NORMAL,
                ))
                .text_size(px(11.5))
                .text_color(tokens.label)
                .child(format!("{bin_dir}{suffix}")),
        )
        .into_any_element()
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
