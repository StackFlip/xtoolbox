//! Cupertino **Workspace / Tools & MCP** page: `Command Line` toggles for the
//! `xdev`, `xsim`, and direct toolchain commands, stdio MCP client config,
//! loopback Browser Hub commands, live tool catalog, `.ips` crash log
//! symbolication, live USB + LLDB readiness, and live host diagnostics.

use std::path::{Path, PathBuf};

use gpui_kit::component::switch::Switch;
use gpui_kit::{
    AnyElement, ClipboardItem, Div, FontWeight, Hsla, PathPromptOptions, SharedString, Window, div,
    prelude::*, px,
};
use xtoolbox_core::dev_onboarding::{
    DeviceWorkflowReport, FrameSymbolSource, IpsSymbolicationReport, SymbolicatedFrame,
};
use xtoolbox_core::doctor::{CheckStatus, DoctorCheck, DoctorReport};
use xtoolbox_core::hub::DEFAULT_HUB_BIND;

use crate::daemon::{
    DaemonConnectionState, DaemonShellSnapshot, SYMBOLICATE_BINARIES_MAX, SchemaCommandSummary,
    ToolsSnapshotPayload, format_service_error_for_user, validate_ips_report_path,
    validate_macho_binary_path,
};
use crate::setup_flow::should_show_resume_setup_banner;
use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, command_drawer_well,
    cupertino_button, cupertino_inline_error, cupertino_pill, cupertino_segment_button,
    cupertino_segmented_bar, cupertino_settings_group, cupertino_settings_row,
    cupertino_settings_row_custom, metadata_row, mono_code_chip, section_heading,
};
use crate::ui::shell_view::{AppShellWindow, should_apply_generation};
use crate::ui::upload_sign_view::shell_quote_arg;

const BACKTRACE_PREVIEW_FRAMES_MAX: usize = 40;

/// Plain-English copy for the `xdev` command toggle in **Command Line**.
const XDEV_SHIM_SPEC: NamedShimSpec = NamedShimSpec {
    name: "xdev",
    title: "xdev command",
    desc_prefix: "Make xdev available in Terminal in ",
    switch_id: "toggle-xdev-shim",
    a11y_label: "Toggle xdev command",
};

/// Plain-English copy for the `xsim` command toggle in **Command Line**.
const XSIM_SHIM_SPEC: NamedShimSpec = NamedShimSpec {
    name: "xsim",
    title: "xsim command",
    desc_prefix: "Make xsim simulator CLI available in ",
    switch_id: "toggle-xsim-shim",
    a11y_label: "Toggle xsim command",
};

const BARE_SHIMS_TITLE: &str = "Direct toolchain commands";
const BARE_SHIMS_DESC_PREFIX: &str = "Make xtool, swift, and simctl available directly in ";
const BARE_SHIMS_A11Y_LABEL: &str = "Toggle direct toolchain commands";

/// Static copy and identifiers for a named command toggle row.
#[derive(Clone, Copy)]
struct NamedShimSpec {
    name: &'static str,
    title: &'static str,
    desc_prefix: &'static str,
    switch_id: &'static str,
    a11y_label: &'static str,
}
const DIGEST_PREFIX_CHARS: usize = 16;
const TAILNET_ADDRESS_PLACEHOLDER: &str = "<device-tailscale-ip>";

/// Active background operation owned by the **Tools & MCP** page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolsMcpBusy {
    Refreshing,
    Symbolicating,
}

/// Selected command template mode for `xtoolbox hub`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HubCliMode {
    #[default]
    Loopback,
    TokenAuth,
}

/// Selected device debugging command template for physical iOS workflows.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeviceCliMode {
    #[default]
    LldbShadow,
    UsbPlan,
    TailnetPlan,
}

/// Category filter applied to the expanded `schema.list` MCP tool catalog.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SchemaCategoryFilter {
    #[default]
    All,
    Toolbox,
    Simulator,
    Apple,
    Components,
    Pool,
    Onboarding,
}

impl SchemaCategoryFilter {
    const ALL_FILTERS: [(Self, &'static str, &'static str); 7] = [
        (Self::All, "tools-cat-all", "All"),
        (Self::Toolbox, "tools-cat-toolbox", "Toolbox"),
        (Self::Simulator, "tools-cat-simulator", "Simulator"),
        (Self::Apple, "tools-cat-apple", "Apple"),
        (Self::Components, "tools-cat-components", "Components"),
        (Self::Pool, "tools-cat-pool", "Pool"),
        (Self::Onboarding, "tools-cat-onboarding", "Onboarding"),
    ];

    const fn as_category_key(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Toolbox => Some("toolbox"),
            Self::Simulator => Some("simulator"),
            Self::Apple => Some("apple"),
            Self::Components => Some("components"),
            Self::Pool => Some("pool"),
            Self::Onboarding => Some("onboarding"),
        }
    }
}

/// Expand/collapse state for the MCP tool catalog drawer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CatalogDisclosure {
    #[default]
    Collapsed,
    Expanded,
}

/// File picker slot inside the crash report symbolicator card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolsPickerSlot {
    IpsReport,
    MachoBinary,
}

struct ToolsCopySpec {
    id: &'static str,
    label: &'static str,
    toast_title: &'static str,
    toast_message: &'static str,
    value: String,
    disabled: bool,
}

/// UI state owned by the **Workspace / Tools & MCP** page (0 bools).
#[derive(Debug, Default)]
pub(crate) struct ToolsMcpUiState {
    pub(super) busy: Option<ToolsMcpBusy>,
    pub(super) refresh_generation: u64,
    pub(super) symbolicate_generation: u64,
    pub(super) snapshot: Option<ToolsSnapshotPayload>,
    pub(super) hub_mode: HubCliMode,
    pub(super) device_cli_mode: DeviceCliMode,
    pub(super) schema_filter: SchemaCategoryFilter,
    pub(super) catalog_disclosure: CatalogDisclosure,
    pub(super) ips_path: Option<PathBuf>,
    pub(super) binary_paths: Vec<PathBuf>,
    pub(super) symbolicate_outcome: Option<Result<IpsSymbolicationReport, String>>,
}

impl ToolsMcpUiState {
    /// Initializes host-appropriate command defaults (`USB Plan` on macOS, `LLDB Shadow` on Linux).
    #[must_use]
    pub(super) fn for_platform(is_macos: bool) -> Self {
        Self {
            device_cli_mode: if is_macos {
                DeviceCliMode::UsbPlan
            } else {
                DeviceCliMode::LldbShadow
            },
            ..Self::default()
        }
    }

    /// Cancels in-flight tasks and clears live daemon-derived state on reconnect/offline.
    pub(super) fn invalidate_for_daemon_reconnect(&mut self) {
        self.refresh_generation = self.refresh_generation.wrapping_add(1);
        self.symbolicate_generation = self.symbolicate_generation.wrapping_add(1);
        self.busy = None;
        self.snapshot = None;
        self.symbolicate_outcome = None;
    }
}

/// Builds file-only native picker options with a concise confirmation button label.
#[must_use]
pub(crate) fn path_prompt_options_for_tools_file() -> PathPromptOptions {
    PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: Some(SharedString::from("Choose")),
    }
}

impl AppShellWindow {
    pub(super) fn trigger_tools_refresh(&mut self, force: bool, cx: &mut Context<'_, Self>) {
        if !matches!(self.daemon_state, DaemonConnectionState::Connected(_)) {
            return;
        }
        if !force
            && (self.tools_ui.snapshot.is_some()
                || self.tools_ui.busy == Some(ToolsMcpBusy::Refreshing))
        {
            return;
        }
        if self.tools_ui.busy.is_some() {
            return;
        }
        let request_gen = self.tools_ui.refresh_generation.wrapping_add(1);
        self.tools_ui.refresh_generation = request_gen;
        self.tools_ui.busy = Some(ToolsMcpBusy::Refreshing);
        let client = self.daemon_client.clone();
        cx.spawn(async move |this, cx| {
            let snapshot = cx
                .background_executor()
                .spawn(async move { client.fetch_tools_snapshot() })
                .await;
            drop(this.update(cx, |shell, cx| {
                shell.finish_tools_refresh(request_gen, snapshot, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_tools_refresh(
        &mut self,
        request_gen: u64,
        snapshot: ToolsSnapshotPayload,
        cx: &mut Context<'_, Self>,
    ) {
        if !should_apply_generation(self.tools_ui.refresh_generation, request_gen) {
            return;
        }
        self.tools_ui.busy = None;
        if let DaemonConnectionState::Connected(ref mut shell_snap) = self.daemon_state {
            if let Ok(doc) = &snapshot.doctor {
                shell_snap.doctor = doc.clone();
            }
            self.tools_ui.snapshot = Some(snapshot);
        }
        cx.notify();
    }

    fn spawn_tools_picker(
        &mut self,
        slot: ToolsPickerSlot,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.tools_ui.busy.is_some() {
            return;
        }
        let receiver = cx.prompt_for_paths(path_prompt_options_for_tools_file());
        cx.spawn_in(window, async move |this, cx| {
            let result = receiver.await;
            drop(this.update_in(cx, |shell, window, cx| match result {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.into_iter().next() {
                        shell.apply_picked_tools_path(slot, &path, window, cx);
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

    fn apply_picked_tools_path(
        &mut self,
        slot: ToolsPickerSlot,
        path: &Path,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.tools_ui.busy.is_some() {
            Self::push_status_toast(
                window,
                cx,
                false,
                "Operation In Progress",
                String::from("Finish the current operation before choosing another file."),
            );
            return;
        }
        match slot {
            ToolsPickerSlot::IpsReport => {
                if let Err(err) = validate_ips_report_path(path) {
                    Self::push_status_toast(window, cx, false, "Crash Report", err.to_string());
                    return;
                }
                self.tools_ui.ips_path = Some(path.to_path_buf());
                self.invalidate_symbolication_result();
            }
            ToolsPickerSlot::MachoBinary => {
                if let Err(err) = validate_macho_binary_path(path) {
                    Self::push_status_toast(window, cx, false, "Mach-O Binary", err.to_string());
                    return;
                }
                if self.tools_ui.binary_paths.len() >= SYMBOLICATE_BINARIES_MAX {
                    Self::push_status_toast(
                        window,
                        cx,
                        false,
                        "Mach-O Binary",
                        format!("At most {SYMBOLICATE_BINARIES_MAX} binaries can be attached."),
                    );
                    return;
                }
                let candidate = path.to_path_buf();
                if self.tools_ui.binary_paths.contains(&candidate) {
                    Self::push_status_toast(
                        window,
                        cx,
                        true,
                        "Mach-O Binary",
                        String::from("Binary is already attached."),
                    );
                    return;
                }
                self.tools_ui.binary_paths.push(candidate);
                self.invalidate_symbolication_result();
            }
        }
        cx.notify();
    }

    fn invalidate_symbolication_result(&mut self) {
        self.tools_ui.symbolicate_outcome = None;
        self.tools_ui.symbolicate_generation = self.tools_ui.symbolicate_generation.wrapping_add(1);
    }

    fn trigger_symbolicate(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.tools_ui.busy.is_some() {
            return;
        }
        let Some(report_path) = self.tools_ui.ips_path.clone() else {
            return;
        };
        let binaries = self.tools_ui.binary_paths.clone();
        let request_gen = self.tools_ui.symbolicate_generation.wrapping_add(1);
        self.tools_ui.symbolicate_generation = request_gen;
        self.tools_ui.symbolicate_outcome = None;
        self.tools_ui.busy = Some(ToolsMcpBusy::Symbolicating);
        let client = self.daemon_client.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    client
                        .symbolicate(&report_path, &binaries)
                        .map_err(|err| format_service_error_for_user(&err))
                })
                .await;
            drop(this.update_in(cx, |shell, window, cx| {
                if !should_apply_generation(shell.tools_ui.symbolicate_generation, request_gen) {
                    return;
                }
                shell.finish_symbolicate(result, window, cx);
            }));
        })
        .detach();
        cx.notify();
    }

    fn finish_symbolicate(
        &mut self,
        result: Result<IpsSymbolicationReport, String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.tools_ui.busy = None;
        match result {
            Ok(report) => {
                let msg = format_symbolication_toast(&report);
                self.tools_ui.symbolicate_outcome = Some(Ok(report));
                Self::push_status_toast(window, cx, true, "Crash Symbolicator", msg);
            }
            Err(err) => {
                self.tools_ui.symbolicate_outcome = Some(Err(err.clone()));
                Self::push_status_toast(window, cx, false, "Crash Symbolicator", err);
            }
        }
        cx.notify();
    }

    /// Renders the **Workspace / Tools & MCP** page.
    pub(super) fn render_tools_mcp_page(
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

        let command_line = self.render_command_line_section(tokens, cx);
        match &self.daemon_state {
            DaemonConnectionState::Connecting => page
                .child(render_tools_service_card(false, tokens, cx))
                .child(command_line),
            DaemonConnectionState::Offline(_) => page
                .child(render_tools_service_card(true, tokens, cx))
                .child(command_line),
            DaemonConnectionState::Connected(snap) => page
                .child(command_line)
                .child(self.render_mcp_and_hub_section(tokens, cx))
                .child(self.render_symbolicator_section(tokens, cx))
                .child(self.render_device_lldb_section(tokens, cx))
                .child(self.render_host_diagnostics_section(snap, tokens, cx)),
        }
    }

    fn render_command_line_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Command Line", tokens))
            .child(
                cupertino_settings_group(tokens)
                    .child(self.render_named_shim_row(
                        XDEV_SHIM_SPEC,
                        self.shims.xdev_enabled,
                        tokens,
                        cx,
                    ))
                    .child(self.render_named_shim_row(
                        XSIM_SHIM_SPEC,
                        self.shims.xsim_enabled,
                        tokens,
                        cx,
                    ))
                    .child(self.render_bare_shims_row(tokens, cx)),
            )
    }

    fn render_named_shim_row(
        &self,
        spec: NamedShimSpec,
        checked: bool,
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
            .checked(checked)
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
            BARE_SHIMS_DESC_PREFIX,
            &bin_display,
            "",
            &self.typography.mono_family,
            tokens,
        );
        let control = Switch::new("toggle-bare-shims")
            .checked(self.shims.bare_shims_enabled)
            .accessibility_label(BARE_SHIMS_A11Y_LABEL)
            .on_change(cx.listener(|this, checked: &bool, window, cx| {
                this.toggle_bare_shims(*checked, window, cx);
            }))
            .into_any_element();
        cupertino_settings_row_custom(BARE_SHIMS_TITLE, desc, control, false, tokens)
    }

    fn render_mcp_and_hub_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let mcp_json = String::from(mcp_client_config_json());
        let hub_cmd = build_hub_cli_snippet(self.tools_ui.hub_mode);
        let mut group = cupertino_settings_group(tokens)
            .child(cupertino_settings_row(
                "MCP client config",
                "Paste into Claude, Cursor, or any stdio MCP host",
                tools_copy_button(
                    ToolsCopySpec {
                        id: "tools-copy-mcp-config",
                        label: "Copy Config",
                        toast_title: "MCP Config",
                        toast_message: "Copied stdio MCP configuration JSON to clipboard.",
                        value: mcp_json.clone(),
                        disabled: false,
                    },
                    tokens,
                    cx,
                ),
                false,
                tokens,
            ))
            .child(render_mcp_config_preview(
                mcp_json,
                self.typography.mono_family.clone(),
                tokens,
            ))
            .child(cupertino_settings_row(
                "Browser Hub & HTTP MCP",
                "Run a local HTTP server bound to loopback by default",
                render_hub_mode_bar(self.tools_ui.hub_mode, tokens, cx).into_any_element(),
                false,
                tokens,
            ))
            .child(self.render_hub_command_well(hub_cmd, tokens, cx))
            .child(self.render_schema_catalog_row(tokens, cx));

        if self.tools_ui.catalog_disclosure == CatalogDisclosure::Expanded {
            group = group.child(self.render_schema_catalog_body(tokens, cx));
        }

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("AI Agents & Browser Hub", tokens))
            .child(group)
    }

    fn render_hub_command_well(
        &self,
        hub_cmd: String,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let hint = hub_cli_hint(self.tools_ui.hub_mode);
        div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .px_4()
            .pb(px(12.))
            .border_b_1()
            .border_color(tokens.separator)
            .child(command_drawer_well(
                hub_cmd.clone(),
                self.typography.mono_family.clone(),
                tools_copy_button(
                    ToolsCopySpec {
                        id: "tools-copy-hub-cmd",
                        label: "Copy Command",
                        toast_title: "Browser Hub",
                        toast_message: "Copied xtoolbox hub command to clipboard.",
                        value: hub_cmd,
                        disabled: false,
                    },
                    tokens,
                    cx,
                ),
                tokens,
            ))
            .when_some(hint, |this, text| {
                this.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(tokens.label_secondary)
                        .child(text),
                )
            })
    }

    fn render_schema_catalog_row(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let refreshing = self.tools_ui.busy == Some(ToolsMcpBusy::Refreshing);
        let any_busy = self.tools_ui.busy.is_some();
        let expanded = self.tools_ui.catalog_disclosure == CatalogDisclosure::Expanded;
        let status_subtitle = match self.tools_ui.snapshot.as_ref().map(|snap| &snap.schema) {
            None => String::from("Loading available tools…"),
            Some(Ok(schema)) => {
                let word = if schema.count == 1 { "tool" } else { "tools" };
                format!("{} {word} available to AI agents", schema.count)
            }
            Some(Err(err)) => format!("Could not load schema catalog: {err}"),
        };

        let controls = div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .child(
                cupertino_button(
                    "tools-refresh-catalog",
                    CupertinoButtonLabel::Text(if refreshing {
                        "Refreshing…"
                    } else {
                        "Refresh"
                    }),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    any_busy,
                    tokens,
                )
                .when(!any_busy, |btn| {
                    btn.on_click(cx.listener(|this, _, _, cx| {
                        this.trigger_tools_refresh(true, cx);
                    }))
                }),
            )
            .child(
                cupertino_button(
                    "tools-toggle-catalog",
                    CupertinoButtonLabel::Text(if expanded { "Hide Tools" } else { "Show Tools" }),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    false,
                    tokens,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.tools_ui.catalog_disclosure = match this.tools_ui.catalog_disclosure {
                        CatalogDisclosure::Collapsed => CatalogDisclosure::Expanded,
                        CatalogDisclosure::Expanded => CatalogDisclosure::Collapsed,
                    };
                    cx.notify();
                })),
            );

        cupertino_settings_row(
            "Available MCP Tools",
            &status_subtitle,
            controls.into_any_element(),
            expanded,
            tokens,
        )
    }

    fn render_schema_catalog_body(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let mut container = div()
            .flex()
            .flex_col()
            .gap_3()
            .px_4()
            .py(px(12.))
            .bg(tokens.inset)
            .child(render_schema_filter_bar(
                self.tools_ui.schema_filter,
                tokens,
                cx,
            ));

        match self.tools_ui.snapshot.as_ref().map(|snap| &snap.schema) {
            None => container.child(metadata_row(
                "Catalog",
                "Loading available tools…",
                false,
                tokens,
            )),
            Some(Err(err)) => container.child(cupertino_inline_error(
                err.clone(),
                self.icons.icon(AppIcon::Error, true),
                tokens,
            )),
            Some(Ok(schema)) => {
                let matching =
                    filter_schema_commands(&schema.commands, self.tools_ui.schema_filter);
                if matching.is_empty() {
                    container = container.child(metadata_row(
                        "Matches",
                        "No tools registered in this category.",
                        false,
                        tokens,
                    ));
                } else {
                    let total = matching.len();
                    for (idx, cmd) in matching.into_iter().enumerate() {
                        container = container.child(render_schema_command_row(
                            cmd,
                            idx + 1 < total,
                            &self.typography.mono_family,
                            tokens,
                        ));
                    }
                }
                container
            }
        }
    }

    fn render_symbolicator_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let busy = self.tools_ui.busy.is_some();
        let running = self.tools_ui.busy == Some(ToolsMcpBusy::Symbolicating);
        let has_ips = self.tools_ui.ips_path.is_some();
        let ips_label = self
            .tools_ui
            .ips_path
            .as_deref()
            .map_or_else(|| String::from("No .ips report selected"), display_filename);
        let bins_label = format_binaries_summary(&self.tools_ui.binary_paths);
        let cli_cmd = build_symbolicate_cli_snippet(
            self.tools_ui.ips_path.as_deref(),
            &self.tools_ui.binary_paths,
        );

        let mut card = cupertino_settings_group(tokens)
            .child(cupertino_settings_row(
                "Crash report (.ips)",
                &ips_label,
                render_ips_picker_controls(has_ips, busy, tokens, cx).into_any_element(),
                true,
                tokens,
            ))
            .child(cupertino_settings_row(
                "Mach-O binaries (optional)",
                &bins_label,
                render_binary_picker_controls(&self.tools_ui.binary_paths, busy, tokens, cx)
                    .into_any_element(),
                true,
                tokens,
            ))
            .child(cupertino_settings_row(
                "Local symbolication",
                "Finds function names in the binaries. A .dSYM next to a binary or its .app adds source lines.",
                render_symbolicate_cta(running, busy || !has_ips, tokens, cx).into_any_element(),
                true,
                tokens,
            ));

        if let Some(outcome) = self.tools_ui.symbolicate_outcome.as_ref() {
            card = card.child(self.render_symbolication_outcome(outcome, tokens, cx));
        }

        card = card.child(div().px_4().py(px(12.)).child(command_drawer_well(
            cli_cmd.clone(),
            self.typography.mono_family.clone(),
            tools_copy_button(
                ToolsCopySpec {
                    id: "tools-copy-symbolicate-cmd",
                    label: "Copy Command",
                    toast_title: "Crash Symbolicator",
                    toast_message: "Copied symbolicate CLI command to clipboard.",
                    value: cli_cmd,
                    disabled: !has_ips,
                },
                tokens,
                cx,
            ),
            tokens,
        )));

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Crash Log Symbolicator (.ips)", tokens))
            .child(card)
    }

    fn render_symbolication_outcome(
        &self,
        outcome: &Result<IpsSymbolicationReport, String>,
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
            Ok(report) => {
                render_symbolication_report_block(report, &self.typography.mono_family, tokens, cx)
            }
        }
    }

    fn render_device_lldb_section(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let is_macos = self.setup_ui.host_probe.is_macos;
        let device_mode = effective_device_cli_mode(self.tools_ui.device_cli_mode, is_macos);
        let device_cmd = build_device_cli_snippet(device_mode);
        let body = match self.tools_ui.snapshot.as_ref().map(|snap| &snap.usb) {
            None => div().px_4().child(metadata_row(
                "USB Status",
                "Checking local usbmuxd and device readiness…",
                true,
                tokens,
            )),
            Some(Err(err)) => div()
                .p_4()
                .border_b_1()
                .border_color(tokens.separator)
                .child(cupertino_inline_error(
                    err.clone(),
                    self.icons.icon(AppIcon::Error, true),
                    tokens,
                )),
            Some(Ok(usb)) => render_usb_readiness_block(usb, is_macos, tokens),
        };

        let group = cupertino_settings_group(tokens)
            .child(body)
            .child(cupertino_settings_row(
                "Device & debugger CLI",
                device_cli_row_description(is_macos),
                render_device_mode_bar(device_mode, is_macos, tokens, cx).into_any_element(),
                false,
                tokens,
            ))
            .child(self.render_device_command_well(device_mode, device_cmd, tokens, cx));

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Physical Device & LLDB", tokens))
            .child(group)
    }

    fn render_device_command_well(
        &self,
        device_mode: DeviceCliMode,
        device_cmd: String,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let hint = device_cli_hint(device_mode);
        div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .px_4()
            .pb(px(12.))
            .child(command_drawer_well(
                device_cmd.clone(),
                self.typography.mono_family.clone(),
                tools_copy_button(
                    ToolsCopySpec {
                        id: "tools-copy-device-cmd",
                        label: "Copy Command",
                        toast_title: "Device CLI",
                        toast_message: "Copied device workflow command to clipboard.",
                        value: device_cmd,
                        disabled: false,
                    },
                    tokens,
                    cx,
                ),
                tokens,
            ))
            .when_some(hint, |this, text| {
                this.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(tokens.label_secondary)
                        .child(text),
                )
            })
    }

    fn render_host_diagnostics_section(
        &self,
        snap: &DaemonShellSnapshot,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let fallback_doctor = &snap.doctor;
        let doctor_err = self
            .tools_ui
            .snapshot
            .as_ref()
            .and_then(|snap| snap.doctor.as_ref().err());
        let report = self
            .tools_ui
            .snapshot
            .as_ref()
            .and_then(|snap| snap.doctor.as_ref().ok())
            .unwrap_or(fallback_doctor);
        let report_text = format_doctor_report_text(
            report,
            &DoctorReportContext {
                desktop_version: env!("CARGO_PKG_VERSION"),
                cli_version: &snap.status.version,
                data_dir: self.launch.paths.data_dir(),
            },
        );
        let header_controls = self.render_doctor_header_controls(report_text, tokens, cx);

        let mut group = cupertino_settings_group(tokens).child(cupertino_settings_row(
            "Host target",
            &format_host_target(&report.os, &report.arch),
            header_controls.into_any_element(),
            true,
            tokens,
        ));

        if let Some(err) = doctor_err {
            group = group.child(
                div()
                    .px_4()
                    .py(px(10.))
                    .border_b_1()
                    .border_color(tokens.separator)
                    .child(cupertino_inline_error(
                        format_doctor_refresh_error(err),
                        self.icons.icon(AppIcon::Error, true),
                        tokens,
                    )),
            );
        }

        group = group.child(div().px_4().child(render_doctor_summary_pills(
            report,
            doctor_err.is_some(),
            tokens,
        )));

        let total = report.checks.len();
        for (idx, check) in report.checks.iter().enumerate() {
            group = group.child(render_doctor_check_row(check, idx + 1 < total, tokens));
        }

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_heading("Host Diagnostics", tokens))
            .child(group)
    }

    fn render_doctor_header_controls(
        &self,
        report_text: String,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let refreshing = self.tools_ui.busy == Some(ToolsMcpBusy::Refreshing);
        let any_busy = self.tools_ui.busy.is_some();
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .child(tools_copy_button(
                ToolsCopySpec {
                    id: "tools-copy-doctor",
                    label: "Copy Report",
                    toast_title: "Host Diagnostics",
                    toast_message: "Copied diagnostic report to clipboard.",
                    value: report_text,
                    disabled: false,
                },
                tokens,
                cx,
            ))
            .child(
                cupertino_button(
                    "tools-rerun-doctor",
                    CupertinoButtonLabel::Text(if refreshing {
                        "Checking…"
                    } else {
                        "Re-run Checks"
                    }),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    any_busy,
                    tokens,
                )
                .when(!any_busy, |btn| {
                    btn.on_click(cx.listener(|this, _, _, cx| {
                        this.trigger_tools_refresh(true, cx);
                    }))
                }),
            )
    }
}

fn render_tools_service_card(
    offline: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let (title, detail) = tools_service_card_copy(offline);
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
                        "tools-service-retry",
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

fn render_hub_mode_bar(
    current: HubCliMode,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut bar = cupertino_segmented_bar(tokens);
    for (id, label, mode) in [
        ("tools-hub-loopback", "Loopback", HubCliMode::Loopback),
        ("tools-hub-token", "Token Auth", HubCliMode::TokenAuth),
    ] {
        let active = current == mode;
        bar = bar.child(
            cupertino_segment_button(id, label, active, tokens).when(!active, |btn| {
                btn.on_click(cx.listener(move |this, _, _, cx| {
                    this.tools_ui.hub_mode = mode;
                    cx.notify();
                }))
            }),
        );
    }
    bar
}

fn render_schema_filter_bar(
    current: SchemaCategoryFilter,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut bar = div().flex().flex_wrap().items_center().gap_1();
    for (filter, id, label) in SchemaCategoryFilter::ALL_FILTERS {
        let active = current == filter;
        bar = bar.child(
            cupertino_segment_button(id, label, active, tokens).when(!active, |btn| {
                btn.on_click(cx.listener(move |this, _, _, cx| {
                    this.tools_ui.schema_filter = filter;
                    cx.notify();
                }))
            }),
        );
    }
    bar
}

fn render_schema_command_row(
    cmd: &SchemaCommandSummary,
    show_divider: bool,
    mono_family: &str,
    tokens: &CupertinoTokens,
) -> Div {
    let (badge_label, badge_color): (&str, Hsla) = if cmd.destructive {
        ("Destructive", tokens.err)
    } else if cmd.read_only {
        ("Read-only", tokens.ok)
    } else {
        ("Action", tokens.label_secondary)
    };

    div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .py(px(6.))
        .when(show_divider, |this| {
            this.border_b_1().border_color(tokens.separator)
        })
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(mono_code_chip(
                            cmd.mcp_tool.clone(),
                            mono_family.to_owned().into(),
                            tokens,
                        ))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(tokens.label_secondary)
                                .child(cmd.category.clone()),
                        ),
                )
                .child(cupertino_pill(badge_label, badge_color, tokens)),
        )
        .child(
            div()
                .text_size(px(12.))
                .line_height(px(16.))
                .text_color(tokens.label_secondary)
                .child(sanitize_catalog_summary(&cmd.summary)),
        )
}

fn render_ips_picker_controls(
    has_ips: bool,
    busy: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap_2()
        .when(has_ips, |this| {
            this.child(
                cupertino_button(
                    "tools-clear-ips",
                    CupertinoButtonLabel::Text("Clear"),
                    CupertinoButtonVariant::Borderless,
                    CupertinoButtonSize::Medium,
                    busy,
                    tokens,
                )
                .when(!busy, |btn| {
                    btn.on_click(cx.listener(|this, _, _, cx| {
                        this.tools_ui.ips_path = None;
                        this.invalidate_symbolication_result();
                        cx.notify();
                    }))
                }),
            )
        })
        .child(
            cupertino_button(
                "tools-pick-ips",
                CupertinoButtonLabel::Text("Choose .ips…"),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                busy,
                tokens,
            )
            .when(!busy, |btn| {
                btn.on_click(cx.listener(|this, _, window, cx| {
                    this.spawn_tools_picker(ToolsPickerSlot::IpsReport, window, cx);
                }))
            }),
        )
}

fn render_binary_picker_controls(
    binaries: &[PathBuf],
    busy: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let at_limit = binaries.len() >= SYMBOLICATE_BINARIES_MAX;
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap_2()
        .when(!binaries.is_empty(), |this| {
            this.child(
                cupertino_button(
                    "tools-clear-binaries",
                    CupertinoButtonLabel::Text("Clear"),
                    CupertinoButtonVariant::Borderless,
                    CupertinoButtonSize::Medium,
                    busy,
                    tokens,
                )
                .when(!busy, |btn| {
                    btn.on_click(cx.listener(|this, _, _, cx| {
                        this.tools_ui.binary_paths.clear();
                        this.invalidate_symbolication_result();
                        cx.notify();
                    }))
                }),
            )
        })
        .child(
            cupertino_button(
                "tools-add-binary",
                CupertinoButtonLabel::Text("Add Binary…"),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                busy || at_limit,
                tokens,
            )
            .when(!busy && !at_limit, |btn| {
                btn.on_click(cx.listener(|this, _, window, cx| {
                    this.spawn_tools_picker(ToolsPickerSlot::MachoBinary, window, cx);
                }))
            }),
        )
}

fn render_symbolicate_cta(
    running: bool,
    disabled: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> impl IntoElement {
    cupertino_button(
        "tools-run-symbolicate",
        CupertinoButtonLabel::Text(if running {
            "Symbolicating…"
        } else {
            "Symbolicate"
        }),
        CupertinoButtonVariant::Filled,
        CupertinoButtonSize::Large,
        disabled,
        tokens,
    )
    .when(!disabled, |btn| {
        btn.on_click(cx.listener(|this, _, window, cx| {
            this.trigger_symbolicate(window, cx);
        }))
    })
}

fn render_symbolication_header_pills(
    report: &IpsSymbolicationReport,
    tokens: &CupertinoTokens,
) -> Div {
    let total = report.faulting_thread_frames.len();
    let resolved = count_resolved_frames(report);
    let resolved_color = if total == 0 {
        tokens.label_secondary
    } else if resolved == total {
        tokens.ok
    } else {
        tokens.warn
    };
    let mut header_pills = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_2()
        .child(cupertino_pill(
            format!("{} {}", report.app_name, report.app_version),
            tokens.ok,
            tokens,
        ))
        .child(cupertino_pill(
            report.bundle_id.clone(),
            tokens.label_secondary,
            tokens,
        ))
        .child(cupertino_pill(
            format!("{resolved}/{total} resolved"),
            resolved_color,
            tokens,
        ));
    if let Some(exc) = &report.exception {
        let detail = exc.signal.as_deref().map_or_else(
            || exc.exception_type.clone(),
            |sig| format!("{} ({sig})", exc.exception_type),
        );
        header_pills = header_pills.child(cupertino_pill(detail, tokens.warn, tokens));
    }
    header_pills
}

fn format_symbolication_warnings_preview(warnings: &[String]) -> String {
    const WARNINGS_PREVIEW_MAX: usize = 3;
    let preview: Vec<&str> = warnings
        .iter()
        .take(WARNINGS_PREVIEW_MAX)
        .map(String::as_str)
        .collect();
    if warnings.len() > WARNINGS_PREVIEW_MAX {
        let extra = warnings.len().saturating_sub(WARNINGS_PREVIEW_MAX);
        format!("{} (+{extra} more in copied report)", preview.join(" · "))
    } else {
        preview.join(" · ")
    }
}

fn render_symbolication_report_block(
    report: &IpsSymbolicationReport,
    mono_family: &str,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut block = div()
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
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .child(render_symbolication_header_pills(report, tokens))
                .child(tools_copy_button(
                    ToolsCopySpec {
                        id: "tools-copy-backtrace",
                        label: "Copy Backtrace",
                        toast_title: "Crash Symbolicator",
                        toast_message: "Copied symbolicated backtrace to clipboard.",
                        value: format_symbolication_backtrace_text(report),
                        disabled: false,
                    },
                    tokens,
                    cx,
                )),
        );

    if !report.warnings.is_empty() {
        block = block.child(
            div()
                .text_size(px(11.5))
                .line_height(px(16.))
                .text_color(tokens.warn)
                .child(format_symbolication_warnings_preview(&report.warnings)),
        );
    }

    block.child(render_backtrace_frames_well(report, mono_family, tokens))
}

fn render_backtrace_frames_well(
    report: &IpsSymbolicationReport,
    mono_family: &str,
    tokens: &CupertinoTokens,
) -> Div {
    let mut lines: Vec<String> = report
        .faulting_thread_frames
        .iter()
        .take(BACKTRACE_PREVIEW_FRAMES_MAX)
        .map(format_symbolicated_frame_line)
        .collect();
    if lines.is_empty() {
        lines.push(String::from(
            "No faulting thread frames present in crash report.",
        ));
    } else if report.faulting_thread_frames.len() > BACKTRACE_PREVIEW_FRAMES_MAX {
        let hidden = report
            .faulting_thread_frames
            .len()
            .saturating_sub(BACKTRACE_PREVIEW_FRAMES_MAX);
        lines.push(format!(
            "… +{hidden} more frames (use Copy Backtrace for the full report)"
        ));
    }
    if !report.loaded_binary_uuids.is_empty() {
        let uuids: Vec<String> = report
            .loaded_binary_uuids
            .iter()
            .take(4)
            .map(|uuid| short_uuid_prefix(uuid))
            .collect();
        let extra = report.loaded_binary_uuids.len().saturating_sub(4);
        let suffix = if extra > 0 {
            format!(" (+{extra} more)")
        } else {
            String::new()
        };
        lines.push(format!("Loaded LC_UUIDs: {}{suffix}", uuids.join(", ")));
    }

    div()
        .w_full()
        .rounded(px(8.))
        .bg(tokens.panel)
        .border_1()
        .border_color(tokens.separator)
        .px_3()
        .py(px(8.))
        .font_family(mono_family.to_owned())
        .text_size(px(11.5))
        .line_height(px(16.))
        .text_color(tokens.label)
        .child(lines.join("\n"))
}

fn render_usb_readiness_block(
    usb: &DeviceWorkflowReport,
    is_macos: bool,
    tokens: &CupertinoTokens,
) -> Div {
    let (pill_label, pill_color) = if is_macos {
        ("macOS Native Device Support", tokens.ok)
    } else if usb.ready {
        ("USB Ready (usbmuxd Active)", tokens.ok)
    } else if usb.usbmuxd_ready {
        ("usbmuxd Installed · Socket Inactive", tokens.warn)
    } else {
        ("usbmuxd Not Detected", tokens.warn)
    };

    let mut card = div()
        .flex()
        .flex_col()
        .gap_2()
        .px_4()
        .py(px(12.))
        .border_b_1()
        .border_color(tokens.separator)
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(cupertino_pill(pill_label, pill_color, tokens))
                .child(cupertino_pill(
                    format_usb_mode_label(&usb.mode),
                    tokens.label_secondary,
                    tokens,
                )),
        );

    if let Some(sock) = &usb.usbmuxd_socket {
        card = card.child(metadata_row(
            "usbmuxd Socket",
            sock.display().to_string(),
            true,
            tokens,
        ));
    }

    let subcopy = if is_macos {
        "macOS includes native device support and Xcode's LLDB debugger. Copy a deployment plan command below for USB or Tailscale devices."
    } else {
        usb.ios26_wireless_limitation.as_str()
    };
    card = card.child(
        div()
            .text_size(px(11.5))
            .line_height(px(16.))
            .text_color(tokens.label_secondary)
            .child(subcopy.to_owned()),
    );

    if !is_macos && !usb.notes.is_empty() {
        card = card.child(
            div()
                .text_size(px(11.5))
                .line_height(px(16.))
                .text_color(tokens.warn)
                .child(usb.notes.join(" · ")),
        );
    }
    card
}

fn render_device_mode_bar(
    current: DeviceCliMode,
    is_macos: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut bar = cupertino_segmented_bar(tokens);
    for (id, label, mode) in device_cli_mode_options(is_macos) {
        let active = current == mode;
        bar = bar.child(
            cupertino_segment_button(id, label, active, tokens).when(!active, |btn| {
                btn.on_click(cx.listener(move |this, _, _, cx| {
                    this.tools_ui.device_cli_mode = mode;
                    cx.notify();
                }))
            }),
        );
    }
    bar
}

fn render_doctor_summary_pills(
    report: &DoctorReport,
    is_stale: bool,
    tokens: &CupertinoTokens,
) -> Div {
    let mut ok_count = 0_u64;
    let mut warn_count = 0_u64;
    let mut fail_count = 0_u64;
    for check in &report.checks {
        match check.status {
            CheckStatus::Ok => ok_count += 1,
            CheckStatus::Warn => warn_count += 1,
            CheckStatus::Fail => fail_count += 1,
        }
    }
    let warn_word = if warn_count == 1 {
        "Warning"
    } else {
        "Warnings"
    };

    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_2()
        .py(px(8.))
        .border_b_1()
        .border_color(tokens.separator)
        .child(cupertino_pill(
            format!("{ok_count} Passed"),
            tokens.ok,
            tokens,
        ))
        .when(warn_count > 0, |this| {
            this.child(cupertino_pill(
                format!("{warn_count} {warn_word}"),
                tokens.warn,
                tokens,
            ))
        })
        .when(fail_count > 0, |this| {
            this.child(cupertino_pill(
                format!("{fail_count} Failed"),
                tokens.err,
                tokens,
            ))
        })
        .when(is_stale, |this| {
            this.child(cupertino_pill("Stale", tokens.warn, tokens))
        })
}

fn render_doctor_check_row(
    check: &DoctorCheck,
    show_divider: bool,
    tokens: &CupertinoTokens,
) -> Div {
    let (badge, color) = match check.status {
        CheckStatus::Ok => ("OK", tokens.ok),
        CheckStatus::Warn => ("Warn", tokens.warn),
        CheckStatus::Fail => ("Fail", tokens.err),
    };
    div()
        .flex()
        .items_start()
        .justify_between()
        .gap_3()
        .px_4()
        .py(px(10.))
        .when(show_divider, |this| {
            this.border_b_1().border_color(tokens.separator)
        })
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(2.))
                .min_w_0()
                .flex_1()
                .child(
                    div()
                        .text_size(px(12.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(tokens.label)
                        .child(check.summary.clone()),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(16.))
                        .text_color(tokens.label_secondary)
                        .child(check.detail.clone()),
                ),
        )
        .child(cupertino_pill(badge, color, tokens))
}

fn tools_copy_button(
    spec: ToolsCopySpec,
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

/// Returns the canonical stdio MCP client configuration emitted by `xtoolbox mcp --print-config`.
#[must_use]
pub(crate) fn mcp_client_config_json() -> &'static str {
    concat!(
        "{\n",
        "  \"mcpServers\": {\n",
        "    \"xtoolbox\": {\n",
        "      \"command\": \"xtoolbox\",\n",
        "      \"args\": [\n",
        "        \"mcp\"\n",
        "      ]\n",
        "    }\n",
        "  }\n",
        "}"
    )
}

/// Builds a shell-safe `xtoolbox hub` invocation snippet.
#[must_use]
pub(crate) fn build_hub_cli_snippet(mode: HubCliMode) -> String {
    match mode {
        HubCliMode::Loopback => format!("xtoolbox hub --bind {DEFAULT_HUB_BIND}"),
        HubCliMode::TokenAuth => {
            format!("xtoolbox hub --bind {DEFAULT_HUB_BIND} --token-env XTOOLBOX_HUB_TOKEN")
        }
    }
}

/// Builds a shell-safe `xtoolbox lldb-setup` or `xtoolbox device` command snippet.
#[must_use]
pub(crate) fn build_device_cli_snippet(mode: DeviceCliMode) -> String {
    match mode {
        DeviceCliMode::LldbShadow => String::from("xtoolbox lldb-setup --json"),
        DeviceCliMode::UsbPlan => String::from("xtoolbox device usb --json"),
        DeviceCliMode::TailnetPlan => {
            format!("xtoolbox device tailnet {TAILNET_ADDRESS_PLACEHOLDER} --json")
        }
    }
}

/// Builds a shell-safe `xtoolbox symbolicate` command snippet without lossy non-UTF-8 display.
#[must_use]
pub(crate) fn build_symbolicate_cli_snippet(report: Option<&Path>, binaries: &[PathBuf]) -> String {
    let report_arg = report
        .and_then(|path| path.to_str())
        .map_or_else(|| String::from("./Crash.ips"), shell_quote_arg);
    let mut parts = vec![String::from("xtoolbox symbolicate"), report_arg];
    for bin_path in binaries {
        if let Some(raw) = bin_path.to_str() {
            parts.push(String::from("--binary"));
            parts.push(shell_quote_arg(raw));
        }
    }
    parts.push(String::from("--json"));
    parts.join(" ")
}

/// Filters `schema.list` entries by [`SchemaCategoryFilter`].
#[must_use]
pub(crate) fn filter_schema_commands(
    commands: &[SchemaCommandSummary],
    filter: SchemaCategoryFilter,
) -> Vec<&SchemaCommandSummary> {
    let Some(category_key) = filter.as_category_key() else {
        return commands.iter().collect();
    };
    commands
        .iter()
        .filter(|cmd| cmd.category.eq_ignore_ascii_case(category_key))
        .collect()
}

/// Formats a complete copyable plain-text summary of a symbolicated `.ips` crash report.
#[must_use]
pub(crate) fn format_symbolication_backtrace_text(report: &IpsSymbolicationReport) -> String {
    let mut lines = vec![format!(
        "{} {} ({}) · {}",
        report.app_name, report.app_version, report.bundle_id, report.os_version
    )];
    if let Some(exc) = &report.exception {
        let mut desc = format!("Exception: {}", exc.exception_type);
        if let Some(sig) = &exc.signal {
            desc.push_str(" (");
            desc.push_str(sig);
            desc.push(')');
        }
        if let Some(sub) = &exc.subtype {
            desc.push_str(" — ");
            desc.push_str(sub);
        }
        lines.push(desc);
    }
    for frame in &report.faulting_thread_frames {
        lines.push(format_symbolicated_frame_line(frame));
    }
    if !report.last_exception_backtrace.is_empty() {
        lines.push(String::from("Last Exception Backtrace:"));
        for frame in &report.last_exception_backtrace {
            lines.push(format_symbolicated_frame_line(frame));
        }
    }
    if !report.warnings.is_empty() {
        lines.push(format!("Warnings: {}", report.warnings.join("; ")));
    }
    lines.join("\n")
}

/// Counts faulting-thread frames whose symbol resolved locally or came pre-symbolicated.
#[must_use]
pub(crate) fn count_resolved_frames(report: &IpsSymbolicationReport) -> usize {
    report
        .faulting_thread_frames
        .iter()
        .filter(|frame| {
            matches!(
                frame.source,
                FrameSymbolSource::AlreadySymbolicated | FrameSymbolSource::ResolvedLocally
            )
        })
        .count()
}

/// Formats the symbolication completion toast without overclaiming unresolved frames.
#[must_use]
pub(crate) fn format_symbolication_toast(report: &IpsSymbolicationReport) -> String {
    let total = report.faulting_thread_frames.len();
    if total == 0 {
        return format!(
            "Parsed crash report for {} (0 faulting frames).",
            report.app_name
        );
    }
    let resolved = count_resolved_frames(report);
    let word = if total == 1 { "frame" } else { "frames" };
    format!(
        "Processed {total} {word} for {} ({resolved}/{total} resolved).",
        report.app_name
    )
}

/// Prepends `frame_index` cleanly before backend `SymbolicatedFrame::rendered` text.
#[must_use]
pub(crate) fn format_symbolicated_frame_line(frame: &SymbolicatedFrame) -> String {
    format!("{:<3} {}", frame.frame_index, frame.rendered)
}

/// Maps backend `device.usb` wire mode literals into clean UI pill labels.
#[must_use]
pub(crate) fn format_usb_mode_label(raw_mode: &str) -> String {
    match raw_mode {
        "plan_only" => String::from("Deployment Plan"),
        other => other.to_owned(),
    }
}

/// Replaces internal `daemon` terminology inside `schema.list` summaries cleanly.
#[must_use]
pub(crate) fn sanitize_catalog_summary(raw: &str) -> String {
    raw.replace("Daemon", "Background Service")
        .replace("daemon", "background service")
}

/// Formats the inline banner displayed above preserved diagnostics when a re-run fails.
#[must_use]
pub(crate) fn format_doctor_refresh_error(err: &str) -> String {
    format!("Could not refresh host diagnostics ({err}). Showing last known results below.")
}

/// Returns a shell-setup hint when `HubCliMode::TokenAuth` is selected.
#[must_use]
pub(crate) const fn hub_cli_hint(mode: HubCliMode) -> Option<&'static str> {
    match mode {
        HubCliMode::Loopback => None,
        HubCliMode::TokenAuth => Some("Export XTOOLBOX_HUB_TOKEN in your shell before running."),
    }
}

/// Returns an address replacement note when `DeviceCliMode::TailnetPlan` is selected.
#[must_use]
pub(crate) const fn device_cli_hint(mode: DeviceCliMode) -> Option<&'static str> {
    match mode {
        DeviceCliMode::TailnetPlan => Some(
            "Replace <device-tailscale-ip> with your iOS device's Tailscale address before running.",
        ),
        DeviceCliMode::LldbShadow | DeviceCliMode::UsbPlan => None,
    }
}

/// Desktop and data-folder context included in the copyable host diagnostic report.
pub(crate) struct DoctorReportContext<'a> {
    /// Desktop app version (`CARGO_PKG_VERSION`).
    pub desktop_version: &'a str,
    /// Connected `xtoolbox CLI` background service version.
    pub cli_version: &'a str,
    /// Active `xtoolbox` data directory.
    pub data_dir: &'a Path,
}

/// Formats a complete copyable plain-text host diagnostic report from `doctor`.
#[must_use]
pub(crate) fn format_doctor_report_text(
    report: &DoctorReport,
    context: &DoctorReportContext<'_>,
) -> String {
    let mut lines = vec![
        String::from("xtoolbox host diagnostics"),
        format!("Desktop Version: {}", context.desktop_version),
        format!("xtoolbox CLI Version: {}", context.cli_version),
        format!("Data Directory: {}", context.data_dir.display()),
        format!(
            "Host Target: {}",
            format_host_target(&report.os, &report.arch)
        ),
    ];
    for check in &report.checks {
        let tag = match check.status {
            CheckStatus::Ok => "OK",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        };
        lines.push(format!(
            "[{tag}] {}: {} — {}",
            check.id, check.summary, check.detail
        ));
    }
    lines.join("\n")
}

/// Formats a `doctor` OS/arch pair as a human-readable host target (`Linux (x86_64)`).
#[must_use]
pub(crate) fn format_host_target(os: &str, arch: &str) -> String {
    let os_label = match os {
        "linux" => "Linux",
        "macos" => "macOS",
        other => other,
    };
    format!("{os_label} ({arch})")
}

/// Returns the title and detail shown while the background service is connecting or offline.
///
/// The offline copy never echoes the raw connection error, which can contain local socket paths.
#[must_use]
pub(crate) const fn tools_service_card_copy(offline: bool) -> (&'static str, &'static str) {
    if offline {
        (
            "Background Service Unavailable",
            "Connect the background service to run host diagnostics and view connected tools.",
        )
    } else {
        (
            "Connecting to Background Service…",
            "Waiting for the local service before loading developer tools and MCP.",
        )
    }
}

/// Returns the device CLI modes offered on this host; LLDB debug helpers are Linux-only.
#[must_use]
pub(crate) fn device_cli_mode_options(
    is_macos: bool,
) -> Vec<(&'static str, &'static str, DeviceCliMode)> {
    let mut options = Vec::with_capacity(3);
    if !is_macos {
        options.push(("tools-dev-lldb", "LLDB Helpers", DeviceCliMode::LldbShadow));
    }
    options.push(("tools-dev-usb", "USB Plan", DeviceCliMode::UsbPlan));
    options.push((
        "tools-dev-tailnet",
        "Tailnet Plan",
        DeviceCliMode::TailnetPlan,
    ));
    options
}

/// Maps a stored device CLI mode to one offered on this host (never LLDB helpers on macOS).
#[must_use]
pub(crate) fn effective_device_cli_mode(mode: DeviceCliMode, is_macos: bool) -> DeviceCliMode {
    if is_macos && mode == DeviceCliMode::LldbShadow {
        DeviceCliMode::UsbPlan
    } else {
        mode
    }
}

/// Returns the host-appropriate description for the device & debugger CLI row.
#[must_use]
pub(crate) const fn device_cli_row_description(is_macos: bool) -> &'static str {
    if is_macos {
        "Prepare deployment plan steps for USB or Tailscale devices"
    } else {
        "Set up LLDB debug helpers or prepare deployment plan steps for USB or Tailscale devices"
    }
}

fn format_binaries_summary(binaries: &[PathBuf]) -> String {
    if binaries.is_empty() {
        return String::from("None attached (unstripped Mach-O executables optional)");
    }
    let names: Vec<String> = binaries
        .iter()
        .take(2)
        .map(|path| display_filename(path))
        .collect();
    if binaries.len() == 1 {
        names.join("")
    } else if binaries.len() == 2 {
        names.join(", ")
    } else {
        format!("{} files ({}, …)", binaries.len(), names.join(", "))
    }
}

fn display_filename(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| path.display().to_string())
}

fn short_uuid_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= DIGEST_PREFIX_CHARS {
        trimmed.to_owned()
    } else {
        let prefix: String = trimmed.chars().take(DIGEST_PREFIX_CHARS).collect();
        format!("{prefix}…")
    }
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

fn render_mcp_config_preview(
    mcp_json: String,
    mono_family: SharedString,
    tokens: &CupertinoTokens,
) -> Div {
    div()
        .px_4()
        .pb(px(12.))
        .border_b_1()
        .border_color(tokens.separator)
        .child(
            div()
                .w_full()
                .rounded(px(8.))
                .bg(tokens.inset)
                .border_1()
                .border_color(tokens.separator)
                .px_3()
                .py(px(8.))
                .font_family(mono_family)
                .text_size(px(11.5))
                .line_height(px(16.))
                .text_color(tokens.label)
                .child(mcp_json),
        )
}

#[cfg(test)]
mod tests {
    use xtoolbox_core::dev_onboarding::IpsExceptionInfo;

    use super::*;

    #[test]
    fn tools_cli_snippets_and_mcp_config_are_valid_and_shell_safe() {
        let parsed: serde_json::Value = serde_json::from_str(mcp_client_config_json()).unwrap();
        assert_eq!(parsed["mcpServers"]["xtoolbox"]["command"], "xtoolbox");
        assert_eq!(parsed["mcpServers"]["xtoolbox"]["args"][0], "mcp");

        let snippets = [
            build_hub_cli_snippet(HubCliMode::Loopback),
            build_hub_cli_snippet(HubCliMode::TokenAuth),
            build_device_cli_snippet(DeviceCliMode::LldbShadow),
            build_device_cli_snippet(DeviceCliMode::UsbPlan),
            build_symbolicate_cli_snippet(None, &[]),
            build_symbolicate_cli_snippet(
                Some(Path::new("/tmp/My Crash.ips")),
                &[PathBuf::from("/tmp/App Bin/Runner")],
            ),
        ];
        for snippet in snippets {
            assert!(!snippet.contains(['<', '>']));
            assert!(!snippet.contains('\u{FFFD}'));
        }
        assert!(build_hub_cli_snippet(HubCliMode::TokenAuth).contains("--token-env"));
        let tailnet = build_device_cli_snippet(DeviceCliMode::TailnetPlan);
        assert_eq!(
            tailnet,
            "xtoolbox device tailnet <device-tailscale-ip> --json"
        );
        assert!(!tailnet.contains("100.64."));
        let hint = device_cli_hint(DeviceCliMode::TailnetPlan).unwrap();
        assert!(hint.contains(TAILNET_ADDRESS_PLACEHOLDER));
        assert_eq!(device_cli_hint(DeviceCliMode::UsbPlan), None);
    }

    #[test]
    fn device_cli_modes_hide_linux_lldb_helpers_on_macos_and_avoid_jargon() {
        let mac: Vec<DeviceCliMode> = device_cli_mode_options(true)
            .into_iter()
            .map(|(_, _, mode)| mode)
            .collect();
        assert_eq!(
            mac,
            vec![DeviceCliMode::UsbPlan, DeviceCliMode::TailnetPlan]
        );
        let linux = device_cli_mode_options(false);
        assert_eq!(linux.len(), 3);
        assert_eq!(linux[0].1, "LLDB Helpers");
        assert_eq!(
            effective_device_cli_mode(DeviceCliMode::LldbShadow, true),
            DeviceCliMode::UsbPlan
        );
        assert_eq!(
            effective_device_cli_mode(DeviceCliMode::LldbShadow, false),
            DeviceCliMode::LldbShadow
        );
        assert_eq!(
            effective_device_cli_mode(DeviceCliMode::TailnetPlan, true),
            DeviceCliMode::TailnetPlan
        );
        for is_macos in [true, false] {
            let desc = device_cli_row_description(is_macos);
            assert!(desc.contains("deployment plan steps"));
            for banned in ["shadow", "plan-only", "Plan Only"] {
                assert!(!desc.contains(banned), "device copy leaked '{banned}'");
            }
            for (_, label, _) in device_cli_mode_options(is_macos) {
                assert!(!label.contains("Shadow"));
            }
        }
        assert!(!device_cli_row_description(true).contains("LLDB"));
    }

    #[test]
    fn command_line_copy_is_plain_english_with_stable_switch_ids() {
        assert_eq!(XDEV_SHIM_SPEC.switch_id, "toggle-xdev-shim");
        assert_eq!(XSIM_SHIM_SPEC.switch_id, "toggle-xsim-shim");
        assert_eq!(XDEV_SHIM_SPEC.title, "xdev command");
        assert_eq!(XSIM_SHIM_SPEC.title, "xsim command");
        assert_eq!(
            XDEV_SHIM_SPEC.desc_prefix,
            "Make xdev available in Terminal in "
        );
        assert_eq!(
            XSIM_SHIM_SPEC.desc_prefix,
            "Make xsim simulator CLI available in "
        );
        assert_eq!(BARE_SHIMS_TITLE, "Direct toolchain commands");
        for copy in [
            XDEV_SHIM_SPEC.title,
            XDEV_SHIM_SPEC.desc_prefix,
            XDEV_SHIM_SPEC.a11y_label,
            XSIM_SHIM_SPEC.title,
            XSIM_SHIM_SPEC.desc_prefix,
            XSIM_SHIM_SPEC.a11y_label,
            BARE_SHIMS_TITLE,
            BARE_SHIMS_DESC_PREFIX,
            BARE_SHIMS_A11Y_LABEL,
        ] {
            let lower = copy.to_ascii_lowercase();
            for banned in ["sibling", "bare", "shim", "symlink"] {
                assert!(!lower.contains(banned), "'{copy}' leaked '{banned}'");
            }
        }
    }

    #[test]
    fn offline_service_copy_never_echoes_raw_socket_errors() {
        let (title, detail) = tools_service_card_copy(true);
        assert_eq!(title, "Background Service Unavailable");
        assert_eq!(
            detail,
            "Connect the background service to run host diagnostics and view connected tools."
        );
        for banned in ["rpc.sock", "STATE", "/", "os error"] {
            assert!(!detail.contains(banned));
        }
        let (connecting, _) = tools_service_card_copy(false);
        assert!(connecting.starts_with("Connecting"));
    }

    #[cfg(unix)]
    #[test]
    fn symbolicate_snippet_drops_non_utf8_paths_without_replacement_chars() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;

        let bad_report = PathBuf::from(OsString::from_vec(vec![
            b'/', b't', b'm', b'p', b'/', 0xff, b'.', b'i', b'p', b's',
        ]));
        let bad_bin = PathBuf::from(OsString::from_vec(vec![b'/', b't', b'm', b'p', b'/', 0xfe]));
        let snippet = build_symbolicate_cli_snippet(Some(&bad_report), &[bad_bin]);
        assert!(!snippet.contains('\u{FFFD}'));
        assert!(snippet.contains("./Crash.ips"));
        assert!(!snippet.contains("--binary"));
    }

    #[test]
    fn tools_file_picker_options_are_file_only_with_short_prompt() {
        let opts = path_prompt_options_for_tools_file();
        assert!(opts.files);
        assert!(!opts.directories);
        assert!(!opts.multiple);
        assert_eq!(opts.prompt.as_deref(), Some("Choose"));
    }

    #[test]
    fn schema_category_filter_matches_expected_entries() {
        let commands = vec![
            SchemaCommandSummary {
                id: String::from("symbolicate"),
                cli_command: String::from("xtoolbox symbolicate"),
                rpc_method: String::from("symbolicate"),
                mcp_tool: String::from("symbolicate"),
                category: String::from("toolbox"),
                summary: String::from("Symbolicate crash log"),
                read_only: true,
                destructive: false,
            },
            SchemaCommandSummary {
                id: String::from("sim.boot"),
                cli_command: String::from("xtoolbox simctl boot"),
                rpc_method: String::from("sim.boot"),
                mcp_tool: String::from("sim_boot"),
                category: String::from("simulator"),
                summary: String::from("Boot simulator"),
                read_only: false,
                destructive: false,
            },
        ];
        assert_eq!(
            filter_schema_commands(&commands, SchemaCategoryFilter::All).len(),
            2
        );
        let sim_only = filter_schema_commands(&commands, SchemaCategoryFilter::Simulator);
        assert_eq!(sim_only.len(), 1);
        assert_eq!(sim_only[0].mcp_tool, "sim_boot");
    }

    #[test]
    fn symbolication_metrics_and_backtrace_formatters_behave_cleanly() {
        let crash = IpsSymbolicationReport {
            app_name: String::from("Sample"),
            app_version: String::from("1.0"),
            bundle_id: String::from("dev.stackflip.Sample"),
            os_version: String::from("iOS 26.5"),
            incident_id: None,
            exception: Some(IpsExceptionInfo {
                exception_type: String::from("EXC_BAD_ACCESS"),
                signal: Some(String::from("SIGSEGV")),
                subtype: None,
            }),
            termination: None,
            thread_count: 1,
            thread_scope: String::from("faulting_only"),
            faulting_thread_index: Some(0),
            faulting_thread_frames: vec![
                SymbolicatedFrame {
                    frame_index: 0,
                    image_name: String::from("Sample"),
                    image_uuid: None,
                    image_offset: Some(16),
                    symbol: Some(String::from("main")),
                    symbol_offset: Some(0),
                    source_frames: Vec::new(),
                    source: FrameSymbolSource::ResolvedLocally,
                    rendered: String::from("Sample  main+0x0 [resolved locally]"),
                },
                SymbolicatedFrame {
                    frame_index: 1,
                    image_name: String::from("UIKitCore"),
                    image_uuid: None,
                    image_offset: Some(32),
                    symbol: None,
                    symbol_offset: None,
                    source_frames: Vec::new(),
                    source: FrameSymbolSource::MissingBinary,
                    rendered: String::from("UIKitCore  +0x20 [missing binary]"),
                },
            ],
            threads: Vec::new(),
            last_exception_backtrace: Vec::new(),
            loaded_binary_uuids: Vec::new(),
            warnings: vec![String::from("No local symbols for UIKitCore")],
        };
        assert_eq!(count_resolved_frames(&crash), 1);
        assert_eq!(
            format_symbolication_toast(&crash),
            "Processed 2 frames for Sample (1/2 resolved)."
        );
        let bt = format_symbolication_backtrace_text(&crash);
        assert!(bt.contains("EXC_BAD_ACCESS (SIGSEGV)"));
        assert!(bt.contains("0   Sample  main+0x0 [resolved locally]"));
        assert!(bt.contains("1   UIKitCore  +0x20 [missing binary]"));
        assert!(bt.contains("Warnings: No local symbols for UIKitCore"));
    }

    #[test]
    fn tools_ui_state_invalidation_and_helpers_behave_deterministically() {
        assert_eq!(
            ToolsMcpUiState::for_platform(false).device_cli_mode,
            DeviceCliMode::LldbShadow
        );
        let mut state = ToolsMcpUiState::for_platform(true);
        assert_eq!(state.device_cli_mode, DeviceCliMode::UsbPlan);
        state.ips_path = Some(PathBuf::from("/tmp/Crash.ips"));
        state.binary_paths.push(PathBuf::from("/tmp/Runner"));
        state.schema_filter = SchemaCategoryFilter::Simulator;
        state.busy = Some(ToolsMcpBusy::Refreshing);
        state.symbolicate_outcome = Some(Err(String::from("old")));
        state.invalidate_for_daemon_reconnect();
        assert_eq!(state.refresh_generation, 1);
        assert_eq!(state.symbolicate_generation, 1);
        assert!(state.busy.is_none());
        assert!(state.snapshot.is_none());
        assert!(state.symbolicate_outcome.is_none());
        assert_eq!(state.ips_path.as_deref(), Some(Path::new("/tmp/Crash.ips")));
        assert_eq!(state.binary_paths.len(), 1);
        assert_eq!(state.schema_filter, SchemaCategoryFilter::Simulator);

        assert_eq!(format_usb_mode_label("plan_only"), "Deployment Plan");
        assert_eq!(format_usb_mode_label("usb"), "usb");
        assert_eq!(
            sanitize_catalog_summary("Stop RPC daemon"),
            "Stop RPC background service"
        );
        assert!(format_doctor_refresh_error("offline").contains("last known results"));

        let doc = DoctorReport {
            ok: false,
            os: String::from("linux"),
            arch: String::from("x86_64"),
            checks: vec![DoctorCheck {
                id: String::from("fuse"),
                status: CheckStatus::Warn,
                summary: String::from("/dev/fuse present"),
                detail: String::from("ok"),
            }],
        };
        let text = format_doctor_report_text(
            &doc,
            &DoctorReportContext {
                desktop_version: "0.3.0",
                cli_version: "0.3.1",
                data_dir: Path::new("/tmp/xtoolbox-data"),
            },
        );
        assert!(text.contains("[WARN] fuse: /dev/fuse present"));
        assert!(text.contains("Desktop Version: 0.3.0"));
        assert!(text.contains("xtoolbox CLI Version: 0.3.1"));
        assert!(text.contains("Data Directory: /tmp/xtoolbox-data"));
        assert!(text.contains("Host Target: Linux (x86_64)"));
        assert_eq!(format_host_target("macos", "aarch64"), "macOS (aarch64)");
        assert_eq!(format_host_target("freebsd", "x86_64"), "freebsd (x86_64)");
    }
}
