//! Real GPUI `ToolboxWindow` view implementing [`gpui::Render`] with clean
//! JetBrains-Toolbox-style dark chrome, interactive 4-tab navigation, and
//! action buttons wired to [`RpcDaemonClient`] and `PolicyKit` planning.

use std::fmt;

use gpui::{
    AnyElement, App, Application, Bounds, Div, FocusHandle, Stateful, Window, WindowBounds,
    WindowOptions, div, prelude::*, px, rgb, size,
};

use crate::client::{ComponentEntryPayload, RpcDaemonClient};
use crate::state::{AppleArtifactRow, DesktopState, DesktopTab, ToastLevel, ToastMessage};

const COLOR_BG: u32 = 0x001e_1f22;
const COLOR_TAB_BAR: u32 = 0x0025_272a;
const COLOR_PANEL: u32 = 0x002b_2d30;
const COLOR_BORDER: u32 = 0x0039_3b40;
const COLOR_ACCENT: u32 = 0x0035_74f0;
const COLOR_TEXT: u32 = 0x00df_e1e5;
const COLOR_MUTED: u32 = 0x009d_a0a8;
const COLOR_OK: u32 = 0x0057_a64a;
const COLOR_ERR: u32 = 0x00e0_535a;

/// Static window geometry metadata for [`ToolboxWindow`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WindowLayoutConfig {
    /// Initial window width in logical pixels.
    pub width: f32,
    /// Initial window height in logical pixels.
    pub height: f32,
    /// Minimum window width in logical pixels.
    pub min_width: f32,
    /// Minimum window height in logical pixels.
    pub min_height: f32,
}

/// Default JetBrains-Toolbox-style window geometry.
pub const DEFAULT_WINDOW_LAYOUT: WindowLayoutConfig = WindowLayoutConfig {
    width: 980.0,
    height: 680.0,
    min_width: 760.0,
    min_height: 520.0,
};

/// Main GPUI window entity driving the 4 `xtoolbox` tabs over `STATE/rpc.sock`.
pub struct ToolboxWindow {
    state: DesktopState,
    client: RpcDaemonClient,
    focus_handle: FocusHandle,
}

impl fmt::Debug for ToolboxWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolboxWindow")
            .field("active_tab", &self.state.active_tab)
            .field("connected", &self.state.connected)
            .field("socket_path", &self.client.socket_path())
            .finish_non_exhaustive()
    }
}

impl ToolboxWindow {
    /// Constructs a [`ToolboxWindow`] bound to `client` and triggers an initial snapshot load.
    #[must_use]
    pub fn new(client: RpcDaemonClient, cx: &mut Context<'_, Self>) -> Self {
        let state = DesktopState::new(client.socket_path().to_path_buf());
        let mut window = Self {
            state,
            client,
            focus_handle: cx.focus_handle(),
        };
        window.refresh_from_daemon();
        window
    }

    /// Refreshes all 4 tabs from `xtoolbox serve` over `STATE/rpc.sock`.
    pub fn refresh_from_daemon(&mut self) {
        match self.client.fetch_snapshot() {
            Ok(snapshot) => {
                self.state.ingest_snapshot(&snapshot);
                self.state.push_toast(
                    ToastLevel::Success,
                    format!("Synced state from {}", self.client.socket_path().display()),
                );
            }
            Err(err) => self.state.record_rpc_error("daemon sync", &err),
        }
    }

    fn set_container_engine(&mut self, engine: &str) {
        match self.client.engine_set(engine) {
            Ok(_) => {
                self.state.push_toast(
                    ToastLevel::Success,
                    format!("Configured container engine '{engine}'"),
                );
                self.refresh_from_daemon();
            }
            Err(err) => self.state.record_rpc_error("engine.set", &err),
        }
    }

    fn trigger_pkexec_install(&mut self) {
        let cmd = match self.state.plan_pkexec_install() {
            Ok(valid) => valid.clone(),
            Err(msg) => {
                self.state.push_toast(ToastLevel::Error, msg);
                return;
            }
        };
        let preview = cmd.display_command();
        match cmd.to_command().spawn() {
            Ok(_child) => self.state.push_toast(
                ToastLevel::Info,
                format!("Started PolicyKit onboarding: {preview}"),
            ),
            Err(err) => self.state.push_toast(
                ToastLevel::Error,
                format!("Failed to start '{preview}': {err}"),
            ),
        }
    }

    fn trigger_rollback_plan(&mut self, component: &str) {
        match self.client.rollback_plan(component) {
            Ok(plan) => {
                let msg = if plan.can_rollback {
                    format!("Ready: {}", plan.cli_command)
                } else {
                    plan.reason
                        .unwrap_or_else(|| format!("No rollback target for {component}"))
                };
                self.state.push_toast(ToastLevel::Info, msg);
            }
            Err(err) => self
                .state
                .record_rpc_error("components.rollback_plan", &err),
        }
    }

    fn boot_device(&mut self, udid: &str) {
        match self.client.sim_boot(udid, false) {
            Ok(_) => {
                self.state
                    .push_toast(ToastLevel::Success, format!("Booted simulator {udid}"));
                self.refresh_from_daemon();
            }
            Err(err) => self.state.record_rpc_error("sim.boot", &err),
        }
    }

    fn shutdown_device(&mut self, udid: &str) {
        match self.client.sim_shutdown(udid) {
            Ok(_) => {
                self.state
                    .push_toast(ToastLevel::Info, format!("Shut down simulator {udid}"));
                self.refresh_from_daemon();
            }
            Err(err) => self.state.record_rpc_error("sim.shutdown", &err),
        }
    }

    fn render_header(&self, cx: &mut Context<'_, Self>) -> Div {
        let status_label = if self.state.connected {
            format!(
                "Connected · {}",
                self.state.toolbox_version.as_deref().unwrap_or("0.1.0-dev")
            )
        } else {
            String::from("Daemon Offline")
        };
        let status_color = if self.state.connected {
            rgb(COLOR_OK)
        } else {
            rgb(COLOR_ERR)
        };

        div()
            .flex()
            .items_center()
            .justify_between()
            .px_4()
            .py_3()
            .bg(rgb(COLOR_PANEL))
            .border_b_1()
            .border_color(rgb(COLOR_BORDER))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .text_base()
                            .text_color(rgb(COLOR_TEXT))
                            .child("xtoolbox"),
                    )
                    .child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded_md()
                            .border_1()
                            .border_color(status_color)
                            .text_xs()
                            .text_color(status_color)
                            .child(status_label),
                    ),
            )
            .child(
                action_button("refresh-btn", "Refresh").on_click(cx.listener(|this, _, _, cx| {
                    this.refresh_from_daemon();
                    cx.notify();
                })),
            )
    }

    fn render_tab_bar(&self, cx: &mut Context<'_, Self>) -> Div {
        let tabs = DesktopTab::ALL.into_iter().map(|tab| {
            let active = self.state.active_tab == tab;
            let bg = if active { COLOR_ACCENT } else { COLOR_PANEL };
            let border = if active { COLOR_ACCENT } else { COLOR_BORDER };
            div()
                .id(("tab", tab as usize))
                .px_3()
                .py_1()
                .rounded_md()
                .border_1()
                .border_color(rgb(border))
                .bg(rgb(bg))
                .text_xs()
                .text_color(rgb(COLOR_TEXT))
                .child(tab.label())
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state.select_tab(tab);
                    cx.notify();
                }))
        });

        div()
            .flex()
            .items_center()
            .gap_2()
            .px_4()
            .py_2()
            .bg(rgb(COLOR_TAB_BAR))
            .border_b_1()
            .border_color(rgb(COLOR_BORDER))
            .children(tabs)
    }

    fn render_active_body(&self, cx: &mut Context<'_, Self>) -> Div {
        let content = match self.state.active_tab {
            DesktopTab::Tools => self.render_tools_tab(cx),
            DesktopTab::Onboarding => self.render_onboarding_tab(cx),
            DesktopTab::AppleStore => self.render_apple_store_tab(),
            DesktopTab::Simulators => self.render_simulators_tab(cx),
        };
        div()
            .flex_1()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .child(content)
    }

    fn render_tools_tab(&self, cx: &mut Context<'_, Self>) -> Div {
        let rows = self
            .state
            .components
            .iter()
            .enumerate()
            .map(|(idx, entry)| Self::render_component_row(idx, entry, cx));

        section_card("Managed Components & Rollback")
            .child(div().text_xs().text_color(rgb(COLOR_MUTED)).child(format!(
                "Channel: {} · Engine: {}",
                self.state.channel.as_deref().unwrap_or("unknown"),
                self.state.container_engine.as_deref().unwrap_or("unset")
            )))
            .children(rows)
    }

    fn render_component_row(
        idx: usize,
        entry: &ComponentEntryPayload,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let name = entry.component.clone();
        let active = entry.active.as_deref().unwrap_or("not installed");
        let previous = entry.previous.as_deref().unwrap_or("none");
        let detail = format!("active: {active} · previous: {previous}");

        div()
            .flex()
            .items_center()
            .justify_between()
            .py_2()
            .border_b_1()
            .border_color(rgb(COLOR_BORDER))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(COLOR_TEXT))
                            .child(entry.component.clone()),
                    )
                    .child(div().text_xs().text_color(rgb(COLOR_MUTED)).child(detail)),
            )
            .child(
                action_button(("rb", idx), "Check Rollback").on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.trigger_rollback_plan(&name);
                        cx.notify();
                    },
                )),
            )
    }

    fn render_onboarding_tab(&self, cx: &mut Context<'_, Self>) -> Div {
        let pkexec_text = self.state.validated_pkexec.as_ref().map_or_else(
            || {
                self.state
                    .pkexec_error
                    .clone()
                    .unwrap_or_else(|| String::from("PolicyKit plan unavailable"))
            },
            |cmd| format!("{} ({})", cmd.display_command(), cmd.polkit_action),
        );

        let checks = self.state.doctor_checks.iter().map(render_doctor_check_row);

        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                section_card("1-Click PolicyKit Container Engine Setup")
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(COLOR_MUTED))
                            .child(pkexec_text),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(action_button("pkexec-btn", "Install via pkexec").on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.trigger_pkexec_install();
                                    cx.notify();
                                }),
                            ))
                            .child(
                                action_button("eng-podman", "Use Podman").on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.set_container_engine("podman");
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(action_button("eng-docker", "Use Docker").on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.set_container_engine("docker");
                                    cx.notify();
                                }),
                            )),
                    ),
            )
            .child(section_card("Host Diagnostics").children(checks))
    }

    fn render_apple_store_tab(&self) -> Div {
        let summary = format!(
            "Artifacts: {} · Protected: {} · Total Size: {} bytes",
            self.state.apple_artifacts.len(),
            self.state.apple_protected_count,
            self.state.apple_total_bytes
        );
        let rows = self
            .state
            .apple_artifacts
            .iter()
            .map(render_apple_artifact_row);

        section_card("Content-Addressed Apple Artifact Store")
            .child(div().text_xs().text_color(rgb(COLOR_MUTED)).child(summary))
            .children(rows)
    }

    fn render_simulators_tab(&self, cx: &mut Context<'_, Self>) -> Div {
        let pool_summary = self.state.pool_status.as_ref().map_or_else(
            || String::from("Pool status unavailable (requires Stage G xsim)"),
            |pool| {
                format!(
                    "Pool: {} · Available: {} · Leased: {}",
                    pool.pool.as_deref().unwrap_or("default"),
                    pool.available,
                    pool.leased
                )
            },
        );
        let devices = self.state.sim_devices.iter().enumerate().map(|(idx, dev)| {
            let udid_boot = dev.udid.clone();
            let udid_shut = dev.udid.clone();
            div()
                .flex()
                .items_center()
                .justify_between()
                .py_2()
                .border_b_1()
                .border_color(rgb(COLOR_BORDER))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(COLOR_TEXT))
                        .child(format!("{} ({}) · {}", dev.name, dev.udid, dev.state)),
                )
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(action_button(("boot", idx), "Boot").on_click(cx.listener(
                            move |this, _, _, cx| {
                                this.boot_device(&udid_boot);
                                cx.notify();
                            },
                        )))
                        .child(
                            action_button(("shut", idx), "Shutdown").on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.shutdown_device(&udid_shut);
                                    cx.notify();
                                },
                            )),
                        ),
                )
        });

        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                section_card("Standby Pool & Runtimes")
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(COLOR_MUTED))
                            .child(pool_summary),
                    )
                    .child(div().text_xs().text_color(rgb(COLOR_MUTED)).child(format!(
                        "Prepared runtimes: {}",
                        self.state.prepared_runtimes.len()
                    ))),
            )
            .child(section_card("Simulator Devices").children(devices))
    }

    fn render_toasts(&self, cx: &mut Context<'_, Self>) -> Div {
        let items = self
            .state
            .toasts
            .iter()
            .enumerate()
            .map(|(idx, toast)| render_toast_row(idx, toast, cx));
        div()
            .flex()
            .flex_col()
            .gap_1()
            .px_4()
            .py_2()
            .bg(rgb(COLOR_TAB_BAR))
            .border_t_1()
            .border_color(rgb(COLOR_BORDER))
            .children(items)
    }
}

impl Render for ToolboxWindow {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        div()
            .id("xtoolbox-desktop-root")
            .track_focus(&self.focus_handle)
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(COLOR_BG))
            .text_color(rgb(COLOR_TEXT))
            .child(self.render_header(cx))
            .child(self.render_tab_bar(cx))
            .child(self.render_active_body(cx))
            .child(self.render_toasts(cx))
    }
}

fn render_doctor_check_row(check: &xtoolbox_core::doctor::DoctorCheck) -> Div {
    let color = match check.status {
        xtoolbox_core::doctor::CheckStatus::Ok => COLOR_OK,
        xtoolbox_core::doctor::CheckStatus::Warn => COLOR_ACCENT,
        xtoolbox_core::doctor::CheckStatus::Fail => COLOR_ERR,
    };
    div()
        .flex()
        .justify_between()
        .py_1()
        .child(
            div()
                .text_xs()
                .text_color(rgb(COLOR_TEXT))
                .child(format!("{}: {}", check.id, check.summary)),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb(color))
                .child(format!("{:?}", check.status)),
        )
}

fn section_card(title: &str) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded_md()
        .bg(rgb(COLOR_PANEL))
        .border_1()
        .border_color(rgb(COLOR_BORDER))
        .child(
            div()
                .text_sm()
                .text_color(rgb(COLOR_TEXT))
                .child(title.to_owned()),
        )
}

fn action_button(id: impl Into<gpui::ElementId>, label: &str) -> Stateful<Div> {
    div()
        .id(id)
        .px_3()
        .py_1()
        .rounded_md()
        .border_1()
        .border_color(rgb(COLOR_BORDER))
        .bg(rgb(COLOR_TAB_BAR))
        .text_xs()
        .text_color(rgb(COLOR_TEXT))
        .child(label.to_owned())
}

fn render_apple_artifact_row(row: &AppleArtifactRow) -> AnyElement {
    let refs = if row.references.is_empty() {
        String::from("unreferenced")
    } else {
        row.references.join(", ")
    };
    div()
        .flex()
        .justify_between()
        .py_1()
        .border_b_1()
        .border_color(rgb(COLOR_BORDER))
        .child(
            div()
                .text_xs()
                .text_color(rgb(COLOR_TEXT))
                .child(format!("{} ({})", row.original_filename, row.short_hash)),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb(COLOR_MUTED))
                .child(format!("{} B · {refs}", row.bytes)),
        )
        .into_any_element()
}

fn render_toast_row(idx: usize, toast: &ToastMessage, cx: &mut Context<'_, ToolboxWindow>) -> Div {
    let color = match toast.level {
        ToastLevel::Info => COLOR_MUTED,
        ToastLevel::Success => COLOR_OK,
        ToastLevel::Error => COLOR_ERR,
    };
    div()
        .flex()
        .items_center()
        .justify_between()
        .child(
            div()
                .text_xs()
                .text_color(rgb(color))
                .child(toast.message.clone()),
        )
        .child(
            action_button(("dismiss-toast", idx), "Dismiss").on_click(cx.listener(
                move |this, _, _, cx| {
                    this.state.dismiss_toast(idx);
                    cx.notify();
                },
            )),
        )
}

/// Builds GPUI [`WindowOptions`] matching [`DEFAULT_WINDOW_LAYOUT`].
#[must_use]
pub fn build_window_options(cx: &App) -> WindowOptions {
    let bounds = Bounds::centered(
        None,
        size(
            px(DEFAULT_WINDOW_LAYOUT.width),
            px(DEFAULT_WINDOW_LAYOUT.height),
        ),
        cx,
    );
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        app_id: Some(String::from("dev.stackflip.xtoolbox")),
        window_min_size: Some(size(
            px(DEFAULT_WINDOW_LAYOUT.min_width),
            px(DEFAULT_WINDOW_LAYOUT.min_height),
        )),
        ..Default::default()
    }
}

/// Launches the live GPUI desktop application bound to `client`.
pub fn run_desktop_app(client: RpcDaemonClient) {
    Application::new().run(move |cx: &mut App| {
        let options = build_window_options(cx);
        if cx
            .open_window(options, |_, cx| cx.new(|cx| ToolboxWindow::new(client, cx)))
            .is_err()
        {
            cx.quit();
            return;
        }
        cx.activate(true);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_render<T: Render>() {}

    #[test]
    fn default_window_layout_is_positive_and_bounded() {
        const {
            assert!(DEFAULT_WINDOW_LAYOUT.width >= DEFAULT_WINDOW_LAYOUT.min_width);
            assert!(DEFAULT_WINDOW_LAYOUT.height >= DEFAULT_WINDOW_LAYOUT.min_height);
        }
        // Compile-time verification that ToolboxWindow implements gpui::Render without launching GPU/windows.
        assert_render::<ToolboxWindow>();
    }
}
