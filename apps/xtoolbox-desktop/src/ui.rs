//! Real GPUI `ToolboxWindow` view implementing [`gpui::Render`] with clean
//! JetBrains-Toolbox-style dark chrome, interactive 4-tab navigation, and
//! action buttons wired to [`RpcDaemonClient`] and `PolicyKit` planning.

use std::fmt;
use std::process::Command;
use std::sync::Arc;

use gpui::{
    AnyElement, App, Application, Bounds, Div, FocusHandle, Stateful, Window, WindowBounds,
    WindowOptions, div, prelude::*, px, rgb, size,
};
use xtoolbox_core::CoreError;
use xtoolbox_core::runner::SimDeviceSummary;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimulatorAction {
    Boot,
    Resume,
    Standby,
    Prewarm,
    Shutdown,
}

impl SimulatorAction {
    const fn label(self) -> &'static str {
        match self {
            Self::Boot => "Boot",
            Self::Resume => "Resume",
            Self::Standby => "Standby",
            Self::Prewarm => "Prewarm",
            Self::Shutdown => "Shutdown",
        }
    }
}

fn simulator_actions(state: &str) -> &'static [SimulatorAction] {
    use SimulatorAction::{Boot, Prewarm, Resume, Shutdown, Standby};

    match state {
        "Booted" => &[Boot, Standby, Shutdown],
        "Standby" => &[Resume, Shutdown],
        _ => &[Boot, Prewarm, Shutdown],
    }
}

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
    client: Arc<RpcDaemonClient>,
    rpc_pending: bool,
    install_pending: bool,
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
            client: Arc::new(client),
            rpc_pending: false,
            install_pending: false,
            focus_handle: cx.focus_handle(),
        };
        window.refresh_from_daemon(cx);
        window
    }

    fn run_rpc<T: Send + 'static>(
        &mut self,
        cx: &mut Context<'_, Self>,
        action: &'static str,
        call: impl FnOnce(&RpcDaemonClient) -> Result<T, CoreError> + Send + 'static,
        apply: impl FnOnce(&mut Self, T, &mut Context<'_, Self>) + 'static,
    ) {
        // Keep one request in flight so an older snapshot cannot overwrite a later change.
        if self.rpc_pending {
            self.state.push_toast(
                ToastLevel::Info,
                "Wait for the current daemon request to finish",
            );
            return;
        }
        self.rpc_pending = true;
        let client = Arc::clone(&self.client);
        let task = cx.background_spawn(async move { call(&client) });
        cx.spawn(async move |view, cx| {
            let result = task.await;
            // A closed window no longer needs the result.
            drop(view.update(cx, |this, cx| {
                this.rpc_pending = false;
                match result {
                    Ok(value) => apply(this, value, cx),
                    Err(err) => this.state.record_rpc_error(action, &err),
                }
                cx.notify();
            }));
        })
        .detach();
    }

    /// Refreshes all four tabs without waiting for the daemon on the UI thread.
    pub fn refresh_from_daemon(&mut self, cx: &mut Context<'_, Self>) {
        self.run_rpc(
            cx,
            "daemon sync",
            RpcDaemonClient::fetch_snapshot,
            |this, snapshot, _| {
                this.state.ingest_snapshot(&snapshot);
                this.state.push_toast(
                    ToastLevel::Success,
                    format!("Synced state from {}", this.client.socket_path().display()),
                );
            },
        );
    }

    fn set_container_engine(&mut self, engine: &'static str, cx: &mut Context<'_, Self>) {
        self.run_rpc(
            cx,
            "engine.set",
            move |client| client.engine_set(engine),
            move |this, _, cx| {
                this.state.push_toast(
                    ToastLevel::Success,
                    format!("Configured container engine '{engine}'"),
                );
                this.refresh_from_daemon(cx);
            },
        );
    }

    fn trigger_pkexec_install(&mut self, cx: &mut Context<'_, Self>) {
        if self.install_pending {
            self.state.push_toast(
                ToastLevel::Info,
                "PolicyKit installation already in progress",
            );
            return;
        }
        let cmd = match self.state.plan_pkexec_install() {
            Ok(valid) => valid.clone(),
            Err(msg) => {
                self.state.push_toast(ToastLevel::Error, msg);
                return;
            }
        };
        self.install_pending = true;
        self.state.push_toast(
            ToastLevel::Info,
            format!("Requesting installation via {}", cmd.display_command()),
        );
        let task = cx.background_spawn(async move { run_install(&mut cmd.to_command()) });
        cx.spawn(async move |view, cx| {
            let toast = task.await;
            drop(view.update(cx, |this, cx| {
                this.install_pending = false;
                this.state.push_toast(toast.level, toast.message);
                cx.notify();
            }));
        })
        .detach();
    }

    fn trigger_rollback_plan(&mut self, component: &str, cx: &mut Context<'_, Self>) {
        let component = component.to_owned();
        self.run_rpc(
            cx,
            "components.rollback_plan",
            move |client| client.rollback_plan(&component),
            |this, plan, _| {
                let msg = if plan.can_rollback {
                    format!("Ready: {}", plan.cli_command)
                } else {
                    plan.reason
                        .unwrap_or_else(|| format!("No rollback target for {}", plan.component))
                };
                this.state.push_toast(ToastLevel::Info, msg);
            },
        );
    }

    fn boot_device(&mut self, udid: &str, cx: &mut Context<'_, Self>) {
        let udid = udid.to_owned();
        self.run_rpc(
            cx,
            "sim.boot",
            move |client| {
                client.sim_boot(&udid, false)?;
                Ok(udid)
            },
            |this, device, cx| {
                this.state
                    .push_toast(ToastLevel::Success, format!("Booted simulator {device}"));
                this.refresh_from_daemon(cx);
            },
        );
    }

    fn standby_device(&mut self, udid: &str, cx: &mut Context<'_, Self>) {
        let udid = udid.to_owned();
        self.run_rpc(
            cx,
            "sim.standby",
            move |client| {
                client.sim_standby(&udid)?;
                Ok(udid)
            },
            |this, device, cx| {
                this.state.push_toast(
                    ToastLevel::Success,
                    format!("Simulator {device} is in standby"),
                );
                this.refresh_from_daemon(cx);
            },
        );
    }

    fn prewarm_device(&mut self, udid: &str, cx: &mut Context<'_, Self>) {
        let udid = udid.to_owned();
        self.run_rpc(
            cx,
            "sim.prewarm",
            move |client| {
                client.sim_prewarm(&udid)?;
                Ok(udid)
            },
            |this, device, cx| {
                this.state
                    .push_toast(ToastLevel::Success, format!("Prewarmed simulator {device}"));
                this.refresh_from_daemon(cx);
            },
        );
    }

    fn shutdown_device(&mut self, udid: &str, cx: &mut Context<'_, Self>) {
        let udid = udid.to_owned();
        self.run_rpc(
            cx,
            "sim.shutdown",
            move |client| {
                client.sim_shutdown(&udid)?;
                Ok(udid)
            },
            |this, device, cx| {
                this.state
                    .push_toast(ToastLevel::Info, format!("Shut down simulator {device}"));
                this.refresh_from_daemon(cx);
            },
        );
    }

    fn render_header(&self, cx: &mut Context<'_, Self>) -> Div {
        let status_label = if self.rpc_pending {
            String::from("Contacting daemon...")
        } else if self.state.connected {
            format!(
                "Connected · {}",
                self.state.toolbox_version.as_deref().unwrap_or("0.1.0-dev")
            )
        } else {
            String::from("Daemon Offline")
        };
        let status_color = if self.rpc_pending {
            rgb(COLOR_MUTED)
        } else if self.state.connected {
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
                    this.refresh_from_daemon(cx);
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
                        this.trigger_rollback_plan(&name, cx);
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
                                    this.trigger_pkexec_install(cx);
                                    cx.notify();
                                }),
                            ))
                            .child(
                                action_button("eng-podman", "Use Podman").on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.set_container_engine("podman", cx);
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(action_button("eng-docker", "Use Docker").on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.set_container_engine("docker", cx);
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
                .child(Self::render_simulator_buttons(idx, dev, cx))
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

    fn render_simulator_buttons(
        idx: usize,
        device: &SimDeviceSummary,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let buttons = simulator_actions(&device.state).iter().map(|&action| {
            let udid = device.udid.clone();
            let label = action.label();
            action_button((label, idx), label).on_click(cx.listener(move |this, _, _, cx| {
                match action {
                    SimulatorAction::Boot | SimulatorAction::Resume => this.boot_device(&udid, cx),
                    SimulatorAction::Standby => this.standby_device(&udid, cx),
                    SimulatorAction::Prewarm => this.prewarm_device(&udid, cx),
                    SimulatorAction::Shutdown => this.shutdown_device(&udid, cx),
                }
                cx.notify();
            }))
        });
        div().flex().flex_none().gap_2().children(buttons)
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

fn run_install(command: &mut Command) -> ToastMessage {
    // status waits and reaps on the worker even if the view is released during elevation.
    match command.status() {
        Ok(status) if status.success() => ToastMessage {
            level: ToastLevel::Success,
            message: String::from("PolicyKit installation completed"),
        },
        Ok(status) => ToastMessage {
            level: ToastLevel::Error,
            message: format!("PolicyKit installation failed ({status})"),
        },
        Err(err) => ToastMessage {
            level: ToastLevel::Error,
            message: format!("Could not run PolicyKit installation: {err}"),
        },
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
    fn simulator_buttons_follow_device_state() {
        use SimulatorAction::{Boot, Prewarm, Resume, Shutdown, Standby};

        let booted = simulator_actions("Booted");
        assert_eq!(booted, &[Boot, Standby, Shutdown]);
        let standby = simulator_actions("Standby");
        assert_eq!(standby, &[Resume, Shutdown]);
        let shutdown = simulator_actions("Shutdown");
        assert_eq!(shutdown, &[Boot, Prewarm, Shutdown]);
        assert_eq!(simulator_actions("Unknown"), shutdown);

        for (action, label) in [
            (Boot, "Boot"),
            (Resume, "Resume"),
            (Standby, "Standby"),
            (Prewarm, "Prewarm"),
            (Shutdown, "Shutdown"),
        ] {
            assert_eq!(action.label(), label);
        }
    }

    #[test]
    fn onboarding_reports_success_failure_and_spawn_errors_without_elevation() {
        let ok = run_install(&mut Command::new("true"));
        assert_eq!(ok.level, ToastLevel::Success);
        let mut refused = Command::new("sh");
        refused.args(["-c", "exit 126"]);
        let failure = run_install(&mut refused);
        assert_eq!(failure.level, ToastLevel::Error);
        assert!(failure.message.contains("126"));
        let missing = run_install(&mut Command::new("/dev/null/missing"));
        assert_eq!(missing.level, ToastLevel::Error);
    }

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
