//! Real GPUI `ToolboxWindow` view implementing [`gpui::Render`] with clean
//! JetBrains-Toolbox-style dark chrome, interactive 4-tab navigation, and
//! action buttons wired to [`RpcDaemonClient`] and `PolicyKit` planning.

use std::fmt;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use gpui::{
    App, Application, Bounds, Div, FocusHandle, Stateful, Window, WindowBounds, WindowOptions, div,
    prelude::*, px, rgb, size,
};
use xtoolbox_core::CoreError;
use xtoolbox_core::runner::SimDeviceSummary;

use crate::client::{
    ComponentEntryPayload, RpcDaemonClient, spawn_local_serve_daemon, wait_for_socket_ready,
};
use crate::state::{
    AppleArtifactRow, ConfirmAction, DesktopState, DesktopTab, ToastLevel, ToastMessage,
    format_bytes_human,
};

const COLOR_BG: u32 = 0x001e_1f22;
const COLOR_TAB_BAR: u32 = 0x0025_272a;
const COLOR_PANEL: u32 = 0x002b_2d30;
const COLOR_BORDER: u32 = 0x0039_3b40;
const COLOR_SELECTED: u32 = 0x0027_5dc0;
const COLOR_ACCENT: u32 = 0x0080_b0ff;
const COLOR_TEXT: u32 = 0x00df_e1e5;
const COLOR_MUTED: u32 = 0x009d_a0a8;
const COLOR_OK: u32 = 0x007d_cf88;
const COLOR_ERR: u32 = 0x00ff_8188;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimulatorAction {
    Viewer,
    Erase,
    Delete,
    Boot,
    Resume,
    Standby,
    Prewarm,
    Shutdown,
}

impl SimulatorAction {
    const fn label(self) -> &'static str {
        match self {
            Self::Viewer => "Open Viewer",
            Self::Erase => "Erase",
            Self::Delete => "Delete",
            Self::Boot => "Boot",
            Self::Resume => "Resume",
            Self::Standby => "Standby",
            Self::Prewarm => "Prewarm",
            Self::Shutdown => "Shutdown",
        }
    }
}

fn simulator_actions(state: &str) -> &'static [SimulatorAction] {
    use SimulatorAction::{Boot, Delete, Erase, Prewarm, Resume, Shutdown, Standby, Viewer};

    match state {
        "Booted" => &[Viewer, Standby, Shutdown],
        "Standby" => &[Resume, Shutdown],
        _ => &[Boot, Prewarm, Erase, Delete],
    }
}

fn simulator_color(state: &str) -> u32 {
    match state {
        "Booted" => COLOR_OK,
        "Standby" => COLOR_ACCENT,
        _ => COLOR_MUTED,
    }
}

fn update_summary(plan: &serde_json::Value) -> Option<String> {
    let mut available = 0_usize;
    let mut pinned = 0_usize;
    for entry in plan.as_array()? {
        if entry.get("update_available")?.as_bool()? {
            available += 1;
        }
        if entry
            .get("skipped_due_to_pin")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            pinned += 1;
        }
    }
    Some(format!("{available} available · {pinned} pinned"))
}

fn check_updates(client: &RpcDaemonClient) -> Result<String, CoreError> {
    match client.components_update(None, true) {
        Ok(plan) => {
            plan.get("entries")
                .and_then(update_summary)
                .ok_or_else(|| CoreError::ConfigInvalid {
                    message: String::from("Daemon returned an invalid update plan"),
                })
        }
        Err(err) => client
            .components_update_check()
            .ok()
            .and_then(|plan| plan.get("updates").and_then(update_summary))
            .map(|summary| format!("Live check failed · Cached: {summary}"))
            .ok_or(err),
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
        if window.client.socket_path().exists() {
            window.refresh_from_daemon(cx);
        } else {
            window.start_daemon(cx);
        }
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
        self.state.cancel_confirm();
        self.state.set_active_operation(Some(action.to_owned()));
        self.rpc_pending = true;
        let client = Arc::clone(&self.client);
        let task = cx.background_spawn(async move { call(&client) });
        cx.spawn(async move |view, cx| {
            let result = task.await;
            // A closed window no longer needs the result.
            drop(view.update(cx, |this, cx| {
                this.rpc_pending = false;
                this.state.set_active_operation(None);
                match result {
                    Ok(value) => apply(this, value, cx),
                    Err(err) => this.state.record_rpc_error(action, &err),
                }
                cx.notify();
            }));
        })
        .detach();
    }

    fn start_daemon(&mut self, cx: &mut Context<'_, Self>) {
        self.run_rpc(
            cx,
            "Starting xtoolbox serve",
            |client| {
                let socket = client.socket_path();
                spawn_local_serve_daemon(socket)?;
                if !wait_for_socket_ready(socket, Duration::from_secs(2)) {
                    return Err(CoreError::ConfigInvalid {
                        message: String::from(
                            "No private socket after 2 seconds. Check the socket directory permissions.",
                        ),
                    });
                }
                client.fetch_snapshot()
            },
            |this, snapshot, _| this.state.ingest_snapshot(&snapshot),
        );
    }

    /// Refreshes all four tabs off the UI thread.
    pub fn refresh_from_daemon(&mut self, cx: &mut Context<'_, Self>) {
        self.run_rpc(
            cx,
            "Refreshing",
            RpcDaemonClient::fetch_snapshot,
            |this, snapshot, _| this.state.ingest_snapshot(&snapshot),
        );
    }

    fn mutate(
        &mut self,
        cx: &mut Context<'_, Self>,
        label: &'static str,
        call: impl FnOnce(&RpcDaemonClient) -> Result<String, CoreError> + Send + 'static,
    ) {
        self.run_rpc(cx, label, call, |this, message, cx| {
            this.state.push_toast(ToastLevel::Success, message);
            this.refresh_from_daemon(cx);
        });
    }

    fn confirm(&mut self, cx: &mut Context<'_, Self>) {
        let Some(action) = self.state.take_confirm() else {
            return;
        };
        match action {
            ConfirmAction::DeleteSimulator { udid, name } => {
                self.mutate(cx, "Deleting simulator", move |client| {
                    client.sim_delete(&udid)?;
                    Ok(format!("Deleted {name}"))
                });
            }
            ConfirmAction::EraseSimulator { udid, name } => {
                self.mutate(cx, "Erasing simulator", move |client| {
                    client.sim_erase(&udid)?;
                    Ok(format!("Erased {name}"))
                });
            }
            ConfirmAction::RemoveAppleArtifact { sha256, label } => {
                self.mutate(cx, "Removing artifact", move |client| {
                    client.apple_remove(&sha256)?;
                    Ok(format!("Removed {label}"))
                });
            }
            ConfirmAction::RollbackComponent { component, target } => {
                self.state.update_summary = None;
                self.mutate(cx, "Rolling back", move |client| {
                    let plan = client.rollback_plan(&component)?;
                    if !plan.can_rollback || plan.previous.as_ref() != Some(&target) {
                        return Err(CoreError::ConfigInvalid {
                            message: String::from(
                                "Rollback target changed. Refresh and try again.",
                            ),
                        });
                    }
                    let result = client.components_rollback(&component)?;
                    Ok(format!("Restored {component} {}", result.restored_version))
                });
            }
        }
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

    fn simulator_action(
        &mut self,
        action: SimulatorAction,
        udid: String,
        name: String,
        cx: &mut Context<'_, Self>,
    ) {
        match action {
            SimulatorAction::Delete => self
                .state
                .request_confirm(ConfirmAction::DeleteSimulator { udid, name }),
            SimulatorAction::Erase => self
                .state
                .request_confirm(ConfirmAction::EraseSimulator { udid, name }),
            SimulatorAction::Viewer => self.run_rpc(
                cx,
                "Opening viewer",
                move |client| client.sim_viewer(&udid),
                move |this, _, _| {
                    this.state
                        .push_toast(ToastLevel::Success, format!("Opened viewer for {name}"));
                },
            ),
            SimulatorAction::Boot | SimulatorAction::Resume => {
                self.mutate(cx, action.label(), move |client| {
                    client.sim_boot(&udid, false)?;
                    Ok(format!("{name} booted"))
                });
            }
            SimulatorAction::Standby => self.mutate(cx, "Standby", move |client| {
                client.sim_standby(&udid)?;
                Ok(format!("{name} is in standby"))
            }),
            SimulatorAction::Prewarm => self.mutate(cx, "Prewarming", move |client| {
                client.sim_prewarm(&udid)?;
                Ok(format!("Prewarmed {name}"))
            }),
            SimulatorAction::Shutdown => self.mutate(cx, "Shutting down", move |client| {
                client.sim_shutdown(&udid)?;
                Ok(format!("Shut down {name}"))
            }),
        }
    }

    fn render_header(&self, cx: &mut Context<'_, Self>) -> Div {
        let (status, color) = if self.rpc_pending {
            (
                self.state.active_operation.clone().unwrap_or_default(),
                COLOR_MUTED,
            )
        } else if self.state.connected {
            (
                format!(
                    "Connected · {}",
                    self.state.toolbox_version.as_deref().unwrap_or_default()
                ),
                COLOR_OK,
            )
        } else {
            (String::from("Daemon Offline"), COLOR_ERR)
        };
        div()
            .flex()
            .flex_none()
            .items_center()
            .justify_between()
            .px_4()
            .py_3()
            .bg(rgb(COLOR_PANEL))
            .border_b_1()
            .border_color(rgb(COLOR_BORDER))
            .child(button_row().child("xtoolbox").child(badge(status, color)))
            .child(
                button_row()
                    .when(!self.state.connected && !self.rpc_pending, |row| {
                        row.child(action_button("start", "Start Daemon").on_click(cx.listener(
                            |this, _, _, cx| {
                                this.start_daemon(cx);
                                cx.notify();
                            },
                        )))
                    })
                    .child(
                        action_button("refresh-btn", "Refresh").on_click(cx.listener(
                            |this, _, _, cx| {
                                this.refresh_from_daemon(cx);
                                cx.notify();
                            },
                        )),
                    ),
            )
    }

    fn confirmation_banner(action: &ConfirmAction, cx: &mut Context<'_, Self>) -> Div {
        div()
            .flex()
            .flex_none()
            .gap_3()
            .items_center()
            .justify_between()
            .px_4()
            .py_2()
            .bg(rgb(COLOR_PANEL))
            .border_b_1()
            .border_color(rgb(COLOR_ERR))
            .child(div().flex_1().text_sm().child(action.summary()))
            .child(
                button_row()
                    .child(action_button("cancel", "Cancel").on_click(cx.listener(
                        |this, _, _, cx| {
                            this.state.cancel_confirm();
                            cx.notify();
                        },
                    )))
                    .child(
                        action_button("confirm", "Confirm")
                            .border_color(rgb(COLOR_ERR))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.confirm(cx);
                                cx.notify();
                            })),
                    ),
            )
    }

    fn render_tab_bar(&self, cx: &mut Context<'_, Self>) -> Div {
        let tabs = DesktopTab::ALL.into_iter().map(|tab| {
            let active = self.state.active_tab == tab;
            let bg = if active { COLOR_SELECTED } else { COLOR_PANEL };
            let border = if active { COLOR_ACCENT } else { COLOR_BORDER };
            div()
                .id(("tab", tab as usize))
                .cursor_pointer()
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

    fn render_active_body(&self, cx: &mut Context<'_, Self>) -> Stateful<Div> {
        let content = match self.state.active_tab {
            DesktopTab::Tools => self.render_tools_tab(cx),
            DesktopTab::Onboarding => self.render_onboarding_tab(cx),
            DesktopTab::AppleStore => self.render_apple_store_tab(cx),
            DesktopTab::Simulators => self.render_simulators_tab(cx),
        };
        div()
            .id(("tab-body", self.state.active_tab as usize))
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_4()
            .child(content)
    }

    fn render_tools_tab(&self, cx: &mut Context<'_, Self>) -> Div {
        let toolbar = button_row()
            .child(
                action_button("check", "Check Updates").on_click(cx.listener(|this, _, _, cx| {
                    this.state.update_summary = None;
                    this.run_rpc(cx, "Checking updates", check_updates, |this, summary, _| {
                        this.state.update_summary = Some(summary);
                    });
                    cx.notify();
                })),
            )
            .child(
                action_button("update-all", "Update All").on_click(cx.listener(
                    |this, _, _, cx| {
                        this.state.update_summary = None;
                        this.mutate(cx, "Updating components", |client| {
                            let result = client.components_update(None, false)?;
                            let count = result
                                .get("applied")
                                .and_then(serde_json::Value::as_array)
                                .map(Vec::len);
                            Ok(count.map_or_else(
                                || String::from("Update complete"),
                                |n| format!("Updated {n} components"),
                            ))
                        });
                        cx.notify();
                    },
                )),
            )
            .when_some(self.state.update_summary.clone(), |row, summary| {
                row.child(note(summary))
            });

        section_card("Managed Components & Rollback")
            .child(note(format!(
                "Channel: {} · Engine: {}",
                self.state.channel.as_deref().unwrap_or("unknown"),
                self.state.container_engine.as_deref().unwrap_or("unset")
            )))
            .child(toolbar)
            .children(
                self.state
                    .components
                    .iter()
                    .enumerate()
                    .map(|(idx, entry)| Self::render_component_row(idx, entry, cx)),
            )
    }

    fn render_component_row(
        idx: usize,
        entry: &ComponentEntryPayload,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let name = entry.component.clone();
        let installed = entry.active.is_some();
        let label = if installed { "Update" } else { "Install" };
        let versions = button_row()
            .child(badge(
                format!("Active · {}", entry.active.as_deref().unwrap_or("none")),
                if installed { COLOR_OK } else { COLOR_MUTED },
            ))
            .child(badge(
                format!("Previous · {}", entry.previous.as_deref().unwrap_or("none")),
                COLOR_MUTED,
            ))
            .when_some(entry.pinned.as_ref(), |row, pin| {
                row.child(badge(format!("Pinned · {pin}"), COLOR_ACCENT))
            });
        let mut buttons = button_row()
            .child(action_button(("install", idx), label).on_click(cx.listener(
                move |this, _, _, cx| {
                    let component = name.clone();
                    this.state.update_summary = None;
                    this.mutate(cx, label, move |client| {
                        if installed {
                            client.components_update(Some(&component), false)?;
                            Ok(format!("Update complete for {component}"))
                        } else {
                            client.components_install(&component, None)?;
                            Ok(format!("Installed {component}"))
                        }
                    });
                    cx.notify();
                },
            )))
            .child(Self::rollback_button(idx, entry, cx));
        if entry.pinned.is_some() {
            let component = entry.component.clone();
            buttons = buttons.child(action_button(("unpin", idx), "Unpin").on_click(cx.listener(
                move |this, _, _, cx| {
                    let component = component.clone();
                    this.state.update_summary = None;
                    this.mutate(cx, "Removing pin", move |client| {
                        client.components_unpin(&component)?;
                        Ok(format!("Unpinned {component}"))
                    });
                    cx.notify();
                },
            )));
        }
        inventory_row()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(entry.component.clone())
                    .child(versions),
            )
            .child(buttons)
    }

    fn rollback_button(
        idx: usize,
        entry: &ComponentEntryPayload,
        cx: &mut Context<'_, Self>,
    ) -> Stateful<Div> {
        let component = entry.component.clone();
        if entry.rollback_available
            && let Some(target) = entry.previous.clone()
        {
            return action_button(("rb", idx), "Rollback").on_click(cx.listener(
                move |this, _, _, cx| {
                    if !this.rpc_pending {
                        this.state
                            .request_confirm(ConfirmAction::RollbackComponent {
                                component: component.clone(),
                                target: target.clone(),
                            });
                        cx.notify();
                    }
                },
            ));
        }
        action_button(("rb", idx), "Check Rollback").on_click(cx.listener(move |this, _, _, cx| {
            this.trigger_rollback_plan(&component, cx);
            cx.notify();
        }))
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
            .child(self.usb_card())
            .child(
                section_card("AI Agent / MCP Integration")
                    .child(note(
                        "Show client configuration · xtoolbox mcp --print-config",
                    ))
                    .child(note("Start the stdio server · xtoolbox mcp")),
            )
            .child(section_card("Host Diagnostics").children(checks))
    }

    fn usb_card(&self) -> Div {
        let card = section_card("USB Device Readiness");
        let Some(usb) = &self.state.usb_readiness else {
            return card.child(note("USB status unavailable. Try xtoolbox device usb."));
        };
        let (label, color) = if usb.usbmuxd_ready {
            ("usbmuxd detected", COLOR_OK)
        } else {
            ("usbmuxd missing", COLOR_ERR)
        };
        let socket = usb.usbmuxd_socket.as_ref().map_or_else(
            || String::from("No active socket"),
            |path| path.display().to_string(),
        );
        card.child(button_row().child(badge(label, color)).child(note(socket)))
            .children(usb.notes.iter().cloned().map(note))
    }

    fn render_apple_store_tab(&self, cx: &mut Context<'_, Self>) -> Div {
        let summary = format!(
            "{} artifacts · {} protected · {} total",
            self.state.apple_artifacts.len(),
            self.state.apple_protected_count,
            format_bytes_human(self.state.apple_total_bytes)
        );
        let mut status = section_card("Apple Account & Keyring Status");
        if let Some(info) = &self.state.apple_status {
            let backend = if info.macos_keychain {
                "macOS Keychain"
            } else if info.dbus_secret_service {
                "D-Bus Secret Service"
            } else {
                "No backend detected"
            };
            let (label, color) = if info.keyring_available {
                ("Keyring available", COLOR_OK)
            } else {
                ("Keyring unavailable", COLOR_ERR)
            };
            status = status.child(button_row().child(badge(label, color)).child(note(backend)));
        } else {
            status = status.child(note("Keyring status unavailable"));
        }
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(status.child(note(
                "xtoolbox apple login  ·  xtoolbox apple import <file>  ·  xtoolbox upload <ipa>",
            )))
            .child(
                section_card("Apple Artifact Store")
                    .child(note(summary))
                    .children(
                        self.state
                            .apple_artifacts
                            .iter()
                            .enumerate()
                            .map(|(idx, row)| render_apple_artifact_row(idx, row, cx)),
                    ),
            )
    }

    fn render_simulators_tab(&self, cx: &mut Context<'_, Self>) -> Div {
        let pool = self.state.pool_status.as_ref().map_or_else(
            || String::from("Pool status unavailable"),
            |pool| {
                format!(
                    "{} · {} available · {} leased",
                    pool.pool.as_deref().unwrap_or("Default pool"),
                    pool.available,
                    pool.leased
                )
            },
        );
        let create =
            action_button("create", "New iPhone 17e").on_click(cx.listener(|this, _, _, cx| {
                let runtime = this.state.default_create_runtime();
                this.mutate(cx, "Creating simulator", move |client| {
                    let created = client.sim_create(
                        "iPhone 17e",
                        "com.apple.CoreSimulator.SimDeviceType.iPhone-17e",
                        runtime.as_deref(),
                    )?;
                    Ok(format!("Created {} ({})", created.name, created.udid))
                });
                cx.notify();
            }));
        let devices = self
            .state
            .sim_devices
            .iter()
            .enumerate()
            .map(|(idx, device)| Self::render_simulator_row(idx, device, cx));
        let runtimes = &self.state.prepared_runtimes;
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                section_card("Standby Pool & Runtimes")
                    .child(note(pool))
                    .child(note(format!(
                        "Prepared runtimes: {} · Default: {}",
                        runtimes.len(),
                        self.state
                            .default_create_runtime()
                            .as_deref()
                            .unwrap_or("automatic")
                    )))
                    .when_some(self.state.sim_notice.clone(), |card, notice| {
                        card.child(note(notice))
                    }),
            )
            .child(
                section_card("Simulator Devices")
                    .child(button_row().child(create))
                    .children(devices),
            )
    }

    fn render_simulator_row(
        idx: usize,
        device: &SimDeviceSummary,
        cx: &mut Context<'_, Self>,
    ) -> Div {
        let buttons = simulator_actions(&device.state).iter().map(|&action| {
            let udid = device.udid.clone();
            let name = device.name.clone();
            let label = action.label();
            action_button((label, idx), label).on_click(cx.listener(move |this, _, _, cx| {
                if !this.rpc_pending {
                    this.simulator_action(action, udid.clone(), name.clone(), cx);
                    cx.notify();
                }
            }))
        });
        inventory_row()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        button_row()
                            .child(device.name.clone())
                            .child(badge(device.state.clone(), simulator_color(&device.state))),
                    )
                    .child(note(format!("{} · {}", device.runtime_id, device.udid))),
            )
            .child(button_row().children(buttons))
    }

    fn render_toasts(&self, cx: &mut Context<'_, Self>) -> Div {
        let items = self
            .state
            .toasts
            .iter()
            .enumerate()
            .rev()
            .take(2)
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
            .when_some(self.state.pending_confirm.as_ref(), |root, action| {
                root.child(Self::confirmation_banner(action, cx))
            })
            .child(self.render_active_body(cx))
            .when(!self.state.toasts.is_empty(), |root| {
                root.child(self.render_toasts(cx))
            })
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
        .cursor_pointer()
        .hover(|style| style.border_color(rgb(COLOR_ACCENT)))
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

fn note(text: impl Into<String>) -> Div {
    div()
        .text_xs()
        .text_color(rgb(COLOR_MUTED))
        .child(text.into())
}

fn button_row() -> Div {
    div().flex().items_center().flex_wrap().gap_2()
}

fn inventory_row() -> Div {
    button_row()
        .justify_between()
        .py_2()
        .text_sm()
        .border_b_1()
        .border_color(rgb(COLOR_BORDER))
}

fn badge(label: impl Into<String>, color: u32) -> Div {
    div()
        .px_2()
        .py_1()
        .rounded_md()
        .border_1()
        .border_color(rgb(color))
        .text_xs()
        .text_color(rgb(color))
        .child(label.into())
}

fn render_apple_artifact_row(
    idx: usize,
    row: &AppleArtifactRow,
    cx: &mut Context<'_, ToolboxWindow>,
) -> Div {
    let label = format!("{} ({})", row.original_filename, row.short_hash);
    let details = format!(
        "{} · {} · {}",
        row.kind,
        row.version.as_deref().unwrap_or("Unknown version"),
        format_bytes_human(row.bytes)
    );
    let mut remove = action_button(("remove", idx), "Remove");
    if row.protected {
        remove = remove.opacity(0.45).cursor_default();
    } else {
        let action = ConfirmAction::RemoveAppleArtifact {
            sha256: row.sha256.clone(),
            label: label.clone(),
        };
        remove = remove.on_click(cx.listener(move |this, _, _, cx| {
            if !this.rpc_pending {
                this.state.request_confirm(action.clone());
                cx.notify();
            }
        }));
    }
    inventory_row()
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(label)
                .child(note(details))
                .when(row.protected, |info| {
                    info.child(note(format!("In use by {}", row.references.join(", "))))
                }),
        )
        .child(remove)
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
        use SimulatorAction::{Boot, Delete, Erase, Prewarm, Resume, Shutdown, Standby, Viewer};

        let booted = simulator_actions("Booted");
        assert_eq!(booted, &[Viewer, Standby, Shutdown]);
        let standby = simulator_actions("Standby");
        assert_eq!(standby, &[Resume, Shutdown]);
        let shutdown = simulator_actions("Shutdown");
        assert_eq!(shutdown, &[Boot, Prewarm, Erase, Delete]);
        assert_eq!(simulator_actions("Unknown"), shutdown);

        for (action, label) in [
            (Boot, "Boot"),
            (Viewer, "Open Viewer"),
            (Erase, "Erase"),
            (Delete, "Delete"),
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

    #[test]
    fn status_colors_and_update_counts_dont_expose_raw_payloads() {
        assert_eq!(simulator_color("Booted"), COLOR_OK);
        assert_eq!(simulator_color("Standby"), COLOR_ACCENT);
        assert_eq!(simulator_color("other"), COLOR_MUTED);
        let plan = serde_json::json!([
            {"update_available":true, "extra":"hidden"},
            {"update_available":false, "skipped_due_to_pin":true}
        ]);
        assert_eq!(
            update_summary(&plan).as_deref(),
            Some("1 available · 1 pinned")
        );
        assert_eq!(update_summary(&serde_json::Value::Null), None);
    }
}
