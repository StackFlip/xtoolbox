//! Pure state types, picker options, validation, reconciliation, toast
//! formatters, and Cupertino inline drawers for simulator `.app` launch, clone,
//! installed apps, terminate, and keychain operations.

use gpui_kit::component::Icon;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::{Div, Entity, FontWeight, PathPromptOptions, SharedString, div, prelude::*, px};
use xtoolbox_core::runner::{RunOutcome, SimDeviceSummary};

use crate::daemon::{SimAppType, SimClonePayload, SimInstalledApp, SimKeychainAction};
use crate::theme::cupertino::CupertinoTokens;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, cupertino_button,
    cupertino_inline_error, cupertino_pill, cupertino_segment_button, cupertino_segmented_bar,
    mono_code_chip,
};
use crate::ui::shell_view::AppShellWindow;
use crate::ui::simulators_view::{
    PendingSimAction, PendingSimConfirm, SimDevicePhase, classify_device_phase,
};

/// Maximum number of installed simulator application rows displayed in the Tools drawer.
pub const SIM_APPS_DISPLAY_MAX: usize = 50;

/// Maximum UTF-8 byte length accepted for a cloned simulator display name.
pub const SIM_CLONE_NAME_LEN_MAX: usize = 128;

const CLONE_SUFFIX: &str = " Copy";
const DEFAULT_CLONE_FALLBACK_NAME: &str = "Simulator Copy";

/// Artifact target requested from the native OS file picker in the Simulators page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimPickerTarget {
    /// An iOS Simulator `.app` bundle directory.
    AppBundle,
    /// A certificate file (`.cer`, `.crt`, `.pem`, or `.der`) for simulator keychain trust.
    Certificate,
}

/// Active tab inside a booted simulator's inline Tools drawer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimToolsTab {
    /// Installed applications list and terminate actions (`sim.listapps` / `sim.terminate`).
    Apps,
    /// Deep-link URL launcher (`sim.openurl`).
    OpenUrl,
    /// Keychain certificate trust and reset actions (`sim.keychain`).
    Keychain,
}

impl SimToolsTab {
    /// Returns the concise Cupertino segmented control label for this tab.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Apps => "Apps",
            Self::OpenUrl => "Open URL",
            Self::Keychain => "Keychain",
        }
    }
}

/// Visibility filter applied to installed applications inside the Tools drawer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstalledAppsFilter {
    /// Show user-installed (and unclassified) apps while hiding built-in `System` apps.
    User,
    /// Show every installed application returned by `sim.listapps`.
    All,
}

impl InstalledAppsFilter {
    /// Returns the concise Cupertino segmented control label for this filter.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::All => "All",
        }
    }
}

/// Asynchronous load state for a simulator's installed applications (`sim.listapps`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DeviceAppsLoadState {
    /// Installed application list has not been requested yet.
    #[default]
    Idle,
    /// A `sim.listapps` request is in flight.
    Loading,
    /// Installed applications loaded and normalized.
    Ready(Vec<SimInstalledApp>),
    /// Loading installed applications failed with a user-facing error.
    Error(String),
}

/// Active inline per-device drawer attached to a simulator row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceDrawer {
    /// Inline clone name drawer attached to a shutdown simulator device.
    Clone {
        /// Source simulator device UDID.
        udid: String,
    },
    /// Inline tools drawer attached to a booted simulator device.
    Tools {
        /// Target booted simulator device UDID.
        udid: String,
        /// Selected tab within the tools drawer.
        tab: SimToolsTab,
    },
}

impl DeviceDrawer {
    /// Returns the simulator device UDID that owns this drawer.
    #[must_use]
    pub fn udid(&self) -> &str {
        match self {
            Self::Clone { udid } | Self::Tools { udid, .. } => udid,
        }
    }
}

/// Builds platform-safe native file picker options (`gpui_platform_linux` treats
/// `directories: true` as folder-only, so certificates must use `directories: false`
/// while `.app` bundles set `files: is_macos`).
#[must_use]
pub fn sim_path_prompt_options(target: SimPickerTarget, is_macos: bool) -> PathPromptOptions {
    match target {
        SimPickerTarget::AppBundle => PathPromptOptions {
            files: is_macos,
            directories: true,
            multiple: false,
            prompt: Some(SharedString::from("Choose")),
        },
        SimPickerTarget::Certificate => PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("Choose")),
        },
    }
}

/// Builds a bounded default clone display name from `source_name` without splitting UTF-8 characters.
///
/// # Panics
///
/// Panics only if internal non-empty or byte-length postconditions fail.
#[must_use]
pub fn default_clone_name(source_name: &str) -> String {
    let trimmed = source_name.trim();
    if trimmed.is_empty() {
        return String::from(DEFAULT_CLONE_FALLBACK_NAME);
    }
    let max_prefix_bytes = SIM_CLONE_NAME_LEN_MAX.saturating_sub(CLONE_SUFFIX.len());
    let prefix = utf8_prefix_within_bytes(trimmed, max_prefix_bytes).trim_end();
    let result = if prefix.is_empty() {
        String::from(DEFAULT_CLONE_FALLBACK_NAME)
    } else {
        format!("{prefix}{CLONE_SUFFIX}")
    };
    assert_ne!(result, "");
    assert!(result.len() <= SIM_CLONE_NAME_LEN_MAX);
    result
}

fn utf8_prefix_within_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let cutoff = text
        .char_indices()
        .take_while(|&(idx, ch)| idx.saturating_add(ch.len_utf8()) <= max_bytes)
        .last()
        .map_or(0, |(idx, ch)| idx.saturating_add(ch.len_utf8()));
    let prefix = text.get(..cutoff).unwrap_or("");
    assert!(prefix.len() <= max_bytes);
    prefix
}

/// Validates and trims a cloned simulator name against safety and byte-length bounds.
///
/// # Errors
///
/// Returns a user-facing validation error if the trimmed input is empty, starts
/// with `'-'`, contains control characters, or exceeds [`SIM_CLONE_NAME_LEN_MAX`] bytes.
///
/// # Panics
///
/// Panics only if internal postconditions on the validated name fail.
pub fn validate_clone_name(raw_input: &str) -> Result<String, String> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err(String::from("Enter a name for the cloned simulator."));
    }
    if trimmed.starts_with('-') {
        return Err(String::from("Simulator name cannot start with '-'."));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(String::from(
            "Simulator name cannot contain control characters.",
        ));
    }
    if trimmed.len() > SIM_CLONE_NAME_LEN_MAX {
        return Err(format!(
            "Simulator name must be at most {SIM_CLONE_NAME_LEN_MAX} bytes."
        ));
    }
    assert_ne!(trimmed, "");
    assert!(trimmed.len() <= SIM_CLONE_NAME_LEN_MAX);
    Ok(trimmed.to_owned())
}

/// Returns `true` when `device` can install and launch a `.app` bundle via `sim.run`.
#[must_use]
pub fn is_device_eligible_for_run_app(device: &SimDeviceSummary, is_macos: bool) -> bool {
    device.available
        && matches!(
            classify_device_phase(device, is_macos),
            SimDevicePhase::Booted | SimDevicePhase::Standby | SimDevicePhase::Shutdown
        )
}

/// Returns `true` when `device` can be cloned via `sim.clone` (available and shutdown).
#[must_use]
pub fn is_device_eligible_for_clone(device: &SimDeviceSummary) -> bool {
    device.available && device.state.eq_ignore_ascii_case("Shutdown")
}

/// Returns `true` when `device` supports live Tools drawer actions (available and booted).
#[must_use]
pub fn is_device_eligible_for_tools(device: &SimDeviceSummary) -> bool {
    device.available && device.state.eq_ignore_ascii_case("Booted")
}

/// Chooses the default installed-apps filter (`User` when system apps exist, else `All`).
#[must_use]
pub fn default_apps_filter(apps: &[SimInstalledApp]) -> InstalledAppsFilter {
    if apps.iter().any(|app| app.app_type == SimAppType::System) {
        InstalledAppsFilter::User
    } else {
        InstalledAppsFilter::All
    }
}

/// Filters `apps` according to `filter`, keeping `User` and `Unknown` apps in `User` mode.
///
/// # Panics
///
/// Panics only if the filtered count exceeds `apps.len()`.
#[must_use]
pub fn filter_installed_apps(
    apps: &[SimInstalledApp],
    filter: InstalledAppsFilter,
) -> Vec<&SimInstalledApp> {
    let filtered: Vec<&SimInstalledApp> = match filter {
        InstalledAppsFilter::All => apps.iter().collect(),
        InstalledAppsFilter::User => apps
            .iter()
            .filter(|app| app.app_type != SimAppType::System)
            .collect(),
    };
    assert!(filtered.len() <= apps.len());
    filtered
}

/// Action required after a `sim.run` `.app` install/launch completes (`0` bools).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppsPostRunAction {
    /// Target device does not have a Tools drawer open.
    Noop,
    /// Target device has Tools → Apps visible and should reload immediately.
    ReloadNow,
    /// Target device has Tools open on another tab; cached apps were invalidated.
    Invalidated,
}

/// Resolves the effective apps filter, using `explicit` when chosen or [`default_apps_filter`] otherwise.
#[must_use]
pub fn effective_apps_filter(
    explicit: Option<InstalledAppsFilter>,
    apps: &[SimInstalledApp],
) -> InstalledAppsFilter {
    explicit.unwrap_or_else(|| default_apps_filter(apps))
}

/// Applies the result of `sim.listapps` without clobbering an explicit filter choice in `apps_filter`.
pub fn apply_apps_load_result(
    apps_state: &mut DeviceAppsLoadState,
    apps_filter: &mut Option<InstalledAppsFilter>,
    result: Result<Vec<SimInstalledApp>, String>,
) {
    match result {
        Ok(apps) => {
            let _ = apps_filter;
            *apps_state = DeviceAppsLoadState::Ready(apps);
        }
        Err(err) => {
            *apps_state = DeviceAppsLoadState::Error(err);
        }
    }
}

/// Keeps or invalidates cached Tools → Apps state after `sim.run` succeeds on `target_udid`.
pub fn handle_apps_state_after_run(
    device_drawer: Option<&DeviceDrawer>,
    target_udid: &str,
    apps_state: &mut DeviceAppsLoadState,
    apps_load_generation: &mut u64,
) -> AppsPostRunAction {
    match device_drawer {
        Some(DeviceDrawer::Tools {
            udid,
            tab: SimToolsTab::Apps,
        }) if udid == target_udid => AppsPostRunAction::ReloadNow,
        Some(DeviceDrawer::Tools { udid, .. }) if udid == target_udid => {
            *apps_load_generation = apps_load_generation.wrapping_add(1);
            *apps_state = DeviceAppsLoadState::Idle;
            AppsPostRunAction::Invalidated
        }
        _ => AppsPostRunAction::Noop,
    }
}

/// Clears device-scoped confirmations and drawers hidden by active filter/search criteria.
///
/// Leaves [`PendingSimConfirm::PoolLease`] intact because standby leases live outside the device list.
/// Returns `true` when an open [`DeviceDrawer`] was dismissed.
pub(crate) fn reconcile_hidden_interactions(
    visible_udids: &[&str],
    pending_confirm: &mut Option<PendingSimConfirm>,
    device_drawer: &mut Option<DeviceDrawer>,
) -> bool {
    if let Some(PendingSimConfirm::Device { udid, .. }) = pending_confirm.as_ref()
        && !visible_udids.contains(&udid.as_str())
    {
        *pending_confirm = None;
    }
    let Some(drawer) = device_drawer.as_ref() else {
        return false;
    };
    if visible_udids.contains(&drawer.udid()) {
        return false;
    }
    *device_drawer = None;
    true
}

/// Clears `drawer` if the target simulator is missing or no longer eligible for that drawer mode.
///
/// Returns `true` if `drawer` was cleared.
///
/// # Panics
///
/// Panics only if the postcondition verifying `drawer.is_none()` after clearing fails.
pub fn reconcile_device_drawer_after_refresh(
    devices: &[SimDeviceSummary],
    drawer: &mut Option<DeviceDrawer>,
) -> bool {
    let Some(current) = drawer.as_ref() else {
        return false;
    };
    let still_eligible = match current {
        DeviceDrawer::Clone { udid } => devices
            .iter()
            .find(|dev| dev.udid == *udid)
            .is_some_and(is_device_eligible_for_clone),
        DeviceDrawer::Tools { udid, .. } => devices
            .iter()
            .find(|dev| dev.udid == *udid)
            .is_some_and(is_device_eligible_for_tools),
    };
    if still_eligible {
        return false;
    }
    *drawer = None;
    assert!(drawer.is_none());
    true
}

/// Formats the success toast message for a `sim.run` `.app` bundle launch.
#[must_use]
pub fn format_run_app_toast(outcome: &RunOutcome) -> String {
    match outcome.pid {
        Some(pid) => format!(
            "Launched {} on {} (PID {pid}).",
            outcome.bundle_id, outcome.device.name
        ),
        None => format!("Launched {} on {}.", outcome.bundle_id, outcome.device.name),
    }
}

/// Formats the success toast message for a `sim.clone` response.
#[must_use]
pub fn format_clone_toast(payload: &SimClonePayload) -> String {
    match payload
        .udid
        .as_deref()
        .map(str::trim)
        .filter(|udid| !udid.is_empty())
    {
        Some(udid) => format!("Cloned simulator as {} ({udid}).", payload.new_name),
        None => format!("Cloned simulator as {}.", payload.new_name),
    }
}

/// Formats the success toast message for a `sim.keychain` mutation.
#[must_use]
pub fn format_keychain_toast(action: SimKeychainAction) -> String {
    match action {
        SimKeychainAction::AddRootCert => {
            String::from("Added root CA certificate to simulator keychain.")
        }
        SimKeychainAction::AddCert => String::from("Added certificate to simulator keychain."),
        SimKeychainAction::Reset => String::from("Reset simulator keychain."),
    }
}

/// Borrowed view properties for [`render_clone_drawer`].
pub(super) struct CloneDrawerProps<'a> {
    /// Live text input for the cloned simulator display name.
    pub(super) clone_name_input: &'a Entity<InputState>,
    /// Whether simulator mutations are currently locked.
    pub(super) locked: bool,
}

/// Borrowed view properties for [`render_tools_drawer`].
pub(super) struct ToolsDrawerProps<'a> {
    /// Target booted simulator device UDID.
    pub(super) udid: &'a str,
    /// Active tab inside the Tools drawer.
    pub(super) tab: SimToolsTab,
    /// Installed applications fetch state.
    pub(super) apps_state: &'a DeviceAppsLoadState,
    /// Optional user-selected apps filter (`None` uses the automatic default).
    pub(super) apps_filter: Option<InstalledAppsFilter>,
    /// Live text input for the Open URL tab.
    pub(super) open_url_input: &'a Entity<InputState>,
    /// Monospace font family for bundle identifiers.
    pub(super) mono_family: &'a SharedString,
    /// Whether simulator mutations are currently locked.
    pub(super) locked: bool,
}

struct InstalledAppRowProps<'a> {
    idx: usize,
    udid: &'a str,
    app: &'a SimInstalledApp,
    mono_family: &'a SharedString,
    locked: bool,
    show_divider: bool,
}

/// Renders the inline simulator clone drawer directly beneath a shutdown device row.
#[must_use]
pub(super) fn render_clone_drawer(
    props: &CloneDrawerProps<'_>,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let locked = props.locked;
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_2()
        .px_4()
        .py(px(9.))
        .bg(tokens.inset)
        .border_t_1()
        .border_color(tokens.separator)
        .child(
            div()
                .min_w(px(200.))
                .flex_1()
                .child(Input::new(props.clone_name_input).disabled(locked)),
        )
        .child(
            cupertino_button(
                "sim-clone-submit",
                CupertinoButtonLabel::Text("Clone"),
                CupertinoButtonVariant::Filled,
                CupertinoButtonSize::Medium,
                locked,
                tokens,
            )
            .when(!locked, |btn| {
                btn.on_click(cx.listener(|this, _, window, cx| {
                    this.submit_clone_simulator(window, cx);
                }))
            }),
        )
        .child(
            cupertino_button(
                "sim-clone-cancel",
                CupertinoButtonLabel::Text("Cancel"),
                CupertinoButtonVariant::Borderless,
                CupertinoButtonSize::Medium,
                locked,
                tokens,
            )
            .when(!locked, |btn| {
                btn.on_click(cx.listener(|this, _, window, cx| {
                    this.close_device_drawer(window, cx);
                    this.focus_handle.focus(window, cx);
                    cx.notify();
                }))
            }),
        )
}

/// Renders the inline Tools drawer (`Apps` | `Open URL` | `Keychain`) beneath a booted device row.
#[must_use]
pub(super) fn render_tools_drawer(
    props: &ToolsDrawerProps<'_>,
    err_icon: Icon,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    div()
        .flex()
        .flex_col()
        .bg(tokens.inset)
        .border_t_1()
        .border_color(tokens.separator)
        .child(render_tools_drawer_header(
            props.tab,
            props.locked,
            tokens,
            cx,
        ))
        .child(match props.tab {
            SimToolsTab::Apps => render_tools_apps_tab(props, err_icon, tokens, cx),
            SimToolsTab::OpenUrl => {
                render_tools_open_url_tab(props.open_url_input, props.locked, tokens, cx)
            }
            SimToolsTab::Keychain => {
                render_tools_keychain_tab(props.udid, props.locked, tokens, cx)
            }
        })
}

fn render_tools_drawer_header(
    active_tab: SimToolsTab,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut tabs_bar = cupertino_segmented_bar(tokens);
    for tab in [
        SimToolsTab::Apps,
        SimToolsTab::OpenUrl,
        SimToolsTab::Keychain,
    ] {
        let active = active_tab == tab;
        tabs_bar = tabs_bar.child(
            cupertino_segment_button(
                SharedString::from(format!("sim-tools-tab-{}", tab.label())),
                tab.label(),
                active,
                tokens,
            )
            .when(!locked && !active, |btn| {
                btn.on_click(cx.listener(move |this, _, window, cx| {
                    this.select_tools_tab(tab, window, cx);
                }))
            }),
        );
    }
    let close_btn = cupertino_button(
        "sim-tools-close",
        CupertinoButtonLabel::Text("Close"),
        CupertinoButtonVariant::Borderless,
        CupertinoButtonSize::Medium,
        locked,
        tokens,
    )
    .when(!locked, |btn| {
        btn.on_click(cx.listener(|this, _, window, cx| {
            this.close_device_drawer(window, cx);
            this.focus_handle.focus(window, cx);
            cx.notify();
        }))
    });

    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .px_4()
        .py(px(8.))
        .border_b_1()
        .border_color(tokens.separator)
        .child(tabs_bar)
        .child(close_btn)
}

fn render_tools_apps_tab(
    props: &ToolsDrawerProps<'_>,
    err_icon: Icon,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    match props.apps_state {
        DeviceAppsLoadState::Idle | DeviceAppsLoadState::Loading => div()
            .px_4()
            .py(px(12.))
            .text_size(px(12.))
            .text_color(tokens.label_secondary)
            .child("Loading installed applications…"),
        DeviceAppsLoadState::Error(err) => {
            let udid = props.udid.to_owned();
            let retry_btn = cupertino_button(
                "sim-apps-retry",
                CupertinoButtonLabel::Text("Try Again"),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                props.locked,
                tokens,
            )
            .when(!props.locked, |btn| {
                btn.on_click(cx.listener(move |this, _, _, cx| {
                    this.trigger_load_sim_apps(udid.clone(), cx);
                }))
            });
            div()
                .flex()
                .flex_col()
                .gap_2()
                .px_4()
                .py(px(12.))
                .child(cupertino_inline_error(err.clone(), err_icon, tokens))
                .child(div().flex().child(retry_btn))
        }
        DeviceAppsLoadState::Ready(apps) => {
            let active_filter = effective_apps_filter(props.apps_filter, apps);
            div()
                .flex()
                .flex_col()
                .child(render_tools_apps_toolbar(
                    props.udid,
                    apps,
                    active_filter,
                    props.locked,
                    tokens,
                    cx,
                ))
                .child(render_tools_apps_list(
                    props,
                    apps,
                    active_filter,
                    tokens,
                    cx,
                ))
        }
    }
}

fn render_tools_apps_toolbar(
    udid: &str,
    apps: &[SimInstalledApp],
    active_filter: InstalledAppsFilter,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let user_count = filter_installed_apps(apps, InstalledAppsFilter::User).len();
    let total_count = apps.len();
    let mut filter_bar = cupertino_segmented_bar(tokens);
    for (filter, label) in [
        (InstalledAppsFilter::User, format!("User ({user_count})")),
        (InstalledAppsFilter::All, format!("All ({total_count})")),
    ] {
        let active = active_filter == filter;
        filter_bar = filter_bar.child(
            cupertino_segment_button(
                SharedString::from(format!("sim-apps-filter-{}", filter.label())),
                &label,
                active,
                tokens,
            )
            .when(!locked && !active, |btn| {
                btn.on_click(cx.listener(move |this, _, _, cx| {
                    this.sim_ui.apps_filter = Some(filter);
                    cx.notify();
                }))
            }),
        );
    }
    let u_refresh = udid.to_owned();
    let refresh_btn = cupertino_button(
        "sim-apps-refresh",
        CupertinoButtonLabel::Text("Refresh"),
        CupertinoButtonVariant::Bordered,
        CupertinoButtonSize::Medium,
        locked,
        tokens,
    )
    .when(!locked, |btn| {
        btn.on_click(cx.listener(move |this, _, _, cx| {
            this.trigger_load_sim_apps(u_refresh.clone(), cx);
        }))
    });

    div()
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap_2()
        .px_4()
        .py(px(8.))
        .border_b_1()
        .border_color(tokens.separator)
        .child(filter_bar)
        .child(refresh_btn)
}

fn render_tools_apps_list(
    props: &ToolsDrawerProps<'_>,
    apps: &[SimInstalledApp],
    active_filter: InstalledAppsFilter,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    if apps.is_empty() {
        return div()
            .px_4()
            .py(px(12.))
            .text_size(px(12.))
            .text_color(tokens.label_secondary)
            .child("No applications installed on this simulator.");
    }
    let filtered = filter_installed_apps(apps, active_filter);
    if filtered.is_empty() {
        return render_empty_user_apps_notice(props.locked, tokens, cx);
    }
    let total_filtered = filtered.len();
    let shown_count = total_filtered.min(SIM_APPS_DISPLAY_MAX);
    let has_footer = total_filtered > SIM_APPS_DISPLAY_MAX;
    let mut stack = div().flex().flex_col();
    for (idx, app) in filtered.into_iter().take(SIM_APPS_DISPLAY_MAX).enumerate() {
        stack = stack.child(render_installed_app_row(
            &InstalledAppRowProps {
                idx,
                udid: props.udid,
                app,
                mono_family: props.mono_family,
                locked: props.locked,
                show_divider: idx + 1 < shown_count || has_footer,
            },
            tokens,
            cx,
        ));
    }
    if has_footer {
        stack = stack.child(
            div()
                .px_4()
                .py(px(8.))
                .text_size(px(11.5))
                .text_color(tokens.label_secondary)
                .child(format!(
                    "Showing {SIM_APPS_DISPLAY_MAX} of {total_filtered} apps"
                )),
        );
    }
    stack
}

fn render_empty_user_apps_notice(
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .px_4()
        .py(px(10.))
        .child(
            div()
                .text_size(px(12.))
                .text_color(tokens.label_secondary)
                .child("No user-installed applications."),
        )
        .child(
            cupertino_button(
                "sim-apps-show-all",
                CupertinoButtonLabel::Text("Show All"),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                locked,
                tokens,
            )
            .when(!locked, |btn| {
                btn.on_click(cx.listener(|this, _, _, cx| {
                    this.sim_ui.apps_filter = Some(InstalledAppsFilter::All);
                    cx.notify();
                }))
            }),
        )
}

fn render_installed_app_row(
    row: &InstalledAppRowProps<'_>,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let app = row.app;
    let mut title_line = div().flex().flex_wrap().items_center().gap_2().child(
        div()
            .text_size(px(12.5))
            .font_weight(FontWeight::MEDIUM)
            .text_color(tokens.label)
            .child(app.display_name.clone()),
    );
    if let Some(version) = app
        .version
        .as_deref()
        .map(str::trim)
        .filter(|ver| !ver.is_empty())
    {
        title_line = title_line.child(
            div()
                .text_size(px(11.5))
                .text_color(tokens.label_secondary)
                .child(version.to_owned()),
        );
    }
    if app.app_type == SimAppType::System {
        title_line = title_line.child(cupertino_pill("System", tokens.label_secondary, tokens));
    }

    let udid = row.udid.to_owned();
    let bundle_id = app.bundle_id.clone();
    let terminate_btn = cupertino_button(
        SharedString::from(format!("sim-app-terminate-{}", row.idx)),
        CupertinoButtonLabel::Text("Terminate"),
        CupertinoButtonVariant::Bordered,
        CupertinoButtonSize::Medium,
        row.locked,
        tokens,
    )
    .when(!row.locked, |btn| {
        btn.on_click(cx.listener(move |this, _, window, cx| {
            this.trigger_sim_terminate(udid.clone(), bundle_id.clone(), window, cx);
        }))
    });

    div()
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap_3()
        .px_4()
        .py(px(8.))
        .when(row.show_divider, |this| {
            this.border_b_1().border_color(tokens.separator)
        })
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(3.))
                .min_w_0()
                .flex_1()
                .child(title_line)
                .child(div().flex().child(mono_code_chip(
                    app.bundle_id.clone(),
                    row.mono_family.clone(),
                    tokens,
                ))),
        )
        .child(terminate_btn)
}

fn render_tools_open_url_tab(
    open_url_input: &Entity<InputState>,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2()
        .px_4()
        .py(px(10.))
        .child(
            div()
                .min_w_0()
                .flex_1()
                .child(Input::new(open_url_input).disabled(locked)),
        )
        .child(
            cupertino_button(
                "sim-openurl-send",
                CupertinoButtonLabel::Text("Open"),
                CupertinoButtonVariant::Filled,
                CupertinoButtonSize::Medium,
                locked,
                tokens,
            )
            .when(!locked, |btn| {
                btn.on_click(cx.listener(|this, _, window, cx| {
                    this.submit_open_url(window, cx);
                }))
            }),
        )
}

fn render_tools_keychain_tab(
    udid: &str,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut actions = div().flex().flex_wrap().items_center().gap_2();
    for (id, label, action) in [
        (
            "sim-keychain-add-root",
            "Add Root CA…",
            SimKeychainAction::AddRootCert,
        ),
        (
            "sim-keychain-add-cert",
            "Add Certificate…",
            SimKeychainAction::AddCert,
        ),
    ] {
        let u_pick = udid.to_owned();
        actions = actions.child(
            cupertino_button(
                id,
                CupertinoButtonLabel::Text(label),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                locked,
                tokens,
            )
            .when(!locked, |btn| {
                btn.on_click(cx.listener(move |this, _, window, cx| {
                    this.trigger_keychain_cert_picker(u_pick.clone(), action, window, cx);
                }))
            }),
        );
    }

    actions = actions.child(render_keychain_reset_button(udid, locked, tokens, cx));

    div()
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap_3()
        .px_4()
        .py(px(10.))
        .child(
            div()
                .min_w(px(200.))
                .flex_1()
                .text_size(px(12.))
                .text_color(tokens.label_secondary)
                .child(
                    "Install a .cer, .crt, .pem, or .der certificate in the simulator keychain, \
                     or reset custom certificates.",
                ),
        )
        .child(actions)
}

fn render_keychain_reset_button(
    udid: &str,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> impl IntoElement {
    let u_reset = udid.to_owned();
    cupertino_button(
        "sim-keychain-reset",
        CupertinoButtonLabel::Text(PendingSimAction::ResetKeychain.button_label()),
        CupertinoButtonVariant::Borderless,
        CupertinoButtonSize::Medium,
        locked,
        tokens,
    )
    .when(!locked, |btn| btn.text_color(tokens.err))
    .when(!locked, |btn| {
        btn.on_click(cx.listener(move |this, _, window, cx| {
            this.arm_sim_confirm(
                PendingSimConfirm::Device {
                    udid: u_reset.clone(),
                    action: PendingSimAction::ResetKeychain,
                },
                window,
                cx,
            );
        }))
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn sim_dev(udid: &str, name: &str, state: &str, available: bool) -> SimDeviceSummary {
        SimDeviceSummary {
            udid: udid.to_owned(),
            name: name.to_owned(),
            state: state.to_owned(),
            runtime_id: String::from("com.apple.CoreSimulator.SimRuntime.iOS-26-5"),
            available,
        }
    }

    fn installed_app(bundle_id: &str, name: &str, app_type: SimAppType) -> SimInstalledApp {
        SimInstalledApp {
            bundle_id: bundle_id.to_owned(),
            display_name: name.to_owned(),
            version: Some(String::from("1.0")),
            app_type,
        }
    }

    #[test]
    fn apps_filter_and_post_run_transitions_preserve_explicit_filter_and_invalidate() {
        let user_only = [installed_app(
            "dev.stackflip.Demo",
            "Demo",
            SimAppType::User,
        )];
        let mixed = [
            installed_app("dev.stackflip.Demo", "Demo", SimAppType::User),
            installed_app("com.apple.Preferences", "Settings", SimAppType::System),
        ];

        let mut explicit_filter: Option<InstalledAppsFilter> = None;
        let mut apps_state = DeviceAppsLoadState::Loading;
        apply_apps_load_result(
            &mut apps_state,
            &mut explicit_filter,
            Ok(user_only.to_vec()),
        );
        assert_eq!(
            effective_apps_filter(explicit_filter, &user_only),
            InstalledAppsFilter::All
        );
        assert_eq!(
            effective_apps_filter(explicit_filter, &mixed),
            InstalledAppsFilter::User
        );

        explicit_filter = Some(InstalledAppsFilter::All);
        apply_apps_load_result(&mut apps_state, &mut explicit_filter, Ok(mixed.to_vec()));
        assert_eq!(explicit_filter, Some(InstalledAppsFilter::All));
        assert_eq!(
            effective_apps_filter(explicit_filter, &mixed),
            InstalledAppsFilter::All
        );

        let mut app_gen = 7_u64;
        let open_url_drawer = DeviceDrawer::Tools {
            udid: String::from("U1"),
            tab: SimToolsTab::OpenUrl,
        };
        assert_eq!(
            handle_apps_state_after_run(
                Some(&open_url_drawer),
                "U1",
                &mut apps_state,
                &mut app_gen
            ),
            AppsPostRunAction::Invalidated
        );
        assert_eq!(apps_state, DeviceAppsLoadState::Idle);
        assert_eq!(app_gen, 8);

        let apps_drawer = DeviceDrawer::Tools {
            udid: String::from("U1"),
            tab: SimToolsTab::Apps,
        };
        assert_eq!(
            handle_apps_state_after_run(Some(&apps_drawer), "U1", &mut apps_state, &mut app_gen),
            AppsPostRunAction::ReloadNow
        );
        assert_eq!(
            handle_apps_state_after_run(Some(&apps_drawer), "U2", &mut apps_state, &mut app_gen),
            AppsPostRunAction::Noop
        );
    }

    #[test]
    fn reconcile_hidden_interactions_dismisses_filtered_devices_only() {
        let mut confirm = Some(PendingSimConfirm::Device {
            udid: String::from("U1"),
            action: PendingSimAction::Delete,
        });
        let mut drawer = Some(DeviceDrawer::Clone {
            udid: String::from("U1"),
        });
        assert!(!reconcile_hidden_interactions(
            &["U1", "U2"],
            &mut confirm,
            &mut drawer
        ));
        assert!(confirm.is_some());
        assert!(drawer.is_some());

        assert!(reconcile_hidden_interactions(
            &["U2"],
            &mut confirm,
            &mut drawer
        ));
        assert!(confirm.is_none());
        assert!(drawer.is_none());

        let mut lease_confirm = Some(PendingSimConfirm::PoolLease {
            lease_id: String::from("L-9"),
        });
        assert!(!reconcile_hidden_interactions(
            &[],
            &mut lease_confirm,
            &mut drawer
        ));
        assert!(matches!(
            lease_confirm,
            Some(PendingSimConfirm::PoolLease { ref lease_id }) if lease_id == "L-9"
        ));
    }

    #[test]
    fn sim_path_prompt_options_respects_linux_and_macos_picker_rules() {
        let linux_app = sim_path_prompt_options(SimPickerTarget::AppBundle, false);
        assert!(!linux_app.files);
        assert!(linux_app.directories);
        assert!(!linux_app.multiple);
        assert_eq!(linux_app.prompt.as_deref(), Some("Choose"));

        let mac_app = sim_path_prompt_options(SimPickerTarget::AppBundle, true);
        assert!(mac_app.files);
        assert!(mac_app.directories);
        assert!(!mac_app.multiple);
        assert_eq!(mac_app.prompt.as_deref(), Some("Choose"));

        for is_macos in [false, true] {
            let cert = sim_path_prompt_options(SimPickerTarget::Certificate, is_macos);
            assert!(cert.files);
            assert!(!cert.directories);
            assert!(!cert.multiple);
            assert_eq!(cert.prompt.as_deref(), Some("Choose"));
        }
    }

    #[test]
    fn default_clone_name_handles_empty_ascii_and_multibyte_truncation() {
        assert_eq!(default_clone_name(""), "Simulator Copy");
        assert_eq!(default_clone_name("   \t\n "), "Simulator Copy");
        assert_eq!(default_clone_name("  iPhone 17e  "), "iPhone 17e Copy");

        let exact_fit = "b".repeat(123);
        assert_eq!(default_clone_name(&exact_fit), format!("{exact_fit} Copy"));
        assert_eq!(default_clone_name(&exact_fit).len(), SIM_CLONE_NAME_LEN_MAX);

        let long_ascii = "a".repeat(200);
        let ascii_copy = default_clone_name(&long_ascii);
        assert_eq!(ascii_copy.len(), SIM_CLONE_NAME_LEN_MAX);
        assert!(ascii_copy.ends_with(" Copy"));
        assert_eq!(ascii_copy, format!("{} Copy", "a".repeat(123)));

        let long_utf8 = "é".repeat(80);
        let utf8_copy = default_clone_name(&long_utf8);
        assert!(utf8_copy.len() <= SIM_CLONE_NAME_LEN_MAX);
        assert_eq!(utf8_copy.len(), 122 + 5);
        assert!(utf8_copy.ends_with(" Copy"));
        assert_eq!(utf8_copy, format!("{} Copy", "é".repeat(61)));

        let emojis = "📱".repeat(40);
        let emoji_copy = default_clone_name(&emojis);
        assert!(emoji_copy.len() <= SIM_CLONE_NAME_LEN_MAX);
        assert_eq!(emoji_copy.len(), 120 + 5);
        assert!(emoji_copy.ends_with(" Copy"));

        // Truncating a name with a space just before the byte cutoff does not leave double spaces.
        let space_boundary = format!("{} tail", "a".repeat(122));
        let trimmed_copy = default_clone_name(&space_boundary);
        assert_eq!(trimmed_copy, format!("{} Copy", "a".repeat(122)));
    }

    #[test]
    fn validate_clone_name_accepts_valid_and_rejects_unsafe_inputs() {
        assert_eq!(
            validate_clone_name("  iPhone 16 Pro Copy  ").unwrap(),
            "iPhone 16 Pro Copy"
        );
        assert_eq!(
            validate_clone_name(&"x".repeat(SIM_CLONE_NAME_LEN_MAX))
                .unwrap()
                .len(),
            SIM_CLONE_NAME_LEN_MAX
        );

        assert_eq!(
            validate_clone_name("   ").unwrap_err(),
            "Enter a name for the cloned simulator."
        );
        assert_eq!(
            validate_clone_name("-flag").unwrap_err(),
            "Simulator name cannot start with '-'."
        );
        assert_eq!(
            validate_clone_name("bad\nname").unwrap_err(),
            "Simulator name cannot contain control characters."
        );
        assert_eq!(
            validate_clone_name("bad\x07name").unwrap_err(),
            "Simulator name cannot contain control characters."
        );
        let too_long = "a".repeat(SIM_CLONE_NAME_LEN_MAX + 1);
        assert!(validate_clone_name(&too_long).is_err());
    }

    #[test]
    fn eligibility_helpers_gate_by_availability_state_and_platform() {
        let booted = sim_dev("U1", "Booted", "Booted", true);
        let standby = sim_dev("U2", "Standby", "Standby", true);
        let shutdown = sim_dev("U3", "Shutdown", "Shutdown", true);
        let booting = sim_dev("U4", "Booting", "Booting", true);
        let unavail = sim_dev("U5", "Unavail", "Booted", false);

        assert!(is_device_eligible_for_run_app(&booted, false));
        assert!(is_device_eligible_for_run_app(&booted, true));
        assert!(is_device_eligible_for_run_app(&standby, false));
        assert!(!is_device_eligible_for_run_app(&standby, true));
        assert!(is_device_eligible_for_run_app(&shutdown, false));
        assert!(is_device_eligible_for_run_app(&shutdown, true));
        assert!(!is_device_eligible_for_run_app(&booting, false));
        assert!(!is_device_eligible_for_run_app(&unavail, false));

        assert!(!is_device_eligible_for_clone(&booted));
        assert!(!is_device_eligible_for_clone(&standby));
        assert!(is_device_eligible_for_clone(&shutdown));
        assert!(!is_device_eligible_for_clone(&booting));
        assert!(!is_device_eligible_for_clone(&sim_dev(
            "U6", "Off", "Shutdown", false
        )));

        assert!(is_device_eligible_for_tools(&booted));
        assert!(!is_device_eligible_for_tools(&standby));
        assert!(!is_device_eligible_for_tools(&shutdown));
        assert!(!is_device_eligible_for_tools(&booting));
        assert!(!is_device_eligible_for_tools(&unavail));
    }

    #[test]
    fn installed_apps_default_and_filter_handle_system_user_and_unknown() {
        let user_app = installed_app("dev.app.One", "One", SimAppType::User);
        let unknown_app = installed_app("dev.app.Two", "Two", SimAppType::Unknown);
        let system_app = installed_app("com.apple.mobilesafari", "Safari", SimAppType::System);

        assert_eq!(default_apps_filter(&[]), InstalledAppsFilter::All);
        assert_eq!(
            default_apps_filter(&[user_app.clone(), unknown_app.clone()]),
            InstalledAppsFilter::All
        );
        assert_eq!(
            default_apps_filter(std::slice::from_ref(&system_app)),
            InstalledAppsFilter::User
        );
        let mixed = vec![user_app, unknown_app, system_app];
        assert_eq!(default_apps_filter(&mixed), InstalledAppsFilter::User);

        let user_filtered = filter_installed_apps(&mixed, InstalledAppsFilter::User);
        assert_eq!(user_filtered.len(), 2);
        assert_eq!(user_filtered[0].bundle_id, "dev.app.One");
        assert_eq!(user_filtered[1].bundle_id, "dev.app.Two");

        let all_filtered = filter_installed_apps(&mixed, InstalledAppsFilter::All);
        assert_eq!(all_filtered.len(), 3);
    }

    #[test]
    fn reconcile_device_drawer_handles_clone_drawers() {
        let devices = vec![
            sim_dev("U-BOOT", "Booted", "Booted", true),
            sim_dev("U-SHUT", "Shutdown", "Shutdown", true),
            sim_dev("U-UNAVAIL", "Unavail", "Shutdown", false),
        ];

        let mut none_drawer = None;
        assert!(!reconcile_device_drawer_after_refresh(
            &devices,
            &mut none_drawer
        ));

        let mut valid_clone = Some(DeviceDrawer::Clone {
            udid: String::from("U-SHUT"),
        });
        assert!(!reconcile_device_drawer_after_refresh(
            &devices,
            &mut valid_clone
        ));
        assert!(valid_clone.is_some());

        let mut booted_clone = Some(DeviceDrawer::Clone {
            udid: String::from("U-BOOT"),
        });
        assert!(reconcile_device_drawer_after_refresh(
            &devices,
            &mut booted_clone
        ));
        assert!(booted_clone.is_none());

        let mut unavail_clone = Some(DeviceDrawer::Clone {
            udid: String::from("U-UNAVAIL"),
        });
        assert!(reconcile_device_drawer_after_refresh(
            &devices,
            &mut unavail_clone
        ));
        assert!(unavail_clone.is_none());
    }

    #[test]
    fn reconcile_device_drawer_handles_tools_drawers() {
        let devices = vec![
            sim_dev("U-BOOT", "Booted", "Booted", true),
            sim_dev("U-SHUT", "Shutdown", "Shutdown", true),
        ];

        let mut valid_tools = Some(DeviceDrawer::Tools {
            udid: String::from("U-BOOT"),
            tab: SimToolsTab::Apps,
        });
        assert!(!reconcile_device_drawer_after_refresh(
            &devices,
            &mut valid_tools
        ));
        assert!(valid_tools.is_some());

        let mut shutdown_tools = Some(DeviceDrawer::Tools {
            udid: String::from("U-SHUT"),
            tab: SimToolsTab::OpenUrl,
        });
        assert!(reconcile_device_drawer_after_refresh(
            &devices,
            &mut shutdown_tools
        ));
        assert!(shutdown_tools.is_none());

        let mut missing_tools = Some(DeviceDrawer::Tools {
            udid: String::from("U-MISSING"),
            tab: SimToolsTab::Keychain,
        });
        assert!(reconcile_device_drawer_after_refresh(
            &devices,
            &mut missing_tools
        ));
        assert!(missing_tools.is_none());
    }

    #[test]
    fn toast_formatters_match_expected_messages() {
        let base_outcome = RunOutcome {
            ok: true,
            dry_run: false,
            app_path: PathBuf::from("/tmp/Demo.app"),
            bundle_id: String::from("dev.stackflip.Demo"),
            device: sim_dev("U1", "iPhone 17e", "Booted", true),
            steps: Vec::new(),
            pid: Some(4321),
            screenshot_path: None,
            opened_url: None,
        };
        assert_eq!(
            format_run_app_toast(&base_outcome),
            "Launched dev.stackflip.Demo on iPhone 17e (PID 4321)."
        );
        let outcome_no_pid = RunOutcome {
            pid: None,
            ..base_outcome
        };
        assert_eq!(
            format_run_app_toast(&outcome_no_pid),
            "Launched dev.stackflip.Demo on iPhone 17e."
        );

        let clone_with_udid = SimClonePayload {
            device: String::from("U1"),
            new_name: String::from("iPhone 17e Copy"),
            udid: Some(String::from("NEW-UDID-99")),
            cloned: true,
        };
        assert_eq!(
            format_clone_toast(&clone_with_udid),
            "Cloned simulator as iPhone 17e Copy (NEW-UDID-99)."
        );
        let clone_empty_udid = SimClonePayload {
            udid: Some(String::from("   ")),
            ..clone_with_udid.clone()
        };
        assert_eq!(
            format_clone_toast(&clone_empty_udid),
            "Cloned simulator as iPhone 17e Copy."
        );
        let clone_no_udid = SimClonePayload {
            udid: None,
            ..clone_with_udid
        };
        assert_eq!(
            format_clone_toast(&clone_no_udid),
            "Cloned simulator as iPhone 17e Copy."
        );

        assert_eq!(
            format_keychain_toast(SimKeychainAction::AddRootCert),
            "Added root CA certificate to simulator keychain."
        );
        assert_eq!(
            format_keychain_toast(SimKeychainAction::AddCert),
            "Added certificate to simulator keychain."
        );
        assert_eq!(
            format_keychain_toast(SimKeychainAction::Reset),
            "Reset simulator keychain."
        );
    }
}
