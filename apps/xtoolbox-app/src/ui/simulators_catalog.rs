//! Device filtering, dynamic `CoreSimulator` model resolution, and actionable
//! standby pool rows for **Workspace / Simulators**.

use std::collections::BTreeSet;

use gpui_kit::component::Icon;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::{Div, Entity, FontWeight, Hsla, SharedString, div, prelude::*, px};
use xtoolbox_core::runner::SimDeviceSummary;

use crate::daemon::{
    SimDeviceTypeInfo, SimPoolSlotSummary, SimPoolState, SimPoolStatusPayload, SimRuntimeSummary,
    parse_pool_slots,
};
use crate::theme::cupertino::CupertinoTokens;
use crate::ui::cupertino_controls::{
    CupertinoButtonLabel, CupertinoButtonSize, CupertinoButtonVariant, cupertino_button,
    cupertino_pill, cupertino_segment_button, cupertino_segmented_bar, cupertino_settings_group,
    cupertino_settings_row, cupertino_tinted_button, mono_code_chip,
};
use crate::ui::shell_view::AppShellWindow;
use crate::ui::simulators_view::{
    PendingSimConfirm, SimDevicePhase, classify_device_phase, creator_ios_runtimes,
    format_runtime_heading, short_udid_prefix,
};

/// Maximum UTF-8 byte length accepted for a newly created simulator name.
pub(crate) const SIM_NAME_LEN_MAX: usize = 128;

pub(crate) use xtoolbox_core::rpc::DEFAULT_SIM_DEVICE_TYPE_ID;

/// Maximum standby pool slot rows rendered before displaying a truncation note.
pub(crate) const POOL_SLOTS_DISPLAY_MAX: usize = 20;

/// Maximum creator device model chips rendered inline before showing the expand toggle.
pub(crate) const CREATOR_MODELS_COMPACT_MAX: usize = 12;

/// Expansion state for the Create Simulator device model selector (`0` bools).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum CreatorModelsExpansion {
    /// Show at most [`CREATOR_MODELS_COMPACT_MAX`] leading models inline.
    #[default]
    Compact,
    /// Show all compatible models inside a bounded scroll container.
    Expanded,
}

const CURATED_FALLBACK_DEVICE_TYPE_IDS: [&str; 3] = [
    DEFAULT_SIM_DEVICE_TYPE_ID,
    "com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro",
    "com.apple.CoreSimulator.SimDeviceType.iPad-Air-11-inch-M3",
];

const LINUX_STATE_FILTERS: [SimStateFilter; 4] = [
    SimStateFilter::All,
    SimStateFilter::Booted,
    SimStateFilter::Standby,
    SimStateFilter::Shutdown,
];

const MACOS_STATE_FILTERS: [SimStateFilter; 3] = [
    SimStateFilter::All,
    SimStateFilter::Booted,
    SimStateFilter::Shutdown,
];

/// Lifecycle state filter applied to the simulator device list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum SimStateFilter {
    /// Show simulators in any lifecycle state.
    #[default]
    All,
    /// Show only booted simulators.
    Booted,
    /// Show only Linux standby simulators.
    Standby,
    /// Show only shut down simulators.
    Shutdown,
}

impl SimStateFilter {
    /// Display label rendered inside the state filter segmented control.
    #[must_use]
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Booted => "Booted",
            Self::Standby => "Standby",
            Self::Shutdown => "Shutdown",
        }
    }
}

/// Returns the state filter pills visible for the active host platform.
#[must_use]
pub(crate) const fn visible_state_filters(is_macos: bool) -> &'static [SimStateFilter] {
    if is_macos {
        &MACOS_STATE_FILTERS
    } else {
        &LINUX_STATE_FILTERS
    }
}

/// Filters `devices` by `filter` and case-insensitive substring `query`.
#[must_use]
pub(crate) fn filter_sim_devices<'a>(
    devices: &'a [SimDeviceSummary],
    filter: SimStateFilter,
    query: &str,
    is_macos: bool,
) -> Vec<&'a SimDeviceSummary> {
    let needle = query.trim().to_lowercase();
    devices
        .iter()
        .filter(|device| {
            matches_state_filter(device, filter, is_macos) && matches_search_query(device, &needle)
        })
        .collect()
}

fn matches_state_filter(device: &SimDeviceSummary, filter: SimStateFilter, is_macos: bool) -> bool {
    let phase = classify_device_phase(device, is_macos);
    match filter {
        SimStateFilter::All => true,
        SimStateFilter::Booted => phase == SimDevicePhase::Booted,
        SimStateFilter::Standby => !is_macos && phase == SimDevicePhase::Standby,
        SimStateFilter::Shutdown => phase == SimDevicePhase::Shutdown,
    }
}

fn matches_search_query(device: &SimDeviceSummary, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    device.name.to_lowercase().contains(needle)
        || device.udid.to_lowercase().contains(needle)
        || device.runtime_id.to_lowercase().contains(needle)
        || format_runtime_heading(&device.runtime_id)
            .to_lowercase()
            .contains(needle)
}

/// Borrowed view properties for [`render_sim_filter_bar`].
pub(super) struct SimFilterBarProps<'a> {
    /// Live search input state bound to the simulator filter query.
    pub(super) search_input: &'a Entity<InputState>,
    /// Currently selected lifecycle state filter.
    pub(super) state_filter: SimStateFilter,
    /// Whether the host runs macOS (hides Linux-only `Standby` tab).
    pub(super) is_macos: bool,
    /// Number of devices matching the active filter and search query.
    pub(super) matched_count: usize,
    /// Total number of discovered simulator devices.
    pub(super) total_count: usize,
}

/// Renders the search field, state filter tabs, and active result count/clear controls.
#[must_use]
pub(super) fn render_sim_filter_bar(
    props: &SimFilterBarProps<'_>,
    search_icon: Icon,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let query_active = !props.search_input.read(cx).value().trim().is_empty();
    let filters_active = props.state_filter != SimStateFilter::All || query_active;
    let search_box = div().min_w(px(220.)).flex_1().child(
        Input::new(props.search_input)
            .prefix(search_icon.size(px(13.)).text_color(tokens.label_tertiary)),
    );
    let mut trailing =
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(render_state_filter_pills(
                props.state_filter,
                props.is_macos,
                tokens,
                cx,
            ));
    if filters_active {
        trailing = trailing.child(render_filter_status_actions(
            props.matched_count,
            props.total_count,
            tokens,
            cx,
        ));
    }

    cupertino_settings_group(tokens).child(
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(10.))
            .child(search_box)
            .child(trailing),
    )
}

fn render_state_filter_pills(
    current: SimStateFilter,
    is_macos: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut bar = cupertino_segmented_bar(tokens);
    for &filter in visible_state_filters(is_macos) {
        let active = current == filter;
        bar = bar.child(
            cupertino_segment_button(
                SharedString::from(format!("sim-filter-{}", filter.label())),
                filter.label(),
                active,
                tokens,
            )
            .when(!active, |btn| {
                btn.on_click(cx.listener(move |this, _, window, cx| {
                    this.set_sim_state_filter(filter, window, cx);
                }))
            }),
        );
    }
    bar
}

fn render_filter_status_actions(
    matched_count: usize,
    total_count: usize,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap_2()
        .child(
            div()
                .text_size(px(11.5))
                .text_color(tokens.label_secondary)
                .child(format!("{matched_count} of {total_count}")),
        )
        .child(
            cupertino_button(
                "sim-filter-clear",
                CupertinoButtonLabel::Text("Clear"),
                CupertinoButtonVariant::Borderless,
                CupertinoButtonSize::Medium,
                false,
                tokens,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                this.clear_sim_filters(window, cx);
            })),
        )
}

/// Renders the empty-state card shown when search/state filters match no devices.
#[must_use]
pub(super) fn render_filtered_empty_card(
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    cupertino_settings_group(tokens).child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(16.))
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
                            .child("No simulators match your filter"),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(tokens.label_secondary)
                            .child("Try a different search query or reset the state filter."),
                    ),
            )
            .child(
                cupertino_button(
                    "sim-filtered-empty-clear",
                    CupertinoButtonLabel::Text("Clear Filters"),
                    CupertinoButtonVariant::Bordered,
                    CupertinoButtonSize::Medium,
                    false,
                    tokens,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.clear_sim_filters(window, cx);
                })),
            ),
    )
}

/// Device family filter used inside the **New Simulator** model picker.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum CreatorDeviceFamily {
    /// Show all supported device models.
    #[default]
    All,
    /// Show only `iPhone` device models.
    IPhone,
    /// Show only `iPad` device models.
    IPad,
}

impl CreatorDeviceFamily {
    /// Human-readable label shown inside the device family segmented switcher.
    #[must_use]
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::IPhone => "iPhone",
            Self::IPad => "iPad",
        }
    }
}

fn fallback_device_models(discovered: &[SimDeviceTypeInfo]) -> Vec<SimDeviceTypeInfo> {
    if !discovered.is_empty() {
        return discovered.to_vec();
    }
    CURATED_FALLBACK_DEVICE_TYPE_IDS
        .iter()
        .map(|id| SimDeviceTypeInfo::from_identifier(id))
        .collect()
}

fn deduplicate_device_models<'a>(
    models: impl Iterator<Item = &'a SimDeviceTypeInfo>,
) -> Vec<SimDeviceTypeInfo> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for model in models {
        if seen.insert(model.identifier.clone()) {
            out.push(model.clone());
        }
    }
    out
}

/// Resolves selectable `CoreSimulator` device models for the explicit or default `iOS` runtime.
#[must_use]
pub(crate) fn resolve_creator_device_models(
    runtimes: &[SimRuntimeSummary],
    discovered: &[SimDeviceTypeInfo],
    selected_runtime_id: Option<&str>,
) -> Vec<SimDeviceTypeInfo> {
    let ios = creator_ios_runtimes(runtimes);
    if let Some(rt_id) = selected_runtime_id {
        let Some(rt) = ios.into_iter().find(|rt| rt.identifier == rt_id) else {
            return Vec::new();
        };
        if rt.supported_device_types.is_empty() {
            return fallback_device_models(discovered);
        }
        return deduplicate_device_models(rt.supported_device_types.iter());
    }
    if !discovered.is_empty() && ios.iter().any(|rt| rt.supported_device_types.is_empty()) {
        return discovered.to_vec();
    }
    let union = deduplicate_device_models(
        ios.into_iter()
            .flat_map(|rt| rt.supported_device_types.iter()),
    );
    if union.is_empty() {
        fallback_device_models(discovered)
    } else {
        union
    }
}

/// Caption shown beside the creator's device model picker.
pub(crate) const CREATOR_MODELS_CAPTION: &str = "Device models";

/// Caption shown when no runtime reports device models and the standard set is offered.
pub(crate) const CREATOR_MODELS_FALLBACK_CAPTION: &str = "Showing standard iPhone and iPad models";

/// Returns `true` when [`resolve_creator_device_models`] falls back to the curated standard set.
#[must_use]
pub(crate) fn uses_curated_fallback_models(
    runtimes: &[SimRuntimeSummary],
    discovered: &[SimDeviceTypeInfo],
    selected_runtime_id: Option<&str>,
) -> bool {
    if !discovered.is_empty() {
        return false;
    }
    let ios = creator_ios_runtimes(runtimes);
    if let Some(rt_id) = selected_runtime_id {
        return ios
            .into_iter()
            .find(|rt| rt.identifier == rt_id)
            .is_some_and(|rt| rt.supported_device_types.is_empty());
    }
    ios.into_iter()
        .all(|rt| rt.supported_device_types.is_empty())
}

/// Returns the device model caption, noting when the standard iPhone and iPad set is shown.
#[must_use]
pub(crate) fn creator_device_models_caption(
    runtimes: &[SimRuntimeSummary],
    discovered: &[SimDeviceTypeInfo],
    selected_runtime_id: Option<&str>,
) -> &'static str {
    if uses_curated_fallback_models(runtimes, discovered, selected_runtime_id) {
        CREATOR_MODELS_FALLBACK_CAPTION
    } else {
        CREATOR_MODELS_CAPTION
    }
}

fn classify_creator_family(model: &SimDeviceTypeInfo) -> Option<CreatorDeviceFamily> {
    let family = model
        .product_family
        .as_deref()
        .map(str::trim)
        .filter(|fam| !fam.is_empty());
    let inferred = if family.is_none() {
        crate::daemon::infer_device_product_family(&model.identifier)
    } else {
        None
    };
    let effective = family.or(inferred.as_deref())?;
    if effective.eq_ignore_ascii_case("iphone") {
        Some(CreatorDeviceFamily::IPhone)
    } else if effective.eq_ignore_ascii_case("ipad") {
        Some(CreatorDeviceFamily::IPad)
    } else {
        None
    }
}

/// Returns `[All, IPhone, IPad]` when both `iPhone` and `iPad` models are present, else empty.
#[must_use]
pub(crate) fn available_creator_families(models: &[SimDeviceTypeInfo]) -> Vec<CreatorDeviceFamily> {
    let has_iphone = models
        .iter()
        .any(|model| classify_creator_family(model) == Some(CreatorDeviceFamily::IPhone));
    let has_ipad = models
        .iter()
        .any(|model| classify_creator_family(model) == Some(CreatorDeviceFamily::IPad));
    if has_iphone && has_ipad {
        vec![
            CreatorDeviceFamily::All,
            CreatorDeviceFamily::IPhone,
            CreatorDeviceFamily::IPad,
        ]
    } else {
        Vec::new()
    }
}

/// Filters `models` by `family`.
#[must_use]
pub(crate) fn creator_models_for_family(
    models: &[SimDeviceTypeInfo],
    family: CreatorDeviceFamily,
) -> Vec<&SimDeviceTypeInfo> {
    match family {
        CreatorDeviceFamily::All => models.iter().collect(),
        CreatorDeviceFamily::IPhone | CreatorDeviceFamily::IPad => models
            .iter()
            .filter(|model| classify_creator_family(model) == Some(family))
            .collect(),
    }
}

/// Looks up `selected_id` inside `models`, returning `None` if absent or stale.
#[must_use]
pub(crate) fn resolve_selected_creator_model<'a>(
    models: &'a [SimDeviceTypeInfo],
    selected_id: &str,
) -> Option<&'a SimDeviceTypeInfo> {
    models.iter().find(|model| model.identifier == selected_id)
}

/// Validates and defaults the new simulator display name from `raw_input` and `default_model_name`.
///
/// # Errors
///
/// Returns a user-facing validation error if the resolved name is empty, starts with `'-'`,
/// contains control characters, or exceeds [`SIM_NAME_LEN_MAX`].
pub(crate) fn resolve_new_simulator_name_for_model(
    raw_input: &str,
    default_model_name: &str,
) -> Result<String, String> {
    let trimmed = raw_input.trim();
    let candidate = if trimmed.is_empty() {
        default_model_name.trim()
    } else {
        trimmed
    };
    if candidate.is_empty() {
        return Err(String::from("Simulator name cannot be empty."));
    }
    if candidate.starts_with('-') {
        return Err(String::from("Simulator name cannot start with '-'."));
    }
    if candidate.chars().any(char::is_control) {
        return Err(String::from(
            "Simulator name cannot contain control characters.",
        ));
    }
    if candidate.len() > SIM_NAME_LEN_MAX {
        return Err(format!(
            "Simulator name must be at most {SIM_NAME_LEN_MAX} bytes."
        ));
    }
    Ok(candidate.to_owned())
}

/// Borrowed view properties for [`render_dynamic_device_model_picker`].
pub(super) struct CreatorModelPickerProps<'a> {
    /// Device models compatible with the selected runtime (or fallback catalog).
    pub(super) models: &'a [SimDeviceTypeInfo],
    /// Currently active product family filter (`All | iPhone | iPad`).
    pub(super) family: CreatorDeviceFamily,
    /// Inline compact vs. scrollable expanded selector state.
    pub(super) expansion: CreatorModelsExpansion,
    /// Selected `CoreSimulator` device type identifier.
    pub(super) selected_id: &'a str,
    /// Locks buttons while another simulator operation is running.
    pub(super) locked: bool,
}

/// Returns the creator model slice visible under `expansion`, keeping `selected_id` visible.
#[must_use]
pub(crate) fn visible_creator_models<'a>(
    models: &[&'a SimDeviceTypeInfo],
    selected_id: &str,
    expansion: CreatorModelsExpansion,
) -> Vec<&'a SimDeviceTypeInfo> {
    if expansion == CreatorModelsExpansion::Expanded || models.len() <= CREATOR_MODELS_COMPACT_MAX {
        return models.to_vec();
    }
    let mut compact: Vec<&'a SimDeviceTypeInfo> = models
        .iter()
        .copied()
        .take(CREATOR_MODELS_COMPACT_MAX)
        .collect();
    if !compact.iter().any(|model| model.identifier == selected_id)
        && let Some(selected_model) = models
            .iter()
            .copied()
            .find(|model| model.identifier == selected_id)
    {
        let _ = compact.pop();
        compact.push(selected_model);
    }
    compact
}

/// Renders the optional `All | iPhone | iPad` family switcher and bounded model chips.
#[must_use]
pub(super) fn render_dynamic_device_model_picker(
    props: &CreatorModelPickerProps<'_>,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let families = available_creator_families(props.models);
    let family_models = creator_models_for_family(props.models, props.family);
    if family_models.is_empty() {
        return div()
            .text_size(px(12.))
            .text_color(tokens.label_secondary)
            .child("No supported device models");
    }

    let shown_models = visible_creator_models(&family_models, props.selected_id, props.expansion);
    let overflows = family_models.len() > CREATOR_MODELS_COMPACT_MAX;
    let chips =
        render_creator_model_chips(&shown_models, props.selected_id, props.locked, tokens, cx);
    let mut stack = div().flex().flex_col().items_end().gap_2();
    if !families.is_empty() {
        stack = stack.child(render_creator_family_bar(
            &families,
            props.family,
            props.locked,
            tokens,
            cx,
        ));
    }
    if overflows && props.expansion == CreatorModelsExpansion::Expanded {
        stack = stack.child(
            div()
                .max_h(px(180.))
                .child(chips)
                .overflow_y_scrollbar()
                .id("sim-create-models-scroll"),
        );
    } else {
        stack = stack.child(chips);
    }
    if overflows {
        stack = stack.child(render_creator_models_toggle(
            family_models.len(),
            props.expansion,
            props.locked,
            tokens,
            cx,
        ));
    }
    stack
}

fn render_creator_models_toggle(
    total_count: usize,
    expansion: CreatorModelsExpansion,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> impl IntoElement {
    let label = match expansion {
        CreatorModelsExpansion::Compact => format!("Show all {total_count} models"),
        CreatorModelsExpansion::Expanded => String::from("Show fewer"),
    };
    let text_color = if locked {
        tokens.label_tertiary
    } else {
        tokens.accent_text
    };
    let hover_bg = tokens.fill_tertiary;
    div()
        .id("sim-create-models-toggle")
        .flex()
        .flex_none()
        .items_center()
        .h(px(22.))
        .px(px(6.))
        .rounded(px(5.))
        .text_size(px(12.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(text_color)
        .when(!locked, |btn| {
            btn.cursor_pointer()
                .hover(move |style| style.bg(hover_bg))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.toggle_creator_models_expansion(cx);
                }))
        })
        .child(label)
}

fn render_creator_family_bar(
    families: &[CreatorDeviceFamily],
    active_family: CreatorDeviceFamily,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut bar = cupertino_segmented_bar(tokens);
    for &fam in families {
        let active = active_family == fam;
        bar = bar.child(
            cupertino_segment_button(
                SharedString::from(format!("sim-create-family-{}", fam.label())),
                fam.label(),
                active,
                tokens,
            )
            .when(!locked && !active, |btn| {
                btn.on_click(cx.listener(move |this, _, _, cx| {
                    this.select_creator_device_family(fam, cx);
                }))
            }),
        );
    }
    bar
}

fn render_creator_model_chips(
    models: &[&SimDeviceTypeInfo],
    selected_id: &str,
    locked: bool,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut bar = cupertino_segmented_bar(tokens).flex_wrap().max_w(px(360.));
    for (idx, model) in models.iter().enumerate() {
        let active = model.identifier == selected_id;
        let model_id = model.identifier.clone();
        bar = bar.child(
            cupertino_segment_button(
                SharedString::from(format!("sim-create-model-{idx}")),
                &model.name,
                active,
                tokens,
            )
            .when(!locked && !active, |btn| {
                btn.on_click(cx.listener(move |this, _, _, cx| {
                    this.sim_ui.selected_device_type_id.clone_from(&model_id);
                    cx.notify();
                }))
            }),
        );
    }
    bar
}

/// Parses standby pool slots, placing active leases first before truncating to 20 rows.
#[must_use]
pub(crate) fn visible_pool_slots(pool: &SimPoolStatusPayload) -> (Vec<SimPoolSlotSummary>, usize) {
    let mut slots = parse_pool_slots(&pool.slots);
    let total_slots = slots.len();
    // Stably prioritize leased slots before unleased ready slots so active leases remain
    // reachable for inspection and release even when unleased capacity exceeds 20 rows.
    slots.sort_by_key(|slot| u8::from(slot.lease_id.is_none()));
    slots.truncate(POOL_SLOTS_DISPLAY_MAX);
    (slots, total_slots)
}

/// Returns `true` when `pool` is ready and renders an active slot whose `lease_id` matches.
#[must_use]
pub(crate) fn pool_contains_lease(pool: Option<&SimPoolState>, lease_id: &str) -> bool {
    let Some(SimPoolState::Ready(pool_status)) = pool else {
        return false;
    };
    let (visible, _) = visible_pool_slots(pool_status);
    visible
        .iter()
        .any(|slot| slot.lease_id.as_deref() == Some(lease_id))
}

fn pool_slot_state_color(slot: &SimPoolSlotSummary, tokens: &CupertinoTokens) -> Hsla {
    if slot.lease_id.is_some() || slot.state.eq_ignore_ascii_case("leased") {
        tokens.accent
    } else if slot.state.eq_ignore_ascii_case("ready")
        || slot.state.eq_ignore_ascii_case("available")
    {
        tokens.ok
    } else {
        tokens.label_secondary
    }
}

struct PoolSlotRowView<'a> {
    idx: usize,
    slot: &'a SimPoolSlotSummary,
    confirming_lease: Option<&'a str>,
    locked: bool,
    show_divider: bool,
}

/// Renders the standby pool summary row, up to 20 parsed slot rows, and any inline lease confirm.
#[must_use]
pub(super) fn render_pool_section_rows(
    pool: &SimPoolStatusPayload,
    pending_release_lease: Option<&str>,
    locked: bool,
    mono_family: &SharedString,
    warn_icon: &Icon,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Vec<Div> {
    let (slots, total_slots) = visible_pool_slots(pool);
    let shown_count = slots.len();
    let has_footer = total_slots > shown_count;
    let mut rows = Vec::with_capacity(shown_count + 2);
    rows.push(render_pool_summary_row(
        pool,
        mono_family,
        shown_count > 0,
        tokens,
    ));

    for (idx, slot) in slots.iter().enumerate() {
        let confirming_lease = slot
            .lease_id
            .as_deref()
            .filter(|id| pending_release_lease == Some(*id));
        let show_divider = idx + 1 < shown_count || has_footer;
        rows.push(render_pool_slot_row(
            &PoolSlotRowView {
                idx,
                slot,
                confirming_lease,
                locked,
                show_divider,
            },
            mono_family,
            warn_icon,
            tokens,
            cx,
        ));
    }
    if has_footer {
        rows.push(render_pool_overflow_footer(total_slots, tokens));
    }
    rows
}

fn render_pool_summary_row(
    pool: &SimPoolStatusPayload,
    mono_family: &SharedString,
    show_divider: bool,
    tokens: &CupertinoTokens,
) -> Div {
    let pool_name = pool
        .pool
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty());
    let mut trailing = div().flex().items_center().gap_2();
    if let Some(name) = pool_name {
        trailing = trailing.child(mono_code_chip(name.to_owned(), mono_family.clone(), tokens));
    }
    trailing = trailing
        .child(cupertino_pill(
            format!("{} available", pool.available),
            tokens.ok,
            tokens,
        ))
        .child(cupertino_pill(
            format!("{} leased", pool.leased),
            tokens.label_secondary,
            tokens,
        ));
    cupertino_settings_row(
        "Standby pool",
        "Pre-warmed simulator slots ready for CI or quick boot",
        trailing.into_any_element(),
        show_divider,
        tokens,
    )
}

fn render_pool_slot_row(
    row: &PoolSlotRowView<'_>,
    mono_family: &SharedString,
    warn_icon: &Icon,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let idx = row.idx;
    let slot = row.slot;
    let locked = row.locked;
    let mut main_row = div()
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap_3()
        .px_4()
        .py(px(10.))
        .child(render_pool_slot_leading(slot, mono_family, tokens));

    if let Some(lease_id) = slot.lease_id.as_deref() {
        let lease_owned = lease_id.to_owned();
        main_row = main_row.child(
            cupertino_button(
                SharedString::from(format!("sim-pool-release-{idx}")),
                CupertinoButtonLabel::Text("Release"),
                CupertinoButtonVariant::Bordered,
                CupertinoButtonSize::Medium,
                locked,
                tokens,
            )
            .when(!locked, |btn| {
                btn.on_click(cx.listener(move |this, _, window, cx| {
                    this.arm_sim_confirm(
                        PendingSimConfirm::PoolLease {
                            lease_id: lease_owned.clone(),
                        },
                        window,
                        cx,
                    );
                }))
            }),
        );
    }

    div()
        .flex()
        .flex_col()
        .when(row.show_divider, |this| {
            this.border_b_1().border_color(tokens.separator)
        })
        .child(main_row)
        .when_some(row.confirming_lease, |this, lease_id| {
            this.child(render_pool_lease_confirm_bar(
                idx,
                lease_id,
                locked,
                warn_icon.clone(),
                tokens,
                cx,
            ))
        })
}

fn render_pool_slot_leading(
    slot: &SimPoolSlotSummary,
    mono_family: &SharedString,
    tokens: &CupertinoTokens,
) -> Div {
    let mut row = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_2()
        .min_w_0()
        .flex_1()
        .child(cupertino_pill(
            slot.state.clone(),
            pool_slot_state_color(slot, tokens),
            tokens,
        ));
    if let Some(udid) = slot.udid.as_deref() {
        row = row.child(mono_code_chip(
            short_udid_prefix(udid),
            mono_family.clone(),
            tokens,
        ));
    }
    if let Some(lease_id) = slot.lease_id.as_deref() {
        row = row.child(mono_code_chip(
            lease_id.to_owned(),
            mono_family.clone(),
            tokens,
        ));
    }
    if let Some(owner) = slot.owner.as_deref() {
        row = row.child(
            div()
                .text_size(px(12.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(tokens.label)
                .child(format!("Owner: {owner}")),
        );
    }
    if let Some(expires_at) = slot.expires_at.as_deref() {
        row = row.child(
            div()
                .text_size(px(11.5))
                .text_color(tokens.label_secondary)
                .child(format!("Expires {expires_at}")),
        );
    }
    row
}

fn render_pool_lease_confirm_bar(
    idx: usize,
    lease_id: &str,
    locked: bool,
    warn_icon: Icon,
    tokens: &CupertinoTokens,
    cx: &mut Context<'_, AppShellWindow>,
) -> Div {
    let mut bg = tokens.err;
    bg.a = 0.08;
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .px_4()
        .py(px(9.))
        .bg(bg)
        .border_t_1()
        .border_color(tokens.separator)
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .min_w_0()
                .flex_1()
                .child(warn_icon.size(px(14.)).text_color(tokens.err))
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .text_size(px(12.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(tokens.label)
                        .child(format!("Release standby lease {lease_id}?")),
                ),
        )
        .child(
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap_2()
                .child(
                    cupertino_button(
                        SharedString::from(format!("sim-pool-confirm-cancel-{idx}")),
                        CupertinoButtonLabel::Text("Cancel"),
                        CupertinoButtonVariant::Bordered,
                        CupertinoButtonSize::Medium,
                        locked,
                        tokens,
                    )
                    .when(!locked, |btn| {
                        btn.on_click(cx.listener(|this, _, window, cx| {
                            this.sim_ui.pending_confirm = None;
                            this.focus_handle.focus(window, cx);
                            cx.notify();
                        }))
                    }),
                )
                .child(
                    cupertino_tinted_button(
                        SharedString::from(format!("sim-pool-confirm-proceed-{idx}")),
                        "Release Lease",
                        tokens.err,
                        locked,
                        tokens,
                    )
                    .when(!locked, |btn| {
                        btn.on_click(cx.listener(|this, _, window, cx| {
                            this.confirm_pending_sim_action(window, cx);
                        }))
                    }),
                ),
        )
}

fn render_pool_overflow_footer(total_slots: usize, tokens: &CupertinoTokens) -> Div {
    div()
        .px_4()
        .py(px(8.))
        .text_size(px(11.5))
        .text_color(tokens.label_secondary)
        .child(format!(
            "Showing {POOL_SLOTS_DISPLAY_MAX} of {total_slots} pool slots"
        ))
}

/// Renders an explicit standby pool availability row when `sim.pool.status` errors or is unsupported.
#[must_use]
pub(super) fn render_pool_unavailable_row(reason: &str, tokens: &CupertinoTokens) -> Div {
    cupertino_settings_row(
        "Standby pool",
        reason,
        cupertino_pill(String::from("Unavailable"), tokens.warn, tokens).into_any_element(),
        false,
        tokens,
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn dev(udid: &str, name: &str, state: &str, runtime_id: &str) -> SimDeviceSummary {
        SimDeviceSummary {
            udid: udid.to_owned(),
            name: name.to_owned(),
            state: state.to_owned(),
            runtime_id: runtime_id.to_owned(),
            available: true,
        }
    }

    fn ios_rt(id: &str, version: &str, device_ids: &[&str], available: bool) -> SimRuntimeSummary {
        SimRuntimeSummary {
            identifier: id.to_owned(),
            name: format!("iOS {version}"),
            version: version.to_owned(),
            build_version: None,
            platform: Some(String::from("iOS")),
            supported_device_types: device_ids
                .iter()
                .map(|dt| SimDeviceTypeInfo::from_identifier(dt))
                .collect(),
            available,
        }
    }

    #[test]
    fn creator_models_caption_flags_standard_fallback_only_when_used() {
        let reported = vec![ios_rt(
            "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
            "26.5",
            &["com.apple.CoreSimulator.SimDeviceType.iPhone-17e"],
            true,
        )];
        let bare = vec![ios_rt(
            "com.apple.CoreSimulator.SimRuntime.iOS-18-4",
            "18.4",
            &[],
            true,
        )];
        assert_eq!(
            creator_device_models_caption(&reported, &[], None),
            "Device models"
        );
        assert_eq!(
            creator_device_models_caption(&bare, &[], None),
            "Showing standard iPhone and iPad models"
        );
        assert_eq!(
            creator_device_models_caption(&[], &[], None),
            CREATOR_MODELS_FALLBACK_CAPTION
        );
        assert_eq!(
            creator_device_models_caption(
                &bare,
                &[],
                Some("com.apple.CoreSimulator.SimRuntime.iOS-18-4")
            ),
            CREATOR_MODELS_FALLBACK_CAPTION
        );
        assert_eq!(
            creator_device_models_caption(&bare, &[], Some("missing")),
            CREATOR_MODELS_CAPTION,
            "a missing runtime yields no models, not the standard set"
        );
        assert!(uses_curated_fallback_models(&[], &[], None));
        assert!(!uses_curated_fallback_models(&reported, &[], None));
        for caption in [CREATOR_MODELS_CAPTION, CREATOR_MODELS_FALLBACK_CAPTION] {
            assert!(!caption.contains("CoreSimulator"));
        }
    }

    #[test]
    fn visible_state_filters_hide_standby_on_macos() {
        assert_eq!(
            visible_state_filters(false),
            &[
                SimStateFilter::All,
                SimStateFilter::Booted,
                SimStateFilter::Standby,
                SimStateFilter::Shutdown,
            ]
        );
        assert_eq!(
            visible_state_filters(true),
            &[
                SimStateFilter::All,
                SimStateFilter::Booted,
                SimStateFilter::Shutdown,
            ]
        );
        assert_eq!(SimStateFilter::Standby.label(), "Standby");
    }

    #[test]
    fn filter_sim_devices_filters_state_and_normalizes_standby_on_macos() {
        let devices = vec![
            dev(
                "U-BOOT",
                "Work Phone",
                "Booted",
                "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
            ),
            dev(
                "U-STBY",
                "Warm Slot",
                "Standby",
                "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
            ),
            dev(
                "U-SHUT",
                "Clean Pad",
                "Shutdown",
                "com.apple.CoreSimulator.SimRuntime.iOS-18-4",
            ),
        ];
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::Standby, "", false)
                .into_iter()
                .map(|d| d.udid.as_str())
                .collect::<Vec<_>>(),
            vec!["U-STBY"]
        );
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::Standby, "", true),
            Vec::<&SimDeviceSummary>::new()
        );
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::Booted, "", true).len(),
            1
        );
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::All, "", true).len(),
            3
        );
    }

    #[test]
    fn filter_sim_devices_matches_name_udid_runtime_id_and_formatted_heading() {
        let devices = vec![
            dev(
                "ABCD-1234",
                "iPhone 17e Lab",
                "Booted",
                "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
            ),
            dev(
                "EFGH-5678",
                "iPad Air Test",
                "Shutdown",
                "com.apple.CoreSimulator.SimRuntime.iOS-18-4",
            ),
        ];
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::All, "  lab ", false)[0].udid,
            "ABCD-1234"
        );
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::All, "efgh-5", false)[0].udid,
            "EFGH-5678"
        );
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::All, "SimRuntime.iOS-26-5", false)[0].udid,
            "ABCD-1234"
        );
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::All, "ios 18.4", false)[0].udid,
            "EFGH-5678"
        );
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::All, "no-such-sim", false),
            Vec::<&SimDeviceSummary>::new()
        );
    }

    #[test]
    fn resolve_creator_device_models_uses_explicit_runtime_or_fallback_or_empty() {
        let runtimes = vec![
            ios_rt(
                "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
                "26.5",
                &["com.apple.CoreSimulator.SimDeviceType.iPhone-17e"],
                true,
            ),
            ios_rt(
                "com.apple.CoreSimulator.SimRuntime.iOS-18-4",
                "18.4",
                &[],
                true,
            ),
            ios_rt(
                "com.apple.CoreSimulator.SimRuntime.iOS-17-5",
                "17.5",
                &["com.apple.CoreSimulator.SimDeviceType.iPhone-15"],
                false,
            ),
        ];
        let explicit = resolve_creator_device_models(
            &runtimes,
            &[],
            Some("com.apple.CoreSimulator.SimRuntime.iOS-26-5"),
        );
        assert_eq!(explicit.len(), 1);
        assert_eq!(explicit[0].name, "iPhone 17e");

        let fallback = resolve_creator_device_models(
            &runtimes,
            &[],
            Some("com.apple.CoreSimulator.SimRuntime.iOS-18-4"),
        );
        assert_eq!(fallback.len(), 3);
        assert_eq!(fallback[2].name, "iPad Air 11-inch M3");

        assert_eq!(
            resolve_creator_device_models(
                &runtimes,
                &[],
                Some("com.apple.CoreSimulator.SimRuntime.iOS-17-5"),
            ),
            Vec::new()
        );
        assert_eq!(
            resolve_creator_device_models(&runtimes, &[], Some("unknown-runtime")),
            Vec::new()
        );
    }

    #[test]
    fn resolve_creator_device_models_default_union_dedups_and_falls_back() {
        let runtimes = vec![
            ios_rt(
                "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
                "26.5",
                &[
                    "com.apple.CoreSimulator.SimDeviceType.iPhone-17e",
                    "com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro",
                ],
                true,
            ),
            ios_rt(
                "com.apple.CoreSimulator.SimRuntime.iOS-18-4",
                "18.4",
                &[
                    "com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro",
                    "com.apple.CoreSimulator.SimDeviceType.iPad-Air-11-inch-M3",
                ],
                true,
            ),
        ];
        let union = resolve_creator_device_models(&runtimes, &[], None);
        let ids: Vec<&str> = union.iter().map(|m| m.identifier.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "com.apple.CoreSimulator.SimDeviceType.iPhone-17e",
                "com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro",
                "com.apple.CoreSimulator.SimDeviceType.iPad-Air-11-inch-M3",
            ]
        );

        let empty_types = vec![ios_rt(
            "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
            "26.5",
            &[],
            true,
        )];
        let fallback = resolve_creator_device_models(&empty_types, &[], None);
        assert_eq!(fallback.len(), 3);
    }

    #[test]
    fn discovered_models_replace_presets_but_respect_runtime_restrictions() {
        let phone =
            SimDeviceTypeInfo::from_identifier("com.apple.CoreSimulator.SimDeviceType.iPhone-15");
        let tablet = SimDeviceTypeInfo::from_identifier(
            "com.apple.CoreSimulator.SimDeviceType.iPad-mini-A17-Pro",
        );
        let models = vec![phone.clone(), tablet];
        let runtimes = vec![
            ios_rt("limited", "18.4", &[&phone.identifier], true),
            ios_rt("open", "26.5", &[], true),
        ];
        assert_eq!(resolve_creator_device_models(&[], &models, None), models);
        assert_eq!(
            resolve_creator_device_models(&runtimes, &models, Some("open")),
            models
        );
        assert_eq!(
            resolve_creator_device_models(&runtimes, &models, Some("limited")),
            [phone]
        );
        assert_eq!(
            resolve_creator_device_models(&runtimes, &models, Some("missing")),
            Vec::new()
        );
        assert_eq!(
            creator_device_models_caption(&runtimes, &models, Some("open")),
            CREATOR_MODELS_CAPTION
        );
    }

    #[test]
    fn creator_family_helpers_gate_mixed_families_and_resolve_selection() {
        let iphone_only = vec![SimDeviceTypeInfo::from_identifier(
            "com.apple.CoreSimulator.SimDeviceType.iPhone-17e",
        )];
        assert_eq!(available_creator_families(&iphone_only), Vec::new());

        let mixed = vec![
            SimDeviceTypeInfo::from_identifier("com.apple.CoreSimulator.SimDeviceType.iPhone-17e"),
            SimDeviceTypeInfo::from_identifier(
                "com.apple.CoreSimulator.SimDeviceType.iPad-Air-11-inch-M3",
            ),
        ];
        assert_eq!(
            available_creator_families(&mixed),
            vec![
                CreatorDeviceFamily::All,
                CreatorDeviceFamily::IPhone,
                CreatorDeviceFamily::IPad,
            ]
        );
        assert_eq!(
            creator_models_for_family(&mixed, CreatorDeviceFamily::IPad)
                .into_iter()
                .map(|m| m.name.as_str())
                .collect::<Vec<_>>(),
            vec!["iPad Air 11-inch M3"]
        );
        assert_eq!(
            resolve_selected_creator_model(
                &mixed,
                "com.apple.CoreSimulator.SimDeviceType.iPad-Air-11-inch-M3"
            )
            .map(|m| m.name.as_str()),
            Some("iPad Air 11-inch M3")
        );
        assert!(resolve_selected_creator_model(&mixed, "stale-model").is_none());
        assert!(resolve_selected_creator_model(&[], "any").is_none());
    }

    #[test]
    fn resolve_new_simulator_name_for_model_validates_bounds_and_defaults() {
        assert_eq!(
            resolve_new_simulator_name_for_model("   ", "iPad Air 11-inch M3").unwrap(),
            "iPad Air 11-inch M3"
        );
        assert_eq!(
            resolve_new_simulator_name_for_model("  My Phone  ", "iPhone 17e").unwrap(),
            "My Phone"
        );
        assert!(resolve_new_simulator_name_for_model("", "   ").is_err());
        assert!(resolve_new_simulator_name_for_model("-booted", "iPhone 17e").is_err());
        assert!(resolve_new_simulator_name_for_model("line\nbreak", "iPhone 17e").is_err());
        assert!(resolve_new_simulator_name_for_model(&"a".repeat(129), "iPhone 17e").is_err());
        assert!(resolve_new_simulator_name_for_model(&"a".repeat(128), "iPhone 17e").is_ok());
    }

    #[test]
    fn pool_lease_parsing_and_reconciliation_ignore_invalid_and_missing_leases() {
        let pool = SimPoolStatusPayload {
            pool: Some(String::from("default")),
            available: 1,
            leased: 1,
            slots: vec![
                json!({
                    "lease_id": "L-101",
                    "udid": "UDID-AAA-111",
                    "owner": "ci-runner",
                    "state": "leased",
                    "expires_at": "2026-12-16T10:00:00Z"
                }),
                json!({
                    "lease_id": "-bad-flag",
                    "udid": "UDID-BBB-222",
                    "state": "ready"
                }),
                json!({ "udid": "UDID-CCC-333", "state": "ready" }),
            ],
        };
        let parsed = parse_pool_slots(&pool.slots);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].lease_id.as_deref(), Some("L-101"));
        assert!(parsed[1].lease_id.is_none());
        assert!(parsed[2].lease_id.is_none());

        let ready_state = SimPoolState::Ready(pool);
        assert!(pool_contains_lease(Some(&ready_state), "L-101"));
        assert!(!pool_contains_lease(Some(&ready_state), "-bad-flag"));
        assert!(!pool_contains_lease(Some(&ready_state), "L-999"));
        assert!(!pool_contains_lease(
            Some(&SimPoolState::Unavailable(String::from("unsupported"))),
            "L-101"
        ));
        assert!(!pool_contains_lease(None, "L-101"));
    }

    #[test]
    fn unicode_search_prioritized_pool_slots_and_bounded_creator_models() {
        let de_dev = dev(
            "U-MUC",
            "München Test",
            "Shutdown",
            "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
        );
        let devices = [de_dev];
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::All, "münchen", false).len(),
            1
        );
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::All, "MÜNCHEN", false).len(),
            1
        );

        let mut slots: Vec<serde_json::Value> = (0..22)
            .map(|idx| json!({ "udid": format!("READY-{idx}"), "state": "ready" }))
            .collect();
        slots.push(json!({ "udid": "U-LATE", "lease_id": "L-LATE", "state": "leased" }));
        let pool = SimPoolStatusPayload {
            pool: Some(String::from("default")),
            available: 22,
            leased: 1,
            slots,
        };
        let (visible, total) = visible_pool_slots(&pool);
        assert_eq!(total, 23);
        assert_eq!(visible.len(), POOL_SLOTS_DISPLAY_MAX);
        assert_eq!(visible[0].lease_id.as_deref(), Some("L-LATE"));
        let ready = SimPoolState::Ready(pool);
        assert!(pool_contains_lease(Some(&ready), "L-LATE"));

        let catalog: Vec<SimDeviceTypeInfo> = (0..18)
            .map(|idx| {
                SimDeviceTypeInfo::from_identifier(&format!(
                    "com.apple.CoreSimulator.SimDeviceType.iPhone-{idx}"
                ))
            })
            .collect();
        let refs: Vec<&SimDeviceTypeInfo> = catalog.iter().collect();
        let selected_late = "com.apple.CoreSimulator.SimDeviceType.iPhone-15";
        let compact = visible_creator_models(&refs, selected_late, CreatorModelsExpansion::Compact);
        assert_eq!(compact.len(), CREATOR_MODELS_COMPACT_MAX);
        assert!(compact.iter().any(|m| m.identifier == selected_late));
        assert_eq!(
            visible_creator_models(&refs, selected_late, CreatorModelsExpansion::Expanded).len(),
            18
        );
    }

    #[test]
    fn filter_excludes_unavailable_devices_from_phase_tabs_and_empty_runtimes_fall_back() {
        let mut unavail = dev(
            "U-UNAVAIL",
            "Broken Phone",
            "Shutdown",
            "com.apple.CoreSimulator.SimRuntime.iOS-26-5",
        );
        unavail.available = false;
        let devices = vec![unavail];
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::All, "", false).len(),
            1
        );
        assert_eq!(
            filter_sim_devices(&devices, SimStateFilter::Shutdown, "", false),
            Vec::<&SimDeviceSummary>::new()
        );

        let fallback = resolve_creator_device_models(&[], &[], None);
        assert_eq!(fallback.len(), 3);
        assert_eq!(fallback[0].identifier, DEFAULT_SIM_DEVICE_TYPE_ID);
        assert_eq!(CreatorDeviceFamily::All.label(), "All");
        assert_eq!(CreatorDeviceFamily::IPhone.label(), "iPhone");
        assert_eq!(CreatorDeviceFamily::IPad.label(), "iPad");
    }

    #[test]
    fn over_capacity_leased_pool_slots_stay_bounded_and_unconfirmable() {
        let slots: Vec<serde_json::Value> = (0..=POOL_SLOTS_DISPLAY_MAX)
            .map(|idx| json!({ "udid": format!("U-{idx}"), "lease_id": format!("L-{idx}"), "state": "leased" }))
            .collect();
        let pool = SimPoolState::Ready(SimPoolStatusPayload {
            pool: Some(String::from("default")),
            available: 0,
            leased: u64::try_from(POOL_SLOTS_DISPLAY_MAX).unwrap() + 1,
            slots,
        });
        assert!(pool_contains_lease(Some(&pool), "L-0"));
        assert!(!pool_contains_lease(
            Some(&pool),
            &format!("L-{POOL_SLOTS_DISPLAY_MAX}")
        ));
    }
}
