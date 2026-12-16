//! Reusable Cupertino UI primitives matching macOS proportions and tokens.

use std::fmt;
use std::sync::Arc;

use gpui_kit::component::Icon;
use gpui_kit::{
    AnyElement, BoxShadow, Div, ElementId, Font, FontFeatures, FontStyle, FontWeight, Hsla,
    ImageSource, ObjectFit, SharedString, Stateful, div, hsla, img, point, prelude::*, px,
    relative,
};

use crate::theme::cupertino::{AccentColor, CupertinoTokens};
use crate::theme::phosphor_assets::{BRAND_ICON_ASSET_PATH, BrandIconSize, PreloadedBrandIcon};

/// Fixed width of Cupertino modal cards (sign-in and import dialogs).
pub const MODAL_CARD_WIDTH: f32 = 420.0;

const BRAND_TILE_CORNER_RATIO: f32 = 230.0 / 1024.0;

/// Renders the full-color Toolcat application icon at `size`.
///
/// Set `elevated` to `true` on hero placements (Welcome, About) to add a
/// calibrated macOS icon drop shadow matching the tile's squircle radius.
/// Pass `scale_factor` from the active window and the pre-decoded
/// [`PreloadedBrandIcon`] handle so the exact `1×` or `2×` bitmap paints
/// synchronously on frame 0 without downscale aliasing.
#[must_use]
pub fn app_brand_icon(
    size: BrandIconSize,
    elevated: bool,
    scale_factor: f32,
    preloaded: Option<&PreloadedBrandIcon>,
) -> Div {
    let size_px = size.logical_px();
    let corner = px(size_px * BRAND_TILE_CORNER_RATIO);
    let source = preloaded.map_or_else(
        || ImageSource::from(BRAND_ICON_ASSET_PATH),
        |icon| icon.image_source(size, scale_factor),
    );
    div()
        .flex_none()
        .size(px(size_px))
        .rounded(corner)
        .flex()
        .items_center()
        .justify_center()
        .when(elevated, |this| {
            this.shadow(vec![
                BoxShadow {
                    color: hsla(0., 0., 0., 0.28),
                    offset: point(px(0.), px(6.)),
                    blur_radius: px(6.),
                    spread_radius: px(-2.),
                    inset: false,
                },
                BoxShadow {
                    color: hsla(0., 0., 0., 0.14),
                    offset: point(px(0.), px(2.)),
                    blur_radius: px(2.5),
                    spread_radius: px(-1.),
                    inset: false,
                },
            ])
        })
        .child(img(source).size(px(size_px)).object_fit(ObjectFit::Contain))
}

/// Visual emphasis variants matching Cupertino UI buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CupertinoButtonVariant {
    /// Accent-filled primary button.
    Filled,
    /// Standard bordered secondary push button.
    Bordered,
    /// Borderless ghost button with hover tint.
    Borderless,
}

/// Standard macOS Sequoia push-button dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CupertinoButtonSize {
    /// 25px inline/row Sequoia push button (`rounded-[6px]`).
    Medium,
    /// 28px prominent modal/footer Sequoia push button (`rounded-[6px]`).
    Large,
}

/// Button label payload (regular text or a centered vector icon).
pub enum CupertinoButtonLabel {
    /// Standard 13px medium text label.
    Text(&'static str),
    /// Centered 14px vector icon (for example `+` or `\u{2212}`).
    Icon(Box<Icon>),
}

impl CupertinoButtonLabel {
    /// Wraps a vector [`Icon`] for display inside [`cupertino_button`].
    #[must_use]
    pub fn icon(icon: Icon) -> Self {
        Self::Icon(Box::new(icon))
    }
}

impl fmt::Debug for CupertinoButtonLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f.debug_tuple("Text").field(text).finish(),
            Self::Icon(_) => f.write_str("Icon(..)"),
        }
    }
}

/// Builds a font descriptor with OpenType tabular figures (`tnum`) enabled so
/// numeric counters and byte counts do not jitter horizontally.
#[must_use]
pub fn tabular_font(family: SharedString, weight: FontWeight) -> Font {
    Font {
        family,
        features: FontFeatures(Arc::new(vec![(String::from("tnum"), 1)])),
        fallbacks: None,
        weight,
        style: FontStyle::Normal,
    }
}

/// Renders a clean flat macOS Sequoia push button (`6px` radius, `25px`
/// Medium or `28px` Large) using `tokens`.
#[must_use]
pub fn cupertino_button(
    id: impl Into<ElementId>,
    label: CupertinoButtonLabel,
    variant: CupertinoButtonVariant,
    size: CupertinoButtonSize,
    disabled: bool,
    tokens: &CupertinoTokens,
) -> Stateful<Div> {
    let text_px = match size {
        CupertinoButtonSize::Medium => 12.5,
        CupertinoButtonSize::Large => 13.0,
    };
    let is_icon = matches!(label, CupertinoButtonLabel::Icon(_));
    let label_el = match label {
        CupertinoButtonLabel::Text(text) => div()
            .text_size(px(text_px))
            .line_height(px(13.))
            .child(text)
            .into_any_element(),
        CupertinoButtonLabel::Icon(icon) => (*icon).size(px(14.)).into_any_element(),
    };

    let base = div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .font_weight(FontWeight::MEDIUM)
        .when(!disabled, Styled::cursor_pointer)
        .child(label_el);

    let sized = match (size, is_icon) {
        (CupertinoButtonSize::Medium, true) => base.size(px(25.)).rounded(px(6.)),
        (CupertinoButtonSize::Medium, false) => base.h(px(25.)).px(px(11.)).rounded(px(6.)),
        (CupertinoButtonSize::Large, true) => base.size(px(28.)).rounded(px(6.)),
        (CupertinoButtonSize::Large, false) => {
            base.h(px(28.)).min_w(px(68.)).px(px(14.)).rounded(px(6.))
        }
    };

    style_cupertino_button(sized, variant, disabled, tokens)
}

fn style_cupertino_button(
    base: Stateful<Div>,
    variant: CupertinoButtonVariant,
    disabled: bool,
    tokens: &CupertinoTokens,
) -> Stateful<Div> {
    let accent_hover = tokens.accent_hover;
    let accent_pressed = tokens.accent_pressed;
    let button_hover = tokens.button_hover;
    let control_pressed = tokens.control_pressed;
    let fill_tertiary = tokens.fill_tertiary;
    match variant {
        CupertinoButtonVariant::Filled => base
            .bg(tokens.accent)
            .text_color(tokens.accent_foreground)
            .when(disabled, |this| this.opacity(0.45))
            .when(!disabled, |this| {
                this.hover(move |style| style.bg(accent_hover))
                    .active(move |style| style.bg(accent_pressed))
            }),
        CupertinoButtonVariant::Bordered if disabled => base
            .bg(tokens.control_disabled)
            .text_color(tokens.label_tertiary)
            .border_1()
            .border_color(tokens.separator),
        CupertinoButtonVariant::Bordered => base
            .bg(tokens.button_surface)
            .text_color(tokens.label)
            .border_1()
            .border_color(tokens.button_border)
            .hover(move |style| style.bg(button_hover))
            .active(move |style| style.bg(control_pressed)),
        CupertinoButtonVariant::Borderless if disabled => base.text_color(tokens.label_tertiary),
        CupertinoButtonVariant::Borderless => base
            .text_color(tokens.label)
            .hover(move |style| style.bg(fill_tertiary))
            .active(move |style| style.bg(control_pressed)),
    }
}

/// Renders a macOS grouped section card with a 1px hairline border.
#[must_use]
pub fn cupertino_card(title: &str, tokens: &CupertinoTokens) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_3()
        .p_4()
        .rounded(px(10.))
        .bg(tokens.panel)
        .border_1()
        .border_color(tokens.separator)
        .child(
            div()
                .text_size(px(13.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(tokens.label)
                .child(title.to_owned()),
        )
}

/// Renders a rounded macOS System Settings group container (`10px` radius, hairline border).
#[must_use]
pub fn cupertino_settings_group(tokens: &CupertinoTokens) -> Div {
    div()
        .flex()
        .flex_col()
        .rounded(px(10.))
        .bg(tokens.panel)
        .border_1()
        .border_color(tokens.separator)
        .overflow_hidden()
}

/// Renders a macOS Settings list row with title, plain subtitle, and right-aligned control.
#[must_use]
pub fn cupertino_settings_row(
    title: &str,
    description: &str,
    trailing: AnyElement,
    show_divider: bool,
    tokens: &CupertinoTokens,
) -> Div {
    let desc_el = div()
        .text_size(px(12.))
        .text_color(tokens.label_secondary)
        .child(description.to_owned())
        .into_any_element();
    cupertino_settings_row_custom(title, desc_el, trailing, show_divider, tokens)
}

/// Renders a macOS Settings list row with a custom description element (such as inline monospace text).
#[must_use]
pub fn cupertino_settings_row_custom(
    title: &str,
    description: AnyElement,
    trailing: AnyElement,
    show_divider: bool,
    tokens: &CupertinoTokens,
) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_4()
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
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(tokens.label)
                        .child(title.to_owned()),
                )
                .child(description),
        )
        .child(div().flex_none().child(trailing))
}

/// Renders a compact section header label above a [`cupertino_settings_group`].
#[must_use]
pub fn section_heading(title: &str, tokens: &CupertinoTokens) -> Div {
    div()
        .text_size(px(12.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(tokens.label_secondary)
        .px_1()
        .child(title.to_owned())
}

/// Renders a compact segmented track housing [`cupertino_segment_button`] options.
#[must_use]
pub fn cupertino_segmented_bar(tokens: &CupertinoTokens) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(2.))
        .p(px(2.))
        .rounded(px(8.))
        .bg(tokens.inset)
        .border_1()
        .border_color(tokens.separator)
}

/// Renders one pill option inside [`cupertino_segmented_bar`].
#[must_use]
pub fn cupertino_segment_button(
    id: impl Into<ElementId>,
    label: &str,
    active: bool,
    tokens: &CupertinoTokens,
) -> Stateful<Div> {
    let hover_bg = tokens.fill_tertiary;
    div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .h(px(22.))
        .px(px(10.))
        .rounded(px(6.))
        .text_size(px(12.))
        .font_weight(FontWeight::MEDIUM)
        .cursor_pointer()
        .when(active, |this| {
            this.bg(tokens.accent).text_color(tokens.accent_foreground)
        })
        .when(!active, |this| {
            this.text_color(tokens.label_secondary)
                .hover(move |style| style.bg(hover_bg))
        })
        .child(label.to_owned())
}

/// Renders one circular macOS accent swatch with a crisp checkmark when `active`.
#[must_use]
pub fn accent_swatch_button(
    id: impl Into<ElementId>,
    accent: AccentColor,
    active: bool,
    check_icon: Icon,
    tokens: &CupertinoTokens,
) -> Stateful<Div> {
    let palette = accent.palette();
    div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .size(px(20.))
        .rounded_full()
        .bg(palette.accent)
        .border_1()
        .border_color(tokens.separator)
        .cursor_pointer()
        .when(active, |this| {
            this.child(check_icon.size(px(12.)).text_color(palette.foreground))
        })
}

/// Renders a recessed monospace value chip for filesystem paths or version identifiers.
#[must_use]
pub fn mono_code_chip(
    text: impl Into<SharedString>,
    mono_font: SharedString,
    tokens: &CupertinoTokens,
) -> Div {
    div()
        .min_w_0()
        .font(tabular_font(mono_font, FontWeight::NORMAL))
        .text_size(px(11.5))
        .text_color(tokens.label)
        .px_2()
        .py(px(2.))
        .rounded(px(5.))
        .bg(tokens.inset)
        .border_1()
        .border_color(tokens.separator)
        .child(text.into())
}

/// Renders a compact macOS status pill with a tinted translucent backdrop.
#[must_use]
pub fn cupertino_pill(
    label: impl Into<SharedString>,
    color: Hsla,
    tokens: &CupertinoTokens,
) -> Div {
    let mut fill = color;
    fill.a = 0.14;
    let fg = if color == tokens.accent {
        tokens.accent_text
    } else {
        color
    };
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(5.))
        .px_2()
        .py(px(3.))
        .rounded(px(6.))
        .bg(fill)
        .border_1()
        .border_color(tokens.separator)
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(fg)
        .child(label.into())
}

/// Renders a single key-value metadata row inside a [`cupertino_card`].
#[must_use]
pub fn metadata_row(
    label: &str,
    value: impl Into<SharedString>,
    show_divider: bool,
    tokens: &CupertinoTokens,
) -> Div {
    let value_el = div()
        .min_w_0()
        .text_size(px(12.))
        .text_color(tokens.label)
        .child(value.into())
        .into_any_element();
    metadata_row_element(label, value_el, show_divider, tokens)
}

/// Renders a single key-value row with a recessed monospace [`mono_code_chip`] value.
#[must_use]
pub fn mono_metadata_row(
    label: &str,
    value: impl Into<SharedString>,
    mono_font: SharedString,
    show_divider: bool,
    tokens: &CupertinoTokens,
) -> Div {
    let chip = mono_code_chip(value, mono_font, tokens).into_any_element();
    metadata_row_element(label, chip, show_divider, tokens)
}

fn metadata_row_element(
    label: &str,
    value: AnyElement,
    show_divider: bool,
    tokens: &CupertinoTokens,
) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_4()
        .py(px(6.))
        .when(show_divider, |this| {
            this.border_b_1().border_color(tokens.separator)
        })
        .child(
            div()
                .flex_none()
                .text_size(px(12.))
                .text_color(tokens.label_secondary)
                .child(label.to_owned()),
        )
        .child(div().min_w_0().flex_1().flex().justify_end().child(value))
}

/// Renders an Apple-style translucent tinted action button matching `tokens`.
#[must_use]
pub fn cupertino_tinted_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    tint: Hsla,
    disabled: bool,
    tokens: &CupertinoTokens,
) -> Stateful<Div> {
    let mut bg = tint;
    bg.a = 0.14;
    let mut border = tint;
    border.a = 0.34;
    let mut hover_bg = tint;
    hover_bg.a = 0.22;
    let mut active_bg = tint;
    active_bg.a = 0.28;

    let label_str: SharedString = label.into();
    let fg = if disabled {
        tokens.label_tertiary
    } else if tint == tokens.accent {
        tokens.accent_text
    } else {
        tint
    };
    div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .h(px(26.))
        .px_3()
        .rounded(px(6.))
        .border_1()
        .text_size(px(12.))
        .line_height(px(12.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(fg)
        .when(disabled, |this| {
            this.bg(tokens.control_disabled)
                .border_color(tokens.separator)
        })
        .when(!disabled, |this| {
            this.cursor_pointer()
                .bg(bg)
                .border_color(border)
                .hover(move |style| style.bg(hover_bg))
                .active(move |style| style.bg(active_bg))
        })
        .child(label_str)
}

/// Renders a recessed monochrome command drawer displaying `$ <command>` and a trailing copy control.
#[must_use]
pub fn command_drawer_well(
    command: impl Into<SharedString>,
    mono_font: SharedString,
    copy_btn: AnyElement,
    tokens: &CupertinoTokens,
) -> Div {
    let cmd_text: SharedString = command.into();
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .px_3()
        .py(px(7.))
        .rounded(px(6.))
        .bg(tokens.inset)
        .border_1()
        .border_color(tokens.separator)
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .min_w_0()
                .flex_1()
                .overflow_hidden()
                .text_size(px(11.))
                .line_height(px(15.))
                .font(tabular_font(mono_font, FontWeight::NORMAL))
                .child(div().text_color(tokens.label_tertiary).child("$"))
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .overflow_hidden()
                        .text_color(tokens.label_secondary)
                        .child(cmd_text),
                ),
        )
        .child(copy_btn)
}

/// Renders a slim Cupertino inline progress bar paired with a tabular monospace status caption.
#[must_use]
pub fn inline_progress_bar(
    fraction: Option<f32>,
    label: impl Into<SharedString>,
    mono_font: SharedString,
    tokens: &CupertinoTokens,
) -> Div {
    let fill_ratio = fraction.map_or(0.35_f32, |val| val.clamp(0.04, 1.0));
    div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .w_full()
        .min_w_0()
        .child(
            div()
                .w_full()
                .h(px(4.))
                .rounded_full()
                .bg(tokens.control)
                .overflow_hidden()
                .child(
                    div()
                        .h_full()
                        .w(relative(fill_ratio))
                        .rounded_full()
                        .bg(tokens.accent),
                ),
        )
        .child(
            div()
                .text_size(px(11.))
                .line_height(px(14.))
                .font(tabular_font(mono_font, FontWeight::NORMAL))
                .text_color(tokens.label_secondary)
                .child(label.into()),
        )
}

/// Renders the `Auto` accent capsule: a dot showing the detected OS accent plus
/// an `Auto` label, highlighted with an accent ring when `active`.
#[must_use]
pub fn accent_auto_pill(
    id: impl Into<ElementId>,
    system_accent: Hsla,
    active: bool,
    tokens: &CupertinoTokens,
) -> Stateful<Div> {
    let hover_bg = tokens.fill_tertiary;
    let (bg, border, fg) = if active {
        let mut fill = tokens.accent;
        fill.a = 0.14;
        (fill, tokens.accent, tokens.label)
    } else {
        (tokens.control, tokens.separator, tokens.label_secondary)
    };
    div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .gap(px(5.))
        .h(px(22.))
        .pl(px(5.))
        .pr(px(9.))
        .rounded_full()
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_size(px(11.))
        .line_height(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(fg)
        .cursor_pointer()
        .when(!active, |this| this.hover(move |style| style.bg(hover_bg)))
        .child(
            div()
                .flex_none()
                .size(px(12.))
                .rounded_full()
                .bg(system_accent)
                .border_1()
                .border_color(tokens.separator),
        )
        .child("Auto")
}

/// Wraps a custom accent control (the color picker trigger) in a circular
/// indicator ring that is tinted with the accent color when `active`.
#[must_use]
pub fn accent_custom_ring(control: AnyElement, active: bool, tokens: &CupertinoTokens) -> Div {
    let ring = if active {
        tokens.accent
    } else {
        gpui_kit::transparent_black()
    };
    div()
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .p(px(2.))
        .rounded(px(9.))
        .border_2()
        .border_color(ring)
        .child(control)
}

/// Renders the translucent full-window scrim that centers a modal card and
/// blocks pointer input to the content underneath.
#[must_use]
pub fn cupertino_modal_backdrop(id: impl Into<ElementId>, card: Div) -> Stateful<Div> {
    div()
        .id(id)
        .occlude()
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .p_4()
        .bg(hsla(0., 0., 0., 0.36))
        .child(card)
}

/// Renders an elevated [`MODAL_CARD_WIDTH`] Cupertino dialog card (`14px` radius,
/// hairline border, soft drop shadow) that shrinks with narrow windows.
#[must_use]
pub fn cupertino_modal_card(tokens: &CupertinoTokens) -> Div {
    div()
        .w(px(MODAL_CARD_WIDTH))
        .max_w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_3()
        .p(px(22.))
        .rounded(px(14.))
        .bg(tokens.elevated)
        .border_1()
        .border_color(tokens.separator)
        .shadow_lg()
        .text_color(tokens.label)
}

/// Renders a compact inline error box whose message wraps inside its bounds.
#[must_use]
pub fn cupertino_inline_error(
    message: impl Into<SharedString>,
    icon: Icon,
    tokens: &CupertinoTokens,
) -> Div {
    let mut bg = tokens.err;
    bg.a = 0.10;
    let mut border = tokens.err;
    border.a = 0.30;
    div()
        .flex()
        .items_start()
        .gap_2()
        .px(px(10.))
        .py(px(8.))
        .rounded(px(8.))
        .bg(bg)
        .border_1()
        .border_color(border)
        .child(
            div()
                .flex_none()
                .pt(px(1.))
                .child(icon.size(px(13.)).text_color(tokens.err)),
        )
        .child(
            div()
                .min_w_0()
                .flex_1()
                .text_size(px(12.))
                .line_height(px(16.))
                .text_color(tokens.label)
                .child(message.into()),
        )
}

/// Renders the centered Setup Assistant step dots (`active` is highlighted and
/// slightly elongated).
#[must_use]
pub fn step_dots(count: usize, active: Option<usize>, tokens: &CupertinoTokens) -> Div {
    let mut row = div().flex().flex_none().items_center().gap(px(7.));
    for idx in 0..count {
        let is_active = active == Some(idx);
        let dot = div().h(px(6.)).rounded_full();
        row = row.child(if is_active {
            dot.w(px(16.)).bg(tokens.accent)
        } else {
            dot.w(px(6.)).bg(tokens.control_pressed)
        });
    }
    row
}

/// Renders the tinted amber caution callout used below Setup cards: wrapping
/// body text on the left and a fixed-size trailing action on the right.
#[must_use]
pub fn cupertino_warning_callout(
    message: impl Into<SharedString>,
    action: AnyElement,
    tokens: &CupertinoTokens,
) -> Div {
    let mut bg = tokens.warn;
    bg.a = 0.10;
    let mut border = tokens.warn;
    border.a = 0.28;
    div()
        .flex()
        .items_center()
        .gap_3()
        .px_4()
        .py(px(10.))
        .rounded(px(8.))
        .bg(bg)
        .border_1()
        .border_color(border)
        .child(
            div()
                .min_w_0()
                .flex_1()
                .text_size(px(12.))
                .line_height(px(16.))
                .text_color(tokens.label)
                .child(message.into()),
        )
        .child(div().flex_none().child(action))
}

/// Renders a calm neutral info callout with a muted icon, wrapping message text,
/// and a fixed-size trailing action.
#[must_use]
pub fn cupertino_info_callout(
    message: impl Into<SharedString>,
    icon: Icon,
    action: AnyElement,
    tokens: &CupertinoTokens,
) -> Div {
    div()
        .flex()
        .items_center()
        .gap_3()
        .px_4()
        .py(px(10.))
        .rounded(px(8.))
        .bg(tokens.inset)
        .border_1()
        .border_color(tokens.separator)
        .child(
            div()
                .flex_none()
                .child(icon.size(px(15.)).text_color(tokens.label_secondary)),
        )
        .child(
            div()
                .min_w_0()
                .flex_1()
                .text_size(px(12.))
                .line_height(px(16.))
                .text_color(tokens.label_secondary)
                .child(message.into()),
        )
        .child(div().flex_none().child(action))
}
