//! Reusable Cupertino UI primitives matching macOS proportions and tokens.

use std::fmt;
use std::sync::Arc;

use gpui_kit::component::Icon;
use gpui_kit::{
    AnyElement, Div, ElementId, Font, FontFeatures, FontStyle, FontWeight, Hsla, SharedString,
    Stateful, div, prelude::*, px,
};

use crate::theme::cupertino::{AccentColor, CupertinoTokens};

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

/// Standard macOS control dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CupertinoButtonSize {
    /// 24px rounded rectangle (`rounded-[6px]`).
    Medium,
    /// 28px capsule (`rounded-full`).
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

/// Renders a shadow-free Cupertino button using `tokens`.
#[must_use]
pub fn cupertino_button(
    id: impl Into<ElementId>,
    label: CupertinoButtonLabel,
    variant: CupertinoButtonVariant,
    size: CupertinoButtonSize,
    disabled: bool,
    tokens: &CupertinoTokens,
) -> Stateful<Div> {
    let label_el = match label {
        CupertinoButtonLabel::Text(text) => div()
            .text_size(px(13.))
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
        .px_3()
        .font_weight(FontWeight::MEDIUM)
        .when(!disabled, Styled::cursor_pointer)
        .child(label_el);

    let sized = match size {
        CupertinoButtonSize::Medium => base.h(px(26.)).rounded(px(6.)),
        CupertinoButtonSize::Large => base.h(px(28.)).min_w(px(48.)).px_4().rounded_full(),
    };

    style_cupertino_button(sized, variant, disabled, tokens)
}

fn style_cupertino_button(
    base: Stateful<Div>,
    variant: CupertinoButtonVariant,
    disabled: bool,
    tokens: &CupertinoTokens,
) -> Stateful<Div> {
    let accent_pressed = tokens.accent_pressed;
    let control_pressed = tokens.control_pressed;
    let fill_tertiary = tokens.fill_tertiary;
    match variant {
        CupertinoButtonVariant::Filled => base
            .bg(tokens.accent)
            .text_color(tokens.accent_foreground)
            .when(disabled, |this| this.opacity(0.45))
            .when(!disabled, |this| {
                this.active(move |style| style.bg(accent_pressed))
            }),
        CupertinoButtonVariant::Bordered if disabled => base
            .bg(tokens.control_disabled)
            .text_color(tokens.label_tertiary),
        CupertinoButtonVariant::Bordered => base
            .bg(tokens.control)
            .text_color(tokens.label)
            .border_1()
            .border_color(tokens.separator)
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
    div()
        .flex()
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
        .text_color(color)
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
                .text_size(px(12.))
                .text_color(tokens.label_secondary)
                .child(label.to_owned()),
        )
        .child(value)
}
