//! Animated macOS AirDrop-style toast stack with an outside top-left
//! circular close badge (`xtoolbox` desktop shell).

use std::time::Duration;

use gpui_kit::assets::IconName;
use gpui_kit::component::Icon;
use gpui_kit::component::animation::cubic_bezier;
use gpui_kit::{
    Animation, AnimationExt as _, AnyElement, App, BoxShadow, Div, ElementId, FontWeight,
    IntoElement, Pixels, SharedString, Window, div, hsla, point, prelude::*, px,
};

use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::{AppIcon, IconRegistry};

/// Maximum number of concurrent toast cards shown in the stack.
pub const MAX_VISIBLE_TOASTS: usize = 3;

/// Auto-dismiss duration for informational / success toasts.
pub const TOAST_SUCCESS_TTL: Duration = Duration::from_millis(4_000);

/// Auto-dismiss duration for error toasts.
pub const TOAST_ERROR_TTL: Duration = Duration::from_millis(6_000);

/// Grace period before auto-dismissing a toast after the pointer leaves.
pub const TOAST_UNHOVER_RESUME_TTL: Duration = Duration::from_millis(2_000);

/// Slide-and-fade entrance duration in milliseconds.
pub const TOAST_ENTER_DURATION: Duration = Duration::from_millis(220);

/// Slide-and-fade dismissal duration in milliseconds.
pub const TOAST_EXIT_DURATION: Duration = Duration::from_millis(160);

const TOAST_SLIDE_OFFSET: Pixels = px(16.);

/// Semantic severity of a floating toast notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    /// Positive completion or confirmation notice.
    Success,
    /// Non-secret failure or actionable warning notice.
    Error,
}

/// Active floating toast item rendered at top-right below the shell top bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CupertinoToast {
    /// Monotonic identifier unique within the window session.
    pub id: u64,
    /// Severity determining icon glyph and status tint.
    pub kind: ToastKind,
    /// Concise semibold heading (for example `"Appearance"`).
    pub title: &'static str,
    /// Non-secret descriptive message body.
    pub message: String,
    /// Whether the toast is currently playing its exit slide/fade animation.
    pub closing: bool,
    /// Whether the pointer is currently hovering over this toast.
    pub hovered: bool,
    /// Monotonic timer token incremented on hover/unhover to cancel stale timers.
    pub timer_generation: u64,
}

/// Appends a new toast to `toasts` while enforcing [`MAX_VISIBLE_TOASTS`],
/// evicting the oldest entries if full, and returns the assigned ID.
pub fn push_toast_bounded(
    toasts: &mut Vec<CupertinoToast>,
    next_id: &mut u64,
    kind: ToastKind,
    title: &'static str,
    message: String,
) -> u64 {
    *next_id = next_id.wrapping_add(1);
    let id = *next_id;
    toasts.push(CupertinoToast {
        id,
        kind,
        title,
        message,
        closing: false,
        hovered: false,
        timer_generation: 0,
    });
    let overflow = toasts.len().saturating_sub(MAX_VISIBLE_TOASTS);
    if overflow > 0 {
        toasts.drain(..overflow);
    }
    id
}

/// Updates hover state for the toast matching `id` and bumps its timer token,
/// returning `Some(new_generation)` when state changed for a non-closing toast.
#[must_use]
pub fn set_toast_hovered(toasts: &mut [CupertinoToast], id: u64, hovered: bool) -> Option<u64> {
    let toast = toasts.iter_mut().find(|item| item.id == id)?;
    if toast.closing || toast.hovered == hovered {
        return None;
    }
    toast.hovered = hovered;
    toast.timer_generation = toast.timer_generation.wrapping_add(1);
    Some(toast.timer_generation)
}

/// Returns `true` when an auto-dismiss timer matching `(id, expected_generation)`
/// should dismiss the toast (not hovered, not closing, and token still current).
#[must_use]
pub fn should_auto_dismiss_toast(
    toasts: &[CupertinoToast],
    id: u64,
    expected_generation: u64,
) -> bool {
    toasts
        .iter()
        .find(|item| item.id == id)
        .is_some_and(|toast| {
            !toast.closing && !toast.hovered && toast.timer_generation == expected_generation
        })
}

/// Marks the toast matching `id` as closing; returns `false` if missing or
/// already closing so exit timers are scheduled at most once.
#[must_use]
pub fn mark_toast_closing(toasts: &mut [CupertinoToast], id: u64) -> bool {
    let Some(toast) = toasts.iter_mut().find(|item| item.id == id) else {
        return false;
    };
    if toast.closing {
        return false;
    }
    toast.closing = true;
    true
}

/// Returns [`TOAST_SUCCESS_TTL`] or [`TOAST_ERROR_TTL`] for `kind`.
#[must_use]
pub const fn ttl_for_kind(kind: ToastKind) -> Duration {
    match kind {
        ToastKind::Success => TOAST_SUCCESS_TTL,
        ToastKind::Error => TOAST_ERROR_TTL,
    }
}

/// Renders the animated AirDrop-style toast stack cleared below the 46px
/// workspace top bar, returning `None` when `toasts` is empty.
#[must_use]
pub fn render_toast_stack<F, H>(
    toasts: &[CupertinoToast],
    tokens: &CupertinoTokens,
    icons: &IconRegistry,
    on_dismiss: F,
    on_hover: H,
) -> Option<Div>
where
    F: Fn(u64, &mut Window, &mut App) + Clone + 'static,
    H: Fn(u64, bool, &mut Window, &mut App) + Clone + 'static,
{
    if toasts.is_empty() {
        return None;
    }
    let children = toasts.iter().map(|toast| {
        render_toast_wrapper(toast, tokens, icons, on_dismiss.clone(), on_hover.clone())
    });
    Some(
        div()
            .absolute()
            .top(px(50.))
            .right(px(16.))
            .flex()
            .flex_col()
            .gap(px(4.))
            .children(children),
    )
}

fn render_toast_wrapper<F, H>(
    toast: &CupertinoToast,
    tokens: &CupertinoTokens,
    icons: &IconRegistry,
    on_dismiss: F,
    on_hover: H,
) -> AnyElement
where
    F: Fn(u64, &mut Window, &mut App) + Clone + 'static,
    H: Fn(u64, bool, &mut Window, &mut App) + Clone + 'static,
{
    let toast_id = toast.id;
    let closing = toast.closing;
    let card = render_toast_card(toast, tokens, icons, on_dismiss.clone());
    let badge = render_toast_close_badge(toast_id, toast.hovered, tokens, on_dismiss);
    let wrapper = div()
        .id(SharedString::from(format!(
            "cupertino-toast-wrap-{toast_id}"
        )))
        .relative()
        .occlude()
        .pt(px(7.))
        .pl(px(7.))
        .on_hover(move |hovered, window, cx| on_hover(toast_id, *hovered, window, cx))
        .child(card)
        .child(badge);
    let anim_id = ElementId::NamedInteger(
        SharedString::from(format!("cupertino-toast-wrap-anim-{toast_id}")),
        u64::from(closing),
    );
    wrapper
        .with_animation(anim_id, toast_animation(closing), move |this, delta| {
            let (opacity, y_offset) = if closing {
                (1. - delta, -delta * TOAST_SLIDE_OFFSET)
            } else {
                (delta, -TOAST_SLIDE_OFFSET + delta * TOAST_SLIDE_OFFSET)
            };
            this.top(y_offset).opacity(opacity)
        })
        .into_any_element()
}

fn render_toast_card<F>(
    toast: &CupertinoToast,
    tokens: &CupertinoTokens,
    icons: &IconRegistry,
    on_dismiss: F,
) -> AnyElement
where
    F: Fn(u64, &mut Window, &mut App) + Clone + 'static,
{
    let toast_id = toast.id;
    let closing = toast.closing;
    let card = div()
        .id(SharedString::from(format!(
            "cupertino-toast-card-{toast_id}"
        )))
        .w(px(320.))
        .rounded(px(14.))
        .bg(tokens.elevated)
        .border_1()
        .border_color(tokens.separator)
        .px(px(12.))
        .py(px(11.))
        .flex()
        .items_center()
        .gap(px(11.))
        .on_aux_click(move |event, window, cx| {
            if event.is_middle_click() {
                on_dismiss(toast_id, window, cx);
            }
        })
        .child(render_toast_icon_well(toast.kind, tokens, icons))
        .child(render_toast_card_body(
            toast.title,
            toast.message.clone(),
            tokens,
        ));
    let anim_id = ElementId::NamedInteger(
        SharedString::from(format!("cupertino-toast-shadow-anim-{toast_id}")),
        u64::from(closing),
    );
    card.with_animation(anim_id, toast_animation(closing), move |this, delta| {
        let opacity = if closing { 1. - delta } else { delta };
        this.shadow(toast_card_shadow(opacity.powi(3)))
    })
    .into_any_element()
}

fn render_toast_icon_well(kind: ToastKind, tokens: &CupertinoTokens, icons: &IconRegistry) -> Div {
    let (status_icon, status_color) = match kind {
        ToastKind::Success => (AppIcon::ReadyOk, tokens.ok),
        ToastKind::Error => (AppIcon::Error, tokens.err),
    };
    div()
        .size(px(34.))
        .flex_none()
        .rounded(px(9.))
        .bg(tokens.inset)
        .flex()
        .items_center()
        .justify_center()
        .child(
            icons
                .icon(status_icon, false)
                .size(px(18.))
                .text_color(status_color),
        )
}

fn render_toast_card_body(title: &'static str, message: String, tokens: &CupertinoTokens) -> Div {
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(px(2.))
        .child(
            div()
                .min_w_0()
                .text_size(px(13.))
                .line_height(px(17.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(tokens.label)
                .child(title),
        )
        .child(
            div()
                .min_w_0()
                .text_size(px(12.))
                .line_height(px(16.))
                .text_color(tokens.label_secondary)
                .child(message),
        )
}

fn render_toast_close_badge<F>(
    toast_id: u64,
    hovered: bool,
    tokens: &CupertinoTokens,
    on_dismiss: F,
) -> AnyElement
where
    F: Fn(u64, &mut Window, &mut App) + Clone + 'static,
{
    let hover_fill = tokens.button_hover;
    let hover_icon = tokens.label;
    div()
        .id(SharedString::from(format!(
            "cupertino-toast-close-{toast_id}"
        )))
        .absolute()
        .top(px(0.))
        .left(px(0.))
        .size(px(20.))
        .rounded_full()
        .bg(tokens.elevated)
        .border_1()
        .border_color(tokens.separator)
        .shadow(close_badge_shadow())
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .text_color(tokens.label_secondary)
        .hover(move |style| style.bg(hover_fill).text_color(hover_icon))
        .when(!hovered, Styled::invisible)
        .on_click(move |_, window, cx| {
            cx.stop_propagation();
            on_dismiss(toast_id, window, cx);
        })
        .child(Icon::new(IconName::Close).size(px(10.)))
        .into_any_element()
}

fn toast_animation(closing: bool) -> Animation {
    let duration = if closing {
        TOAST_EXIT_DURATION
    } else {
        TOAST_ENTER_DURATION
    };
    Animation::new(duration).with_easing(cubic_bezier(0.25, 0.1, 0.25, 1.))
}

/// Calibrated toast drop shadow matching GPUI's halved-gaussian radius math.
#[must_use]
pub fn toast_card_shadow(strength: f32) -> Vec<BoxShadow> {
    let clamped = strength.clamp(0.0, 1.0);
    vec![
        BoxShadow {
            color: hsla(0., 0., 0., 0.16 * clamped),
            offset: point(px(0.), px(8.)),
            blur_radius: px(7.5),
            spread_radius: px(-2.),
            inset: false,
        },
        BoxShadow {
            color: hsla(0., 0., 0., 0.10 * clamped),
            offset: point(px(0.), px(2.)),
            blur_radius: px(3.),
            spread_radius: px(-1.),
            inset: false,
        },
    ]
}

/// Subtle halo behind the circular outside top-left close badge.
#[must_use]
pub fn close_badge_shadow() -> Vec<BoxShadow> {
    vec![BoxShadow {
        color: hsla(0., 0., 0., 0.24),
        offset: point(px(0.), px(1.)),
        blur_radius: px(2.5),
        spread_radius: px(0.),
        inset: false,
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_toast_bounded_evicts_oldest_above_capacity_and_assigns_unique_ids() {
        let mut toasts = Vec::new();
        let mut next_id = 0_u64;

        let id1 = push_toast_bounded(
            &mut toasts,
            &mut next_id,
            ToastKind::Success,
            "One",
            String::from("first"),
        );
        let id2 = push_toast_bounded(
            &mut toasts,
            &mut next_id,
            ToastKind::Error,
            "Two",
            String::from("second"),
        );
        let id3 = push_toast_bounded(
            &mut toasts,
            &mut next_id,
            ToastKind::Success,
            "Three",
            String::from("third"),
        );
        let id4 = push_toast_bounded(
            &mut toasts,
            &mut next_id,
            ToastKind::Success,
            "Four",
            String::from("fourth"),
        );

        assert_eq!((id1, id2, id3, id4), (1, 2, 3, 4));
        assert_eq!(toasts.len(), MAX_VISIBLE_TOASTS);
        let kept_ids: Vec<u64> = toasts.iter().map(|t| t.id).collect();
        assert_eq!(kept_ids, vec![2, 3, 4]);
    }

    #[test]
    fn mark_toast_closing_is_idempotent_and_rejects_unknown_ids() {
        let mut toasts = Vec::new();
        let mut next_id = 0_u64;
        let id = push_toast_bounded(
            &mut toasts,
            &mut next_id,
            ToastKind::Success,
            "Saved",
            String::from("ok"),
        );

        assert!(!mark_toast_closing(&mut toasts, 999));
        assert!(mark_toast_closing(&mut toasts, id));
        assert!(!mark_toast_closing(&mut toasts, id));
        assert!(toasts.first().is_some_and(|toast| toast.closing));
    }

    #[test]
    fn ttl_and_shadows_respect_severity_and_clamping() {
        assert_eq!(ttl_for_kind(ToastKind::Success), TOAST_SUCCESS_TTL);
        assert_eq!(ttl_for_kind(ToastKind::Error), TOAST_ERROR_TTL);
        assert!(TOAST_ERROR_TTL > TOAST_SUCCESS_TTL);
        assert_eq!(toast_card_shadow(0.0).len(), 2);
        assert_eq!(toast_card_shadow(5.0), toast_card_shadow(1.0));
        assert_eq!(close_badge_shadow().len(), 1);
    }

    #[test]
    fn hover_pauses_auto_dismiss_and_ignores_closing_toasts() {
        let mut toasts = Vec::new();
        let mut next_id = 0_u64;
        let id = push_toast_bounded(
            &mut toasts,
            &mut next_id,
            ToastKind::Success,
            "Update Check",
            String::from("Up to date on the stable channel."),
        );

        assert!(should_auto_dismiss_toast(&toasts, id, 0));
        assert_eq!(set_toast_hovered(&mut toasts, id, true), Some(1));
        assert_eq!(set_toast_hovered(&mut toasts, id, true), None);
        assert!(!should_auto_dismiss_toast(&toasts, id, 0));
        assert!(!should_auto_dismiss_toast(&toasts, id, 1));

        assert_eq!(set_toast_hovered(&mut toasts, id, false), Some(2));
        assert!(!should_auto_dismiss_toast(&toasts, id, 0));
        assert!(!should_auto_dismiss_toast(&toasts, id, 1));
        assert!(should_auto_dismiss_toast(&toasts, id, 2));

        assert!(mark_toast_closing(&mut toasts, id));
        assert_eq!(set_toast_hovered(&mut toasts, id, true), None);
        assert!(!should_auto_dismiss_toast(&toasts, id, 2));
    }
}
