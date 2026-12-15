//! Native Cupertino floating toast banners rendered in the top-right corner of
//! the window above both the Setup Assistant and the Workspace shell.
//!
//! Toasts are owned by [`AppShellWindow`] (no global notification layer), capped
//! at [`MAX_VISIBLE_TOASTS`], and auto-dismissed on the background executor.

use std::time::Duration;

use gpui_kit::{Div, FontWeight, Hsla, SharedString, Stateful, Window, div, prelude::*, px};

use crate::theme::cupertino::CupertinoTokens;
use crate::theme::icons::AppIcon;
use crate::ui::shell_view::AppShellWindow;

/// Maximum number of toasts displayed at once; older toasts are dropped first.
pub const MAX_VISIBLE_TOASTS: usize = 3;
/// Auto-dismiss delay for success toasts.
pub const SUCCESS_DISMISS_AFTER: Duration = Duration::from_secs(4);
/// Auto-dismiss delay for error toasts (longer so failures can be read).
pub const ERROR_DISMISS_AFTER: Duration = Duration::from_secs(6);

/// Semantic severity of a [`CupertinoToast`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    /// Completed action or informational confirmation.
    Success,
    /// Failed action that needs the user's attention.
    Error,
}

impl ToastKind {
    /// Maps the legacy `ok` flag used by status call sites onto a kind.
    #[must_use]
    pub const fn from_ok(ok: bool) -> Self {
        if ok { Self::Success } else { Self::Error }
    }

    /// Delay after which a toast of this kind dismisses itself.
    #[must_use]
    pub const fn dismiss_after(self) -> Duration {
        match self {
            Self::Success => SUCCESS_DISMISS_AFTER,
            Self::Error => ERROR_DISMISS_AFTER,
        }
    }

    const fn icon(self) -> AppIcon {
        match self {
            Self::Success => AppIcon::ReadyOk,
            Self::Error => AppIcon::Error,
        }
    }

    const fn tint(self, tokens: &CupertinoTokens) -> Hsla {
        match self {
            Self::Success => tokens.ok,
            Self::Error => tokens.err,
        }
    }
}

/// One active floating banner. Never carries secrets: callers pass only
/// redacted, user-presentable text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CupertinoToast {
    /// Monotonic identifier used for dismissal and element identity.
    pub id: u64,
    /// Severity controlling glyph, tint, and auto-dismiss delay.
    pub kind: ToastKind,
    /// Short semibold heading.
    pub title: SharedString,
    /// Wrapping body text.
    pub message: SharedString,
}

/// Appends a toast to `toasts`, assigns it the next identifier from `next_id`,
/// and evicts the oldest entries beyond [`MAX_VISIBLE_TOASTS`]. Returns the new
/// toast's identifier.
pub fn enqueue_toast(
    toasts: &mut Vec<CupertinoToast>,
    next_id: &mut u64,
    kind: ToastKind,
    title: impl Into<SharedString>,
    message: impl Into<SharedString>,
) -> u64 {
    let id = *next_id;
    *next_id = next_id.wrapping_add(1);
    toasts.push(CupertinoToast {
        id,
        kind,
        title: title.into(),
        message: message.into(),
    });
    let overflow = toasts.len().saturating_sub(MAX_VISIBLE_TOASTS);
    if overflow > 0 {
        toasts.drain(..overflow);
    }
    id
}

/// Removes the toast identified by `id`; returns `true` when one was removed.
pub fn remove_toast(toasts: &mut Vec<CupertinoToast>, id: u64) -> bool {
    let before = toasts.len();
    toasts.retain(|toast| toast.id != id);
    toasts.len() != before
}

impl AppShellWindow {
    /// Shows a floating toast and schedules its auto-dismissal.
    pub(super) fn push_toast(
        &mut self,
        kind: ToastKind,
        title: impl Into<SharedString>,
        message: impl Into<SharedString>,
        cx: &mut Context<'_, Self>,
    ) {
        let id = enqueue_toast(
            &mut self.toasts,
            &mut self.next_toast_id,
            kind,
            title,
            message,
        );
        let delay = kind.dismiss_after();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(delay).await;
            drop(this.update(cx, |shell, cx| shell.dismiss_toast(id, cx)));
        })
        .detach();
        cx.notify();
    }

    /// Dismisses the toast identified by `id` (no-op when already gone).
    pub(super) fn dismiss_toast(&mut self, id: u64, cx: &mut Context<'_, Self>) {
        if remove_toast(&mut self.toasts, id) {
            cx.notify();
        }
    }

    /// Queues a status toast from any call site, including ones that only hold
    /// `window` and `cx` while the shell is mutably borrowed elsewhere.
    pub(super) fn push_status_toast(
        window: &mut Window,
        cx: &mut Context<'_, Self>,
        ok: bool,
        title: &'static str,
        message: String,
    ) {
        cx.defer_in(window, move |shell, _, cx| {
            shell.push_toast(ToastKind::from_ok(ok), title, message, cx);
        });
    }

    /// Renders the floating top-right toast stack, or `None` when empty.
    pub(super) fn render_toast_overlay(
        &self,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Option<Div> {
        if self.toasts.is_empty() {
            return None;
        }
        let mut stack = div()
            .absolute()
            .top_4()
            .right_4()
            .w_full()
            .max_w(px(360.))
            .flex()
            .flex_col()
            .items_end()
            .gap_2();
        for toast in &self.toasts {
            stack = stack.child(self.render_toast(toast, tokens, cx));
        }
        Some(stack)
    }

    fn render_toast(
        &self,
        toast: &CupertinoToast,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Stateful<Div> {
        let tint = toast.kind.tint(tokens);
        let id = toast.id;
        div()
            .id(("cupertino-toast", id))
            .occlude()
            .w_full()
            .flex()
            .items_start()
            .gap(px(10.))
            .pl_3()
            .pr_2()
            .py(px(10.))
            .rounded(px(12.))
            .bg(tokens.elevated)
            .border_1()
            .border_color(tokens.separator)
            .shadow_lg()
            .child(
                div().flex_none().pt(px(1.)).child(
                    self.icons
                        .icon(toast.kind.icon(), true)
                        .size(px(16.))
                        .text_color(tint),
                ),
            )
            .child(toast_text_column(toast, tokens))
            .child(Self::render_toast_close(id, tokens, cx))
    }

    fn render_toast_close(
        id: u64,
        tokens: &CupertinoTokens,
        cx: &mut Context<'_, Self>,
    ) -> Stateful<Div> {
        let hover_fill = tokens.fill_tertiary;
        let hover_label = tokens.label;
        div()
            .id(("cupertino-toast-close", id))
            .flex_none()
            .flex()
            .items_center()
            .justify_center()
            .size(px(20.))
            .rounded_full()
            .cursor_pointer()
            .text_size(px(14.))
            .line_height(px(14.))
            .text_color(tokens.label_tertiary)
            .hover(move |style| style.bg(hover_fill).text_color(hover_label))
            .child("\u{00d7}")
            .on_click(cx.listener(move |shell, _, _, cx| {
                shell.dismiss_toast(id, cx);
            }))
    }
}

fn toast_text_column(toast: &CupertinoToast, tokens: &CupertinoTokens) -> Div {
    div()
        .min_w_0()
        .flex_1()
        .flex()
        .flex_col()
        .gap(px(2.))
        .child(
            div()
                .text_size(px(13.))
                .line_height(px(17.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(tokens.label)
                .child(toast.title.clone()),
        )
        .child(
            div()
                .min_w_0()
                .text_size(px(12.))
                .line_height(px(16.))
                .text_color(tokens.label_secondary)
                .child(toast.message.clone()),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(toasts: &mut Vec<CupertinoToast>, next_id: &mut u64, kind: ToastKind) -> u64 {
        enqueue_toast(toasts, next_id, kind, "Title", "Body")
    }

    #[test]
    fn enqueue_assigns_monotonic_ids_and_caps_visible_toasts() {
        let mut toasts = Vec::new();
        let mut next_id = 0_u64;
        let ids: Vec<u64> = (0..5)
            .map(|_| push(&mut toasts, &mut next_id, ToastKind::Success))
            .collect();
        assert_eq!(ids, vec![0, 1, 2, 3, 4]);
        assert_eq!(toasts.len(), MAX_VISIBLE_TOASTS);
        let visible: Vec<u64> = toasts.iter().map(|toast| toast.id).collect();
        assert_eq!(visible, vec![2, 3, 4], "oldest toasts are evicted first");
    }

    #[test]
    fn remove_is_a_noop_for_unknown_or_already_dismissed_ids() {
        let mut toasts = Vec::new();
        let mut next_id = 7_u64;
        let id = push(&mut toasts, &mut next_id, ToastKind::Error);
        assert!(!remove_toast(&mut toasts, id.wrapping_add(99)));
        assert!(remove_toast(&mut toasts, id));
        assert!(!remove_toast(&mut toasts, id));
        assert_eq!(toasts.len(), 0);
    }

    #[test]
    fn next_id_wraps_instead_of_overflowing() {
        let mut toasts = Vec::new();
        let mut next_id = u64::MAX;
        assert_eq!(
            push(&mut toasts, &mut next_id, ToastKind::Success),
            u64::MAX
        );
        assert_eq!(next_id, 0);
    }

    #[test]
    fn errors_stay_visible_longer_than_successes() {
        assert_eq!(ToastKind::from_ok(true), ToastKind::Success);
        assert_eq!(ToastKind::from_ok(false), ToastKind::Error);
        assert_eq!(ToastKind::Success.dismiss_after(), Duration::from_secs(4));
        assert_eq!(ToastKind::Error.dismiss_after(), Duration::from_secs(6));
    }
}
