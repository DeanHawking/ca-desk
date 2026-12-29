//! Rows, labels and other small parts that several pages and dialogs use.

use super::window::Window;
use adw::prelude::*;
use ca_desk::clock::{count_days, days_left, format_date};
use ca_desk::model::{Entry, Status};
use std::rc::Rc;

/// Text in one line.
pub fn label(text: &str, classes: &[&str]) -> gtk::Label {
    gtk::Label::builder()
        .label(text)
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .css_classes(classes.to_vec())
        .build()
}

/// Read-only row with a caption and a value.
pub fn property(title: &str, value: &str) -> adw::ActionRow {
    adw::ActionRow::builder()
        .use_markup(false)
        .title(title)
        .subtitle(value)
        .subtitle_selectable(true)
        .css_classes(["property"])
        .build()
}

/// Row with an arrow that does something when clicked.
pub fn action_row(title: &str, subtitle: &str, run: impl Fn() + 'static) -> adw::ActionRow {
    action_row_with(title, subtitle, &[], run)
}

/// The same with widgets before the arrow.
pub fn action_row_with(
    title: &str,
    subtitle: &str,
    extra: &[&gtk::Widget],
    run: impl Fn() + 'static,
) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .use_markup(false)
        .title(title)
        .subtitle(subtitle)
        .activatable(true)
        .build();
    row.connect_activated(move |_| run());
    for widget in extra {
        row.add_suffix(*widget);
    }
    row.add_suffix(&arrow());
    row
}

/// Mark in front of a CA that belongs to the CA above it.
pub fn branch(depth: usize) -> gtk::Label {
    gtk::Label::builder()
        .label("└")
        .margin_start(16 * (depth as i32 - 1) + 4)
        .css_classes(["fact-title"])
        .build()
}

/// Arrow at the end of a row that opens something.
pub fn arrow() -> gtk::Image {
    gtk::Image::from_icon_name("cadesk-go-next-symbolic")
}

/// Dialog that shows details and actions of one object.
pub fn details(title: &str, height: i32) -> (adw::Dialog, adw::PreferencesPage) {
    let page = adw::PreferencesPage::new();
    let view = adw::ToolbarView::new();
    view.add_top_bar(&adw::HeaderBar::new());
    view.set_content(Some(&page));
    let dialog = adw::Dialog::builder()
        .title(title)
        .content_width(520)
        .content_height(height)
        .child(&view)
        .build();
    (dialog, page)
}

/// Wraps an action of the window, so a widget does not keep the window alive.
/// With `dialog` it closes that dialog first.
pub fn with_window(
    win: &Rc<Window>,
    dialog: Option<&adw::Dialog>,
    run: impl Fn(&Rc<Window>) + 'static,
) -> impl Fn() + 'static {
    let win = Rc::downgrade(win);
    let dialog = dialog.map(|d| d.downgrade());
    move || {
        if let Some(dialog) = dialog.as_ref().and_then(|d| d.upgrade()) {
            dialog.close();
        }
        if let Some(win) = win.upgrade() {
            run(&win);
        }
    }
}

/// Names on separate lines or in one line.
pub fn names(sans: &[String], separator: &str) -> String {
    if sans.is_empty() {
        "None".into()
    } else {
        sans.join(separator)
    }
}

/// Two dates with a dash.
pub fn period(from: i64, to: i64) -> String {
    format!("{} – {}", format_date(from), format_date(to))
}

/// Status with the days left or the revocation reason.
pub fn status_badge(e: &Entry) -> gtk::Label {
    let class = match e.status {
        Status::Valid => "success",
        Status::Expiring | Status::Replaced => "warning",
        Status::Expired | Status::Revoked => "error",
    };
    // Rounded down: an hour ago is -1.
    let days = days_left(e.not_after);
    let details = match e.status {
        Status::Revoked => {
            let date = e.revoked_at.map(format_date).unwrap_or_default();
            let reason = e.reason.as_ref().map(|r| format!(" · {r}"));
            format!("{date}{}", reason.unwrap_or_default())
        }
        Status::Expired => format!("{} ago", count_days(-days - 1)),
        _ => format!("{} left", count_days(days)),
    };
    label(
        &format!("{} · {details}", e.status.label()),
        &["heading", class],
    )
}

/// Lets a preferences page use the whole width of the window.
pub fn stretch(widget: &gtk::Widget) {
    if let Some(clamp) = widget.downcast_ref::<adw::Clamp>() {
        clamp.set_maximum_size(10_000);
        clamp.set_tightening_threshold(10_000);
        return;
    }
    let mut child = widget.first_child();
    while let Some(c) = child {
        stretch(&c);
        child = c.next_sibling();
    }
}
