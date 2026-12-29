//! Panel at the bottom of the main window. It shows the journal:
//! commands, their output live and file changes.

use super::colored;
use adw::prelude::*;
use ca_desk::highlight;
use ca_desk::journal;
use gtk::glib;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

/// How often the panel looks for changes.
const REFRESH: Duration = Duration::from_millis(150);
/// Smallest height of the panel. The user can make it higher.
const HEIGHT: i32 = 200;

/// Record on the screen: its number and its whole text.
type Shown = (u64, String);

/// Parts of the panel and what they show.
struct View {
    text: gtk::TextView,
    shown: RefCell<Vec<Shown>>,
    revision: Cell<Option<u64>>,
    /// Works only while the panel is visible.
    timer: RefCell<Option<glib::SourceId>>,
}

/// Creates the panel. It is hidden until the user turns it on.
pub fn panel() -> gtk::Widget {
    let text = gtk::TextView::builder()
        .editable(false)
        .cursor_visible(false)
        .monospace(true)
        .wrap_mode(gtk::WrapMode::WordChar)
        .bottom_margin(12)
        .left_margin(12)
        .right_margin(12)
        .build();
    // Colors follow the light and dark theme.
    let buffer = text.buffer();
    colored::set_tags(&buffer);
    adw::StyleManager::default().connect_dark_notify(move |_| colored::set_tags(&buffer));
    let scroll = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .child(&text)
        .build();
    follow_end(&scroll.vadjustment());

    let panel = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .height_request(HEIGHT)
        .visible(false)
        .build();
    panel.append(&header(&text.buffer()));
    panel.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
    panel.append(&scroll);
    refresh_while_visible(&panel, text);
    panel.upcast()
}

/// Title and buttons of the panel.
fn header(buffer: &gtk::TextBuffer) -> gtk::Box {
    let title = gtk::Label::builder()
        .label("Commands")
        .css_classes(["heading"])
        .build();
    let hint = gtk::Label::builder()
        .label("Passwords are never shown")
        .xalign(0.0)
        .hexpand(true)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .css_classes(["fact-title"])
        .build();
    let verbose = gtk::ToggleButton::builder()
        .label("Verbose")
        .active(journal::verbose())
        .tooltip_text("Show internal steps of Easy-RSA in the next commands")
        .css_classes(["flat"])
        .build();
    verbose.connect_toggled(|b| journal::set_verbose(b.is_active()));
    let copy = icon_button("cadesk-edit-copy-symbolic", "Copy everything");
    let buffer = buffer.clone();
    copy.connect_clicked(move |button| {
        let all = buffer.text(&buffer.start_iter(), &buffer.end_iter(), true);
        button.clipboard().set_text(all.trim_start());
    });
    let clear = icon_button("cadesk-user-trash-symbolic", "Clear");
    clear.connect_clicked(|_| journal::clear());
    let close = icon_button("window-close-symbolic", "Close (F12)");
    close.set_action_name(Some("win.commands"));

    let header = gtk::Box::builder()
        .spacing(6)
        .margin_top(4)
        .margin_bottom(4)
        .margin_start(12)
        .margin_end(6)
        .build();
    header.append(&title);
    header.append(&hint);
    header.append(&verbose);
    header.append(&copy);
    header.append(&clear);
    header.append(&close);
    header
}

/// Shows new records of the journal while the panel is on the screen.
fn refresh_while_visible(panel: &gtk::Box, text: gtk::TextView) {
    let view = Rc::new(View {
        text,
        shown: RefCell::default(),
        revision: Cell::new(None),
        timer: RefCell::default(),
    });
    let v = view.clone();
    panel.connect_map(move |_| {
        v.refresh();
        let view = v.clone();
        let timer = glib::timeout_add_local(REFRESH, move || {
            view.refresh();
            glib::ControlFlow::Continue
        });
        v.timer.replace(Some(timer));
    });
    panel.connect_unmap(move |_| {
        if let Some(timer) = view.timer.take() {
            timer.remove();
        }
    });
}

/// Keeps the end of the output in view unless the user has scrolled up.
/// GTK measures long text in parts, so the height may change several times.
fn follow_end(position: &gtk::Adjustment) {
    let end = |p: &gtk::Adjustment| p.upper() - p.page_size();
    let follow = Rc::new(Cell::new(true));
    // While the height changes, GTK moves the position itself. That is not the user.
    let measuring = Rc::new(Cell::new(false));
    let (flag, busy) = (follow.clone(), measuring.clone());
    position.connect_value_changed(move |p| {
        if !busy.get() {
            flag.set(p.value() >= end(p) - 20.0);
        }
    });
    position.connect_changed(move |p| {
        if measuring.replace(true) {
            return;
        }
        let (p, follow, measuring) = (p.clone(), follow.clone(), measuring.clone());
        glib::idle_add_local_once(move || {
            measuring.set(false);
            // Everything fits, for example after Clear.
            if end(&p) <= 0.0 {
                follow.set(true);
            }
            if follow.get() {
                p.set_value(end(&p));
            }
        });
    });
}

/// Small button of the panel.
fn icon_button(icon: &str, about: &str) -> gtk::Button {
    gtk::Button::builder()
        .icon_name(icon)
        .tooltip_text(about)
        .css_classes(["flat"])
        .build()
}

impl View {
    /// Changes only the records that differ from the journal,
    /// so the selection and the scroll position stay.
    fn refresh(&self) {
        let revision = journal::revision();
        if self.revision.replace(Some(revision)) == Some(revision) {
            return;
        }
        let next: Vec<Shown> = journal::entries()
            .iter()
            .map(|e| (e.id, e.log(&clock(e.started_at))))
            .collect();
        let mut shown = self.shown.borrow_mut();
        // Records that were cleared or are over the limit.
        let mut at = 0;
        shown.retain(|(id, text)| {
            let keep = next.iter().any(|(other, _)| other == id);
            if keep {
                at += chars(text);
            } else {
                self.replace(at, chars(text), "");
            }
            keep
        });
        // The rest are in the same order as in the journal.
        let mut at = 0;
        for (index, (_, new)) in next.iter().enumerate() {
            let old = shown.get(index).map_or("", |(_, text)| text.as_str());
            if old != new {
                match new.strip_prefix(old) {
                    Some(added) => self.replace(at + chars(old), 0, added),
                    None => self.replace(at, chars(old), new),
                }
            }
            at += chars(new);
        }
        *shown = next;
    }

    /// Puts `text` in place of `count` characters.
    fn replace(&self, at: i32, count: i32, text: &str) {
        let buffer = self.text.buffer();
        let (mut start, mut end) = (buffer.iter_at_offset(at), buffer.iter_at_offset(at + count));
        // The line may have been incomplete, so it gets its colors again.
        let line = start.line();
        buffer.delete(&mut start, &mut end);
        if !text.is_empty() {
            buffer.insert(&mut start, text);
            colored::color_lines(&buffer, line, highlight::log_line);
        }
    }
}

/// Length for the text buffer.
fn chars(text: &str) -> i32 {
    text.chars().count() as i32
}

/// Local time as HH:MM:SS.
fn clock(ts: i64) -> String {
    glib::DateTime::from_unix_local(ts)
        .and_then(|t| t.format("%H:%M:%S"))
        .map(|t| t.to_string())
        .unwrap_or_default()
}
