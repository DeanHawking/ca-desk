//! Editor of the "vars" file.

use super::finished;
use crate::ui::colored;
use crate::ui::form::Form;
use crate::ui::window::Window;
use adw::prelude::*;
use ca_desk::highlight;
use ca_desk::model::Ca;
use ca_desk::ops::SaveVars;
use ca_desk::vars;
use std::rc::Rc;
use std::sync::Arc;

/// Opens the file, or a template if there is no file.
pub fn edit(win: &Rc<Window>, ca: &Arc<Ca>) {
    let original = match ca.vars.as_deref().map(std::fs::read_to_string).transpose() {
        Ok(text) => text,
        Err(e) => return win.toast(&format!("Cannot read the settings: {e}")),
    };
    let text = original.clone().unwrap_or_else(|| vars::TEMPLATE.into());

    let view = editor(&text);
    let buffer = view.buffer();
    let body = gtk::Box::new(gtk::Orientation::Vertical, 0);
    body.append(&hint(ca));
    body.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
    body.append(
        &gtk::ScrolledWindow::builder()
            .vexpand(true)
            .child(&view)
            .build(),
    );

    let form = Form::new("Settings (vars)", "Save")
        .height(680)
        .with_body(&body);
    form.dialog.set_content_width(820);
    // The colors and the question before closing follow the text.
    let set_unsaved = form.unsaved_switch();
    let first = text.clone();
    buffer.connect_changed(move |buffer| {
        colored::color_lines(buffer, 0, highlight::vars_line);
        set_unsaved(contents(buffer) != first);
    });
    let ca = ca.clone();
    form.on_submit(
        move || {
            Ok(SaveVars {
                ca: ca.clone(),
                original: original.clone(),
                text: contents(&buffer),
            })
        },
        finished(win, "Settings saved"),
    );
    form.dialog.present(Some(&win.window));
    view.grab_focus();
}

/// Explanation above the text.
fn hint(ca: &Ca) -> gtk::Label {
    gtk::Label::builder()
        .label(format!(
            "These settings work for \"{}\" only: here and in the command line. \
             A line that starts with # is turned off. Easy-RSA checks the text before it is saved.",
            ca.title
        ))
        .wrap(true)
        .xalign(0.0)
        .margin_top(12)
        .margin_bottom(12)
        .margin_start(18)
        .margin_end(18)
        .build()
}

/// Text area with colors.
fn editor(text: &str) -> gtk::TextView {
    let view = gtk::TextView::builder()
        .monospace(true)
        .wrap_mode(gtk::WrapMode::WordChar)
        .top_margin(12)
        .bottom_margin(12)
        .left_margin(18)
        .right_margin(18)
        .build();
    let buffer = view.buffer();
    colored::set_tags(&buffer);
    // Ctrl+Z must not remove the text of the file itself.
    buffer.begin_irreversible_action();
    buffer.set_text(text);
    buffer.end_irreversible_action();
    colored::color_lines(&buffer, 0, highlight::vars_line);
    buffer.place_cursor(&buffer.start_iter());
    view
}

/// Whole text of the editor.
fn contents(buffer: &gtk::TextBuffer) -> String {
    let (start, end) = buffer.bounds();
    buffer.text(&start, &end, true).into()
}
