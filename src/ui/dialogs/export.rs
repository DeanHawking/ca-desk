//! Form that saves a certificate for servers and devices.

use crate::ui::form::{Choice, Form, NewPassword, password, secret};
use crate::ui::window::Window;
use adw::prelude::*;
use anyhow::Context;
use ca_desk::model::{Ca, Entry, KeyState};
use ca_desk::ops::{Export, ExportFormat};
use gtk::glib;
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

/// Row with a button that selects a folder.
fn folder_row(win: &Rc<Window>) -> (adw::ActionRow, Rc<RefCell<Option<PathBuf>>>) {
    let row = adw::ActionRow::builder()
        .use_markup(false)
        .title("Folder")
        .subtitle("Not selected")
        .build();
    let button = gtk::Button::builder()
        .label("Choose")
        .valign(gtk::Align::Center)
        .build();
    row.add_suffix(&button);
    row.set_activatable_widget(Some(&button));
    let value = Rc::new(RefCell::new(None));
    let (win, target, shown) = (win.clone(), value.clone(), row.downgrade());
    button.connect_clicked(move |_| {
        let (target, shown) = (target.clone(), shown.clone());
        win.pick_folder("Choose a folder", move |path| {
            if let Some(row) = shown.upgrade() {
                row.set_subtitle(&path.display().to_string());
            }
            target.replace(Some(path));
        });
    });
    (row, value)
}

/// Asks for the format and the folder.
pub fn create(win: &Rc<Window>, ca: &Arc<Ca>, item: &Entry) {
    let has_key = item.key.exists();
    let form = Form::new("Export certificate", "Export").height(560);
    let group = form.group(
        &glib::markup_escape_text(&item.name),
        if has_key {
            "The private key is exported too. Do not send it by email or chat."
        } else {
            "The private key is not in this CA, only the certificate is exported."
        },
    );
    let formats: Vec<ExportFormat> = ExportFormat::ALL
        .into_iter()
        .filter(|f| has_key || !f.needs_key())
        .collect();
    let format = Choice::new("Format", &formats, |f| f.label().into());
    let (row, folder) = folder_row(win);
    let replace = adw::SwitchRow::builder()
        .title("Replace existing files")
        .subtitle("Turn on to export again after renewal")
        .build();
    group.add(&format.row);
    group.add(&row);
    group.add(&replace);

    let p12 = form.group("", "");
    let key_pass = password("Current key password");
    key_pass.set_visible(item.key == KeyState::Encrypted);
    p12.add(&key_pass);
    let file_pass = NewPassword::new(&p12, "New password for the .p12 file");
    format.follow(move |row, format| {
        row.set_subtitle(format.hint());
        p12.set_visible(*format == ExportFormat::Pkcs12);
    });

    let (w, ca, entry) = (win.clone(), ca.clone(), item.clone());
    let done = win.clone();
    form.on_submit(
        move || {
            let format = format.get();
            let (key_password, p12_password) = if format == ExportFormat::Pkcs12 {
                (secret(&key_pass), Some(file_pass.read()?))
            } else {
                (None, None)
            };
            Ok(Export {
                ca: ca.clone(),
                known: w.cas(),
                entry: entry.clone(),
                format,
                dir: folder.borrow().clone().context("Choose a folder")?,
                replace: replace.is_active(),
                key_password,
                p12_password,
            })
        },
        move |files| done.toast(&format!("Exported files: {}", files.len())),
    );
    form.dialog.present(Some(&win.window));
}
