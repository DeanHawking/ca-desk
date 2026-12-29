//! Details of a request (CSR), and the forms that create, import and sign it.

use super::{CertRows, cert_algo, finished, save_file, unusual_names_hint};
use crate::ui::form::{Form, OptionalPassword, entry, text};
use crate::ui::widgets::{action_row, details, names, property, with_window};
use crate::ui::window::Window;
use adw::prelude::*;
use ca_desk::files;
use ca_desk::model::{Ca, DamagedRequest, Pending};
use ca_desk::ops::{DeleteDamaged, DeleteRequest, ImportRequest, NewRequest, SignRequest};
use ca_desk::validate;
use std::rc::Rc;
use std::sync::Arc;

/// Creates a key and a certificate request.
pub fn create(win: &Rc<Window>, ca: &Arc<Ca>) {
    let form = Form::new("New request", "Create");
    let main = form.group(
        "",
        "Creates a private key and a request (CSR). Sign it here or send it to another CA.",
    );
    let name = entry("Name, for example: web.example.com", "");
    let sans = entry("DNS names and IP addresses, separated by spaces", "");
    let algo = cert_algo(ca);
    main.add(&name);
    main.add(&sans);
    main.add(&unusual_names_hint(&sans));
    main.add(&algo.row);
    let protect = OptionalPassword::for_key(&form.group("", ""));
    let (ca, focus) = (ca.clone(), name.clone());
    form.on_submit(
        move || {
            Ok(NewRequest {
                ca: ca.clone(),
                name: text(&name),
                sans: text(&sans),
                algo: algo.get(),
                key_password: protect.read()?,
            })
        },
        finished(win, "Request created"),
    );
    form.dialog.present(Some(&win.window));
    focus.grab_focus();
}

/// Asks for a file and a name, then adds the request to the CA.
pub fn import(win: &Rc<Window>, ca: &Arc<Ca>) {
    let (w, ca) = (win.clone(), ca.clone());
    win.pick_file("Choose a certificate request (CSR)", move |file| {
        let form = Form::new("Import request", "Import").height(260);
        let name = file
            .file_stem()
            .map(|s| validate::suggest_name(&s.to_string_lossy()))
            .unwrap_or_default();
        let row = entry("Name", &name);
        form.group("", "").add(&row);
        let focus = row.clone();
        form.on_submit(
            move || {
                Ok(ImportRequest {
                    ca: ca.clone(),
                    file: file.clone(),
                    name: text(&row),
                })
            },
            finished(&w, "Request imported. Now it can be signed"),
        );
        form.dialog.present(Some(&w.window));
        focus.grab_focus();
    });
}

/// Shows what is in the request and signs it.
pub fn sign(win: &Rc<Window>, ca: &Arc<Ca>, item: &Pending) {
    let form = Form::new("Sign request", "Sign");
    let info = form.group(
        "",
        "Only the names entered below get into the certificate. Remove the ones you do not trust.",
    );
    info.add(&property("Name", &item.name));
    info.add(&property("Subject", &item.request.subject));
    info.add(&property("Key", &item.request.key));
    let rows = CertRows::new(ca, &validate::supported_sans(&item.request.sans));
    let main = form.group("", "");
    main.add(&rows.kind.row);
    main.add(&rows.sans);
    main.add(&rows.hint);
    main.add(&rows.period);
    form.group("", "").add(&rows.password);
    let (w, ca, item) = (win.clone(), ca.clone(), item.clone());
    form.on_submit(
        move || {
            Ok(SignRequest {
                ca: ca.clone(),
                known: w.cas(),
                name: item.name.clone(),
                request: item.request.clone(),
                kind: rows.kind.get(),
                sans: rows.sans(),
                days: rows.days(),
                ca_password: rows.password(),
            })
        },
        finished(win, "Request signed"),
    );
    form.dialog.present(Some(&win.window));
}

/// Asks for a confirmation and deletes a request file that cannot be read.
pub fn delete_damaged(win: &Rc<Window>, ca: &Arc<Ca>, item: &DamagedRequest) {
    let mut text = format!(
        "The file {} will be deleted. This cannot be undone.",
        ca.request_file(&item.name).display()
    );
    if item.key.exists() {
        text.push_str(&format!(
            "\n\nThe private key stays and keeps the name \"{}\" in use: {}",
            item.name,
            ca.key_file(&item.name).display()
        ));
    }
    let (w, ca, name) = (win.clone(), ca.clone(), item.name.clone());
    confirm_delete(win, "Delete the damaged file?", &text, move || {
        let operation = DeleteDamaged {
            ca: ca.clone(),
            name: name.clone(),
        };
        w.run(operation, |()| "Damaged file deleted");
    });
}

/// Asks before deleting. `delete` runs if the user agrees.
fn confirm_delete(win: &Rc<Window>, title: &str, text: &str, delete: impl Fn() + 'static) {
    let alert = adw::AlertDialog::new(Some(title), Some(text));
    alert.add_responses(&[("cancel", "Cancel"), ("delete", "Delete")]);
    alert.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
    alert.connect_response(Some("delete"), move |_, _| delete());
    alert.present(Some(&win.window));
}

/// Asks for a confirmation and deletes the request.
pub fn delete(win: &Rc<Window>, ca: &Arc<Ca>, item: &Pending) {
    let name = item.name.clone();
    let text = format!(
        "The request \"{name}\" and its private key, if any, will be deleted. This cannot be undone."
    );
    let (w, ca, request) = (win.clone(), ca.clone(), item.request.clone());
    confirm_delete(win, "Delete the request?", &text, move || {
        let operation = DeleteRequest {
            ca: ca.clone(),
            name: name.clone(),
            request: request.clone(),
        };
        w.run(operation, |()| "Request deleted");
    });
}

/// Saves the request to send it to another CA.
fn save_request(win: &Rc<Window>, _: &Arc<Ca>, item: &Pending) {
    let data = item.request.pem().into_bytes();
    save_file(win, &format!("{}.csr", item.name), data, files::PUBLIC);
}

/// Saves a copy of the private key.
fn save_key(win: &Rc<Window>, ca: &Arc<Ca>, item: &Pending) {
    match std::fs::read(ca.key_file(&item.name)) {
        Ok(key) => save_file(win, &format!("{}.key", item.name), key, files::PRIVATE),
        Err(e) => win.toast(&format!("Cannot read the key: {e}")),
    }
}

/// Shows a request with everything that can be done with it.
pub fn show(win: &Rc<Window>, ca: &Arc<Ca>, item: &Pending) {
    let (dialog, page) = details(&item.name, 560);
    let actions = adw::PreferencesGroup::new();
    let add = |title: &str, subtitle: &str, action: fn(&Rc<Window>, &Arc<Ca>, &Pending)| {
        let (ca, item) = (ca.clone(), item.clone());
        let run = with_window(win, Some(&dialog), move |w| action(w, &ca, &item));
        let row = action_row(title, subtitle, run);
        actions.add(&row);
        row
    };
    if item.revoked_key {
        add(
            "Sign",
            "Not possible: the certificate for this key was revoked",
            sign,
        )
        .set_sensitive(false);
    } else {
        add("Sign", "Issue a certificate with this CA", sign).set_sensitive(win.can_issue(ca));
    }
    add(
        "Save the request",
        "Send this file to another CA",
        save_request,
    );
    if item.key.exists() {
        add(
            "Save the private key",
            "Keep it secret and do not send it",
            save_key,
        );
    }
    add(
        "Delete",
        "Together with the private key, if it is here",
        delete,
    );
    page.add(&actions);

    let info = adw::PreferencesGroup::new();
    info.add(&property("Subject", &item.request.subject));
    info.add(&property("Names", &names(&item.request.sans, "\n")));
    info.add(&property("Key", &item.request.key));
    info.add(&property("Private key", item.key.label()));
    page.add(&info);
    dialog.present(Some(&win.window));
}
