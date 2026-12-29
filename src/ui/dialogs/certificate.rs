//! Details of a certificate, and the forms that create and renew it.

use super::{CertRows, ca_password, cert_algo, cert_days, export, finished, revocation};
use crate::ui::form::{Form, OptionalPassword, entry, int, secret, text};
use crate::ui::widgets::{action_row, details, period, property, with_window};
use crate::ui::window::Window;
use adw::prelude::*;
use ca_desk::clock::format_date;
use ca_desk::family;
use ca_desk::model::{Ca, Entry, Place, Status};
use ca_desk::ops::{CertType, NewCertificate, Renew};
use gtk::glib;
use std::rc::Rc;
use std::sync::Arc;

/// Creates a key and a certificate in one step.
pub fn create(win: &Rc<Window>, ca: &Arc<Ca>) {
    let form = Form::new("New certificate", "Create");
    let rows = CertRows::new(ca, "");
    let main = form.group("", "");
    let name = entry("Name, for example: wildcard.example.com", "");
    main.add(&rows.kind.row);
    main.add(&name);
    main.add(&rows.sans);
    main.add(&rows.hint);
    main.add(&rows.period);
    let key = form.group("", "");
    let algo = cert_algo(ca);
    key.add(&algo.row);
    let protect = OptionalPassword::for_key(&key);
    form.group("", "").add(&rows.password);

    // People can type a password, servers cannot.
    let switch = protect.switch.clone();
    rows.kind
        .follow(move |_, kind| switch.set_active(*kind == CertType::Client));

    let (w, ca, focus) = (win.clone(), ca.clone(), name.clone());
    form.on_submit(
        move || {
            Ok(NewCertificate {
                ca: ca.clone(),
                known: w.cas(),
                kind: rows.kind.get(),
                name: text(&name),
                sans: rows.sans(),
                algo: algo.get(),
                days: rows.days(),
                ca_password: rows.password(),
                key_password: protect.read()?,
            })
        },
        finished(win, "Certificate created"),
    );
    form.dialog.present(Some(&win.window));
    focus.grab_focus();
}

/// Renews an ordinary certificate.
fn renew(win: &Rc<Window>, ca: &Arc<Ca>, item: &Entry) {
    let form = Form::new("Renew certificate", "Renew").height(400);
    let group = form.group(
        &glib::markup_escape_text(&item.name),
        "The new certificate keeps the key and names. The old one works until you revoke it.",
    );
    let period = cert_days(ca);
    let pass = ca_password(ca);
    group.add(&period);
    group.add(&pass);
    let (w, ca, entry) = (win.clone(), ca.clone(), item.clone());
    form.on_submit(
        move || {
            Ok(Renew {
                ca: ca.clone(),
                known: w.cas(),
                entry: entry.clone(),
                days: int(&period),
                password: secret(&pass),
            })
        },
        finished(win, "Certificate renewed. Export it again"),
    );
    form.dialog.present(Some(&win.window));
}

/// Opens the renewal form of the CA that owns this certificate.
fn renew_ca(win: &Rc<Window>, _: &Arc<Ca>, item: &Entry) {
    let known = win.cas();
    let child = item.cert.as_ref().and_then(|c| family::find(c, &known));
    if let Some(child) = child {
        super::authority::renew(win, &known[child]);
    }
}

/// Shows a certificate with everything that can be done with it.
pub fn show(win: &Rc<Window>, ca: &Arc<Ca>, item: &Entry) {
    let (dialog, page) = details(&item.name, 660);
    let known = win.cas();
    // The folder of the CA, if this is a CA certificate.
    let own_cert = item.cert.as_ref().filter(|c| c.is_ca);
    let child = own_cert.and_then(|c| family::find(c, &known));
    let child = child.map(|i| &*known[i]);

    let group = adw::PreferencesGroup::new();
    group.add(&buttons(win, ca, item, child, &dialog));
    page.add(&group);
    if let Some(target) = child.and_then(|c| c.cert.clone()) {
        let open = with_window(win, Some(&dialog), move |w| w.open_ca(&target));
        let link = action_row("Open this CA", "It is in the list on the left", open);
        let group = adw::PreferencesGroup::new();
        group.add(&link);
        page.add(&group);
    }
    page.add(&info(item, &known));
    dialog.present(Some(&win.window));
}

/// Export, Renew and Revoke. Those that make no sense here are disabled.
fn buttons(
    win: &Rc<Window>,
    ca: &Arc<Ca>,
    item: &Entry,
    child: Option<&Ca>,
    dialog: &adw::Dialog,
) -> gtk::Box {
    let buttons = gtk::Box::builder().spacing(8).homogeneous(true).build();
    let add = |label: &str, class: &str, enabled, action: fn(&Rc<Window>, &Arc<Ca>, &Entry)| {
        let button = gtk::Button::builder()
            .label(label)
            .css_classes(["pill", class])
            .sensitive(enabled)
            .build();
        let (ca, item) = (ca.clone(), item.clone());
        let run = with_window(win, Some(dialog), move |w| action(w, &ca, &item));
        button.connect_clicked(move |_| run());
        buttons.append(&button);
    };

    let signs = ca.can_sign();
    let export = item.can_export();
    add("Export", "suggested-action", export, export::create);
    match child {
        // A CA is renewed together with its own folder.
        Some(child) => {
            let is_current = child.cert == item.cert;
            add("Renew", "", is_current && export && signs, renew_ca);
        }
        None => add("Renew", "", item.can_renew() && win.can_issue(ca), renew),
    }
    let revoke = item.can_revoke() && signs;
    add("Revoke", "destructive-action", revoke, revocation::revoke);
    buttons
}

/// Facts about the certificate.
fn info(item: &Entry, known: &[Arc<Ca>]) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::new();
    group.add(&property("Status", &status(item)));
    if let Some(c) = &item.cert {
        group.add(&property("Type", &c.kind()));
        group.add(&property("Used for", &c.purpose()));
        let origin = item
            .origin
            .map_or("Unknown: made outside this app", |o| o.label());
        group.add(&property("How it was made", origin));
        if !c.sans.is_empty() {
            group.add(&property("Names", &c.sans.join("\n")));
        }
        group.add(&property("Valid", &period(c.not_before, c.not_after)));
        group.add(&property("Key", &c.key));
        group.add(&property("Private key", &family::key_place(item, known)));
        group.add(&property("Subject", &c.subject));
        group.add(&property("Issuer", &c.issuer));
        group.add(&property("SHA-256 fingerprint", &c.fingerprint));
    } else {
        group.add(&property("Valid until", &format_date(item.not_after)));
    }
    group.add(&property("Serial number", &item.serial));
    group
}

/// Status in full words.
fn status(item: &Entry) -> String {
    match (item.status, item.revoked_at) {
        (Status::Revoked, Some(at)) => {
            let reason = item.reason.as_ref().map(|r| format!(" ({r})"));
            format!(
                "Revoked on {}{}",
                format_date(at),
                reason.unwrap_or_default()
            )
        }
        (Status::Replaced, _) if item.place == Place::Expired => {
            "Moved to the \"expired\" folder, but it works until revoked".into()
        }
        (Status::Replaced, _) => "Replaced by a newer certificate, but not revoked".into(),
        (status, _) if status.is_live() && item.place == Place::Archive => format!(
            "{}, but its file is missing in the \"issued\" folder",
            status.label()
        ),
        (status, _) => status.label().into(),
    }
}
