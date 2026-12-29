//! Forms that revoke a certificate and update the revocation list.

use super::{ca_password, finished};
use crate::ui::form::{Choice, Form, days, int, secret};
use crate::ui::window::Window;
use adw::prelude::*;
use ca_desk::model::{Ca, Entry, Status};
use ca_desk::ops::{CRL_DAYS, Reason, Revoke, UpdateCrl};
use gtk::glib;
use std::rc::Rc;
use std::sync::Arc;

/// Asks for the reason and revokes the certificate.
pub fn revoke(win: &Rc<Window>, ca: &Arc<Ca>, item: &Entry) {
    let form = Form::new("Revoke certificate", "Revoke")
        .height(420)
        .destructive();
    let group = form.group(
        &glib::markup_escape_text(&item.name),
        if item.is_ca() {
            "This cannot be undone. Everything signed with this CA certificate stops working."
        } else {
            "This cannot be undone. The revocation list is updated too."
        },
    );
    let reason = Choice::new("Reason", &Reason::ALL, |r| r.label().into());
    if item.status == Status::Replaced {
        reason.select(&Reason::Superseded);
    }
    let pass = ca_password(ca);
    group.add(&reason.row);
    group.add(&pass);
    let (ca, entry) = (ca.clone(), item.clone());
    form.on_submit(
        move || {
            Ok(Revoke {
                ca: ca.clone(),
                entry: entry.clone(),
                reason: reason.get(),
                password: secret(&pass),
            })
        },
        finished(win, "Certificate revoked"),
    );
    form.dialog.present(Some(&win.window));
}

/// Creates a new revocation list.
pub fn update_crl(win: &Rc<Window>, ca: &Arc<Ca>) {
    let form = Form::new("Update revocation list", "Update").height(340);
    let group = form.group(
        "",
        "The list (CRL) tells other systems which certificates are revoked.",
    );
    let period = days(
        ca.settings.days("EASYRSA_CRL_DAYS").unwrap_or(CRL_DAYS),
        3650,
    );
    let pass = ca_password(ca);
    group.add(&period);
    group.add(&pass);
    let ca = ca.clone();
    form.on_submit(
        move || {
            Ok(UpdateCrl {
                ca: ca.clone(),
                days: int(&period),
                password: secret(&pass),
            })
        },
        finished(win, "Revocation list updated"),
    );
    form.dialog.present(Some(&win.window));
}
