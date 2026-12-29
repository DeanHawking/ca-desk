//! The Requests tab: requests that wait for a signature and those already signed.

use super::{Page, ROWS};
use crate::ui::dialogs;
use crate::ui::widgets::{action_row_with, status_badge, stretch, with_window};
use crate::ui::window::Window;
use adw::prelude::*;
use ca_desk::clock::format_date;
use ca_desk::model::{Ca, DamagedRequest, Entry, Origin, Pending};
use std::rc::Rc;
use std::sync::Arc;

/// The Requests page.
#[derive(Default)]
pub struct Requests {
    root: adw::Bin,
}

impl Page for Requests {
    fn id(&self) -> &'static str {
        "requests"
    }

    fn title(&self) -> &'static str {
        "Requests"
    }

    fn icon(&self) -> &'static str {
        "cadesk-mail-unread-symbolic"
    }

    fn widget(&self) -> gtk::Widget {
        self.root.clone().upcast()
    }

    fn count(&self, ca: &Ca) -> usize {
        ca.pending.len() + ca.damaged.len()
    }

    fn show(&self, win: &Rc<Window>, ca: &Arc<Ca>) {
        let page = adw::PreferencesPage::new();
        page.add(&waiting(win, ca));
        page.add(&signed(win, ca));
        stretch(page.upcast_ref());
        self.root.set_child(Some(&page));
    }
}

/// Group of requests without a certificate.
fn waiting(win: &Rc<Window>, ca: &Arc<Ca>) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder()
        .title("Waiting for signature")
        .description("Create a request (CSR) here or import one from another person or server")
        .build();
    let buttons = gtk::Box::builder()
        .spacing(8)
        .valign(gtk::Align::Center)
        .build();
    for (label, action) in [
        ("Import", "win.import-request"),
        ("New request", "win.new-request"),
    ] {
        buttons.append(
            &gtk::Button::builder()
                .label(label)
                .action_name(action)
                .build(),
        );
    }
    group.set_header_suffix(Some(&buttons));
    if ca.pending.is_empty() && ca.damaged.is_empty() {
        group.add(&adw::ActionRow::builder().title("No requests").build());
    }
    let can_issue = win.can_issue(ca);
    for item in &ca.pending {
        group.add(&waiting_row(win, ca, item, can_issue));
    }
    for item in &ca.damaged {
        group.add(&damaged_row(win, ca, item));
    }
    group
}

/// Request with the Sign and Delete buttons.
fn waiting_row(win: &Rc<Window>, ca: &Arc<Ca>, item: &Pending, can_issue: bool) -> adw::ActionRow {
    let delete = {
        let (ca, item) = (ca.clone(), item.clone());
        delete_button(with_window(win, None, move |w| {
            dialogs::request::delete(w, &ca, &item);
        }))
    };
    let sign = gtk::Button::builder()
        .label("Sign")
        .valign(gtk::Align::Center)
        .css_classes(["suggested-action", "sign-button"])
        .sensitive(can_issue && !item.revoked_key)
        .build();
    let run = {
        let (ca, item) = (ca.clone(), item.clone());
        with_window(win, None, move |w| dialogs::request::sign(w, &ca, &item))
    };
    sign.connect_clicked(move |_| run());
    let (ca, shown) = (ca.clone(), item.clone());
    action_row_with(
        &item.name,
        &about(item),
        &[delete.upcast_ref(), sign.upcast_ref()],
        with_window(win, None, move |w| {
            dialogs::request::show(w, &ca, &shown);
        }),
    )
}

/// File that cannot be read. It can only be deleted.
fn damaged_row(win: &Rc<Window>, ca: &Arc<Ca>, item: &DamagedRequest) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .use_markup(false)
        .title(&item.name)
        .subtitle(format!("Damaged file. {}", item.problem))
        .build();
    row.add_prefix(&gtk::Image::from_icon_name(
        "cadesk-dialog-warning-symbolic",
    ));
    let (ca, item) = (ca.clone(), item.clone());
    row.add_suffix(&delete_button(with_window(win, None, move |w| {
        dialogs::request::delete_damaged(w, &ca, &item);
    })));
    row
}

/// Button that deletes a request.
fn delete_button(run: impl Fn() + 'static) -> gtk::Button {
    let button = gtk::Button::builder()
        .icon_name("cadesk-user-trash-symbolic")
        .tooltip_text("Delete the request")
        .valign(gtk::Align::Center)
        .css_classes(["flat"])
        .build();
    button.connect_clicked(move |_| run());
    button
}

/// Names, key type and place of the private key.
fn about(item: &Pending) -> String {
    if item.revoked_key {
        return "The certificate for this key was revoked. Delete this request".into();
    }
    let request = &item.request;
    let names = if request.sans.is_empty() {
        request.cn.clone()
    } else {
        request.sans.join(", ")
    };
    let key = if item.key.exists() {
        "private key in this CA"
    } else {
        "no private key here"
    };
    format!("{names} · {} · {key}", request.key)
}

/// Group of requests that became certificates.
fn signed(win: &Rc<Window>, ca: &Arc<Ca>) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder()
        .title("Signed")
        .description("Requests that already have a certificate. Click one to export it")
        .build();
    let entries: Vec<&Entry> = ca
        .entries
        .iter()
        .filter(|e| e.origin == Some(Origin::Request))
        .collect();
    if entries.is_empty() {
        group.add(
            &adw::ActionRow::builder()
                .title("Nothing signed yet")
                .build(),
        );
    }
    for entry in entries.iter().take(ROWS) {
        group.add(&signed_row(win, ca, entry));
    }
    if entries.len() > ROWS {
        group.add(
            &adw::ActionRow::builder()
                .title(format!("{} older requests", entries.len() - ROWS))
                .subtitle("Find them on the Certificates page")
                .build(),
        );
    }
    group
}

/// Signed request. A click opens its certificate.
fn signed_row(win: &Rc<Window>, ca: &Arc<Ca>, entry: &Entry) -> adw::ActionRow {
    let about = entry.cert.as_ref().map(|c| {
        let names = if c.sans.is_empty() {
            c.cn.clone()
        } else {
            c.sans.join(", ")
        };
        format!(
            "{names} · {} · signed {}",
            c.kind(),
            format_date(c.not_before)
        )
    });
    let open = {
        let (ca, entry) = (ca.clone(), entry.clone());
        move |w: &Rc<Window>| dialogs::certificate::show(w, &ca, &entry)
    };
    let row = action_row_with(
        &entry.name,
        &about.unwrap_or_default(),
        &[status_badge(entry).upcast_ref()],
        with_window(win, None, open),
    );
    row.add_prefix(&gtk::Image::from_icon_name("cadesk-object-select-symbolic"));
    row
}
