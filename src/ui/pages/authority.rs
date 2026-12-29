//! The CA tab: chain of trust, actions with the CA and its details.

use super::Page;
use crate::ui::dialogs::{authority, revocation, save_file, settings};
use crate::ui::widgets::{
    action_row, action_row_with, branch, label, period, property, status_badge, stretch,
    with_window,
};
use crate::ui::window::Window;
use adw::prelude::*;
use ca_desk::clock::format_date;
use ca_desk::easyrsa::EasyRsa;
use ca_desk::family;
use ca_desk::files;
use ca_desk::journal;
use ca_desk::model::{Ca, CaState, Entry, Gap, KeyState};
use ca_desk::x509::Cert;
use gtk::gio;
use std::rc::Rc;
use std::sync::Arc;

/// The CA page.
#[derive(Default)]
pub struct Authority {
    root: adw::Bin,
}

impl Page for Authority {
    fn id(&self) -> &'static str {
        super::AUTHORITY
    }

    fn title(&self) -> &'static str {
        "CA"
    }

    fn icon(&self) -> &'static str {
        "cadesk-channel-secure-symbolic"
    }

    fn widget(&self) -> gtk::Widget {
        self.root.clone().upcast()
    }

    fn show(&self, win: &Rc<Window>, ca: &Arc<Ca>) {
        let page = adw::PreferencesPage::new();
        if ca.cert.is_some() {
            page.add(&links(win, ca));
        }
        page.add(&actions(win, ca));
        page.add(&info(ca));
        let list = adw::PreferencesGroup::new();
        list.add(&action_row(
            "Remove from the list",
            "The files stay on disk",
            with_window(win, None, |w| w.forget()),
        ));
        page.add(&list);
        stretch(page.upcast_ref());
        self.root.set_child(Some(&page));
    }
}

/// CAs from the root down to this one and the CAs that it has signed.
fn links(win: &Rc<Window>, ca: &Arc<Ca>) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder()
        .title("Chain of trust")
        .description("The CAs above this one and those it has signed")
        .build();
    let known = win.cas();
    // From this CA up. The rows go in the opposite order.
    let (chain, gap) = ca.chain(known.iter().map(|c| &**c));
    let mut level = 0;
    if let (Some(gap), Some(last)) = (&gap, chain.last()) {
        group.add(&gap_row(gap, last));
        level += 1;
    }
    for (above, cert) in chain.iter().enumerate().rev() {
        let row = chain_row(win, &known, cert, above == 0);
        if level > 0 {
            row.add_prefix(&branch(level));
        }
        group.add(&row);
        level += 1;
    }
    for entry in family::children(ca) {
        if let Some(row) = child_row(win, &known, entry) {
            row.add_prefix(&branch(level));
            group.add(&row);
        }
    }
    group
}

/// Row in place of the CA that must be above `last` but is not known.
fn gap_row(gap: &Gap, last: &Cert) -> adw::ActionRow {
    let about = match gap {
        Gap::Unknown => "Its certificate is not known. Add this CA to the list".into(),
        _ => gap.text(),
    };
    plain_row(&last.issuer_cn, &about)
}

/// Row of a CA in the chain. The open CA has a mark instead of a link.
fn chain_row(win: &Rc<Window>, known: &[Arc<Ca>], cert: &Cert, is_open: bool) -> adw::ActionRow {
    let kind = if cert.is_self_signed() {
        "Root CA"
    } else {
        "Intermediate CA"
    };
    let about = format!("{kind} · until {}", format_date(cert.not_after));
    if !is_open {
        return ca_row(win, known, cert, &about, &[]);
    }
    let mark = label("This CA", &["mark"]);
    mark.set_valign(gtk::Align::Center);
    let row = plain_row(&cert.cn, &about);
    row.add_suffix(&mark);
    row
}

/// Row of a CA that the open one has signed.
fn child_row(win: &Rc<Window>, known: &[Arc<Ca>], entry: &Entry) -> Option<adw::ActionRow> {
    let cert = entry.cert.as_ref()?;
    // A renewed CA has several certificates, but uses only one.
    let current = family::find(cert, known).and_then(|i| known[i].cert.as_ref());
    let is_old = current.is_some_and(|c| c.fingerprint != cert.fingerprint);
    let about = if is_old {
        format!("Older certificate, signed as \"{}\"", entry.name)
    } else {
        format!("Signed as \"{}\"", entry.name)
    };
    let badge = status_badge(entry);
    Some(ca_row(win, known, cert, &about, &[badge.upcast_ref()]))
}

/// Row that does nothing when clicked.
fn plain_row(title: &str, about: &str) -> adw::ActionRow {
    adw::ActionRow::builder()
        .use_markup(false)
        .title(title)
        .subtitle(about)
        .build()
}

/// Row of another CA. A click opens it if it is in the list.
fn ca_row(
    win: &Rc<Window>,
    known: &[Arc<Ca>],
    cert: &Cert,
    about: &str,
    extra: &[&gtk::Widget],
) -> adw::ActionRow {
    if family::find(cert, known).is_some() {
        let target = cert.clone();
        let open = with_window(win, None, move |w| w.open_ca(&target));
        return action_row_with(&cert.cn, about, extra, open);
    }
    let row = plain_row(&cert.cn, &format!("{about} · not in the list"));
    for widget in extra {
        row.add_suffix(*widget);
    }
    row
}

/// Rows with actions.
struct Actions<'a> {
    group: adw::PreferencesGroup,
    win: &'a Rc<Window>,
    ca: &'a Arc<Ca>,
}

impl Actions<'_> {
    /// Adds a row that runs an action.
    fn add(&self, title: &str, about: &str, action: fn(&Rc<Window>, &Arc<Ca>)) {
        let ca = self.ca.clone();
        let run = with_window(self.win, None, move |w| action(w, &ca));
        self.group.add(&action_row(title, about, run));
    }

    /// For a CA that waits for its certificate.
    fn add_waiting(&self) {
        self.add(
            "Sign with parent CA",
            "If the parent CA is in the list on the left",
            authority::sign_with_parent,
        );
        self.add(
            "Save the request",
            "Send this file to the owner of the parent CA",
            save_request,
        );
        self.add(
            "Install the signed certificate",
            "The file received from the owner of the parent CA",
            authority::install_cert,
        );
    }

    /// For an intermediate CA: with the parent in the list or without it.
    fn add_renewal(&self) {
        let known = self.win.cas();
        let parent = family::parent(self.ca, &known).map(|i| &known[i]);
        if parent.is_some_and(|p| p.can_sign()) {
            self.add(
                "Renew this CA",
                "A new certificate from the parent CA for the same key",
                authority::renew,
            );
        } else {
            self.add(
                "Save the request",
                "To renew this CA, send this file to the owner of the parent CA",
                save_request,
            );
            self.add(
                "Install a renewed certificate",
                "The file received from the owner of the parent CA",
                authority::install_cert,
            );
        }
    }

    /// For a CA with a certificate.
    fn add_signed(&self) {
        self.add(
            "Save the CA certificate",
            "Without the private key",
            save_cert,
        );
        if !self.ca.is_root() {
            self.add(
                "Save the full chain",
                "This CA and all its parents",
                save_chain,
            );
            self.add_renewal();
        }
        if self.ca.can_sign() {
            let crl = match self.ca.crl_next {
                Some(end) => format!("Valid until {}", format_date(end)),
                None => "Not created yet".into(),
            };
            self.add(
                "Update the revocation list (CRL)",
                &crl,
                revocation::update_crl,
            );
        }
    }
}

/// Actions that make sense in the current state of the CA.
fn actions(win: &Rc<Window>, ca: &Arc<Ca>) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder().title("Actions").build();
    let actions = Actions { group, win, ca };
    if ca.state == CaState::AwaitingSignature {
        actions.add_waiting();
    } else {
        actions.add_signed();
    }
    let vars = match &ca.vars {
        Some(path) => path.display().to_string(),
        None => "Not created yet: the defaults of Easy-RSA are used".into(),
    };
    actions.add("Edit the settings (vars)", &vars, settings::edit);
    actions.add(
        "Open the folder",
        &ca.root.display().to_string(),
        open_folder,
    );
    actions.group
}

/// Saves the CA request for the owner of the parent CA.
fn save_request(win: &Rc<Window>, ca: &Arc<Ca>) {
    if let Some(request) = &ca.request {
        save_file(win, "ca.req", request.pem().into_bytes(), files::PUBLIC);
    }
}

/// Saves the CA certificate for clients.
fn save_cert(win: &Rc<Window>, ca: &Arc<Ca>) {
    if let Some(cert) = &ca.cert {
        save_file(win, "ca.crt", cert.pem().into_bytes(), files::PUBLIC);
    }
}

/// Saves this CA and its parents in one file.
fn save_chain(win: &Rc<Window>, ca: &Arc<Ca>) {
    let known = win.cas();
    let (chain, gap) = ca.chain(known.iter().map(|c| &**c));
    if let Some(gap) = gap {
        win.toast(&gap.text());
    }
    let text: String = chain.iter().map(|c| c.pem()).collect();
    save_file(win, "ca-chain.crt", text.into_bytes(), files::PUBLIC);
}

/// Opens the CA folder in the file manager.
fn open_folder(win: &Rc<Window>, ca: &Arc<Ca>) {
    let file = gio::File::for_path(&ca.root);
    let win = win.clone();
    let what = format!("Ask the system to open {}", ca.root.display());
    journal::note("open folder", &what, None);
    gtk::FileLauncher::new(Some(&file)).launch(
        Some(&win.window.clone()),
        gio::Cancellable::NONE,
        move |result| {
            if let Err(e) = result
                && !e.matches(gtk::DialogError::Dismissed)
            {
                win.toast("Cannot open the folder");
            }
        },
    );
}

/// Facts about the CA.
fn info(ca: &Ca) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder().title("Details").build();
    if let Some(c) = &ca.cert {
        group.add(&property("Subject", &c.subject));
        group.add(&property("Issuer", &c.issuer));
        group.add(&property("Valid", &period(c.not_before, c.not_after)));
        group.add(&property("Key", &c.key));
        group.add(&property(
            "CA levels allowed below",
            &c.path_len.map_or("No limit".into(), |n| n.to_string()),
        ));
        group.add(&property("SHA-256 fingerprint", &c.fingerprint));
    } else if let Some(r) = &ca.request {
        group.add(&property("Subject", &r.subject));
        group.add(&property("Key", &r.key));
    }
    let protection = match ca.key {
        KeyState::Missing => "The private key is not here",
        KeyState::Unreadable => "Unknown: you have no access to the key",
        KeyState::Open => "None",
        KeyState::Encrypted => "Set",
    };
    group.add(&property("Key password", protection));
    if let Ok(easyrsa) = EasyRsa::find() {
        group.add(&property("Easy-RSA", &easyrsa.path().display().to_string()));
    }
    group
}
