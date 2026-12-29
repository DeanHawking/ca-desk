//! Forms and details. To add an action, write an operation in `ca_desk::ops`
//! and a function here that fills it from a [`Form`](super::form::Form).

pub mod authority;
pub mod certificate;
pub mod export;
pub mod request;
pub mod revocation;
pub mod settings;

use super::form::{Choice, days, entry, int, key_algo, password, secret};
use super::window::Window;
use adw::prelude::*;
use ca_desk::clock::days_left;
use ca_desk::easyrsa::Secret;
use ca_desk::files;
use ca_desk::model::{Ca, KeyState};
use ca_desk::ops::{CertType, KeyAlgo};
use ca_desk::validate;
use gtk::gio;
use std::rc::Rc;
use zeroize::Zeroizing;

/// Usual validity of a certificate, the limit of browsers.
const CERT_DAYS: u32 = 397;

/// Password row for the CA key, hidden if the key has no password.
fn ca_password(ca: &Ca) -> adw::PasswordEntryRow {
    let row = password("");
    // Markup is turned off first: the name may contain "&".
    row.set_use_markup(false);
    row.set_title(&format!("Key password of \"{}\"", ca.title));
    row.set_visible(ca.key == KeyState::Encrypted);
    row
}

/// Days left before the CA expires.
fn max_days(ca: &Ca) -> u32 {
    ca.cert
        .as_ref()
        .map_or(1, |c| days_left(c.not_after).clamp(1, 36_500) as u32)
}

/// Validity of a new certificate, from the vars file if it is set there.
fn cert_days(ca: &Ca) -> adw::SpinRow {
    let default = ca.settings.days("EASYRSA_CERT_EXPIRE");
    days(default.unwrap_or(CERT_DAYS), max_days(ca))
}

/// Key type for a new certificate, from the vars file if it is set there.
fn cert_algo(ca: &Ca) -> Choice<KeyAlgo> {
    key_algo(KeyAlgo::from_vars(&ca.settings).unwrap_or(KeyAlgo::P256))
}

/// Reloads the window and shows the message.
fn finished(win: &Rc<Window>, message: &'static str) -> impl Fn(()) + 'static {
    let win = win.clone();
    move |()| {
        win.reload();
        win.toast(message);
    }
}

/// Row that appears while the names contain "_".
fn unusual_names_hint(sans: &adw::EntryRow) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .use_markup(false)
        .css_classes(["warning"])
        .build();
    let update = |sans: &adw::EntryRow, row: &adw::ActionRow| {
        let text = sans.text();
        let names = validate::unusual_names(&text);
        row.set_visible(!names.is_empty());
        row.set_title(&format!(
            "Browsers may refuse names with \"_\": {}",
            names.join(", ")
        ));
    };
    update(sans, &row);
    let target = row.downgrade();
    sans.connect_changed(move |sans| {
        if let Some(row) = target.upgrade() {
            update(sans, &row);
        }
    });
    row
}

/// Rows shared by "New certificate" and "Sign request".
struct CertRows {
    kind: Choice<CertType>,
    sans: adw::EntryRow,
    /// Warning about names that browsers may refuse.
    hint: adw::ActionRow,
    period: adw::SpinRow,
    password: adw::PasswordEntryRow,
}

impl CertRows {
    /// Takes the suggested values from the CA.
    fn new(ca: &Ca, sans: &str) -> Self {
        let sans = entry("DNS names and IP addresses, separated by spaces", sans);
        CertRows {
            kind: Choice::new("Type", &CertType::ALL, |k| k.label().into()),
            hint: unusual_names_hint(&sans),
            sans,
            period: cert_days(ca),
            password: ca_password(ca),
        }
    }

    /// Entered names as text.
    fn sans(&self) -> String {
        self.sans.text().into()
    }

    /// Entered validity.
    fn days(&self) -> u32 {
        int(&self.period)
    }

    /// CA key password. None if it has none.
    fn password(&self) -> Option<Secret> {
        secret(&self.password)
    }
}

/// Saves data to a file chosen by the user.
pub fn save_file(win: &Rc<Window>, name: &str, data: impl Into<Zeroizing<Vec<u8>>>, mode: u32) {
    let data = data.into();
    let dialog = gtk::FileDialog::builder()
        .title("Save file")
        .initial_name(name)
        .build();
    let w = win.clone();
    dialog.save(Some(&win.window), gio::Cancellable::NONE, move |file| {
        if let Some(path) = file.ok().and_then(|f| f.path()) {
            match files::write(&path, &data, mode) {
                Ok(()) => w.toast("File saved"),
                Err(e) => w.toast(&format!("{e:#}")),
            }
        }
    });
}
