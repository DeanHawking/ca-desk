//! Forms that create, sign and renew a CA, and install its certificate.

use super::{ca_password, finished, max_days};
use crate::ui::form::{Choice, Form, OptionalPassword, days, entry, int, key_algo, secret, text};
use crate::ui::widgets::property;
use crate::ui::window::Window;
use adw::prelude::*;
use anyhow::{Result, bail};
use ca_desk::clock::format_date;
use ca_desk::family;
use ca_desk::model::{Ca, KeyState};
use ca_desk::ops::{InstallCaCert, KeyAlgo, NewCa, RenewCa, SignCa};
use ca_desk::validate;
use gtk::glib;
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

/// Suggested validity: 10 years for a root CA, 5 for an intermediate one.
const ROOT_DAYS: u32 = 3650;
const INTERMEDIATE_DAYS: u32 = 1825;

/// Reads an absolute path. "~" means the home folder.
fn folder(value: &str) -> Result<PathBuf> {
    let path = match value.strip_prefix('~') {
        Some("") => glib::home_dir(),
        Some(rest) if rest.starts_with('/') => glib::home_dir().join(rest.trim_start_matches('/')),
        _ => PathBuf::from(value),
    };
    if !path.is_absolute() {
        bail!("Enter the full path to the folder");
    }
    Ok(path)
}

/// Path inside the home folder.
fn home(name: &str) -> String {
    glib::home_dir().join(name).display().to_string()
}

/// Creates a root or intermediate CA.
pub fn create(win: &Rc<Window>) {
    let form = Form::new("New CA", "Create");
    let main = form.group("", "");
    let kind = Choice::new("Type", &[false, true], |intermediate| {
        if *intermediate {
            "Intermediate"
        } else {
            "Root"
        }
        .into()
    });
    let name = entry("Name, for example: Company Root CA", "");
    let dir = entry("Folder", &home("ca"));
    main.add(&kind.row);
    main.add(&name);
    main.add(&dir);
    let key = form.group("", "");
    let algo = key_algo(KeyAlgo::P384);
    let period = days(ROOT_DAYS, 36_500);
    key.add(&algo.row);
    key.add(&period);
    let protect = OptionalPassword::new(
        &form.group("", ""),
        "Protect the key with a password",
        "Password",
    );
    protect.switch.connect_active_notify(|switch| {
        switch.set_subtitle(if switch.is_active() {
            "Nobody can recover this password. Keep it in a password manager"
        } else {
            "Anyone who copies the key file can issue certificates"
        });
    });
    protect.switch.set_active(true);
    suggest_folder(&name, &dir);
    // The parent CA sets the validity of an intermediate CA.
    let row = period.clone();
    kind.follow(move |_, intermediate| row.set_visible(!intermediate));

    let (w, focus) = (win.clone(), name.clone());
    form.on_submit(
        move || {
            let cn = text(&name);
            validate::common_name(&cn)?;
            Ok(NewCa {
                dir: folder(&text(&dir))?,
                cn,
                intermediate: kind.get(),
                algo: algo.get(),
                days: int(&period),
                password: protect.read()?,
            })
        },
        move |dir| w.add_directory(dir),
    );
    form.dialog.present(Some(&win.window));
    focus.grab_focus();
}

/// Makes the folder follow the name of the CA until the user edits it.
fn suggest_folder(name: &adw::EntryRow, dir: &adw::EntryRow) {
    let suggested = RefCell::new(dir.text().to_string());
    let dir = dir.clone();
    name.connect_changed(move |name| {
        if dir.text() == *suggested.borrow() {
            let next = home(&validate::suggest_folder(&name.text()));
            suggested.replace(next.clone());
            dir.set_text(&next);
        }
    });
}

/// Name for a CA in its parent: the name of its folder.
fn name_in_parent(child: &Ca) -> String {
    let folder = child.root.file_name().unwrap_or_default();
    match validate::suggest_name(&folder.to_string_lossy()) {
        name if name.is_empty() => "intermediate".into(),
        name => name,
    }
}

/// Signs an intermediate CA with another CA from the sidebar.
pub fn sign_with_parent(win: &Rc<Window>, child: &Arc<Ca>) {
    let known = win.cas();
    let parents: Vec<Arc<Ca>> = known
        .iter()
        .filter(|c| c.can_sign() && c.pki != child.pki && c.max_child_levels().is_some())
        .filter(|c| family::problem(c, &known).is_none())
        .cloned()
        .collect();
    if parents.is_empty() {
        return win.toast("Open the parent CA first: the + button, then \"Open existing CA\"");
    }
    let form = Form::new("Sign with parent CA", "Sign");
    let main = form.group("", "");
    let parent = Choice::new("Parent CA", &parents, |p| p.title.clone());
    let name = entry("Name in the parent CA", &name_in_parent(child));
    let period = days(INTERMEDIATE_DAYS, 36_500);
    let levels = adw::SpinRow::with_range(0.0, 5.0, 1.0);
    levels.set_title("CA levels allowed below");
    levels.set_subtitle("0: this CA signs only ordinary certificates");
    main.add(&parent.row);
    main.add(&name);
    main.add(&period);
    main.add(&levels);
    let pass = ca_password(&parents[0]);
    form.group("", "").add(&pass);

    // Limits depend on the parent.
    let (days_row, levels_row, pass_row) = (period.clone(), levels.clone(), pass.clone());
    parent.follow(move |_, p| {
        let max = max_days(p);
        days_row.adjustment().set_upper(f64::from(max));
        days_row.set_value(f64::from(max.min(INTERMEDIATE_DAYS)));
        let max = p.max_child_levels().unwrap_or(0);
        levels_row.adjustment().set_upper(f64::from(max));
        levels_row.set_value(levels_row.value().min(f64::from(max)));
        pass_row.set_title(&format!("Key password of \"{}\"", p.title));
        pass_row.set_visible(p.key == KeyState::Encrypted);
    });

    let (w, child) = (win.clone(), child.clone());
    form.on_submit(
        move || {
            Ok(SignCa {
                parent: parent.get(),
                child: child.clone(),
                name: text(&name),
                levels: int(&levels),
                days: int(&period),
                password: secret(&pass),
                known: w.cas(),
            })
        },
        finished(win, "CA signed and ready to use"),
    );
    form.dialog.present(Some(&win.window));
}

/// Renews an intermediate CA with the parent from the sidebar.
pub fn renew(win: &Rc<Window>, ca: &Arc<Ca>) {
    let known = win.cas();
    let Some(parent) = family::parent(ca, &known).map(|i| known[i].clone()) else {
        return win.toast("Add the parent CA to the list first");
    };
    let form = Form::new("Renew this CA", "Renew").height(480);
    let group = form.group(
        "",
        "Certificates issued earlier keep working with the old CA certificate until they expire. \
         New and renewed ones use the new CA certificate.",
    );
    group.add(&property("Signed by", &parent.title));
    if let Some(cert) = &ca.cert {
        group.add(&property("Now valid until", &format_date(cert.not_after)));
    }
    let period = days(INTERMEDIATE_DAYS, max_days(&parent));
    let pass = ca_password(&parent);
    let fields = form.group("", "");
    fields.add(&period);
    fields.add(&pass);
    let (w, ca) = (win.clone(), ca.clone());
    form.on_submit(
        move || {
            Ok(RenewCa {
                ca: ca.clone(),
                days: int(&period),
                password: secret(&pass),
                known: w.cas(),
            })
        },
        finished(win, "CA renewed"),
    );
    form.dialog.present(Some(&win.window));
}

/// Installs a CA certificate received as a file.
pub fn install_cert(win: &Rc<Window>, ca: &Arc<Ca>) {
    let (w, ca) = (win.clone(), ca.clone());
    win.pick_file("Choose the signed CA certificate", move |file| {
        let known = w.cas();
        w.run(InstallCaCert { ca, file, known }, |verified| {
            if verified {
                "CA certificate installed"
            } else {
                "Installed, but the signature is not checked: the parent CA is not known"
            }
        });
    });
}
