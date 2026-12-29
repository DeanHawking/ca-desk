//! Files of the app in a CA folder. All of them are in ".ca-desk" next to "pki",
//! so "pki" contains only what Easy-RSA makes.
//!
//! - `state.toml`: what Easy-RSA does not remember about certificates;
//! - `chain.pem`: certificates of the parents, for OpenSSL too;
//! - `previous.pem`: certificates of this CA before its renewals;
//! - `vars.bak`: the text of "vars" before the last change.

use crate::files;
use crate::model::{Ca, Origin};
use crate::x509::Cert;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Folder of the app inside a CA folder.
const FOLDER: &str = ".ca-desk";
/// First line of the file, for people who open it.
const NOTE: &str = "# Notes of CA Desk about this CA. Easy-RSA does not use this file.\n\n";

/// Certificates of the parents.
pub fn chain_file(root: &Path) -> PathBuf {
    root.join(FOLDER).join("chain.pem")
}

/// Certificates of this CA before its renewals.
pub fn previous_file(root: &Path) -> PathBuf {
    root.join(FOLDER).join("previous.pem")
}

/// Previous text of "vars".
pub fn backup_file(root: &Path) -> PathBuf {
    root.join(FOLDER).join("vars.bak")
}

/// Notes about certificates.
fn state_file(root: &Path) -> PathBuf {
    root.join(FOLDER).join("state.toml")
}

/// Contents of `state.toml`.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Keys are serial numbers.
    certificates: BTreeMap<String, Note>,
}

/// What the app remembers about one certificate.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Note {
    origin: Option<Origin>,
}

impl State {
    /// Reads the notes. They only add details, so a problem does not stop the app.
    pub fn read(root: &Path) -> Self {
        Self::try_read(root).unwrap_or_else(|e| {
            eprintln!("{e:#}");
            Self::default()
        })
    }

    /// Reads the notes. A missing file means that there are none.
    fn try_read(root: &Path) -> Result<Self> {
        let file = state_file(root);
        match std::fs::read_to_string(&file) {
            Ok(text) => {
                toml::from_str(&text).with_context(|| format!("Cannot read {}", file.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("Cannot read {}", file.display())),
        }
    }

    /// How the certificate with this serial number was made.
    pub fn origin(&self, serial: &str) -> Option<Origin> {
        self.certificates.get(serial)?.origin
    }
}

/// Changes the notes. A damaged file is an error: writing would erase it.
fn change(root: &Path, edit: impl FnOnce(&mut State)) -> Result<()> {
    let mut state = State::try_read(root)?;
    edit(&mut state);
    let text = format!("{NOTE}{}", toml::to_string(&state)?);
    write(&state_file(root), text.as_bytes(), files::PRIVATE)
}

/// Writes a file of the app and creates the folder for it.
pub fn write(file: &Path, data: &[u8], mode: u32) -> Result<()> {
    if let Some(dir) = file.parent().filter(|dir| !dir.exists()) {
        files::create_folder(dir)?;
    }
    files::write(file, data, mode)
}

/// Remembers the origin of the certificate that `name` has now.
pub fn save_origin(ca: &Ca, name: &str, origin: Origin) -> Result<()> {
    let serial = Cert::read(&ca.cert_file(name))?.serial;
    change(&ca.root, |state| {
        state.certificates.entry(serial).or_default().origin = Some(origin);
    })
}
