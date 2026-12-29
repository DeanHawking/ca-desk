//! Revokes a certificate and updates the revocation list (CRL).

use super::{Operation, check_current, find_row, refresh, unlock};
use crate::easyrsa::{EasyRsa, Secret};
use crate::files;
use crate::model::{Ca, Entry, Place};
use crate::validate;
use anyhow::{Context, Result, bail};
use std::path::PathBuf;
use std::sync::Arc;

/// Default validity of the revocation list.
pub const CRL_DAYS: u32 = 180;

/// Why a certificate is revoked. It is written to the revocation list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Unspecified,
    KeyCompromise,
    Superseded,
    CessationOfOperation,
    AffiliationChanged,
}

impl Reason {
    /// Choices in the order of the form.
    pub const ALL: [Reason; 5] = [
        Self::Unspecified,
        Self::KeyCompromise,
        Self::Superseded,
        Self::CessationOfOperation,
        Self::AffiliationChanged,
    ];

    /// Text in the form.
    pub fn label(self) -> &'static str {
        match self {
            Self::Unspecified => "Not specified",
            Self::KeyCompromise => "The key was stolen or leaked",
            Self::Superseded => "Replaced with a new certificate",
            Self::CessationOfOperation => "The service is no longer used",
            Self::AffiliationChanged => "Name or owner changed",
        }
    }

    /// Name of the reason in Easy-RSA commands.
    fn arg(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::KeyCompromise => "keyCompromise",
            Self::Superseded => "superseded",
            Self::CessationOfOperation => "cessationOfOperation",
            Self::AffiliationChanged => "affiliationChanged",
        }
    }
}

/// Revokes a certificate and updates the revocation list.
pub struct Revoke {
    pub ca: Arc<Ca>,
    pub entry: Entry,
    pub reason: Reason,
    pub password: Option<Secret>,
}

impl Operation for Revoke {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        refresh(&mut self.ca)
    }

    fn run(&self, easyrsa: &EasyRsa) -> Result<()> {
        let (ca, entry) = (&*self.ca, &self.entry);
        validate::existing_name(&entry.name)?;
        let command = match entry.place {
            Place::Issued => easyrsa.revoke_command(),
            Place::Renewed => "revoke-renewed",
            Place::Expired => "revoke-expired",
            Place::Archive => {
                bail!("The certificate file is missing, so it cannot be revoked here")
            }
        };
        check_current(ca, entry)?;
        unlock(ca, self.password.as_ref())?;
        easyrsa.call(ca).passin(self.password.as_ref()).run(&[
            command,
            &entry.name,
            self.reason.arg(),
        ])?;
        if find_row(ca, &entry.serial)?.is_none_or(|row| !row.revoked) {
            bail!(
                "Another program changed this CA at the same time. The certificate is not revoked, try again"
            );
        }
        if entry.place == Place::Issued {
            retire_key(ca, entry)
                .context("The certificate is revoked, but its key was not moved")?;
        }
        update_crl(easyrsa, ca, None, self.password.as_ref())
            .context("The certificate is revoked, but the revocation list was not updated")
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.ca.pki.clone()]
    }
}

/// Moves the key and the request away, so they cannot be signed again.
/// Easy-RSA 3.1 does this itself, newer versions leave the files.
fn retire_key(ca: &Ca, entry: &Entry) -> Result<()> {
    let (name, serial) = (&entry.name, &entry.serial);
    let revoked = ca.pki.join("revoked");
    files::rename(
        &ca.key_file(name),
        &revoked.join(format!("private_by_serial/{serial}.key")),
    )?;
    files::rename(
        &ca.request_file(name),
        &revoked.join(format!("reqs_by_serial/{serial}.req")),
    )
}

/// Creates a new revocation list (CRL).
pub struct UpdateCrl {
    pub ca: Arc<Ca>,
    pub days: u32,
    pub password: Option<Secret>,
}

impl Operation for UpdateCrl {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        refresh(&mut self.ca)
    }

    fn run(&self, easyrsa: &EasyRsa) -> Result<()> {
        unlock(&self.ca, self.password.as_ref())?;
        update_crl(easyrsa, &self.ca, Some(self.days), self.password.as_ref())
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.ca.pki.clone()]
    }
}

/// Without `days` Easy-RSA takes the validity from the vars file.
fn update_crl(
    easyrsa: &EasyRsa,
    ca: &Ca,
    days: Option<u32>,
    password: Option<&Secret>,
) -> Result<()> {
    easyrsa
        .call(ca)
        .maybe_opt("days", days)
        .passin(password)
        .run(&["gen-crl"])?;
    Ok(())
}
