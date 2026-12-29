//! Creates a key with a certificate, and renews a certificate.

use super::{
    CertType, KeyAlgo, Operation, check_current, check_free_name, check_not_revoked, complete,
    refresh, refresh_known, unlock_for, with_password,
};
use crate::clock::now;
use crate::easyrsa::{EasyRsa, Secret};
use crate::model::{Ca, Entry, Origin};
use crate::validate;
use crate::x509::Cert;
use anyhow::{Result, bail};
use std::path::PathBuf;
use std::sync::Arc;

/// Creates a key and a signed certificate.
pub struct NewCertificate {
    pub ca: Arc<Ca>,
    /// All open CAs. A CA above may be among them and tell that this one is revoked.
    pub known: Vec<Arc<Ca>>,
    pub kind: CertType,
    pub name: String,
    /// Domains and addresses, separated by spaces.
    pub sans: String,
    pub algo: KeyAlgo,
    pub days: u32,
    pub ca_password: Option<Secret>,
    pub key_password: Option<Secret>,
}

impl Operation for NewCertificate {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        refresh_known(&mut self.known);
        refresh(&mut self.ca)
    }

    fn run(&self, easyrsa: &EasyRsa) -> Result<()> {
        let (ca, name) = (&*self.ca, self.name.as_str());
        check_not_revoked(ca, &self.known)?;
        check_free_name(ca, name)?;
        let sans = self.kind.check_sans(&self.sans)?;
        unlock_for(ca, self.ca_password.as_ref(), self.days)?;
        let command = format!("build-{}-full", self.kind.arg());
        self.algo
            .apply(easyrsa.call(ca))
            .opt("days", self.days)
            .maybe_opt("san", sans)
            .passin(self.ca_password.as_ref())
            .passout(self.key_password.as_ref())
            .run(&with_password(
                &[&command, name],
                self.key_password.as_ref(),
            ))?;
        complete(ca, name, Some(Origin::Direct))
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.ca.pki.clone()]
    }
}

/// Issues a new certificate for the same key and names.
pub struct Renew {
    pub ca: Arc<Ca>,
    /// All open CAs. A CA above may be among them and tell that this one is revoked.
    pub known: Vec<Arc<Ca>>,
    /// Certificate that the user has seen.
    pub entry: Entry,
    pub days: u32,
    pub password: Option<Secret>,
}

impl Operation for Renew {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        refresh_known(&mut self.known);
        refresh(&mut self.ca)
    }

    fn run(&self, easyrsa: &EasyRsa) -> Result<()> {
        let (ca, name) = (&*self.ca, self.entry.name.as_str());
        validate::existing_name(name)?;
        check_not_revoked(ca, &self.known)?;
        check_current(ca, &self.entry)?;
        if self.entry.is_ca() {
            bail!("This is a CA certificate. Renew it on the page of that CA");
        }
        let previous = ca.pki.join(format!("renewed/issued/{name}.crt"));
        let expired = Cert::read(&previous).is_ok_and(|c| c.not_after <= now());
        if previous.exists() && !expired {
            bail!("The previous version of \"{name}\" is still active. Revoke it first");
        }
        unlock_for(ca, self.password.as_ref(), self.days)?;
        if expired {
            // Easy-RSA keeps one old version. This frees the place for the next one.
            easyrsa.call(ca).passin(self.password.as_ref()).run(&[
                "revoke-renewed",
                name,
                "superseded",
            ])?;
        }
        easyrsa
            .call(ca)
            .opt("days", self.days)
            .passin(self.password.as_ref())
            .run(&["renew", name])?;
        complete(ca, name, self.entry.origin)
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.ca.pki.clone()]
    }
}
