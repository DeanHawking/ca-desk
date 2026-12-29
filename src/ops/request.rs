//! Creates, imports, signs and deletes certificate requests (CSR).

use super::{
    CertType, KeyAlgo, Operation, check_free_name, check_not_revoked, complete, refresh,
    refresh_known, unlock_for, with_password,
};
use crate::easyrsa::{EasyRsa, Secret};
use crate::files;
use crate::model::{Ca, Origin};
use crate::validate;
use crate::x509::{Cert, Request};
use anyhow::{Result, bail};
use std::path::PathBuf;
use std::sync::Arc;

/// Error for a key that must not be used again.
const REVOKED_KEY: &str = "A certificate for this key was revoked. Create a request with a new key";

/// Creates a key and a request that can be signed here or by another CA.
pub struct NewRequest {
    pub ca: Arc<Ca>,
    pub name: String,
    /// Domains and addresses, separated by spaces.
    pub sans: String,
    pub algo: KeyAlgo,
    pub key_password: Option<Secret>,
}

impl Operation for NewRequest {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        refresh(&mut self.ca)
    }

    fn run(&self, easyrsa: &EasyRsa) -> Result<()> {
        check_free_name(&self.ca, &self.name)?;
        let password = self.key_password.as_ref();
        self.algo
            .apply(easyrsa.call(&self.ca))
            .maybe_opt("san", validate::sans(&self.sans)?)
            .passout(password)
            .run(&with_password(&["gen-req", &self.name], password))?;
        Ok(())
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.ca.pki.clone()]
    }
}

/// Copies a request file into the CA.
pub struct ImportRequest {
    pub ca: Arc<Ca>,
    pub file: PathBuf,
    pub name: String,
}

impl Operation for ImportRequest {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        refresh(&mut self.ca)
    }

    fn run(&self, easyrsa: &EasyRsa) -> Result<()> {
        import(easyrsa, &self.ca, &Request::read(&self.file)?, &self.name)
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.ca.pki.clone()]
    }
}

/// Checks a request and puts it into the CA.
pub(super) fn import(easyrsa: &EasyRsa, ca: &Ca, request: &Request, name: &str) -> Result<()> {
    check_free_name(ca, name)?;
    if ca.is_revoked_key(&request.spki) {
        bail!(REVOKED_KEY);
    }
    copy(easyrsa, ca, request, name)
}

/// Puts a request into the CA without checking its key.
pub(super) fn copy(easyrsa: &EasyRsa, ca: &Ca, request: &Request, name: &str) -> Result<()> {
    // The original path may contain characters that the script cannot handle.
    let tmp = files::temporary(".req", request.pem().as_bytes())?;
    easyrsa
        .call(ca)
        .run(&["import-req", &tmp.path().to_string_lossy(), name])?;
    Ok(())
}

/// Checks that the name still belongs to the request on the screen.
fn check_seen(ca: &Ca, name: &str, shown: &Request) -> Result<()> {
    if Request::read(&ca.request_file(name))? != *shown {
        bail!("The request was changed by another program. Close this window and try again");
    }
    Ok(())
}

/// Signs a request that is already in the CA.
pub struct SignRequest {
    pub ca: Arc<Ca>,
    /// All open CAs. A CA above may be among them and tell that this one is revoked.
    pub known: Vec<Arc<Ca>>,
    pub name: String,
    /// What the user has seen and approved.
    pub request: Request,
    pub kind: CertType,
    /// Only these names get into the certificate.
    pub sans: String,
    pub days: u32,
    pub ca_password: Option<Secret>,
}

impl Operation for SignRequest {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        refresh_known(&mut self.known);
        refresh(&mut self.ca)
    }

    fn run(&self, easyrsa: &EasyRsa) -> Result<()> {
        let (ca, name) = (&*self.ca, self.name.as_str());
        validate::existing_name(name)?;
        check_not_revoked(ca, &self.known)?;
        check_seen(ca, name, &self.request)?;
        if ca.is_revoked_key(&self.request.spki) {
            bail!(REVOKED_KEY);
        }
        let sans = self.kind.check_sans(&self.sans)?;
        unlock_for(ca, self.ca_password.as_ref(), self.days)?;
        easyrsa
            .call(ca)
            .opt("days", self.days)
            .maybe_opt("san", sans)
            .passin(self.ca_password.as_ref())
            .run(&["sign-req", self.kind.arg(), name])?;
        complete(ca, name, Some(Origin::Request))
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.ca.pki.clone()]
    }
}

/// Deletes an unsigned request and its key.
pub struct DeleteRequest {
    pub ca: Arc<Ca>,
    pub name: String,
    /// What the user has seen and wants to delete.
    pub request: Request,
}

impl Operation for DeleteRequest {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        refresh(&mut self.ca)
    }

    fn run(&self, _: &EasyRsa) -> Result<()> {
        let name = &self.name;
        validate::existing_name(name)?;
        if self.ca.cert_file(name).exists() {
            bail!("The request \"{name}\" is already signed");
        }
        check_seen(&self.ca, name, &self.request)?;
        // "easyrsa expire" frees the name, but the certificate works until revoked.
        let used = self.ca.entries.iter().any(|e| {
            let same_key = |c: &Cert| {
                (self.ca.pending.iter()).any(|p| p.name == *name && p.request.spki == c.spki)
            };
            e.status.is_live() && e.cert.as_ref().is_some_and(same_key)
        });
        if used && self.ca.key_file(name).exists() {
            bail!("A certificate with this key still works. Revoke it before deleting the key");
        }
        // The key goes first: a key without a request is not visible in the app.
        files::remove(&self.ca.key_file(name))?;
        for copy in files::inline_copies(&self.ca.pki, name) {
            files::remove(&copy)?;
        }
        files::remove(&self.ca.request_file(name))
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.ca.pki.clone()]
    }
}

/// Deletes a request file that cannot be read. A key with the same name stays:
/// a new request can be made from it.
pub struct DeleteDamaged {
    pub ca: Arc<Ca>,
    pub name: String,
}

impl Operation for DeleteDamaged {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        refresh(&mut self.ca)
    }

    fn run(&self, _: &EasyRsa) -> Result<()> {
        validate::existing_name(&self.name)?;
        let file = self.ca.request_file(&self.name);
        // A file without access may be good, so it is not deleted.
        files::read(&file, files::CERT_LIMIT)?;
        if !self.ca.damaged.iter().any(|d| d.name == self.name) {
            bail!("The request was changed by another program. Reload the CA and try again");
        }
        files::remove(&file)
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.ca.pki.clone()]
    }
}
