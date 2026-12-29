//! Creates a CA, signs an intermediate CA with its parent, installs
//! the received certificate and renews it.

use super::{
    KeyAlgo, Operation, complete, refresh, refresh_known, request, unlock_for, with_password,
};
use crate::clock::{DAY, format_date, now};
use crate::easyrsa::{EasyRsa, Secret};
use crate::family;
use crate::files;
use crate::model::{Ca, Gap, Origin, Place, climb};
use crate::state;
use crate::store;
use crate::validate;
use crate::x509::{Cert, Request};
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Creates a directory with a root CA, or an intermediate CA request.
pub struct NewCa {
    pub dir: PathBuf,
    pub cn: String,
    pub intermediate: bool,
    pub algo: KeyAlgo,
    pub days: u32,
    /// Without a password the key is stored unencrypted.
    pub password: Option<Secret>,
}

impl Operation for NewCa {
    type Output = PathBuf;

    fn refresh(&mut self) -> Result<()> {
        Ok(())
    }

    fn run(&self, easyrsa: &EasyRsa) -> Result<PathBuf> {
        validate::common_name(&self.cn)?;
        let dir = &self.dir;
        let existed = dir.exists();
        if existed && std::fs::read_dir(dir)?.next().is_some() {
            bail!("{} already exists and is not empty", dir.display());
        }
        if store::is_inside_pki(dir) {
            bail!("This folder belongs to another CA. Each CA needs its own folder");
        }
        files::create_folder(dir)?;
        let pki = dir.join("pki");
        let result = self.build(easyrsa, &pki);
        if result.is_err() {
            // The folder was empty, so only our own files are removed.
            files::remove_folder(if existed { &pki } else { dir }).ok();
        }
        result.map(|()| dir.clone())
    }

    fn changes(&self) -> Vec<PathBuf> {
        // The folder does not exist yet.
        Vec::new()
    }
}

impl NewCa {
    /// Creates an empty PKI, then the key with a certificate or a request.
    fn build(&self, easyrsa: &EasyRsa, pki: &Path) -> Result<()> {
        easyrsa.call_in(&self.dir, pki, None).run(&["init-pki"])?;
        let password = self.password.as_ref();
        let mut command = with_password(&["build-ca"], password);
        if self.intermediate {
            command.push("subca");
        }
        self.algo
            .apply(easyrsa.call_in(&self.dir, pki, None))
            .opt("digest", "sha384")
            .opt("req-cn", &self.cn)
            .opt("days", self.days)
            .passin(password)
            .passout(password)
            .run(&command)?;
        Ok(())
    }
}

/// Signs an intermediate CA with its parent and installs the result.
pub struct SignCa {
    pub parent: Arc<Ca>,
    pub child: Arc<Ca>,
    /// Name of the child in the parent CA.
    pub name: String,
    /// CA levels allowed below the child.
    pub levels: u32,
    pub days: u32,
    pub password: Option<Secret>,
    /// All CAs that may be in the chain.
    pub known: Vec<Arc<Ca>>,
}

impl Operation for SignCa {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        refresh_known(&mut self.known);
        refresh(&mut self.parent)?;
        refresh(&mut self.child)
    }

    fn run(&self, easyrsa: &EasyRsa) -> Result<()> {
        validate::name(&self.name)?;
        let parent = &*self.parent;
        let request = self
            .child
            .request
            .as_ref()
            .context("This CA has no request")?;
        let issued = parent.cert_file(&self.name);
        // The certificate may remain from an attempt that failed at the last step.
        let ready = Cert::read(&issued).is_ok_and(|c| {
            c.spki == request.spki && c.path_len == Some(self.levels) && c.not_after > now()
        });
        if !ready {
            self.sign(easyrsa, request)?;
        }
        let mut certs = vec![Cert::read(&issued)?];
        certs.extend(parent.chain(self.known.iter().map(|c| &**c)).0);
        install(&self.child, certs, &self.known).map(|_| ())
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.parent.pki.clone(), self.child.pki.clone()]
    }
}

impl SignCa {
    /// Checks that the parent may sign this CA, then signs its request.
    fn sign(&self, easyrsa: &EasyRsa, request: &Request) -> Result<()> {
        let (parent, name) = (&*self.parent, &self.name);
        match parent.max_child_levels() {
            None => bail!("\"{}\" is not allowed to sign other CAs", parent.title),
            Some(max) if self.levels > max => bail!(
                "\"{}\" allows at most {max} CA levels below the new CA",
                parent.title
            ),
            _ => {}
        }
        if parent.cert_file(name).exists() {
            bail!(
                "\"{}\" already has a certificate named \"{name}\"",
                parent.title
            );
        }
        if let Some(problem) = family::problem(parent, &self.known) {
            bail!("\"{}\" cannot sign: {}", parent.title, problem.text());
        }
        if parent.is_revoked_key(&request.spki) {
            bail!(
                "\"{}\" has revoked this CA, and its key was revoked too. Create a new CA",
                parent.title
            );
        }
        unlock_for(parent, self.password.as_ref(), self.days)?;
        // The request may remain from an interrupted attempt.
        if !Request::read(&parent.request_file(name)).is_ok_and(|r| r.spki == request.spki) {
            request::import(easyrsa, parent, request, name)?;
        }
        easyrsa
            .call(parent)
            .opt("days", self.days)
            .opt("subca-len", self.levels)
            .passin(self.password.as_ref())
            .run(&["sign-req", "ca", name])?;
        complete(parent, name, Some(Origin::Request))
    }
}

/// Installs a CA certificate signed by the parent.
/// Extra certificates in the file form the chain.
pub struct InstallCaCert {
    pub ca: Arc<Ca>,
    pub file: PathBuf,
    /// All open CAs. The parent may be among them.
    pub known: Vec<Arc<Ca>>,
}

impl Operation for InstallCaCert {
    /// False if the certificate of the parent is not known,
    /// so the signature could not be checked.
    type Output = bool;

    fn refresh(&mut self) -> Result<()> {
        refresh_known(&mut self.known);
        refresh(&mut self.ca)
    }

    fn run(&self, _: &EasyRsa) -> Result<bool> {
        install(&self.ca, Cert::read_all(&self.file)?, &self.known)
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.ca.pki.clone()]
    }
}

/// Gives an intermediate CA a new certificate for the same key.
/// Certificates issued earlier work with the old one, which stays valid.
///
/// The "renew" command of Easy-RSA does not support CAs. The parent signs
/// the same request again under a new name instead.
pub struct RenewCa {
    pub ca: Arc<Ca>,
    pub days: u32,
    /// Password of the parent CA.
    pub password: Option<Secret>,
    /// All open CAs, the parent is among them.
    pub known: Vec<Arc<Ca>>,
}

impl Operation for RenewCa {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        // The parent signs, so its old data is not enough.
        if let Some(parent) = family::parent(&self.ca, &self.known) {
            refresh(&mut self.known[parent])?;
        }
        refresh_known(&mut self.known);
        refresh(&mut self.ca)
    }

    fn run(&self, easyrsa: &EasyRsa) -> Result<()> {
        let ca = &*self.ca;
        let old = ca.cert.as_ref().context("This CA is not signed yet")?;
        let parent = family::parent(ca, &self.known).context("The parent CA is not in the list")?;
        let parent = &*self.known[parent];
        // A certificate may remain from an attempt that failed at the last step.
        let ready = parent.entries.iter().find(|e| {
            let newer = |c: &Cert| c.spki == old.spki && c.not_after > old.not_after;
            e.place == Place::Issued && e.status.is_live() && e.cert.as_ref().is_some_and(newer)
        });
        let new = match ready.and_then(|e| e.cert.clone()) {
            Some(cert) => cert,
            None => self.sign(easyrsa, parent, old)?,
        };
        if new.spki != old.spki || !new.is_ca || new.path_len != old.path_len {
            bail!("The new certificate differs from the old one, so it was not installed");
        }
        let mut certs = vec![new.clone()];
        certs.extend(parent.chain(self.known.iter().map(|c| &**c)).0);
        install(ca, certs, &self.known).map(|_| ())
    }

    fn changes(&self) -> Vec<PathBuf> {
        let parent = family::parent(&self.ca, &self.known).map(|i| self.known[i].pki.clone());
        parent.into_iter().chain([self.ca.pki.clone()]).collect()
    }
}

impl RenewCa {
    /// Signs the old request with the parent under a new name.
    fn sign(&self, easyrsa: &EasyRsa, parent: &Ca, old: &Cert) -> Result<Cert> {
        if let Some(problem) = family::problem(&self.ca, &self.known) {
            bail!("This CA cannot be renewed: {}", problem.text());
        }
        if now() + i64::from(self.days) * DAY <= old.not_after {
            bail!(
                "The current certificate is valid until {}. Enter more days",
                format_date(old.not_after)
            );
        }
        unlock_for(parent, self.password.as_ref(), self.days)?;
        let request = self
            .ca
            .request
            .as_ref()
            .filter(|r| r.spki == old.spki)
            .context("The request file of this CA (reqs/ca.req) is missing")?;
        let name = next_name(parent, old)?;
        request::copy(easyrsa, parent, request, &name)?;
        let signed = easyrsa
            .call(parent)
            .opt("days", self.days)
            .maybe_opt("subca-len", old.path_len)
            .passin(self.password.as_ref())
            .run(&["sign-req", "ca", &name]);
        if let Err(e) = signed {
            // The next attempt starts from the beginning.
            files::remove(&parent.request_file(&name))?;
            return Err(e);
        }
        complete(parent, &name, Some(Origin::Request))?;
        Cert::read(&parent.cert_file(&name))
    }
}

/// Adds a number to the name that the CA has in its parent: "sub", "sub-2", "sub-3".
fn next_name(parent: &Ca, cert: &Cert) -> Result<String> {
    let current = parent
        .entries
        .iter()
        .find(|e| {
            e.cert
                .as_ref()
                .is_some_and(|c| c.fingerprint == cert.fingerprint)
        })
        .map(|e| e.name.as_str());
    let name = current
        .map(validate::suggest_name)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "intermediate".into());
    let base = match name.rsplit_once('-') {
        Some((base, number))
            if !base.is_empty() && number.len() < 4 && number.parse::<u32>().is_ok() =>
        {
            base
        }
        _ => &name,
    };
    // Leaves space for the number.
    let base = &base[..base.len().min(60)];
    (2..1000)
        .map(|number| format!("{base}-{number}"))
        .find(|name| super::check_free_name(parent, name).is_ok())
        .context("Too many certificates with this name")
}

/// Puts a new certificate and its parents into the folder of the CA.
/// Returns false if nobody has the certificate of the parent.
fn install(ca: &Ca, certs: Vec<Cert>, known: &[Arc<Ca>]) -> Result<bool> {
    let key = (ca.request.as_ref().map(|r| &r.spki))
        .or(ca.cert.as_ref().map(|c| &c.spki))
        .context("This CA has no request")?;
    // The file may also have older certificates of this CA.
    let (own, parents): (Vec<Cert>, Vec<Cert>) = certs.into_iter().partition(|c| c.spki == *key);
    let own = own
        .into_iter()
        .max_by_key(|c| c.not_after)
        .context("The certificate does not match the key of this CA")?;
    if !own.is_ca {
        bail!("This is an ordinary certificate, not a CA certificate");
    }
    if !own.may_sign_certs() {
        bail!("This CA certificate does not allow signing others (key usage)");
    }
    if own.not_after <= now() {
        bail!("This certificate has expired");
    }
    let mut pool = parents.clone();
    pool.extend(known.iter().flat_map(|ca| ca.ca_certs()).cloned());
    pool.extend(ca.parents.certs.iter().cloned());
    let verified = check_parents(&own, &pool)?;
    if let Some(old) = &ca.cert {
        if old.not_after > own.not_after {
            bail!("This certificate ends earlier than the current one");
        }
        if *old != own {
            // Certificates issued earlier need it.
            add_certs(&state::previous_file(&ca.root), vec![old.clone()])?;
        }
    }
    add_certs(&ca.chain_file(), parents)?;
    files::write(&ca.ca_cert_file(), own.pem().as_bytes(), files::PUBLIC)?;
    Ok(verified)
}

/// Checks signatures, dates and level limits of the CAs above a new certificate.
/// Returns false if nobody has the certificate of its parent.
fn check_parents(own: &Cert, pool: &[Cert]) -> Result<bool> {
    let (chain, gap) = climb(own.clone(), pool);
    if let Some(gap @ Gap::Forged(_)) = gap {
        bail!("{}. The file was not installed", gap.text());
    }
    for (below, cert) in chain.iter().enumerate().skip(1) {
        if cert.not_after <= now() {
            bail!("\"{}\" above this CA has expired", cert.cn);
        }
        if cert.path_len.is_some_and(|limit| (limit as usize) < below) {
            bail!("\"{}\" does not allow so many CA levels below it", cert.cn);
        }
    }
    Ok(chain.len() > 1 || own.is_self_signed())
}

/// Adds CA certificates to a file. Those that are already there stay after the new ones.
fn add_certs(file: &Path, mut certs: Vec<Cert>) -> Result<()> {
    certs.retain(|c| c.is_ca);
    if certs.is_empty() {
        return Ok(());
    }
    let old = Cert::read_existing(file).or_else(|_| {
        files::set_aside(file)?;
        anyhow::Ok(Vec::new())
    })?;
    for old in old {
        if !certs.contains(&old) {
            certs.push(old);
        }
    }
    let text: String = certs.iter().map(Cert::pem).collect();
    state::write(file, text.as_bytes(), files::PUBLIC)
}
