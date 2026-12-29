//! User actions. Each one is a structure with its input data.
//!
//! [`Operation::execute`] runs an action: locks the CA folder, reads the CA again,
//! checks the input and starts Easy-RSA.
//!
//! To add an action, create a structure, implement [`Operation`] for it
//! and give it to a form in `ui::dialogs`.

mod access;
mod authority;
mod certificate;
mod export;
mod request;
mod revocation;
mod settings;

pub use access::ProtectKeys;
pub use authority::{InstallCaCert, NewCa, RenewCa, SignCa};
pub use certificate::{NewCertificate, Renew};
pub use export::{Export, ExportFormat};
pub use request::{DeleteDamaged, DeleteRequest, ImportRequest, NewRequest, SignRequest};
pub use revocation::{CRL_DAYS, Reason, Revoke, UpdateCrl};
pub use settings::SaveVars;

use crate::clock::{DAY, format_date, now};
use crate::easyrsa::{Call, EasyRsa, Secret, check_key_password};
use crate::family;
use crate::files;
use crate::index::IndexRow;
use crate::model::{Ca, CaState, Entry, Gap, KeyState, Origin, Place};
use crate::state::save_origin;
use crate::store;
use crate::validate;
use crate::vars::Vars;
use crate::x509::Cert;
use anyhow::{Context, Result, bail};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// How long an action waits for another copy of the app.
const LOCK_WAIT: Duration = Duration::from_secs(60);

/// An action that may take long, so it runs outside the interface thread.
pub trait Operation: Send + 'static {
    /// What the form gets after success.
    type Output: Send + 'static;

    /// Reads the CAs of the action again. Runs after the lock and before [`Operation::run`]:
    /// while the form was open, somebody could have changed them.
    fn refresh(&mut self) -> Result<()>;

    /// Does the work. The error text is shown to the user.
    fn run(&self, easyrsa: &EasyRsa) -> Result<Self::Output>;

    /// CA folders that the action changes.
    fn changes(&self) -> Vec<PathBuf>;

    /// Runs the action while no other copy of the app changes the same CAs.
    /// Two Easy-RSA commands at the same time lose records of the database.
    fn execute(mut self, easyrsa: &EasyRsa) -> Result<Self::Output>
    where
        Self: Sized,
    {
        let folders = sorted(self.changes());
        let _locks = folders
            .iter()
            .map(|dir| files::lock(dir, LOCK_WAIT))
            .collect::<Result<Vec<_>>>()?;
        self.refresh()?;
        // Only the locked folders may be changed.
        if sorted(self.changes()) != folders {
            bail!("The CAs were changed by another program. Close this window and try again");
        }
        self.run(easyrsa)
    }
}

/// The same order everywhere, so that two actions never wait for each other.
fn sorted(mut folders: Vec<PathBuf>) -> Vec<PathBuf> {
    folders.sort();
    folders.dedup();
    folders
}

/// Replaces the data of a CA with what is on disk now.
fn refresh(ca: &mut Arc<Ca>) -> Result<()> {
    let now = store::load(&ca.root)?;
    if now.public_key() != ca.public_key() {
        bail!("This CA was replaced by another program. Close this window and try again");
    }
    *ca = Arc::new(now);
    Ok(())
}

/// The same for the CAs that only help to build a chain.
/// One that cannot be read now stays as it was: it must not stop the others.
fn refresh_known(known: &mut [Arc<Ca>]) {
    for ca in known {
        refresh(ca).ok();
    }
}

/// Key algorithms offered by the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlgo {
    P256,
    P384,
    P521,
    Ed25519,
    Rsa2048,
    Rsa3072,
    Rsa4096,
}

impl KeyAlgo {
    /// Choices in the order of the form.
    pub const ALL: [KeyAlgo; 7] = [
        Self::P256,
        Self::P384,
        Self::P521,
        Self::Ed25519,
        Self::Rsa2048,
        Self::Rsa3072,
        Self::Rsa4096,
    ];

    /// Choice from the vars file. None if there is none or the app does not offer it.
    pub fn from_vars(vars: &Vars) -> Option<Self> {
        let algo = vars.get("EASYRSA_ALGO");
        let curve = vars.get("EASYRSA_CURVE");
        let size = vars.get("EASYRSA_KEY_SIZE");
        // Missing values are the defaults of Easy-RSA.
        match algo {
            None if size.is_none() => None,
            None | Some("rsa") => match size.unwrap_or("2048") {
                "2048" => Some(Self::Rsa2048),
                "3072" => Some(Self::Rsa3072),
                "4096" => Some(Self::Rsa4096),
                _ => None,
            },
            Some("ec") => match curve.unwrap_or("secp384r1") {
                "prime256v1" => Some(Self::P256),
                "secp384r1" => Some(Self::P384),
                "secp521r1" => Some(Self::P521),
                _ => None,
            },
            Some("ed") if curve.is_none_or(|c| c.eq_ignore_ascii_case("ed25519")) => {
                Some(Self::Ed25519)
            }
            _ => None,
        }
    }

    /// Name in the form.
    pub fn label(self) -> &'static str {
        match self {
            Self::P256 => "ECDSA P-256",
            Self::P384 => "ECDSA P-384",
            Self::P521 => "ECDSA P-521",
            Self::Ed25519 => "Ed25519",
            Self::Rsa2048 => "RSA 2048",
            Self::Rsa3072 => "RSA 3072",
            Self::Rsa4096 => "RSA 4096",
        }
    }

    /// Adds the options that select this algorithm.
    fn apply(self, call: Call<'_>) -> Call<'_> {
        match self {
            Self::P256 => call.opt("use-algo", "ec").opt("curve", "prime256v1"),
            Self::P384 => call.opt("use-algo", "ec").opt("curve", "secp384r1"),
            Self::P521 => call.opt("use-algo", "ec").opt("curve", "secp521r1"),
            Self::Ed25519 => call.opt("use-algo", "ed").opt("curve", "ed25519"),
            Self::Rsa3072 => call.opt("use-algo", "rsa").opt("keysize", 3072),
            Self::Rsa2048 => call.opt("use-algo", "rsa").opt("keysize", 2048),
            Self::Rsa4096 => call.opt("use-algo", "rsa").opt("keysize", 4096),
        }
    }
}

/// Certificate types offered by the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertType {
    Server,
    Client,
    ServerClient,
}

impl CertType {
    /// Choices in the order of the form.
    pub const ALL: [CertType; 3] = [Self::Server, Self::Client, Self::ServerClient];

    /// Name in the form.
    pub fn label(self) -> &'static str {
        match self {
            Self::Server => "Server (HTTPS)",
            Self::Client => "Client (VPN, mTLS)",
            Self::ServerClient => "Server and client",
        }
    }

    /// Name of the type in Easy-RSA commands.
    fn arg(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
            Self::ServerClient => "serverClient",
        }
    }

    /// Checks the names and returns them in the form that Easy-RSA takes.
    fn check_sans(self, sans: &str) -> Result<Option<String>> {
        let sans = validate::sans(sans)?;
        if sans.is_none() && self != Self::Client {
            bail!("Enter at least one DNS name or IP address: browsers require it");
        }
        Ok(sans)
    }
}

/// Checks that the CA is ready, its key is here and the password is right.
fn unlock<'a>(ca: &'a Ca, password: Option<&Secret>) -> Result<&'a Cert> {
    match (&ca.cert, ca.state) {
        (Some(cert), CaState::Ready) => {
            let key = ca.ca_key();
            if ca.key == KeyState::Unreadable {
                bail!(
                    "You have no access to the private key of this CA: {}",
                    key.display()
                );
            }
            if !key.is_file() {
                bail!("The private key of this CA is not on this computer");
            }
            if let (_, Some(gap @ Gap::Forged(_))) = ca.chain([]) {
                bail!(gap.text());
            }
            check_key_password(ca, &key, password)?;
            Ok(cert)
        }
        (_, CaState::Expired) => bail!("This CA has expired"),
        _ => bail!("This CA is not signed by its parent yet"),
    }
}

/// The same as [`unlock`], and also checks the period of a new certificate.
fn unlock_for(ca: &Ca, password: Option<&Secret>, days: u32) -> Result<()> {
    let cert = unlock(ca, password)?;
    if days == 0 {
        bail!("The validity must be at least one day");
    }
    if now() + i64::from(days) * DAY > cert.not_after {
        bail!(
            "The certificate would outlive its CA, which is valid until {}. Reduce the number of days",
            format_date(cert.not_after)
        );
    }
    Ok(())
}

/// Nobody trusts what a revoked CA issues. An app without the parent CA cannot know about it.
fn check_not_revoked(ca: &Ca, known: &[Arc<Ca>]) -> Result<()> {
    if let Some(problem) = family::revocation(ca, known) {
        bail!("This CA cannot issue certificates: {}", problem.text());
    }
    Ok(())
}

/// File of a certificate. None if only a copy for history may exist.
fn place_file(ca: &Ca, entry: &Entry) -> Option<PathBuf> {
    let folder = match entry.place {
        Place::Issued => "issued",
        Place::Renewed => "renewed/issued",
        Place::Expired => "expired",
        Place::Archive => return None,
    };
    Some(ca.pki.join(folder).join(format!("{}.crt", entry.name)))
}

/// Easy-RSA finds a certificate by its name. This checks that the name still
/// belongs to the certificate on the screen.
fn check_current(ca: &Ca, entry: &Entry) -> Result<()> {
    let file = place_file(ca, entry).context("The certificate file is missing")?;
    if Cert::read(&file)?.serial != entry.serial {
        bail!("The certificate was replaced by another program. Close this window and try again");
    }
    Ok(())
}

/// Checks that no file of the CA uses the name. A key left from another
/// request would silently join the new certificate.
fn check_free_name(ca: &Ca, name: &str) -> Result<()> {
    validate::name(name)?;
    if ca.cert_file(name).exists() {
        bail!("A certificate named \"{name}\" already exists. Choose another name");
    }
    if ca.request_file(name).exists() {
        bail!(
            "A request named \"{name}\" already exists. Choose another name or delete the request"
        );
    }
    if ca.key_file(name).exists() {
        bail!("A private key named \"{name}\" already exists. Choose another name");
    }
    Ok(())
}

/// Finishes issuing: checks the database and stores the origin mark.
fn complete(ca: &Ca, name: &str, origin: Option<Origin>) -> Result<()> {
    let serial = Cert::read(&ca.cert_file(name))?.serial;
    if find_row(ca, &serial)?.is_none() {
        bail!(
            "Another program changed this CA at the same time, so \"{name}\" is not in the database and cannot be revoked. Delete the file issued/{name}.crt and try again"
        );
    }
    // The certificate is ready even without the mark.
    if let Some(origin) = origin
        && let Err(e) = save_origin(ca, name, origin)
    {
        eprintln!("Cannot save the origin of {name}: {e:#}");
    }
    Ok(())
}

/// Current record of a certificate in the database.
fn find_row(ca: &Ca, serial: &str) -> Result<Option<IndexRow>> {
    let data = files::read(&ca.pki.join("index.txt"), files::LIST_LIMIT)?;
    let text = String::from_utf8_lossy(&data);
    let mut rows = text.lines().filter_map(IndexRow::parse);
    Ok(rows.find(|row| row.serial == serial))
}

/// Command with "nopass" at the end if the new key has no password.
fn with_password<'a>(command: &[&'a str], password: Option<&Secret>) -> Vec<&'a str> {
    let mut command = command.to_vec();
    if password.is_none() {
        command.push("nopass");
    }
    command
}
