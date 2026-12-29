//! Data about certificate authorities that the rest of the app works with.
//! Nothing here reads the disk: `store` does it once for the whole CA.

use crate::state;
use crate::vars::Vars;
use crate::x509::{Cert, Request};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// A certificate counts as "expiring" this many days before its end.
pub const EXPIRING_DAYS: i64 = 30;

/// State of a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Valid,
    Expiring,
    Expired,
    Revoked,
    /// Renewed: a newer certificate with the same name exists.
    Replaced,
}

impl Status {
    /// Order of the filter on the Certificates page.
    pub const ALL: [Status; 5] = [
        Self::Valid,
        Self::Expiring,
        Self::Expired,
        Self::Replaced,
        Self::Revoked,
    ];

    /// Text for the user.
    pub fn label(self) -> &'static str {
        match self {
            Self::Valid => "Valid",
            Self::Expiring => "Expiring",
            Self::Expired => "Expired",
            Self::Revoked => "Revoked",
            Self::Replaced => "Replaced",
        }
    }

    /// True while other systems still accept the certificate.
    pub fn is_live(self) -> bool {
        matches!(self, Self::Valid | Self::Expiring | Self::Replaced)
    }
}

/// How a certificate appeared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    /// The key and the certificate were created in one step.
    Direct,
    /// A request was signed.
    Request,
}

impl Origin {
    /// Text for the user.
    pub fn label(self) -> &'static str {
        match self {
            Self::Direct => "Created at once",
            Self::Request => "Signed request",
        }
    }
}

/// Folder of the PKI that holds a certificate. It decides which commands work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Issued,
    Renewed,
    /// Easy-RSA 3.2 moves a certificate here to free its name. It still works.
    Expired,
    /// Only a copy for history, or no file at all.
    Archive,
}

/// Where the private key is and how it is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyState {
    Missing,
    /// The file exists, but this user may not read it.
    Unreadable,
    Open,
    Encrypted,
}

impl KeyState {
    /// Tells whether the key is in this CA.
    pub fn exists(self) -> bool {
        self != Self::Missing
    }

    /// Text for the user.
    pub fn label(self) -> &'static str {
        match self {
            Self::Missing => "Not in this CA",
            Self::Unreadable => "In this CA, but you have no access to it",
            Self::Open => "In this CA, without a password",
            Self::Encrypted => "In this CA, with a password",
        }
    }
}

/// A certificate from the database of the CA.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// File name base that Easy-RSA commands take.
    pub name: String,
    pub serial: String,
    pub status: Status,
    pub not_after: i64,
    pub revoked_at: Option<i64>,
    pub reason: Option<String>,
    pub cert: Option<Cert>,
    pub place: Place,
    pub key: KeyState,
    /// None if the certificate was made outside the app.
    pub origin: Option<Origin>,
}

impl Entry {
    /// Tells whether this is a certificate of another CA.
    pub fn is_ca(&self) -> bool {
        self.cert.as_ref().is_some_and(|c| c.is_ca)
    }

    /// Only the current certificate of a name is exported.
    pub fn can_export(&self) -> bool {
        self.place == Place::Issued && self.cert.is_some()
    }

    /// Easy-RSA renewal would drop the level limit of a CA certificate.
    pub fn can_renew(&self) -> bool {
        self.place == Place::Issued && self.status != Status::Revoked && !self.is_ca()
    }

    /// Easy-RSA needs the certificate file to revoke it.
    pub fn can_revoke(&self) -> bool {
        self.place != Place::Archive && self.status.is_live()
    }

    /// Tells whether the name, a domain or the serial number contains `query`.
    pub fn matches(&self, query: &str) -> bool {
        let query = query.trim().to_lowercase();
        let has = |text: &str| text.to_lowercase().contains(&query);
        query.is_empty()
            || has(&self.name)
            || has(&self.serial)
            || self
                .cert
                .as_ref()
                .is_some_and(|c| c.sans.iter().any(|s| has(s)))
    }
}

/// A request that has no certificate.
#[derive(Clone, Debug, PartialEq)]
pub struct Pending {
    pub name: String,
    pub request: Request,
    pub key: KeyState,
    /// A certificate for the same key was revoked, so it must not be signed again.
    pub revoked_key: bool,
}

/// A request file that cannot be read. It only takes its name.
#[derive(Clone, Debug, PartialEq)]
pub struct DamagedRequest {
    pub name: String,
    /// What is wrong with the file.
    pub problem: String,
    /// Private key with the same name.
    pub key: KeyState,
}

/// State of the CA itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaState {
    Ready,
    /// The request exists, but the parent CA has not signed it.
    AwaitingSignature,
    Expired,
}

/// Why a chain of CA certificates does not reach the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gap {
    /// Nobody has the certificate of the next CA.
    Unknown,
    /// The named certificate was not signed by the CA above it.
    Forged(String),
    /// A file with certificates cannot be read.
    Damaged(String),
}

impl Gap {
    /// Explanation for the user.
    pub fn text(&self) -> String {
        match self {
            Self::Unknown => "The chain is incomplete. Open the parent CAs in the app first".into(),
            Self::Forged(name) => format!("The signature of \"{name}\" is wrong"),
            Self::Damaged(error) => format!("The chain is incomplete: {error}"),
        }
    }
}

/// Contents of a file with several certificates.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CertFile {
    pub certs: Vec<Cert>,
    /// Why the file cannot be read.
    pub damaged: Option<String>,
}

/// Everything the app knows about one CA directory at one moment.
#[derive(Clone, Debug, PartialEq)]
pub struct Ca {
    pub root: PathBuf,
    pub pki: PathBuf,
    pub state: CaState,
    pub title: String,
    pub cert: Option<Cert>,
    pub request: Option<Request>,
    pub key: KeyState,
    pub crl_next: Option<i64>,
    /// Private keys that other users may read.
    pub exposed_keys: Vec<PathBuf>,
    /// Certificates of the parents that the app has saved.
    pub parents: CertFile,
    /// Certificates of this CA before its renewals.
    pub previous: CertFile,
    /// The vars file, if the directory has one.
    pub vars: Option<PathBuf>,
    /// Settings from the vars file.
    pub settings: Vars,
    pub entries: Vec<Entry>,
    pub pending: Vec<Pending>,
    /// Request files that cannot be read.
    pub damaged: Vec<DamagedRequest>,
}

impl Ca {
    /// A root CA has signed itself.
    pub fn is_root(&self) -> bool {
        self.cert.as_ref().is_some_and(Cert::is_self_signed)
    }

    /// Public key. It stays the same after renewal, so it tells one CA from another.
    pub fn public_key(&self) -> Option<&[u8]> {
        let cert = self.cert.as_ref().map(|c| c.spki.as_slice());
        cert.or(self.request.as_ref().map(|r| r.spki.as_slice()))
    }

    /// Tells whether this CA can issue certificates now.
    pub fn can_sign(&self) -> bool {
        self.state == CaState::Ready && matches!(self.key, KeyState::Open | KeyState::Encrypted)
    }

    /// Highest number of CA levels that this CA may allow below a new CA.
    /// None if it may not sign other CAs.
    pub fn max_child_levels(&self) -> Option<u32> {
        // Limits of the CAs above count too, less the levels between.
        let (chain, _) = self.chain([]);
        let limit = chain
            .iter()
            .enumerate()
            .filter_map(|(above, cert)| Some(i64::from(cert.path_len?) - above as i64))
            .min();
        match limit {
            _ if chain.is_empty() => None,
            None => Some(5),
            Some(levels) => u32::try_from(levels - 1).ok(),
        }
    }

    /// Tells whether a certificate for this public key was revoked.
    pub fn is_revoked_key(&self, spki: &[u8]) -> bool {
        self.entries
            .iter()
            .any(|e| e.status == Status::Revoked && e.cert.as_ref().is_some_and(|c| c.spki == spki))
    }

    /// Private key of the CA.
    pub fn ca_key(&self) -> PathBuf {
        self.pki.join("private/ca.key")
    }

    /// Certificate of the CA.
    pub fn ca_cert_file(&self) -> PathBuf {
        self.pki.join("ca.crt")
    }

    /// Certificates of the parents.
    pub fn chain_file(&self) -> PathBuf {
        state::chain_file(&self.root)
    }

    /// Current certificate with this name.
    pub fn cert_file(&self, name: &str) -> PathBuf {
        self.pki.join(format!("issued/{name}.crt"))
    }

    /// Request with this name.
    pub fn request_file(&self, name: &str) -> PathBuf {
        self.pki.join(format!("reqs/{name}.req"))
    }

    /// Private key with this name.
    pub fn key_file(&self, name: &str) -> PathBuf {
        self.pki.join(format!("private/{name}.key"))
    }

    /// Returns CA certificates from this CA up to the root.
    /// The second value tells what is wrong if the root was not reached.
    pub fn chain<'a>(&self, known: impl IntoIterator<Item = &'a Ca>) -> (Vec<Cert>, Option<Gap>) {
        match &self.cert {
            Some(own) => self.chain_from(own.clone(), known),
            None => (Vec::new(), Some(Gap::Unknown)),
        }
    }

    /// Chain for a certificate that this CA has issued. A certificate made before
    /// the renewal of the CA needs the CA certificate of that time.
    pub fn chain_for<'a>(
        &self,
        cert: &Cert,
        known: impl IntoIterator<Item = &'a Ca>,
    ) -> (Vec<Cert>, Option<Gap>) {
        let Some(current) = &self.cert else {
            return (Vec::new(), Some(Gap::Unknown));
        };
        let known: Vec<&Ca> = known.into_iter().collect();
        let mut own = vec![current.clone()];
        own.extend(self.previous.certs.iter().cloned());
        // The parent CA has them too.
        let signed = known.iter().flat_map(|ca| &ca.entries);
        let signed = signed.filter_map(|e| e.cert.as_ref());
        own.extend(signed.filter(|c| c.spki == current.spki).cloned());
        match own.iter().position(|c| cert.issued_exactly_by(c)) {
            Some(issuer) => self.chain_from(own.swap_remove(issuer), known),
            None => match (self.chain(known), &self.previous.damaged) {
                ((chain, None), Some(error)) => (chain, Some(Gap::Damaged(error.clone()))),
                (found, _) => found,
            },
        }
    }

    /// Goes up from `first`, looking for each issuer among the saved parents and in the open CAs.
    fn chain_from<'a>(
        &self,
        first: Cert,
        known: impl IntoIterator<Item = &'a Ca>,
    ) -> (Vec<Cert>, Option<Gap>) {
        let mut pool = self.parents.certs.clone();
        for ca in known {
            pool.extend(ca.ca_certs().cloned());
        }
        match climb(first, &pool) {
            (chain, Some(Gap::Unknown)) => {
                let damaged = self.parents.damaged.clone();
                (chain, Some(damaged.map_or(Gap::Unknown, Gap::Damaged)))
            }
            found => found,
        }
    }

    /// Certificate of this CA and all CA certificates that it has signed,
    /// including the older ones of renewed CAs.
    pub fn ca_certs(&self) -> impl Iterator<Item = &Cert> {
        let signed = self.entries.iter().filter_map(|e| e.cert.as_ref());
        self.cert.iter().chain(signed.filter(|c| c.is_ca))
    }
}

/// Goes up from `first`, checking the signature at every step.
pub fn climb(first: Cert, pool: &[Cert]) -> (Vec<Cert>, Option<Gap>) {
    let mut chain = vec![first];
    while chain.len() < 10 {
        let last = &chain[chain.len() - 1];
        if last.is_self_signed() {
            return (chain, None);
        }
        let parent = pool
            .iter()
            .filter(|c| last.issued_by(c))
            .max_by_key(|c| (last.issued_exactly_by(c), c.not_after));
        if let Some(parent) = parent {
            chain.push(parent.clone());
            continue;
        }
        let forged = last.is_forged_for(last) || pool.iter().any(|c| last.is_forged_for(c));
        let gap = if forged {
            Gap::Forged(last.cn.clone())
        } else {
            Gap::Unknown
        };
        return (chain, Some(gap));
    }
    (chain, Some(Gap::Unknown))
}
