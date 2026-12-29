//! Links between CAs: who has signed whom, how to show them as a tree,
//! and what breaks when a CA above is revoked or expired.

use crate::clock::now;
use crate::model::{Ca, Entry, Gap, KeyState, Status};
use crate::x509::Cert;
use std::sync::Arc;

/// Why other systems do not trust a CA, although its own certificate looks good.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    Revoked,
    /// Name of the CA above that was revoked.
    ParentRevoked(String),
    /// Name of the CA above that has expired.
    ParentExpired(String),
    /// Name of the CA whose certificate is damaged or forged.
    WrongSignature(String),
}

impl Problem {
    /// Explanation for the user.
    pub fn text(&self) -> String {
        match self {
            Self::Revoked => "The parent CA has revoked this CA".into(),
            Self::ParentRevoked(name) => format!("\"{name}\" above this CA was revoked"),
            Self::ParentExpired(name) => format!("\"{name}\" above this CA has expired"),
            Self::WrongSignature(name) => format!("The signature of \"{name}\" is wrong"),
        }
    }
}

/// Position of the CA that has signed `ca`. Of two copies the one that can sign is better.
pub fn parent(ca: &Ca, known: &[Arc<Ca>]) -> Option<usize> {
    let own = ca.cert.as_ref().filter(|c| !c.is_self_signed())?;
    let fits = |other: &Ca| {
        let cert = other.cert.as_ref();
        cert.is_some_and(|c| c.fingerprint != own.fingerprint && own.issued_by(c))
    };
    known
        .iter()
        .position(|other| fits(other) && other.can_sign())
        .or_else(|| known.iter().position(|other| fits(other)))
}

/// Position of the CA with this key. A renewed CA has several certificates.
pub fn find(cert: &Cert, known: &[Arc<Ca>]) -> Option<usize> {
    known
        .iter()
        .position(|ca| ca.cert.as_ref().is_some_and(|c| c.spki == cert.spki))
}

/// Where the private key of a certificate is. The key of a CA is usually in its own folder.
pub fn key_place(entry: &Entry, known: &[Arc<Ca>]) -> String {
    let Some(cert) = entry
        .cert
        .as_ref()
        .filter(|c| c.is_ca && entry.key == KeyState::Missing)
    else {
        return entry.key.label().into();
    };
    let Some(ca) = find(cert, known).map(|i| &known[i]) else {
        return "Not here. To see it, add that CA to the list".into();
    };
    match ca.key {
        KeyState::Missing => format!("Not in \"{}\" either", ca.title),
        KeyState::Unreadable => format!("In \"{}\", but you have no access to it", ca.title),
        KeyState::Open => format!("In \"{}\", without a password", ca.title),
        KeyState::Encrypted => format!("In \"{}\", with a password", ca.title),
    }
}

/// Certificates of the CAs that `ca` has signed itself.
pub fn children(ca: &Ca) -> impl Iterator<Item = &Entry> {
    ca.entries.iter().filter(|e| e.is_ca())
}

/// Order for a list where each CA follows its parent: position and level.
pub fn tree(cas: &[Arc<Ca>]) -> Vec<(usize, usize)> {
    let parents: Vec<Option<usize>> = cas.iter().map(|ca| parent(ca, cas)).collect();
    let mut order = Vec::new();
    let tops = (0..cas.len()).filter(|i| parents[*i].is_none());
    // The second pass is for CAs that sign each other and so have no top.
    for start in tops.chain(0..cas.len()) {
        let mut stack = vec![(start, 0)];
        while let Some((index, depth)) = stack.pop() {
            if order.iter().any(|(i, _)| *i == index) {
                continue;
            }
            order.push((index, depth));
            let below = (0..cas.len()).filter(|i| parents[*i] == Some(index));
            stack.extend(below.rev().map(|i| (i, depth + 1)));
        }
    }
    order
}

/// Tells whether this CA or one above it was revoked.
pub fn revocation(ca: &Ca, known: &[Arc<Ca>]) -> Option<Problem> {
    problem(ca, known).filter(|p| matches!(p, Problem::Revoked | Problem::ParentRevoked(_)))
}

/// Looks for a problem in the CA itself and in every CA above it.
pub fn problem(ca: &Ca, known: &[Arc<Ca>]) -> Option<Problem> {
    let revoked = |cert: &Cert| {
        known.iter().flat_map(|ca| children(ca)).any(|e| {
            e.status == Status::Revoked
                && e.cert
                    .as_ref()
                    .is_some_and(|c| c.fingerprint == cert.fingerprint)
        })
    };
    let (chain, gap) = ca.chain(known.iter().map(|c| &**c));
    let (own, above) = chain.split_first()?;
    if revoked(own) {
        return Some(Problem::Revoked);
    }
    if let Some(Gap::Forged(name)) = gap {
        return Some(Problem::WrongSignature(name));
    }
    above.iter().find_map(|cert| {
        if revoked(cert) {
            Some(Problem::ParentRevoked(cert.cn.clone()))
        } else if cert.not_after <= now() {
            Some(Problem::ParentExpired(cert.cn.clone()))
        } else {
            None
        }
    })
}
