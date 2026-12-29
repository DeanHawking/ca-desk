//! Chooses the warning for the top of the window: an expired or revoked CA,
//! readable keys, an old revocation list.

use crate::clock::{count_days, days_left};
use crate::family;
use crate::model::{Ca, CaState, Gap, KeyState};
use std::sync::Arc;

/// Warnings about the end of a CA and of a revocation list start this early.
const CA_WARNING_DAYS: i64 = 90;
const CRL_WARNING_DAYS: i64 = 14;

/// What the app can repair itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fix {
    ProtectKeys,
}

/// Text for the user and the way to repair the problem, if there is one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Warning {
    pub text: String,
    pub fix: Option<Fix>,
}

impl Warning {
    /// A warning that the app cannot repair.
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            fix: None,
        }
    }
}

/// The most important warning about the CA.
pub fn check(ca: &Ca, known: &[Arc<Ca>]) -> Option<Warning> {
    if let Some(text) = serious_warning(ca, known) {
        return Some(Warning::new(text));
    }
    if !ca.exposed_keys.is_empty() {
        return Some(Warning {
            text: "Access rights let other users read the private keys".into(),
            fix: Some(Fix::ProtectKeys),
        });
    }
    minor_warning(ca).map(Warning::new)
}

/// The CA does not work or its files are damaged.
fn serious_warning(ca: &Ca, known: &[Arc<Ca>]) -> Option<String> {
    let problem = family::problem(ca, known);
    match ca.state {
        CaState::AwaitingSignature => {
            return Some("The parent CA must sign this CA before it can issue certificates".into());
        }
        CaState::Expired => {
            let advice = if problem.is_some() {
                ""
            } else {
                renew_advice(ca)
            };
            return Some(format!("This CA has expired{advice}"));
        }
        CaState::Ready => {}
    }
    if let Some(problem) = problem {
        return Some(format!(
            "{}. Its certificates no longer work",
            problem.text()
        ));
    }
    match ca.chain(known.iter().map(|c| &**c)) {
        (_, Some(gap @ Gap::Damaged(_))) => Some(gap.text()),
        _ => None,
    }
}

/// Only an intermediate CA can be renewed.
fn renew_advice(ca: &Ca) -> &'static str {
    if ca.is_root() {
        ""
    } else {
        ". Renew it on the CA page"
    }
}

/// End dates, a missing key, the revocation list.
fn minor_warning(ca: &Ca) -> Option<String> {
    let left = ca.cert.as_ref().map(|c| days_left(c.not_after));
    if let Some(days) = left.filter(|d| *d <= CA_WARNING_DAYS) {
        return Some(format!(
            "This CA expires in {}{}",
            count_days(days),
            renew_advice(ca)
        ));
    }
    if ca.key == KeyState::Unreadable {
        return Some("You have no access to the CA private key: you can only view".into());
    }
    if !ca.key.exists() {
        return Some("The CA private key is not here: you can only view".into());
    }
    match ca.crl_next.map(days_left)? {
        days if days < 0 => Some("The revocation list has expired. Update it".into()),
        days if days <= CRL_WARNING_DAYS => Some(format!(
            "The revocation list expires in {}",
            count_days(days)
        )),
        _ => None,
    }
}
