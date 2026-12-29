//! Shared parts of tests that run real Easy-RSA. EASYRSA_BIN selects the version.
#![allow(dead_code, clippy::disallowed_methods)]

use ca_desk::easyrsa::{EasyRsa, Secret};
use ca_desk::model::{Ca, Entry, Place};
use ca_desk::ops::*;
use ca_desk::store;
use ca_desk::x509::Request;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

pub fn secret(s: &str) -> Secret {
    Secret::new(s.to_owned())
}

pub fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

pub fn openssl(args: &[&str]) -> String {
    let out = Command::new("openssl").args(args).output().unwrap();
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{errors}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn run<O: Operation>(operation: O) -> anyhow::Result<O::Output> {
    operation.execute(&EasyRsa::find().expect("easy-rsa is installed"))
}

/// Text of the error that the operation must return.
pub fn error<O: Operation>(operation: O) -> String {
    match run(operation) {
        Ok(_) => panic!("the operation must fail"),
        Err(e) => format!("{e:#}"),
    }
}

/// A folder with test CAs.
pub struct Lab(pub tempfile::TempDir);

impl Lab {
    pub fn new() -> Self {
        // The space checks quoting.
        Lab(tempfile::Builder::new().prefix("my CA ").tempdir().unwrap())
    }

    pub fn dir(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    pub fn load(&self, name: &str) -> Arc<Ca> {
        Arc::new(store::load(&self.dir(name)).unwrap())
    }

    pub fn new_ca(&self, name: &str, intermediate: bool, password: Option<&Secret>) -> NewCa {
        NewCa {
            dir: self.dir(name),
            cn: format!("Test {name}"),
            intermediate,
            algo: KeyAlgo::P384,
            days: 3650,
            password: password.cloned(),
        }
    }

    /// Root CA "ca" without a password.
    pub fn with_ca() -> Self {
        let lab = Self::new();
        run(lab.new_ca("ca", false, None)).unwrap();
        lab
    }

    pub fn sign_ca(&self, parent: &str, child: &str, levels: u32, p: Option<&Secret>) -> SignCa {
        SignCa {
            parent: self.load(parent),
            child: self.load(child),
            name: child.into(),
            levels,
            days: 1000,
            password: p.cloned(),
            known: Vec::new(),
        }
    }
}

/// Client certificate, the simplest one.
pub fn client(ca: Arc<Ca>, name: &str) -> NewCertificate {
    NewCertificate {
        ca,
        known: Vec::new(),
        kind: CertType::Client,
        name: name.into(),
        sans: String::new(),
        algo: KeyAlgo::P256,
        days: 90,
        ca_password: None,
        key_password: None,
    }
}

pub fn request(ca: Arc<Ca>, name: &str) -> NewRequest {
    NewRequest {
        ca,
        name: name.into(),
        sans: String::new(),
        algo: KeyAlgo::P256,
        key_password: None,
    }
}

/// Request that an open form shows.
fn seen(ca: &Ca, name: &str) -> Request {
    let mut pending = ca.pending.iter();
    pending.find(|p| p.name == name).unwrap().request.clone()
}

pub fn delete(ca: Arc<Ca>, name: &str) -> DeleteRequest {
    DeleteRequest {
        request: seen(&ca, name),
        name: name.into(),
        ca,
    }
}

pub fn sign(ca: Arc<Ca>, name: &str) -> SignRequest {
    let request = seen(&ca, name);
    SignRequest {
        ca,
        known: Vec::new(),
        request,
        name: name.into(),
        kind: CertType::Client,
        sans: String::new(),
        days: 90,
        ca_password: None,
    }
}

pub fn renew(ca: Arc<Ca>, name: &str, days: u32) -> Renew {
    Renew {
        entry: issued(&ca, name).clone(),
        ca,
        known: Vec::new(),
        days,
        password: None,
    }
}

pub fn revoke(ca: Arc<Ca>, entry: &Entry) -> Revoke {
    Revoke {
        ca,
        entry: entry.clone(),
        reason: Reason::Superseded,
        password: None,
    }
}

pub fn export(ca: Arc<Ca>, entry: &Entry, format: ExportFormat, dir: &Path) -> Export {
    Export {
        ca,
        known: Vec::new(),
        entry: entry.clone(),
        format,
        dir: dir.into(),
        replace: false,
        key_password: None,
        p12_password: None,
    }
}

/// The current certificate with this name.
pub fn issued<'a>(ca: &'a Ca, name: &str) -> &'a Entry {
    ca.entries
        .iter()
        .find(|e| e.place == Place::Issued && e.name == name)
        .unwrap()
}

pub fn by_serial<'a>(ca: &'a Ca, serial: &str) -> &'a Entry {
    ca.entries.iter().find(|e| e.serial == serial).unwrap()
}
