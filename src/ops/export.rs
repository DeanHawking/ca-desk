//! Saves a certificate with its chain and key to a folder:
//! as PEM files, for Kubernetes or as one .p12 file.

use super::{Operation, check_current, refresh, refresh_known};
use crate::easyrsa::{EasyRsa, Secret, check_key_password};
use crate::files::{self, NewFile};
use crate::model::{Ca, Entry, Gap, KeyState};
use crate::x509::Cert;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Sets of files that the app can export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Pem,
    Kubernetes,
    Pkcs12,
}

impl ExportFormat {
    /// Choices in the order of the form.
    pub const ALL: [ExportFormat; 3] = [Self::Pem, Self::Kubernetes, Self::Pkcs12];

    /// Name in the form.
    pub fn label(self) -> &'static str {
        match self {
            Self::Pem => "PEM files",
            Self::Kubernetes => "Kubernetes, Vault",
            Self::Pkcs12 => "PKCS#12 (.p12)",
        }
    }

    /// Explanation under the name.
    pub fn hint(self) -> &'static str {
        match self {
            Self::Pem => "Separate files: certificate, chain and key",
            Self::Kubernetes => "tls.crt with the chain, tls.key and ca.crt",
            Self::Pkcs12 => "One file for browsers and Windows",
        }
    }

    /// PEM files are useful without the key too.
    pub fn needs_key(self) -> bool {
        self != Self::Pem
    }
}

/// Writes a certificate, its chain and key into a folder.
pub struct Export {
    pub ca: Arc<Ca>,
    /// All CAs that may be in the chain.
    pub known: Vec<Arc<Ca>>,
    pub entry: Entry,
    pub format: ExportFormat,
    pub dir: PathBuf,
    /// Allows replacing files from an earlier export.
    pub replace: bool,
    pub key_password: Option<Secret>,
    pub p12_password: Option<Secret>,
}

/// File ready to be written.
struct File {
    name: String,
    /// May be a private key, so it is wiped from memory.
    data: Zeroizing<Vec<u8>>,
    mode: u32,
}

impl File {
    /// File that anyone may read.
    fn public(name: impl Into<String>, text: String) -> Self {
        File {
            name: name.into(),
            data: Zeroizing::new(text.into_bytes()),
            mode: files::PUBLIC,
        }
    }

    /// File for the owner only.
    fn private(name: impl Into<String>, data: Zeroizing<Vec<u8>>) -> Self {
        File {
            name: name.into(),
            data,
            mode: files::PRIVATE,
        }
    }
}

impl Operation for Export {
    /// Paths of the written files.
    type Output = Vec<PathBuf>;

    fn refresh(&mut self) -> Result<()> {
        refresh_known(&mut self.known);
        refresh(&mut self.ca)
    }

    fn run(&self, easyrsa: &EasyRsa) -> Result<Vec<PathBuf>> {
        check_current(&self.ca, &self.entry)?;
        if self.format.needs_key() && !self.entry.key.exists() {
            bail!("The private key is not in this CA");
        }
        let files = match self.format {
            ExportFormat::Pem => self.pem()?,
            ExportFormat::Kubernetes => self.kubernetes()?,
            ExportFormat::Pkcs12 => {
                // Checked before Easy-RSA asks for work that may be useless.
                if self.dir.join(self.p12_name()).exists() && !self.replace {
                    bail!(exists(&self.p12_name()));
                }
                self.pkcs12(easyrsa)?
            }
        };
        let paths: Vec<PathBuf> = files.iter().map(|f| self.dir.join(&f.name)).collect();
        let mut new = Vec::new();
        for (file, path) in files.iter().zip(&paths) {
            if !self.replace && path.exists() {
                // The same text, such as the chain of the same CA, is not a conflict.
                let old = files::read(path, files::CERT_LIMIT).map(Zeroizing::new);
                if !old.is_ok_and(|old| *old == *file.data) {
                    bail!(exists(&file.name));
                }
                if file.mode == files::PRIVATE && files::is_exposed(path) {
                    files::protect(path)?;
                }
                continue;
            }
            new.push(NewFile {
                path: path.clone(),
                data: &file.data,
                mode: file.mode,
            });
        }
        files::write_set(&new, self.replace)?;
        Ok(paths)
    }

    fn changes(&self) -> Vec<PathBuf> {
        match self.format {
            // Easy-RSA makes this file inside the CA.
            ExportFormat::Pkcs12 => vec![self.ca.pki.clone()],
            _ => Vec::new(),
        }
    }
}

/// Reads a file with a private key. The data is wiped from memory after use.
fn read_secret(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    files::read(path, files::CERT_LIMIT).map(Zeroizing::new)
}

/// Error text for a file that is already in the folder.
fn exists(name: &str) -> String {
    format!(
        "{name} already exists in this folder. Turn on \"Replace existing files\" or choose another folder"
    )
}

impl Export {
    /// Certificate to export.
    fn cert(&self) -> Result<&Cert> {
        self.entry
            .cert
            .as_ref()
            .context("The certificate file is missing")
    }

    /// Its private key, as it is in the CA.
    fn key(&self) -> Result<Zeroizing<Vec<u8>>> {
        read_secret(&self.ca.key_file(&self.entry.name))
    }

    /// Certificate with intermediate CAs, all CAs, and why the root is not reached.
    fn chains(&self) -> Result<(String, String, Option<Gap>)> {
        let (chain, gap) = self
            .ca
            .chain_for(self.cert()?, self.known.iter().map(|c| &**c));
        // Clients already have the root, so servers do not send it.
        let full = std::iter::once(self.cert()?)
            .chain(chain.iter().filter(|c| !c.is_self_signed()))
            .map(Cert::pem)
            .collect();
        Ok((full, chain.iter().map(Cert::pem).collect(), gap))
    }

    /// Certificate, two chains and the key, if it is here.
    fn pem(&self) -> Result<Vec<File>> {
        let name = &self.entry.name;
        let (full, cas, gap) = self.chains()?;
        // An unknown parent is not a mistake here: the certificate itself is good.
        if let Some(gap) = gap.filter(|gap| *gap != Gap::Unknown) {
            bail!(gap.text());
        }
        let mut files = vec![
            File::public(format!("{name}.crt"), self.cert()?.pem()),
            File::public(format!("{name}-fullchain.crt"), full),
            File::public("ca-chain.crt", cas),
        ];
        if self.entry.key.exists() {
            files.push(File::private(format!("{name}.key"), self.key()?));
        }
        Ok(files)
    }

    /// Files with the names that a Kubernetes secret has.
    fn kubernetes(&self) -> Result<Vec<File>> {
        if self.entry.key == KeyState::Encrypted {
            bail!("The private key has a password. Kubernetes needs a key without one");
        }
        let (full, cas, gap) = self.chains()?;
        if let Some(gap) = gap {
            bail!(gap.text());
        }
        Ok(vec![
            File::public("tls.crt", full),
            File::private("tls.key", self.key()?),
            File::public("ca.crt", cas),
        ])
    }

    /// Name of the .p12 file.
    fn p12_name(&self) -> String {
        format!("{}.p12", self.entry.name)
    }

    /// Easy-RSA makes the file inside the CA, then it moves to the chosen folder.
    fn pkcs12(&self, easyrsa: &EasyRsa) -> Result<Vec<File>> {
        let name = &self.entry.name;
        // Easy-RSA always takes the current certificate of the CA.
        let current = self
            .ca
            .cert
            .as_ref()
            .context("The CA certificate is missing")?;
        if !self.cert()?.issued_exactly_by(current) {
            bail!(
                "This certificate is older than the current CA certificate. Renew it before the export to .p12"
            );
        }
        check_key_password(
            &self.ca,
            &self.ca.key_file(name),
            self.key_password.as_ref(),
        )?;
        let made = self.ca.pki.join(format!("private/{name}.p12"));
        // The user may have made the same files in the terminal.
        let mut before = Vec::new();
        for path in files::p12_copies(&self.ca.pki, name)
            .into_iter()
            .chain([made.clone()])
        {
            let data = match path.exists() {
                true => Some(read_secret(&path)?),
                false => None,
            };
            before.push((path, data));
        }
        let result = easyrsa
            .call(&self.ca)
            .passin(self.key_password.as_ref())
            .passout(self.p12_password.as_ref())
            .run(&["export-p12", name])
            .and_then(|_| read_secret(&made));
        // The CA gets its earlier state back, also after an error.
        for (path, data) in before {
            match data {
                Some(data) => files::write(&path, &data, files::PRIVATE)?,
                None => files::remove(&path)?,
            }
        }
        Ok(vec![File::private(self.p12_name(), result?)])
    }
}
