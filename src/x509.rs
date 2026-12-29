//! Reads certificates, requests and revocation lists, and checks
//! who has signed a certificate.

use crate::files;
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use openssl::{error::ErrorStack, pkey::PKey, x509::X509};
use sha2::{Digest, Sha256};
use std::path::Path;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::pem::Pem;
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

/// Fields of a certificate that the app shows or compares.
#[derive(Clone, Debug, PartialEq)]
pub struct Cert {
    /// The certificate itself in the binary form.
    pub der: Vec<u8>,
    /// Whom the certificate belongs to, and only the common name of it.
    pub subject: String,
    pub cn: String,
    /// Who has signed it.
    pub issuer: String,
    pub issuer_cn: String,
    pub serial: String,
    /// Seconds since 1970.
    pub not_before: i64,
    pub not_after: i64,
    /// Domains, addresses and emails.
    pub sans: Vec<String>,
    /// "Server", "Client" and other allowed uses.
    pub usages: Vec<&'static str>,
    pub is_ca: bool,
    /// Number of CA levels allowed below. None means no limit.
    pub path_len: Option<u32>,
    /// Type and size of the key for the user.
    pub key: String,
    /// Public key.
    pub spki: Vec<u8>,
    /// SHA-256 of the whole certificate.
    pub fingerprint: String,
    /// Identifier of its own key.
    ski: Option<Vec<u8>>,
    /// Identifier of the key that has signed it.
    aki: Option<Vec<u8>>,
    /// Serial number of the CA certificate that was used for signing.
    issuer_serial: Option<String>,
    /// The key may sign certificates.
    may_sign: bool,
    self_signed: bool,
}

impl Cert {
    /// Parses a certificate in the binary form (DER).
    pub fn parse(der: &[u8]) -> Result<Self> {
        let (_, c) = X509Certificate::from_der(der).map_err(|e| anyhow!("Bad certificate: {e}"))?;
        let mut out = Cert {
            der: der.to_vec(),
            subject: c.subject().to_string(),
            cn: cn_of(c.subject()),
            issuer: c.issuer().to_string(),
            issuer_cn: cn_of(c.issuer()),
            serial: serial_hex(c.raw_serial()),
            not_before: c.validity().not_before.timestamp(),
            not_after: c.validity().not_after.timestamp(),
            sans: Vec::new(),
            usages: Vec::new(),
            is_ca: false,
            path_len: None,
            key: key_name(c.public_key()),
            spki: c.public_key().raw.to_vec(),
            fingerprint: hex(&Sha256::digest(der), ":"),
            ski: None,
            aki: None,
            issuer_serial: None,
            // Without this extension every use is allowed.
            may_sign: true,
            self_signed: false,
        };
        for ext in c.extensions() {
            out.add_extension(ext.parsed_extension());
        }
        out.self_signed = out.names(&out) && out.signed_with(&out.spki);
        Ok(out)
    }

    /// Fills the fields that come from one extension.
    fn add_extension(&mut self, extension: &ParsedExtension) {
        match extension {
            ParsedExtension::BasicConstraints(limits) => {
                self.is_ca = limits.ca;
                self.path_len = limits.path_len_constraint;
            }
            ParsedExtension::KeyUsage(usage) => self.may_sign = usage.key_cert_sign(),
            ParsedExtension::SubjectAlternativeName(san) => {
                self.sans = san_list(&san.general_names);
            }
            ParsedExtension::ExtendedKeyUsage(usage) => {
                let all = [
                    (usage.server_auth, "Server"),
                    (usage.client_auth, "Client"),
                    (usage.code_signing, "Code signing"),
                    (usage.email_protection, "Email"),
                ];
                self.usages = all.into_iter().filter(|u| u.0).map(|u| u.1).collect();
            }
            ParsedExtension::SubjectKeyIdentifier(id) => self.ski = Some(id.0.to_vec()),
            ParsedExtension::AuthorityKeyIdentifier(id) => {
                self.aki = id.key_identifier.as_ref().map(|k| k.0.to_vec());
                self.issuer_serial = id.authority_cert_serial.map(serial_hex);
            }
            _ => {}
        }
    }

    /// Reads all certificates from a PEM or DER file.
    pub fn read_all(path: &Path) -> Result<Vec<Self>> {
        let data = files::read(path, files::CERT_LIMIT)?;
        let certs = pem_blocks(&data, &["CERTIFICATE"])
            .iter()
            .map(|der| Cert::parse(der))
            .collect::<Result<Vec<_>>>()
            .with_context(|| format!("Cannot read {}", path.display()))?;
        if !certs.is_empty() {
            return Ok(certs);
        }
        Ok(vec![Cert::parse(&data).with_context(|| {
            format!("No certificate in {}", path.display())
        })?])
    }

    /// Reads the first certificate from a file.
    pub fn read(path: &Path) -> Result<Self> {
        Ok(Self::read_all(path)?.remove(0))
    }

    /// Reads all certificates. A missing file means that there are none.
    pub fn read_existing(path: &Path) -> Result<Vec<Self>> {
        if path.exists() {
            Self::read_all(path)
        } else {
            Ok(Vec::new())
        }
    }

    /// True for a root CA: its own key has signed the certificate.
    pub fn is_self_signed(&self) -> bool {
        self.self_signed
    }

    /// Tells whether the key of `issuer` has signed this certificate.
    /// After renewal a CA has several certificates with one key.
    pub fn issued_by(&self, issuer: &Cert) -> bool {
        issuer.may_sign_certs() && self.names(issuer) && self.signed_with(&issuer.spki)
    }

    /// Tells whether the certificate allows its key to sign others.
    pub fn may_sign_certs(&self) -> bool {
        self.is_ca && self.may_sign
    }

    /// Tells whether the certificate names exactly the key of `issuer`, but this is not true.
    pub fn is_forged_for(&self, issuer: &Cert) -> bool {
        let same_key = match (&self.aki, &issuer.ski) {
            (Some(aki), Some(ski)) => aki == ski,
            _ => self.der == issuer.der,
        };
        same_key && self.names(issuer) && !self.issued_by(issuer)
    }

    /// Compares the text fields only. Anyone can write them.
    fn names(&self, issuer: &Cert) -> bool {
        self.issuer == issuer.subject
            && match (&self.aki, &issuer.ski) {
                (Some(aki), Some(ski)) => aki == ski,
                _ => true,
            }
    }

    /// Checks the signature with a public key.
    fn signed_with(&self, spki: &[u8]) -> bool {
        let check = || -> Result<bool, ErrorStack> {
            let key = PKey::public_key_from_der(spki)?;
            X509::from_der(&self.der)?.verify(&key)
        };
        check().unwrap_or(false)
    }

    /// The same for one certificate of the CA. Easy-RSA writes its serial number
    /// into everything it signs, and OpenSSL refuses any other certificate.
    pub fn issued_exactly_by(&self, issuer: &Cert) -> bool {
        self.issued_by(issuer)
            && self
                .issuer_serial
                .as_ref()
                .is_none_or(|serial| *serial == issuer.serial)
    }

    /// Certificate as text (PEM).
    pub fn pem(&self) -> String {
        pem("CERTIFICATE", &self.der)
    }

    /// Tells whether the certificate allows this use.
    fn is_for(&self, usage: &str) -> bool {
        self.usages.contains(&usage)
    }

    /// Type name for lists.
    pub fn kind(&self) -> String {
        match (self.is_for("Server"), self.is_for("Client")) {
            _ if self.is_ca => "CA".into(),
            (true, true) => "Server and client (HTTPS, VPN, mTLS)".into(),
            (true, false) => "Server (HTTPS)".into(),
            (false, true) => "Client (VPN, mTLS)".into(),
            _ if self.usages.is_empty() => "Other".into(),
            _ => self.usages.join(" + "),
        }
    }

    /// Plain explanation of where the certificate works.
    pub fn purpose(&self) -> String {
        let mut uses = Vec::new();
        if self.is_ca {
            uses.push("Signs other certificates");
        }
        if self.is_for("Server") {
            uses.push("Protects a server: HTTPS site, VPN server or API");
        }
        if self.is_for("Client") {
            uses.push("Confirms who connects: VPN user or mTLS client");
        }
        if self.is_for("Code signing") {
            uses.push("Signs programs");
        }
        if self.is_for("Email") {
            uses.push("Signs and encrypts email");
        }
        if uses.is_empty() {
            uses.push("Not limited to a special use");
        }
        uses.join("\n")
    }
}

/// Fields of a certificate signing request.
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub cn: String,
    pub subject: String,
    pub sans: Vec<String>,
    pub key: String,
    pub spki: Vec<u8>,
    pub der: Vec<u8>,
}

impl Request {
    /// Reads a request from a PEM or DER file.
    pub fn read(path: &Path) -> Result<Self> {
        let data = files::read(path, files::CERT_LIMIT)?;
        let der = pem_blocks(&data, &["CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"])
            .into_iter()
            .next()
            .unwrap_or(data);
        let (_, r) = X509CertificationRequest::from_der(&der)
            .map_err(|_| anyhow!("{} is not a certificate request", path.display()))?;
        let info = &r.certification_request_info;
        let mut sans = Vec::new();
        if let Some(exts) = r.requested_extensions() {
            for ext in exts {
                if let ParsedExtension::SubjectAlternativeName(san) = ext {
                    sans = san_list(&san.general_names);
                }
            }
        }
        Ok(Request {
            cn: cn_of(&info.subject),
            subject: info.subject.to_string(),
            sans,
            key: key_name(&info.subject_pki),
            spki: info.subject_pki.raw.to_vec(),
            der: der.clone(),
        })
    }

    /// Request as text (PEM).
    pub fn pem(&self) -> String {
        pem("CERTIFICATE REQUEST", &self.der)
    }
}

/// Reads the "next update" time of a CRL.
pub fn crl_next_update(path: &Path) -> Result<Option<i64>> {
    let data = files::read(path, files::LIST_LIMIT)?;
    let Some(der) = pem_blocks(&data, &["X509 CRL"]).into_iter().next() else {
        bail!("No CRL in {}", path.display());
    };
    let (_, crl) =
        CertificateRevocationList::from_der(&der).map_err(|e| anyhow!("Bad CRL: {e}"))?;
    Ok(crl.next_update().map(|t| t.timestamp()))
}

/// Decodes the text blocks with one of the labels.
fn pem_blocks(data: &[u8], labels: &[&str]) -> Vec<Vec<u8>> {
    Pem::iter_from_buffer(data)
        .filter_map(|p| p.ok())
        .filter(|p| labels.contains(&p.label.as_str()))
        .map(|p| p.contents)
        .collect()
}

/// Text block with a label.
fn pem(label: &str, der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Common name, or the whole subject if there is none.
fn cn_of(name: &X509Name) -> String {
    name.iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_owned)
        .unwrap_or_else(|| name.to_string())
}

/// Domains, addresses and emails as text.
fn san_list(names: &[GeneralName]) -> Vec<String> {
    names
        .iter()
        .map(|n| match n {
            GeneralName::DNSName(d) => d.to_string(),
            GeneralName::RFC822Name(m) => m.to_string(),
            GeneralName::IPAddress(b) => match b.len() {
                4 => std::net::Ipv4Addr::from(<[u8; 4]>::try_from(*b).unwrap()).to_string(),
                16 => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*b).unwrap()).to_string(),
                _ => hex(b, ":"),
            },
            other => other.to_string(),
        })
        .collect()
}

/// Formats a serial number the way index.txt does.
fn serial_hex(raw: &[u8]) -> String {
    let start = raw
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(raw.len().saturating_sub(1));
    hex(&raw[start..], "")
}

/// Bytes as hexadecimal numbers.
fn hex(bytes: &[u8], sep: &str) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(sep)
}

/// Key type and size for the user.
fn key_name(spki: &SubjectPublicKeyInfo) -> String {
    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => format!("RSA {}", rsa.key_size()),
        Ok(PublicKey::EC(_)) => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string())
                .unwrap_or_default();
            match curve.as_str() {
                "1.2.840.10045.3.1.7" => "ECDSA P-256".into(),
                "1.3.132.0.34" => "ECDSA P-384".into(),
                "1.3.132.0.35" => "ECDSA P-521".into(),
                _ => "ECDSA".into(),
            }
        }
        _ if spki.algorithm.algorithm.to_id_string() == "1.3.101.112" => "Ed25519".into(),
        _ => "Unknown".into(),
    }
}
