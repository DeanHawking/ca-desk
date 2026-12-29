//! Reads the folder of a CA from disk and describes it as [`Ca`].
//! Nothing is changed and no command is started.

use crate::clock::{DAY, now};
use crate::files::{self, is_exposed};
use crate::index::IndexRow;
use crate::model::{
    Ca, CaState, CertFile, DamagedRequest, EXPIRING_DAYS, Entry, KeyState, Origin, Pending, Place,
    Status,
};
use crate::state::{self, State};
use crate::vars::Vars;
use crate::x509::{Cert, Request, crl_next_update};
use anyhow::{Context, Result, bail};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Loads a CA. `dir` is a PKI or contains one in "pki".
pub fn load(dir: &Path) -> Result<Ca> {
    let (root, pki) = locate(dir)?;
    let cert = match pki.join("ca.crt") {
        p if p.is_file() => Some(Cert::read(&p)?),
        _ => None,
    };
    let request = Request::read(&pki.join("reqs/ca.req")).ok();
    let now = now();
    let state = match &cert {
        Some(c) if c.not_after <= now => CaState::Expired,
        Some(_) => CaState::Ready,
        None if request.is_some() => CaState::AwaitingSignature,
        None => bail!("There is no CA in {}", dir.display()),
    };
    let title = cert
        .as_ref()
        .map(|c| c.cn.clone())
        .or_else(|| request.as_ref().map(|r| r.cn.clone()))
        .unwrap_or_default();
    let entries = read_entries(&root, &pki, now)?;
    let (pending, damaged) = read_pending(&pki, &entries);
    let vars = [pki.join("vars"), root.join("vars")];
    let vars = vars.into_iter().find(|p| p.is_file());
    Ok(Ca {
        state,
        title,
        cert,
        request,
        key: key_state(&pki.join("private/ca.key")),
        crl_next: crl_next_update(&pki.join("crl.pem")).ok().flatten(),
        exposed_keys: list(&pki.join("private"), "key")
            .into_iter()
            .map(|(_, path)| path)
            .filter(|path| is_exposed(path))
            .collect(),
        pending,
        damaged,
        entries,
        parents: read_certs(&state::chain_file(&root)),
        previous: read_certs(&state::previous_file(&root)),
        settings: vars.as_deref().map(Vars::read).unwrap_or_default(),
        vars,
        root,
        pki,
    })
}

/// Reads a file of the app with certificates. A damaged one must not hide the CA.
fn read_certs(file: &Path) -> CertFile {
    match Cert::read_existing(file) {
        Ok(certs) => CertFile {
            certs,
            damaged: None,
        },
        Err(e) => CertFile {
            certs: Vec::new(),
            damaged: Some(format!("{e:#}")),
        },
    }
}

/// Opens the folder that the user has chosen. Each CA is added separately,
/// so the second value names the other CAs in the same folder.
pub fn open(dir: &Path) -> Result<(Ca, Vec<String>)> {
    let opened = load(dir);
    let own = opened.as_ref().ok().map(|ca| ca.pki.clone());
    let others = cas_inside(dir, own.as_deref());
    match opened {
        Ok(ca) => Ok((ca, others)),
        Err(_) if !others.is_empty() => bail!(
            "Each CA is added separately. Choose the folder of one of them: {}",
            others.join(", ")
        ),
        Err(e) => Err(e),
    }
}

/// Files of the CA that Easy-RSA and OpenSSL run or load as code.
/// Reading a CA does not touch them, but every command does.
pub fn code_files(ca: &Ca) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for dir in [&ca.pki, &ca.root] {
        for name in ["vars", "openssl-easyrsa.cnf"] {
            let path = dir.join(name);
            if path.exists() && !found.contains(&path) {
                found.push(path);
            }
        }
    }
    found
}

/// Names of folders with a CA directly inside `dir`, except the PKI `own`.
fn cas_inside(dir: &Path, own: Option<&Path>) -> Vec<String> {
    let Ok(read) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = read
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| {
            locate(path).is_ok_and(|(_, pki)| {
                Some(pki.as_path()) != own
                    && (pki.join("ca.crt").is_file() || pki.join("reqs/ca.req").is_file())
            })
        })
        .filter_map(|path| Some(path.file_name()?.to_string_lossy().into_owned()))
        .collect();
    names.sort();
    names
}

/// Tells whether the folder is inside a PKI, even if it does not exist yet.
pub fn is_inside_pki(dir: &Path) -> bool {
    dir.ancestors().any(looks_like_pki)
}

/// Every PKI has these two folders.
fn looks_like_pki(dir: &Path) -> bool {
    dir.join("private").is_dir() && dir.join("reqs").is_dir()
}

/// Looks whether the key exists and has a password.
pub fn key_state(file: &Path) -> KeyState {
    match files::read(file, files::CERT_LIMIT).map(Zeroizing::new) {
        Ok(data) if data.windows(9).any(|part| part == b"ENCRYPTED") => KeyState::Encrypted,
        Ok(_) => KeyState::Open,
        Err(_) => match std::fs::metadata(file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => KeyState::Missing,
            _ => KeyState::Unreadable,
        },
    }
}

/// Returns the directory of the CA and its PKI.
fn locate(dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let dir = dir
        .canonicalize()
        .with_context(|| format!("Cannot open {}", dir.display()))?;
    if looks_like_pki(&dir.join("pki")) {
        let pki = dir.join("pki");
        return Ok((dir, pki));
    }
    if looks_like_pki(&dir) {
        let root = match (dir.file_name(), dir.parent()) {
            (Some(name), Some(parent)) if name == "pki" => parent.to_path_buf(),
            _ => dir.clone(),
        };
        return Ok((root, dir));
    }
    bail!("{} is not an Easy-RSA directory", dir.display())
}

/// Reads the database of the CA and finds the file of each certificate. Newest first.
fn read_entries(root: &Path, pki: &Path, now: i64) -> Result<Vec<Entry>> {
    let index = pki.join("index.txt");
    let text = match index.exists() {
        true => String::from_utf8_lossy(&files::read(&index, files::LIST_LIMIT)?).into_owned(),
        false => String::new(),
    };
    let state = State::read(root);
    let mut files = CertFiles::read(pki);
    let mut entries: Vec<Entry> = text
        .lines()
        .filter_map(IndexRow::parse)
        .map(|row| read_entry(row, &mut files, &state, now))
        .collect();
    entries.reverse();
    Ok(entries)
}

/// Joins a record of the database with the certificate file, its key and the origin mark.
fn read_entry(row: IndexRow, files: &mut CertFiles, state: &State, now: i64) -> Entry {
    let (place, name, cert) = files.take(&row);
    let key = match place {
        Place::Issued => key_state(&files.pki.join(format!("private/{name}.key"))),
        _ => KeyState::Missing,
    };
    // A certificate without a key here can only come from a request.
    let imported = place == Place::Issued && !key.exists();
    let origin = state.origin(&row.serial);
    Entry {
        name,
        status: status(&row, place, now),
        not_after: row.not_after,
        revoked_at: row.revoked_at,
        reason: row.reason,
        cert,
        place,
        key,
        origin: origin.or(imported.then_some(Origin::Request)),
        serial: row.serial,
    }
}

/// Status of a certificate. Revocation is more important than dates.
fn status(row: &IndexRow, place: Place, now: i64) -> Status {
    if row.revoked {
        Status::Revoked
    } else if row.not_after <= now {
        Status::Expired
    } else if matches!(place, Place::Renewed | Place::Expired) {
        Status::Replaced
    } else if row.not_after - now <= EXPIRING_DAYS * DAY {
        Status::Expiring
    } else {
        Status::Valid
    }
}

/// Certificates of one folder: serial number, then file name and contents.
type Folder = HashMap<String, (String, Cert)>;

/// Certificate files of a PKI. The folder tells what can be done with a certificate.
struct CertFiles<'a> {
    pki: &'a Path,
    folders: [(Place, Folder); 3],
}

impl<'a> CertFiles<'a> {
    /// Reads all folders with certificates.
    fn read(pki: &'a Path) -> Self {
        CertFiles {
            pki,
            folders: [
                (Place::Issued, read_folder(&pki.join("issued"))),
                (Place::Renewed, read_folder(&pki.join("renewed/issued"))),
                (Place::Expired, read_folder(&pki.join("expired"))),
            ],
        }
    }

    /// Finds the certificate of a record: its folder, name and contents.
    fn take(&mut self, row: &IndexRow) -> (Place, String, Option<Cert>) {
        for (place, folder) in &mut self.folders {
            if let Some((name, cert)) = folder.remove(&row.serial) {
                return (*place, name, Some(cert));
            }
        }
        let cert = archived_cert(self.pki, &row.serial);
        // The index keeps letters like "é" as codes, the certificate does not.
        let name = cert.as_ref().map_or(&row.cn, |c| &c.cn).clone();
        (Place::Archive, name, cert)
    }
}

/// Reads the certificates of one folder. Damaged files are skipped.
fn read_folder(dir: &Path) -> Folder {
    list(dir, "crt")
        .into_iter()
        .filter_map(|(name, path)| {
            let cert = Cert::read(&path).ok()?;
            Some((cert.serial.clone(), (name, cert)))
        })
        .collect()
}

/// Copies that Easy-RSA keeps for history.
fn archived_cert(pki: &Path, serial: &str) -> Option<Cert> {
    [
        pki.join(format!("certs_by_serial/{serial}.pem")),
        pki.join(format!("revoked/certs_by_serial/{serial}.crt")),
    ]
    .iter()
    .filter(|p| p.is_file())
    .find_map(|p| Cert::read(p).ok())
}

/// Requests without a certificate in the "issued" folder: good and damaged ones.
fn read_pending(pki: &Path, entries: &[Entry]) -> (Vec<Pending>, Vec<DamagedRequest>) {
    let revoked: HashSet<&[u8]> = entries
        .iter()
        .filter(|e| e.status == Status::Revoked)
        .filter_map(|e| Some(e.cert.as_ref()?.spki.as_slice()))
        .collect();
    let mut files = list(&pki.join("reqs"), "req");
    files.retain(|(name, _)| name != "ca" && !pki.join(format!("issued/{name}.crt")).exists());
    files.sort();

    let (mut pending, mut damaged) = (Vec::new(), Vec::new());
    for (name, path) in files {
        let key = key_state(&pki.join(format!("private/{name}.key")));
        match Request::read(&path) {
            Ok(request) => pending.push(Pending {
                revoked_key: revoked.contains(request.spki.as_slice()),
                key,
                request,
                name,
            }),
            Err(e) => damaged.push(DamagedRequest {
                problem: format!("{e:#}"),
                key,
                name,
            }),
        }
    }
    (pending, damaged)
}

/// Files with the extension: name without it and the path.
fn list(dir: &Path, ext: &str) -> Vec<(String, PathBuf)> {
    let Ok(read) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    read.filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension().is_some_and(|e| e == ext))
        .filter_map(|p| Some((p.file_stem()?.to_str()?.to_owned(), p)))
        .collect()
}
