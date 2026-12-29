//! Trust, damaged files, access rights and actions at the same time.
#![allow(clippy::disallowed_methods)]

mod common;

use ca_desk::easyrsa::EasyRsa;
use ca_desk::family::{self, Problem};
use ca_desk::model::Gap;
use ca_desk::ops::*;
use ca_desk::store;
use ca_desk::x509::Cert;
use common::*;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

/// Root and an intermediate CA.
fn two() -> Lab {
    let lab = Lab::new();
    run(lab.new_ca("root", false, None)).unwrap();
    run(lab.new_ca("sub", true, None)).unwrap();
    run(lab.sign_ca("root", "sub", 0, None)).unwrap();
    lab
}

/// Changes one bit from the end: 1 is the signature.
fn damage(cert: &Cert, from_end: usize) -> Vec<u8> {
    let mut der = cert.der.clone();
    let at = der.len() - from_end;
    der[at] ^= 1;
    der
}

fn install(lab: &Lab, file: &Path, known: &[&str]) -> InstallCaCert {
    InstallCaCert {
        ca: lab.load("sub"),
        file: file.into(),
        known: known.iter().map(|name| lab.load(name)).collect(),
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
}

#[test]
fn signatures_of_all_key_types_are_checked() {
    for algo in KeyAlgo::ALL {
        let lab = Lab::new();
        run(NewCa {
            algo,
            ..lab.new_ca("ca", false, None)
        })
        .unwrap();
        run(client(lab.load("ca"), "web")).unwrap();
        let ca = lab.load("ca");
        let root = ca.cert.clone().unwrap();
        let web = issued(&ca, "web").cert.clone().unwrap();
        assert!(root.is_self_signed() && web.issued_by(&root), "{algo:?}");
        let bad = Cert::parse(&damage(&web, 1)).unwrap();
        assert!(!bad.issued_by(&root) && bad.is_forged_for(&root));
        let bad = Cert::parse(&damage(&root, 1)).unwrap();
        assert!(!bad.is_self_signed() && bad.is_forged_for(&bad));
    }
}

/// A change of any signed byte is noticed, not only of the signature.
#[test]
fn every_byte_is_signed() {
    let lab = two();
    let root = lab.load("root").cert.clone().unwrap();
    let sub = lab.load("sub").cert.clone().unwrap();
    for at in 0..sub.der.len() {
        let mut der = sub.der.clone();
        der[at] ^= 1;
        if let Ok(cert) = Cert::parse(&der) {
            assert!(!cert.issued_by(&root), "byte {at}");
        }
    }
}

#[test]
fn forged_ca_certificate_is_not_installed() {
    let lab = two();
    let good = lab.load("sub").cert.clone().unwrap();
    let file = lab.dir("signed.crt");
    std::fs::write(&file, damage(&good, 1)).unwrap();
    std::fs::remove_file(lab.load("sub").ca_cert_file()).unwrap();
    // The parent is in the list, or only in the chain file.
    for known in [&["root"][..], &[]] {
        assert!(error(install(&lab, &file, known)).contains("signature of \"Test sub\" is wrong"));
    }
    assert!(lab.load("sub").cert.is_none());

    // Without the parent there is nothing to check with, and the user is told.
    std::fs::remove_dir_all(lab.dir("sub/.ca-desk")).unwrap();
    std::fs::write(&file, good.pem()).unwrap();
    assert!(!run(install(&lab, &file, &[])).unwrap());
    assert!(run(install(&lab, &file, &["root"])).unwrap());
}

/// Somebody replaced the certificate in the folder.
#[test]
fn ca_with_a_wrong_signature_does_not_work() {
    let lab = two();
    let sub = lab.load("sub");
    std::fs::write(sub.ca_cert_file(), damage(sub.cert.as_ref().unwrap(), 1)).unwrap();
    let cas = [lab.load("root"), lab.load("sub")];
    assert_eq!(family::parent(&cas[1], &cas), None);
    let wrong = |name: &str| Some(Problem::WrongSignature(name.into()));
    assert_eq!(family::problem(&cas[1], &cas), wrong("Test sub"));
    assert!(error(client(lab.load("sub"), "web")).contains("is wrong"));

    let root = lab.load("root");
    std::fs::write(root.ca_cert_file(), damage(root.cert.as_ref().unwrap(), 1)).unwrap();
    let cas = [lab.load("root")];
    assert_eq!(family::problem(&cas[0], &cas), wrong("Test root"));
    assert!(error(client(lab.load("root"), "web")).contains("is wrong"));
}

/// A CA with the same names but another key is not a parent.
#[test]
fn same_names_with_another_key() {
    let lab = two();
    run(NewCa {
        cn: "Test root".into(),
        ..lab.new_ca("fake", false, None)
    })
    .unwrap();
    let cas = [lab.load("fake"), lab.load("sub")];
    assert_eq!(family::parent(&cas[1], &cas), None);
}

/// Signs a request with OpenSSL, which allows what Easy-RSA does not.
fn sign_by_hand(lab: &Lab, parent: &str, extensions: &str, days: &str) -> std::path::PathBuf {
    let (ca, file) = (lab.load(parent), lab.dir("by-hand.crt"));
    let ext = lab.dir("ext");
    std::fs::write(
        &ext,
        format!("subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n{extensions}\n"),
    )
    .unwrap();
    openssl(&[
        "x509",
        "-req",
        "-in",
        path(&lab.dir("sub/pki/reqs/ca.req")),
        "-CA",
        path(&ca.ca_cert_file()),
        "-CAkey",
        path(&ca.ca_key()),
        "-days",
        days,
        "-set_serial",
        "77",
        "-extfile",
        path(&ext),
        "-out",
        path(&file),
    ]);
    file
}

#[test]
fn limits_of_the_parents_are_checked() {
    let lab = two();
    // "mid" may not have CAs below it.
    run(lab.new_ca("mid", true, None)).unwrap();
    run(lab.sign_ca("root", "mid", 0, None)).unwrap();
    std::fs::remove_file(lab.load("sub").ca_cert_file()).unwrap();
    let ca = "basicConstraints=critical,CA:TRUE\nkeyUsage=";
    let file = sign_by_hand(&lab, "mid", &format!("{ca}keyCertSign,cRLSign"), "100");
    let result = error(install(&lab, &file, &["root", "mid"]));
    assert!(result.contains("does not allow so many"), "{result}");

    // A CA whose key may not sign certificates.
    let file = sign_by_hand(&lab, "root", &format!("{ca}digitalSignature"), "100");
    assert!(error(install(&lab, &file, &["root"])).contains("does not allow signing"));

    // An ordinary certificate.
    let file = sign_by_hand(&lab, "root", "basicConstraints=CA:FALSE", "200");
    assert!(error(install(&lab, &file, &["root"])).contains("not a CA certificate"));
}

/// Viewing somebody's folder must not start any code from it.
#[test]
fn viewing_runs_nothing() {
    let lab = Lab::with_ca();
    let mark = lab.dir("marker");
    let code = format!("echo x > '{}'\n", mark.display());
    std::fs::write(lab.dir("ca/pki/vars"), code).unwrap();
    let (ca, _) = store::open(&lab.dir("ca")).unwrap();
    store::load(&lab.dir("ca")).unwrap();
    assert!(!mark.exists());
    // The app asks about this file, because the first command runs it.
    assert!(store::code_files(&ca).contains(&ca.pki.join("vars")));
    run(request(lab.load("ca"), "web")).unwrap();
    assert!(mark.exists());
}

#[test]
fn exposed_keys_are_found_and_fixed() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    let ca = lab.load("ca");
    assert!(ca.exposed_keys.is_empty());
    for file in [ca.ca_key(), ca.key_file("web")] {
        assert_eq!(mode(&file), 0o600);
        set_mode(&file, 0o640);
    }
    assert_eq!(lab.load("ca").exposed_keys.len(), 2);
    run(ProtectKeys { ca: lab.load("ca") }).unwrap();
    assert!(lab.load("ca").exposed_keys.is_empty());
    for folder in ["ca", "ca/pki", "ca/pki/private"] {
        assert_eq!(mode(&lab.dir(folder)), 0o700);
    }
}

/// The key goes to the chosen folder, not to where a link points.
#[test]
fn export_does_not_follow_links() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    let ca = lab.load("ca");
    let (out, victim) = (lab.dir("out"), lab.dir("victim"));
    std::fs::create_dir(&out).unwrap();
    std::fs::write(&victim, "old").unwrap();
    symlink(&victim, out.join("web.key")).unwrap();
    let files = || export(ca.clone(), issued(&ca, "web"), ExportFormat::Pem, &out);
    assert!(error(files()).contains("already exists"));
    run(Export {
        replace: true,
        ..files()
    })
    .unwrap();
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "old");
    assert!(!out.join("web.key").is_symlink());
    assert_eq!(mode(&out.join("web.key")), 0o600);
    // The same files again are not a conflict.
    run(files()).unwrap();
}

#[test]
fn failed_export_leaves_nothing() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    let ca = lab.load("ca");
    let out = lab.dir("out");
    std::fs::create_dir_all(out.join("web.key")).unwrap();
    let files = Export {
        replace: true,
        ..export(ca.clone(), issued(&ca, "web"), ExportFormat::Pem, &out)
    };
    assert!(error(files).contains("is a folder"));
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1);
}

#[test]
fn damaged_chain_is_reported() {
    let lab = two();
    run(client(lab.load("sub"), "web")).unwrap();
    let file = lab.load("sub").chain_file();
    let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(&file, broken).unwrap();
    let ca = lab.load("sub");
    let (_, gap) = ca.chain([]);
    assert!(
        matches!(&gap, Some(Gap::Damaged(e)) if e.contains("chain.pem")),
        "{gap:?}"
    );
    let out = lab.dir("out");
    std::fs::create_dir(&out).unwrap();
    for format in [ExportFormat::Pem, ExportFormat::Kubernetes] {
        let files = export(ca.clone(), issued(&ca, "web"), format, &out);
        assert!(error(files).contains("chain.pem"));
    }
    // The open parent has the same certificate.
    let files = export(ca.clone(), issued(&ca, "web"), ExportFormat::Pem, &out);
    run(Export {
        known: vec![lab.load("root")],
        ..files
    })
    .unwrap();

    // A new installation writes a good file and keeps the damaged one.
    let copy = lab.dir("again.crt");
    let all = ca.cert.as_ref().unwrap().pem() + &lab.load("root").cert.as_ref().unwrap().pem();
    std::fs::write(&copy, all).unwrap();
    assert!(run(install(&lab, &copy, &[])).unwrap());
    assert_eq!(lab.load("sub").chain([]).1, None);
    let kept = std::fs::read_to_string(file.with_extension("pem.broken")).unwrap();
    assert_eq!(kept, broken);
}

/// Without a lock Easy-RSA loses records of the database here.
#[test]
fn actions_at_the_same_time() {
    let lab = Lab::with_ca();
    let ca = lab.load("ca");
    std::thread::scope(|scope| {
        for i in 0..8 {
            let ca = ca.clone();
            scope.spawn(move || run(client(ca, &format!("web{i}"))).unwrap());
        }
    });
    let ca = lab.load("ca");
    assert_eq!(ca.entries.len(), 8);
    assert!(ca.entries.iter().all(|e| e.origin.is_some()));
}

/// The lock does not stop a terminal, so the result is checked too.
#[test]
fn lost_database_record_is_reported() {
    let lab = Lab::with_ca();
    let ca = lab.load("ca");
    // This Easy-RSA works, and then "another program" restores the old database.
    let real = EasyRsa::find().unwrap();
    let script = lab.dir("easyrsa");
    let index = ca.pki.join("index.txt");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\n# revoke-issued\n'{}' \"$@\" || exit 1\n: > '{}'\n",
            real.path().display(),
            index.display()
        ),
    )
    .unwrap();
    set_mode(&script, 0o755);
    let fake = EasyRsa::at(&script).unwrap();
    let result = client(ca.clone(), "web").execute(&fake);
    let text = format!("{:#}", result.unwrap_err());
    assert!(text.contains("not in the database"), "{text}");
}

#[test]
fn junk_files_do_not_stop_the_app() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    let issued = lab.dir("ca/pki/issued");
    let big = std::fs::File::create(issued.join("big.crt")).unwrap();
    big.set_len(2_000_000_000).unwrap();
    for (name, junk) in [
        ("a", vec![0x30; 100_000]),
        ("b", vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff]),
        ("c", b"-----BEGIN CERTIFICATE-----\n".repeat(1000)),
        ("d", Vec::new()),
    ] {
        std::fs::write(issued.join(format!("{name}.crt")), junk).unwrap();
    }
    assert_eq!(lab.load("ca").entries.len(), 1);
}

/// A form may stay open while somebody works in the terminal.
#[test]
fn old_data_of_an_open_form_is_not_trusted() {
    let lab = Lab::with_ca();
    run(request(lab.load("ca"), "bob")).unwrap();
    let csr = lab.dir("bob.csr");
    std::fs::copy(lab.load("ca").request_file("bob"), &csr).unwrap();
    run(sign(lab.load("ca"), "bob")).unwrap();
    // Another request with the same key waits for a signature.
    std::fs::copy(&csr, lab.load("ca").request_file("copy")).unwrap();
    let old = lab.load("ca");
    assert!(!old.pending[0].revoked_key);
    run(revoke(lab.load("ca"), issued(&old, "bob"))).unwrap();

    assert!(error(sign(old.clone(), "copy")).contains("was revoked"));
    let import = ImportRequest {
        ca: old,
        file: csr,
        name: "again".into(),
    };
    assert!(error(import).contains("was revoked"));
    let ca = lab.load("ca");
    assert!(!ca.entries.iter().any(|e| e.status.is_live()));
}

/// The same for a CA that its parent has revoked.
#[test]
fn old_data_of_the_parent_is_not_trusted() {
    let lab = two();
    run(lab.new_ca("late", true, None)).unwrap();
    run(lab.sign_ca("root", "late", 0, None)).unwrap();
    std::fs::remove_file(lab.load("late").ca_cert_file()).unwrap();
    let late = lab.sign_ca("root", "late", 0, None);
    let form = SignCa {
        name: "late-2".into(),
        ..late
    };
    let root = lab.load("root");
    run(revoke(root.clone(), issued(&root, "late"))).unwrap();
    assert!(error(form).contains("has revoked this CA"));
}

/// Another CA in the same folder is not the one that the user has chosen.
#[test]
fn replaced_ca_is_noticed() {
    let lab = Lab::with_ca();
    let old = lab.load("ca");
    std::fs::remove_dir_all(lab.dir("ca")).unwrap();
    run(lab.new_ca("ca", false, None)).unwrap();
    assert!(error(client(old, "web")).contains("replaced by another program"));
    assert!(lab.load("ca").entries.is_empty());
}
