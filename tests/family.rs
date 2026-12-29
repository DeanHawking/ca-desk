//! Links between a root CA and the CAs below it.
#![allow(clippy::disallowed_methods)]

mod common;

use ca_desk::easyrsa::EasyRsa;
use ca_desk::family::{self, Problem};
use ca_desk::model::{Ca, KeyState, Status};
use ca_desk::ops::*;
use common::*;
use std::sync::Arc;

/// Root, two CAs below it and one more level: root > upper > lower, root > other.
fn lab() -> Lab {
    let lab = Lab::new();
    for (name, sub) in [
        ("lower", true),
        ("upper", true),
        ("root", false),
        ("other", true),
    ] {
        run(lab.new_ca(name, sub, None)).unwrap();
    }
    run(lab.sign_ca("root", "upper", 1, None)).unwrap();
    run(SignCa {
        days: 900,
        ..lab.sign_ca("upper", "lower", 0, None)
    })
    .unwrap();
    run(lab.sign_ca("root", "other", 0, None)).unwrap();
    lab
}

fn all(lab: &Lab) -> Vec<Arc<Ca>> {
    ["lower", "upper", "root", "other"]
        .map(|n| lab.load(n))
        .into()
}

fn problem(lab: &Lab, name: &str) -> Option<Problem> {
    family::problem(&lab.load(name), &all(lab))
}

#[test]
fn order_and_depth() {
    let lab = lab();
    run(lab.new_ca("alone", false, None)).unwrap();
    run(lab.new_ca("waiting", true, None)).unwrap();
    let mut cas = all(&lab);
    cas.extend(["alone", "waiting"].map(|n| lab.load(n)));
    let shown: Vec<(String, usize)> = family::tree(&cas)
        .into_iter()
        .map(|(i, depth)| (cas[i].title.clone(), depth))
        .collect();
    let expected = [
        ("Test root", 0),
        ("Test upper", 1),
        ("Test lower", 2),
        ("Test other", 1),
        ("Test alone", 0),
        ("Test waiting", 0),
    ];
    assert_eq!(shown, expected.map(|(n, d)| (n.to_owned(), d)));

    // Without the parent in the list a CA stands at the top.
    let some = [lab.load("lower"), lab.load("root")];
    assert_eq!(family::tree(&some), [(0, 0), (1, 0)]);
}

#[test]
fn same_names_are_not_mixed() {
    let lab = Lab::new();
    for dir in ["one", "two"] {
        run(NewCa {
            cn: "Same Root".into(),
            ..lab.new_ca(dir, false, None)
        })
        .unwrap();
    }
    run(lab.new_ca("sub", true, None)).unwrap();
    run(lab.sign_ca("two", "sub", 0, None)).unwrap();
    let cas = [lab.load("one"), lab.load("two"), lab.load("sub")];
    assert_eq!(family::tree(&cas), [(0, 0), (1, 0), (2, 1)]);
    assert_eq!(family::parent(&cas[2], &cas), Some(1));
    // A copy of a folder does not hide any of the two.
    let copies = [lab.load("two"), lab.load("two"), lab.load("sub")];
    assert_eq!(family::tree(&copies).len(), 3);
}

/// Revoking a CA stops everything below it.
#[test]
fn revocation_reaches_all_levels() {
    let lab = lab();
    assert_eq!(problem(&lab, "lower"), None);
    let root = lab.load("root");
    run(revoke(root.clone(), issued(&root, "upper"))).unwrap();
    assert_eq!(problem(&lab, "upper"), Some(Problem::Revoked));
    assert_eq!(
        problem(&lab, "lower"),
        Some(Problem::ParentRevoked("Test upper".into()))
    );
    assert_eq!(problem(&lab, "other"), None);

    // Such a CA cannot sign new ones.
    run(lab.new_ca("late", true, None)).unwrap();
    let late = SignCa {
        known: all(&lab),
        ..lab.sign_ca("upper", "late", 0, None)
    };
    assert!(error(late).contains("revoked"));
}

/// Such certificates would work nowhere. The parent may change while the form is open.
#[test]
fn revoked_ca_issues_nothing() {
    let lab = lab();
    for ca in ["upper", "lower"] {
        run(client(lab.load(ca), "web")).unwrap();
        run(request(lab.load(ca), "app")).unwrap();
    }
    let old = all(&lab);
    let root = lab.load("root");
    run(revoke(root.clone(), issued(&root, "upper"))).unwrap();

    // The second CA is below the revoked one.
    for (ca, reason) in [("upper", "has revoked this CA"), ("lower", "was revoked")] {
        let load = || (lab.load(ca), old.clone());
        let (ca, known) = load();
        let create = NewCertificate {
            known,
            ..client(ca, "new")
        };
        let (ca, known) = load();
        let again = Renew {
            known,
            ..renew(ca, "web", 50)
        };
        let (ca, known) = load();
        let approve = SignRequest {
            known,
            ..sign(ca, "app")
        };
        for text in [error(create), error(again), error(approve)] {
            assert!(
                text.contains("cannot issue") && text.contains(reason),
                "{text}"
            );
        }
        // Revoking still works.
        let (ca, _) = load();
        assert_eq!((ca.entries.iter().filter(|e| !e.is_ca())).count(), 1);
        run(revoke(ca.clone(), issued(&ca, "web"))).unwrap();
    }
    // The other branch is not affected.
    run(NewCertificate {
        known: all(&lab),
        ..client(lab.load("other"), "web")
    })
    .unwrap();
}

/// The limit of a higher CA works even if a lower one has none.
#[test]
fn level_limit_of_the_whole_chain() {
    let lab = Lab::with_ca();
    run(lab.new_ca("sub", true, None)).unwrap();
    run(lab.new_ca("deep", true, None)).unwrap();
    run(lab.sign_ca("ca", "sub", 1, None)).unwrap();
    assert_eq!(lab.load("sub").max_child_levels(), Some(0));
    // The certificate of "deep" has no limit of its own, as if made elsewhere.
    let (sub, deep) = (lab.load("sub"), lab.load("deep"));
    let ext = lab.dir("ext.cnf");
    std::fs::write(
        &ext,
        "basicConstraints=CA:TRUE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n",
    )
    .unwrap();
    openssl(&[
        "x509",
        "-req",
        "-in",
        path(&deep.pki.join("reqs/ca.req")),
        "-CA",
        path(&sub.ca_cert_file()),
        "-CAkey",
        path(&sub.ca_key()),
        "-CAcreateserial",
        "-days",
        "100",
        "-extfile",
        path(&ext),
        "-out",
        path(&lab.dir("deep.crt")),
    ]);
    let parents = std::fs::read_to_string(sub.ca_cert_file()).unwrap();
    let root = std::fs::read_to_string(lab.load("ca").ca_cert_file()).unwrap();
    let own = std::fs::read_to_string(lab.dir("deep.crt")).unwrap();
    std::fs::write(lab.dir("bundle.crt"), own + &parents + &root).unwrap();
    run(InstallCaCert {
        ca: deep,
        file: lab.dir("bundle.crt"),
        known: Vec::new(),
    })
    .unwrap();
    assert_eq!(lab.load("deep").max_child_levels(), None);
}

fn renew_ca(lab: &Lab, name: &str, days: u32) -> RenewCa {
    RenewCa {
        ca: lab.load(name),
        days,
        password: None,
        known: all(lab),
    }
}

/// Certificates issued before and after the renewal of a CA work with OpenSSL.
#[test]
fn renewed_ca() {
    let lab = lab();
    run(client(lab.load("lower"), "web")).unwrap();
    run(client(lab.load("upper"), "old")).unwrap();
    let old = lab.load("upper").cert.clone().unwrap();
    assert!(error(renew_ca(&lab, "upper", 500)).contains("Enter more days"));
    assert!(error(renew_ca(&lab, "upper", 9000)).contains("outlive"));
    assert!(error(renew_ca(&lab, "root", 100)).contains("not in the list"));
    assert!(lab.load("root").pending.is_empty());

    run(renew_ca(&lab, "upper", 2000)).unwrap();
    let upper = lab.load("upper");
    let new = upper.cert.as_ref().unwrap();
    assert_eq!((&new.spki, new.path_len), (&old.spki, Some(1)));
    assert!(new.not_after > old.not_after);
    assert!(upper.can_sign());
    let root = lab.load("root");
    assert_eq!(issued(&root, "upper-2").cert.as_ref(), Some(new));
    assert_eq!(issued(&root, "upper").status, Status::Valid);
    assert_eq!(problem(&lab, "lower"), None);

    // Certificates of both generations pass the check of OpenSSL after the export.
    run(client(lab.load("upper"), "young")).unwrap();
    let check = |ca: &str, name: &str| {
        let out = tempfile::tempdir().unwrap();
        let ca = lab.load(ca);
        let known = all(&lab);
        run(Export {
            known,
            ..export(
                ca.clone(),
                issued(&ca, name),
                ExportFormat::Kubernetes,
                out.path(),
            )
        })
        .unwrap();
        let cert = out.path().join("tls.crt");
        let root = lab.load("root").ca_cert_file();
        openssl(&[
            "verify",
            "-CAfile",
            path(&root),
            "-untrusted",
            path(&cert),
            path(&cert),
        ]);
    };
    check("upper", "old");
    check("upper", "young");
    check("lower", "web");
    // The CA below still needs the old certificate and has it, even when it is alone.
    let (chain, gap) = lab.load("lower").chain([]);
    assert_eq!(gap, None);
    assert_eq!(chain[1], old);

    // Easy-RSA would put the wrong CA certificate into this file.
    let ca = lab.load("upper");
    let out = tempfile::tempdir().unwrap();
    let p12 = |name: &str| Export {
        p12_password: Some(secret("p12-password")),
        ..export(
            ca.clone(),
            issued(&ca, name),
            ExportFormat::Pkcs12,
            out.path(),
        )
    };
    assert!(error(p12("old")).contains("Renew it before"));
    run(p12("young")).unwrap();

    // After the renewal of the CA below the old certificate is not needed.
    run(renew_ca(&lab, "lower", 1500)).unwrap();
    run(renew(lab.load("upper"), "old", 50)).unwrap();
    run(renew(lab.load("lower"), "web", 50)).unwrap();
    let root = lab.load("root");
    run(revoke(root.clone(), issued(&root, "upper"))).unwrap();
    for ca in ["upper", "lower"] {
        assert_eq!(problem(&lab, ca), None);
    }
    check("upper", "old");
    check("lower", "web");

    // The second renewal.
    run(renew_ca(&lab, "upper", 2500)).unwrap();
    assert!(issued(&lab.load("root"), "upper-3").cert == lab.load("upper").cert);
    check("upper", "young");

    // A revoked CA is not renewed.
    let root = lab.load("root");
    for name in ["upper-2", "upper-3"] {
        run(revoke(lab.load("root"), issued(&root, name))).unwrap();
    }
    assert!(error(renew_ca(&lab, "upper", 3000)).contains("has revoked"));
}

#[test]
fn interrupted_ca_renewal_continues() {
    let lab = lab();
    let file = lab.load("other").ca_cert_file();
    let old = std::fs::read(&file).unwrap();
    run(renew_ca(&lab, "other", 2000)).unwrap();
    // As if the last step had not happened.
    std::fs::write(&file, &old).unwrap();
    let count = lab.load("root").entries.len();
    run(renew_ca(&lab, "other", 2000)).unwrap();
    assert_eq!(lab.load("root").entries.len(), count);
    assert_ne!(std::fs::read(&file).unwrap(), old);

    // An old certificate cannot replace a newer one by mistake.
    std::fs::write(lab.dir("old.crt"), &old).unwrap();
    let back = InstallCaCert {
        ca: lab.load("other"),
        file: lab.dir("old.crt"),
        known: Vec::new(),
    };
    assert!(error(back).contains("ends earlier"));
}

/// The previous version has expired, so nobody needs to revoke it by hand.
#[test]
fn renewal_after_the_previous_version_expired() {
    let lab = Lab::with_ca();
    run(request(lab.load("ca"), "web")).unwrap();
    let easyrsa = EasyRsa::find().unwrap();
    let signed = easyrsa
        .call(&lab.load("ca"))
        .opt("startdate", "20200101000000Z")
        .opt("enddate", "20210101000000Z")
        .run(&["sign-req", "client", "web"]);
    if signed.is_err() {
        return; // This option does not work in version 3.1.
    }
    assert_eq!(lab.load("ca").entries[0].status, Status::Expired);
    run(renew(lab.load("ca"), "web", 50)).unwrap();
    run(renew(lab.load("ca"), "web", 60)).unwrap();
    // Now the previous version still works.
    assert!(error(renew(lab.load("ca"), "web", 70)).contains("Revoke it first"));
    assert_eq!(lab.load("ca").entries.len(), 3);
}

/// Checks an exported certificate the way a client does.
fn verify_export(lab: &Lab, ca: &str, name: &str, known: Vec<Arc<Ca>>) {
    let out = tempfile::tempdir().unwrap();
    let ca = lab.load(ca);
    run(Export {
        known,
        ..export(
            ca.clone(),
            issued(&ca, name),
            ExportFormat::Kubernetes,
            out.path(),
        )
    })
    .unwrap();
    let cert = out.path().join("tls.crt");
    let root = lab.load("root").ca_cert_file();
    openssl(&[
        "verify",
        "-CAfile",
        path(&root),
        "-untrusted",
        path(&cert),
        path(&cert),
    ]);
}

/// Both levels are renewed one after another. Old certificates keep their chain,
/// even if the other CAs are not in the list.
#[test]
fn renewal_of_two_levels() {
    let lab = lab();
    run(client(lab.load("lower"), "web")).unwrap();
    run(renew_ca(&lab, "upper", 2000)).unwrap();
    run(renew_ca(&lab, "lower", 1500)).unwrap();
    run(client(lab.load("lower"), "young")).unwrap();
    for name in ["web", "young"] {
        verify_export(&lab, "lower", name, Vec::new());
        verify_export(&lab, "lower", name, all(&lab));
    }
    // Without the folder of the app the parents still have everything.
    std::fs::remove_dir_all(lab.dir("lower/.ca-desk")).unwrap();
    verify_export(&lab, "lower", "web", all(&lab));
}

/// The owner of the parent CA may send all certificates in one file.
#[test]
fn newest_certificate_from_a_file() {
    let lab = lab();
    let old = lab.load("other").cert.clone().unwrap();
    let file = lab.load("other").ca_cert_file();
    run(renew_ca(&lab, "other", 2000)).unwrap();
    let new = lab.load("other").cert.clone().unwrap();
    std::fs::write(&file, old.pem()).unwrap();
    std::fs::write(lab.dir("both.crt"), old.pem() + &new.pem()).unwrap();
    run(InstallCaCert {
        ca: lab.load("other"),
        file: lab.dir("both.crt"),
        known: Vec::new(),
    })
    .unwrap();
    assert_eq!(lab.load("other").cert, Some(new));
    let chain = std::fs::read_to_string(lab.load("other").chain_file()).unwrap();
    assert!(!chain.contains(&old.pem()));
}

/// One of two copies of a folder may be without the key.
#[test]
fn parent_with_a_key_is_preferred() {
    let lab = lab();
    let mut copy = (*lab.load("root")).clone();
    copy.key = KeyState::Missing;
    let cas = [Arc::new(copy), lab.load("root"), lab.load("upper")];
    assert_eq!(family::parent(&cas[2], &cas), Some(1));
    assert_eq!(family::parent(&cas[2], &cas[..1]), Some(0));
}

/// The key of a CA is in its own folder, and the list of its parent tells that.
#[test]
fn place_of_a_ca_key() {
    let lab = Lab::with_ca();
    let password = secret("sub-password");
    run(lab.new_ca("sub", true, Some(&password))).unwrap();
    run(lab.sign_ca("ca", "sub", 0, None)).unwrap();
    run(client(lab.load("ca"), "web")).unwrap();
    let ca = lab.load("ca");
    let place = |name: &str, known: &[&str]| {
        let known: Vec<_> = known.iter().map(|n| lab.load(n)).collect();
        family::key_place(issued(&ca, name), &known)
    };
    assert!(place("sub", &["ca"]).contains("add that CA"));
    assert_eq!(
        place("sub", &["ca", "sub"]),
        "In \"Test sub\", with a password"
    );
    assert_eq!(
        place("web", &["ca", "sub"]),
        "In this CA, without a password"
    );

    // A key that cannot be read is not a key without a password.
    let key = lab.load("sub").ca_key();
    std::fs::remove_file(&key).unwrap();
    assert_eq!(lab.load("sub").key, KeyState::Missing);
    std::fs::create_dir(&key).unwrap();
    let sub = lab.load("sub");
    assert_eq!((sub.key, sub.can_sign()), (KeyState::Unreadable, false));
    assert!(place("sub", &["sub"]).contains("no access"));
    assert!(error(client(sub, "web")).contains("no access"));
}
