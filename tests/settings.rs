//! The vars file and its effect on real Easy-RSA.
#![allow(clippy::disallowed_methods)]

mod common;

use ca_desk::clock::days_left;
use ca_desk::easyrsa::EasyRsa;
use ca_desk::model::{Ca, KeyState, Place, Status};
use ca_desk::ops::*;
use ca_desk::vars;
use common::*;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

/// Saves the text the way the editor does.
fn save(ca: &Arc<Ca>, text: &str) -> SaveVars {
    SaveVars {
        ca: ca.clone(),
        original: ca
            .vars
            .as_ref()
            .map(|p| std::fs::read_to_string(p).unwrap()),
        text: text.into(),
    }
}

#[test]
fn settings_are_checked_and_saved() {
    let lab = Lab::with_ca();
    // The template changes nothing, and all its lines are correct.
    let example = vars::TEMPLATE;
    let all_on = example.replace("#set_var", "set_var");
    run(save(&lab.load("ca"), &all_on)).unwrap();
    run(save(&lab.load("ca"), example)).unwrap();
    let before = lab.load("ca");
    assert_eq!(before.settings, vars::Vars::default());

    for (bad, message) in [
        ("set_var EASYRSA_ALGO foo", "invalid"),
        ("set_var EASYRSA_REQ_ORG \"My", "Unterminated"),
        ("set_var EASYRSA_REQ_ORG My Org", "excess input"),
        ("set_var EASYRSA_CERT_EXPIRE ten", "positive number"),
        ("set_var EASYRSA_PASSIN pass:x", "passwords"),
        ("nonsense", "nonsense"),
    ] {
        let text = error(save(&before, bad));
        // Easy-RSA 3.2.7 does not repeat the message of the shell.
        let short = text.contains("Check the quotes");
        assert!(text.contains(message) || short, "{bad}: {text}");
        assert!(!text.contains("cadesk-vars"), "{text}");
        assert_eq!(*lab.load("ca"), *before);
    }

    let good = "set_var EASYRSA_DN \"org\"\r\nset_var EASYRSA_REQ_ORG \"Моя фірма\"\r\n\
                set_var EASYRSA_ALGO ed\r\nset_var EASYRSA_CRL_DAYS 45";
    run(save(&before, good)).unwrap();
    let ca = lab.load("ca");
    let path = ca.vars.clone().unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains('\r') && text.ends_with("45\n"));
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let old = std::fs::read_to_string(lab.dir("ca/.ca-desk/vars.bak")).unwrap();
    assert_eq!(old, example);
    assert_eq!(KeyAlgo::from_vars(&ca.settings), Some(KeyAlgo::Ed25519));

    // Someone else changed the file while it was open.
    let stale = save(&ca, "");
    std::fs::write(&path, format!("{text}# mine\n")).unwrap();
    assert!(error(stale).contains("another program"));

    // The settings work: subject, key and the list made after revocation.
    for algo in KeyAlgo::ALL {
        run(NewCertificate {
            algo,
            ..client(lab.load("ca"), &format!("{algo:?}"))
        })
        .unwrap();
        let ca = lab.load("ca");
        let cert = ca.entries[0].cert.as_ref().unwrap();
        assert!(cert.subject.contains("Моя фірма"), "{}", cert.subject);
        assert_eq!(cert.key, algo.label());
    }
    let ca = lab.load("ca");
    run(revoke(ca.clone(), &ca.entries[0])).unwrap();
    let left = days_left(lab.load("ca").crl_next.unwrap());
    assert!((43..=45).contains(&left), "{left}");
}

/// A CA without the certificate or the key can be configured too.
#[test]
fn settings_of_an_unfinished_ca() {
    let lab = Lab::new();
    run(lab.new_ca("sub", true, None)).unwrap();
    let text = error(save(&lab.load("sub"), "nonsense"));
    assert!(text.contains("nonsense") || text.contains("Check the quotes"));
    run(save(&lab.load("sub"), "set_var EASYRSA_ALGO ec")).unwrap();
    let ca = lab.load("sub");
    assert_eq!(KeyAlgo::from_vars(&ca.settings), Some(KeyAlgo::P384));
}

/// A link stays a link, and a file next to "pki" stays there.
#[test]
fn settings_outside_the_pki() {
    let lab = Lab::with_ca();
    let target = lab.dir("shared-vars");
    std::fs::write(&target, "# shared\n").unwrap();
    let link = lab.dir("ca/vars");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    run(save(&lab.load("ca"), "set_var EASYRSA_CERT_EXPIRE 77")).unwrap();
    assert!(link.is_symlink());
    assert!(!lab.dir("ca/pki/vars").exists());
    let ca = lab.load("ca");
    assert_eq!(ca.settings.days("EASYRSA_CERT_EXPIRE"), Some(77));
}

/// Settings must not silently change what the user sees in the form.
#[test]
fn forms_win_over_dangerous_settings() {
    let lab = Lab::with_ca();
    let text = "set_var EASYRSA_CP_EXT 1\nset_var EASYRSA_NO_PASS 1\n\
                set_var EASYRSA_END_DATE 20350101000000Z\n";
    run(save(&lab.load("ca"), text)).unwrap();
    openssl(&[
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        path(&lab.dir("k")),
        "-out",
        path(&lab.dir("r.csr")),
        "-subj",
        "/CN=evil",
        "-addext",
        "subjectAltName=DNS:evil.test",
    ]);
    run(ImportRequest {
        ca: lab.load("ca"),
        file: lab.dir("r.csr"),
        name: "evil".into(),
    })
    .unwrap();
    run(sign(lab.load("ca"), "evil")).unwrap();
    let ca = lab.load("ca");
    let cert = issued(&ca, "evil").cert.as_ref().unwrap();
    assert!(cert.sans.is_empty(), "{:?}", cert.sans);
    assert!(days_left(cert.not_after) <= 90);

    run(NewCertificate {
        key_password: Some(secret("password-1")),
        ..client(ca, "bob")
    })
    .unwrap();
    assert_eq!(issued(&lab.load("ca"), "bob").key, KeyState::Encrypted);
}

/// Easy-RSA 3.2 has the "expire" command. It frees the name, but the old
/// certificate still works and must be possible to revoke.
#[test]
fn expired_folder() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    let ca = lab.load("ca");
    let easyrsa = EasyRsa::find().unwrap();
    if easyrsa.call(&ca).run(&["expire", "web"]).is_err() {
        return; // Version 3.1 has no such command.
    }
    let ca = lab.load("ca");
    let old = ca.entries[0].clone();
    assert_eq!((old.place, old.status), (Place::Expired, Status::Replaced));
    assert!(old.can_revoke() && !old.can_renew());
    // The request can be signed again. That is how 3.2 replaces a certificate.
    run(sign(ca, "web")).unwrap();
    run(revoke(lab.load("ca"), &old)).unwrap();
    let ca = lab.load("ca");
    assert_eq!(by_serial(&ca, &old.serial).status, Status::Revoked);
    assert_eq!(issued(&ca, "web").status, Status::Valid);
    assert!(issued(&ca, "web").key.exists());
}
