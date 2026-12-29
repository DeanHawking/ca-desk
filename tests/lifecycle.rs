//! The whole life of certificates and CAs.
#![allow(clippy::disallowed_methods)]

mod common;

use ca_desk::clock::days_left;
use ca_desk::journal;
use ca_desk::model::{CaState, KeyState, Origin, Place, Status};
use ca_desk::ops::*;
use common::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn three_level_lifecycle() {
    let lab = Lab::new();
    let (rp, op, ep) = (
        secret("root 'pa\"ss$ 1"),
        secret("upper-Qx81-pass"),
        secret("lower-Zk37-pass"),
    );
    run(lab.new_ca("root", false, Some(&rp))).unwrap();
    run(lab.new_ca("upper", true, Some(&op))).unwrap();
    run(lab.new_ca("lower", true, Some(&ep))).unwrap();
    assert!(error(lab.new_ca("lower", true, Some(&ep))).contains("not empty"));
    assert!(lab.load("root").is_root());
    assert_eq!(lab.load("root").key, KeyState::Encrypted);
    assert_eq!(lab.load("upper").state, CaState::AwaitingSignature);

    // A wrong password and a too long validity leave no traces.
    let wrong = secret("wrong-password");
    assert_eq!(
        error(lab.sign_ca("root", "upper", 1, Some(&wrong))),
        "Wrong key password"
    );
    assert_eq!(
        error(lab.sign_ca("root", "upper", 1, None)),
        "Enter the key password"
    );
    let mut long = lab.sign_ca("root", "upper", 1, Some(&rp));
    long.days = 9000;
    assert!(error(long).contains("outlive"));
    assert!(lab.load("root").pending.is_empty());

    run(lab.sign_ca("root", "upper", 1, Some(&rp))).unwrap();
    assert_eq!(lab.load("upper").cert.as_ref().unwrap().path_len, Some(1));
    assert!(error(lab.sign_ca("upper", "lower", 1, Some(&op))).contains("at most 0"));
    let mut lower = lab.sign_ca("upper", "lower", 0, Some(&op));
    lower.days = 900;
    run(lower).unwrap();
    assert_eq!(lab.load("lower").max_child_levels(), None);

    // The chain is known even without the parent directories.
    let (chain, gap) = lab.load("lower").chain([]);
    assert_eq!(gap, None);
    assert_eq!(chain.len(), 3);

    // Wildcard certificate.
    let web = || NewCertificate {
        kind: CertType::Server,
        sans: "*.example.com example.com 10.0.0.1".into(),
        days: 397,
        ca_password: Some(ep.clone()),
        ..client(lab.load("lower"), "web")
    };
    let mut bad = web();
    bad.ca_password = Some(wrong.clone());
    assert_eq!(error(bad), "Wrong key password");
    let mut bad = web();
    bad.sans = " ".into();
    assert!(error(bad).contains("at least one DNS name"));
    run(web()).unwrap();
    assert!(error(web()).contains("already exists"));
    let ca = lab.load("lower");
    let web = ca.entries[0].clone();
    let cert = web.cert.clone().unwrap();
    assert_eq!(cert.sans, ["*.example.com", "example.com", "10.0.0.1"]);
    assert_eq!(cert.kind(), "Server (HTTPS)");
    assert_eq!(cert.key, "ECDSA P-256");
    assert!((395..=397).contains(&days_left(cert.not_after)));
    assert_eq!(web.status, Status::Valid);

    // Export for Kubernetes, checked by OpenSSL.
    let out = tempfile::tempdir().unwrap();
    let f = |n: &str| out.path().join(n);
    let k8s = || export(ca.clone(), &web, ExportFormat::Kubernetes, out.path());
    run(k8s()).unwrap();
    openssl(&[
        "verify",
        "-verify_hostname",
        "a.example.com",
        "-CAfile",
        path(&lab.load("root").ca_cert_file()),
        "-untrusted",
        path(&f("tls.crt")),
        path(&f("tls.crt")),
    ]);
    let full = std::fs::read_to_string(f("tls.crt")).unwrap();
    assert_eq!(full.matches("BEGIN").count(), 3);
    let mode = std::fs::metadata(f("tls.key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(
        openssl(&["pkey", "-in", path(&f("tls.key")), "-pubout"]),
        openssl(&["x509", "-in", path(&f("tls.crt")), "-pubkey", "-noout"])
    );

    // Client certificate with a key password and PKCS#12.
    let kp = secret("cli-Wm55-pass");
    run(NewCertificate {
        ca_password: Some(ep.clone()),
        key_password: Some(kp.clone()),
        ..client(lab.load("lower"), "alice")
    })
    .unwrap();
    let ca = lab.load("lower");
    let alice = ca.entries[0].clone();
    assert_eq!(alice.key, KeyState::Encrypted);
    let plain = export(ca.clone(), &alice, ExportFormat::Kubernetes, out.path());
    assert!(error(plain).contains("has a password"));
    let p12 = |password: &_| Export {
        key_password: Some(Clone::clone(password)),
        p12_password: Some(secret("p12-password")),
        ..export(ca.clone(), &alice, ExportFormat::Pkcs12, out.path())
    };
    assert_eq!(error(p12(&ep)), "Wrong key password");
    run(p12(&kp)).unwrap();
    assert!(!ca.pki.join("private/alice.p12").exists());
    openssl(&[
        "pkcs12",
        "-in",
        path(&f("alice.p12")),
        "-passin",
        "pass:p12-password",
        "-noout",
    ]);

    // External request: only the entered names are signed, never its CA flag.
    openssl(&[
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        path(&f("ext.key")),
        "-out",
        path(&f("ext 1.req")),
        "-subj",
        "/CN=ext",
        "-addext",
        "subjectAltName=DNS:ext.test,DNS:evil.test",
        "-addext",
        "basicConstraints=CA:TRUE",
    ]);
    run(ImportRequest {
        ca: ca.clone(),
        file: f("ext 1.req"),
        name: "ext".into(),
    })
    .unwrap();
    let ca = lab.load("lower");
    assert_eq!(ca.pending[0].request.sans, ["ext.test", "evil.test"]);
    run(SignRequest {
        kind: CertType::ServerClient,
        sans: "ext.test".into(),
        ca_password: Some(ep.clone()),
        ..sign(ca, "ext")
    })
    .unwrap();
    let ca = lab.load("lower");
    let ext = &ca.entries[0];
    assert_eq!(ext.cert.as_ref().unwrap().sans, ["ext.test"]);
    assert!(!ext.is_ca() && !ext.key.exists() && ca.pending.is_empty());

    // Renewal keeps the names; the old certificate is revoked later.
    let renew_web = |ca| Renew {
        password: Some(ep.clone()),
        ..renew(ca, "web", 100)
    };
    run(renew_web(ca)).unwrap();
    let ca = lab.load("lower");
    let new = issued(&ca, "web").clone();
    let old = by_serial(&ca, &web.serial).clone();
    assert_eq!(new.cert.as_ref().unwrap().sans, cert.sans);
    assert!((98..=100).contains(&days_left(new.not_after)));
    assert_eq!((old.status, old.place), (Status::Replaced, Place::Renewed));
    assert!(error(renew_web(ca.clone())).contains("Revoke it first"));
    let revoke_it = |ca, entry| Revoke {
        password: Some(ep.clone()),
        ..revoke(ca, entry)
    };
    run(revoke_it(ca, &old)).unwrap();
    let ca = lab.load("lower");
    assert_eq!(by_serial(&ca, &old.serial).status, Status::Revoked);
    assert_eq!(by_serial(&ca, &new.serial).status, Status::Valid);
    assert!(by_serial(&ca, &new.serial).key.exists());

    // Verbose mode changes only the output.
    journal::set_verbose(true);

    // Revocation updates the CRL.
    run(Revoke {
        reason: Reason::KeyCompromise,
        ..revoke_it(ca, &alice)
    })
    .unwrap();
    let ca = lab.load("lower");
    let gone = by_serial(&ca, &alice.serial);
    assert_eq!(gone.status, Status::Revoked);
    assert_eq!(gone.reason.as_deref(), Some("keyCompromise"));
    assert!((178..=180).contains(&days_left(ca.crl_next.unwrap())));
    let crl = path(&ca.pki.join("crl.pem")).to_owned();
    let crl = openssl(&["crl", "-in", &crl, "-noout", "-text"]);
    assert!(crl.contains(&alice.serial) && crl.contains(&old.serial));
    assert!(!crl.contains(&new.serial));

    // A certificate for another key is refused.
    run(lab.new_ca("other", true, Some(&ep))).unwrap();
    let foreign = InstallCaCert {
        ca: lab.load("other"),
        file: ca.ca_cert_file(),
        known: Vec::new(),
    };
    assert!(error(foreign).contains("does not match"));

    // Passwords never reach the command log.
    let entries = journal::entries();
    let text: String = entries.iter().map(|e| e.log("")).collect();
    for part in ["--verbose", "openssl pkey", "Exit code 0"] {
        assert!(text.contains(part), "{part}");
    }
    for s in [&rp, &op, &ep, &kp] {
        assert!(!text.contains(s.as_str()));
    }
    assert!(!text.contains("p12-password"));
}

/// Vars written by hand stay in force, but choices made in the app win.
#[test]
fn directory_with_vars() {
    let lab = Lab::with_ca();
    std::fs::write(
        lab.dir("ca/vars"),
        "set_var EASYRSA_DN \"org\"\nset_var EASYRSA_REQ_COUNTRY \"US\"\nset_var EASYRSA_REQ_PROVINCE \"P\"\n\
         set_var EASYRSA_REQ_CITY \"C\"\nset_var EASYRSA_REQ_ORG \"Example\"\nset_var EASYRSA_REQ_EMAIL \"a@example.com\"\n\
         set_var EASYRSA_REQ_OU \"IT\"\nset_var EASYRSA_ALGO rsa\nset_var EASYRSA_KEY_SIZE 2048\nset_var EASYRSA_CERT_EXPIRE 10\n",
    )
    .unwrap();
    // Opening the inner "pki" directory works too.
    run(client(lab.load("ca/pki"), "web")).unwrap();
    let cert = lab.load("ca").entries[0].cert.clone().unwrap();
    assert!(cert.subject.contains("Example"), "{}", cert.subject);
    assert_eq!(cert.key, "ECDSA P-256");
    assert!(days_left(cert.not_after) > 40);
}

/// A CA key without a password works in every operation.
#[test]
fn ca_without_password() {
    let lab = Lab::with_ca();
    run(lab.new_ca("sub", true, None)).unwrap();
    assert_eq!(lab.load("ca").key, KeyState::Open);
    let key = std::fs::metadata(lab.load("ca").ca_key()).unwrap();
    assert_eq!(key.permissions().mode() & 0o077, 0);
    run(lab.sign_ca("ca", "sub", 0, None)).unwrap();
    run(client(lab.load("sub"), "web")).unwrap();
    run(renew(lab.load("sub"), "web", 60)).unwrap();
    let ca = lab.load("sub");
    run(revoke(ca.clone(), issued(&ca, "web"))).unwrap();
    assert!(lab.load("sub").crl_next.is_some());
}

/// Requests made here can be signed here or by another CA.
#[test]
fn requests_created_in_the_app() {
    let lab = Lab::with_ca();
    let load = || lab.load("ca");
    let names = ["web.test", "*.web.test", "10.0.0.5"];
    run(NewRequest {
        sans: names.join(" "),
        ..request(load(), "web")
    })
    .unwrap();
    run(NewRequest {
        algo: KeyAlgo::Rsa2048,
        key_password: Some(secret("request-key-77")),
        ..request(load(), "bob")
    })
    .unwrap();
    assert!(error(request(load(), "web")).contains("already exists"));
    let ca = load();
    let [bob, web] = &ca.pending[..] else {
        panic!("two requests")
    };
    assert_eq!((bob.key, web.key), (KeyState::Encrypted, KeyState::Open));
    assert_eq!(web.request.sans, names);
    let csr = lab.dir("web.csr");
    std::fs::write(&csr, web.request.pem()).unwrap();
    openssl(&["req", "-in", path(&csr), "-noout", "-verify"]);

    run(SignRequest {
        kind: CertType::Server,
        sans: names.join(" "),
        ..sign(load(), "web")
    })
    .unwrap();
    run(sign(load(), "bob")).unwrap();
    run(client(load(), "direct")).unwrap();
    run(renew(load(), "web", 80)).unwrap();
    let ca = load();
    assert!(ca.pending.is_empty());
    assert_eq!(issued(&ca, "direct").origin, Some(Origin::Direct));
    assert_eq!(issued(&ca, "web").origin, Some(Origin::Request));
    assert_eq!(issued(&ca, "web").cert.as_ref().unwrap().sans, names);
}

/// Every key type of the form works for a CA itself.
#[test]
fn every_key_type_for_a_ca() {
    for algo in KeyAlgo::ALL {
        let lab = Lab::new();
        let p = secret("ca-password");
        run(NewCa {
            algo,
            ..lab.new_ca("ca", false, Some(&p))
        })
        .unwrap();
        run(NewCertificate {
            ca_password: Some(p.clone()),
            ..client(lab.load("ca"), "web")
        })
        .unwrap();
        let ca = lab.load("ca");
        assert_eq!(ca.cert.as_ref().unwrap().key, algo.label());
        run(Revoke {
            password: Some(p),
            ..revoke(ca.clone(), &ca.entries[0])
        })
        .unwrap();
    }
}
