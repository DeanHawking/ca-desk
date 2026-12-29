//! Files of the app in the folder of a CA.
#![allow(clippy::disallowed_methods)]

mod common;

use ca_desk::easyrsa::EasyRsa;
use ca_desk::model::Origin;
use ca_desk::ops::*;
use ca_desk::store;
use common::*;
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Files and folders inside, without serial numbers in their names.
fn tree(dir: &Path) -> BTreeSet<String> {
    fn walk(dir: &Path, base: &Path, out: &mut BTreeSet<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let file = entry.unwrap().path();
            let name = file.strip_prefix(base).unwrap().display().to_string();
            let folder = name.split('/').next().unwrap_or_default().to_owned();
            if name.contains("by_serial/") {
                out.insert(format!("{folder}: by serial"));
            } else {
                out.insert(name);
            }
            if file.is_dir() {
                walk(&file, base, out);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(dir, dir, &mut out);
    out
}

/// The same actions in the app and in the command line give the same "pki".
#[test]
fn pki_has_only_files_of_easyrsa() {
    let lab = Lab::new();
    // The app.
    run(lab.new_ca("root", false, None)).unwrap();
    run(lab.new_ca("app", true, None)).unwrap();
    run(lab.sign_ca("root", "app", 0, None)).unwrap();
    run(client(lab.load("app"), "web")).unwrap();
    run(request(lab.load("app"), "req")).unwrap();
    run(sign(lab.load("app"), "req")).unwrap();
    run(renew(lab.load("app"), "web", 50)).unwrap();
    let ca = lab.load("app");
    run(revoke(ca.clone(), issued(&ca, "req"))).unwrap();
    run(SaveVars {
        ca: lab.load("app"),
        original: None,
        text: "# a\n".into(),
    })
    .unwrap();
    run(SaveVars {
        ca: lab.load("app"),
        original: Some("# a\n".into()),
        text: "# b\n".into(),
    })
    .unwrap();

    // The command line.
    let easyrsa = EasyRsa::find().unwrap();
    let dir = lab.dir("cli");
    std::fs::create_dir(&dir).unwrap();
    let easy = |args: &[&str]| {
        easyrsa
            .call_in(&dir, &dir.join("pki"), None)
            .run(args)
            .unwrap();
    };
    easy(&["init-pki"]);
    easy(&["build-ca", "nopass", "subca"]);
    std::fs::copy(ca.ca_cert_file(), dir.join("pki/ca.crt")).unwrap();
    // The certificate must match the key, so both come from the app.
    std::fs::copy(ca.ca_key(), dir.join("pki/private/ca.key")).unwrap();
    easy(&["build-client-full", "web", "nopass"]);
    easy(&["gen-req", "req", "nopass"]);
    easy(&["sign-req", "client", "req"]);
    easy(&["renew", "web"]);
    easy(&["revoke", "req"]);
    easy(&["gen-crl"]);
    std::fs::write(dir.join("pki/vars"), "").unwrap();

    let (app, mut cli) = (tree(&ca.pki), tree(&dir.join("pki")));
    // Version 3.2 leaves these two after revocation, the app moves them away.
    cli.remove("reqs/req.req");
    cli.remove("private/req.key");
    let extra: Vec<_> = app.difference(&cli).collect();
    let missing: Vec<_> = cli.difference(&app).collect();
    assert!(missing.is_empty(), "missing: {missing:?}");
    // A folder of Easy-RSA itself, which 3.2 creates only when it needs it.
    let known = |name: &&&String| name.starts_with("revoked");
    assert!(extra.iter().all(|n| known(&n)), "extra: {extra:?}");

    let own = lab.dir("app/.ca-desk");
    assert_eq!(
        tree(&own).into_iter().collect::<Vec<_>>(),
        ["chain.pem", "state.toml", "vars.bak"]
    );
    assert_eq!(
        std::fs::metadata(&own).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let state = std::fs::read_to_string(own.join("state.toml")).unwrap();
    assert!(state.contains("origin = \"request\""), "{state}");

    // Without the folder of the app everything still works.
    std::fs::remove_dir_all(&own).unwrap();
    run(client(lab.load("app"), "later")).unwrap();
    let ca = lab.load("app");
    assert_eq!(issued(&ca, "later").origin, Some(Origin::Direct));
    assert_eq!(issued(&ca, "web").origin, None);
}

/// A typing mistake in the file neither stops the app nor erases the notes.
#[test]
fn damaged_state_is_kept() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "one")).unwrap();
    let file = lab.dir("ca/.ca-desk/state.toml");
    let broken = std::fs::read_to_string(&file).unwrap() + "oops [";
    std::fs::write(&file, &broken).unwrap();
    run(client(lab.load("ca"), "two")).unwrap();
    assert_eq!(lab.load("ca").entries.len(), 2);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), broken);
}

/// Several CAs next to each other stay independent.
#[test]
fn every_ca_is_separate() {
    let lab = Lab::new();
    for name in ["a", "b"] {
        run(lab.new_ca(name, false, None)).unwrap();
        run(client(lab.load(name), "web")).unwrap();
    }
    // The common folder is not a CA, but the message tells what to choose.
    let error = format!("{:#}", store::open(lab.0.path()).unwrap_err());
    assert!(error.contains("one of them: a, b"), "{error}");
    let (ca, others) = store::open(&lab.dir("a")).unwrap();
    assert_eq!((ca.title.as_str(), others.len()), ("Test a", 0));

    // A second PKI in the folder of a CA is a CA of its own.
    std::fs::rename(lab.dir("b/pki"), lab.dir("a/my-pki")).unwrap();
    let (ca, others) = store::open(&lab.dir("a")).unwrap();
    assert_eq!(
        (ca.title.as_str(), others),
        ("Test a", vec!["my-pki".into()])
    );
    run(client(lab.load("a/my-pki"), "app")).unwrap();
    let state =
        |dir: &str| std::fs::read_to_string(lab.dir(dir).join(".ca-desk/state.toml")).unwrap();
    let serial = lab.load("a/my-pki").entries[0].serial.clone();
    assert!(state("a/my-pki").contains(&serial));
    assert!(!state("a").contains(&serial));

    // Removing one CA does not touch the other.
    std::fs::rename(lab.dir("a/my-pki"), lab.dir("moved")).unwrap();
    std::fs::remove_dir_all(lab.dir("a")).unwrap();
    assert_eq!(
        issued(&lab.load("moved"), "app").origin,
        Some(Origin::Direct)
    );
    run(client(lab.load("moved"), "more")).unwrap();
}

#[test]
fn no_ca_inside_another_pki() {
    let lab = Lab::with_ca();
    let inside = NewCa {
        cn: "New".into(),
        ..lab.new_ca("ca/pki/new", false, None)
    };
    assert!(error(inside).contains("belongs to another CA"));
    assert!(!lab.dir("ca/pki/new").exists());
}
