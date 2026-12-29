//! A folder made by the app is an ordinary Easy-RSA folder: it can be moved
//! and used from the command line, and then opened in the app again.
//! EASYRSA_BIN is the version for the app, EASYRSA_CLI is the one for the command line.
#![allow(clippy::disallowed_methods)]

mod common;

use ca_desk::easyrsa::{EasyRsa, Secret};
use ca_desk::model::{KeyState, Origin, Status};
use ca_desk::ops::*;
use common::*;
use std::path::Path;
use std::process::Command;

/// Runs Easy-RSA the way a person does: from the folder of the CA, without its path.
fn cli(dir: &Path, args: &[&str], password: Option<&Secret>) -> Result<String, String> {
    let bin = std::env::var("EASYRSA_CLI")
        .unwrap_or_else(|_| path(EasyRsa::find().unwrap().path()).into());
    let mut cmd = Command::new(bin);
    cmd.current_dir(dir).arg("--batch");
    if let Some(p) = password {
        cmd.arg(format!("--passin=pass:{}", p.as_str()));
    }
    let out = cmd.args(args).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        Ok(text.into_owned())
    } else {
        Err(format!("{args:?}: {text}"))
    }
}

/// The app does everything it can, then the folder moves to the command line.
fn round_trip(intermediate: bool, password: Option<&Secret>, settings: &str) {
    let lab = Lab::new();
    run(lab.new_ca("made", intermediate, password)).unwrap();
    if intermediate {
        run(lab.new_ca("root", false, password)).unwrap();
        run(lab.sign_ca("root", "made", 0, password)).unwrap();
    }
    let load = || lab.load("made");
    let p = || password.cloned();
    if !settings.is_empty() {
        for text in ["# first\n", settings] {
            let ca = load();
            run(SaveVars {
                original: ca
                    .vars
                    .as_ref()
                    .map(|f| std::fs::read_to_string(f).unwrap()),
                text: text.into(),
                ca,
            })
            .unwrap();
        }
    }
    let make = |name: &str| {
        run(NewCertificate {
            ca_password: p(),
            // Version 3.1 fails if the rest is exactly its window of 90 days.
            days: 200,
            ..client(load(), name)
        })
        .unwrap();
    };
    let revoke_it = |name: &str| {
        let ca = load();
        run(Revoke {
            password: p(),
            ..revoke(ca.clone(), issued(&ca, name))
        })
        .unwrap();
    };
    for name in ["direct", "renewed", "gone", "again"] {
        make(name);
    }
    for name in ["signed", "waiting"] {
        run(request(load(), name)).unwrap();
    }
    run(SignRequest {
        ca_password: p(),
        days: 200,
        kind: CertType::Server,
        sans: "signed.test 10.0.0.1".into(),
        ..sign(load(), "signed")
    })
    .unwrap();
    run(Renew {
        password: p(),
        ..renew(load(), "renewed", 50)
    })
    .unwrap();
    revoke_it("gone");
    revoke_it("again");
    make("again");

    // The folder goes to another place, so old absolute paths cannot help.
    let dir = lab.dir("another place");
    std::fs::rename(lab.dir("made"), &dir).unwrap();
    let easy = |args: &[&str]| cli(&dir, args, password).unwrap_or_else(|e| panic!("{e}"));

    // Reading.
    assert!(easy(&["show-ca"]).contains("Test made"));
    assert!(easy(&["show-cert", "signed"]).contains("signed.test"));
    assert!(easy(&["show-req", "waiting"]).contains("waiting"));
    easy(&["show-crl"]);
    for command in ["show-expire", "show-revoke", "show-renew"] {
        easy(&[command]);
    }
    for name in ["direct", "signed", "renewed", "again"] {
        if !intermediate {
            easy(&["verify-cert", name]);
            continue;
        }
        // Easy-RSA itself cannot check these: the root is not in its folder.
        // The app keeps the parents in a separate file.
        let cert = dir.join(format!("pki/issued/{name}.crt"));
        openssl(&[
            "verify",
            "-CAfile",
            path(&dir.join(".ca-desk/chain.pem")),
            "-untrusted",
            path(&dir.join("pki/ca.crt")),
            path(&cert),
        ]);
    }

    // Certificates made by the app.
    easy(&["revoke", "direct", "superseded"]);
    easy(&["revoke-renewed", "renewed"]);
    easy(&["renew", "signed"]);
    easy(&["--passout=pass:p12-password", "export-p12", "again"]);
    easy(&["sign-req", "client", "waiting"]);
    // New ones, also with names that the app has freed.
    easy(&["build-client-full", "gone", "nopass"]);
    // Version 3.2 leaves the request of a certificate revoked in the command line.
    let leftover = dir.join("pki/reqs/direct.req").exists();
    if !leftover {
        easy(&["build-client-full", "direct", "nopass"]);
    }
    easy(&["gen-req", "cli", "nopass"]);
    easy(&["--san=DNS:cli.test", "sign-req", "server", "cli"]);
    easy(&["update-db"]);
    easy(&["gen-crl"]);
    let crl = easy(&["show-crl"]);

    // The app reads the result.
    let ca = lab.load("another place");
    let all = &ca.entries;
    let count = |s: Status| all.iter().filter(|e| e.status == s).count();
    // Revoked: gone, again, direct, the first "renewed".
    assert_eq!(count(Status::Revoked), 4);
    // The first "signed".
    assert_eq!(count(Status::Replaced), 1);
    assert_eq!(all.len(), if leftover { 11 } else { 12 });
    assert!(all.iter().all(|e| e.cert.is_some()));
    for e in all {
        assert_eq!(
            crl.contains(&e.serial),
            e.status == Status::Revoked,
            "{e:?}"
        );
    }
    assert_eq!(issued(&ca, "again").origin, Some(Origin::Direct));
    assert_eq!(issued(&ca, "waiting").key, KeyState::Open);
    // The app does not let such a request be signed again.
    assert_eq!(ca.pending.len(), usize::from(leftover));
    assert!(ca.pending.iter().all(|p| p.revoked_key));

    // And works with what the command line has made.
    run(Renew {
        password: p(),
        ..renew(ca.clone(), "cli", 40)
    })
    .unwrap();
    run(Revoke {
        password: p(),
        ..revoke(ca.clone(), issued(&ca, "gone"))
    })
    .unwrap();
}

const SETTINGS: &str = "set_var EASYRSA_DN \"org\"\nset_var EASYRSA_REQ_ORG \"Моя фірма\"\n\
                        set_var EASYRSA_ALGO ec\nset_var EASYRSA_CERT_EXPIRE 60\n";

#[test]
fn root() {
    round_trip(false, None, "");
}

#[test]
fn root_with_a_password_and_settings() {
    round_trip(false, Some(&secret("ca-Pass-word 1")), SETTINGS);
}

#[test]
fn intermediate() {
    round_trip(true, None, SETTINGS);
}

#[test]
fn intermediate_with_a_password() {
    round_trip(true, Some(&secret("ca-Pass-word 1")), "");
}
