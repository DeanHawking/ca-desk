//! One test for each bug that was found and fixed.
#![allow(clippy::disallowed_methods)]

mod common;

use ca_desk::family;
use ca_desk::journal;
use ca_desk::model::Status;
use ca_desk::ops::*;
use common::*;
use std::os::unix::fs::PermissionsExt;

/// Easy-RSA 3.2 leaves the request and the key of a revoked certificate.
#[test]
fn revoked_key_cannot_be_signed_again() {
    let lab = Lab::with_ca();
    run(request(lab.load("ca"), "bob")).unwrap();
    let csr = lab.dir("bob.csr");
    std::fs::copy(lab.load("ca").request_file("bob"), &csr).unwrap();
    run(sign(lab.load("ca"), "bob")).unwrap();
    let ca = lab.load("ca");
    let bob = issued(&ca, "bob").clone();
    run(revoke(ca, &bob)).unwrap();

    let ca = lab.load("ca");
    assert!(ca.pending.is_empty());
    assert!(!ca.key_file("bob").exists());
    let moved = format!("revoked/private_by_serial/{}.key", bob.serial);
    assert!(ca.pki.join(moved).exists());

    // The same request cannot come back from a file.
    let again = ImportRequest {
        ca: ca.clone(),
        file: csr.clone(),
        name: "bob2".into(),
    };
    assert!(error(again).contains("was revoked"));

    // Leftovers of an earlier revocation are marked and refused.
    std::fs::copy(&csr, ca.request_file("bob")).unwrap();
    let ca = lab.load("ca");
    assert!(ca.pending[0].revoked_key);
    assert!(error(sign(ca.clone(), "bob")).contains("was revoked"));
    run(delete(ca, "bob")).unwrap();

    // The name is free for a new key.
    run(client(lab.load("ca"), "bob")).unwrap();
}

/// A key left in the CA must not join a foreign request.
#[test]
fn import_refuses_a_used_name() {
    let lab = Lab::with_ca();
    run(lab.new_ca("other", false, None)).unwrap();
    run(request(lab.load("other"), "web")).unwrap();
    let ca = lab.load("ca");
    std::fs::write(ca.key_file("web"), "key").unwrap();
    let import = ImportRequest {
        ca,
        file: lab.load("other").request_file("web"),
        name: "web".into(),
    };
    assert!(error(import).contains("private key named"));
}

/// After a failure the same folder can be used again.
#[test]
fn failed_creation_leaves_no_files() {
    let lab = Lab::new();
    let mut bad = lab.new_ca("ca", false, None);
    // OpenSSL cannot make such a date.
    bad.days = u32::MAX;
    error(bad);
    assert!(!lab.dir("ca").exists());
    run(lab.new_ca("ca", false, None)).unwrap();

    // An existing folder stays, but empty.
    std::fs::create_dir(lab.dir("empty")).unwrap();
    let mut bad = lab.new_ca("empty", false, None);
    bad.days = u32::MAX;
    error(bad);
    assert_eq!(std::fs::read_dir(lab.dir("empty")).unwrap().count(), 0);
}

/// The second attempt uses the certificate that is already signed.
#[test]
fn interrupted_ca_signing_continues() {
    let lab = Lab::with_ca();
    run(lab.new_ca("sub", true, None)).unwrap();
    run(lab.sign_ca("ca", "sub", 0, None)).unwrap();
    std::fs::remove_file(lab.load("sub").ca_cert_file()).unwrap();
    assert!(!lab.load("sub").can_sign());
    run(lab.sign_ca("ca", "sub", 0, None)).unwrap();
    assert!(lab.load("sub").can_sign());
    assert_eq!(lab.load("ca").entries.len(), 1);
}

#[test]
fn export_again() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    let out = tempfile::tempdir().unwrap();
    let again = || {
        let ca = lab.load("ca");
        export(
            ca.clone(),
            issued(&ca, "web"),
            ExportFormat::Pem,
            out.path(),
        )
    };
    assert_eq!(run(again()).unwrap().len(), 4);
    // The same files are not a conflict, a renewed certificate is.
    run(again()).unwrap();
    run(renew(lab.load("ca"), "web", 50)).unwrap();
    assert!(error(again()).contains("already exists"));
    run(Export {
        replace: true,
        ..again()
    })
    .unwrap();
}

/// A certificate whose file was deleted by hand cannot be revoked by name:
/// the command would hit another certificate or fail.
#[test]
fn missing_certificate_file() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    std::fs::remove_file(lab.load("ca").cert_file("web")).unwrap();
    let ca = lab.load("ca");
    let entry = &ca.entries[0];
    assert_eq!(entry.status, Status::Valid);
    assert!(!entry.can_revoke() && !entry.can_renew() && !entry.can_export());
    assert!(error(revoke(ca.clone(), entry)).contains("missing"));
}

/// Names from the command line may contain spaces.
#[test]
fn names_from_the_command_line() {
    let lab = Lab::with_ca();
    for name in ["one", "two"] {
        run(request(lab.load("ca"), name)).unwrap();
        let ca = lab.load("ca");
        let new = format!("{name} x");
        std::fs::rename(ca.request_file(name), ca.request_file(&new)).unwrap();
        std::fs::rename(ca.key_file(name), ca.key_file(&new)).unwrap();
    }
    run(sign(lab.load("ca"), "one x")).unwrap();
    let ca = lab.load("ca");
    run(revoke(ca.clone(), issued(&ca, "one x"))).unwrap();
    run(delete(lab.load("ca"), "two x")).unwrap();
    let ca = lab.load("ca");
    assert!(ca.pending.is_empty() && !ca.key_file("two x").exists());
    run(request(ca, "three")).unwrap();
    let outside = DeleteRequest {
        name: "../ca".into(),
        ..delete(lab.load("ca"), "three")
    };
    assert!(error(outside).contains("cannot be used"));
}

/// A renewed parent has two certificates; the chain takes the longer one.
#[test]
fn chain_takes_the_newest_parent() {
    let lab = Lab::with_ca();
    run(lab.new_ca("sub", true, None)).unwrap();
    run(lab.sign_ca("ca", "sub", 0, None)).unwrap();
    let root = lab.load("ca");
    let old = root.cert.clone().unwrap();
    let new = lab.dir("new.crt");
    openssl(&[
        "x509",
        "-in",
        path(&root.ca_cert_file()),
        "-signkey",
        path(&root.ca_key()),
        "-days",
        "7000",
        "-out",
        path(&new),
    ]);
    std::fs::copy(&new, root.ca_cert_file()).unwrap();
    let root = lab.load("ca");
    assert!(root.cert.as_ref().unwrap().not_after > old.not_after);
    let (chain, gap) = lab.load("sub").chain([&*root]);
    assert_eq!(gap, None);
    assert_eq!(Some(&chain[1]), root.cert.as_ref());
}

/// Easy-RSA 3.2 also writes the .p12 file as text next to the CA.
#[test]
fn p12_export_leaves_no_copies() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    let ca = lab.load("ca");
    let out = tempfile::tempdir().unwrap();
    run(Export {
        p12_password: Some(secret("p12-password")),
        ..export(ca.clone(), &ca.entries[0], ExportFormat::Pkcs12, out.path())
    })
    .unwrap();
    assert!(out.path().join("web.p12").exists());
    assert!(!ca.pki.join("private/web.p12").exists());
    assert!(!ca.pki.join("inline/web-p12.inline").exists());
}

/// The copy of the key made for OpenVPN goes away together with the key.
#[test]
fn deleting_a_request_deletes_all_copies_of_the_key() {
    let lab = Lab::with_ca();
    run(request(lab.load("ca"), "web")).unwrap();
    let ca = lab.load("ca");
    let copy = ca.pki.join("inline/private/web.inline");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
    std::fs::write(&copy, "key").unwrap();
    run(delete(ca.clone(), "web")).unwrap();
    assert!(!copy.exists() && !ca.key_file("web").exists());
}

/// Commands take a name. It must still mean what the user sees on the screen.
#[test]
fn changes_made_in_the_terminal_are_noticed() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    let old = lab.load("ca");
    run(renew(old.clone(), "web", 50)).unwrap();
    assert!(error(revoke(old.clone(), &old.entries[0])).contains("replaced by another program"));
    let out = tempfile::tempdir().unwrap();
    let stale = export(old.clone(), &old.entries[0], ExportFormat::Pem, out.path());
    assert!(error(stale).contains("replaced by another program"));
    let ca = lab.load("ca");
    assert!(ca.entries.iter().all(|e| e.status != Status::Revoked));

    run(request(ca, "app")).unwrap();
    let old = lab.load("ca");
    run(delete(old.clone(), "app")).unwrap();
    run(request(lab.load("ca"), "app")).unwrap();
    assert!(error(sign(old.clone(), "app")).contains("changed by another program"));
    assert!(error(delete(old, "app")).contains("changed by another program"));
    run(sign(lab.load("ca"), "app")).unwrap();
}

/// A common name in the vars file must not replace the name from the form.
#[test]
fn common_name_in_vars() {
    let lab = Lab::with_ca();
    std::fs::write(
        lab.load("ca").pki.join("vars"),
        "set_var EASYRSA_REQ_CN \"Shared\"\n",
    )
    .unwrap();
    run(client(lab.load("ca"), "web")).unwrap();
    run(request(lab.load("ca"), "app")).unwrap();
    let ca = lab.load("ca");
    assert_eq!(ca.entries[0].cert.as_ref().unwrap().cn, "web");
    assert_eq!(ca.pending[0].request.cn, "app");
}

/// The debug window shows what the app does without a command.
#[test]
fn file_changes_are_in_the_journal() {
    let lab = Lab::with_ca();
    run(request(lab.load("ca"), "web")).unwrap();
    let ca = lab.load("ca");
    run(delete(ca.clone(), "web")).unwrap();
    let find = |text: String| {
        journal::entries()
            .into_iter()
            .find(|e| e.command.contains(&text))
            .unwrap_or_else(|| panic!("no record: {text}"))
    };
    let created = find(format!("Create {}", lab.dir("ca").display()));
    assert!(created.is_ok() && !created.is_command);
    for file in [ca.key_file("web"), ca.request_file("web")] {
        assert!(find(format!("Delete {}", file.display())).is_ok());
    }
    // A failed change is recorded too.
    let target = lab.dir("no-such-folder/file");
    ca_desk::files::write(&target, b"x", 0o600).unwrap_err();
    assert!(!find(format!("Write {}", target.display())).is_ok());
}

/// The index of OpenSSL writes such names as "\xD0\x91".
#[test]
fn name_of_a_revoked_certificate_is_readable() {
    let lab = Lab::with_ca();
    openssl(&[
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-utf8",
        "-keyout",
        path(&lab.dir("k")),
        "-out",
        path(&lab.dir("r.csr")),
        "-subj",
        "/CN=Бухгалтерія",
    ]);
    run(ImportRequest {
        ca: lab.load("ca"),
        file: lab.dir("r.csr"),
        name: "office".into(),
    })
    .unwrap();
    run(sign(lab.load("ca"), "office")).unwrap();
    let ca = lab.load("ca");
    run(revoke(ca.clone(), &ca.entries[0])).unwrap();
    assert_eq!(lab.load("ca").entries[0].name, "Бухгалтерія");
}

/// Certificates of one CA share the chain file. It is not a conflict.
#[test]
fn export_of_two_certificates_to_one_folder() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "one")).unwrap();
    run(client(lab.load("ca"), "two")).unwrap();
    let ca = lab.load("ca");
    let out = tempfile::tempdir().unwrap();
    for entry in &ca.entries {
        run(export(ca.clone(), entry, ExportFormat::Pem, out.path())).unwrap();
    }
    std::fs::write(out.path().join("ca-chain.crt"), "other").unwrap();
    std::fs::remove_file(out.path().join("one.key")).unwrap();
    let again = export(
        ca.clone(),
        issued(&ca, "one"),
        ExportFormat::Pem,
        out.path(),
    );
    assert!(error(again).contains("ca-chain.crt already exists"));
    assert!(!out.path().join("one.key").exists());
}

/// The parent has revoked an intermediate CA, so its certificates do not work.
#[test]
fn revoked_ca() {
    let lab = Lab::with_ca();
    run(lab.new_ca("sub", true, None)).unwrap();
    run(lab.sign_ca("ca", "sub", 0, None)).unwrap();
    let parent = lab.load("ca");
    assert_eq!(
        family::problem(&lab.load("sub"), std::slice::from_ref(&parent)),
        None
    );
    run(revoke(parent.clone(), &parent.entries[0])).unwrap();
    let parent = lab.load("ca");
    assert_eq!(
        family::problem(&lab.load("sub"), std::slice::from_ref(&parent)),
        Some(family::Problem::Revoked)
    );
    // The same key must not get a new certificate, even from an old request.
    std::fs::remove_file(lab.load("sub").ca_cert_file()).unwrap();
    let request = lab.load("sub").request.clone().unwrap();
    std::fs::write(parent.request_file("sub"), request.pem()).unwrap();
    assert!(error(lab.sign_ca("ca", "sub", 0, None)).contains("has revoked this CA"));
}

/// Easy-RSA 3.2 "expire" frees the name of a certificate that still works.
/// Its request is on the page again, but its key must stay.
#[test]
fn key_of_a_working_certificate_is_not_deleted() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    let pki = lab.load("ca").pki.clone();
    std::fs::create_dir_all(pki.join("expired")).unwrap();
    std::fs::rename(pki.join("issued/web.crt"), pki.join("expired/web.crt")).unwrap();
    let delete = || delete(lab.load("ca"), "web");
    assert_eq!(lab.load("ca").pending[0].name, "web");
    assert!(error(delete()).contains("still works"));
    assert!(pki.join("private/web.key").exists());

    // After the revocation nothing needs the key.
    let mut index = std::fs::read_to_string(pki.join("index.txt")).unwrap();
    index = index.replacen("V\t", "R\t", 1);
    index = index.replacen("Z\t\t", "Z\t261222143910Z\t", 1);
    std::fs::write(pki.join("index.txt"), index).unwrap();
    run(delete()).unwrap();
    assert!(!pki.join("private/web.key").exists());
}

/// Renewal must not touch a certificate that the user has not seen.
#[test]
fn renewal_of_a_replaced_certificate() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    let old = lab.load("ca");
    run(revoke(old.clone(), issued(&old, "web"))).unwrap();
    run(client(lab.load("ca"), "web")).unwrap();
    assert!(error(renew(old, "web", 100)).contains("replaced by another program"));
    run(renew(lab.load("ca"), "web", 100)).unwrap();
}

/// Files that the user made in the terminal are not touched by the export.
#[test]
fn p12_export_keeps_the_files_of_the_user() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    let ca = lab.load("ca");
    let made = ca.pki.join("private/web.p12");
    let copies = [
        ca.pki.join("inline/web-p12.inline"),
        ca.pki.join("inline/private/web.p12-inline"),
    ];
    let out = tempfile::tempdir().unwrap();
    let p12 = || Export {
        replace: true,
        p12_password: Some(secret("p12-password")),
        ..export(ca.clone(), &ca.entries[0], ExportFormat::Pkcs12, out.path())
    };
    run(p12()).unwrap();
    assert!(copies.iter().all(|copy| !copy.exists()));

    std::fs::write(&made, "from the terminal").unwrap();
    run(p12()).unwrap();
    assert_eq!(std::fs::read(&made).unwrap(), b"from the terminal");
    assert!(copies.iter().all(|copy| !copy.exists()));
}

/// The same key may already be in the folder, but open to everybody.
#[test]
fn exported_key_is_closed_for_others() {
    let lab = Lab::with_ca();
    run(client(lab.load("ca"), "web")).unwrap();
    let ca = lab.load("ca");
    let out = tempfile::tempdir().unwrap();
    let pem = || export(ca.clone(), &ca.entries[0], ExportFormat::Pem, out.path());
    run(pem()).unwrap();
    let key = out.path().join("web.key");
    std::fs::set_permissions(&key, PermissionsExt::from_mode(0o644)).unwrap();
    run(pem()).unwrap();
    assert!(!ca_desk::files::is_exposed(&key));
}

/// An earlier certificate is used again only if it is what the user asks for.
#[test]
fn signing_a_ca_again_with_other_levels() {
    let lab = Lab::with_ca();
    run(lab.new_ca("sub", true, None)).unwrap();
    run(lab.sign_ca("ca", "sub", 0, None)).unwrap();
    std::fs::remove_file(lab.load("sub").ca_cert_file()).unwrap();
    assert!(error(lab.sign_ca("ca", "sub", 1, None)).contains("already has a certificate"));
    run(SignCa {
        name: "sub-more".into(),
        ..lab.sign_ca("ca", "sub", 1, None)
    })
    .unwrap();
    assert_eq!(lab.load("sub").cert.as_ref().unwrap().path_len, Some(1));
}

/// Renewal by Easy-RSA would drop the level limit of a CA certificate.
#[test]
fn ca_certificate_is_not_renewed_as_an_ordinary_one() {
    let lab = Lab::with_ca();
    run(lab.new_ca("sub", true, None)).unwrap();
    run(lab.sign_ca("ca", "sub", 0, None)).unwrap();
    assert!(error(renew(lab.load("ca"), "sub", 50)).contains("CA certificate"));
}

/// A damaged key is not a wrong password.
#[test]
fn damaged_key_is_named() {
    let lab = Lab::with_ca();
    let key = lab.load("ca").ca_key();
    std::fs::write(
        &key,
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    let text = error(client(lab.load("ca"), "web"));
    assert!(text.contains("damaged"), "{text}");
}

/// A damaged request takes a name, so the app shows it and can delete it.
#[test]
fn damaged_request_is_shown_and_deleted() {
    let lab = Lab::with_ca();
    for name in ["web", "good"] {
        run(request(lab.load("ca"), name)).unwrap();
    }
    let file = lab.load("ca").request_file("web");
    let good = std::fs::read(&file).unwrap();
    std::fs::write(&file, &good[..good.len() / 2]).unwrap();

    let ca = lab.load("ca");
    assert_eq!((ca.pending.len(), ca.damaged.len()), (1, 1));
    assert_eq!(ca.damaged[0].name, "web");
    let delete = |name: &str| DeleteDamaged {
        ca: ca.clone(),
        name: name.into(),
    };
    // A good request is safe, also if it was repaired in the meantime.
    assert!(error(delete("good")).contains("another program"));
    std::fs::write(&file, &good).unwrap();
    assert!(error(delete("web")).contains("another program"));

    std::fs::write(&file, "").unwrap();
    run(delete("web")).unwrap();
    let ca = lab.load("ca");
    assert!(ca.damaged.is_empty() && !file.exists());
    assert!(ca.key_file("web").exists());
}

/// What cannot be opened may be good, so it is not deleted.
#[test]
fn request_without_access_is_not_deleted() {
    let lab = Lab::with_ca();
    let ca = lab.load("ca");
    // Reading a folder fails for every user, root included.
    std::fs::create_dir(ca.request_file("web")).unwrap();
    assert_eq!(lab.load("ca").damaged.len(), 1);
    let name = "web".into();
    assert!(error(DeleteDamaged { ca, name }).contains("not a file"));
}
