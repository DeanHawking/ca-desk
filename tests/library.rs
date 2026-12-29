//! The list of CAs and the warnings about them.
#![allow(clippy::disallowed_methods)]

mod common;

use ca_desk::config::Theme;
use ca_desk::family::Problem;
use ca_desk::health::{self, Fix};
use ca_desk::library::Library;
use ca_desk::ops::*;
use common::*;
use std::os::unix::fs::PermissionsExt;

/// Text of the warning about a CA. Empty if everything is fine.
fn warning(lab: &Lab, name: &str, known: &[&str]) -> String {
    let known: Vec<_> = known.iter().map(|n| lab.load(n)).collect();
    health::check(&lab.load(name), &known).map_or(String::new(), |w| w.text)
}

#[test]
fn list_of_cas() {
    let lab = Lab::new();
    run(lab.new_ca("sub", true, None)).unwrap();
    run(lab.new_ca("root", false, None)).unwrap();
    run(lab.sign_ca("root", "sub", 0, None)).unwrap();
    let settings = lab.dir("settings/config.json");
    let mut library = Library::open(settings.clone());
    for dir in ["missing", "sub", "root", "sub"] {
        library.add(lab.dir(dir)).unwrap();
    }
    library.set_theme(Theme::Dark).unwrap();
    assert!(library.items().is_empty() && library.changed_on_disk());
    library.reload();
    assert!(!library.changed_on_disk());

    // The CA follows its parent, the broken one is last.
    let shown: Vec<_> = library.items().iter().map(|i| (&i.dir, i.depth)).collect();
    let expected = [("root", 0), ("sub", 1), ("missing", 0)].map(|(n, d)| (lab.dir(n), d));
    assert_eq!(shown, expected.each_ref().map(|(dir, depth)| (dir, *depth)));
    assert!(library.items()[2].ca.is_err());
    assert_eq!(library.cas().len(), 2);

    // Changes outside the app are noticed, also in the files of the app.
    let root = lab.load("root");
    run(revoke(root.clone(), issued(&root, "sub"))).unwrap();
    assert!(library.changed_on_disk());
    library.reload();
    assert_eq!(library.items()[1].problem, Some(Problem::Revoked));
    std::fs::remove_file(lab.load("sub").chain_file()).unwrap();
    assert!(library.changed_on_disk());

    // The next start finds the same list.
    library.remove(&lab.dir("missing")).unwrap();
    let library = Library::open(settings);
    assert_eq!(library.theme(), Theme::Dark);
    assert!(library.contains(&lab.dir("sub")) && !library.contains(&lab.dir("missing")));
}

#[test]
fn warnings_about_a_ca() {
    let lab = Lab::new();
    run(lab.new_ca("root", false, None)).unwrap();
    run(lab.new_ca("sub", true, None)).unwrap();
    assert_eq!(warning(&lab, "root", &[]), "");
    assert!(warning(&lab, "sub", &[]).contains("must sign this CA"));
    run(SignCa {
        days: 30,
        ..lab.sign_ca("root", "sub", 0, None)
    })
    .unwrap();
    let ends = warning(&lab, "sub", &["root"]);
    assert!(
        ends.contains("expires in") && ends.contains("Renew it"),
        "{ends}"
    );

    // Open keys are more important, and the app can fix them.
    let key = lab.load("sub").ca_key();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let found = health::check(&lab.load("sub"), &[]).unwrap();
    assert_eq!(found.fix, Some(Fix::ProtectKeys));
    run(ProtectKeys {
        ca: lab.load("sub"),
    })
    .unwrap();
    assert!(warning(&lab, "sub", &["root"]).contains("expires in"));

    let root = lab.load("root");
    run(revoke(root.clone(), issued(&root, "sub"))).unwrap();
    assert!(warning(&lab, "sub", &["root", "sub"]).contains("has revoked this CA"));

    std::fs::remove_file(lab.load("root").ca_key()).unwrap();
    assert!(warning(&lab, "root", &[]).contains("private key is not here"));
}
