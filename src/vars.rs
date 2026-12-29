//! Reads the "vars" file with the settings of one CA and checks its values.
//!
//! The file is a shell script. The app only looks for simple assignments in it
//! and never runs it.

use crate::files;
use anyhow::{Result, bail};
use std::collections::BTreeMap;
use std::path::Path;

/// Settings that the forms of the app replace, because each form asks for them.
/// The second value is what Easy-RSA takes as "not set".
pub const REPLACED: [(&str, &str); 5] = [
    ("EASYRSA_REQ_CN", "ChangeMe"),
    ("EASYRSA_NO_PASS", ""),
    // Would add names from a request that the user has not approved.
    ("EASYRSA_CP_EXT", ""),
    ("EASYRSA_START_DATE", ""),
    ("EASYRSA_END_DATE", ""),
];

/// Text for a CA that has no file yet: the main settings, all turned off.
pub const TEMPLATE: &str = "\
# Settings of this CA. Remove \"#\" at the start of a line to turn it on.

# Certificate subject: cn_only or org
#set_var EASYRSA_DN \"cn_only\"
#set_var EASYRSA_REQ_COUNTRY \"US\"
#set_var EASYRSA_REQ_PROVINCE \"Province\"
#set_var EASYRSA_REQ_CITY \"City\"
#set_var EASYRSA_REQ_ORG \"Company\"
#set_var EASYRSA_REQ_EMAIL \"admin@example.com\"
#set_var EASYRSA_REQ_OU \"IT\"

# Key type: ec with a curve (prime256v1, secp384r1, secp521r1) or ed
#set_var EASYRSA_ALGO ec
#set_var EASYRSA_CURVE prime256v1

# Key type: rsa with a size (2048, 3072, 4096)
#set_var EASYRSA_ALGO rsa
#set_var EASYRSA_KEY_SIZE 4096

# Validity in days
#set_var EASYRSA_CERT_EXPIRE 397
#set_var EASYRSA_CRL_DAYS 180

# Signature digest: sha256, sha384 or sha512
#set_var EASYRSA_DIGEST \"sha256\"

# Add the certificate name to its DNS names if the list is empty
#set_var EASYRSA_AUTO_SAN 1
";

/// Digests that Easy-RSA accepts.
const DIGESTS: [&str; 6] = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512"];

/// Settings that are turned on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vars(BTreeMap<String, String>);

impl Vars {
    /// Reads the file. If this fails, there are no settings.
    pub fn read(path: &Path) -> Self {
        files::read(path, files::CERT_LIMIT)
            .map(|data| Self::parse(&String::from_utf8_lossy(&data)))
            .unwrap_or_default()
    }

    /// Finds assignments in the text.
    pub fn parse(text: &str) -> Self {
        let mut vars = BTreeMap::new();
        for line in text.lines() {
            let line = line.trim();
            if let Some((name, value)) = command(line, "set_var") {
                // Easy-RSA keeps the first value.
                vars.entry(name.to_owned()).or_insert(value);
            } else if let Some((name, value)) =
                command(line, "force_set_var").or_else(|| assignment(line))
            {
                vars.insert(name.to_owned(), value);
            }
        }
        // The shell would calculate these values, so they are unknown here.
        vars.retain(|_, value| !value.contains(['$', '`']));
        Vars(vars)
    }

    /// Value of a setting. None if it is turned off.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    /// Positive number of days.
    pub fn days(&self, name: &str) -> Option<u32> {
        self.get(name)?.parse().ok().filter(|days| *days > 0)
    }

    /// Finds wrong values that Easy-RSA notices only during signing.
    pub fn check(&self) -> Result<()> {
        for name in [
            "EASYRSA_KEY_SIZE",
            "EASYRSA_CA_EXPIRE",
            "EASYRSA_CERT_EXPIRE",
            "EASYRSA_CRL_DAYS",
        ] {
            if let Some(value) = self.get(name)
                && self.days(name).is_none()
            {
                bail!("{name} must be a positive number, not \"{value}\"");
            }
        }
        if let Some(value) = self.get("EASYRSA_DN")
            && !["cn_only", "org"].contains(&value)
        {
            bail!("EASYRSA_DN must be \"cn_only\" or \"org\", not \"{value}\"");
        }
        if let Some(value) = self.get("EASYRSA_DIGEST")
            && !DIGESTS.contains(&value)
        {
            bail!(
                "EASYRSA_DIGEST must be one of: {}. Not \"{value}\"",
                DIGESTS.join(", ")
            );
        }
        for name in ["EASYRSA_PASSIN", "EASYRSA_PASSOUT"] {
            if self.0.contains_key(name) {
                bail!("Easy-RSA does not allow passwords in this file. Remove {name}");
            }
        }
        Ok(())
    }
}

/// Parses "command NAME value".
fn command<'a>(line: &'a str, command: &str) -> Option<(&'a str, String)> {
    let rest = line.strip_prefix(command)?;
    let rest = rest.strip_prefix([' ', '\t'])?.trim_start();
    let (name, value) = rest.split_once([' ', '\t'])?;
    Some((setting(name)?, unquote(value.trim_start())))
}

/// Parses "NAME=value".
fn assignment(line: &str) -> Option<(&str, String)> {
    let (name, value) = line.split_once('=')?;
    Some((setting(name)?, unquote(value)))
}

/// Accepts only names of Easy-RSA settings.
fn setting(name: &str) -> Option<&str> {
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '_';
    (name.starts_with("EASYRSA") && name.chars().all(plain)).then_some(name)
}

/// Returns the first word without its quotes.
fn unquote(value: &str) -> String {
    let quoted = |mark: char| value.strip_prefix(mark)?.split(mark).next();
    let word = quoted('"').or_else(|| quoted('\''));
    word.unwrap_or_else(|| value.split([' ', '\t', ';']).next().unwrap_or_default())
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_like_easyrsa() {
        let vars = Vars::parse(
            "#set_var EASYRSA_DN \"org\"\nset_var EASYRSA_CERT_EXPIRE\t90 # days\n\
             set_var EASYRSA_CERT_EXPIRE 10\n  set_var EASYRSA_REQ_ORG \"My Org\"\n\
             EASYRSA_ALGO=ec\nset_var EASYRSA_EXT_DIR \"$EASYRSA/x\"\nset_variable X 1\n",
        );
        assert_eq!(vars.get("EASYRSA_DN"), None);
        assert_eq!(vars.days("EASYRSA_CERT_EXPIRE"), Some(90));
        assert_eq!(vars.get("EASYRSA_REQ_ORG"), Some("My Org"));
        assert_eq!(vars.get("EASYRSA_ALGO"), Some("ec"));
        assert_eq!(vars.get("EASYRSA_EXT_DIR"), None);
        assert!(vars.check().is_ok());
    }

    #[test]
    fn wrong_values() {
        for bad in [
            "EASYRSA_CERT_EXPIRE ten",
            "EASYRSA_KEY_SIZE 0",
            "EASYRSA_DN xx",
            "EASYRSA_DIGEST foo",
            "EASYRSA_PASSIN pass:1",
        ] {
            assert!(Vars::parse(&format!("set_var {bad}")).check().is_err());
        }
        assert_eq!(Vars::parse(TEMPLATE), Vars::default());
    }
}
