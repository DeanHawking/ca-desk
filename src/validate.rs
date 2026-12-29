//! Checks names, domains and passwords from the forms before they reach Easy-RSA,
//! and suggests names for files and folders.

use anyhow::{Result, bail};
use std::net::IpAddr;

/// Minimum length of a new password.
pub const MIN_PASSWORD: usize = 8;

/// Checks a short name that Easy-RSA uses as a file name.
pub fn name(value: &str) -> Result<()> {
    if value.is_empty() {
        bail!("Enter a name");
    }
    if value.len() > 64 {
        bail!("The name is longer than 64 characters");
    }
    if !value.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        bail!("The name must start with a letter or a digit");
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        bail!("Use only Latin letters, digits, dot, dash and underscore in the name");
    }
    if value.eq_ignore_ascii_case("ca") {
        bail!("The name \"ca\" is reserved by Easy-RSA");
    }
    Ok(())
}

/// Checks a name that Easy-RSA already uses. It may come from the command line,
/// so the rules are softer: only what could change the meaning of a command is refused.
pub fn existing_name(value: &str) -> Result<()> {
    if value.is_empty() || value.starts_with(['-', '.']) || value.contains(['/', '\n']) {
        bail!("The name \"{value}\" cannot be used in commands");
    }
    Ok(())
}

/// Checks the common name of a CA.
pub fn common_name(value: &str) -> Result<()> {
    if value.is_empty() {
        bail!("Enter the CA name");
    }
    if value.chars().count() > 64 {
        bail!("The CA name is longer than 64 characters");
    }
    // These characters have a special meaning in the Easy-RSA scripts.
    if value
        .chars()
        .any(|c| c.is_control() || "'\"`$&\\/#^=<>|".contains(c))
    {
        bail!("Remove special characters from the CA name");
    }
    Ok(())
}

/// Turns "a.test 10.0.0.1" into "DNS:a.test,IP:10.0.0.1".
pub fn sans(value: &str) -> Result<Option<String>> {
    let mut out: Vec<String> = Vec::new();
    for item in items(value) {
        let bare = ["DNS:", "IP:", "email:"]
            .iter()
            .find_map(|p| item.strip_prefix(p))
            .unwrap_or(item);
        let entry = if let Ok(ip) = bare.parse::<IpAddr>() {
            format!("IP:{ip}")
        } else if is_dns(bare) {
            format!("DNS:{}", bare.to_ascii_lowercase())
        } else if is_email(bare) {
            format!("email:{bare}")
        } else {
            bail!("\"{item}\" is not a DNS name, IP address or email");
        };
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    Ok((!out.is_empty()).then(|| out.join(",")))
}

/// Names with "_". Internal services use them, but browsers may refuse such a certificate.
pub fn unusual_names(sans: &str) -> Vec<&str> {
    items(sans)
        .filter(|name| name.contains('_') && !name.contains('@'))
        .collect()
}

/// Splits a list of names by spaces, line ends, commas and semicolons.
fn items(list: &str) -> impl Iterator<Item = &str> {
    list.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
        .filter(|item| !item.is_empty())
}

/// Joins the names that [`sans`] accepts. A request may also contain
/// other kinds of names, which the app cannot sign.
pub fn supported_sans(names: &[String]) -> String {
    let good: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|name| matches!(sans(name), Ok(Some(_))))
        .collect();
    good.join(" ")
}

/// Makes a valid name for files from any text, or an empty string.
pub fn suggest_name(text: &str) -> String {
    let text: String = text
        .chars()
        .map(|c| match c {
            '.' | '_' => c,
            _ if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
            _ => '-',
        })
        .collect();
    let parts: Vec<&str> = text.split('-').filter(|part| !part.is_empty()).collect();
    let text = parts.join("-");
    let text = text.trim_matches(['.', '_', '-']);
    let text = &text[..text.len().min(64)];
    if name(text).is_ok() {
        text.to_owned()
    } else {
        String::new()
    }
}

/// Makes a folder name from the name of a CA.
pub fn suggest_folder(cn: &str) -> String {
    let text: String = cn
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect();
    let parts: Vec<&str> = text.split('-').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        "ca".into()
    } else {
        parts.join("-")
    }
}

/// Checks a new password and its confirmation.
pub fn new_password(first: &str, second: &str) -> Result<()> {
    if first.chars().count() < MIN_PASSWORD {
        bail!("The password must have at least {MIN_PASSWORD} characters");
    }
    if first != second {
        bail!("The passwords do not match");
    }
    Ok(())
}

/// Checks a host name. It may start with "*.".
fn is_dns(value: &str) -> bool {
    let host = value.strip_prefix("*.").unwrap_or(value);
    // A name made of digits and dots only is a mistyped IP address.
    if host.is_empty() || host.len() > 253 || host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    })
}

/// Simple check of an email address.
fn is_email(value: &str) -> bool {
    value.split_once('@').is_some_and(|(user, host)| {
        !user.is_empty()
            && user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c))
            && !host.starts_with('*')
            && is_dns(host)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["web", "wildcard.example.com", "a_b-1"] {
            assert!(name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-x", "../x", "a/b", "a b", "ca", "*.test", ".x"] {
            assert!(name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn san_types_are_detected() {
        assert_eq!(
            sans("*.example.com, example.com 10.0.0.1 ::1 me@example.com example.com")
                .unwrap()
                .unwrap(),
            "DNS:*.example.com,DNS:example.com,IP:10.0.0.1,IP:::1,email:me@example.com"
        );
        assert_eq!(
            sans("a.test\r\nb.test").unwrap().unwrap(),
            "DNS:a.test,DNS:b.test"
        );
        assert_eq!(sans("  ").unwrap(), None);
        for bad in [
            "10.0.0.999",
            "a..b",
            "x*.test",
            "a=b",
            "otherName:1",
            "$(id)",
        ] {
            assert!(sans(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unusual_names_are_found() {
        assert_eq!(
            unusual_names("a_b.test web.test,_x.test\r\nc_d.test"),
            ["a_b.test", "_x.test", "c_d.test"]
        );
        assert!(unusual_names("web.test my_name@web.test 10.0.0.1").is_empty());
    }

    #[test]
    fn san_types_have_own_rules() {
        for (good, result) in [
            ("DNS:web.test", "DNS:web.test"),
            ("IP:10.0.0.1", "IP:10.0.0.1"),
            ("fd00::1", "IP:fd00::1"),
            ("email:me+ca@web.test", "email:me+ca@web.test"),
        ] {
            assert_eq!(sans(good).unwrap().unwrap(), result);
        }
        for bad in [
            "https://web.test",
            "URI:https://web.test",
            "-web.test",
            "web-.test",
            "*.*.test",
            "1.2.3",
            "fd00::zz",
            "@web.test",
            "me@*.test",
            "me@",
        ] {
            assert!(sans(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn common_names() {
        assert!(common_name("Example Root CA 2026").is_ok());
        assert!(common_name("Кореневий CA").is_ok());
        assert!(common_name("a\"b").is_err());
        assert!(common_name("$(id)").is_err());
    }

    #[test]
    fn suggestions() {
        assert_eq!(suggest_name("Web.example.com"), "web.example.com");
        assert_eq!(suggest_name("my server (1)"), "my-server-1");
        assert_eq!(suggest_name("сервер"), "");
        assert_eq!(suggest_name("сервер-web"), "web");
        assert_eq!(suggest_name("CA"), "");
        assert_eq!(suggest_folder("Company Root CA"), "company-root-ca");
        assert_eq!(suggest_folder("!"), "ca");
        let names = ["a.test", "URI:https://a.test/x", "10.0.0.1"].map(String::from);
        assert_eq!(supported_sans(&names), "a.test 10.0.0.1");
    }

    #[test]
    fn existing_names() {
        assert!(existing_name("x y").is_ok());
        for bad in ["", "-x", "../x", ".x", "a/b"] {
            assert!(existing_name(bad).is_err(), "{bad}");
        }
    }
}
