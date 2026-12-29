//! Finds the Easy-RSA script, builds its command lines and explains its errors.
//! Passwords go through environment variables, never through the command line.

use crate::journal;
use crate::model::{Ca, KeyState};
use crate::process::run_logged;
use crate::store::key_state;
use crate::vars::REPLACED;
use anyhow::{Context, Result, anyhow, bail};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use zeroize::Zeroizing;

/// A password that is wiped from memory when dropped.
pub type Secret = Zeroizing<String>;

/// Folders of Easy-RSA in distributions.
const FOLDERS: [&str; 2] = ["/usr/share/easy-rsa", "/usr/share/easy-rsa/3"];
/// Large RSA keys may take minutes.
const TIMEOUT: Duration = Duration::from_secs(180);
/// Environment variables for passwords: command lines are visible to other users.
const PASSIN: &str = "CADESK_PASSIN";
const PASSOUT: &str = "CADESK_PASSOUT";

/// Location and abilities of the installed Easy-RSA.
#[derive(Clone, Debug)]
pub struct EasyRsa {
    bin: PathBuf,
    /// Newer versions replace "revoke" with "revoke-issued".
    has_revoke_issued: bool,
}

impl EasyRsa {
    /// Finds Easy-RSA: the script from EASYRSA_BIN, otherwise the first one
    /// in PATH or in the usual folders of distributions.
    pub fn find() -> Result<Self> {
        if let Some(bin) = std::env::var_os("EASYRSA_BIN").filter(|bin| !bin.is_empty()) {
            return Self::at(Path::new(&bin)).context("Wrong path in EASYRSA_BIN");
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        let bin = std::env::split_paths(&path)
            .chain(FOLDERS.map(PathBuf::from))
            .map(|dir| dir.join("easyrsa"))
            .find(|bin| bin.is_file())
            .context("Easy-RSA is not installed. Run: sudo apt install easy-rsa")?;
        Self::at(&bin)
    }

    /// Uses the given script and checks which commands it has.
    pub fn at(bin: &Path) -> Result<Self> {
        let script =
            std::fs::read(bin).with_context(|| format!("Cannot read {}", bin.display()))?;
        let script = String::from_utf8_lossy(&script);
        Ok(EasyRsa {
            bin: bin.canonicalize()?,
            has_revoke_issued: script.contains("revoke-issued"),
        })
    }

    /// Path to the script.
    pub fn path(&self) -> &Path {
        &self.bin
    }

    /// Command that revokes a certificate from the "issued" folder.
    pub fn revoke_command(&self) -> &'static str {
        if self.has_revoke_issued {
            "revoke-issued"
        } else {
            "revoke"
        }
    }

    /// Starts building a command for a CA.
    pub fn call(&self, ca: &Ca) -> Call<'_> {
        self.call_in(&ca.root, &ca.pki, ca.vars.clone())
    }

    /// Starts building a command for a PKI that is not loaded yet.
    pub fn call_in(&self, dir: &Path, pki: &Path, vars: Option<PathBuf>) -> Call<'_> {
        let mut options = vec!["--batch".to_owned(), format!("--pki={}", pki.display())];
        if let Some(vars) = vars {
            options.push(format!("--vars={}", vars.display()));
        }
        Call {
            easyrsa: self,
            dir: dir.to_path_buf(),
            options,
            passin: None,
            passout: None,
        }
    }
}

/// One Easy-RSA command line.
pub struct Call<'a> {
    easyrsa: &'a EasyRsa,
    dir: PathBuf,
    options: Vec<String>,
    passin: Option<Secret>,
    passout: Option<Secret>,
}

impl Call<'_> {
    /// Adds "--name=value".
    pub fn opt(mut self, name: &str, value: impl std::fmt::Display) -> Self {
        self.options.push(format!("--{name}={value}"));
        self
    }

    /// Adds the option only if there is a value.
    pub fn maybe_opt(self, name: &str, value: Option<impl std::fmt::Display>) -> Self {
        match value {
            Some(value) => self.opt(name, value),
            None => self,
        }
    }

    /// Password of an existing key.
    pub fn passin(mut self, secret: Option<&Secret>) -> Self {
        self.passin = secret.cloned();
        self
    }

    /// Password for a new key or file.
    pub fn passout(mut self, secret: Option<&Secret>) -> Self {
        self.passout = secret.cloned();
        self
    }

    /// Runs the command and returns its output.
    pub fn run(self, command: &[&str]) -> Result<String> {
        let mut cmd = Command::new(&self.easyrsa.bin);
        // Options first, then the command with its arguments.
        cmd.current_dir(&self.dir).args(&self.options);
        if journal::verbose() {
            cmd.arg("--verbose");
        }
        if self.passin.is_some() {
            cmd.arg(format!("--passin=env:{PASSIN}"));
        }
        if self.passout.is_some() {
            cmd.arg(format!("--passout=env:{PASSOUT}"));
        }
        cmd.args(command);
        // Inherited settings must not change the result.
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("EASYRSA") {
                cmd.env_remove(key);
            }
        }
        // Easy-RSA prefers the environment to the vars file, even if it is empty.
        for (name, value) in REPLACED {
            cmd.env(name, value);
        }
        if let Some(s) = &self.passin {
            cmd.env(PASSIN, s.as_str());
        }
        if let Some(s) = &self.passout {
            cmd.env(PASSOUT, s.as_str());
        }
        match run_logged(cmd, command.first().unwrap_or(&""), TIMEOUT)? {
            (true, out) => Ok(out),
            (false, out) => Err(anyhow!(explain(&out))),
        }
    }
}

/// Opens a private key with OpenSSL to check its password.
/// The vars file may name another OpenSSL.
pub fn check_key_password(ca: &Ca, key: &Path, secret: Option<&Secret>) -> Result<()> {
    let openssl = ca.settings.get("EASYRSA_OPENSSL").unwrap_or("openssl");
    let mut cmd = Command::new(openssl);
    cmd.current_dir(&ca.root)
        .args(["pkey", "-noout", "-in"])
        .arg(key);
    if let Some(s) = secret {
        cmd.env(PASSIN, s.as_str());
        cmd.arg("-passin").arg(format!("env:{PASSIN}"));
    }
    let (ok, _) = run_logged(cmd, "check key password", Duration::from_secs(30))?;
    match (key_state(key), secret) {
        _ if ok => Ok(()),
        (KeyState::Encrypted, None) => bail!("Enter the key password"),
        (KeyState::Encrypted, Some(_)) => bail!("Wrong key password"),
        _ => bail!("The private key is damaged: {}", key.display()),
    }
}

/// Picks the useful part of the Easy-RSA error text.
fn explain(output: &str) -> String {
    let lower = output.to_lowercase();
    if ["bad decrypt", "maybe wrong password", "bad password read"]
        .iter()
        .any(|m| lower.contains(m))
    {
        return "Wrong key password".into();
    }
    if lower.contains("failed to dry-run") {
        // Since version 3.2.7 Easy-RSA hides the message of the shell.
        return (output.lines().find_map(shell_error))
            .unwrap_or_else(|| "Check the quotes and that every line is a set_var".into());
    }
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        // Verbose messages of Easy-RSA.
        .filter(|l| !l.starts_with("# ") && !l.starts_with("> "))
        .collect();
    // The explanation goes after the word "error", version details follow it.
    let after_error = lines
        .iter()
        .position(|l| l.starts_with("Easy-RSA error") || *l == "Error")
        .map(|i| &lines[i + 1..])
        .unwrap_or(&lines);
    let text: Vec<&str> = after_error
        .iter()
        .copied()
        .filter(|l| !l.is_empty() && !l.chars().all(|c| c == '-'))
        .take_while(|l| !l.starts_with("EasyRSA Version") && !l.starts_with("Host:"))
        .take(5)
        .collect();
    if text.is_empty() {
        "Easy-RSA failed. Its output is in the command panel at the bottom of the window (F12)"
            .into()
    } else {
        text.join("\n")
    }
}

/// Turns "/bin/easyrsa: 2: /ca/vars: Syntax error" into "Line 2: Syntax error".
fn shell_error(line: &str) -> Option<String> {
    let (_, rest) = line.split_once("easyrsa: ")?;
    let (number, rest) = rest.split_once(": ")?;
    let (_, message) = rest.split_once(": ")?;
    number.parse::<u32>().ok()?;
    Some(format!("Line {number}: {message}"))
}
