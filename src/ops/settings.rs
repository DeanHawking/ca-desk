//! Checks and saves the "vars" file of a CA.

use super::{Operation, refresh};
use crate::easyrsa::EasyRsa;
use crate::files;
use crate::model::{Ca, CaState};
use crate::state;
use crate::vars::Vars;
use anyhow::{Context, Result, bail};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Checks and saves the "vars" file. The previous text stays in ".ca-desk/vars.bak".
pub struct SaveVars {
    pub ca: Arc<Ca>,
    /// Text that the user started with. None if there was no file.
    pub original: Option<String>,
    pub text: String,
}

impl Operation for SaveVars {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        refresh(&mut self.ca)
    }

    fn run(&self, easyrsa: &EasyRsa) -> Result<()> {
        // The shell does not understand Windows line ends.
        let mut text = self.text.replace("\r\n", "\n");
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        let path = self.ca.vars.as_deref();
        let current = path.map(std::fs::read_to_string).transpose()?;
        if current != self.original {
            bail!("The file was changed by another program. Close this window and open it again");
        }
        Vars::parse(&text).check()?;
        self.try_out(easyrsa, &text)?;
        match (path, current) {
            (Some(path), Some(current)) => {
                // A link stays a link: its target gets the new text.
                let path = path.canonicalize()?;
                let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
                state::write(&state::backup_file(&self.ca.root), current.as_bytes(), mode)?;
                files::write(&path, text.as_bytes(), mode)
            }
            _ => files::write(&self.ca.pki.join("vars"), text.as_bytes(), files::PRIVATE),
        }
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.ca.pki.clone()]
    }
}

impl SaveVars {
    /// Lets Easy-RSA load the new text before it replaces the old one.
    /// The command only shows information.
    fn try_out(&self, easyrsa: &EasyRsa, text: &str) -> Result<()> {
        let ca = &*self.ca;
        let command: &[&str] = match ca.state {
            CaState::AwaitingSignature => &["show-req", "ca"],
            _ if ca.key.exists() => &["show-ca"],
            // Every other command needs the CA key.
            _ => return Ok(()),
        };
        let tmp = files::temporary(".vars", text.as_bytes())?;
        easyrsa
            .call_in(&ca.root, &ca.pki, Some(tmp.path().to_path_buf()))
            .run(command)
            .map(|_| ())
            .map_err(|e| anyhow::anyhow!(friendly(&format!("{e:#}"), tmp.path())))
            .context("Easy-RSA does not accept this file")
    }
}

/// Replaces the name of the temporary file in the error text.
fn friendly(error: &str, tmp: &Path) -> String {
    error.replace(&tmp.display().to_string(), "vars")
}
