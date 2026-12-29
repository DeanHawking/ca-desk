//! Closes private keys for other users.

use super::{Operation, refresh};
use crate::easyrsa::EasyRsa;
use crate::files;
use crate::model::Ca;
use anyhow::Result;
use std::path::PathBuf;
use std::sync::Arc;

/// Leaves access to the private keys of a CA only for their owner.
pub struct ProtectKeys {
    pub ca: Arc<Ca>,
}

impl Operation for ProtectKeys {
    type Output = ();

    fn refresh(&mut self) -> Result<()> {
        refresh(&mut self.ca)
    }

    fn run(&self, _: &EasyRsa) -> Result<()> {
        let mut keys = self.ca.exposed_keys.iter();
        keys.try_for_each(|key| files::protect(key))
    }

    fn changes(&self) -> Vec<PathBuf> {
        vec![self.ca.pki.clone()]
    }
}
