//! The list of CAs that the user has added: loads them, sorts them by family
//! and notices changes on disk. Also keeps the settings of the app.

use crate::config::{Config, Theme};
use crate::family::{self, Problem};
use crate::model::Ca;
use crate::store;
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// One CA of the list, or the reason why it cannot be loaded.
#[derive(Debug, PartialEq)]
pub struct Item {
    pub dir: PathBuf,
    pub ca: Result<Arc<Ca>, String>,
    /// Number of CAs above it in the list.
    pub depth: usize,
    pub problem: Option<Problem>,
}

/// Settings file and the CAs that it names.
pub struct Library {
    path: PathBuf,
    config: Config,
    items: Vec<Item>,
}

impl Library {
    /// Reads the settings. The CAs are loaded by [`Library::reload`].
    pub fn open(path: PathBuf) -> Self {
        Self {
            config: Config::load(&path),
            path,
            items: Vec::new(),
        }
    }

    /// CAs in the order of the list, as they were at the last reload.
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// All CAs that were loaded without errors.
    pub fn cas(&self) -> Vec<Arc<Ca>> {
        let loaded = self.items.iter().filter_map(|i| i.ca.as_ref().ok());
        loaded.cloned().collect()
    }

    /// Reads all CAs again.
    pub fn reload(&mut self) {
        self.items = load(&self.config.directories);
    }

    /// Compares the files with the loaded CAs.
    pub fn changed_on_disk(&self) -> bool {
        load(&self.config.directories) != self.items
    }

    /// Tells whether the folder is in the list.
    pub fn contains(&self, dir: &Path) -> bool {
        self.config.directories.iter().any(|d| d == dir)
    }

    /// Adds a CA folder. The change works even if it cannot be saved.
    pub fn add(&mut self, dir: PathBuf) -> Result<()> {
        self.config.add(dir);
        self.config.save(&self.path)
    }

    /// Removes a CA from the list. Its files stay on disk.
    pub fn remove(&mut self, dir: &Path) -> Result<()> {
        self.config.directories.retain(|d| d != dir);
        self.config.save(&self.path)
    }

    /// Theme chosen by the user.
    pub fn theme(&self) -> Theme {
        self.config.theme
    }

    /// Remembers the theme.
    pub fn set_theme(&mut self, theme: Theme) -> Result<()> {
        self.config.theme = theme;
        self.config.save(&self.path)
    }
}

/// Loads the folders. Each CA follows its parent, broken ones are at the end.
fn load(directories: &[PathBuf]) -> Vec<Item> {
    let (mut dirs, mut cas, mut broken) = (Vec::new(), Vec::new(), Vec::new());
    for dir in directories {
        match store::load(dir) {
            Ok(ca) => {
                dirs.push(dir.clone());
                cas.push(Arc::new(ca));
            }
            Err(e) => broken.push(Item {
                dir: dir.clone(),
                ca: Err(format!("{e:#}")),
                depth: 0,
                problem: None,
            }),
        }
    }
    let mut items: Vec<Item> = family::tree(&cas)
        .into_iter()
        .map(|(index, depth)| Item {
            dir: dirs[index].clone(),
            ca: Ok(cas[index].clone()),
            depth,
            problem: family::problem(&cas[index], &cas),
        })
        .collect();
    items.append(&mut broken);
    items
}
