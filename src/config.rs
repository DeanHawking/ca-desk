//! Settings of the app: the list of CA folders and the theme.
//! They are in `~/.config/ca-desk/config.json`.

use crate::files;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Color theme of the app.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    /// Follows the desktop settings.
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    /// Choices in the order of the menu.
    pub const ALL: [Theme; 3] = [Self::System, Self::Light, Self::Dark];

    /// Name for the settings file and the menu action.
    pub fn id(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    /// Text on the button.
    pub fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }
}

/// Contents of `config.json`.
#[derive(Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default, deserialize_with = "theme_or_default")]
    pub theme: Theme,
    #[serde(default)]
    pub directories: Vec<PathBuf>,
}

/// An unknown theme must not make the whole file unreadable.
fn theme_or_default<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> std::result::Result<Theme, D::Error> {
    let value = serde_json::Value::deserialize(value)?;
    Ok(serde_json::from_value(value).unwrap_or_default())
}

impl Config {
    /// Reads the settings. A missing file means the defaults.
    /// A damaged one is put aside, so the next change does not erase it.
    pub fn load(path: &Path) -> Self {
        Self::try_load(path).unwrap_or_else(|e| {
            eprintln!("Cannot read the settings: {e:#}");
            files::set_aside(path).ok();
            Self::default()
        })
    }

    /// Reads the settings or tells what is wrong with the file.
    fn try_load(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(data) => Ok(serde_json::from_slice(&data)?),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes the settings and creates their folder.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent()
            && !dir.exists()
        {
            files::create_folder(dir)?;
        }
        // A link stays a link: its target gets the new text.
        let path = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        files::write(&path, &serde_json::to_vec_pretty(self)?, files::PRIVATE)
    }

    /// Adds a CA folder unless it is already there.
    pub fn add(&mut self, dir: PathBuf) {
        if !self.directories.contains(&dir) {
            self.directories.push(dir);
        }
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn settings_of_the_first_version_still_load() {
        let old: Config = serde_json::from_str(r#"{"directories":["/a"]}"#).unwrap();
        assert_eq!((old.theme, old.directories.len()), (Theme::System, 1));
    }

    #[test]
    fn theme_is_saved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x/config.json");
        let config = Config {
            theme: Theme::Dark,
            ..Config::default()
        };
        config.save(&path).unwrap();
        assert_eq!(Config::load(&path).theme, Theme::Dark);
    }

    #[test]
    fn damaged_settings_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, "{ \"directories\": [\"/a\"").unwrap();
        assert!(Config::load(&path).directories.is_empty());
        assert!(dir.path().join("config.json.broken").exists());
        std::fs::write(&path, r#"{"theme":"pink","directories":["/a"]}"#).unwrap();
        assert_eq!(Config::load(&path).directories.len(), 1);
    }

    /// A link, for example to a folder with dotfiles, stays a link.
    #[test]
    fn linked_settings_stay_linked() {
        let dir = tempfile::tempdir().unwrap();
        let (link, target) = (dir.path().join("config.json"), dir.path().join("real.json"));
        std::fs::write(&target, "{}").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut config = Config::load(&link);
        config.add("/a".into());
        config.save(&link).unwrap();
        assert!(link.is_symlink());
        assert_eq!(Config::load(&target).directories.len(), 1);
    }

    /// Settings that cannot be read are kept too. Earlier copies are not lost.
    #[test]
    fn unreadable_settings_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        for copy in ["config.json.broken", "config.json.broken-2"] {
            // Reading a folder fails for every user, root included.
            std::fs::create_dir(&path).unwrap();
            assert!(Config::load(&path).directories.is_empty());
            assert!(!path.exists() && dir.path().join(copy).is_dir());
        }
    }
}
