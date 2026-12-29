//! User interface.
//!
//! - `window`: the main window, the list of CAs and the settings;
//! - `pages`: tabs of an open CA;
//! - `dialogs`: forms and details, one file for each subject;
//! - `form`, `widgets`: shared parts;
//! - `commands`: the panel with commands;
//! - `colored`: text with colors;
//! - `theme`: appearance.

mod colored;
mod commands;
mod dialogs;
mod form;
mod pages;
mod sidebar;
mod theme;
mod widgets;
pub mod window;
