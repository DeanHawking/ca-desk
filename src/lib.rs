//! Everything in CA Desk that does not depend on the user interface.
//!
//! Data:
//! - `model`: what a CA, a certificate and a request are;
//! - `store`: reads the folder of a CA into the model;
//! - `index`, `x509`, `vars`: read `index.txt`, certificates and the `vars` file;
//! - `state`: files of the app in the folder of a CA;
//! - `family`: who has signed whom;
//! - `health`: warnings about a CA;
//! - `library`, `config`: the list of CAs and the settings of the app.
//!
//! Actions:
//! - `ops`: user actions, one structure for each;
//! - `validate`: checks what the user has entered;
//! - `easyrsa`, `process`: start Easy-RSA;
//! - `files`: the only place that changes files;
//! - `journal`, `highlight`: record commands and color them for the panel.
//!
//! `clock` has dates and periods.

pub mod clock;
pub mod config;
pub mod easyrsa;
pub mod family;
pub mod files;
pub mod health;
pub mod highlight;
pub mod index;
pub mod journal;
pub mod library;
pub mod model;
pub mod ops;
pub mod process;
pub mod state;
pub mod store;
pub mod validate;
pub mod vars;
pub mod x509;
