//! Entry point of the app: icons, shortcuts and the main window.

mod ui;

use adw::prelude::*;
use gtk::glib;

/// Name of the app for the desktop and its icons.
pub const APP_ID: &str = "io.github.cadesk.CaDesk";

/// Hides warnings about style files of the system theme.
/// Styles of this app have no file name and are still reported.
fn hide_theme_warnings() {
    glib::log_set_writer_func(|level, fields| {
        let foreign = fields.iter().any(|field| {
            field.key() == "MESSAGE"
                && field.value_str().is_some_and(|text| {
                    text.starts_with("Theme parser") && !text.contains("<data>")
                })
        });
        if foreign {
            glib::LogWriterOutput::Handled
        } else {
            glib::log_writer_default(level, fields)
        }
    });
}

/// Prepares icons and shortcuts, then opens the window.
fn main() -> glib::ExitCode {
    hide_theme_warnings();
    // Wayland uses this name to match the window with its icon.
    glib::set_prgname(Some(APP_ID));
    gtk::gio::resources_register_include!("ca-desk.gresource").expect("icons are built in");
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_startup(|app| {
        if let Some(display) = gtk::gdk::Display::default() {
            gtk::IconTheme::for_display(&display)
                .add_resource_path("/io/github/cadesk/CaDesk/icons");
        }
        app.set_accels_for_action("win.new-cert", &["<Control>n"]);
        app.set_accels_for_action("win.reload", &["F5"]);
        app.set_accels_for_action("win.commands", &["F12"]);
        app.set_accels_for_action("window.close", &["<Control>q", "<Control>w"]);
        gtk::Window::set_default_icon_name(APP_ID);
    });
    app.connect_activate(|app| match app.active_window() {
        Some(window) => window.present(),
        None => ui::window::Window::open(app),
    });
    app.run()
}
