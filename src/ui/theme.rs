//! Colors and fonts of the app, and the switch of the light and dark theme.

use adw::prelude::*;
use ca_desk::config::Theme;
use gtk::{gio, glib};

/// Secondary text: larger and brighter than the GTK default.
const READABLE: &str = "
.fact-title { font-size: 1em; color: alpha(currentColor, 0.8); }
.mark {
    padding: 1px 8px;
    border-radius: 6px;
    background: alpha(currentColor, 0.12);
}
.sign-button { min-width: 72px; min-height: 26px; padding: 5px 18px; }
.fact-value { font-weight: 500; }
.dim-label, row label.subtitle, row.property > box.header > box.title > .title {
    opacity: 1;
    font-size: 1em;
    color: alpha(currentColor, 0.8);
}
row.property > box.header > box.title > .subtitle { font-size: 1em; color: currentColor; }
";

/// Makes secondary text easy to read in every theme.
pub fn readable() {
    if let Some(display) = gtk::gdk::Display::default() {
        let style = gtk::CssProvider::new();
        style.load_from_string(READABLE);
        gtk::style_context_add_provider_for_display(
            &display,
            &style,
            gtk::STYLE_PROVIDER_PRIORITY_USER + 2,
        );
    }
    // Without this GTK cuts the top of letters at some font sizes.
    if let Some(settings) = gtk::Settings::default() {
        settings.set_gtk_hint_font_metrics(true);
        // This setting appeared in GTK 4.16.
        let manual = settings
            .find_property("gtk-font-rendering")
            .and_then(|property| glib::EnumClass::with_type(property.value_type()))
            .and_then(|class| class.to_value_by_nick("manual"));
        if let Some(manual) = manual {
            settings.set_property_from_value("gtk-font-rendering", &manual);
        }
    }
}

/// Keeps the standard GTK colors in both themes. Some desktops write their own colors
/// to gtk.css, and then the light and dark themes would look the same.
pub fn standard_colors() {
    let Some(display) = gtk::gdk::Display::default() else {
        return;
    };
    let colors = gtk::CssProvider::new();
    gtk::style_context_add_provider_for_display(
        &display,
        &colors,
        gtk::STYLE_PROVIDER_PRIORITY_USER + 1,
    );
    let load = move |manager: &adw::StyleManager| {
        let file = if manager.is_dark() {
            "/org/gnome/Adwaita/styles/defaults-dark.css"
        } else {
            "/org/gnome/Adwaita/styles/defaults-light.css"
        };
        // Newer versions of libadwaita do not have these files.
        if gio::resources_get_info(file, gio::ResourceLookupFlags::NONE).is_ok() {
            colors.load_from_resource(file);
        }
    };
    let manager = adw::StyleManager::default();
    load(&manager);
    manager.connect_dark_notify(load);
}

/// Shows the chosen theme.
pub fn apply(theme: Theme) {
    adw::StyleManager::default().set_color_scheme(match theme {
        Theme::System => adw::ColorScheme::Default,
        Theme::Light => adw::ColorScheme::ForceLight,
        Theme::Dark => adw::ColorScheme::ForceDark,
    });
}

/// Row of buttons that select the theme.
pub fn switch() -> gtk::Box {
    let row = gtk::Box::builder()
        .homogeneous(true)
        .margin_top(6)
        .margin_bottom(6)
        .margin_start(6)
        .margin_end(6)
        .css_classes(["linked"])
        .build();
    for theme in Theme::ALL {
        row.append(
            &gtk::ToggleButton::builder()
                .label(theme.label())
                .action_name("win.theme")
                .action_target(&theme.id().to_variant())
                .build(),
        );
    }
    row
}
