//! Left side of the window: the list of CAs and the menus above it.

use super::theme;
use super::widgets::{branch, label};
use adw::prelude::*;
use ca_desk::clock::format_date;
use ca_desk::family::Problem;
use ca_desk::library::Item;
use ca_desk::model::{Ca, CaState};
use gtk::gio;

/// Icon of a CA that needs attention.
const WARNING: &str = "cadesk-dialog-warning-symbolic";

/// Row of the CA list: icon, name and validity or a problem.
pub fn row(item: &Item) -> gtk::Box {
    let (title, about, icon) = match &item.ca {
        Ok(ca) => {
            let (about, icon) = match &item.problem {
                Some(problem) => (problem_text(ca, problem).into(), WARNING),
                None => state(ca, item.depth),
            };
            (ca.title.clone(), about, icon)
        }
        Err(_) => {
            let folder = item.dir.file_name().unwrap_or_default();
            let title = folder.to_string_lossy().into_owned();
            (title, "Not available".into(), WARNING)
        }
    };

    let text = gtk::Box::new(gtk::Orientation::Vertical, 2);
    text.append(&label(&title, &["heading"]));
    text.append(&label(&about, &["fact-title"]));
    let row = gtk::Box::builder()
        .spacing(12)
        .margin_top(8)
        .margin_bottom(8)
        .build();
    if item.depth > 0 {
        row.append(&branch(item.depth));
    }
    row.append(&gtk::Image::from_icon_name(icon));
    row.append(&text);
    row
}

/// Text and icon of a CA without problems. `depth` is its level in the list.
fn state(ca: &Ca, depth: usize) -> (String, &'static str) {
    let end = ca.cert.as_ref().map(|c| format_date(c.not_after));
    let end = end.unwrap_or_default();
    match ca.state {
        CaState::Ready => {
            let about = match depth {
                0 if ca.is_root() => format!("Root · until {end}"),
                0 => format!("Intermediate · until {end}"),
                // The place under the parent already tells the level.
                _ => format!("Until {end}"),
            };
            (about, "cadesk-channel-secure-symbolic")
        }
        CaState::AwaitingSignature => (
            "Waiting for signature".into(),
            "cadesk-document-edit-symbolic",
        ),
        CaState::Expired => (format!("Expired {end}"), WARNING),
    }
}

/// Short text about a CA that others do not trust.
fn problem_text(ca: &Ca, problem: &Problem) -> &'static str {
    match problem {
        Problem::Revoked => "Revoked by the parent CA",
        Problem::WrongSignature(name) if *name == ca.title => "Wrong signature",
        _ => "A CA above does not work",
    }
}

/// List of CAs with the menus above it.
pub fn view(sidebar: &gtk::ListBox) -> adw::ToolbarView {
    let header = adw::HeaderBar::new();
    header.pack_start(&add_button());
    header.pack_end(&menu_button());
    let list = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(sidebar)
        .build();
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&list));
    view
}

/// Button with a menu that adds a CA to the list.
fn add_button() -> gtk::MenuButton {
    let menu = gio::Menu::new();
    menu.append(Some("New CA"), Some("win.new-ca"));
    menu.append(Some("Open existing CA"), Some("win.open-ca"));
    gtk::MenuButton::builder()
        .icon_name("cadesk-list-add-symbolic")
        .menu_model(&menu)
        .tooltip_text("Add a CA")
        .build()
}

/// Button with the main menu: the theme and actions of the app.
fn menu_button() -> gtk::MenuButton {
    // An empty item keeps the place for the theme buttons.
    let place = gio::MenuItem::new(None, None);
    place.set_attribute_value("custom", Some(&"theme".to_variant()));
    let themes = gio::Menu::new();
    themes.append_item(&place);
    let items = gio::Menu::new();
    items.append(Some("Reload"), Some("win.reload"));
    items.append(Some("Show commands"), Some("win.commands"));
    items.append(Some("About CA Desk"), Some("win.about"));
    let menu = gio::Menu::new();
    menu.append_section(None, &themes);
    menu.append_section(None, &items);

    let popover = gtk::PopoverMenu::from_model(Some(&menu));
    popover.add_child(&theme::switch(), "theme");
    gtk::MenuButton::builder()
        .icon_name("cadesk-open-menu-symbolic")
        .popover(&popover)
        .tooltip_text("Menu")
        .build()
}
