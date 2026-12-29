//! The Certificates tab: a list with a search and a filter by status.

use super::{Page, ROWS};
use crate::ui::dialogs;
use crate::ui::widgets::{arrow, label, period, status_badge};
use crate::ui::window::Window;
use adw::prelude::*;
use ca_desk::clock::format_date;
use ca_desk::family;
use ca_desk::model::{Ca, Entry, Status};
use gtk::glib;
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};
use std::sync::Arc;

/// Number of domains and addresses shown in the list.
const NAMES_SHOWN: usize = 4;

/// The Certificates page.
pub struct Certificates(Rc<List>);

/// Parts of the page and what they show.
struct List {
    root: adw::ToolbarView,
    search: gtk::SearchEntry,
    filter: gtk::DropDown,
    rows: gtk::ListBox,
    more: gtk::Button,
    /// The window and the CA in the list.
    shown: RefCell<Option<(Weak<Window>, Arc<Ca>)>>,
    /// Positions of the found certificates in the CA.
    found: RefCell<Vec<usize>>,
    /// Number of rows that may be created.
    limit: Cell<usize>,
}

impl Page for Certificates {
    fn id(&self) -> &'static str {
        "certs"
    }

    fn title(&self) -> &'static str {
        "Certificates"
    }

    fn icon(&self) -> &'static str {
        "cadesk-application-certificate-symbolic"
    }

    fn widget(&self) -> gtk::Widget {
        self.0.root.clone().upcast()
    }

    fn show(&self, win: &Rc<Window>, ca: &Arc<Ca>) {
        self.0.shown.replace(Some((Rc::downgrade(win), ca.clone())));
        self.0.update();
    }
}

impl Certificates {
    /// Creates the search bar and an empty list.
    pub fn new() -> Self {
        let search = gtk::SearchEntry::builder()
            .placeholder_text("Search by name, domain or serial number")
            .hexpand(true)
            .build();
        let filter = status_filter();
        let tools = gtk::Box::builder()
            .spacing(8)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(24)
            .margin_end(24)
            .build();
        tools.append(&search);
        tools.append(&filter);

        let rows = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .valign(gtk::Align::Start)
            .build();
        // "Show more" below the list.
        let more = gtk::Button::builder()
            .halign(gtk::Align::Center)
            .css_classes(["pill"])
            .build();

        // A line separates the search from the list.
        let root = adw::ToolbarView::builder()
            .top_bar_style(adw::ToolbarStyle::RaisedBorder)
            .build();
        root.add_top_bar(&tools);
        root.set_content(Some(&scrolled(&rows, &more)));
        let list = Rc::new(List {
            root,
            search,
            filter,
            rows,
            more,
            shown: RefCell::default(),
            found: RefCell::default(),
            limit: Cell::new(ROWS),
        });
        list.connect();
        Certificates(list)
    }
}

/// Drop-down list: "All" and every status.
fn status_filter() -> gtk::DropDown {
    let labels: Vec<&str> = std::iter::once("All")
        .chain(Status::ALL.map(Status::label))
        .collect();
    let filter = gtk::DropDown::from_strings(&labels);
    filter.set_tooltip_text(Some("Filter by status"));
    filter
}

/// Scrolled area with the list and the button below it.
fn scrolled(rows: &gtk::ListBox, more: &gtk::Button) -> gtk::ScrolledWindow {
    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(18)
        .margin_top(12)
        .margin_bottom(24)
        .margin_start(24)
        .margin_end(24)
        .build();
    content.append(rows);
    content.append(more);
    gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vexpand(true)
        .child(&content)
        .build()
}

impl List {
    /// Connects the search, the filter and the rows.
    fn connect(self: &Rc<Self>) {
        let list = Rc::downgrade(self);
        self.rows.connect_row_activated(move |_, row| {
            if let Some(list) = list.upgrade() {
                list.open(row.index() as usize);
            }
        });
        let list = Rc::downgrade(self);
        self.search.connect_search_changed(move |_| {
            if let Some(list) = list.upgrade() {
                list.limit.set(ROWS);
                list.update();
            }
        });
        let list = Rc::downgrade(self);
        self.filter.connect_selected_notify(move |_| {
            if let Some(list) = list.upgrade() {
                list.limit.set(ROWS);
                list.update();
            }
        });
        let list = Rc::downgrade(self);
        self.more.connect_clicked(move |_| {
            if let Some(list) = list.upgrade() {
                let first = list.limit.get();
                list.limit.set(first + ROWS);
                list.append_rows(first);
            }
        });
    }

    /// Opens the details of a certificate.
    fn open(&self, row: usize) {
        let Some((win, ca)) = self.shown.borrow().clone() else {
            return;
        };
        let index = self.found.borrow().get(row).copied();
        if let (Some(win), Some(index)) = (win.upgrade(), index) {
            dialogs::certificate::show(&win, &ca, &ca.entries[index]);
        }
    }

    /// Searches again and redraws the rows.
    fn update(&self) {
        let Some((_, ca)) = self.shown.borrow().clone() else {
            return;
        };
        let query = self.search.text();
        // The first item means "All".
        let wanted = (self.filter.selected() as usize)
            .checked_sub(1)
            .and_then(|i| Status::ALL.get(i));
        let found = (0..ca.entries.len())
            .filter(|i| {
                let entry = &ca.entries[*i];
                wanted.is_none_or(|w| entry.status == *w) && entry.matches(&query)
            })
            .collect();
        self.found.replace(found);
        self.rows.remove_all();
        self.append_rows(0);
        if self.found.borrow().is_empty() {
            let text = if ca.entries.is_empty() {
                "No certificates yet"
            } else {
                "Nothing found"
            };
            self.rows
                .append(&adw::ActionRow::builder().title(text).build());
        }
    }

    /// Adds rows from `first` up to the limit.
    fn append_rows(&self, first: usize) {
        let Some((win, ca)) = self.shown.borrow().clone() else {
            return;
        };
        let known = win.upgrade().map(|w| w.cas()).unwrap_or_default();
        let found = self.found.borrow();
        // Equal cells form straight columns.
        let cells = gtk::SizeGroup::new(gtk::SizeGroupMode::Horizontal);
        for index in found.iter().take(self.limit.get()).skip(first) {
            self.rows.append(&row(&ca.entries[*index], &known, &cells));
        }
        let hidden = found.len().saturating_sub(self.limit.get());
        self.more.set_visible(hidden > 0);
        self.more.set_label(&format!("Show more ({hidden})"));
    }
}

/// List row: name and status on top, facts in columns below.
fn row(entry: &Entry, known: &[Arc<Ca>], cells: &gtk::SizeGroup) -> gtk::ListBoxRow {
    let top = gtk::Box::builder().spacing(12).build();
    top.append(&label(&entry.name, &["heading"]));
    if let Some(origin) = entry.origin {
        top.append(&label(origin.label(), &["mark"]));
    }
    top.append(&gtk::Box::builder().hexpand(true).build());
    top.append(&status_badge(entry));
    top.append(&arrow());

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(8)
        .margin_top(12)
        .margin_bottom(12)
        .margin_start(12)
        .margin_end(12)
        .build();
    content.append(&top);
    content.append(&fact_grid(&facts(entry, known), cells));
    let row = gtk::ListBoxRow::builder().child(&content).build();
    // Screen readers say the name of the certificate.
    let name = glib::GString::from(entry.name.as_str());
    row.update_property(&[gtk::accessible::Property::Label(&name)]);
    row
}

/// Facts side by side. `cells` gives the same width to the cells of all rows.
fn fact_grid(facts: &[(&str, String)], cells: &gtk::SizeGroup) -> gtk::FlowBox {
    // The row takes the clicks, not the cells.
    let grid = gtk::FlowBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .homogeneous(true)
        .max_children_per_line(6)
        .column_spacing(12)
        .row_spacing(6)
        .can_target(false)
        .can_focus(false)
        .build();
    for (caption, value) in facts {
        let value = gtk::Label::builder()
            .label(value)
            .xalign(0.0)
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::WordChar)
            .max_width_chars(34)
            .css_classes(["fact-value"])
            .build();
        let cell = gtk::Box::new(gtk::Orientation::Vertical, 2);
        cell.append(&label(caption, &["fact-title"]));
        cell.append(&value);
        cells.add_widget(&cell);
        let child = gtk::FlowBoxChild::builder()
            .child(&cell)
            .focusable(false)
            .build();
        grid.append(&child);
    }
    grid
}

/// Main facts about a certificate: caption and value.
fn facts(e: &Entry, known: &[Arc<Ca>]) -> Vec<(&'static str, String)> {
    let mut facts = Vec::new();
    if let Some(c) = &e.cert {
        match c.path_len {
            Some(levels) if c.sans.is_empty() => {
                facts.push(("CA levels allowed below", levels.to_string()));
            }
            _ => facts.push(("Names", short_names(&c.sans))),
        }
        facts.push(("Type and key", format!("{} · {}", c.kind(), c.key)));
        facts.push(("Valid", period(c.not_before, e.not_after)));
    } else {
        facts.push(("Valid until", format_date(e.not_after)));
    }
    facts.push(("Private key", family::key_place(e, known)));
    facts.push(("Serial number", e.serial.clone()));
    facts
}

/// First few names and the number of the others.
fn short_names(sans: &[String]) -> String {
    let hidden = sans.len().saturating_sub(NAMES_SHOWN);
    let shown = crate::ui::widgets::names(&sans[..sans.len() - hidden], ", ");
    if hidden > 0 {
        format!("{shown} and {hidden} more")
    } else {
        shown
    }
}
