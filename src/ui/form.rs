//! Form dialog: fields, an error message and a button that runs an action
//! in the background. Also the fields that several forms use.

use adw::prelude::*;
use anyhow::{Result, bail};
use ca_desk::easyrsa::{EasyRsa, Secret};
use ca_desk::ops::{KeyAlgo, Operation};
use ca_desk::validate;
use gtk::glib;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// Dialog with input rows, an error message and a submit button.
#[derive(Clone)]
pub struct Form {
    pub dialog: adw::Dialog,
    page: adw::PreferencesPage,
    /// The page or a widget instead of it.
    body: gtk::Widget,
    content: gtk::Box,
    /// The text was changed, so closing needs a confirmation.
    unsaved: Rc<Cell<bool>>,
    busy: Rc<Cell<bool>>,
    submit: gtk::Button,
    cancel: gtk::Button,
    spinner: gtk::Spinner,
    error: gtk::Label,
}

impl Form {
    /// Creates an empty form with the Cancel and submit buttons.
    pub fn new(title: &str, submit_label: &str) -> Self {
        // The buttons are in the header.
        let cancel = gtk::Button::with_label("Cancel");
        let submit = gtk::Button::builder()
            .label(submit_label)
            .css_classes(["suggested-action"])
            .build();
        let spinner = gtk::Spinner::new();
        let header = adw::HeaderBar::builder()
            .show_start_title_buttons(false)
            .show_end_title_buttons(false)
            .build();
        header.pack_start(&cancel);
        header.pack_end(&submit);
        header.pack_end(&spinner);

        // The error stands above the fields, so it is always visible.
        let error = error_label();
        let page = adw::PreferencesPage::new();
        page.set_vexpand(true);
        let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
        content.append(&error);
        content.append(&page);
        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&content));
        let dialog = adw::Dialog::builder()
            .title(title)
            .content_width(520)
            .content_height(640)
            .child(&view)
            .default_widget(&submit)
            .build();
        let form = Form {
            dialog,
            body: page.clone().upcast(),
            page,
            content,
            unsaved: Rc::default(),
            busy: Rc::default(),
            submit,
            cancel,
            spinner,
            error,
        };
        form.connect_closing();
        form
    }

    /// Closes the form with Cancel. Unsaved text needs a confirmation.
    fn connect_closing(&self) {
        let dialog = self.dialog.downgrade();
        self.cancel.connect_clicked(move |_| {
            if let Some(d) = dialog.upgrade() {
                d.close();
            }
        });
        let (unsaved, busy) = (self.unsaved.clone(), self.busy.clone());
        self.dialog.connect_close_attempt(move |dialog| {
            // During an operation the dialog cannot be closed at all.
            if unsaved.get() && !busy.get() {
                ask_to_discard(dialog);
            }
        });
    }

    /// Sets the height for a short or a long form.
    pub fn height(self, height: i32) -> Self {
        self.dialog.set_content_height(height);
        self
    }

    /// Shows a widget instead of the page with groups.
    pub fn with_body(mut self, body: &impl IsA<gtk::Widget>) -> Self {
        self.content.remove(&self.page);
        self.content.append(body);
        self.body = body.clone().upcast();
        self
    }

    /// Returns a switch that makes the form ask before closing.
    /// It does not keep the form alive.
    pub fn unsaved_switch(&self) -> impl Fn(bool) + 'static {
        let (dialog, flag) = (self.dialog.downgrade(), self.unsaved.clone());
        move |unsaved| {
            flag.set(unsaved);
            if let Some(dialog) = dialog.upgrade() {
                dialog.set_can_close(!unsaved);
            }
        }
    }

    /// Paints the submit button as dangerous.
    pub fn destructive(self) -> Self {
        self.submit.set_css_classes(&["destructive-action"]);
        self
    }

    /// Adds a group of rows. Empty texts are not shown.
    pub fn group(&self, title: &str, description: &str) -> adw::PreferencesGroup {
        let group = adw::PreferencesGroup::builder().title(title).build();
        if !description.is_empty() {
            group.set_description(Some(description));
        }
        self.page.add(&group);
        group
    }

    /// Shows an error above the fields.
    pub fn show_error(&self, text: &str) {
        self.error.set_label(text);
        self.error.set_visible(true);
    }

    /// Blocks the form while the operation runs.
    fn set_busy(&self, busy: bool) {
        self.busy.set(busy);
        self.body.set_sensitive(!busy);
        self.submit.set_sensitive(!busy);
        self.cancel.set_sensitive(!busy);
        self.dialog.set_can_close(!busy && !self.unsaved.get());
        self.spinner.set_spinning(busy);
    }

    /// Sets the submit action. `prepare` reads the fields and returns the operation,
    /// which runs in another thread. `done` runs after success.
    pub fn on_submit<O: Operation>(
        &self,
        prepare: impl Fn() -> Result<O> + 'static,
        done: impl Fn(O::Output) + 'static,
    ) {
        let form = self.clone();
        let done = Rc::new(done);
        let handler = self.submit.connect_clicked(move |_| {
            form.error.set_visible(false);
            let (operation, easyrsa) = match prepare().and_then(|o| Ok((o, EasyRsa::find()?))) {
                Ok(ready) => ready,
                Err(e) => return form.show_error(&format!("{e:#}")),
            };
            // Disabled fields lose the focus, and then Escape stops working.
            let focus = form.dialog.root().and_then(|root| root.focus());
            form.set_busy(true);
            let (form, done) = (form.clone(), done.clone());
            glib::spawn_future_local(async move {
                let result = run(operation, easyrsa).await;
                form.set_busy(false);
                match result {
                    Ok(value) => {
                        form.dialog.force_close();
                        done(value);
                    }
                    Err(e) => {
                        form.show_error(&format!("{e:#}"));
                        if let Some(focus) = focus {
                            focus.grab_focus();
                        }
                    }
                }
            });
        });
        // The handler owns the form. Without this the passwords would stay in memory.
        let (submit, handler) = (self.submit.clone(), RefCell::new(Some(handler)));
        self.dialog.connect_closed(move |_| {
            if let Some(handler) = handler.take() {
                submit.disconnect(handler);
            }
        });
    }
}

/// Red text above the fields. It is hidden until there is an error.
fn error_label() -> gtk::Label {
    gtk::Label::builder()
        .wrap(true)
        .xalign(0.0)
        .selectable(true)
        .visible(false)
        .margin_top(12)
        .margin_start(18)
        .margin_end(18)
        .css_classes(["error"])
        .accessible_role(gtk::AccessibleRole::Alert)
        .build()
}

/// Asks before closing a form with changes.
fn ask_to_discard(dialog: &adw::Dialog) {
    let alert = adw::AlertDialog::new(
        Some("Discard the changes?"),
        Some("The text that you have changed is not saved."),
    );
    alert.add_responses(&[("back", "Keep editing"), ("discard", "Discard")]);
    alert.set_response_appearance("discard", adw::ResponseAppearance::Destructive);
    alert.set_close_response("back");
    let target = dialog.downgrade();
    alert.connect_response(Some("discard"), move |_, _| {
        if let Some(dialog) = target.upgrade() {
            dialog.force_close();
        }
    });
    alert.present(Some(dialog));
}

/// Runs an operation without blocking the interface.
pub async fn run<O: Operation>(operation: O, easyrsa: EasyRsa) -> Result<O::Output> {
    gtk::gio::spawn_blocking(move || operation.execute(&easyrsa))
        .await
        .unwrap_or_else(|_| bail!("Internal error. The operation did not finish"))
}

/// Drop-down row where every choice has a value.
pub struct Choice<T> {
    pub row: adw::ComboRow,
    values: Rc<Vec<T>>,
}

impl<T: Clone + PartialEq + 'static> Choice<T> {
    /// Creates the row. `label` gives the text of each value.
    pub fn new(title: &str, values: &[T], label: impl Fn(&T) -> String) -> Self {
        let labels: Vec<String> = values.iter().map(label).collect();
        let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
        Choice {
            row: combo(title, &labels),
            values: Rc::new(values.to_vec()),
        }
    }

    /// Selected value.
    pub fn get(&self) -> T {
        self.values[self.row.selected() as usize].clone()
    }

    /// Selects a value if the list has it.
    pub fn select(&self, value: &T) {
        if let Some(index) = self.values.iter().position(|v| v == value) {
            self.row.set_selected(index as u32);
        }
    }

    /// Calls `changed` now and after every change.
    pub fn follow(&self, changed: impl Fn(&adw::ComboRow, &T) + 'static) {
        changed(&self.row, &self.get());
        let values = self.values.clone();
        self.row.connect_selected_notify(move |row| {
            if let Some(value) = values.get(row.selected() as usize) {
                changed(row, value);
            }
        });
    }
}

/// Row with the key types.
pub fn key_algo(default: KeyAlgo) -> Choice<KeyAlgo> {
    let choice = Choice::new("Key", &KeyAlgo::ALL, |a| a.label().into());
    choice.select(&default);
    choice
}

/// Two rows for a new password with its confirmation.
#[derive(Clone)]
pub struct NewPassword {
    pub first: adw::PasswordEntryRow,
    pub second: adw::PasswordEntryRow,
}

impl NewPassword {
    /// Adds both rows to the group.
    pub fn new(group: &adw::PreferencesGroup, title: &str) -> Self {
        let (first, second) = (password(title), password("Repeat the password"));
        group.add(&first);
        group.add(&second);
        NewPassword { first, second }
    }

    /// Checks the rows and returns the password.
    pub fn read(&self) -> Result<Secret> {
        let first = Secret::new(self.first.text().into());
        let second = Secret::new(self.second.text().into());
        validate::new_password(&first, &second)?;
        Ok(first)
    }
}

/// Switch that shows or hides the rows for a new password.
#[derive(Clone)]
pub struct OptionalPassword {
    pub switch: adw::SwitchRow,
    password: NewPassword,
}

impl OptionalPassword {
    /// Adds the switch and the password rows to the group.
    pub fn new(group: &adw::PreferencesGroup, title: &str, label: &str) -> Self {
        let switch = adw::SwitchRow::builder().title(title).build();
        group.add(&switch);
        let password = NewPassword::new(group, label);
        for row in [&password.first, &password.second] {
            switch
                .bind_property("active", row, "visible")
                .sync_create()
                .build();
        }
        OptionalPassword { switch, password }
    }

    /// Password for the key of a new certificate.
    pub fn for_key(group: &adw::PreferencesGroup) -> Self {
        let it = Self::new(
            group,
            "Protect the new key with a password",
            "New key password",
        );
        it.switch
            .set_subtitle("Turn off for servers and Kubernetes");
        it
    }

    /// Password, or None if the switch is off.
    pub fn read(&self) -> Result<Option<Secret>> {
        self.switch
            .is_active()
            .then(|| self.password.read())
            .transpose()
    }
}

/// Text field. Enter submits the form.
pub fn entry(title: &str, text: &str) -> adw::EntryRow {
    adw::EntryRow::builder()
        .title(title)
        .text(text)
        .activates_default(true)
        .build()
}

/// Password field. Enter submits the form.
pub fn password(title: &str) -> adw::PasswordEntryRow {
    adw::PasswordEntryRow::builder()
        .title(title)
        .activates_default(true)
        .build()
}

/// Trimmed text of a row.
pub fn text(row: &adw::EntryRow) -> String {
    row.text().trim().to_owned()
}

/// Entered password. None if the row is hidden or empty.
pub fn secret(row: &adw::PasswordEntryRow) -> Option<Secret> {
    let text = row.text();
    (row.is_visible() && !text.is_empty()).then(|| Secret::new(text.into()))
}

/// Drop-down row that shows the whole text of the choice.
fn combo(title: &str, labels: &[&str]) -> adw::ComboRow {
    let row = adw::ComboRow::builder()
        .title(title)
        .model(&gtk::StringList::new(labels))
        .build();
    row.set_factory(Some(&choice_factory(None)));
    row.set_list_factory(Some(&choice_factory(Some(&row))));
    row
}

/// Draws a choice. With `row` it also marks the selected one.
/// The standard GTK version cuts the text after 20 characters.
fn choice_factory(row: Option<&adw::ComboRow>) -> gtk::SignalListItemFactory {
    let factory = gtk::SignalListItemFactory::new();
    let row = row.map(|r| r.downgrade());
    factory.connect_setup(move |_, item| {
        let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
            return;
        };
        let text = gtk::Label::builder()
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::WordChar)
            .xalign(if row.is_some() { 0.0 } else { 1.0 })
            .hexpand(true)
            .build();
        let line = gtk::Box::builder().spacing(12).build();
        line.append(&text);
        item.property_expression("item")
            .chain_property::<gtk::StringObject>("string")
            .bind(&text, "label", gtk::Widget::NONE);
        if let Some(row) = row.as_ref().and_then(|r| r.upgrade()) {
            let mark = gtk::Image::from_icon_name("cadesk-object-select-symbolic");
            line.append(&mark);
            let item = item.downgrade();
            let update = move |row: &adw::ComboRow| {
                if let Some(item) = item.upgrade() {
                    let selected = item.position() == row.selected();
                    mark.set_opacity(if selected { 1.0 } else { 0.0 });
                }
            };
            row.connect_selected_notify(update.clone());
            let row = row.downgrade();
            line.connect_map(move |_| {
                if let Some(row) = row.upgrade() {
                    update(&row);
                }
            });
        }
        item.set_child(Some(&line));
    });
    factory
}

/// Validity field with a limit.
pub fn days(value: u32, max: u32) -> adw::SpinRow {
    let row = adw::SpinRow::with_range(1.0, f64::from(max), 1.0);
    row.set_title("Valid for, days");
    row.set_value(f64::from(value.clamp(1, max)));
    row
}

/// Value of a number field.
pub fn int(row: &adw::SpinRow) -> u32 {
    row.value() as u32
}
