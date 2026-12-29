//! Main window. It keeps the list of CAs, shows the selected one on its tabs
//! and connects menus, buttons and shortcuts to the dialogs.

use super::commands;
use super::dialogs;
use super::form;
use super::pages::{self, Page};
use super::sidebar;
use super::theme;
use crate::APP_ID;
use adw::prelude::*;
use anyhow::Result;
use ca_desk::config::Theme;
use ca_desk::easyrsa::EasyRsa;
use ca_desk::family;
use ca_desk::health::{self, Fix, Warning};
use ca_desk::library::{Item, Library};
use ca_desk::model::{Ca, CaState};
use ca_desk::ops::{Operation, ProtectKeys};
use ca_desk::store;
use ca_desk::x509::Cert;
use gtk::{gio, glib};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

/// Page of an open CA and its place in the row of tabs.
type Tab = (Box<dyn Page>, adw::ViewStackPage);

/// Main window and everything it shows.
pub struct Window {
    pub window: adw::ApplicationWindow,
    /// All CAs and the settings.
    library: RefCell<Library>,
    /// Position of the selected CA in the list.
    selected: Cell<usize>,
    /// Folder on the screen, to notice when another CA is opened.
    opened: RefCell<Option<PathBuf>>,
    /// The list is being filled, so its events are ignored.
    refreshing: Cell<bool>,
    /// Two halves of the window: `sidebar` and `content`.
    split: adw::NavigationSplitView,
    sidebar: gtk::ListBox,
    content: adw::NavigationPage,
    /// Page for the content: welcome, problem or an open CA.
    main: gtk::Stack,
    problem: adw::StatusPage,
    /// Short messages at the bottom.
    toasts: adw::ToastOverlay,
    /// Tabs of the open CA.
    stack: adw::ViewStack,
    pages: Vec<Tab>,
    /// Warning above the tabs.
    banner: adw::Banner,
}

impl Window {
    /// Builds the window, loads the CAs and shows it.
    pub fn open(app: &adw::Application) {
        // The right side shows one of three pages.
        let (stack, pages) = tabs();
        let banner = adw::Banner::new("");
        // The text may contain "&" from names and paths.
        banner.set_use_markup(false);
        let problem = problem_page();
        let main = gtk::Stack::new();
        main.add_named(&with_header(&welcome_page()), Some("welcome"));
        main.add_named(&with_header(&problem), Some("problem"));
        main.add_named(&ca_view(&stack, &banner), Some("ca"));

        // The list of CAs is on the left.
        let sidebar = gtk::ListBox::builder()
            .css_classes(["navigation-sidebar"])
            .build();
        let list = adw::NavigationPage::new(&sidebar::view(&sidebar), "CA Desk");
        let content = adw::NavigationPage::new(&main, "CA Desk");
        let split = adw::NavigationSplitView::builder()
            .sidebar(&list)
            .content(&content)
            .min_sidebar_width(280.0)
            .max_sidebar_width(340.0)
            .build();
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&split));

        let commands = commands::panel();
        let window = main_window(app, &toasts, &commands);
        // F12 and the menu show or hide the panel, also when a form is open.
        window.add_action(&gio::PropertyAction::new("commands", &commands, "visible"));
        window.add_breakpoint(one_column(&split));

        let library = Library::open(glib::user_config_dir().join("ca-desk/config.json"));
        let this = Rc::new(Window {
            window,
            library: RefCell::new(library),
            selected: Cell::new(0),
            opened: RefCell::default(),
            refreshing: Cell::new(false),
            split,
            sidebar,
            content,
            main,
            problem,
            toasts,
            stack,
            pages,
            banner,
        });
        theme::standard_colors();
        theme::readable();
        this.add_actions();
        this.connect();
        this.reload();
        this.window.present();
        if let Err(e) = EasyRsa::find() {
            this.toast(&format!("{e:#}"));
        }
    }

    /// Adds what menus, buttons and shortcuts can do.
    fn add_actions(self: &Rc<Self>) {
        self.action("new-ca", dialogs::authority::create);
        self.action("open-ca", Self::choose_ca);
        self.action("reload", Self::reload);
        self.action("forget", Self::forget);
        self.action("about", |w| about().present(Some(&w.window)));
        self.theme_action();
        // These actions need an open CA.
        self.ca_action("new-cert", dialogs::certificate::create);
        self.ca_action("new-request", dialogs::request::create);
        self.ca_action("import-request", dialogs::request::import);
        self.ca_action("protect-keys", |w, ca| {
            let operation = ProtectKeys { ca: ca.clone() };
            w.run(operation, |()| "Now only you can read the keys");
        });
        self.banner.set_action_name(Some("win.protect-keys"));
    }

    /// Connects the CA list and the events of the window.
    fn connect(self: &Rc<Self>) {
        let w = Rc::downgrade(self);
        self.sidebar.connect_row_selected(move |_, row| {
            if let (Some(w), Some(row)) = (w.upgrade(), row)
                && !w.refreshing.get()
            {
                w.selected.set(row.index() as usize);
                w.show_current();
            }
        });
        // A narrow window goes from the list to the CA.
        let split = self.split.clone();
        self.sidebar
            .connect_row_activated(move |_, _| split.set_show_content(true));
        // Files may change outside the app.
        let w = Rc::downgrade(self);
        self.window.connect_is_active_notify(move |win| {
            if let Some(w) = w.upgrade()
                && win.is_active()
                && w.library.borrow().changed_on_disk()
            {
                w.reload();
            }
        });
        // The window keeps its own state alive until it is closed.
        let keep = RefCell::new(Some(self.clone()));
        self.window.connect_unrealize(move |_| {
            keep.take();
        });
    }

    /// Asks for the folder of a CA and adds it to the list.
    fn choose_ca(self: &Rc<Self>) {
        let w = self.clone();
        self.pick_folder(
            "Choose the folder of one CA",
            move |dir| match store::open(&dir) {
                Ok((ca, others)) => w.confirm_trust(ca, others),
                Err(e) => w.message("Cannot add this folder", &format!("{e:#}")),
            },
        );
    }

    /// Asks about a folder from outside: its settings are code for Easy-RSA.
    fn confirm_trust(self: &Rc<Self>, ca: Ca, others: Vec<String>) {
        let code = store::code_files(&ca);
        let known = self.library.borrow().contains(&ca.root);
        if known || code.is_empty() {
            return self.add_opened(&ca, &others);
        }
        let list: Vec<String> = code.iter().map(|p| p.display().to_string()).collect();
        let alert = adw::AlertDialog::new(
            Some("Do you trust this folder?"),
            Some(&format!(
                "Every action with this CA runs its settings as code:\n\n{}\n\nAdd it only if you know who made these files. Viewing the CA runs nothing.",
                list.join("\n")
            )),
        );
        alert.add_responses(&[("cancel", "Cancel"), ("add", "Trust and add")]);
        alert.set_response_appearance("add", adw::ResponseAppearance::Suggested);
        alert.set_close_response("cancel");
        let w = self.clone();
        alert.connect_response(Some("add"), move |_, _| w.add_opened(&ca, &others));
        alert.present(Some(&self.window));
    }

    /// Adds an opened CA and names the other CAs of the same folder.
    fn add_opened(self: &Rc<Self>, ca: &Ca, others: &[String]) {
        self.add_directory(ca.root.clone());
        if !others.is_empty() {
            let text = format!(
                "\"{}\" is added. This folder also has other CAs, add them separately: {}",
                ca.title,
                others.join(", ")
            );
            self.message("Other CAs found", &text);
        }
    }

    /// Adds an action that menus, buttons and shortcuts call as "win.name".
    fn action(self: &Rc<Self>, name: &str, run: impl Fn(&Rc<Window>) + 'static) {
        let action = gio::SimpleAction::new(name, None);
        let w = Rc::downgrade(self);
        // Shortcuts must not open one form over another.
        action.connect_activate(move |_, _| {
            if let Some(w) = w.upgrade()
                && w.window.visible_dialog().is_none()
            {
                run(&w);
            }
        });
        self.window.add_action(&action);
    }

    /// Adds an action that works with the open CA.
    fn ca_action(self: &Rc<Self>, name: &str, run: fn(&Rc<Window>, &Arc<Ca>)) {
        self.action(name, move |w| {
            if let Some(ca) = w.current() {
                run(w, &ca);
            }
        });
    }

    /// Runs an operation that needs no form. `message` gives the text after success.
    pub fn run<O: Operation>(
        self: &Rc<Self>,
        operation: O,
        message: impl FnOnce(O::Output) -> &'static str + 'static,
    ) {
        let easyrsa = match EasyRsa::find() {
            Ok(easyrsa) => easyrsa,
            Err(e) => return self.toast(&format!("{e:#}")),
        };
        let w = self.clone();
        glib::spawn_future_local(async move {
            let result = form::run(operation, easyrsa).await;
            w.reload();
            match result {
                Ok(value) => w.toast(message(value)),
                Err(e) => w.toast(&format!("{e:#}")),
            }
        });
    }

    /// Applies the saved theme and lets the menu change it.
    fn theme_action(self: &Rc<Self>) {
        let theme = self.library.borrow().theme();
        theme::apply(theme);
        let action = gio::SimpleAction::new_stateful(
            "theme",
            Some(glib::VariantTy::STRING),
            &theme.id().to_variant(),
        );
        let w = Rc::downgrade(self);
        action.connect_activate(move |action, value| {
            let id = value.and_then(|v| v.str()).unwrap_or_default();
            let theme = Theme::ALL.into_iter().find(|t| t.id() == id);
            if let (Some(w), Some(theme)) = (w.upgrade(), theme) {
                action.set_state(&theme.id().to_variant());
                theme::apply(theme);
                let saved = w.library.borrow_mut().set_theme(theme);
                w.report(saved);
            }
        });
        self.window.add_action(&action);
    }

    /// Turns an action and its buttons on or off.
    fn enable(&self, name: &str, enabled: bool) {
        if let Some(a) = self
            .window
            .lookup_action(name)
            .and_downcast::<gio::SimpleAction>()
        {
            a.set_enabled(enabled);
        }
    }

    /// Shows a text that is too long for a toast.
    fn message(&self, title: &str, text: &str) {
        let alert = adw::AlertDialog::new(Some(title), Some(text));
        alert.add_response("close", "Close");
        alert.present(Some(&self.window));
    }

    /// Shows a short message at the bottom.
    pub fn toast(&self, text: &str) {
        let toast = adw::Toast::builder()
            .title(text)
            .use_markup(false)
            .timeout(4)
            .build();
        self.toasts.add_toast(toast);
    }

    /// All CAs that were loaded without errors.
    pub fn cas(&self) -> Vec<Arc<Ca>> {
        self.library.borrow().cas()
    }

    /// CA on the screen. None if it cannot be opened.
    pub fn current(&self) -> Option<Arc<Ca>> {
        let library = self.library.borrow();
        library.items().get(self.selected.get())?.ca.clone().ok()
    }

    /// Adds a CA folder to the list and opens it.
    pub fn add_directory(self: &Rc<Self>, dir: PathBuf) {
        let dir = dir.canonicalize().unwrap_or(dir);
        let saved = self.library.borrow_mut().add(dir.clone());
        self.report(saved);
        self.reload();
        self.select(|item| item.dir == dir);
    }

    /// Opens the CA with this key, if it is in the list.
    pub fn open_ca(self: &Rc<Self>, cert: &Cert) {
        self.select(|item| {
            let own = item.ca.as_ref().ok().and_then(|ca| ca.cert.as_ref());
            own.is_some_and(|own| own.spki == cert.spki)
        });
    }

    /// Opens the first item that fits.
    fn select(&self, wanted: impl Fn(&Item) -> bool) {
        let index = self.library.borrow().items().iter().position(wanted);
        if let Some(index) = index {
            self.sidebar
                .select_row(self.sidebar.row_at_index(index as i32).as_ref());
            self.split.set_show_content(true);
        }
    }

    /// Removes the CA from the list. Its files stay on disk.
    pub fn forget(self: &Rc<Self>) {
        let Some(dir) = self
            .library
            .borrow()
            .items()
            .get(self.selected.get())
            .map(|i| i.dir.clone())
        else {
            return;
        };
        let saved = self.library.borrow_mut().remove(&dir);
        self.report(saved);
        self.opened.take();
        self.reload();
        self.toast("Removed from the list. The files were not deleted");
    }

    /// Tells about settings that were not saved.
    fn report(&self, saved: Result<()>) {
        if let Err(e) = saved {
            self.toast(&format!("Cannot save settings: {e:#}"));
        }
    }

    /// Reads all directories again and redraws the window.
    pub fn reload(self: &Rc<Self>) {
        self.library.borrow_mut().reload();
        self.refreshing.set(true);
        self.sidebar.remove_all();
        for item in self.library.borrow().items() {
            self.sidebar.append(&sidebar::row(item));
        }
        // The order may change, so the open CA is found by its folder.
        let opened = self.opened.borrow().clone();
        let place =
            (self.library.borrow().items().iter()).position(|i| Some(&i.dir) == opened.as_ref());
        self.selected.set(place.unwrap_or(0));
        let row = self.sidebar.row_at_index(self.selected.get() as i32);
        self.sidebar.select_row(row.as_ref());
        self.refreshing.set(false);
        self.show_current();
        self.keep_focus();
    }

    /// Shortcuts stop working if the focused widget disappears.
    fn keep_focus(self: &Rc<Self>) {
        let w = self.clone();
        // Waits until a closing dialog gives the focus back.
        glib::timeout_add_local_once(std::time::Duration::from_millis(350), move || {
            let lost = gtk::prelude::GtkWindowExt::focus(&w.window).is_none_or(|f| !f.is_mapped());
            if lost && w.window.visible_dialog().is_none() {
                w.sidebar.grab_focus();
            }
        });
    }

    /// Tells whether the CA can sign and nobody has revoked it.
    pub fn can_issue(&self, ca: &Ca) -> bool {
        ca.can_sign() && family::revocation(ca, &self.cas()).is_none()
    }

    /// Shows the selected CA on all pages.
    fn show_current(self: &Rc<Self>) {
        let dir = self.show_main();
        let is_new = self.opened.replace(dir.clone()) != dir;
        let ca = self.current();
        let can_sign = ca.as_ref().is_some_and(|ca| ca.can_sign());
        self.enable("import-request", can_sign);
        self.enable("new-cert", ca.as_ref().is_some_and(|ca| self.can_issue(ca)));
        self.content
            .set_title(ca.as_ref().map_or("CA Desk", |ca| &ca.title));
        let Some(ca) = ca else {
            return;
        };
        self.show_warning(&ca);
        for (page, tab) in &self.pages {
            page.show(self, &ca);
            tab.set_title(Some(&match page.count(&ca) {
                0 => page.title().to_owned(),
                count => format!("{} ({count})", page.title()),
            }));
        }
        // Only on opening, so that the user can still visit other pages.
        if is_new && ca.state == CaState::AwaitingSignature {
            self.stack.set_visible_child_name(pages::AUTHORITY);
        }
    }

    /// Chooses the right side for the selected CA and returns the folder of this CA.
    fn show_main(&self) -> Option<PathBuf> {
        let library = self.library.borrow();
        let Some(item) = library.items().get(self.selected.get()) else {
            self.main.set_visible_child_name("welcome");
            return None;
        };
        match &item.ca {
            Ok(_) => self.main.set_visible_child_name("ca"),
            Err(e) => {
                let mut text = e.clone();
                let dir = item.dir.display().to_string();
                if !text.contains(&dir) {
                    text = format!("{text}\n{dir}");
                }
                let text = glib::markup_escape_text(&text);
                self.problem.set_description(Some(&text));
                self.main.set_visible_child_name("problem");
            }
        }
        Some(item.dir.clone())
    }

    /// Shows the most important warning above the pages, or hides the old one.
    fn show_warning(&self, ca: &Ca) {
        // Without Easy-RSA nothing works, so this comes first.
        let warning = match EasyRsa::find() {
            Ok(_) => health::check(ca, &self.cas()),
            Err(e) => Some(Warning::new(format!("{e:#}"))),
        };
        self.banner.set_revealed(warning.is_some());
        let warning = warning.unwrap_or_default();
        self.banner.set_title(&warning.text);
        self.banner
            .set_button_label(warning.fix.map(|Fix::ProtectKeys| "Fix"));
    }

    /// Asks for a folder. `done` runs only if one is chosen.
    pub fn pick_folder(&self, title: &str, done: impl FnOnce(PathBuf) + 'static) {
        let dialog = gtk::FileDialog::builder().title(title).build();
        dialog.select_folder(Some(&self.window), gio::Cancellable::NONE, move |r| {
            if let Some(path) = r.ok().and_then(|f| f.path()) {
                done(path);
            }
        });
    }

    /// Asks for a file. `done` runs only if one is chosen.
    pub fn pick_file(&self, title: &str, done: impl FnOnce(PathBuf) + 'static) {
        let dialog = gtk::FileDialog::builder().title(title).build();
        dialog.open(Some(&self.window), gio::Cancellable::NONE, move |r| {
            if let Some(path) = r.ok().and_then(|f| f.path()) {
                done(path);
            }
        });
    }
}

/// Tabs of an open CA.
fn tabs() -> (adw::ViewStack, Vec<Tab>) {
    let stack = adw::ViewStack::new();
    let tab = |page: Box<dyn Page>| {
        let (id, title, icon) = (page.id(), page.title(), page.icon());
        let tab = stack.add_titled_with_icon(&page.widget(), Some(id), title, icon);
        (page, tab)
    };
    let tabs = pages::all().into_iter().map(tab).collect();
    (stack, tabs)
}

/// Window with the CAs on top and the panel with commands below them.
fn main_window(
    app: &adw::Application,
    top: &adw::ToastOverlay,
    commands: &gtk::Widget,
) -> adw::ApplicationWindow {
    // The user can move the border between the two parts.
    let paned = gtk::Paned::builder()
        .orientation(gtk::Orientation::Vertical)
        .start_child(top)
        .end_child(commands)
        .resize_end_child(false)
        .shrink_start_child(false)
        .shrink_end_child(false)
        .build();
    adw::ApplicationWindow::builder()
        .application(app)
        .title("CA Desk")
        .default_width(1080)
        .default_height(720)
        .width_request(480)
        .height_request(400)
        .content(&paned)
        .build()
}

/// Makes a narrow window show either the list or the CA.
fn one_column(split: &adw::NavigationSplitView) -> adw::Breakpoint {
    let narrow = adw::Breakpoint::new(adw::BreakpointCondition::new_length(
        adw::BreakpointConditionLengthType::MaxWidth,
        760.0,
        adw::LengthUnit::Sp,
    ));
    narrow.add_setter(split, "collapsed", Some(&true.to_value()));
    narrow
}

/// Dialog with the version of the app.
fn about() -> adw::AboutDialog {
    adw::AboutDialog::builder()
        .application_name("CA Desk")
        .application_icon(APP_ID)
        .version(env!("CARGO_PKG_VERSION"))
        .comments("Desktop interface for Easy-RSA")
        .build()
}

/// Adds an empty header, so that the window can be moved and closed.
fn with_header(child: &impl IsA<gtk::Widget>) -> adw::ToolbarView {
    let view = adw::ToolbarView::new();
    view.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
    view.set_content(Some(child));
    view
}

/// Pages of the open CA with a switch between them.
fn ca_view(stack: &adw::ViewStack, banner: &adw::Banner) -> adw::ToolbarView {
    let new_cert = gtk::Button::builder()
        .label("New certificate")
        .action_name("win.new-cert")
        .css_classes(["suggested-action"])
        .build();
    let header = adw::HeaderBar::new();
    header.set_title_widget(Some(
        &adw::ViewSwitcher::builder()
            .stack(stack)
            .policy(adw::ViewSwitcherPolicy::Wide)
            .build(),
    ));
    header.pack_end(&new_cert);
    let ca_view = adw::ToolbarView::new();
    ca_view.add_top_bar(&header);
    ca_view.add_top_bar(banner);
    ca_view.set_content(Some(stack));
    ca_view
}

/// Page for an empty list.
fn welcome_page() -> adw::StatusPage {
    let welcome = adw::StatusPage::builder()
        .icon_name(APP_ID)
        .title("CA Desk")
        .description("Create a certificate authority or open an Easy-RSA folder")
        .build();
    let buttons = gtk::Box::builder()
        .spacing(12)
        .halign(gtk::Align::Center)
        .build();
    for (label, action, class) in [
        ("New CA", "win.new-ca", "suggested-action"),
        ("Open existing CA", "win.open-ca", ""),
    ] {
        buttons.append(
            &gtk::Button::builder()
                .label(label)
                .action_name(action)
                .css_classes(["pill", class])
                .build(),
        );
    }
    welcome.set_child(Some(&buttons));
    welcome
}

/// Page for a CA that cannot be opened.
fn problem_page() -> adw::StatusPage {
    let problem = adw::StatusPage::builder()
        .icon_name("cadesk-dialog-warning-symbolic")
        .title("Cannot open this CA")
        .build();
    problem.set_child(Some(
        &gtk::Button::builder()
            .label("Remove from the list")
            .action_name("win.forget")
            .halign(gtk::Align::Center)
            .css_classes(["pill"])
            .build(),
    ));
    problem
}
