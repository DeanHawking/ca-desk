//! Tabs of an open CA. To add one, implement [`Page`] and list it in [`all`].

mod authority;
mod certificates;
mod requests;

use super::window::Window;
use ca_desk::model::Ca;
use std::rc::Rc;
use std::sync::Arc;

/// Rows created at once. Thousands of rows would freeze the window.
const ROWS: usize = 200;

/// Name of the tab with CA details and actions.
pub const AUTHORITY: &str = "ca";

/// One tab.
pub trait Page {
    /// Internal name.
    fn id(&self) -> &'static str;
    /// Text on the tab.
    fn title(&self) -> &'static str;
    /// Icon on the tab.
    fn icon(&self) -> &'static str;
    /// Contents of the tab. They are created once.
    fn widget(&self) -> gtk::Widget;

    /// Draws the CA. Runs after every change of its data.
    fn show(&self, win: &Rc<Window>, ca: &Arc<Ca>);

    /// Number next to the title. Zero is not shown.
    fn count(&self, _: &Ca) -> usize {
        0
    }
}

/// Tabs from left to right.
pub fn all() -> Vec<Box<dyn Page>> {
    vec![
        Box::new(certificates::Certificates::new()),
        Box::new(requests::Requests::default()),
        Box::new(authority::Authority::default()),
    ]
}
