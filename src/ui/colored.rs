//! Paints the text of a text area, line by line.

use adw::prelude::*;
use ca_desk::highlight::{Span, Style};

/// Creates text colors or adapts them to the light or dark theme.
pub fn set_tags(buffer: &gtk::TextBuffer) {
    let dark = adw::StyleManager::default().is_dark();
    for style in Style::ALL {
        let name = format!("{style:?}");
        let tag = buffer.tag_table().lookup(&name).or_else(|| {
            let weight = if style.is_bold() { 700 } else { 400 };
            buffer.create_tag(Some(&name), &[("weight", &weight)])
        });
        if let Some(tag) = tag {
            tag.set_foreground(Some(style.color(dark)));
        }
    }
}

/// Colors the text from the given line to the end.
pub fn color_lines(buffer: &gtk::TextBuffer, first: i32, spans: impl Fn(&str) -> Vec<Span>) {
    for line in first.max(0)..buffer.line_count() {
        let Some(start) = buffer.iter_at_line(line) else {
            continue;
        };
        let mut end = start;
        if !end.ends_line() {
            end.forward_to_line_end();
        }
        buffer.remove_all_tags(&start, &end);
        for (range, style) in spans(&buffer.text(&start, &end, true)) {
            let from = buffer.iter_at_line_index(line, range.start as i32);
            let to = buffer.iter_at_line_index(line, range.end as i32);
            if let (Some(from), Some(to)) = (from, to) {
                buffer.apply_tag_by_name(&format!("{style:?}"), &from, &to);
            }
        }
    }
}
