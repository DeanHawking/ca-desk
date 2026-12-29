//! Decides which parts of a text get which color: commands, their output
//! and the "vars" file.

use std::ops::Range;

/// Meaning of a part of the text. The color depends on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Style {
    /// Internal steps of verbose mode and separators.
    Dim,
    Heading,
    Good,
    Warning,
    Error,
    Path,
    Variable,
    Program,
    Command,
    Option,
}

impl Style {
    /// All styles, to create a text tag for each.
    pub const ALL: [Style; 10] = [
        Self::Dim,
        Self::Heading,
        Self::Good,
        Self::Warning,
        Self::Error,
        Self::Path,
        Self::Variable,
        Self::Program,
        Self::Command,
        Self::Option,
    ];

    /// Color for a light or dark background.
    pub fn color(self, dark: bool) -> &'static str {
        let (light, dark_color) = match self {
            Self::Dim => ("#77767b", "#9a9996"),
            Self::Heading | Self::Option => ("#1a5fb4", "#78aeed"),
            Self::Good | Self::Command => ("#1b7f4b", "#8ff0a4"),
            Self::Warning => ("#905300", "#f8e45c"),
            Self::Error => ("#c01c28", "#ff7b72"),
            Self::Path => ("#0f6e84", "#7fd8e8"),
            Self::Variable | Self::Program => ("#813d9c", "#dc8add"),
        };
        if dark { dark_color } else { light }
    }

    /// Tells whether the text is bold.
    pub fn is_bold(self) -> bool {
        matches!(
            self,
            Self::Heading | Self::Error | Self::Program | Self::Command
        )
    }
}

/// Part of a line (byte range) and its style.
pub type Span = (Range<usize>, Style);

/// Colors one line of output. Later spans lie on top of earlier ones.
pub fn output_line(line: &str) -> Vec<Span> {
    let whole = |style| vec![(0..line.len(), style)];
    let text = line.trim();
    let lower = text.to_lowercase();
    if text.is_empty() {
        return Vec::new();
    }
    if text.chars().all(|c| c == '-' || c == '=') {
        return whole(Style::Dim);
    }
    let mut spans = Vec::new();
    if text.starts_with("# ") || text.starts_with("> ") {
        spans = whole(Style::Dim);
    } else if [
        "error",
        "failed",
        "unable to",
        "could not",
        "wrong password",
    ]
    .iter()
    .any(|w| lower.contains(w))
    {
        spans = whole(Style::Error);
    } else if lower.starts_with("warning") || lower.starts_with("* warning") {
        spans = whole(Style::Warning);
    } else if matches!(text, "Notice" | "Notice:" | "Using SSL:") {
        return whole(Style::Heading);
    } else if matches!(lower.as_str(), "signature ok" | "database updated") {
        return whole(Style::Good);
    }
    for (range, word) in words(line) {
        if let Some(style) = word_style(word) {
            spans.push((range, style));
        } else if let Some(at) = word.find("=/") {
            spans.push((range.start + at + 1..range.end, Style::Path));
        }
    }
    spans
}

/// Colors a command line.
pub fn command_line(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    let mut after_options = false;
    for (index, (range, word)) in arguments(line).into_iter().enumerate() {
        if index == 0 {
            spans.push((range, Style::Program));
        } else if word.starts_with("'-") {
            let end = word.find('=').map_or(range.end, |at| range.start + at);
            spans.push((range.start..end, Style::Option));
        } else if word.starts_with('-') {
            let end = word.find('=').map_or(range.end, |at| range.start + at);
            spans.push((range.start..end, Style::Option));
            if word[end - range.start..].starts_with("=/") {
                spans.push((end + 1..range.end, Style::Path));
            }
        } else if word.starts_with('/') || word.starts_with("'/") {
            spans.push((range, Style::Path));
        } else if !after_options {
            after_options = true;
            spans.push((range, Style::Command));
        }
    }
    spans
}

/// Colors one line of the command log, see `journal::Entry::log`.
pub fn log_line(line: &str) -> Vec<Span> {
    if let Some(command) = line.strip_prefix("$ ") {
        let spans = command_line(command).into_iter();
        return spans
            .map(|(range, style)| (range.start + 2..range.end + 2, style))
            .collect();
    }
    match line.chars().next() {
        Some('✓') => vec![(0..line.len(), Style::Good)],
        Some('✗') => vec![(0..line.len(), Style::Error)],
        _ => output_line(line),
    }
}

/// Style of one word: a result, a path or a variable.
fn word_style(word: &str) -> Option<Style> {
    match word {
        "OK" | "COMPLETED" | "ACCEPTED" | "ENABLED" | "EXISTS" | "KNOWN" | "CREATED" => {
            Some(Style::Good)
        }
        "undefined" | "IGNORED" | "BYPASSED" | "FALLBACK" | "DISABLED" => Some(Style::Warning),
        _ if word.len() > 1 && word.starts_with('/') => Some(Style::Path),
        _ if word.contains('_')
            && word
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') =>
        {
            Some(Style::Variable)
        }
        _ => None,
    }
}

/// Words without punctuation around them.
fn words(line: &str) -> Vec<(Range<usize>, &str)> {
    let mut found = Vec::new();
    let mut from = 0;
    for part in line.split(char::is_whitespace) {
        let word = part.trim_matches(|c: char| "'\"(),;:.".contains(c));
        if !word.is_empty() {
            let start = from + part.find(word).unwrap_or(0);
            found.push((start..start + word.len(), word));
        }
        // Every separator here is an ASCII or Unicode space.
        from += part.len();
        from += line[from..].chars().next().map_or(0, char::len_utf8);
    }
    found
}

/// Arguments split by spaces outside single quotes.
fn arguments(line: &str) -> Vec<(Range<usize>, &str)> {
    let mut found = Vec::new();
    let (mut start, mut quoted) = (0, false);
    for (at, c) in line.char_indices().chain([(line.len(), ' ')]) {
        match c {
            '\'' => quoted = !quoted,
            ' ' if !quoted || at == line.len() => {
                if at > start {
                    found.push((start..at, &line[start..at]));
                }
                start = at + 1;
            }
            _ => {}
        }
    }
    found
}

/// Colors one line of a vars file.
pub fn vars_line(line: &str) -> Vec<Span> {
    let start = line.len() - line.trim_start().len();
    let text = &line[start..];
    if text.starts_with('#') {
        return vec![(0..line.len(), Style::Dim)];
    }
    let mut spans = Vec::new();
    let mut at = start;
    for (i, word) in text.split_inclusive([' ', '\t']).enumerate() {
        let end = at + word.trim_end().len();
        if i == 0 && word.trim_end().ends_with("set_var") {
            spans.push((at..end, Style::Command));
        } else if word.starts_with("EASYRSA") {
            let name = line[at..end].find('=').map_or(end, |n| at + n);
            spans.push((at..name, Style::Variable));
        }
        at += word.len();
    }
    if let Some(open) = line.find(['"', '\'']) {
        let mark = &line[open..=open];
        let end = line[open + 1..].find(mark).map(|n| open + n + 2);
        spans.push((open..end.unwrap_or(line.len()), Style::Path));
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(line: &str, spans: Vec<Span>) -> Vec<(String, Style)> {
        spans
            .into_iter()
            .map(|(r, s)| (line[r].to_owned(), s))
            .collect()
    }

    fn has(line: &str, part: &str, style: Style) {
        let found = parts(line, output_line(line));
        assert!(
            found.contains(&(part.to_owned(), style)),
            "{line}: {found:?}"
        );
    }

    #[test]
    fn output() {
        let line = "  # : easyrsa_mktemp: ext_tmp OK: /ca/pki/temp.9.1";
        has(line, line, Style::Dim);
        has(line, "OK", Style::Good);
        has(line, "/ca/pki/temp.9.1", Style::Path);
        has(
            "# GLOBAL - OPENSSL_CONF = /a",
            "OPENSSL_CONF",
            Style::Variable,
        );
        has("* key: '/тека/x.key'", "/тека/x.key", Style::Path);
        has("Easy-RSA error:", "Easy-RSA error:", Style::Error);
        has("Notice", "Notice", Style::Heading);
        has("Signature ok", "Signature ok", Style::Good);
        assert!(output_line("Certificate is to be certified").is_empty());
        assert!(output_line("").is_empty());
    }

    #[test]
    fn commands() {
        let line = "easyrsa --batch '--pki=/my ca/pki' --days=9 build-ca nopass";
        assert_eq!(
            parts(line, command_line(line))
                .into_iter()
                .filter(|(_, s)| *s != Style::Path)
                .collect::<Vec<_>>(),
            [
                ("easyrsa".to_owned(), Style::Program),
                ("--batch".to_owned(), Style::Option),
                ("'--pki".to_owned(), Style::Option),
                ("--days".to_owned(), Style::Option),
                ("build-ca".to_owned(), Style::Command),
            ]
        );
    }

    #[test]
    fn log() {
        let line = "$ easyrsa show-ca";
        let found = parts(line, log_line(line));
        assert_eq!(found[0], ("easyrsa".to_owned(), Style::Program));
        assert_eq!(found[1], ("show-ca".to_owned(), Style::Command));
        assert_eq!(log_line("✓ Exit code 0")[0].1, Style::Good);
        assert_eq!(log_line("✗ Exit code 1")[0].1, Style::Error);
        assert_eq!(log_line("# 10:00:00 · Delete /a")[0].1, Style::Dim);
    }

    #[test]
    fn vars() {
        assert_eq!(vars_line("# text")[0].1, Style::Dim);
        assert!(vars_line("").is_empty());
        let line = "set_var EASYRSA_REQ_ORG\t\"Моя фірма\"";
        let parts: Vec<_> = vars_line(line)
            .into_iter()
            .map(|(r, s)| (&line[r], s))
            .collect();
        assert_eq!(
            parts,
            [
                ("set_var", Style::Command),
                ("EASYRSA_REQ_ORG", Style::Variable),
                ("\"Моя фірма\"", Style::Path),
            ]
        );
    }
}
