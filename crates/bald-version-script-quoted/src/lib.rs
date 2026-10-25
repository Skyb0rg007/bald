//! Infrequent quoted-token policies kept outside the ordinary parser loop.
use bald_symbol_pattern::Pattern;

#[cold]
pub fn node_name(word: &str) -> String {
    format!("\"{word}\"")
}

#[cold]
pub fn pattern(word: &str, lld: bool) -> Pattern {
    if lld {
        // Quoting preserves backslash bytes; the shared matcher interprets
        // backslashes as escapes, so protect them before compiling a glob.
        Pattern::parse(&word.replace('\\', "\\\\"))
    } else {
        Pattern::Exact(word.to_owned())
    }
}
