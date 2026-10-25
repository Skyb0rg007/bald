//! Infrequent quoted-token policies kept outside the ordinary parser loop.
use bald_symbol_pattern::Pattern;

#[cold]
pub fn node_name(word: &str) -> String {
    format!("\"{word}\"")
}

#[cold]
pub fn pattern(word: &str, lld: bool) -> Pattern {
    if lld && word.bytes().any(|byte| matches!(byte, b'*' | b'?' | b'[')) {
        // LLVM uses exact identity when there is no wildcard, retaining even
        // backslashes. With wildcard syntax it instead compiles a glob, whose
        // escapes can name literal wildcard bytes (for example, `f\*`).
        match Pattern::parse(word) {
            // LLVM's syntactic glob retains wildcard precedence even when
            // every wildcard is escaped into a literal name.
            Pattern::Exact(_) => Pattern::Glob(word.to_owned()),
            pattern => pattern,
        }
    } else {
        Pattern::Exact(word.to_owned())
    }
}
