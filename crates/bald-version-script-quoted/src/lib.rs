//! Infrequent quoted-token policies kept outside the ordinary parser loop.
use bald_symbol_pattern::Pattern;

#[cold]
pub fn node_name(word: &str) -> String {
    format!("\"{word}\"")
}

#[cold]
pub fn pattern(word: &str, lld: bool) -> Result<Pattern, &'static str> {
    if lld {
        Pattern::parse_lld(word)
    } else {
        Ok(Pattern::Exact(word.to_owned()))
    }
}

#[cold]
#[inline(never)]
pub fn demangle(name: &[u8], lld: bool) -> Vec<u8> {
    (if lld {
        bald_itanium_demangle::demangle_llvm(name)
    } else {
        bald_itanium_demangle::demangle(name)
    })
    .map_or_else(|| name.to_vec(), String::into_bytes)
}

#[cold]
#[inline(never)]
pub fn matches_cpp(patterns: &[Pattern], name: &[u8], lld: bool) -> bool {
    let demangled = demangle(name, lld);
    patterns.iter().any(|pattern| pattern.matches(&demangled))
}

#[cold]
pub fn node_name_bytes(word: &[u8]) -> bstr::BString {
    [b"\"".as_slice(), word, b"\""].concat().into()
}
#[cold]
pub fn pattern_bytes(word: &[u8], lld: bool) -> Result<Pattern, &'static str> {
    if lld {
        Pattern::parse_bytes(word, true)
    } else {
        Ok(Pattern::exact_bytes(word))
    }
}
