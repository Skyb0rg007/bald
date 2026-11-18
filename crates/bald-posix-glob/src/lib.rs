//! POSIX filename matching without new eager dynamic imports on ordinary links.

/// Existing star/question patterns keep their allocation-free byte matcher.
/// POSIX adds libc's complete bracket grammar for complex patterns, read in
/// the C locale: `?` and a class consume one byte.
pub fn matches(pattern: &[u8], name: &[u8]) -> anyhow::Result<bool> {
    if name.starts_with(b".") && !(pattern.starts_with(b".") || pattern.starts_with(b"\\.")) {
        return Ok(false);
    }
    #[cfg(unix)]
    if pattern.iter().any(|b| matches!(b, b'[' | b'\\')) {
        return bald_locale_fnmatch::matches(pattern, name, libc::FNM_PERIOD);
    }
    Ok(bald_symbol_pattern::matches_wildcard_bytes(pattern, name))
}
