//! POSIX filename matching without new eager dynamic imports on ordinary links.
#[cfg(unix)]
mod api;

/// Existing star/question patterns keep their allocation-free byte matcher.
/// POSIX adds libc's complete bracket/collation grammar for complex patterns.
pub fn matches(pattern: &[u8], name: &[u8]) -> anyhow::Result<bool> {
    if name.starts_with(b".") && !(pattern.starts_with(b".") || pattern.starts_with(b"\\.")) {
        return Ok(false);
    }
    #[cfg(unix)]
    if pattern.iter().any(|b| matches!(b, b'[' | b'\\'))
        || (!name.is_ascii() && pattern.contains(&b'?'))
    {
        let pattern = std::ffi::CString::new(pattern)?;
        let name = std::ffi::CString::new(name)?;
        // SAFETY: locale objects are thread-local while installed. Both
        // strings are live; no panicking Rust code runs before restoration.
        return unsafe {
            let api = api::get()?;
            let mask = libc::LC_CTYPE_MASK | libc::LC_COLLATE_MASK;
            let mut locale = (api.newlocale)(mask, c"".as_ptr(), std::ptr::null_mut());
            if locale.is_null() {
                locale = (api.newlocale)(mask, c"C".as_ptr(), std::ptr::null_mut());
            }
            if locale.is_null() {
                anyhow::bail!("cannot initialize ld.so.conf glob locale");
            }
            let previous = (api.uselocale)(locale);
            if previous.is_null() {
                (api.freelocale)(locale);
                anyhow::bail!("cannot install ld.so.conf glob locale");
            }
            let result = (api.fnmatch)(pattern.as_ptr(), name.as_ptr(), libc::FNM_PERIOD);
            (api.uselocale)(previous);
            (api.freelocale)(locale);
            Ok(result == 0)
        };
    }
    Ok(bald_symbol_pattern::matches_wildcard_bytes(pattern, name))
}
