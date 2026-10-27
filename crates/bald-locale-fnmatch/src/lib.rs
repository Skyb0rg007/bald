//! Cold, thread-local POSIX locale matching shared by symbols and filenames.
#[cfg(unix)]
mod api;
#[cfg(unix)]
pub fn matches(pattern: &[u8], name: &[u8], flags: i32) -> anyhow::Result<bool> {
    let pattern = std::ffi::CString::new(pattern)?;
    let name = std::ffi::CString::new(name)?;
    // SAFETY: locale objects are thread-local while installed. Both
    // strings are live; no panicking Rust code runs before restoration.
    unsafe {
        let api = api::get()?;
        let mask = libc::LC_CTYPE_MASK | libc::LC_COLLATE_MASK;
        let mut locale = (api.newlocale)(mask, c"".as_ptr(), std::ptr::null_mut());
        if locale.is_null() {
            locale = (api.newlocale)(mask, c"C".as_ptr(), std::ptr::null_mut());
        }
        if locale.is_null() {
            anyhow::bail!("cannot initialize pattern matching locale");
        }
        let previous = (api.uselocale)(locale);
        if previous.is_null() {
            (api.freelocale)(locale);
            anyhow::bail!("cannot install pattern matching locale");
        }
        let result = (api.fnmatch)(pattern.as_ptr(), name.as_ptr(), flags);
        (api.uselocale)(previous);
        (api.freelocale)(locale);
        Ok(result == 0)
    }
}
