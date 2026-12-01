//! One C locale for the process, installed on a worker only while it matches.
use crate::api::{self, Api};
use std::sync::OnceLock;

// fnmatch uses character classification and collation. The libc crate
// exposes these category masks on musl as well.
const FNMATCH_LOCALE_MASK: libc::c_int = libc::LC_CTYPE_MASK | libc::LC_COLLATE_MASK;

/// The C locale's handle; never freed, so any worker may install it.
fn c_locale(api: &Api) -> anyhow::Result<libc::locale_t> {
    static HANDLE: OnceLock<usize> = OnceLock::new();
    let handle = *HANDLE.get_or_init(|| {
        // SAFETY: newlocale creates an immutable locale from a terminated
        // name; the C locale reads no environment variable.
        unsafe { (api.newlocale)(FNMATCH_LOCALE_MASK, c"C".as_ptr(), std::ptr::null_mut()) as usize }
    });
    anyhow::ensure!(handle != 0, "cannot initialize pattern matching locale");
    Ok(handle as libc::locale_t)
}
struct Restore(libc::locale_t, &'static Api);
impl Drop for Restore {
    fn drop(&mut self) {
        unsafe {
            (self.1.uselocale)(self.0);
        }
    }
}
pub(super) fn matches(pattern: &[u8], name: &[u8], flags: i32) -> anyhow::Result<bool> {
    let api = api::get()?;
    let locale = c_locale(api)?;
    // uselocale only changes this worker (a loaded plugin may have set
    // another), and Restore puts its previous locale back, on unwinding too.
    let previous = unsafe { (api.uselocale)(locale) };
    anyhow::ensure!(!previous.is_null(), "cannot install pattern matching locale");
    let _restore = Restore(previous, api);
    Ok(unsafe { (api.fnmatch)(pattern.as_ptr().cast(), name.as_ptr().cast(), flags) } == 0)
}
