//! GNU filename globs follow a process locale snapshot without mutating it.
#[cfg(unix)]
struct Locale {
    handle: usize,
    dependency: String,
}
#[cfg(unix)]
static LOCALE: std::sync::OnceLock<Locale> = std::sync::OnceLock::new();

#[cfg(unix)]
fn snapshot() -> &'static Locale {
    LOCALE.get_or_init(|| {
        let dependency = bald_input_cache_notes::environment::snapshot(&[
            "LC_ALL",
            "LC_CTYPE",
            "LC_COLLATE",
            "LC_TIME",
            "LC_NUMERIC",
            "LC_MONETARY",
            "LC_MESSAGES",
            "LC_PAPER",
            "LC_NAME",
            "LC_ADDRESS",
            "LC_TELEPHONE",
            "LC_MEASUREMENT",
            "LC_IDENTIFICATION",
            "LANG",
            "LOCPATH",
        ]);
        // SAFETY: locale objects are immutable process-owned snapshots.
        // uselocale changes only a worker's thread-local locale; none is freed
        // while another worker may still use it.
        let mut locale =
            unsafe { libc::newlocale(libc::LC_ALL_MASK, c"".as_ptr(), std::ptr::null_mut()) };
        if locale.is_null() {
            locale =
                unsafe { libc::newlocale(libc::LC_ALL_MASK, c"C".as_ptr(), std::ptr::null_mut()) };
        }
        Locale {
            handle: locale as usize,
            dependency,
        }
    })
}

pub fn observed_dependency() -> Option<String> {
    #[cfg(unix)]
    {
        LOCALE.get().map(|locale| locale.dependency.clone())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(unix)]
pub fn matches(pattern: &[u8], name: &[u8]) -> Option<bool> {
    if pattern.contains(&0) || name.contains(&0) {
        return Some(false);
    }
    let locale = snapshot().handle;
    if locale == 0 {
        return None;
    }
    let mut pstack = [0; 512];
    let mut nstack = [0; 1024];
    let mut pheap;
    let mut nheap;
    let p = if pattern.len() < pstack.len() {
        pstack[..pattern.len()].copy_from_slice(pattern);
        &pstack[..pattern.len() + 1]
    } else {
        pheap = pattern.to_vec();
        pheap.push(0);
        &pheap
    };
    let n = if name.len() < nstack.len() {
        nstack[..name.len()].copy_from_slice(name);
        &nstack[..name.len() + 1]
    } else {
        nheap = name.to_vec();
        nheap.push(0);
        &nheap
    };
    struct Restore(libc::locale_t);
    impl Drop for Restore {
        fn drop(&mut self) {
            unsafe {
                libc::uselocale(self.0);
            }
        }
    }
    let previous = unsafe { libc::uselocale(locale as libc::locale_t) };
    if previous.is_null() {
        return None;
    }
    let _restore = Restore(previous);
    Some(unsafe { libc::fnmatch(p.as_ptr().cast(), n.as_ptr().cast(), 0) } == 0)
}
#[cfg(not(unix))]
pub fn matches(_pattern: &[u8], _name: &[u8]) -> Option<bool> {
    None
}
