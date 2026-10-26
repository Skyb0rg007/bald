//! GNU filename globs follow a process locale snapshot without mutating it.
#[cfg(unix)]
struct Locale {
    api: Api,
    handle: usize,
    dependency: String,
}
#[cfg(unix)]
type NewLocale =
    unsafe extern "C" fn(libc::c_int, *const libc::c_char, libc::locale_t) -> libc::locale_t;
#[cfg(unix)]
type UseLocale = unsafe extern "C" fn(libc::locale_t) -> libc::locale_t;
#[cfg(unix)]
type FnMatch =
    unsafe extern "C" fn(*const libc::c_char, *const libc::c_char, libc::c_int) -> libc::c_int;

#[cfg(unix)]
struct Api {
    new: NewLocale,
    set: UseLocale,
    matches: FnMatch,
}

#[cfg(all(unix, target_env = "gnu", not(target_feature = "crt-static")))]
fn symbol(name: &std::ffi::CStr) -> *mut libc::c_void {
    // POSIX permits a function pointer returned by dlsym to be called with
    // that export's signature. Missing exports fail closed before evaluation.
    let address = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
    assert!(
        !address.is_null(),
        "required libc filename-locale export missing: {name:?}"
    );
    address
}

#[cfg(unix)]
impl Api {
    fn load() -> Self {
        // Resolve only on actual locale use; eager imports add dynamic-loader
        // work to every ordinary link. Static/non-GNU targets keep direct APIs.
        #[cfg(all(target_env = "gnu", not(target_feature = "crt-static")))]
        unsafe {
            Self {
                new: std::mem::transmute::<*mut libc::c_void, NewLocale>(symbol(c"newlocale")),
                set: std::mem::transmute::<*mut libc::c_void, UseLocale>(symbol(c"uselocale")),
                matches: std::mem::transmute::<*mut libc::c_void, FnMatch>(symbol(c"fnmatch")),
            }
        }
        #[cfg(not(all(target_env = "gnu", not(target_feature = "crt-static"))))]
        Self {
            new: libc::newlocale,
            set: libc::uselocale,
            matches: libc::fnmatch,
        }
    }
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
        let api = Api::load();
        let mut locale =
            unsafe { (api.new)(libc::LC_ALL_MASK, c"".as_ptr(), std::ptr::null_mut()) };
        if locale.is_null() {
            locale = unsafe { (api.new)(libc::LC_ALL_MASK, c"C".as_ptr(), std::ptr::null_mut()) };
        }
        Locale {
            api,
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
    let locale = snapshot();
    if locale.handle == 0 {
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
    struct Restore(libc::locale_t, UseLocale);
    impl Drop for Restore {
        fn drop(&mut self) {
            unsafe {
                (self.1)(self.0);
            }
        }
    }
    let previous = unsafe { (locale.api.set)(locale.handle as libc::locale_t) };
    if previous.is_null() {
        return None;
    }
    let _restore = Restore(previous, locale.api.set);
    Some(unsafe { (locale.api.matches)(p.as_ptr().cast(), n.as_ptr().cast(), 0) } == 0)
}
#[cfg(not(unix))]
pub fn matches(_pattern: &[u8], _name: &[u8]) -> Option<bool> {
    None
}

#[cfg(all(test, unix, target_env = "gnu", not(target_feature = "crt-static")))]
mod tests {
    #[test]
    #[should_panic(expected = "required libc filename-locale export missing")]
    fn missing_locale_export_fails_closed() {
        super::symbol(c"bald_nonexistent_locale_export_test");
    }
}
