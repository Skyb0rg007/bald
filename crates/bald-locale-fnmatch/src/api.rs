//! Resolve cold POSIX APIs on demand: no fnmatch/locale relocation is needed
//! during startup of a link that never reads a complex filename pattern.
#[cfg(not(target_feature = "crt-static"))]
use std::ffi::{CStr, c_void};
use std::ffi::{c_char, c_int};
use std::sync::OnceLock;

type Fnmatch = unsafe extern "C" fn(*const c_char, *const c_char, c_int) -> c_int;
type Newlocale = unsafe extern "C" fn(c_int, *const c_char, libc::locale_t) -> libc::locale_t;
type Uselocale = unsafe extern "C" fn(libc::locale_t) -> libc::locale_t;
type Freelocale = unsafe extern "C" fn(libc::locale_t);

pub(super) struct Api {
    pub fnmatch: Fnmatch,
    pub newlocale: Newlocale,
    pub uselocale: Uselocale,
    pub freelocale: Freelocale,
}

#[cfg(not(target_feature = "crt-static"))]
fn symbol(name: &CStr) -> Result<*mut c_void, &'static str> {
    // SAFETY: RTLD_DEFAULT searches the live process and name is terminated.
    let address = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
    if address.is_null() {
        Err("POSIX filename-pattern API unavailable")
    } else {
        Ok(address)
    }
}

#[cfg(not(target_feature = "crt-static"))]
fn load() -> Result<Api, &'static str> {
    // SAFETY: POSIX specifies these names and signatures and permits dlsym
    // function pointers. Resolved libc code lives for the process lifetime.
    unsafe {
        Ok(Api {
            fnmatch: std::mem::transmute::<*mut c_void, Fnmatch>(symbol(c"fnmatch")?),
            newlocale: std::mem::transmute::<*mut c_void, Newlocale>(symbol(c"newlocale")?),
            uselocale: std::mem::transmute::<*mut c_void, Uselocale>(symbol(c"uselocale")?),
            freelocale: std::mem::transmute::<*mut c_void, Freelocale>(symbol(c"freelocale")?),
        })
    }
}

// Static POSIX builds have no dynamic loader startup to avoid and may not
// export symbols through dlsym. Preserve their native ABI through direct refs.
#[cfg(target_feature = "crt-static")]
fn load() -> Result<Api, &'static str> {
    Ok(Api {
        fnmatch: libc::fnmatch,
        newlocale: libc::newlocale,
        uselocale: libc::uselocale,
        freelocale: libc::freelocale,
    })
}

pub(super) fn get() -> anyhow::Result<&'static Api> {
    static API: OnceLock<Result<Api, &'static str>> = OnceLock::new();
    API.get_or_init(load)
        .as_ref()
        .map_err(|why| anyhow::anyhow!("{why}"))
}
