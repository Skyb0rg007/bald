use anyhow::{Context, Result};
use std::ffi::{c_char, c_void};
#[cfg(unix)]
use std::ffi::{CStr, CString};
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};

// A static glibc process cannot safely load libraries with dynamic TLS.
// One-shot frontends may hand the invocation to a dynamic companion instead.
enum LoaderHost {
    Required(fn() -> Result<()>),
    Optional(fn() -> Result<()>),
}
static LOADER_HOST: std::sync::OnceLock<LoaderHost> = std::sync::OnceLock::new();

/// Install a process handoff before any libraries or worker threads exist.
/// The callback must replace this process or return an error.
pub fn set_process_loader_host(host: fn() -> Result<()>) {
    let _ = LOADER_HOST.set(LoaderHost::Required(host));
}

/// Offer a specialized host from a dynamically linked one-shot frontend.
/// Returning successfully keeps this process when the optional host is absent.
pub fn set_optional_process_loader_host(host: fn() -> Result<()>) {
    let _ = LOADER_HOST.set(LoaderHost::Optional(host));
}

/// Ensure a one-shot process has a dynamic runtime before loading a plugin.
/// GNU linker plugins use a separate loader but require the same TLS support.
pub fn require_dynamic_runtime() -> Result<()> {
    if bald_execution::embedded() {
        #[cfg(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static"))]
        return Err(bald_error::unsupported("static glibc hosts need LinkOptions::with_isolated_linker to load LLVM"));
        #[cfg(not(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static")))]
        return Ok(());
    }
    match LOADER_HOST.get() {
        Some(LoaderHost::Required(host)) => {
            host()?;
            anyhow::bail!("dynamic plugin host returned without replacing this process");
        }
        Some(LoaderHost::Optional(host)) => host()?,
        None => (),
    }
    Ok(())
}

static OPENED: AtomicBool = AtomicBool::new(false);

/// Whether any library was loaded; its exit handlers must then run.
pub fn any_opened() -> bool {
    OPENED.load(Ordering::Acquire)
}

pub struct DynamicLibrary(NonNull<c_void>);
impl DynamicLibrary {
    pub fn open(path: &Path) -> Result<Self> {
        require_dynamic_runtime()?;
        #[cfg(unix)]
        let handle = {
            let path = CString::new(path.as_os_str().as_encoded_bytes())?;
            // SAFETY: the path is NUL-terminated and lives through dlopen.
            unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW) }
        };
        #[cfg(windows)]
        let handle = {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::System::LibraryLoader::{
                LoadLibraryExW, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
            };
            let path: Vec<u16> = path.canonicalize()?.as_os_str().encode_wide().chain(Some(0)).collect();
            // SAFETY: the absolute UTF-16 path is terminated and remains live.
            unsafe {
                LoadLibraryExW(
                    path.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
                )
            }
        };
        OPENED.fetch_or(!handle.is_null(), Ordering::AcqRel);
        NonNull::new(handle).map(Self).with_context(|| {
            #[cfg(unix)]
            let error = {
                // SAFETY: dlerror returns this thread's loader diagnostic. No
                // loader call has intervened since dlopen; copy it immediately.
                let message = unsafe { libc::dlerror() };
                if message.is_null() {
                    "dynamic loader provided no diagnostic".to_owned()
                } else {
                    // SAFETY: a non-null dlerror result is NUL-terminated.
                    unsafe { CStr::from_ptr(message) }.to_string_lossy().into_owned()
                }
            };
            #[cfg(windows)]
            let error = std::io::Error::last_os_error().to_string();
            format!("cannot load LTO library {}: {}", path.display(), error)
        })
    }

    /// Retain an already loaded image without loading a new compiler runtime.
    pub fn loaded(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        let handle = {
            let path = CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
            // SAFETY: RTLD_NOLOAD acquires a reference only to an existing image.
            unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) }
        };
        #[cfg(windows)]
        let handle = {
            use std::os::windows::ffi::OsStrExt;
            let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let mut handle = std::ptr::null_mut();
            // SAFETY: a terminated name is live; flags 0 retains the found image.
            if unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleExW(0, path.as_ptr(), &mut handle) }
                == 0
            {
                return None;
            }
            handle
        };
        NonNull::new(handle).map(Self)
    }

    /// Caller must use the exported function's exact C ABI and retain this owner.
    /// # Safety
    /// name must point to a valid NUL-terminated symbol name. The returned
    /// address is valid only while this library stays loaded.
    pub unsafe fn symbol(&self, name: *const c_char) -> *mut c_void {
        #[cfg(unix)]
        // SAFETY: the caller supplies a terminated name; this handle is live.
        unsafe {
            libc::dlsym(self.0.as_ptr(), name)
        }
        #[cfg(windows)]
        // SAFETY: the same lifetime and termination requirements apply on Windows.
        unsafe { windows_sys::Win32::System::LibraryLoader::GetProcAddress(self.0.as_ptr(), name.cast()) }
            .map_or(std::ptr::null_mut(), |f| f as *const () as *mut c_void)
    }
}
// A Unix image is never closed, as LLVM's own DynamicLibrary never closes
// one. libLTO registers its command-line options with the shared libLLVM,
// which can outlive it: dyld cannot unload an image with thread-locals, and
// the LTO helper links libLLVM too. Unloading libLTO would leave its options
// dangling there, and loading it again aborts with "Option 'O' registered
// more than once". dyld ignores RTLD_NODELETE, so the handle is kept instead.
// A Windows LTO.dll links LLVM statically and is released.
#[cfg(windows)]
impl Drop for DynamicLibrary {
    fn drop(&mut self) {
        // SAFETY: all libLTO objects borrow the owning session, so they have
        // already been disposed before the library can reach this destructor.
        unsafe {
            windows_sys::Win32::Foundation::FreeLibrary(self.0.as_ptr());
        }
    }
}

// Keep the ABI cast at each typed call site; a generic transmute cannot verify
// that a caller requested a function pointer of the correct size.
#[macro_export]
macro_rules! symbol {
    ($handle:expr, $name:literal, $ty:ty) => {{
        let name = std::ffi::CString::new($name).unwrap();
        // SAFETY: the live handle and terminated name cover symbol lookup.
        let p = unsafe { $handle.symbol(name.as_ptr()) };
        anyhow::ensure!(!p.is_null(), "libLTO has no {}", $name);
        // SAFETY: the caller records the exact llvm-c/lto.h ABI for this name.
        unsafe { std::mem::transmute::<*mut std::ffi::c_void, $ty>(p) }
    }};
}

#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
mod tests {
    #[test]
    fn reports_dynamic_loader_diagnostic() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("invalid-lto.so");
        std::fs::write(&path, b"not a shared library").unwrap();
        let error = super::DynamicLibrary::open(&path).err().expect("invalid library must fail");
        let message = error.to_string();
        assert!(message.contains("invalid-lto.so"), "{message}");
        assert!(message.contains("file too short"), "{message}");
    }
}

/// Locate the loaded image containing an address without guessing dependency paths.
// Loader address queries do not dereference the supplied pointer. Only the
// Unix query passes it to an unsafe call, which is what the lint sees.
#[cfg_attr(unix, expect(clippy::not_unsafe_ptr_arg_deref))]
pub fn image_path(address: *const c_void) -> Result<std::path::PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        // dladdr inspects the address; it does not dereference user memory.
        anyhow::ensure!(
            unsafe { libc::dladdr(address, &mut info) } != 0 && !info.dli_fname.is_null(),
            "cannot identify loaded LLVM image"
        );
        let bytes = unsafe { CStr::from_ptr(info.dli_fname) }.to_bytes();
        Ok(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(bytes)).canonicalize()?)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::System::LibraryLoader::{
            GetModuleFileNameW, GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        };
        let mut module = std::ptr::null_mut();
        // FROM_ADDRESS interprets lpModuleName as an address, not a string.
        anyhow::ensure!(
            unsafe {
                GetModuleHandleExW(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    address.cast(),
                    &mut module,
                )
            } != 0,
            "cannot identify loaded LLVM image"
        );
        let mut name = vec![0u16; 32768];
        let len = unsafe { GetModuleFileNameW(module, name.as_mut_ptr(), name.len() as u32) } as usize;
        anyhow::ensure!(len != 0 && len < name.len(), "cannot read loaded LLVM image path");
        Ok(std::path::PathBuf::from(std::ffi::OsString::from_wide(&name[..len])).canonicalize()?)
    }
}

/// Serialize plugin globals across links. Plugins in one link share this token
/// until every backend and cleanup hook has finished.
pub fn plugin_session() -> std::rc::Rc<std::sync::MutexGuard<'static, ()>> {
    static SESSION: std::sync::Mutex<()> = std::sync::Mutex::new(());
    std::rc::Rc::new(SESSION.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
}
