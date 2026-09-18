use anyhow::{Context, Result};
use std::ffi::{c_char, c_void};
#[cfg(unix)]
use std::ffi::{CStr, CString};
use std::path::Path;
use std::ptr::NonNull;

pub struct DynamicLibrary(NonNull<c_void>);
impl DynamicLibrary {
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        let handle = {
            let path = CString::new(path.as_os_str().as_encoded_bytes())?;
            // SAFETY: the path is NUL-terminated and lives through dlopen.
            unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW) }
        };
        #[cfg(windows)]
        let handle = {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::System::LibraryLoader::*;
            let path: Vec<u16> = path
                .canonicalize()?
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect();
            // SAFETY: the absolute UTF-16 path is terminated and remains live.
            unsafe {
                LoadLibraryExW(
                    path.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
                )
            }
        };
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
                    unsafe { CStr::from_ptr(message) }
                        .to_string_lossy()
                        .into_owned()
                }
            };
            #[cfg(windows)]
            let error = std::io::Error::last_os_error().to_string();
            format!("cannot load LTO library {}: {}", path.display(), error)
        })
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
        unsafe {
            windows_sys::Win32::System::LibraryLoader::GetProcAddress(self.0.as_ptr(), name.cast())
        }
        .map_or(std::ptr::null_mut(), |f| f as *const () as *mut c_void)
    }
}
impl Drop for DynamicLibrary {
    fn drop(&mut self) {
        // SAFETY: all libLTO objects borrow the owning session, so they have
        // already been disposed before the library can reach this destructor.
        #[cfg(unix)]
        unsafe {
            libc::dlclose(self.0.as_ptr());
        }
        #[cfg(windows)]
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
pub use symbol;

#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
mod tests {
    #[test]
    fn reports_dynamic_loader_diagnostic() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("invalid-lto.so");
        std::fs::write(&path, b"not a shared library").unwrap();
        let error = super::DynamicLibrary::open(&path)
            .err()
            .expect("invalid library must fail");
        let message = error.to_string();
        assert!(message.contains("invalid-lto.so"), "{message}");
        assert!(message.contains("file too short"), "{message}");
    }
}
