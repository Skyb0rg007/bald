use anyhow::{Context, Result, ensure};
use bald_dynamic_library::library::DynamicLibrary;
use std::{
    ffi::{CStr, c_char, c_void},
    path::Path,
};

#[cfg(windows)]
struct SearchDirectory(*mut c_void);

#[cfg(windows)]
impl SearchDirectory {
    fn add(path: &Path) -> Result<Self> {
        use std::os::windows::ffi::OsStrExt;
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: the UTF-16 path is terminated and lives through this call.
        let cookie =
            unsafe { windows_sys::Win32::System::LibraryLoader::AddDllDirectory(name.as_ptr()) };
        ensure!(
            !cookie.is_null(),
            "cannot add DLL search directory {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
        Ok(Self(cookie))
    }
}

#[cfg(windows)]
impl Drop for SearchDirectory {
    fn drop(&mut self) {
        // SAFETY: this owns the cookie returned by AddDllDirectory.
        unsafe {
            windows_sys::Win32::System::LibraryLoader::RemoveDllDirectory(self.0);
        }
    }
}

fn symbol(library: &DynamicLibrary, name: &CStr) -> Result<*mut c_void> {
    // SAFETY: the C string is terminated and the library remains loaded.
    let address = unsafe { library.symbol(name.as_ptr()) };
    ensure!(
        !address.is_null(),
        "helper has no {}",
        name.to_string_lossy()
    );
    Ok(address)
}

pub fn check(path: &Path, expected: &str, _sdk_bin: &Path) -> Result<()> {
    #[cfg(windows)]
    let _search = SearchDirectory::add(_sdk_bin)?;
    let library = DynamicLibrary::open(path)?;
    // SAFETY: the helper's version entry point uses this exact ABI and returns
    // a static terminated string owned by the live library.
    let version: unsafe extern "C" fn() -> *const c_char =
        unsafe { std::mem::transmute(symbol(&library, c"bald_lto_version")?) };
    let actual = unsafe { version() };
    ensure!(!actual.is_null(), "helper returned a null LLVM version");
    let actual = unsafe { CStr::from_ptr(actual) }
        .to_str()
        .context("helper version is not UTF-8")?;
    ensure!(
        actual == expected,
        "LLVM helper version {actual} does not match SDK {expected}"
    );
    for name in [
        c"bald_lto_runtime_identity",
        c"bald_lto_run_configured",
        c"bald_lto_inputs_create",
        c"bald_lto_inputs_destroy",
        c"bald_lto_inputs_inspect",
        c"bald_lto_inputs_discard",
        c"bald_lto_skip_index",
        c"bald_wasm_metadata_producer",
        c"bald_wasm_runtime_libcalls",
        c"bald_wasm_bitcode_symbols",
    ] {
        symbol(&library, name)?;
    }
    let exported = symbol(&library, c"bald_llvm_lookup_intrinsic")?;
    // SAFETY: this exported data symbol contains LLVM's C function pointer.
    let address = unsafe { exported.cast::<*const c_void>().read() };
    ensure!(!address.is_null(), "missing LLVM intrinsic lookup address");
    let lookup: unsafe extern "C" fn(*const c_char, usize) -> u32 =
        unsafe { std::mem::transmute(address) };
    // SAFETY: LLVM's lookup function accepts a borrowed byte string and length.
    ensure!(
        unsafe { lookup(c"llvm.memcpy".as_ptr(), 11) } != 0,
        "LLVM intrinsic lookup rejected llvm.memcpy"
    );
    ensure!(
        unsafe { lookup(c"not.an.intrinsic".as_ptr(), 15) } == 0,
        "LLVM intrinsic lookup accepted an invalid name"
    );
    Ok(())
}

/// Verify that the installed C API and our helper use one LLVM runtime.
pub fn pair(helper: &Path, library: &Path) -> Result<()> {
    let lto = DynamicLibrary::open(library)?;
    let helper = DynamicLibrary::open(helper)?;
    type Identity = unsafe extern "C" fn() -> *const c_char;
    // SAFETY: both entry points return LLVM-owned static strings with this ABI.
    let lto_version: Identity = unsafe { std::mem::transmute(symbol(&lto, c"lto_get_version")?) };
    let helper_version: Identity =
        unsafe { std::mem::transmute(symbol(&helper, c"bald_lto_runtime_identity")?) };
    let identity = unsafe { lto_version() };
    ensure!(
        !identity.is_null() && identity == unsafe { helper_version() },
        "the helper and libLTO load different LLVM runtimes; use a shared SDK built as one runtime"
    );
    Ok(())
}
