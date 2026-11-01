//! Reload plugins with process-resident globals into a fresh image.
use anyhow::{Context, Result};
use std::ffi::CStr;

pub fn resident_copy(path: &str, name: &CStr) -> Result<Option<tempfile::NamedTempFile>> {
    // LLVMgold can carry DF_1_NODELETE. Its option pointers and claimed modules
    // survive dlclose, so another onload must not reuse that plugin instance.
    // Its already-loaded dependencies remain available to the fresh image.
    // SAFETY: name is terminated; NOLOAD only acquires an existing image.
    let resident = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
    if resident.is_null() {
        return Ok(None);
    }
    // SAFETY: balance the reference acquired above without unloading its owner.
    unsafe { libc::dlclose(resident) };
    let copy = tempfile::Builder::new()
        .prefix("bald-lto-plugin-")
        .tempfile()
        .context("cannot create fresh LTO plugin image")?;
    std::fs::copy(path, copy.path()).context("cannot copy resident LTO plugin")?;
    Ok(Some(copy))
}
