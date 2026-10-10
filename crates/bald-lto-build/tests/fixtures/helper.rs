//! A Rust shared library exposing the helper's verification surface.

use std::ffi::c_char;

#[unsafe(no_mangle)]
pub extern "C" fn bald_lto_version() -> *const c_char {
    if cfg!(wrong_version) {
        c"0.0.0".as_ptr()
    } else {
        c"23.1.0".as_ptr()
    }
}

macro_rules! exports {
    ($($name:ident),*) => {
        $(#[unsafe(no_mangle)] pub extern "C" fn $name() {})*
    };
}

exports!(
    bald_lto_runtime_identity,
    bald_lto_run_configured,
    bald_lto_inputs_create,
    bald_lto_inputs_destroy,
    bald_lto_inputs_inspect,
    bald_lto_inputs_discard,
    bald_lto_skip_index,
    bald_wasm_metadata_producer,
    bald_wasm_bitcode_symbols
);

#[cfg(not(missing_symbol))]
exports!(bald_wasm_runtime_libcalls);

unsafe extern "C" fn lookup(name: *const c_char, size: usize) -> u32 {
    // SAFETY: the verifier passes a live byte string with this length.
    let name = unsafe { std::slice::from_raw_parts(name.cast::<u8>(), size) };
    u32::from(cfg!(bad_lookup) || name == b"llvm.memcpy")
}

#[unsafe(no_mangle)]
pub static mut bald_llvm_lookup_intrinsic: Option<
    unsafe extern "C" fn(*const c_char, usize) -> u32,
> = if cfg!(null_lookup) {
    None
} else {
    Some(lookup)
};
