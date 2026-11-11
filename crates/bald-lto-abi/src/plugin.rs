//! GNU plugin-api.h records shared with the synchronous linker host.
use std::ffi::{c_char, c_int, c_void};
#[repr(C)]
pub struct LdPluginInputFile {
    pub name: *const c_char,
    pub fd: c_int,
    pub offset: i64,
    pub filesize: i64,
    pub handle: *mut c_void,
}

#[repr(C)]
pub struct LdPluginSymbol {
    pub name: *mut c_char,
    pub version: *mut c_char,
    // Little-endian layout of the old `int def` field.
    pub def: u8,
    pub symbol_type: u8,
    pub section_kind: u8,
    pub unused: u8,
    pub visibility: c_int,
    pub size: u64,
    pub comdat_key: *mut c_char,
    pub resolution: c_int,
}

#[repr(C)]
pub struct LdPluginTv {
    pub tag: c_int,
    // The union is pointer-sized; c_int values live in the low bytes.
    pub value: usize,
}

pub type ClaimFileHook = unsafe extern "C" fn(*const LdPluginInputFile, *mut c_int) -> c_int;
pub type ClaimFileHookV2 = unsafe extern "C" fn(*const LdPluginInputFile, *mut c_int, c_int) -> c_int;

/// Invoke the newest registered claim hook with GNU's actual-use indication.
///
/// # Safety
/// The hooks and both ABI pointers must remain valid for the synchronous call.
pub unsafe fn invoke_claim(
    legacy: ClaimFileHook,
    v2: Option<ClaimFileHookV2>,
    file: *const LdPluginInputFile,
    claimed: *mut c_int,
    known_used: bool,
) -> c_int {
    // SAFETY: the caller supplies the registered hooks and valid ABI records.
    unsafe { v2.map_or_else(|| legacy(file, claimed), |hook| hook(file, claimed, c_int::from(known_used))) }
}

pub fn ldpv_to_stv(visibility: c_int) -> u8 {
    match visibility {
        1 => 3, // LDPV_PROTECTED -> STV_PROTECTED
        2 => 1, // LDPV_INTERNAL  -> STV_INTERNAL
        3 => 2, // LDPV_HIDDEN    -> STV_HIDDEN
        _ => 0, // LDPV_DEFAULT   -> STV_DEFAULT
    }
}
