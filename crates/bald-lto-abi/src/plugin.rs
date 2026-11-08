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
