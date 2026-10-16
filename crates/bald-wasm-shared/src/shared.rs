//! Loader-time address fixups for position-independent libraries and executables.
use bald_wasm_binary::binary::{pointer, uint};

pub struct Address {
    pub global: Option<u32>,
    pub offset: u64,
    /// `global` is a GOT entry, which needs no added 0 (as in wasm-ld).
    pub got: bool,
}
impl Address {
    pub fn emit(&self, body: &mut Vec<u8>, memory64: bool) {
        if let Some(global) = self.global {
            body.push(0x23); // global.get
            uint(body, global);
            if self.got && self.offset == 0 {
                return;
            }
        }
        pointer(body, self.offset, memory64);
        body.pop(); // expression continues after the constant
        if self.global.is_some() {
            body.push(if memory64 { 0x7c } else { 0x6a }); // pointer add
        }
    }
}

/// Recompute from symbols and addends, so repeated application is idempotent.
/// Store addresses are relative to global `base` (`__memory_base`), or
/// absolute without one.
pub fn apply_relocations(
    globals: &[(u32, Address)],
    stores: &[(u64, Address)],
    base: Option<u32>,
    memory64: bool,
) -> Vec<u8> {
    let mut body = vec![0]; // no locals
    for (index, value) in globals {
        value.emit(&mut body, memory64);
        body.push(0x24); // global.set
        uint(&mut body, *index);
    }
    emit_stores(&mut body, stores, base, memory64);
    body.push(0x0b);
    body
}

pub fn emit_stores(
    body: &mut Vec<u8>,
    stores: &[(u64, Address)],
    base: Option<u32>,
    memory64: bool,
) {
    for (offset, value) in stores {
        // As in wasm-ld, the store's address is its offset, then the base.
        pointer(body, *offset, memory64);
        body.pop(); // expression continues after the constant
        if let Some(base) = base {
            body.push(0x23); // global.get
            uint(body, base);
            body.push(if memory64 { 0x7c } else { 0x6a }); // pointer add
        }
        value.emit(body, memory64);
        body.push(if memory64 { 0x37 } else { 0x36 }); // pointer store
        uint(body, if memory64 { 3 } else { 2 });
        uint(body, 0);
    }
}
