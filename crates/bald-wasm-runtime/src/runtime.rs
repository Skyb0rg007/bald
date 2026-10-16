//! Startup for shared static memory. Ordinary data is initialized once across
//! instances; TLS templates remain available for runtime-allocated thread areas.
use bald_wasm_binary::binary::{sint, uint};

#[derive(Clone)]
pub struct Segment {
    pub index: Option<u32>,
    pub address: u64,
    pub size: u32,
    pub tls: bool,
}

pub struct Tls<'a> {
    pub base: u64,
    pub size: u64,
    pub global: u32,
    /// With cooperative threading, `__wasm_set_tls_base`, which sets the
    /// TLS base instead of `global`.
    pub set: Option<u32>,
    pub got: &'a [(u32, u64)],
    pub stores: &'a [(u64, crate::shared::Address)],
}
impl Tls<'_> {
    fn update_got(&self, body: &mut Vec<u8>, memory64: bool) {
        for &(global, offset) in self.got {
            body.push(0x23);
            uint(body, self.global);
            ptr(body, offset, memory64);
            body.push(if memory64 { 0x7c } else { 0x6a });
            body.push(0x24);
            uint(body, global);
        }
    }
}

fn i32(out: &mut Vec<u8>, value: u32) {
    out.push(0x41);
    sint(out, value as i32);
}
fn ptr(out: &mut Vec<u8>, value: u64, memory64: bool) {
    if memory64 {
        out.push(0x42);
        bald_binary_write::write_sleb128(out, value as i64);
    } else {
        i32(out, value.try_into().expect("checked wasm32 address"));
    }
}
/// Push `offset`, relative to the `memory_base` global when there is one.
fn address(out: &mut Vec<u8>, memory_base: Option<u32>, offset: u64, memory64: bool) {
    if let Some(base) = memory_base {
        out.push(0x23);
        uint(out, base);
    }
    ptr(out, offset, memory64);
    if memory_base.is_some() {
        out.push(if memory64 { 0x7c } else { 0x6a });
    }
}
fn atomic(out: &mut Vec<u8>, opcode: u8) {
    out.extend([0xfe, opcode, 2, 0]); // natural alignment, no offset
}
fn copy(out: &mut Vec<u8>, index: u32, size: u32) {
    i32(out, 0);
    i32(out, size);
    out.extend([0xfc, 8]); // memory.init
    uint(out, index);
    out.push(0);
}

pub fn init_memory(
    segments: &[Segment],
    flag: u64,
    tls: &Tls<'_>,
    memory64: bool,
    memory_base: Option<u32>,
) -> Vec<u8> {
    let address = |body: &mut Vec<u8>, offset| address(body, memory_base, offset, memory64);
    let mut body = vec![0]; // no locals
    // Match the structured atomic-once form recognized by Emscripten's passive
    // segment metadata reader. States are 0 (unclaimed), 1 (busy), 2 (complete).
    body.extend([0x02, 0x40, 0x02, 0x40, 0x02, 0x40]); // done, wait, initialize
    address(&mut body, flag);
    i32(&mut body, 0);
    i32(&mut body, 1);
    atomic(&mut body, 0x48); // i32.atomic.rmw.cmpxchg
    body.extend([0x0e, 2, 0, 1, 2, 0x0b]); // dispatch old state; close initialize
    for segment in segments {
        address(&mut body, segment.address);
        if let Some(index) = segment.index {
            copy(&mut body, index, segment.size);
        } else {
            i32(&mut body, 0);
            ptr(&mut body, segment.size.into(), memory64);
            body.extend([0xfc, 11, 0]);
        }
    }
    if segments.iter().any(|s| s.tls) {
        address(&mut body, tls.base);
        body.push(0x24);
        uint(&mut body, tls.global);
        tls.update_got(&mut body, memory64);
    }
    address(&mut body, flag);
    i32(&mut body, 2);
    atomic(&mut body, 0x17); // i32.atomic.store publishes initialized bytes
    address(&mut body, flag);
    i32(&mut body, u32::MAX);
    atomic(&mut body, 0); // memory.atomic.notify all waiters
    body.extend([0x1a, 0x0c, 1, 0x0b]); // drop notify count, skip wait; close wait
    address(&mut body, flag);
    i32(&mut body, 1);
    body.extend([0x42, 0x7f]); // i64.const -1: infinite timeout
    atomic(&mut body, 1); // wait, or return immediately if already complete
    body.extend([0x1a, 0x0b]); // drop status; close done
    for segment in segments {
        if !segment.tls
            && let Some(index) = segment.index
        {
            body.extend([0xfc, 9]); // data.drop is per instance
            uint(&mut body, index);
        }
    }
    body.push(0x0b);
    body
}

/// A start function calling each of `functions` in turn.
pub fn start(functions: &[u32]) -> Vec<u8> {
    let mut body = vec![0];
    for &function in functions {
        body.push(0x10);
        uint(&mut body, function);
    }
    body.push(0x0b);
    body
}

pub fn init_tls(segments: &[Segment], tls: &Tls<'_>, memory64: bool) -> Vec<u8> {
    let mut body = vec![0];
    if tls.size != 0 {
        body.extend([0x20, 0]); // save the allocation address as the TLS base
        if let Some(set) = tls.set {
            body.push(0x10);
            uint(&mut body, set);
        } else {
            body.push(0x24);
            uint(&mut body, tls.global);
        }
        if tls.set.is_none() {
            tls.update_got(&mut body, memory64);
        }
        // Clear alignment gaps and anything left out of the template,
        // including reused allocations, unless one segment covers the block.
        let mut templates = segments.iter().filter(|s| s.tls);
        let covered = matches!(
            (templates.next(), templates.next()),
            (Some(s), None) if s.index.is_some() && s.address == tls.base && u64::from(s.size) == tls.size
        );
        if !covered {
            body.extend([0x20, 0]);
            i32(&mut body, 0);
            ptr(&mut body, tls.size, memory64);
            body.extend([0xfc, 11, 0]); // memory.fill
        }
        for segment in segments.iter().filter(|s| s.tls) {
            let Some(index) = segment.index else { continue };
            body.extend([0x20, 0]);
            // Cooperative threading copies the first template as wasm-ld
            // does, to the TLS base itself.
            if tls.set.is_none() || segment.address != tls.base {
                ptr(&mut body, segment.address - tls.base, memory64);
                body.push(if memory64 { 0x7c } else { 0x6a });
            }
            copy(&mut body, index, segment.size);
        }
    }
    if tls.set.is_some() {
        cooperative_fixups(&mut body, tls, 0, memory64);
    } else {
        crate::shared::emit_stores(&mut body, tls.stores, Some(tls.global), memory64);
    }
    body.push(0x0b);
    body
}

/// With cooperative threading, a thread's TLS GOT entries and the pointers
/// its block holds are relative to the block address in `local`: there is
/// no TLS base global to read.
fn cooperative_fixups(body: &mut Vec<u8>, tls: &Tls<'_>, local: u32, memory64: bool) {
    let add = if memory64 { 0x7c } else { 0x6a };
    for &(global, offset) in tls.got {
        body.push(0x20);
        uint(body, local);
        ptr(body, offset, memory64);
        body.extend([add, 0x24]);
        uint(body, global);
    }
    for (offset, value) in tls.stores {
        body.push(0x20);
        uint(body, local);
        ptr(body, *offset, memory64);
        body.push(add);
        value.emit(body, memory64);
        body.push(if memory64 { 0x37 } else { 0x36 }); // pointer store
        uint(body, if memory64 { 3 } else { 2 });
        uint(body, 0);
    }
}

/// With cooperative threading, the start function copies the main thread's
/// TLS block from its passive template, as each later thread's
/// `__wasm_init_tls` does, and clears imported memory's BSS. Other data
/// stays active.
pub fn init_memory_cooperative(
    segments: &[Segment],
    tls: &Tls<'_>,
    clear_bss: bool,
    memory64: bool,
    memory_base: Option<u32>,
) -> Vec<u8> {
    let add = if memory64 { 0x7c } else { 0x6a };
    // As in wasm-ld: the address, then the module's base.
    let address = |body: &mut Vec<u8>, offset| {
        ptr(body, offset, memory64);
        if let Some(base) = memory_base {
            body.push(0x23);
            uint(body, base);
            body.push(add);
        }
    };
    // PIC output keeps the TLS block's address in a local, and also sets
    // __init_tls_base from it.
    let pic_tls = memory_base.is_some() && segments.iter().any(|s| s.tls && s.index.is_some());
    let mut body = if pic_tls {
        vec![1, 1, if memory64 { 0x7e } else { 0x7f }]
    } else {
        vec![0]
    };
    for segment in segments {
        match segment.index {
            Some(index) if segment.tls => {
                address(&mut body, segment.address);
                let set = tls.set.expect("cooperative TLS base setter");
                if segment.address == tls.base {
                    if pic_tls {
                        body.extend([0x22, 0, 0x20, 0, 0x24]);
                        uint(&mut body, tls.global);
                    } else {
                        address(&mut body, segment.address);
                    }
                    body.push(0x10);
                    uint(&mut body, set);
                    if pic_tls {
                        body.extend([0x20, 0]);
                    }
                }
                copy(&mut body, index, segment.size);
                if pic_tls && segment.address == tls.base {
                    cooperative_fixups(&mut body, tls, 0, memory64);
                }
            }
            None if clear_bss && !segment.tls => {
                address(&mut body, segment.address);
                i32(&mut body, 0);
                ptr(&mut body, segment.size.into(), memory64);
                body.extend([0xfc, 11, 0]);
            }
            _ => {}
        }
    }
    body.push(0x0b);
    body
}

/// Imported, unshared memory may already contain data. Clear only omitted BSS
/// ranges on every instantiation, after the engine applies active segments.
pub fn init_bss(segments: &[Segment], memory64: bool, memory_base: Option<u32>) -> Vec<u8> {
    let mut body = vec![0];
    for segment in segments.iter().filter(|s| s.index.is_none()) {
        address(&mut body, memory_base, segment.address, memory64);
        i32(&mut body, 0);
        ptr(&mut body, segment.size.into(), memory64);
        body.extend([0xfc, 11, 0]);
    }
    body.push(0x0b);
    body
}
