//! The AArch64 code a re-placing patch writes of its own: stubs for calls
//! to imports, and branches to moved functions at their old addresses.

use bald_aarch64_encoding::{BTI_C, patch_adr};

/// A stub's size: a procedure linkage entry's.
pub const STUB_SIZE: u64 = 16;

fn words(instructions: &[u32]) -> Vec<u8> {
    instructions.iter().flat_map(|instruction| instruction.to_le_bytes()).collect()
}

/// A stub at `at` that jumps through the GOT slot at `slot`, as a procedure
/// linkage entry does: x16 holds the slot's address when the jump is taken,
/// which a slot the loader binds on the first call resolves by.
pub fn stub(at: u64, slot: u64) -> Result<Vec<u8>, String> {
    let pages = ((slot & !0xfff) as i64).wrapping_sub((at & !0xfff) as i64) >> 12;
    if slot & 7 != 0 || !(-(1 << 20)..(1 << 20)).contains(&pages) {
        return Err("a stub is out of range".into());
    }
    let low = (slot & 0xfff) as u32;
    Ok(words(&[
        // adrp x16, slot
        patch_adr(0x9000_0010, pages),
        // ldr x17, [x16, #:lo12:slot]
        0xf940_0211 | ((low >> 3) << 10),
        // add x16, x16, #:lo12:slot
        0x9100_0210 | (low << 10),
        // br x17
        0xd61f_0220,
    ]))
}

/// The size of the branch a moved function leaves at its old address; in
/// an image whose indirect branches need landing pads (`guarded`), behind a
/// `bti c`.
pub fn thunk_size(guarded: bool) -> u64 {
    if guarded { 8 } else { 4 }
}

/// The branch at `at` to a function's body at `to`.
pub fn thunk(guarded: bool, at: u64, to: u64) -> Result<Vec<u8>, String> {
    let from = at + thunk_size(guarded) - 4;
    let distance = (to as i64).wrapping_sub(from as i64);
    if distance & 3 != 0 || !(-(1 << 27)..(1 << 27)).contains(&distance) {
        return Err("a thunk is out of range".into());
    }
    let branch = 0x1400_0000 | ((distance >> 2) as u32 & 0x03ff_ffff);
    Ok(if guarded { words(&[BTI_C, branch]) } else { words(&[branch]) })
}

/// Fail where relocated code at `address` holds a sequence Cortex-A53
/// erratum 843419 affects: a link asked to fix those moves an instruction
/// out of line, and whether it was asked the image does not say.
pub fn check(bytes: &[u8], address: u64) -> Result<(), String> {
    let mut affected = false;
    bald_aarch64_errata::scan_843419(bytes, address, 0, bytes.len(), |_, _| affected = true);
    if affected {
        return Err("re-placed code holds a Cortex-A53 erratum 843419 sequence, which a full link fixes".into());
    }
    Ok(())
}
