//! The RISC-V code a re-placing patch writes of its own: stubs for calls
//! to imports, and jumps to moved functions at their old addresses.

use bald_riscv_encoding::{patch_hi20, patch_lo12_i, set_jal};

/// A stub's size: a procedure linkage entry's.
pub const STUB_SIZE: u64 = 16;

/// The size of the jump a moved function leaves at its old address.
pub const THUNK_SIZE: u64 = 8;

fn words(instructions: &[u32]) -> Vec<u8> {
    instructions.iter().flat_map(|instruction| instruction.to_le_bytes()).collect()
}

/// The distance from `at` to `to`, if an `auipc` pair spans it.
fn distance(at: u64, to: u64) -> Option<i64> {
    let distance = (to as i64).wrapping_sub(at as i64);
    i32::try_from(distance.checked_add(0x800)?).ok().map(|_| distance)
}

/// A stub at `at` that jumps through the GOT slot at `slot`, as a procedure
/// linkage entry does. The slot must be one the loader fills before the
/// program runs: one bound on its first call is resolved by its own
/// entry's place in the procedure linkage table, which a stub is not in.
pub fn stub(at: u64, slot: u64) -> Result<Vec<u8>, String> {
    let distance = distance(at, slot).ok_or("a stub is out of range")?;
    Ok(words(&[
        // auipc t3, %pcrel_hi(slot)
        patch_hi20(0x0000_0e17, distance),
        // ld t3, %pcrel_lo(slot)(t3)
        patch_lo12_i(0x000e_3e03, distance),
        // jalr t1, t3
        0x000e_0367,
        // nop
        0x0000_0013,
    ]))
}

/// The jump at `at` to a function's body at `to`: a `jal` where it
/// reaches, which changes no register. Farther, the jump goes through
/// `t3`, as a procedure linkage entry does: a temporary that nothing but a
/// caller compiled with the function may expect it to leave alone, and
/// such a caller is bound to the body itself.
pub fn thunk(at: u64, to: u64) -> Result<Vec<u8>, String> {
    let distance = distance(at, to).filter(|distance| distance & 1 == 0).ok_or("a thunk is out of range")?;
    if (-(1 << 20)..(1 << 20)).contains(&distance) {
        // jal zero, body; then what never runs
        return Ok(words(&[set_jal(0x0000_006f, distance), 0]));
    }
    Ok(words(&[
        // auipc t3, %pcrel_hi(body)
        patch_hi20(0x0000_0e17, distance),
        // jalr zero, %pcrel_lo(body)(t3)
        patch_lo12_i(0x000e_0067, distance),
    ]))
}

/// The GOT slot the procedure linkage entry `entry` at `at` jumps through,
/// if it is one as a link writes them.
pub fn entry_slot(entry: &[u8; 16], at: u64) -> Option<u64> {
    let word = |i: usize| u32::from_le_bytes([entry[i], entry[i + 1], entry[i + 2], entry[i + 3]]);
    if word(0) & 0xfff != 0xe17 || word(4) & 0x000f_ffff != 0x000e_3e03 || word(8) != 0x000e_0367 {
        return None;
    }
    let high = i64::from((word(0) & 0xffff_f000) as i32);
    let low = i64::from(word(4) as i32 >> 20);
    Some(at.wrapping_add(high.wrapping_add(low) as u64))
}
