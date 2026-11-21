//! Instruction and data fields in an ABI's byte order.

use crate::Abi;

// Fields in the ABI's byte order. A 16-bit field's relocation names the
// halfword itself — the instruction's first in little-endian, its second in
// big-endian — so a rewrite of the whole instruction starts at `insn(off)`.
#[inline(always)]
pub(crate) fn read16<A: Abi>(b: &[u8], o: usize) -> u16 {
    A::get16(&b[o..o + 2])
}
#[inline(always)]
pub fn write16<A: Abi>(b: &mut [u8], o: usize, v: u16) {
    A::put16(&mut b[o..o + 2], v);
}
#[inline(always)]
pub fn read32<A: Abi>(b: &[u8], o: usize) -> u32 {
    A::get32(&b[o..o + 4])
}
#[inline(always)]
pub fn write32<A: Abi>(b: &mut [u8], o: usize, v: u32) {
    A::put32(&mut b[o..o + 4], v);
}
#[inline(always)]
pub fn write64<A: Abi>(b: &mut [u8], o: usize, v: i64) {
    A::put64(&mut b[o..o + 8], v as u64);
}
/// Write a prefixed instruction's two words, prefix first.
pub fn write_prefixed<A: Abi>(b: &mut [u8], o: usize, (prefix, suffix): (u32, u32)) {
    write32::<A>(b, o, prefix);
    write32::<A>(b, o + 4, suffix);
}
/// Replace the bits of the instruction at `o` that `mask` selects.
pub fn patch<A: Abi>(b: &mut [u8], o: usize, mask: u32, v: u32) {
    write32::<A>(b, o, (read32::<A>(b, o) & !mask) | (v & mask));
}
/// Conditional branch displacement and an optional ISA v2 prediction hint.
pub fn branch14<A: Abi>(b: &mut [u8], o: usize, v: i64, hint: Option<bool>) {
    let mut insn = (read32::<A>(b, o) & !0xfffc) | (v as u32 & 0xfffc);
    // CR and CTR branches encode the explicit-prediction bit differently;
    // GNU ld leaves any other BO (branch always) as assembled.
    let at = match insn & (0x14 << 21) {
        x if x == 0x04 << 21 => 0x02 << 21,
        x if x == 0x10 << 21 => 0x08 << 21,
        _ => 0,
    };
    if let Some(taken) = hint
        && at != 0
    {
        insn = (insn & !(1 << 21)) | (u32::from(taken) << 21) | at;
    }
    write32::<A>(b, o, insn);
}
/// The instruction a 16-bit field at `off` belongs to.
#[inline(always)]
pub const fn insn(off: usize) -> usize {
    off & !3
}
/// Required displacement alignment, preserving the DS or DQ opcode bits.
#[inline(always)]
pub fn ds_alignment<A: Abi>(b: &[u8], o: usize) -> u64 {
    let Some(bytes) = b.get(insn(o)..insn(o) + 4) else {
        return 4;
    };
    let word = A::get32(bytes);
    if word >> 26 == 56 || (word >> 26 == 61 && matches!(word & 7, 1 | 5)) { 16 } else { 4 }
}
/// Store a DS/DQ displacement, preserving instruction and register bits.
#[inline(always)]
pub fn write_ds<A: Abi>(b: &mut [u8], o: usize, v: u64) {
    put_ds::<A>(b, o, v, ds_alignment::<A>(b, o));
}
/// Store after the caller has already classified and checked the instruction.
#[inline(always)]
pub fn put_ds<A: Abi>(b: &mut [u8], o: usize, v: u64, alignment: u64) {
    let mask = alignment as u16 - 1;
    write16::<A>(b, o, (read16::<A>(b, o) & mask) | (v as u16 & !mask));
}
