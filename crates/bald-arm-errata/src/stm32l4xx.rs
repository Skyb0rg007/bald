//! The STM32L4xx erratum 6.3.6.2: a Thumb-2 LDM or VLDM loading more than
//! eight words may go wrong. Each such load (every one under `all`) moves to
//! a veneer that splits it into loads of at most eight words. `big` code
//! is BE32, as in `bald_arm_a8`, and veneers are written little-endian.

use bald_arm_a8::{Branch, encode, halfword, put, thumb32};

/// Bytes of the largest veneer: GNU ld's VLDM veneer (an LDM's takes 16).
pub const VENEER_SIZE: u64 = 24;

fn is_ldmia(insn: u32) -> bool {
    insn & 0xffd0_2000 == 0xe890_0000
}

fn is_ldmdb(insn: u32) -> bool {
    insn & 0xffd0_2000 == 0xe910_0000
}

/// The P:U:W bits with D masked out: 4 IA, 5 IA!, 9 DB!.
fn vldm_mode(insn: u32) -> u32 {
    ((insn << 7) >> 28) & 0xd
}

fn is_vldm(insn: u32) -> bool {
    matches!(insn & 0xfe10_0f00, 0xec10_0b00 | 0xec10_0a00) && matches!(vldm_mode(insn), 4 | 5 | 9)
}

/// Whether `insn` gets a veneer: a load of more than eight words, or under
/// `all` any LDM or VLDM.
fn needs_veneer(insn: u32, all: bool) -> bool {
    let words = if is_ldmia(insn) || is_ldmdb(insn) {
        (insn & 0xffff).count_ones()
    } else if is_vldm(insn) {
        insn & 0xff
    } else {
        return false;
    };
    all || words > 8
}

/// Call `f` with each offset in the Thumb code `bytes[start..end]` whose
/// load needs a veneer. `Err` is the offset of one inside an IT block but
/// not last in it, which no branch can replace.
pub fn scan(
    bytes: &[u8],
    (start, end): (usize, usize),
    all: bool,
    big: bool,
    mut f: impl FnMut(usize),
) -> Result<(), usize> {
    let end = end.min(bytes.len());
    let halfword = |at: usize| halfword(bytes, at, big);
    let (mut i, mut in_it) = (start, 0u32);
    while i + 2 <= end {
        let first = halfword(i);
        let wide = first & 0xe000 == 0xe000 && first & 0x1800 != 0;
        let not_last = if in_it != 0 {
            in_it -= 1;
            in_it != 0
        } else {
            false
        };
        if wide {
            if i + 4 > end {
                break;
            }
            let insn = first << 16 | halfword(i + 2);
            if needs_veneer(insn, all) {
                if not_last {
                    return Err(i);
                }
                f(i);
            }
        } else if first & 0xff00 == 0xbf00 && first & 0xf != 0 {
            in_it = 4 - (first & 0xf).trailing_zeros();
        }
        i += if wide { 4 } else { 2 };
    }
    Ok(())
}

/// A veneer being written: Thumb instructions in GNU ld's order.
struct Veneer<'a> {
    out: &'a mut [u8],
    at: usize,
    address: u64,
}

impl Veneer<'_> {
    fn wide(&mut self, insn: u32) {
        self.narrow(insn >> 16);
        self.narrow(insn & 0xffff);
    }

    fn narrow(&mut self, insn: u32) {
        self.out[self.at..self.at + 2].copy_from_slice(&(insn as u16).to_le_bytes());
        self.at += 2;
        self.address += 2;
    }

    /// `b.w target`; `false` out of range.
    fn branch(&mut self, target: u64) -> bool {
        match encode(Branch::B, self.address, target) {
            Some((first, second)) => {
                self.narrow(first.into());
                self.narrow(second.into());
                true
            }
            None => false,
        }
    }
}

fn ldm(base: u32, wback: bool, list: u32, db: bool) -> u32 {
    (if db { 0xe910_0000 } else { 0xe890_0000 })
        | u32::from(wback) << 21
        | base << 16
        | (list & 0xffff)
}

fn mov(rd: u32, rm: u32) -> u32 {
    0x4600 | (rd & 7) | ((rd & 8) >> 3) << 7 | rm << 3
}

/// `sub.w rd, rn, #value`, encoded as GNU ld encodes it.
fn sub(rd: u32, rn: u32, value: u32) -> u32 {
    0xf1a0_0000
        | rd << 8
        | rn << 16
        | ((value & 0x800) >> 11) << 26
        | ((value & 0x700) >> 8) << 12
        | (value & 0xff)
}

fn vldm(base: u32, double: bool, db: bool, words: u32, first: u32) -> u32 {
    let opcode = match (double, db) {
        (true, false) => 0xecb0_0b00,
        (false, false) => 0xecb0_0a00,
        (true, true) => 0xed30_0b00,
        (false, true) => 0xed30_0a00,
    };
    opcode | base << 16 | (words & 0xff) | ((first >> 1) & 0xf) << 12 | (first & 1) << 22
}

/// The lowest register of `list` other than `rn`, sp, lr and pc.
fn spare(list: u32, rn: u32) -> u32 {
    (list & 0x1fff & !(1 << rn)).trailing_zeros()
}

/// The instructions replacing `insn` (from `site_address`), or `None` for a
/// load GNU ld rejects.
fn split(v: &mut Veneer<'_>, insn: u32, back: u64) -> Option<bool> {
    let rn = (insn >> 16) & 0xf;
    let wback = insn & 0x20_0000 != 0;
    if is_vldm(insn) {
        let words = insn & 0xff;
        if words <= 8 {
            v.wide(insn);
            return Some(v.branch(back));
        }
        let double = insn & 0xfe10_0f00 == 0xec10_0b00;
        let mode = vldm_mode(insn);
        let first = ((insn >> 12) & 0xf) << 1 | (insn >> 22) & 1;
        let chunks = words.div_ceil(8);
        let count = |chunk: u32| {
            if chunk + 1 < chunks {
                8
            } else {
                words - chunk * 8
            }
        };
        // Decrement-before loads the highest registers first, from the
        // highest addresses down. (GNU ld loads the lowest ones first there,
        // which puts each chunk's registers at the wrong addresses.)
        let db = mode == 9;
        for k in 0..chunks {
            let chunk = if db { chunks - 1 - k } else { k };
            v.wide(vldm(rn, double, db, count(chunk), first + chunk * 8));
        }
        if mode == 4 {
            v.wide(sub(rn, rn, 4 * words));
        }
        return Some(v.branch(back));
    }
    let all = insn & 0xffff;
    let restore_pc = all & 1 << 15 != 0;
    let restore_rn = all & 1 << rn != 0;
    let db = is_ldmdb(insn);
    if all.count_ones() <= 8 {
        v.wide(insn);
        return Some(if db || !restore_pc {
            v.branch(back)
        } else {
            true
        });
    }
    if all & 1 << 13 != 0 || all & 0xc000 == 0xc000 || (wback && restore_rn) {
        return None;
    }
    let (low, high) = (all & 0x7f, all & 0xdf80);
    let branch_back = |v: &mut Veneer<'_>| if restore_pc { true } else { v.branch(back) };
    if !db {
        if wback {
            v.wide(ldm(rn, true, low, false));
            v.wide(ldm(rn, true, high, false));
        } else {
            let mut ri = rn;
            if high & 1 << rn == 0 {
                ri = spare(high, rn);
                v.narrow(mov(ri, rn));
            }
            v.wide(ldm(ri, true, low, false));
            v.wide(ldm(ri, false, high, false));
        }
        return Some(branch_back(v));
    }
    let size = 4 * all.count_ones();
    match (wback, restore_pc, restore_rn) {
        (false, false, false) => {
            let ri = spare(low, rn);
            v.narrow(mov(ri, rn));
            v.wide(ldm(ri, true, high, true));
            v.wide(ldm(ri, false, low, true));
        }
        (true, false, false) => {
            v.wide(ldm(rn, true, high, true));
            v.wide(ldm(rn, true, low, true));
        }
        (false, true, false) => {
            let ri = spare(high, rn);
            v.wide(sub(ri, rn, size));
            v.wide(ldm(ri, true, low, false));
            v.wide(ldm(ri, false, high, false));
        }
        (true, true, false) => {
            let ri = spare(high, rn);
            v.wide(sub(rn, rn, size));
            v.narrow(mov(ri, rn));
            v.wide(ldm(ri, true, low, false));
            v.wide(ldm(ri, false, high, false));
        }
        (false, false, true) => {
            let mut ri = rn;
            if low & 1 << rn == 0 {
                ri = spare(low, rn);
                v.narrow(mov(ri, rn));
            }
            v.wide(ldm(ri, true, high, true));
            v.wide(ldm(ri, false, low, true));
        }
        (false, true, true) => {
            let ri = if high & 1 << rn == 0 {
                spare(high, rn)
            } else {
                rn
            };
            v.wide(sub(ri, rn, size));
            v.wide(ldm(ri, true, low, false));
            v.wide(ldm(ri, false, high, false));
            return Some(true);
        }
        (true, _, true) => return None,
    }
    Some(branch_back(v))
}

/// Move the load at `site` (file offset; `site_address` in memory) to the
/// veneer at `stub`: the site becomes `b.w stub`, and the veneer loads in
/// pieces and comes back, the rest of it filled with UDF as GNU ld fills
/// it. Whether it could.
pub fn write(
    out: &mut [u8],
    (site, site_address): (usize, u64),
    (stub, stub_address): (usize, u64),
    big: bool,
) -> bool {
    let insn = thumb32(out, site, big);
    let Some(branch) = encode(Branch::B, site_address, stub_address) else {
        return false;
    };
    // An LDM's veneer takes 16 bytes, but every slot is the VLDM's size;
    // UDF fills the whole slot, so no byte of it keeps an earlier output's.
    let size = VENEER_SIZE as usize;
    let mut veneer = Veneer {
        out: &mut *out,
        at: stub,
        address: stub_address,
    };
    if split(&mut veneer, insn, site_address + 4) != Some(true) {
        out[stub..stub + size].fill(0);
        return false;
    }
    if veneer.at - stub < size && (veneer.at - stub) % 4 == 2 {
        veneer.narrow(0xde00);
    }
    while veneer.at - stub < size {
        veneer.wide(0xf7f0_a000);
    }
    put(out, site, branch, big);
    true
}

#[cfg(test)]
mod tests {
    use super::{scan, write};

    fn thumb(out: &mut [u8], at: usize, insn: u32) {
        out[at..at + 2].copy_from_slice(&((insn >> 16) as u16).to_le_bytes());
        out[at + 2..at + 4].copy_from_slice(&(insn as u16).to_le_bytes());
    }

    fn read(out: &[u8], at: usize) -> u32 {
        u32::from(u16::from_le_bytes([out[at], out[at + 1]])) << 16
            | u32::from(u16::from_le_bytes([out[at + 2], out[at + 3]]))
    }

    #[test]
    fn only_long_loads_need_veneers_and_it_blocks_must_end_with_them() {
        let mut code = [0u8; 12];
        thumb(&mut code, 0, 0xe8b0_1fff); // ldmia r0!, {r0-r12}: 13 words
        thumb(&mut code, 4, 0xe890_000f); // ldmia r0, {r0-r3}
        let mut found = [0usize; 2];
        let mut n = 0;
        let mut f = |at| {
            found[n] = at;
            n += 1;
        };
        assert_eq!(scan(&code, (0, 8), false, false, &mut f), Ok(()));
        assert_eq!(&found[..n], &[0]);
        n = 0;
        assert_eq!(scan(&code, (0, 8), true, false, |_| n += 1), Ok(()));
        assert_eq!(n, 2);
        // itt eq; ldmeq (long); ...: the load is not last in the block.
        code[..2].copy_from_slice(&0xbf04u16.to_le_bytes());
        thumb(&mut code, 2, 0xe890_1ffe);
        assert_eq!(scan(&code, (0, 6), false, false, |_| ()), Err(2));
    }

    #[test]
    fn a_long_ldm_splits_in_two() {
        let mut out = [0u8; 64];
        thumb(&mut out, 0, 0xe890_5ffe); // ldmia r0, {r1-r12, lr}
        assert!(write(&mut out, (0, 0x8000), (32, 0x8020), false));
        assert_eq!(read(&out, 0), 0xf000_b80e); // b.w 0x8020
        assert_eq!(u16::from_le_bytes([out[32], out[33]]), 0x4607); // mov r7, r0
        assert_eq!(read(&out, 34), 0xe8b7_007e); // ldmia r7!, {r1-r6}
        assert_eq!(read(&out, 38), 0xe897_5f80); // ldmia r7, {r7-r12, lr}
        assert_eq!(u16::from_le_bytes([out[46], out[47]]), 0xde00); // udf, after b.w back
    }

    #[test]
    fn a_long_vldmdb_loads_its_highest_registers_first() {
        let mut out = [0u8; 64];
        thumb(&mut out, 0, 0xed30_0a10); // vldmdb r0!, {s0-s15}
        assert!(write(&mut out, (0, 0x8000), (32, 0x8020), false));
        assert_eq!(read(&out, 32), 0xed30_4a08); // vldmdb r0!, {s8-s15}
        assert_eq!(read(&out, 36), 0xed30_0a08); // vldmdb r0!, {s0-s7}
    }

    #[test]
    fn a_big_endian_site_stays_big_endian_and_its_veneer_little() {
        let mut out = [0u8; 64];
        out[..4].copy_from_slice(&[0xe8, 0x90, 0x5f, 0xfe]); // BE32 ldmia r0, {r1-r12, lr}
        assert!(write(&mut out, (0, 0x8000), (32, 0x8020), true));
        assert_eq!(out[..4], [0xf0, 0x00, 0xb8, 0x0e]); // b.w 0x8020
        assert_eq!(read(&out, 34), 0xe8b7_007e); // ldmia r7!, {r1-r6}
    }
}
