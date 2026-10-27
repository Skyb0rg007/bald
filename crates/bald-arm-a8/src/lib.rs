//! The Cortex-A8 Thumb-2 branch erratum (GNU ld's `--fix-cortex-a8`, its
//! default for ARMv7-A): a 32-bit branch whose first halfword ends a 4 KiB
//! page, after a 32-bit instruction that is no branch, may go wrong when its
//! target lies in that same page. The scan finds such branches as GNU ld's
//! `cortex_a8_erratum_scan` does; each is sent to a stub elsewhere that
//! makes the branch, and the stub branches back where needed.
//!
//! A stub is written from the relocated branch, whatever routing (a
//! range-extension thunk, a BL turned BLX) the relocation chose, so the
//! fix composes with the rest of the link.
//!
//! A big-endian object's code is BE32, big-endian like its data, until the
//! BE8 image's code is turned little-endian after these edits: `big` reads
//! and writes a site in that order. Stubs, outside every input section, are
//! written little-endian, as the linker writes all its own code.
#![no_std]
#![forbid(unsafe_code)]

/// Bytes of one stub: at most three Thumb branches, word-aligned.
pub const STUB_SIZE: u64 = 12;
/// Reach of a Thumb-2 `b.w` in both directions.
pub const BRANCH_RANGE: i64 = 1 << 24;
/// Reach of an ARM `b` in both directions.
pub const ARM_BRANCH_RANGE: i64 = 1 << 25;

/// The 32-bit Thumb-2 branches the erratum concerns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Branch {
    /// B.W (T4).
    B,
    /// BL (T1).
    Bl,
    /// BLX (T2), to ARM code.
    Blx,
    /// B<cond>.W (T3), with its condition.
    Bcc(u32),
}

/// The Thumb halfword at `at`, big-endian under `big`.
pub fn halfword(bytes: &[u8], at: usize, big: bool) -> u32 {
    let pair = [bytes[at], bytes[at + 1]];
    u32::from(if big {
        u16::from_be_bytes(pair)
    } else {
        u16::from_le_bytes(pair)
    })
}

/// The 32-bit Thumb instruction at `at`, first halfword high.
pub fn thumb32(bytes: &[u8], at: usize, big: bool) -> u32 {
    halfword(bytes, at, big) << 16 | halfword(bytes, at + 2, big)
}

/// The ARM instruction at `at`, big-endian under `big`.
pub fn word(bytes: &[u8], at: usize, big: bool) -> u32 {
    let word = bytes[at..at + 4].try_into().unwrap();
    if big {
        u32::from_be_bytes(word)
    } else {
        u32::from_le_bytes(word)
    }
}

/// Store the ARM instruction `insn` at `at`, big-endian under `big`.
pub fn put_word(out: &mut [u8], at: usize, insn: u32, big: bool) {
    out[at..at + 4].copy_from_slice(&if big {
        insn.to_be_bytes()
    } else {
        insn.to_le_bytes()
    });
}

fn is_32bit(first: u32) -> bool {
    first & 0xe000 == 0xe000 && first & 0x1800 != 0
}

/// The branch a 32-bit instruction (first halfword high) is, if any.
pub fn branch(insn: u32) -> Option<Branch> {
    match insn & 0xf800_d000 {
        0xf000_9000 => Some(Branch::B),
        0xf000_d000 => Some(Branch::Bl),
        0xf000_c000 => Some(Branch::Blx),
        // T3 with cond<3:1> == 0b111 is no branch but the miscellaneous
        // control space (hints, barriers, MRS/MSR, ERET), whatever bits
        // 21:20 hold.
        0xf000_8000 if insn & 0x0380_0000 != 0x0380_0000 => Some(Branch::Bcc((insn >> 22) & 0xf)),
        _ => None,
    }
}

/// Visit the offset of every branch in the Thumb code `start..end` of
/// `bytes` (first byte at `address`; big-endian under `big`) that meets the
/// erratum's conditions but the target's.
pub fn scan(
    bytes: &[u8],
    address: u64,
    (start, end): (usize, usize),
    big: bool,
    mut f: impl FnMut(usize),
) {
    let end = end.min(bytes.len());
    if (address + start as u64) & !0xfff == (address + end as u64) & !0xfff {
        return;
    }
    let (mut last_32bit, mut last_branch) = (false, false);
    let mut at = start;
    while at + 2 <= end {
        let first = halfword(bytes, at, big);
        let wide = is_32bit(first) && at + 4 <= end;
        let kind = wide
            .then(|| branch(first << 16 | halfword(bytes, at + 2, big)))
            .flatten();
        if (address + at as u64) & 0xfff == 0xffe && kind.is_some() && last_32bit && !last_branch {
            f(at);
        }
        last_32bit = wide;
        last_branch = kind.is_some();
        at += if wide { 4 } else { 2 };
    }
}

/// The branch at `at` (an address) and where it goes.
pub fn decode(insn: u32, at: u64) -> Option<(Branch, u64)> {
    let kind = branch(insn)?;
    let s = (insn >> 26) & 1;
    let (j1, j2) = ((insn >> 13) & 1, (insn >> 11) & 1);
    let imm11 = insn & 0x7ff;
    let offset = match kind {
        Branch::Bcc(_) => {
            let raw = s << 20 | j2 << 19 | j1 << 18 | ((insn >> 16) & 0x3f) << 12 | imm11 << 1;
            ((raw << 11) as i32 >> 11) as i64
        }
        Branch::B | Branch::Bl | Branch::Blx => {
            let (i1, i2) = (!(j1 ^ s) & 1, !(j2 ^ s) & 1);
            let raw = s << 24 | i1 << 23 | i2 << 22 | ((insn >> 16) & 0x3ff) << 12 | imm11 << 1;
            ((raw << 7) as i32 >> 7) as i64
        }
    };
    let pc = if kind == Branch::Blx {
        (at + 4) & !3
    } else {
        at + 4
    };
    Some((kind, pc.wrapping_add_signed(offset)))
}

/// `kind` at `at` to `target`, as (first, second) halfwords; `None` out of
/// range.
pub fn encode(kind: Branch, at: u64, target: u64) -> Option<(u16, u16)> {
    let pc = if kind == Branch::Blx {
        (at + 4) & !3
    } else {
        at + 4
    };
    let offset = target.wrapping_sub(pc) as i64;
    if let Branch::Bcc(cond) = kind {
        if !(-(1 << 20)..1 << 20).contains(&offset) {
            return None;
        }
        let v = offset as u32;
        let first = 0xf000 | ((v >> 20) & 1) << 10 | cond << 6 | ((v >> 12) & 0x3f);
        let second = 0x8000 | ((v >> 18) & 1) << 13 | ((v >> 19) & 1) << 11 | ((v >> 1) & 0x7ff);
        return Some((first as u16, second as u16));
    }
    if !(-BRANCH_RANGE..BRANCH_RANGE).contains(&offset) {
        return None;
    }
    let v = offset as u32;
    let s = (v >> 24) & 1;
    let (i1, i2) = ((v >> 23) & 1, (v >> 22) & 1);
    let (j1, j2) = (!i1 & 1 ^ s, !i2 & 1 ^ s);
    let base = match kind {
        Branch::B => 0x9000,
        Branch::Bl => 0xd000,
        Branch::Blx | Branch::Bcc(_) => 0xc000,
    };
    let first = 0xf000 | s << 10 | ((v >> 12) & 0x3ff);
    let second = base | j1 << 13 | j2 << 11 | ((v >> 1) & 0x7ff);
    Some((first as u16, second as u16))
}

/// Store a 32-bit Thumb instruction, big-endian under `big`.
pub fn put(out: &mut [u8], at: usize, (first, second): (u16, u16), big: bool) {
    let order = |half: u16| {
        if big {
            half.to_be_bytes()
        } else {
            half.to_le_bytes()
        }
    };
    out[at..at + 2].copy_from_slice(&order(first));
    out[at + 2..at + 4].copy_from_slice(&order(second));
}

/// Whether an ARM `b` at `from` reaches `to`.
pub fn arm_reaches(from: u64, to: u64) -> bool {
    (-ARM_BRANCH_RANGE..ARM_BRANCH_RANGE).contains(&(to.wrapping_sub(from + 8) as i64))
}

/// Send the relocated branch at `site` (file offset; `site_address` in
/// memory) through the stub at `stub`. A `b.w` or `b<cond>.w` site becomes
/// `b.w stub`, and the stub makes the branch and, if it was not taken, comes
/// back. A call stays a call, `bl stub`, as GNU ld keeps it, so the return
/// address stays in the caller; the stub only goes on: `b.w target`, or for
/// a BLX to ARM code `movw/movt ip; add ip, pc; bx ip`. Whether it fit.
pub fn write(
    out: &mut [u8],
    (site, site_address): (usize, u64),
    (stub, stub_address): (usize, u64),
    big: bool,
) -> bool {
    let insn = thumb32(out, site, big);
    let Some((kind, target)) = decode(insn, site_address) else {
        return false;
    };
    let back = site_address + 4;
    let mut code = [0u8; STUB_SIZE as usize];
    let fits = match kind {
        // b<cond>.n taken; b.w back; taken: b.w target; nop — GNU ld's form,
        // whose unconditional branch reaches as far as the original.
        Branch::Bcc(cond) => {
            code[..2].copy_from_slice(&((0xd001 | cond << 8) as u16).to_le_bytes());
            let back = encode(Branch::B, stub_address + 2, back);
            let taken = encode(Branch::B, stub_address + 6, target);
            if let (Some(back), Some(taken)) = (back, taken) {
                put(&mut code, 2, back, false);
                put(&mut code, 6, taken, false);
                code[10..12].copy_from_slice(&0xbf00u16.to_le_bytes());
                true
            } else {
                false
            }
        }
        Branch::B => match (
            encode(Branch::B, stub_address, target),
            encode(Branch::B, stub_address + 4, back),
        ) {
            (Some(branch), Some(back)) => {
                put(&mut code, 0, branch, false);
                put(&mut code, 4, back, false);
                code[8..12].copy_from_slice(&[0x00, 0xbf, 0x00, 0xbf]);
                true
            }
            _ => false,
        },
        Branch::Bl => match encode(Branch::B, stub_address, target) {
            Some(branch) => {
                put(&mut code, 0, branch, false);
                code[4..12].copy_from_slice(&[0x00, 0xbf, 0x00, 0xbf, 0x00, 0xbf, 0x00, 0xbf]);
                true
            }
            None => false,
        },
        // lld's position-independent Thumb thunk: `add ip, pc` reads the
        // stub's address plus 12, and `bx ip` enters ARM state.
        Branch::Blx => {
            let offset = target.wrapping_sub(stub_address + 12) as u32;
            put(&mut code, 0, mov16(0xf240, offset & 0xffff), false);
            put(&mut code, 4, mov16(0xf2c0, offset >> 16), false);
            code[8..12].copy_from_slice(&[0xfc, 0x44, 0x60, 0x47]);
            true
        }
    };
    let site_kind = match kind {
        Branch::Bl | Branch::Blx => Branch::Bl,
        Branch::B | Branch::Bcc(_) => Branch::B,
    };
    let Some(to_stub) = encode(site_kind, site_address, stub_address).filter(|_| fits) else {
        return false;
    };
    out[stub..stub + STUB_SIZE as usize].copy_from_slice(&code);
    put(out, site, to_stub, big);
    true
}

/// The Thumb-2 `movw ip, #imm` (`first` 0xf240) or `movt ip, #imm` (0xf2c0).
fn mov16(first: u32, imm: u32) -> (u16, u16) {
    let first = first | ((imm >> 11) & 1) << 10 | (imm >> 12) & 0xf;
    let second = ((imm >> 8) & 7) << 12 | 12 << 8 | imm & 0xff;
    (first as u16, second as u16)
}

/// `--fix-v4bx-interworking`: the ARM `bx rN` at `site` (an R_ARM_V4BX)
/// becomes `b<cond> stub`, and the stub, GNU ld's BX glue, returns in the
/// target's state on a core without BX's interworking: `tst rN, #1;
/// moveq pc, rN; bx rN`. Whether it was such a `bx` and the stub reaches.
pub fn write_v4bx(
    out: &mut [u8],
    (site, site_address): (usize, u64),
    (stub, stub_address): (usize, u64),
    big: bool,
) -> bool {
    let insn = word(out, site, big);
    if !is_v4bx_site(insn) || !arm_reaches(site_address, stub_address) {
        return false;
    }
    let register = insn & 0xf;
    let glue = [
        0xe310_0001 | register << 16,
        0x01a0_f000 | register,
        0xe12f_ff10 | register,
    ];
    for (i, &word) in glue.iter().enumerate() {
        put_word(out, stub + i * 4, word, false);
    }
    let offset = stub_address.wrapping_sub(site_address + 8) as i64 >> 2;
    let branch = (insn & 0xf000_0000) | 0x0a00_0000 | (offset as u32 & 0x00ff_ffff);
    put_word(out, site, branch, big);
    true
}

/// A `bx rN` (any condition, N not `pc`), as R_ARM_V4BX marks.
pub fn is_v4bx_site(insn: u32) -> bool {
    insn & 0x0fff_fff0 == 0x012f_ff10 && insn & 0xf != 0xf
}

#[cfg(test)]
mod tests {
    use super::{Branch, decode, encode, put, thumb32, write, write_v4bx};

    #[test]
    fn a_call_stays_a_call_to_its_stub() {
        // bl 0x1800 at 0x1ffe, stub at 0x3000: the site calls the stub,
        // which goes on to the target, so LR stays in the caller.
        let mut out = [0u8; 0x1010];
        put(
            &mut out,
            0xffe,
            encode(Branch::Bl, 0x1ffe, 0x1800).unwrap(),
            false,
        );
        assert!(write(&mut out, (0xffe, 0x1ffe), (0x1004, 0x3000), false));
        let site = thumb32(&out, 0xffe, false);
        assert_eq!(decode(site, 0x1ffe), Some((Branch::Bl, 0x3000)));
        let stub = thumb32(&out, 0x1004, false);
        assert_eq!(decode(stub, 0x3000), Some((Branch::B, 0x1800)));
        // A BLX to ARM code at 0x1800: the stub interworks by `bx ip`.
        put(
            &mut out,
            0xffe,
            encode(Branch::Blx, 0x1ffe, 0x1800).unwrap(),
            false,
        );
        assert!(write(&mut out, (0xffe, 0x1ffe), (0x1004, 0x3000), false));
        let site = thumb32(&out, 0xffe, false);
        assert_eq!(decode(site, 0x1ffe), Some((Branch::Bl, 0x3000)));
        // movw ip, #0xe7f4; movt ip, #0xffff; add ip, pc; bx ip
        assert_eq!(
            out[0x1004..0x1010],
            [
                0x4e, 0xf2, 0xf4, 0x7c, 0xcf, 0xf6, 0xff, 0x7c, 0xfc, 0x44, 0x60, 0x47
            ]
        );
    }

    #[test]
    fn branches_round_trip() {
        for kind in [Branch::B, Branch::Bl, Branch::Bcc(1)] {
            for target in [0x1_0000u64, 0x8ffe, 0x2_0004] {
                let (first, second) = encode(kind, 0x8ffe, target).unwrap();
                let insn = u32::from(first) << 16 | u32::from(second);
                assert_eq!(
                    decode(insn, 0x8ffe),
                    Some((kind, target)),
                    "{kind:?} {target:#x}"
                );
            }
        }
        let (first, second) = encode(Branch::Blx, 0x8ffe, 0x2_0000).unwrap();
        let insn = u32::from(first) << 16 | u32::from(second);
        assert_eq!(decode(insn, 0x8ffe), Some((Branch::Blx, 0x2_0000)));
    }

    #[test]
    fn miscellaneous_control_is_no_branch() {
        // nop.w, dmb ish, mrs r0, apsr, eret, msr apsr_nzcvq, r0.
        for insn in [
            0xf3af_8000,
            0xf3bf_8f5b,
            0xf3ef_8000,
            0xf3de_8f00,
            0xf380_8800,
        ] {
            assert_eq!(super::branch(insn), None, "{insn:#x}");
        }
        assert_eq!(super::branch(0xf040_8000), Some(Branch::Bcc(1)));
    }

    #[test]
    fn a_big_endian_bx_branches_to_little_endian_glue_in_reach() {
        let mut out = [0u8; 32];
        out[..4].copy_from_slice(&0xe12f_ff10u32.to_be_bytes()); // bx r0
        assert!(write_v4bx(&mut out, (0, 0x1000), (16, 0x1010), true));
        assert_eq!(out[..4], 0xea00_0002u32.to_be_bytes());
        assert_eq!(out[16..20], 0xe310_0001u32.to_le_bytes()); // tst r0, #1
        out[..4].copy_from_slice(&0xe12f_ff10u32.to_le_bytes());
        assert!(!write_v4bx(&mut out, (0, 0x1000), (16, 0x300_1000), false));
    }
}
