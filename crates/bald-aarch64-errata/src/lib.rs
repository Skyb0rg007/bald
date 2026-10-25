//! Cortex-A53 erratum sequences and the stubs that break them.
//!
//! Both fixes move one instruction out of line: the instruction is replaced
//! by a `b` to an 8-byte stub holding the original instruction followed by a
//! `b` back to the next one. Erratum 843419 (an ADRP at page offset 0xff8 or
//! 0xffc followed by particular loads and stores) moves the final load or
//! store, as lld and GNU ld do; erratum 835769 (a 64-bit multiply-accumulate
//! straight after a memory operation) moves the multiply-accumulate, as GNU
//! ld does. Every moved instruction is a load/store with an unsigned
//! immediate or a multiply-accumulate: neither is PC-relative, and any
//! relocation on it is absolute, so the relocated word can be copied into
//! the stub as it stands.
#![no_std]
#![forbid(unsafe_code)]

use bald_aarch64_encoding::{adr_immediate, patch_adr, patch_field};
use bald_aarch64_errata_types::Patch;

/// Bytes of one stub: the moved instruction and the branch back.
pub const STUB_SIZE: u64 = 8;
/// Reach of the `b` in both directions.
pub const BRANCH_RANGE: i64 = 1 << 27;

/// `b` from `from` to `to`; callers check the range.
#[inline]
fn branch(from: u64, to: u64) -> u32 {
    patch_field(
        0x1400_0000,
        0,
        26,
        (to.wrapping_sub(from) as i64 >> 2) as u32,
    )
}

#[inline]
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// Rewrite relocated output: `site` and `stub` are the file offsets of
/// `patch.site` and `patch.stub`.
pub fn write(out: &mut [u8], site: usize, stub: usize, patch: Patch) {
    let moved = word(out, site);
    out[stub..stub + 4].copy_from_slice(&moved.to_le_bytes());
    let back = branch(patch.stub + 4, patch.site + 4);
    out[stub + 4..stub + 8].copy_from_slice(&back.to_le_bytes());
    let to_stub = branch(patch.site, patch.stub);
    out[site..site + 4].copy_from_slice(&to_stub.to_le_bytes());
}

/// GNU ld's ADR fix for erratum 843419: when the instruction at `site`
/// (file offset; `address` in memory) ends a sequence whose ADRP's page is
/// within an ADR's reach, the ADRP becomes that ADR — the same address in
/// the register, and no ADRP left to trip the erratum. Whether it did.
pub fn adr_fix(out: &mut [u8], site: usize, address: u64) -> bool {
    for back in [8, 12] {
        let (Some(at), Some(adrp_address)) =
            (site.checked_sub(back), address.checked_sub(back as u64))
        else {
            continue;
        };
        let adrp = word(out, at);
        if !matches!(adrp_address & 0xfff, 0xff8 | 0xffc)
            || !is_843419_sequence(adrp, word(out, at + 4), word(out, site))
        {
            continue;
        }
        let page = (adrp_address & !0xfff).wrapping_add((adr_immediate(adrp) << 12) as u64);
        let distance = page.wrapping_sub(adrp_address) as i64;
        if !(-(1 << 20)..1 << 20).contains(&distance) {
            return false;
        }
        let adr = patch_adr(0x1000_0000 | (adrp & 0x1f), distance);
        out[at..at + 4].copy_from_slice(&adr.to_le_bytes());
        return true;
    }
    false
}

/// `$x`/`$x.<n>` is `Some(true)`, `$d`/`$d.<n>` is `Some(false)`, and every
/// other name is `None`.
#[inline]
pub fn mapping_symbol(name: &[u8]) -> Option<bool> {
    match name {
        [b'$', kind @ (b'x' | b'd')] => Some(*kind == b'x'),
        [b'$', kind @ (b'x' | b'd'), b'.', ..] => Some(*kind == b'x'),
        _ => None,
    }
}

// The decoders below follow lld's AArch64ErrataFix.cpp, which follows the
// ARMv8-A load/store encoding tables; each is complete only as far as the
// erratum needs.

const fn is_adrp(insn: u32) -> bool {
    insn & 0x9f00_0000 == 0x9000_0000
}

const fn is_load_store_class(insn: u32) -> bool {
    insn & 0x0a00_0000 == 0x0800_0000
}

const fn is_st1_multiple_opcode(insn: u32) -> bool {
    matches!(insn & 0x0000_f000, 0x2000 | 0x6000 | 0x7000 | 0xa000)
}

const fn is_st1_multiple(insn: u32) -> bool {
    insn & 0xbfff_0000 == 0x0c00_0000 && is_st1_multiple_opcode(insn)
}

const fn is_st1_multiple_post(insn: u32) -> bool {
    insn & 0xbfe0_0000 == 0x0c80_0000 && is_st1_multiple_opcode(insn)
}

const fn is_st1_single_opcode(insn: u32) -> bool {
    matches!(insn & 0x0040_e000, 0x0000 | 0x4000 | 0x8000)
}

const fn is_st1_single(insn: u32) -> bool {
    insn & 0xbfff_0000 == 0x0d00_0000 && is_st1_single_opcode(insn)
}

const fn is_st1_single_post(insn: u32) -> bool {
    insn & 0xbfe0_0000 == 0x0d80_0000 && is_st1_single_opcode(insn)
}

const fn is_st1(insn: u32) -> bool {
    is_st1_multiple(insn)
        || is_st1_multiple_post(insn)
        || is_st1_single(insn)
        || is_st1_single_post(insn)
}

const fn is_load_store_exclusive(insn: u32) -> bool {
    insn & 0x3f00_0000 == 0x0800_0000
}

const fn is_load_exclusive(insn: u32) -> bool {
    insn & 0x3f40_0000 == 0x0840_0000
}

const fn is_load_literal(insn: u32) -> bool {
    insn & 0x3b00_0000 == 0x1800_0000
}

const fn is_stnp(insn: u32) -> bool {
    insn & 0x3bc0_0000 == 0x2800_0000
}

const fn is_stp_post(insn: u32) -> bool {
    insn & 0x3bc0_0000 == 0x2880_0000
}

const fn is_stp_offset(insn: u32) -> bool {
    insn & 0x3bc0_0000 == 0x2900_0000
}

const fn is_stp_pre(insn: u32) -> bool {
    insn & 0x3bc0_0000 == 0x2980_0000
}

const fn is_stp(insn: u32) -> bool {
    is_stp_post(insn) || is_stp_offset(insn) || is_stp_pre(insn)
}

const fn is_unscaled(insn: u32) -> bool {
    insn & 0x3b00_0c00 == 0x3800_0000
}

const fn is_immediate_post(insn: u32) -> bool {
    insn & 0x3b20_0c00 == 0x3800_0400
}

const fn is_unprivileged(insn: u32) -> bool {
    insn & 0x3b20_0c00 == 0x3800_0800
}

const fn is_immediate_pre(insn: u32) -> bool {
    insn & 0x3b20_0c00 == 0x3800_0c00
}

const fn is_register_offset(insn: u32) -> bool {
    insn & 0x3b20_0c00 == 0x3820_0800
}

/// Load/store register (unsigned immediate): the erratum's final access.
const fn is_unsigned_immediate(insn: u32) -> bool {
    insn & 0x3b00_0000 == 0x3900_0000
}

const fn rt(insn: u32) -> u32 {
    insn & 0x1f
}

const fn rn(insn: u32) -> u32 {
    (insn >> 5) & 0x1f
}

const fn is_branch(insn: u32) -> bool {
    insn & 0xfe00_0000 == 0xd600_0000
        || insn & 0xfe00_0000 == 0x5400_0000
        || insn & 0x7c00_0000 == 0x1400_0000
        || insn & 0x7c00_0000 == 0x3400_0000
}

const fn is_single_register(insn: u32) -> bool {
    is_unscaled(insn)
        || is_immediate_post(insn)
        || is_unprivileged(insn)
        || is_immediate_pre(insn)
        || is_register_offset(insn)
        || is_unsigned_immediate(insn)
}

/// ARMv8.0 loads outside the structure (SIMD) forms.
const fn is_v8_load(insn: u32) -> bool {
    if is_load_exclusive(insn) || is_load_literal(insn) {
        return true;
    }
    if !is_single_register(insn) {
        return false;
    }
    let (size, v, opc) = ((insn >> 30) & 3, (insn >> 26) & 1, (insn >> 22) & 3);
    // opc 0 stores; opc 2 is a store for (size 0, V 1) and a prefetch for
    // (size 3, V 0).
    opc != 0 && !(size == 0 && v == 1 && opc == 2) && !(size == 3 && v == 0 && opc == 2)
}

const fn has_writeback(insn: u32) -> bool {
    is_immediate_pre(insn)
        || is_immediate_post(insn)
        || is_stp_pre(insn)
        || is_stp_post(insn)
        || is_st1_single_post(insn)
        || is_st1_multiple_post(insn)
}

const fn writes_register(insn: u32, register: u32) -> bool {
    (is_v8_load(insn) && rt(insn) == register) || (has_writeback(insn) && rn(insn) == register)
}

/// ADRP to Rn; a load or store not writing Rn; a load/store (unsigned
/// immediate) based on Rn. The optional third instruction is checked by
/// the caller.
const fn is_843419_sequence(adrp: u32, second: u32, last: u32) -> bool {
    if !is_adrp(adrp) {
        return false;
    }
    let register = rt(adrp);
    is_load_store_class(second)
        && (is_load_store_exclusive(second)
            || is_load_literal(second)
            || is_single_register(second)
            || is_stp(second)
            || is_stnp(second)
            || is_st1(second))
        && !writes_register(second, register)
        && is_unsigned_immediate(last)
        && rn(last) == register
}

/// Visit (ADRP offset, offset of the instruction to move) for every erratum
/// 843419 sequence in the code range `start..end` of `bytes`, whose first
/// byte is at `address`. Only ADRPs at page offsets 0xff8 and 0xffc are
/// decoded, as in lld.
pub fn scan_843419(
    bytes: &[u8],
    address: u64,
    start: usize,
    end: usize,
    mut f: impl FnMut(usize, usize),
) {
    let end = end.min(bytes.len());
    let mut off = start;
    while off < end {
        let page_off = (address.wrapping_add(off as u64) & 0xfff) as usize;
        if page_off < 0xff8 {
            off += 0xff8 - page_off;
        }
        if off >= end || end - off < 12 {
            return;
        }
        let (first, second, third) = (word(bytes, off), word(bytes, off + 4), word(bytes, off + 8));
        if is_843419_sequence(first, second, third) {
            f(off, off + 8);
        } else if end - off >= 16
            && !is_branch(third)
            && is_843419_sequence(first, second, word(bytes, off + 12))
        {
            f(off, off + 12);
        }
        off += if (address.wrapping_add(off as u64) & 0xfff) == 0xff8 {
            4
        } else {
            0xffc
        };
    }
}

/// A 64-bit multiply-accumulate or -subtract: MADD, MSUB, SMADDL, SMSUBL,
/// UMADDL or UMSUBL, but not a MUL (Ra = XZR).
const fn is_multiply_accumulate(insn: u32) -> bool {
    insn & 0xff00_0000 == 0x9b00_0000
        && matches!((insn >> 21) & 7, 0 | 1 | 5)
        && (insn >> 10) & 0x1f != 0x1f
}

/// A memory operation's first and last transfer registers, whether it is a
/// pair and whether it loads, decoded as GNU ld's `aarch64_mem_op_p`.
fn memory_operation(insn: u32) -> Option<(u32, u32, bool, bool)> {
    let bit = |n: u32| (insn >> n) & 1;
    let rt = rt(insn);
    let rt2 = (insn >> 10) & 0x1f;
    if !is_load_store_class(insn) {
        return None;
    }
    if insn & 0x3f00_0000 == 0x0800_0000 {
        let pair = bit(21) == 1;
        return Some((rt, if pair { rt2 } else { rt }, pair, bit(22) == 1));
    }
    if matches!(
        insn & 0x3b80_0000,
        0x2800_0000 | 0x2880_0000 | 0x2900_0000 | 0x2980_0000
    ) {
        return Some((rt, rt2, true, bit(22) == 1));
    }
    if insn & 0x3b00_0000 == 0x1800_0000
        || matches!(
            insn & 0x3b20_0c00,
            0x3800_0000 | 0x3800_0400 | 0x3800_0800 | 0x3800_0c00 | 0x3820_0800
        )
        || insn & 0x3b00_0000 == 0x3900_0000
    {
        let opc_v = ((insn >> 22) & 3) | (bit(26) << 2);
        return Some((rt, rt, false, matches!(opc_v, 1 | 2 | 3 | 5 | 7)));
    }
    if insn & 0xbfbf_0000 == 0x0c00_0000 || insn & 0xbfa0_0000 == 0x0c80_0000 {
        let last = match (insn >> 12) & 0xf {
            0 | 2 => rt + 3,
            4 | 6 => rt + 2,
            7 => rt,
            8 | 10 => rt + 1,
            _ => return None,
        };
        return Some((rt, last, false, bit(22) == 1));
    }
    if insn & 0xbf9f_0000 == 0x0d00_0000 || insn & 0xbf80_0000 == 0x0d80_0000 {
        let r = bit(21);
        let last = match (insn >> 13) & 7 {
            0 | 2 | 4 | 6 => rt + r,
            _ => rt + if r == 0 { 2 } else { 3 },
        };
        return Some((rt, last, false, bit(22) == 1));
    }
    None
}

/// A memory operation followed by a multiply-accumulate it does not feed,
/// as GNU ld's `aarch64_erratum_sequence` decides.
fn is_835769_sequence(memory: u32, multiply: u32) -> bool {
    if !is_multiply_accumulate(multiply) {
        return false;
    }
    let Some((rt, rt2, pair, load)) = memory_operation(memory) else {
        return false;
    };
    // A SIMD memory operation is independent of the multiply by definition.
    if (memory >> 26) & 1 == 1 {
        return true;
    }
    let (rn, ra, rm) = (
        rn(multiply),
        (multiply >> 10) & 0x1f,
        (multiply >> 16) & 0x1f,
    );
    // A load the multiply reads (a true dependency) is safe.
    let feeds = |register: u32| register == rn || register == rm || register == ra;
    !(load && (feeds(rt) || (pair && feeds(rt2))))
}

/// Visit the offset of every multiply-accumulate to move for erratum 835769
/// in the code range `start..end` of `bytes`.
pub fn scan_835769(bytes: &[u8], start: usize, end: usize, mut f: impl FnMut(usize)) {
    let end = end.min(bytes.len());
    if end.saturating_sub(start) < 8 {
        return;
    }
    // Every code word is a candidate, but only a multiply-accumulate, whose
    // top (little-endian last) byte is 0x9b, can end a sequence: find those
    // bytes with memchr and decode just the few that end an instruction
    // word, rather than decoding each word of every code range.
    for at in memchr::memchr_iter(0x9b, &bytes[start + 7..end]) {
        let off = start + at;
        if at % 4 == 0 && is_835769_sequence(word(bytes, off), word(bytes, off + 4)) {
            f(off + 4);
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    // adrp x0, 0; ldr x1, [x1]; ldr x2, [x0]; nop.
    const ADRP_X0: u32 = 0x9000_0000;
    const LDR_X1_X1: u32 = 0xf940_0021;
    const LDR_X2_X0: u32 = 0xf940_0002;
    const NOP: u32 = 0xd503_201f;

    fn code(words: &[u32], at: usize) -> [u8; 0x2000] {
        let mut bytes = [0u8; 0x2000];
        for (i, word) in words.iter().enumerate() {
            bytes[at + i * 4..at + i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    fn found_843419(bytes: &[u8], address: u64) -> [Option<usize>; 2] {
        let mut found = [None; 2];
        let mut n = 0;
        scan_843419(bytes, address, 0, bytes.len(), |_, off| {
            found[n] = Some(off);
            n += 1;
        });
        found
    }

    #[test]
    fn detects_both_sequence_lengths_only_at_the_affected_page_offsets() {
        let three = code(&[ADRP_X0, LDR_X1_X1, LDR_X2_X0], 0xff8);
        assert_eq!(found_843419(&three, 0), [Some(0x1000), None]);
        let four = code(&[ADRP_X0, LDR_X1_X1, NOP, LDR_X2_X0], 0xffc);
        assert_eq!(found_843419(&four, 0), [Some(0x1008), None]);
        // The same bytes one word earlier in the page are not affected.
        assert_eq!(found_843419(&three, 0xffc), [None, None]);
        // A branch as the third instruction ends the sequence.
        let branch = code(&[ADRP_X0, LDR_X1_X1, 0x1400_0001, LDR_X2_X0], 0xff8);
        assert_eq!(found_843419(&branch, 0), [None, None]);
        // The second instruction may not write the ADRP's register.
        let clobber = code(&[ADRP_X0, 0xf940_0020, LDR_X2_X0], 0xff8);
        assert_eq!(found_843419(&clobber, 0), [None, None]);
        // A code section ending one to three bytes into a fourth word.
        let ragged = code(&[ADRP_X0, LDR_X1_X1, NOP], 0xff8);
        for len in 0x1005..0x1008 {
            assert_eq!(found_843419(&ragged[..len], 0), [None, None]);
        }
    }

    #[test]
    fn detects_multiply_accumulate_after_memory_operation() {
        // ldr x1, [x2]; madd x3, x4, x5, x6.
        let madd = 0x9b05_1883;
        assert!(is_835769_sequence(0xf940_0041, madd));
        // mul x3, x4, x5 is madd with xzr and not affected.
        assert!(!is_835769_sequence(0xf940_0041, 0x9b05_7c83));
        // A load feeding the multiply is a true dependency.
        assert!(!is_835769_sequence(0xf940_0044, madd));
        // A store never is, and a SIMD load always is affected.
        assert!(is_835769_sequence(0xf900_0044, madd));
        assert!(is_835769_sequence(0xfd40_0044, madd));
        // A 32-bit madd is not affected.
        assert!(!is_835769_sequence(0xf940_0041, 0x1b05_1883));
    }

    #[test]
    fn prefiltered_scan_matches_decoding_every_word() {
        // Memory operations, multiply-accumulates and 0x9b bytes in every
        // position, scanned from each alignment and to ragged ends.
        let pool = [
            0xf940_0041,
            0xf900_0044,
            0xfd40_0044,
            0x9b05_1883,
            0x9b05_7c83,
            0x1b05_1883,
            0x9b9b_9b9b,
            NOP,
        ];
        let mut state = 0x2545_f491_u32;
        let bytes: Vec<u8> = (0..4096)
            .flat_map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                pool[state as usize % pool.len()].to_le_bytes()
            })
            .collect();
        for (start, end) in [(0, bytes.len()), (1, 1003), (6, 4095), (8, 12), (40, 47)] {
            let mut expected = Vec::new();
            let mut off = start;
            while off + 8 <= end {
                if is_835769_sequence(word(&bytes, off), word(&bytes, off + 4)) {
                    expected.push(off + 4);
                }
                off += 4;
            }
            let mut found = Vec::new();
            scan_835769(&bytes, start, end, |at| found.push(at));
            assert_eq!(found, expected, "{start}..{end}");
        }
    }

    #[test]
    fn stub_moves_the_instruction_and_branches_both_ways() {
        let mut out = [0u8; 32];
        out[4..8].copy_from_slice(&LDR_X2_X0.to_le_bytes());
        write(
            &mut out,
            4,
            16,
            Patch {
                site: 0x1004,
                stub: 0x1010,
                adr: false,
                kind: bald_aarch64_errata_types::PatchKind::Moved,
                section: u32::MAX,
            },
        );
        assert_eq!(word(&out, 4), 0x1400_0003);
        assert_eq!(word(&out, 16), LDR_X2_X0);
        assert_eq!(word(&out, 20), 0x17ff_fffd);
        assert_eq!(mapping_symbol(b"$x.12"), Some(true));
        assert_eq!(mapping_symbol(b"$d"), Some(false));
        assert_eq!(mapping_symbol(b"$xy"), None);
    }
}
