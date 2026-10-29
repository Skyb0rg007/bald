//! aarch64 relocation application (static subset).
//!
//! Each relocation patches either raw data (ABS/PREL) or an instruction's
//! immediate field. The instruction encodings follow the AArch64 ELF ABI:
//! ADRP/ADR split their 21-bit immediate across `immlo` (bits 30:29) and
//! `immhi` (bits 23:5); ADD/LDST carry a 12-bit immediate at bits 21:10;
//! B/BL a 26-bit word offset at bits 25:0.
//!
//! Instructions are little-endian in aarch64_be too; only the data
//! relocations' fields follow the target's byte order (`BE`).

use anyhow::{Error, Result};
use bald_aarch64_encoding::{patch_adr, patch_field as patch};
use bald_binary_write::write_u32_le as write32;
use bald_elf_byteorder::{put16, put32, put64};
use bald_elf_types::{
    R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_ADD_ABS_LO12_NC,
    R_AARCH64_ADR_GOT_PAGE, R_AARCH64_ADR_PREL_LO21, R_AARCH64_ADR_PREL_PG_HI21,
    R_AARCH64_ADR_PREL_PG_HI21_NC, R_AARCH64_CALL26, R_AARCH64_CONDBR19, R_AARCH64_GOT_LD_PREL19,
    R_AARCH64_GOTPCREL32, R_AARCH64_JUMP26, R_AARCH64_LD_PREL_LO19, R_AARCH64_LD64_GOT_LO12_NC,
    R_AARCH64_LD64_GOTPAGE_LO15, R_AARCH64_LDST8_ABS_LO12_NC, R_AARCH64_LDST16_ABS_LO12_NC,
    R_AARCH64_LDST32_ABS_LO12_NC, R_AARCH64_LDST64_ABS_LO12_NC, R_AARCH64_LDST128_ABS_LO12_NC,
    R_AARCH64_MOVW_PREL_G0, R_AARCH64_MOVW_PREL_G0_NC, R_AARCH64_MOVW_PREL_G1,
    R_AARCH64_MOVW_PREL_G1_NC, R_AARCH64_MOVW_PREL_G2, R_AARCH64_MOVW_PREL_G2_NC,
    R_AARCH64_MOVW_PREL_G3, R_AARCH64_MOVW_SABS_G0, R_AARCH64_MOVW_SABS_G1, R_AARCH64_MOVW_SABS_G2,
    R_AARCH64_MOVW_UABS_G0, R_AARCH64_MOVW_UABS_G0_NC, R_AARCH64_MOVW_UABS_G1,
    R_AARCH64_MOVW_UABS_G1_NC, R_AARCH64_MOVW_UABS_G2, R_AARCH64_MOVW_UABS_G2_NC,
    R_AARCH64_MOVW_UABS_G3, R_AARCH64_NONE, R_AARCH64_PLT32, R_AARCH64_PREL16, R_AARCH64_PREL32,
    R_AARCH64_PREL64, R_AARCH64_TLSDESC_ADD_LO12, R_AARCH64_TLSDESC_ADR_PAGE21,
    R_AARCH64_TLSDESC_CALL, R_AARCH64_TLSDESC_LD64_LO12, R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21,
    R_AARCH64_TLSIE_LD_GOTTPREL_PREL19, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC,
    R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC, R_AARCH64_TLSIE_MOVW_GOTTPREL_G1,
    R_AARCH64_TLSLE_ADD_TPREL_HI12, R_AARCH64_TLSLE_ADD_TPREL_LO12,
    R_AARCH64_TLSLE_ADD_TPREL_LO12_NC, R_AARCH64_TLSLE_LDST8_TPREL_LO12,
    R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC, R_AARCH64_TLSLE_LDST128_TPREL_LO12,
    R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC, R_AARCH64_TLSLE_MOVW_TPREL_G0,
    R_AARCH64_TLSLE_MOVW_TPREL_G0_NC, R_AARCH64_TLSLE_MOVW_TPREL_G1,
    R_AARCH64_TLSLE_MOVW_TPREL_G1_NC, R_AARCH64_TLSLE_MOVW_TPREL_G2, R_AARCH64_TSTBR14,
};
use bald_output_apply_util::read32;

pub mod tlsgd;
pub mod tlsld;

#[cfg(test)]
mod tests;

/// Set bits `lsb..lsb + width` of the instruction at `off` to `value`.
#[inline(always)]
pub(crate) fn patch_at(dst: &mut [u8], off: usize, lsb: u32, width: u32, value: u32) {
    write32(dst, off, patch(read32(dst, off), lsb, width, value));
}

/// Encode a CONDBR19 or TSTBR14 displacement, preserving opcode bits.
#[inline(always)]
pub fn short_branch(
    dst: &mut [u8],
    off: usize,
    displacement: i64,
    conditional: bool,
    lld: bool,
    err: &(impl Fn(&str) -> anyhow::Error + ?Sized),
) -> Result<()> {
    if off.checked_add(4).is_none_or(|end| end > dst.len()) {
        return Err(err("has out-of-bounds offset"));
    }
    let limit = if conditional { 1 << 20 } else { 1 << 15 };
    if (lld && conditional && displacement & 3 != 0) || !(-limit..limit).contains(&displacement) {
        return Err(err(if conditional {
            "conditional branch out of ±1MB range"
        } else {
            "test-branch out of ±32KB range"
        }));
    }
    let mask = if conditional {
        0x00ff_ffe0
    } else {
        0x0007_ffe0
    };
    let instruction = read32(dst, off);
    write32(
        dst,
        off,
        (instruction & !mask) | ((displacement as u32) << 3 & mask),
    );
    Ok(())
}

/// A checked signed MOVW field: a MOVZ (or MOVN) is made MOVZ for a
/// non-negative value and MOVN of its complement for a negative one. A MOVK
/// keeps its opcode and takes the bits as they are.
fn signed_movw(insn: u32, v: i64, shift: u32) -> u32 {
    if insn & (3 << 29) == 3 << 29 {
        patch(insn, 5, 16, (v >> shift) as u32)
    } else if v < 0 {
        patch(insn & !(1 << 30), 5, 16, (!v >> shift) as u32)
    } else {
        patch(insn | (1 << 30), 5, 16, (v >> shift) as u32)
    }
}

/// Write bits `shift..shift + 16` of `v` into the MOVZ, MOVN or MOVK at
/// `off`. A checked form (`bits`) refuses a value outside ±2^`bits` and is
/// signed (`signed_movw`; 64 checks nothing); an unchecked one takes the
/// bits as they are.
fn movw(dst: &mut [u8], off: usize, v: i64, shift: u32, bits: Option<u32>) -> Option<()> {
    let insn = read32(dst, off);
    let insn = match bits {
        Some(bits) if bits < 64 && !(-(1i64 << bits)..(1i64 << bits)).contains(&v) => return None,
        Some(_) => signed_movw(insn, v, shift),
        None => patch(insn, 5, 16, (v >> shift) as u32),
    };
    write32(dst, off, insn);
    Some(())
}

/// A literal `ldr` of the GOT slot at `slot`: its 19-bit word offset.
fn load_literal(dst: &mut [u8], off: usize, v: i64, err: &dyn Fn(&str) -> Error) -> Result<()> {
    if v & 3 != 0 || !(-(1 << 20)..(1 << 20)).contains(&v) {
        return Err(err("GOT slot out of a literal load's ±1MB range"));
    }
    patch_at(dst, off, 5, 19, (v >> 2) as u32);
    Ok(())
}

/// A GOT load's low twelve address bits, scaled by its eight-byte access.
fn load_slot(dst: &mut [u8], off: usize, slot: u64, err: &dyn Fn(&str) -> Error) -> Result<()> {
    if slot & 7 != 0 {
        return Err(err("GOT load address is not 8-byte aligned"));
    }
    patch_at(dst, off, 10, 12, ((slot & 0xfff) >> 3) as u32);
    Ok(())
}

/// A B/BL to an undefined weak symbol that no PLT entry stands in for
/// becomes a NOP, as in GNU ld (AAELF64 lets the linker treat it as one, or
/// as a branch to the next instruction, which is what lld writes).
pub fn unresolved_weak_branch(
    dst: &mut [u8],
    off: usize,
    err: &dyn Fn(&str) -> Error,
) -> Result<()> {
    if off.checked_add(4).is_none_or(|end| end > dst.len()) {
        return Err(err("has out-of-bounds offset"));
    }
    write32(dst, off, 0xd503_201f); // nop
    Ok(())
}

/// Values used to apply one AArch64 relocation.
///
/// The arithmetic fields follow the ELF ABI notation: `symbol` is S,
/// `addend` is A, `place` is P, and `thread_pointer` is TP.
#[derive(Clone, Copy)]
pub struct ApplyInput {
    pub offset: usize,
    pub rtype: u32,
    pub symbol: i64,
    pub addend: i64,
    pub place: i64,
    pub thread_pointer: i64,
    pub shared: bool,
    pub got_slot: Option<u64>,
    pub got_addr: u64,
}

/// Apply GNU's signed PREL range policy for callers without a driver mode.
#[inline(always)]
pub fn apply<const BE: bool>(
    dst: &mut [u8],
    input: ApplyInput,
    err: &dyn Fn(&str) -> Error,
) -> Result<()> {
    apply_with_mode::<BE>(dst, input, false, err)
}

// Keep per-site argument setup and field checks fused into the writing loop.
#[inline(always)]
pub fn apply_with_mode<const BE: bool>(
    dst: &mut [u8],
    input: ApplyInput,
    lld: bool,
    err: &dyn Fn(&str) -> Error,
) -> Result<()> {
    let ApplyInput {
        offset: off,
        rtype,
        symbol: s,
        addend: a,
        place: p,
        thread_pointer: tp,
        shared,
        got_slot,
        got_addr,
    } = input;
    let width = match rtype {
        R_AARCH64_NONE => return Ok(()),
        R_AARCH64_ABS64 => 8,
        R_AARCH64_ABS16 | R_AARCH64_PREL16 => 2,
        _ => 4,
    };
    if off + width > dst.len() {
        return Err(err("has out-of-bounds offset"));
    }
    if !shared
        && a != 0
        && (matches!(
            rtype,
            R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21
                | R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC
                | R_AARCH64_TLSIE_LD_GOTTPREL_PREL19
                | R_AARCH64_TLSIE_MOVW_GOTTPREL_G1
                | R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC
        ) || (got_slot.is_some()
            && matches!(
                rtype,
                R_AARCH64_TLSDESC_ADR_PAGE21
                    | R_AARCH64_TLSDESC_LD64_LO12
                    | R_AARCH64_TLSDESC_ADD_LO12
            )))
    {
        return Err(err("TLS symbol plus addend cannot be placed into the GOT"));
    }
    let sa = s.wrapping_add(a);
    let pg = |x: i64| x & !0xfff; // page base
    let slot_or = |missing: &str| {
        got_slot
            .map(|slot| slot.wrapping_add_signed(a))
            .ok_or_else(|| err(missing))
    };

    match rtype {
        R_AARCH64_ABS64 => put64::<BE>(&mut dst[off..], sa as u64),
        R_AARCH64_ABS32 => {
            if sa < i32::MIN as i64 || sa > u32::MAX as i64 {
                return Err(err("out of range for ABS32"));
            }
            put32::<BE>(&mut dst[off..], sa as u32);
        }
        R_AARCH64_ABS16 => {
            if sa < i16::MIN as i64 || sa > u16::MAX as i64 {
                return Err(err("out of range for ABS16"));
            }
            put16::<BE>(&mut dst[off..], sa as u16);
        }
        R_AARCH64_PREL64 => {
            // Check the full field here, keeping ordinary instructions'
            // common four-byte bounds path unchanged.
            if off.checked_add(8).is_none_or(|end| end > dst.len()) {
                return Err(err("has out-of-bounds offset"));
            }
            put64::<BE>(&mut dst[off..], sa.wrapping_sub(p) as u64);
        }
        R_AARCH64_PREL32 | R_AARCH64_PLT32 => {
            let v = sa.wrapping_sub(p);
            if i32::try_from(v).is_err()
                && !(lld && rtype == R_AARCH64_PREL32 && u32::try_from(v).is_ok())
            {
                return Err(err("out of range for PREL32"));
            }
            put32::<BE>(&mut dst[off..], v as u32);
        }
        R_AARCH64_PREL16 => {
            let v = sa.wrapping_sub(p);
            if i16::try_from(v).is_err() && !(lld && u16::try_from(v).is_ok()) {
                return Err(err("out of range for PREL16"));
            }
            put16::<BE>(&mut dst[off..], v as u16);
        }
        // ADR: 21-bit byte offset from P.
        R_AARCH64_ADR_PREL_LO21 => {
            let v = sa.wrapping_sub(p);
            if !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("ADR_PREL_LO21 out of ±1MB range"));
            }
            write32(dst, off, patch_adr(read32(dst, off), v));
        }
        // LDR (literal): a 19-bit word offset from P at bits 23:5.
        R_AARCH64_LD_PREL_LO19 => {
            let v = sa.wrapping_sub(p);
            if v & 3 != 0 {
                return Err(err("LD_PREL_LO19 target is not 4-byte aligned"));
            }
            if !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("LD_PREL_LO19 out of ±1MB range"));
            }
            patch_at(dst, off, 5, 19, (v >> 2) as u32);
        }
        // ADRP: 4KB-page offset from P's page. _NC skips the range check.
        R_AARCH64_ADR_PREL_PG_HI21 | R_AARCH64_ADR_PREL_PG_HI21_NC => {
            let v = pg(sa).wrapping_sub(pg(p)) >> 12;
            if rtype == R_AARCH64_ADR_PREL_PG_HI21 && !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("ADRP out of ±4GB range"));
            }
            write32(dst, off, patch_adr(read32(dst, off), v));
        }
        // GOT-relative: ADRP to the GOT slot's page, then a 64-bit load at
        // its 12-bit offset (>>3 for an 8-byte slot). The addend adjusts the
        // slot address, rather than the symbol stored in that slot.
        // Without a slot the scan relaxed this ADRP+LDR pair: the ADRP
        // addresses the symbol's page and the LDR becomes an ADD of its
        // low 12 bits (see bald-aarch64-got-relax).
        R_AARCH64_ADR_GOT_PAGE => {
            let target = got_slot.map_or(sa, |slot| slot.wrapping_add_signed(a) as i64);
            let v = pg(target).wrapping_sub(pg(p)) >> 12;
            if !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("GOT page out of ±4GB range"));
            }
            write32(dst, off, patch_adr(read32(dst, off), v));
        }
        R_AARCH64_LD64_GOT_LO12_NC => {
            if let Some(slot) = got_slot {
                load_slot(dst, off, slot.wrapping_add_signed(a), err)?;
            } else {
                let insn = bald_aarch64_got_relax::add_replacing(read32(dst, off), sa as u64);
                write32(dst, off, insn);
            }
        }
        // TLS initial-exec: the GOT slot holds the symbol's TP-relative
        // offset (link-time constant here, or TLS_TPREL64 loader-filled when
        // imported). The code is identical to a GOT address load — ADRP to
        // the slot's page, then a 64-bit load at its scaled 12-bit offset.
        R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 => {
            let slot = slot_or("has no GOT slot")? as i64;
            let v = pg(slot).wrapping_sub(pg(p)) >> 12;
            if !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("GOTTPREL page out of ±4GB range"));
            }
            write32(dst, off, patch_adr(read32(dst, off), v));
        }
        R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC => {
            load_slot(dst, off, slot_or("has no GOT slot")?, err)?;
        }
        // The same slot by a literal load (`-mcmodel=tiny`), or as an offset
        // from the GOT base by MOVZ/MOVK (large model). GNU ld relaxes
        // neither, and neither does this.
        R_AARCH64_TLSIE_LD_GOTTPREL_PREL19 | R_AARCH64_GOT_LD_PREL19 => {
            let v = (slot_or("has no GOT slot")? as i64).wrapping_sub(p);
            load_literal(dst, off, v, err)?;
        }
        R_AARCH64_GOTPCREL32 => {
            let value = (slot_or("has no GOT slot")? as i64).wrapping_sub(p);
            let value = i32::try_from(value).map_err(|_| err("GOTPCREL32 out of range"))?;
            put32::<BE>(&mut dst[off..], value as u32);
        }
        R_AARCH64_TLSIE_MOVW_GOTTPREL_G1 | R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC => {
            let v = slot_or("has no GOT slot")?.wrapping_sub(got_addr) as i64;
            let (shift, bits) = if rtype == R_AARCH64_TLSIE_MOVW_GOTTPREL_G1 {
                (16, Some(32))
            } else {
                (0, None)
            };
            movw(dst, off, v, shift, bits)
                .ok_or_else(|| err("GOT offset out of range for MOVW"))?;
        }
        // TLS local-exec: TPREL(x) = x - TP is a link-time constant patched
        // into ADD immediates. HI12 carries bits 23:12, LO12(_NC) bits 11:0.
        // Local-dynamic's DTPREL forms arrive as these, with TP the start
        // of the TLS block.
        R_AARCH64_TLSLE_ADD_TPREL_HI12 => {
            let v = sa.wrapping_sub(tp);
            if !(0..(1i64 << 24)).contains(&v) {
                return Err(err("TLS offset out of 24-bit range"));
            }
            patch_at(dst, off, 10, 12, ((v >> 12) & 0xfff) as u32);
        }
        R_AARCH64_TLSLE_ADD_TPREL_LO12 | R_AARCH64_TLSLE_ADD_TPREL_LO12_NC => {
            let v = sa.wrapping_sub(tp);
            if rtype == R_AARCH64_TLSLE_ADD_TPREL_LO12 && !(0..(1i64 << 12)).contains(&v) {
                return Err(err("TLS offset out of 12-bit range"));
            }
            patch_at(dst, off, 10, 12, (v & 0xfff) as u32);
        }
        // The same offset built by MOVZ/MOVN and MOVK (`-mtls-size=32/48`).
        // As AAELF64 has it the checked forms are signed: a negative offset
        // turns a MOVZ into a MOVN of the inverted bits, as in lld.
        R_AARCH64_TLSLE_MOVW_TPREL_G2..=R_AARCH64_TLSLE_MOVW_TPREL_G0_NC => {
            let (shift, bits) = match rtype {
                R_AARCH64_TLSLE_MOVW_TPREL_G2 => (32, Some(48)),
                R_AARCH64_TLSLE_MOVW_TPREL_G1 => (16, Some(32)),
                R_AARCH64_TLSLE_MOVW_TPREL_G1_NC => (16, None),
                R_AARCH64_TLSLE_MOVW_TPREL_G0 => (0, Some(16)),
                _ => (0, None),
            };
            movw(dst, off, sa.wrapping_sub(tp), shift, bits)
                .ok_or_else(|| err("TLS offset out of range for MOVW"))?;
        }
        // And into a load/store's scaled 12-bit offset. The checked forms
        // (even numbers) also require 0 <= offset < 4096.
        R_AARCH64_TLSLE_LDST8_TPREL_LO12..=R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC
        | R_AARCH64_TLSLE_LDST128_TPREL_LO12
        | R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC => {
            let v = sa.wrapping_sub(tp);
            let scale = if rtype >= R_AARCH64_TLSLE_LDST128_TPREL_LO12 {
                4
            } else {
                (rtype - R_AARCH64_TLSLE_LDST8_TPREL_LO12) / 2
            };
            if rtype & 1 == 0 && !(0..(1i64 << 12)).contains(&v) {
                return Err(err("TLS offset out of 12-bit range"));
            }
            if v & ((1 << scale) - 1) != 0 {
                return Err(err("TLS offset is not aligned for the access"));
            }
            patch_at(dst, off, 10, 12, ((v & 0xfff) >> scale) as u32);
        }
        // TLS general-dynamic (TLSDESC). A shared library keeps the four
        // instructions, pointing them at the 16-byte descriptor the loader
        // resolves via R_AARCH64_TLSDESC (`got_slot` = descriptor address).
        // An executable relaxes: with a TpOff `got_slot` to initial-exec
        // (adrp/ldr the offset from the GOT), and without one to local-exec
        // (movz/movk the constant TP offset inline). ADD and CALL become nops
        // in both relaxations.
        R_AARCH64_TLSDESC_ADR_PAGE21 => {
            if let Some(slot) = got_slot {
                // Kept descriptor or IE relax: adrp x0 to the slot's page.
                let v = pg(slot.wrapping_add_signed(a) as i64).wrapping_sub(pg(p)) >> 12;
                if !(-(1 << 20)..(1 << 20)).contains(&v) {
                    return Err(err("TLSDESC page out of ±4GB range"));
                }
                let base = if shared { read32(dst, off) } else { 0x90000000 };
                write32(dst, off, patch_adr(base, v));
            } else {
                // LE relax: movz x0, #(tprel >> 16) & 0xffff, lsl #16.
                let v = sa.wrapping_sub(tp);
                if !(0..(1i64 << 32)).contains(&v) {
                    return Err(err("TLS offset out of 32-bit range"));
                }
                write32(dst, off, 0xd2a0_0000 | ((((v >> 16) & 0xffff) as u32) << 5));
            }
        }
        R_AARCH64_TLSDESC_LD64_LO12 => {
            match (shared, got_slot) {
                // Kept descriptor: ldr x1, [x0, #desc_lo12] (preserve regs).
                (true, Some(slot)) => {
                    load_slot(dst, off, slot.wrapping_add_signed(a), err)?;
                }
                // IE relax: ldr x0, [x0, #gottprel_lo12].
                (false, Some(slot)) => {
                    let slot = slot.wrapping_add_signed(a);
                    if slot & 7 != 0 {
                        return Err(err("GOT load address is not 8-byte aligned"));
                    }
                    write32(dst, off, 0xf940_0000 | (((slot & 0xfff) >> 3) as u32) << 10);
                }
                // LE relax: movk x0, #tprel & 0xffff.
                (false, None) => {
                    let v = sa.wrapping_sub(tp);
                    write32(dst, off, 0xf280_0000 | (((v & 0xffff) as u32) << 5));
                }
                (true, None) => {
                    return Err(bald_error::internal(
                        err("internal error: kept TLSDESC without slot").to_string(),
                    ));
                }
            }
        }
        R_AARCH64_TLSDESC_ADD_LO12 => {
            if shared {
                let slot = slot_or("internal error: no TLSDESC slot")?;
                patch_at(dst, off, 10, 12, (slot & 0xfff) as u32);
            } else {
                write32(dst, off, 0xd503_201f); // nop
            }
        }
        R_AARCH64_TLSDESC_CALL => {
            // Kept: leave the `blr x1` into the resolver. Relaxed: nop (the TP
            // offset is already materialized in x0).
            if !shared {
                write32(dst, off, 0xd503_201f);
            }
        }
        // LDR from the GOT addressed off the GOT's own page: the pair is
        // `adrp` to Page(GOT) then this, so the field is the slot's distance
        // from that page — 15 bits, eight-byte aligned, in the same 12-bit
        // immediate the other LDST forms use.
        R_AARCH64_LD64_GOTPAGE_LO15 => {
            let slot = slot_or("has no GOT slot")?;
            let v = slot.wrapping_sub(got_addr & !0xfff);
            if v >= 1 << 15 || v & 0x7 != 0 {
                return Err(err("GOT slot beyond the 15-bit page-relative range"));
            }
            patch_at(dst, off, 10, 12, (v >> 3) as u32);
        }
        // ADD / LDST: 12-bit unsigned low bits, scaled by the access size.
        R_AARCH64_ADD_ABS_LO12_NC | R_AARCH64_LDST8_ABS_LO12_NC => {
            patch_at(dst, off, 10, 12, (sa & 0xfff) as u32);
        }
        R_AARCH64_LDST16_ABS_LO12_NC
        | R_AARCH64_LDST32_ABS_LO12_NC
        | R_AARCH64_LDST64_ABS_LO12_NC
        | R_AARCH64_LDST128_ABS_LO12_NC => {
            let scale = match rtype {
                R_AARCH64_LDST16_ABS_LO12_NC => 1,
                R_AARCH64_LDST32_ABS_LO12_NC => 2,
                R_AARCH64_LDST64_ABS_LO12_NC => 3,
                _ => 4,
            };
            let alignment = 1i64 << scale;
            if sa & (alignment - 1) != 0 {
                return Err(err(&format!(
                    "load/store address is not {alignment}-byte aligned"
                )));
            }
            patch_at(dst, off, 10, 12, ((sa & 0xfff) >> scale) as u32);
        }
        // B / BL: 26-bit word offset from P (±128MB).
        R_AARCH64_JUMP26 | R_AARCH64_CALL26 => {
            let v = sa.wrapping_sub(p);
            if !(-(1 << 27)..(1 << 27)).contains(&v) {
                return Err(err("branch target out of ±128MB range"));
            }
            patch_at(dst, off, 0, 26, (v >> 2) as u32);
        }
        // Both short branches start their word-scaled immediate at bit 5.
        // One dispatch path keeps mixed CONDBR19/TSTBR14 streams predictable.
        R_AARCH64_CONDBR19 | R_AARCH64_TSTBR14 => {
            let v = sa.wrapping_sub(p);
            short_branch(dst, off, v, rtype == R_AARCH64_CONDBR19, lld, err)?;
        }
        // MOVZ/MOVK: 16-bit slice at bits 20:5. _NC variants skip the range
        // check; the checked forms verify the value fits the slices below.
        R_AARCH64_MOVW_UABS_G0 | R_AARCH64_MOVW_UABS_G0_NC => {
            if rtype == R_AARCH64_MOVW_UABS_G0 && sa as u64 >= 1 << 16 {
                return Err(err("out of unsigned 16-bit range for MOVW_UABS_G0"));
            }
            patch_at(dst, off, 5, 16, (sa & 0xffff) as u32);
        }
        R_AARCH64_MOVW_UABS_G1 | R_AARCH64_MOVW_UABS_G1_NC => {
            if rtype == R_AARCH64_MOVW_UABS_G1 && sa as u64 >= 1 << 32 {
                return Err(err("out of unsigned 32-bit range for MOVW_UABS_G1"));
            }
            patch_at(dst, off, 5, 16, ((sa >> 16) & 0xffff) as u32);
        }
        R_AARCH64_MOVW_UABS_G2 | R_AARCH64_MOVW_UABS_G2_NC => {
            if rtype == R_AARCH64_MOVW_UABS_G2 && sa as u64 >= 1 << 48 {
                return Err(err("out of unsigned 48-bit range for MOVW_UABS_G2"));
            }
            patch_at(dst, off, 5, 16, ((sa >> 32) & 0xffff) as u32);
        }
        R_AARCH64_MOVW_UABS_G3 => {
            patch_at(dst, off, 5, 16, ((sa >> 48) & 0xffff) as u32);
        }
        // Signed MOVW slices, of S + A or of S + A - P: a checked form (and
        // PREL_G3, whose top slice cannot overflow) writes MOVZ or MOVN by
        // the sign, a _NC form a MOVK's bits.
        R_AARCH64_MOVW_SABS_G0..=R_AARCH64_MOVW_SABS_G2
        | R_AARCH64_MOVW_PREL_G0..=R_AARCH64_MOVW_PREL_G3 => {
            let (v, (shift, bits)) = match rtype {
                R_AARCH64_MOVW_SABS_G0 => (sa, (0, Some(16))),
                R_AARCH64_MOVW_SABS_G1 => (sa, (16, Some(32))),
                R_AARCH64_MOVW_SABS_G2 => (sa, (32, Some(48))),
                R_AARCH64_MOVW_PREL_G0 => (sa.wrapping_sub(p), (0, Some(16))),
                R_AARCH64_MOVW_PREL_G0_NC => (sa.wrapping_sub(p), (0, None)),
                R_AARCH64_MOVW_PREL_G1 => (sa.wrapping_sub(p), (16, Some(32))),
                R_AARCH64_MOVW_PREL_G1_NC => (sa.wrapping_sub(p), (16, None)),
                R_AARCH64_MOVW_PREL_G2 => (sa.wrapping_sub(p), (32, Some(48))),
                R_AARCH64_MOVW_PREL_G2_NC => (sa.wrapping_sub(p), (32, None)),
                _ => (sa.wrapping_sub(p), (48, Some(64))),
            };
            movw(dst, off, v, shift, bits).ok_or_else(|| err("out of range for MOVW"))?;
        }
        other => {
            return Err(bald_error::unsupported(format!(
                "unsupported aarch64 relocation R_AARCH64_<{other}>"
            )));
        }
    }
    Ok(())
}
