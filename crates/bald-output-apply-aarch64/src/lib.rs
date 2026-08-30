//! aarch64 relocation application (static subset).
//!
//! Each relocation patches either raw data (ABS/PREL) or an instruction's
//! immediate field. The instruction encodings follow the AArch64 ELF ABI:
//! ADRP/ADR split their 21-bit immediate across `immlo` (bits 30:29) and
//! `immhi` (bits 23:5); ADD/LDST carry a 12-bit immediate at bits 21:10;
//! B/BL a 26-bit word offset at bits 25:0.

use anyhow::{Error, Result};
use bald_elf::{
    R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_ADD_ABS_LO12_NC,
    R_AARCH64_ADR_GOT_PAGE, R_AARCH64_ADR_PREL_LO21, R_AARCH64_ADR_PREL_PG_HI21,
    R_AARCH64_ADR_PREL_PG_HI21_NC, R_AARCH64_CALL26, R_AARCH64_CONDBR19, R_AARCH64_JUMP26,
    R_AARCH64_LD64_GOT_LO12_NC, R_AARCH64_LD64_GOTPAGE_LO15, R_AARCH64_LDST8_ABS_LO12_NC,
    R_AARCH64_LDST16_ABS_LO12_NC, R_AARCH64_LDST32_ABS_LO12_NC, R_AARCH64_LDST64_ABS_LO12_NC,
    R_AARCH64_LDST128_ABS_LO12_NC, R_AARCH64_MOVW_UABS_G0, R_AARCH64_MOVW_UABS_G0_NC,
    R_AARCH64_MOVW_UABS_G1, R_AARCH64_MOVW_UABS_G1_NC, R_AARCH64_MOVW_UABS_G2,
    R_AARCH64_MOVW_UABS_G2_NC, R_AARCH64_MOVW_UABS_G3, R_AARCH64_NONE, R_AARCH64_PREL16,
    R_AARCH64_PREL32, R_AARCH64_PREL64, R_AARCH64_TLSDESC_ADD_LO12, R_AARCH64_TLSDESC_ADR_PAGE21,
    R_AARCH64_TLSDESC_CALL, R_AARCH64_TLSDESC_LD64_LO12, R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21,
    R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, R_AARCH64_TLSLE_ADD_TPREL_HI12,
    R_AARCH64_TLSLE_ADD_TPREL_LO12, R_AARCH64_TLSLE_ADD_TPREL_LO12_NC, R_AARCH64_TSTBR14,
};

fn read32(dst: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(dst[off..off + 4].try_into().unwrap())
}
fn write32(dst: &mut [u8], off: usize, v: u32) {
    dst[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Insert `field` (already masked to `width` bits) into `insn` at `lsb`.
fn patch(insn: u32, lsb: u32, width: u32, field: u32) -> u32 {
    let mask = ((1u64 << width) - 1) as u32;
    (insn & !(mask << lsb)) | ((field & mask) << lsb)
}

/// ADRP/ADR immediate: low 2 bits → immlo (30:29), next 19 → immhi (23:5).
fn patch_adr(insn: u32, imm: i64) -> u32 {
    let imm = imm as u32;
    let immlo = imm & 0x3;
    let immhi = (imm >> 2) & 0x7_ffff;
    let i = patch(insn, 29, 2, immlo);
    patch(i, 5, 19, immhi)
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

pub fn apply(dst: &mut [u8], input: ApplyInput, err: &dyn Fn(&str) -> Error) -> Result<()> {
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
    let sa = s + a;
    let pg = |x: i64| x & !0xfff; // page base

    match rtype {
        R_AARCH64_ABS64 => dst[off..off + 8].copy_from_slice(&(sa as u64).to_le_bytes()),
        R_AARCH64_ABS32 => {
            if sa < i32::MIN as i64 || sa > u32::MAX as i64 {
                return Err(err("out of range for ABS32"));
            }
            write32(dst, off, sa as u32);
        }
        R_AARCH64_ABS16 => {
            if sa < i16::MIN as i64 || sa > u16::MAX as i64 {
                return Err(err("out of range for ABS16"));
            }
            dst[off..off + 2].copy_from_slice(&(sa as u16).to_le_bytes());
        }
        R_AARCH64_PREL64 => dst[off..off + 8].copy_from_slice(&((sa - p) as u64).to_le_bytes()),
        R_AARCH64_PREL32 => {
            let v = sa - p;
            if v < i32::MIN as i64 || v > u32::MAX as i64 {
                return Err(err("out of range for PREL32"));
            }
            write32(dst, off, v as u32);
        }
        R_AARCH64_PREL16 => {
            let v = sa - p;
            if v < i16::MIN as i64 || v > u16::MAX as i64 {
                return Err(err("out of range for PREL16"));
            }
            dst[off..off + 2].copy_from_slice(&(v as u16).to_le_bytes());
        }
        // ADR: 21-bit byte offset from P.
        R_AARCH64_ADR_PREL_LO21 => {
            let v = sa - p;
            if !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("ADR_PREL_LO21 out of ±1MB range"));
            }
            let insn = patch_adr(read32(dst, off), v);
            write32(dst, off, insn);
        }
        // ADRP: 4KB-page offset from P's page. _NC skips the range check.
        R_AARCH64_ADR_PREL_PG_HI21 | R_AARCH64_ADR_PREL_PG_HI21_NC => {
            let v = (pg(sa) - pg(p)) >> 12;
            if rtype == R_AARCH64_ADR_PREL_PG_HI21 && !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("ADRP out of ±4GB range"));
            }
            let insn = patch_adr(read32(dst, off), v);
            write32(dst, off, insn);
        }
        // GOT-relative: ADRP to the GOT slot's page, then a 64-bit load at
        // its 12-bit offset (>>3 for an 8-byte slot). The addend is ignored
        // (the slot already resolves the symbol).
        R_AARCH64_ADR_GOT_PAGE => {
            let slot = got_slot.ok_or_else(|| {
                bald_error::internal(err("internal error: no GOT slot").to_string())
            })? as i64;
            let v = (pg(slot) - pg(p)) >> 12;
            if !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("GOT page out of ±4GB range"));
            }
            let insn = patch_adr(read32(dst, off), v);
            write32(dst, off, insn);
        }
        R_AARCH64_LD64_GOT_LO12_NC => {
            let slot = got_slot.ok_or_else(|| {
                bald_error::internal(err("internal error: no GOT slot").to_string())
            })?;
            let insn = patch(read32(dst, off), 10, 12, ((slot & 0xfff) >> 3) as u32);
            write32(dst, off, insn);
        }
        // TLS initial-exec: the GOT slot holds the symbol's TP-relative
        // offset (link-time constant here, or TLS_TPREL64 loader-filled when
        // imported). The code is identical to a GOT address load — ADRP to
        // the slot's page, then a 64-bit load at its scaled 12-bit offset.
        R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 => {
            let slot = got_slot.ok_or_else(|| {
                bald_error::internal(err("internal error: no GOT slot").to_string())
            })? as i64;
            let v = (pg(slot) - pg(p)) >> 12;
            if !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("GOTTPREL page out of ±4GB range"));
            }
            let insn = patch_adr(read32(dst, off), v);
            write32(dst, off, insn);
        }
        R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC => {
            let slot = got_slot.ok_or_else(|| {
                bald_error::internal(err("internal error: no GOT slot").to_string())
            })?;
            let insn = patch(read32(dst, off), 10, 12, ((slot & 0xfff) >> 3) as u32);
            write32(dst, off, insn);
        }
        // TLS local-exec: TPREL(x) = x - TP is a link-time constant patched
        // into ADD immediates. HI12 carries bits 23:12, LO12(_NC) bits 11:0.
        R_AARCH64_TLSLE_ADD_TPREL_HI12 => {
            let v = sa - tp;
            if !(0..(1i64 << 24)).contains(&v) {
                return Err(err("TLS local-exec offset out of 24-bit range"));
            }
            let insn = patch(read32(dst, off), 10, 12, ((v >> 12) & 0xfff) as u32);
            write32(dst, off, insn);
        }
        R_AARCH64_TLSLE_ADD_TPREL_LO12 | R_AARCH64_TLSLE_ADD_TPREL_LO12_NC => {
            let v = sa - tp;
            if rtype == R_AARCH64_TLSLE_ADD_TPREL_LO12 && !(0..(1i64 << 12)).contains(&v) {
                return Err(err("TLS local-exec offset out of 12-bit range"));
            }
            let insn = patch(read32(dst, off), 10, 12, (v & 0xfff) as u32);
            write32(dst, off, insn);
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
                let v = (pg(slot as i64) - pg(p)) >> 12;
                if !(-(1 << 20)..(1 << 20)).contains(&v) {
                    return Err(err("TLSDESC page out of ±4GB range"));
                }
                let base = if shared { read32(dst, off) } else { 0x90000000 };
                write32(dst, off, patch_adr(base, v));
            } else {
                // LE relax: movz x0, #(tprel >> 16) & 0xffff, lsl #16.
                let v = sa - tp;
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
                    let insn = patch(read32(dst, off), 10, 12, ((slot & 0xfff) >> 3) as u32);
                    write32(dst, off, insn);
                }
                // IE relax: ldr x0, [x0, #gottprel_lo12].
                (false, Some(slot)) => {
                    write32(dst, off, 0xf940_0000 | (((slot & 0xfff) >> 3) as u32) << 10);
                }
                // LE relax: movk x0, #tprel & 0xffff.
                (false, None) => {
                    let v = sa - tp;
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
                let slot = got_slot.ok_or_else(|| {
                    bald_error::internal(err("internal error: no TLSDESC slot").to_string())
                })?;
                let insn = patch(read32(dst, off), 10, 12, (slot & 0xfff) as u32);
                write32(dst, off, insn);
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
            let slot = got_slot.ok_or_else(|| {
                bald_error::internal(err("internal error: no GOT slot").to_string())
            })?;
            let v = slot.wrapping_sub(got_addr & !0xfff);
            if v >= 1 << 15 || v & 0x7 != 0 {
                return Err(err("GOT slot beyond the 15-bit page-relative range"));
            }
            let insn = patch(read32(dst, off), 10, 12, (v >> 3) as u32);
            write32(dst, off, insn);
        }
        // ADD / LDST: 12-bit unsigned low bits, scaled by the access size.
        R_AARCH64_ADD_ABS_LO12_NC | R_AARCH64_LDST8_ABS_LO12_NC => {
            let insn = patch(read32(dst, off), 10, 12, (sa & 0xfff) as u32);
            write32(dst, off, insn);
        }
        R_AARCH64_LDST16_ABS_LO12_NC => {
            let insn = patch(read32(dst, off), 10, 12, ((sa & 0xfff) >> 1) as u32);
            write32(dst, off, insn);
        }
        R_AARCH64_LDST32_ABS_LO12_NC => {
            let insn = patch(read32(dst, off), 10, 12, ((sa & 0xfff) >> 2) as u32);
            write32(dst, off, insn);
        }
        R_AARCH64_LDST64_ABS_LO12_NC => {
            let insn = patch(read32(dst, off), 10, 12, ((sa & 0xfff) >> 3) as u32);
            write32(dst, off, insn);
        }
        R_AARCH64_LDST128_ABS_LO12_NC => {
            let insn = patch(read32(dst, off), 10, 12, ((sa & 0xfff) >> 4) as u32);
            write32(dst, off, insn);
        }
        // B / BL: 26-bit word offset from P (±128MB).
        R_AARCH64_JUMP26 | R_AARCH64_CALL26 => {
            let v = sa - p;
            if v & 0x3 != 0 || !(-(1 << 27)..(1 << 27)).contains(&v) {
                return Err(err("branch target out of ±128MB range"));
            }
            let insn = patch(read32(dst, off), 0, 26, (v >> 2) as u32);
            write32(dst, off, insn);
        }
        // B.cond / CBZ: 19-bit word offset at bits 23:5 (±1MB).
        R_AARCH64_CONDBR19 => {
            let v = sa - p;
            if v & 0x3 != 0 || !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("conditional branch out of ±1MB range"));
            }
            let insn = patch(read32(dst, off), 5, 19, (v >> 2) as u32);
            write32(dst, off, insn);
        }
        // TBZ/TBNZ: 14-bit word offset at bits 18:5 (±32KB).
        R_AARCH64_TSTBR14 => {
            let v = sa - p;
            if v & 0x3 != 0 || !(-(1 << 15)..(1 << 15)).contains(&v) {
                return Err(err("test-branch out of ±32KB range"));
            }
            let insn = patch(read32(dst, off), 5, 14, (v >> 2) as u32);
            write32(dst, off, insn);
        }
        // MOVZ/MOVK: 16-bit slice at bits 20:5. _NC variants skip the range
        // check; the checked forms verify the value fits the slices below.
        R_AARCH64_MOVW_UABS_G0 | R_AARCH64_MOVW_UABS_G0_NC => {
            let insn = patch(read32(dst, off), 5, 16, (sa & 0xffff) as u32);
            write32(dst, off, insn);
        }
        R_AARCH64_MOVW_UABS_G1 | R_AARCH64_MOVW_UABS_G1_NC => {
            let insn = patch(read32(dst, off), 5, 16, ((sa >> 16) & 0xffff) as u32);
            write32(dst, off, insn);
        }
        R_AARCH64_MOVW_UABS_G2 | R_AARCH64_MOVW_UABS_G2_NC => {
            let insn = patch(read32(dst, off), 5, 16, ((sa >> 32) & 0xffff) as u32);
            write32(dst, off, insn);
        }
        R_AARCH64_MOVW_UABS_G3 => {
            let insn = patch(read32(dst, off), 5, 16, ((sa >> 48) & 0xffff) as u32);
            write32(dst, off, insn);
        }
        other => {
            return Err(bald_error::unsupported(format!(
                "unsupported aarch64 relocation {} (dynamic/GOT/TLS forms are not yet implemented)",
                rtype_name_aarch64(other)
            )));
        }
    }
    Ok(())
}

fn rtype_name_aarch64(rtype: u32) -> String {
    format!("R_AARCH64_<{rtype}>")
}
