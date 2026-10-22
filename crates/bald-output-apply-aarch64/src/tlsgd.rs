//! TLS general-dynamic in the traditional dialect (`-mtls-dialect=trad`):
//! the code forms the address of a GOT tls_index pair in x0 and calls
//! `__tls_get_addr`, which returns the variable's address:
//!
//! ```text
//! small: adrp x0, :tlsgd:v; add x0, x0, :tlsgd_lo12:v; bl __tls_get_addr; nop
//! tiny:  adr x0, :tlsgd:v; bl __tls_get_addr; nop
//! large: movz x0, :tlsgd_g1:v; movk x0, :tlsgd_g0_nc:v; add x0, gp, x0;
//!        bl __tls_get_addr; nop
//! ```
//!
//! A shared library keeps the sequence, pointed at the pair (`got_slot`).
//! An executable rewrites it as GNU ld does: with a TpOff `got_slot` to
//! initial-exec (load the offset from the GOT), without one to local-exec
//! (the offset inline), and either way the call and the nop after it become
//! `mrs x1, tpidr_el0; add x0, x1, x0`, so x0 still ends up holding the
//! variable's address. The scan checked that the call's relocation follows
//! the sequence's last one, where the rewrite expects it, and dropped its
//! symbol's PLT need; the writer skips that relocation, so the rewrite
//! needs no `__tls_get_addr` (GNU ld links a static program without one).

use crate::{ApplyInput, patch_at};
use anyhow::{Error, Result};
use bald_aarch64_encoding::patch_adr;
use bald_binary_write::write_u32_le as write32;
use bald_elf_types::{
    R_AARCH64_TLSGD_ADD_LO12_NC, R_AARCH64_TLSGD_ADR_PAGE21, R_AARCH64_TLSGD_ADR_PREL21,
    R_AARCH64_TLSGD_MOVW_G0_NC, R_AARCH64_TLSGD_MOVW_G1,
};
use bald_output_apply_util::read32;

const MRS_X1_TPIDR_EL0: u32 = 0xd53b_d041;
const ADD_X0_X1_X0: u32 = 0x8b00_0020;
/// `ldr x0, [x0, #0]`, `ldr x0, <literal>`, `movz x0, #0, lsl #16`, `movz
/// x0, #0, lsl #32`, `movk x0, #0`, `movk x0, #0, lsl #16`.
const LDR_X0_X0: u32 = 0xf940_0000;
const LDR_X0_LITERAL: u32 = 0x5800_0000;
const MOVZ_X0_LSL16: u32 = 0xd2a0_0000;
const MOVZ_X0_LSL32: u32 = 0xd2c0_0000;
const MOVK_X0: u32 = 0xf280_0000;
const MOVK_X0_LSL16: u32 = 0xf2a0_0000;
/// `add x0, xN, #0, lsl #12` from x1, and `add x0, x0, #0`.
const ADD_X0_X1_HI12: u32 = 0x9140_0020;
const ADD_X0_X0_IMM: u32 = 0x9100_0000;
/// `ldr x0, [xN, x0]`, with the base register still to fill in.
const LDR_X0_REGISTER: u32 = 0xf860_6800;

/// Where an executable's rewrite expects the `bl __tls_get_addr` relative
/// to the sequence's last relocation, `rtype`; `None` for the others.
fn call_distance(rtype: u32) -> Option<u64> {
    match rtype {
        R_AARCH64_TLSGD_ADR_PREL21 | R_AARCH64_TLSGD_ADD_LO12_NC => Some(4),
        R_AARCH64_TLSGD_MOVW_G0_NC => Some(8),
        _ => None,
    }
}

/// The value `v` as a 16-bit move-wide immediate at bits 20:5.
fn imm16(v: i64) -> u32 {
    ((v & 0xffff) as u32) << 5
}

/// Apply one relocation of a sequence; whether it rewrote the call, whose
/// relocation (the next one) the caller then skips. Out of line, and
/// reached apart from [`apply`](crate::apply), where an arm would cost
/// every relocation.
#[cold]
#[inline(never)]
pub fn apply(dst: &mut [u8], input: ApplyInput, err: &dyn Fn(&str) -> Error) -> Result<bool> {
    let ApplyInput {
        offset: off,
        rtype,
        symbol,
        addend,
        place: p,
        thread_pointer: tp,
        shared,
        got_slot,
        got_addr,
        ..
    } = input;
    let pg = |x: i64| x & !0xfff;
    let tprel = symbol.wrapping_add(addend).wrapping_sub(tp);
    // The pair (or the TP-offset slot) relative to the GOT base, for the
    // large model's `add x0, gp, x0`.
    let got_offset = |slot: u64| slot.wrapping_sub(got_addr) as i64;
    let call = call_distance(rtype)
        .filter(|_| !shared)
        .map(|d| off + d as usize);
    if call.is_some_and(|call| call + 8 > dst.len()) {
        return Err(err("TLSGD sequence runs off the section"));
    }
    match (rtype, got_slot) {
        (_, None) if shared => {
            return Err(bald_error::internal(
                err("internal error: kept TLSGD without a GOT slot").to_string(),
            ));
        }
        (R_AARCH64_TLSGD_ADR_PAGE21, Some(slot)) => {
            let v = pg(slot as i64).wrapping_sub(pg(p)) >> 12;
            if !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("TLSGD page out of ±4GB range"));
            }
            write32(dst, off, patch_adr(read32(dst, off), v));
        }
        (R_AARCH64_TLSGD_ADR_PAGE21, None) => {
            if !(0..(1i64 << 32)).contains(&tprel) {
                return Err(err("TLS offset out of 32-bit range"));
            }
            write32(dst, off, MOVZ_X0_LSL16 | imm16(tprel >> 16));
        }
        (R_AARCH64_TLSGD_ADD_LO12_NC, Some(slot)) if shared => {
            patch_at(dst, off, 10, 12, (slot & 0xfff) as u32);
        }
        (R_AARCH64_TLSGD_ADD_LO12_NC, Some(slot)) => {
            write32(dst, off, LDR_X0_X0 | (((slot & 0xfff) >> 3) as u32) << 10);
        }
        (R_AARCH64_TLSGD_ADD_LO12_NC, None) => write32(dst, off, MOVK_X0 | imm16(tprel)),
        (R_AARCH64_TLSGD_ADR_PREL21, Some(slot)) => {
            let v = (slot as i64).wrapping_sub(p);
            if !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("TLSGD_ADR_PREL21 out of ±1MB range"));
            }
            let insn = if shared {
                patch_adr(read32(dst, off), v)
            } else {
                LDR_X0_LITERAL | (((v >> 2) & 0x7ffff) as u32) << 5
            };
            write32(dst, off, insn);
        }
        (R_AARCH64_TLSGD_ADR_PREL21, None) => {
            // The tiny sequence has no second instruction before the call:
            // the thread pointer goes first and the call and nop become
            // the two halves of the offset.
            if !(0..(1i64 << 24)).contains(&tprel) {
                return Err(err("TLS offset out of 24-bit range"));
            }
            write32(dst, off, MRS_X1_TPIDR_EL0);
            write32(
                dst,
                off + 4,
                ADD_X0_X1_HI12 | (((tprel >> 12) & 0xfff) as u32) << 10,
            );
            write32(dst, off + 8, ADD_X0_X0_IMM | ((tprel & 0xfff) as u32) << 10);
            return Ok(true);
        }
        (R_AARCH64_TLSGD_MOVW_G1, slot) => {
            // Only an executable rewrites the instruction at off + 8. A
            // shared library patches this MOVW alone, even at section end.
            if !shared && off.checked_add(12).is_none_or(|end| end > dst.len()) {
                return Err(err("TLSGD sequence runs off the section"));
            }
            match slot {
                Some(slot) => {
                    let v = got_offset(slot);
                    if !(0..(1i64 << 32)).contains(&v) {
                        return Err(err("TLSGD GOT offset out of 32-bit range"));
                    }
                    if shared {
                        patch_at(dst, off, 5, 16, (v >> 16) as u32 & 0xffff);
                    } else {
                        // movz x0, #:gottprel_g1:, lsl #16 ... ldr x0, [gp, x0]
                        write32(dst, off, MOVZ_X0_LSL16 | imm16(v >> 16));
                        let gp = read32(dst, off + 8) & (0x1f << 5);
                        write32(dst, off + 8, LDR_X0_REGISTER | gp);
                    }
                }
                None => {
                    if !(0..(1i64 << 48)).contains(&tprel) {
                        return Err(err("TLS offset out of 48-bit range"));
                    }
                    write32(dst, off, MOVZ_X0_LSL32 | imm16(tprel >> 32));
                    write32(dst, off + 8, MOVK_X0 | imm16(tprel));
                }
            }
        }
        (R_AARCH64_TLSGD_MOVW_G0_NC, Some(slot)) => {
            patch_at(dst, off, 5, 16, (got_offset(slot) & 0xffff) as u32);
        }
        (R_AARCH64_TLSGD_MOVW_G0_NC, None) => {
            write32(dst, off, MOVK_X0_LSL16 | imm16(tprel >> 16));
        }
        _ => {
            return Err(bald_error::internal(
                err("internal error: not a TLSGD relocation").to_string(),
            ));
        }
    }
    if let Some(call) = call {
        write32(dst, call, MRS_X1_TPIDR_EL0);
        write32(dst, call + 4, ADD_X0_X1_X0);
    }
    Ok(call.is_some())
}
