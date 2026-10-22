//! AArch64 relocations only GNU ld carries out, and only hand-written
//! assembly uses: GOT-offset loads (`:gotoff_g1:`, `:gotoff_g0_nc:`,
//! `:gotoff_lo15:`), and the tiny- and large-model TLSDESC sequences:
//!
//! ```text
//! tiny:  ldr x1, :tlsdesc:v; adr x0, :tlsdesc:v; blr x1
//! large: movz x0, :tlsdesc_off_g1:v; movk x0, :tlsdesc_off_g0_nc:v;
//!        ldr x1, [gp, x0] (TLSDESC_LDR); add x0, gp, x0 (TLSDESC_ADD); blr x1
//! ```
//!
//! A shared library keeps a TLSDESC sequence, pointed at the descriptor
//! (`got_slot`). An executable rewrites it as GNU ld 2.42 does: with a
//! TpOff `got_slot` to initial-exec, without one to local-exec; the call
//! (`R_AARCH64_TLSDESC_CALL`, applied by bald-output-apply-aarch64) becomes
//! a nop. Out of line from the common writer: none of these is in any
//! compiler's output.

use anyhow::{Error, Result};
use bald_aarch64_encoding::{patch_adr, patch_field};
use bald_output_apply_aarch64::ApplyInput;

pub const R_AARCH64_MOVW_GOTOFF_G0_NC: u32 = 301;
pub const R_AARCH64_MOVW_GOTOFF_G1: u32 = 302;
pub const R_AARCH64_LD64_GOTOFF_LO15: u32 = 310;
pub const R_AARCH64_TLSDESC_LD_PREL19: u32 = 560;
pub const R_AARCH64_TLSDESC_ADR_PREL21: u32 = 561;
pub const R_AARCH64_TLSDESC_OFF_G1: u32 = 565;
pub const R_AARCH64_TLSDESC_OFF_G0_NC: u32 = 566;
pub const R_AARCH64_TLSDESC_LDR: u32 = 567;
pub const R_AARCH64_TLSDESC_ADD: u32 = 568;

const NOP: u32 = 0xd503_201f;
/// `ldr x0, <literal>`, `movz x0, #0, lsl #16`, `movz x0, #0, lsl #32`,
/// `movk x0, #0`, `movk x0, #0, lsl #16` and `ldr x0, [xN, x0]`.
const LDR_X0_LITERAL: u32 = 0x5800_0000;
const MOVZ_X0_LSL16: u32 = 0xd2a0_0000;
const MOVZ_X0_LSL32: u32 = 0xd2c0_0000;
const MOVK_X0: u32 = 0xf280_0000;
const MOVK_X0_LSL16: u32 = 0xf2a0_0000;
const LDR_X0_REGISTER: u32 = 0xf860_6800;

/// The value `v` as a 16-bit move-wide immediate at bits 20:5.
fn imm16(v: i64) -> u32 {
    ((v & 0xffff) as u32) << 5
}

/// Apply one of this crate's relocations.
#[cold]
#[inline(never)]
pub fn apply(dst: &mut [u8], input: ApplyInput, err: &dyn Fn(&str) -> Error) -> Result<()> {
    let ApplyInput {
        offset: off,
        rtype,
        symbol,
        addend: a,
        place: p,
        thread_pointer: tp,
        shared,
        got_slot,
        got_addr,
        ..
    } = input;
    let word = dst
        .get_mut(off..off.wrapping_add(4))
        .ok_or_else(|| err("has out-of-bounds offset"))?;
    let insn = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
    let tprel = symbol.wrapping_add(a).wrapping_sub(tp);
    let gotoff = |slot: u64| slot.wrapping_sub(got_addr) as i64;
    if rtype >= R_AARCH64_TLSDESC_LD_PREL19 && a != 0 && got_slot.is_some() {
        return Err(err("TLS symbol plus addend cannot be placed into the GOT"));
    }
    let out = match (rtype, got_slot) {
        (R_AARCH64_MOVW_GOTOFF_G0_NC | R_AARCH64_MOVW_GOTOFF_G1, Some(slot)) => {
            let v = gotoff(slot.wrapping_add_signed(a));
            if rtype == R_AARCH64_MOVW_GOTOFF_G0_NC {
                patch_field(insn, 5, 16, v as u32)
            } else if (0..(1i64 << 32)).contains(&v) {
                patch_field(insn, 5, 16, (v >> 16) as u32)
            } else {
                return Err(err("GOT offset out of range for MOVW"));
            }
        }
        (R_AARCH64_LD64_GOTOFF_LO15, Some(slot)) => {
            let v = gotoff(slot.wrapping_add_signed(a));
            if !(0..(1i64 << 15)).contains(&v) || v & 7 != 0 {
                return Err(err("GOT slot beyond the 15-bit GOT-relative range"));
            }
            patch_field(insn, 10, 12, (v >> 3) as u32)
        }
        // Tiny: a literal load of the descriptor's resolver, then its
        // address. Initial-exec loads the offset by the first and drops the
        // second; local-exec builds it in both.
        (R_AARCH64_TLSDESC_LD_PREL19, Some(slot)) => {
            let v = (slot as i64).wrapping_sub(p);
            if v & 3 != 0 || !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("TLSDESC slot out of a literal load's ±1MB range"));
            }
            let base = if shared { insn } else { LDR_X0_LITERAL };
            patch_field(base, 5, 19, (v >> 2) as u32)
        }
        (R_AARCH64_TLSDESC_ADR_PREL21, Some(_)) if !shared => NOP,
        (R_AARCH64_TLSDESC_ADR_PREL21, Some(slot)) => {
            let v = (slot as i64).wrapping_sub(p);
            if !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("TLSDESC_ADR_PREL21 out of ±1MB range"));
            }
            patch_adr(insn, v)
        }
        (R_AARCH64_TLSDESC_LD_PREL19, None) => {
            if !(0..(1i64 << 32)).contains(&tprel) {
                return Err(err("TLS offset out of 32-bit range"));
            }
            MOVZ_X0_LSL16 | imm16(tprel >> 16)
        }
        (R_AARCH64_TLSDESC_ADR_PREL21, None) => MOVK_X0 | imm16(tprel),
        // Large: the descriptor's (or the TP-offset slot's) offset from the
        // GOT base by movz/movk; local-exec moves the 48-bit offset itself
        // into the three instructions up to the load.
        (R_AARCH64_TLSDESC_OFF_G1, Some(slot)) => {
            let v = gotoff(slot);
            if !(0..(1i64 << 32)).contains(&v) {
                return Err(err("TLSDESC GOT offset out of 32-bit range"));
            }
            let base = if shared { insn } else { MOVZ_X0_LSL16 };
            patch_field(base, 5, 16, (v >> 16) as u32)
        }
        (R_AARCH64_TLSDESC_OFF_G0_NC, Some(slot)) => {
            let base = if shared { insn } else { MOVK_X0 };
            patch_field(base, 5, 16, gotoff(slot) as u32)
        }
        (R_AARCH64_TLSDESC_OFF_G1, None) => {
            if !(0..(1i64 << 48)).contains(&tprel) {
                return Err(err("TLS offset out of 48-bit range"));
            }
            MOVZ_X0_LSL32 | imm16(tprel >> 32)
        }
        (R_AARCH64_TLSDESC_OFF_G0_NC, None) => MOVK_X0_LSL16 | imm16(tprel >> 16),
        (R_AARCH64_TLSDESC_LDR | R_AARCH64_TLSDESC_ADD, _) if shared => insn,
        (R_AARCH64_TLSDESC_LDR, Some(_)) => LDR_X0_REGISTER | (insn & (0x1f << 5)),
        (R_AARCH64_TLSDESC_LDR, None) => MOVK_X0 | imm16(tprel),
        (R_AARCH64_TLSDESC_ADD, _) => NOP,
        _ => {
            return Err(bald_error::internal(
                err("internal error: rare aarch64 relocation without its GOT slot").to_string(),
            ));
        }
    };
    word.copy_from_slice(&out.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests;
