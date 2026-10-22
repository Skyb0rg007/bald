//! TLS local-dynamic: the code passes the address of the module's GOT
//! tls_index pair (its offset 0) to `__tls_get_addr`, which returns the
//! start of the module's TLS block, and reaches each variable at its DTPREL
//! offset from there:
//!
//! ```text
//! small: adrp x0, :tlsldm:v; add x0, x0, :tlsldm_lo12_nc:v; bl __tls_get_addr
//! tiny:  adr x0, :tlsldm:v; bl __tls_get_addr
//! ```
//!
//! (GNU as and ld know no large-model form: `R_AARCH64_TLSLD_MOVW_G1` and
//! `_G0_NC` stay unsupported.) A shared library keeps the sequence, pointed
//! at the pair (`got_slot`). An executable rewrites it as GNU ld does,
//! without a slot: x0 is the thread pointer plus the block's offset from it
//! (`symbol` - `thread_pointer`), by `mrs x0, tpidr_el0; add x0, x0,
//! #offset` and a nop for the small sequence's call. The scan checked that
//! the call's relocation follows the sequence's last one and dropped its PLT
//! need; the caller skips it.

use crate::{ApplyInput, patch_at};
use anyhow::{Error, Result};
use bald_aarch64_encoding::patch_adr;
use bald_binary_write::write_u32_le as write32;
use bald_elf_types::{
    R_AARCH64_TLSLD_ADD_LO12_NC, R_AARCH64_TLSLD_ADR_PAGE21, R_AARCH64_TLSLD_ADR_PREL21,
};
use bald_output_apply_util::read32;

const MRS_X0_TPIDR_EL0: u32 = 0xd53b_d040;
const ADD_X0_X0_IMM: u32 = 0x9100_0000;
const NOP: u32 = 0xd503_201f;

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
        place: p,
        thread_pointer: tp,
        got_slot,
        ..
    } = input;
    let Some(slot) = got_slot else {
        let block = symbol.wrapping_sub(tp);
        if !(0..(1i64 << 12)).contains(&block) {
            return Err(err("TLS block offset out of 12-bit range"));
        }
        let add = ADD_X0_X0_IMM | (block as u32) << 10;
        let (first, call) = match rtype {
            R_AARCH64_TLSLD_ADR_PAGE21 => (MRS_X0_TPIDR_EL0, None),
            R_AARCH64_TLSLD_ADD_LO12_NC => (add, Some(NOP)),
            R_AARCH64_TLSLD_ADR_PREL21 => (MRS_X0_TPIDR_EL0, Some(add)),
            _ => {
                return Err(bald_error::internal(
                    err("internal error: TLSLD sequence relaxed without a slot").to_string(),
                ));
            }
        };
        if call.is_some() && off + 8 > dst.len() {
            return Err(err("TLSLD sequence runs off the section"));
        }
        write32(dst, off, first);
        if let Some(call) = call {
            write32(dst, off + 4, call);
        }
        return Ok(call.is_some());
    };
    let pg = |x: i64| x & !0xfff;
    match rtype {
        R_AARCH64_TLSLD_ADR_PAGE21 => {
            let v = pg(slot as i64).wrapping_sub(pg(p)) >> 12;
            if !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("TLSLD page out of ±4GB range"));
            }
            write32(dst, off, patch_adr(read32(dst, off), v));
        }
        R_AARCH64_TLSLD_ADD_LO12_NC => patch_at(dst, off, 10, 12, (slot & 0xfff) as u32),
        R_AARCH64_TLSLD_ADR_PREL21 => {
            let v = (slot as i64).wrapping_sub(p);
            if !(-(1 << 20)..(1 << 20)).contains(&v) {
                return Err(err("TLSLD_ADR_PREL21 out of ±1MB range"));
            }
            write32(dst, off, patch_adr(read32(dst, off), v));
        }
        _ => {
            return Err(bald_error::internal(
                err("internal error: not a TLSLD relocation").to_string(),
            ));
        }
    }
    Ok(false)
}
