//! SH-4 relocation application, after mold's `apply_reloc_alloc` for sh4.
//!
//! Word relocations read their addends from the object contents; relaxation
//! support branches instead carry explicit RELA addends. Assembler relaxation
//! markers are ignored because instruction sequences retain their lengths.
//!
//! PIC code keeps `.got`'s address (`_GLOBAL_OFFSET_TABLE_`) in `r12` and
//! reaches everything from there: `GOTPC` loads that base PC-relatively,
//! `GOTOFF` is a symbol's distance from it, and `GOT32` and the TLS forms
//! name a GOT slot by its offset from it. Nothing is relaxed.

pub mod site;

use anyhow::Result;
use bald_elf_sh4::{
    R_SH_DIR8WPL, R_SH_DIR8WPN, R_SH_DIR8WPZ, R_SH_DIR32, R_SH_GOT32, R_SH_GOTOFF, R_SH_GOTPC, R_SH_IND12W, R_SH_NONE,
    R_SH_PLT32, R_SH_REL32, R_SH_TLS_GD_32, R_SH_TLS_IE_32, R_SH_TLS_LD_32, R_SH_TLS_LDO_32, R_SH_TLS_LE_32,
    relaxation_marker,
};
use bald_output_apply_types::site::GotSlot;

/// Values used to apply one SH-4 relocation, in the ELF ABI's notation.
#[derive(Clone, Copy)]
pub struct ApplyInput {
    offset: usize,
    rtype: u32,
    /// S: for a call through a PLT, the PLT entry.
    symbol: i64,
    /// A.
    addend: i64,
    /// P.
    place: i64,
    /// TP: the thread pointer a TLS block image would have.
    thread_pointer: i64,
    /// The start of the TLS block, which DTP-relative offsets count from.
    tls_base: i64,
    /// Address of this input section, for assembler-resolved literal loads.
    section_base: i64,
    /// GOT: `.got`'s address.
    got: i64,
    /// The address of the GOT slot (or tls_index pair) the type names.
    got_slot: Option<u64>,
}

/// Whether the type names a GOT entry, and which kind.
pub(crate) const fn got_slot_kind(rtype: u32) -> Option<GotSlot> {
    match rtype {
        R_SH_GOT32 => Some(GotSlot::Addr),
        R_SH_TLS_IE_32 => Some(GotSlot::TpOff),
        R_SH_TLS_GD_32 => Some(GotSlot::TlsIndex),
        R_SH_TLS_LD_32 => Some(GotSlot::TlsLdIndex),
        _ => None,
    }
}

/// Whether a call relocation, which routes to a PLT entry when it has one.
pub const fn is_call(rtype: u32) -> bool {
    matches!(rtype, R_SH_PLT32 | R_SH_IND12W)
}

/// Apply one SH-4 relocation to `dst`, in the target's byte order (`BE`:
/// sh4eb, code and data alike).
pub(crate) fn apply<const BE: bool>(
    dst: &mut [u8],
    input: ApplyInput,
    err: &dyn Fn(&str) -> anyhow::Error,
) -> Result<()> {
    let ApplyInput {
        offset,
        rtype,
        symbol: s,
        addend: a,
        place: p,
        thread_pointer: tp,
        tls_base,
        section_base,
        got,
        got_slot,
    } = input;
    if rtype == R_SH_NONE || relaxation_marker(rtype) {
        return Ok(());
    }
    if matches!(rtype, R_SH_IND12W | R_SH_DIR8WPN | R_SH_DIR8WPL | R_SH_DIR8WPZ) {
        return instruction::<BE>(dst, offset, rtype, s, a, p, section_base, err);
    }
    let Some(field) = dst.get_mut(offset..offset + 4) else {
        return Err(err("has out-of-bounds offset"));
    };
    let slot = |what: &str| -> Result<i64> {
        got_slot.map(|v| v as i64).ok_or_else(|| err(&format!("{what} without a GOT slot")))
    };
    let value = match rtype {
        R_SH_DIR32 => s + a,
        R_SH_REL32 | R_SH_PLT32 => s + a - p,
        // The slot's offset from the GOT base: mold's G.
        R_SH_GOT32 => slot("R_SH_GOT32")? - got,
        R_SH_GOTPC => got + a - p,
        R_SH_GOTOFF => s + a - got,
        R_SH_TLS_GD_32 | R_SH_TLS_LD_32 | R_SH_TLS_IE_32 => slot("a TLS GOT entry")? + a - got,
        R_SH_TLS_LDO_32 => s + a - tls_base,
        R_SH_TLS_LE_32 => s + a - tp,
        other => {
            return Err(bald_error::unsupported(
                err(&format!("is not supported on sh4 ({})", bald_elf_sh4::rtype_name(other))).to_string(),
            ));
        }
    };
    bald_elf_byteorder::put32::<BE>(field, value as u32);
    Ok(())
}

// Keep the existing word-application path unchanged for ordinary SH objects.
#[allow(clippy::too_many_arguments)]
fn instruction<const BE: bool>(
    dst: &mut [u8],
    offset: usize,
    rtype: u32,
    s: i64,
    a: i64,
    p: i64,
    section_base: i64,
    err: &dyn Fn(&str) -> anyhow::Error,
) -> Result<()> {
    let Some(field) = dst.get_mut(offset..offset.saturating_add(2)) else {
        return Err(err("has out-of-bounds offset"));
    };
    let insn = bald_elf_byteorder::get16::<BE>(field);
    let (mask, shift, value, signed) = if rtype == R_SH_IND12W {
        (0xfff, 1, s + a - p - 4, true)
    } else {
        // GAS already encoded same-section references; the relocation only
        // lets a relaxing linker adjust them when it removes instructions.
        if s == section_base {
            return Ok(());
        }
        let shift = if rtype == R_SH_DIR8WPL { 2 } else { 1 };
        let signed = rtype == R_SH_DIR8WPN;
        let encoded = if signed { i64::from(insn as u8 as i8) } else { i64::from(insn & 0xff) };
        // mov.l reads from a four-byte-aligned PC base even when the
        // instruction itself is only two-byte aligned.
        let base = if rtype == R_SH_DIR8WPL { (p + 4) & !3 } else { p + 4 };
        (0xff, shift, s - base + (encoded << shift), signed)
    };
    let scaled = value >> shift;
    let max = if signed { mask >> 1 } else { mask };
    let min = if signed { -(max + 1) } else { 0 };
    if value & ((1 << shift) - 1) != 0 || scaled < min || scaled > max {
        return Err(err("has an out-of-range or unaligned PC-relative target"));
    }
    bald_elf_byteorder::put16::<BE>(field, (insn & !(mask as u16)) | ((scaled as u16) & mask as u16));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error(message: &str) -> anyhow::Error {
        anyhow::anyhow!("{message}")
    }

    #[test]
    fn branch_uses_explicit_addend_and_preserves_opcode_in_both_byte_orders() {
        for be in [false, true] {
            let mut bytes = if be { 0xbfffu16.to_be_bytes() } else { 0xbfffu16.to_le_bytes() };
            // A stale encoded displacement must be replaced, not added.
            if be {
                instruction::<true>(&mut bytes, 0, R_SH_IND12W, 0x1000, 18, 0x1016, 0x1000, &error).unwrap();
                assert_eq!(u16::from_be_bytes(bytes), 0xbffc);
            } else {
                instruction::<false>(&mut bytes, 0, R_SH_IND12W, 0x1000, 18, 0x1016, 0x1000, &error).unwrap();
                assert_eq!(u16::from_le_bytes(bytes), 0xbffc);
            }
        }
    }

    #[test]
    fn literal_load_marker_retains_assembler_displacement() {
        let mut bytes = 0xd004u16.to_le_bytes();
        instruction::<false>(&mut bytes, 0, R_SH_DIR8WPL, 0x1000, 0, 0x100a, 0x1000, &error).unwrap();
        assert_eq!(u16::from_le_bytes(bytes), 0xd004);
        instruction::<false>(&mut bytes, 0, R_SH_DIR8WPL, 0x1020, 0, 0x1000, 0x1000, &error).unwrap();
        assert_eq!(u16::from_le_bytes(bytes), 0xd00b);
    }

    #[test]
    fn external_literal_uses_aligned_pc_base() {
        let mut bytes = 0xd000u16.to_le_bytes();
        instruction::<false>(&mut bytes, 0, R_SH_DIR8WPL, 0x1020, 0, 0x1002, 0x1000, &error).unwrap();
        assert_eq!(u16::from_le_bytes(bytes), 0xd007);
    }

    #[test]
    fn branch_rejects_overflow_and_unaligned_targets() {
        for target in [0x2004, -0x0ffe, 5] {
            assert!(instruction::<false>(&mut [0, 0xa0], 0, R_SH_IND12W, target, 0, 0, 0, &error).is_err());
        }
        for target in [-4092, 4098] {
            assert!(instruction::<false>(&mut [0, 0xa0], 0, R_SH_IND12W, target, 0, 0, 0, &error).is_ok());
        }
    }
}
