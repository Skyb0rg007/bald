//! m68k relocation application, after mold's `apply_reloc_alloc` for m68k.
//!
//! Every relocation writes one big-endian 32-, 16- or 8-bit field with the
//! plain `S + A` family of values; nothing is relaxed. PIC code keeps `.got`'s
//! address (`_GLOBAL_OFFSET_TABLE_`) in `%a5`: GOT32/16/8 against that symbol
//! load it PC-relatively, and the `O` forms and the TLS forms name a GOT slot
//! by its offset from it.
//!
//! The narrow fields are range-checked the way GNU ld checks them: an
//! absolute n-bit field accepts -2^n through 2^n-1, every
//! other one is a signed displacement (mold checks some unsigned, which
//! refuses a local-exec offset below the thread pointer).

pub mod site;

use anyhow::Result;
use bald_elf_m68k::{Op, classify};
use bald_output_apply_types::site::GotSlot;

/// Values used to apply one m68k relocation, in the ELF ABI's notation.
#[derive(Clone, Copy)]
pub struct ApplyInput {
    offset: usize,
    rtype: u32,
    /// S: for a call through a PLT, the PLT entry (L).
    symbol: i64,
    /// A.
    addend: i64,
    /// P.
    place: i64,
    /// TP: the thread pointer a TLS block image would have.
    thread_pointer: i64,
    /// DTP: the start of the TLS block plus the DTP bias.
    dtp: i64,
    /// GOT: `_GLOBAL_OFFSET_TABLE_`, the start of `.got`.
    got: i64,
    /// The address of the GOT slot (or tls_index pair) the type names;
    /// `None` for a GOT32/16/8 that means the GOT itself.
    got_slot: Option<u64>,
}

pub(crate) const fn got_slot_kind(op: Op) -> Option<GotSlot> {
    match op {
        Op::GotPc | Op::GotOff => Some(GotSlot::Addr),
        Op::TlsIe => Some(GotSlot::TpOff),
        Op::TlsGd => Some(GotSlot::TlsIndex),
        Op::TlsLdm => Some(GotSlot::TlsLdIndex),
        Op::Abs | Op::Pc | Op::Plt | Op::PltOff | Op::TlsLdo | Op::TlsLe => None,
    }
}

/// Whether a call relocation, which routes to a PLT entry when it has one.
pub const fn is_call(rtype: u32) -> bool {
    matches!(classify(rtype), Some((Op::Plt | Op::PltOff, _)))
}

/// Apply one m68k relocation to `dst`.
pub(crate) fn apply(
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
        dtp,
        got,
        got_slot,
    } = input;
    let Some((op, width)) = classify(rtype) else {
        if rtype == bald_elf_m68k::R_68K_NONE {
            return Ok(());
        }
        return Err(bald_error::unsupported(
            err(&format!(
                "is not supported on m68k ({})",
                bald_elf_m68k::rtype_name(rtype)
            ))
            .to_string(),
        ));
    };
    let Some(field) = dst.get_mut(offset..offset + width) else {
        return Err(err("has out-of-bounds offset"));
    };
    let slot = || -> Result<i64> {
        got_slot
            .map(|v| v as i64)
            .ok_or_else(|| err("names a GOT entry the scan did not allocate"))
    };
    let value = match op {
        Op::Abs => s + a,
        Op::Pc | Op::Plt => s + a - p,
        Op::GotPc => match got_slot {
            Some(slot) => slot as i64 + a - p,
            None => got + a - p,
        },
        Op::GotOff | Op::TlsGd | Op::TlsLdm | Op::TlsIe => slot()? + a - got,
        Op::PltOff => s + a - got,
        Op::TlsLdo => s + a - dtp,
        Op::TlsLe => s + a - tp,
    };
    if width < 4 {
        // An ELF32 symbol arrives zero-extended: an absolute symbol of -2 is
        // 0xfffffffe, the 32-bit quantity a narrow field reads as -2.
        let value = i64::from(value as i32);
        let bits = 8 * width as u32;
        // GNU bitfields accept the whole negative n-bit magnitude too;
        // displacements remain signed.
        let magnitude = 1i64 << bits;
        let high = if op == Op::Abs {
            magnitude
        } else {
            magnitude >> 1
        };
        let low = -high;
        if value < low || value >= high {
            return Err(err(&format!(
                "is out of range: {value} is not in [{low}, {high})"
            )));
        }
    }
    field.copy_from_slice(&(value as u32).to_be_bytes()[4 - width..]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_elf_m68k::{R_68K_8, R_68K_16, R_68K_GOT32, R_68K_PC8, R_68K_TLS_LE16};

    fn input(rtype: u32, symbol: i64, got_slot: Option<u64>) -> ApplyInput {
        ApplyInput {
            offset: 0,
            rtype,
            symbol,
            addend: 0,
            place: 0x1000,
            thread_pointer: 0x9000,
            dtp: 0xa000,
            got: 0x4000,
            got_slot,
        }
    }

    #[test]
    fn writes_big_endian_fields_with_gnu_ld_ranges() {
        let err = |what: &str| anyhow::anyhow!("{what}");
        let mut dst = [0u8; 4];
        apply(&mut dst, input(R_68K_GOT32, 0, None), &err).unwrap();
        assert_eq!(dst, 0x3000u32.to_be_bytes());
        apply(&mut dst, input(R_68K_GOT32, 0, Some(0x4010)), &err).unwrap();
        assert_eq!(dst, 0x3010u32.to_be_bytes());
        apply(&mut dst, input(R_68K_16, 0xfffe, None), &err).unwrap();
        assert_eq!(dst[..2], [0xff, 0xfe]);
        // A local-exec offset below TP is a negative displacement.
        apply(&mut dst, input(R_68K_TLS_LE16, 0x2000, None), &err).unwrap();
        assert_eq!(dst[..2], (-0x7000i16).to_be_bytes());
        apply(&mut dst, input(R_68K_PC8, 0x1000 - 2, None), &err).unwrap();
        assert_eq!(dst[0], 0xfe);
        assert!(apply(&mut dst, input(R_68K_PC8, 0x1080, None), &err).is_err());
    }

    /// An absolute symbol of -2 arrives as the zero-extended 0xfffffffe and
    /// still fits a 16- or 8-bit field, as GNU ld writes it.
    #[test]
    fn negative_absolute_symbols_fit_narrow_fields() {
        let err = |what: &str| anyhow::anyhow!("{what}");
        let mut dst = [0u8; 4];
        apply(&mut dst, input(R_68K_16, 0xffff_fffe, None), &err).unwrap();
        assert_eq!(dst[..2], [0xff, 0xfe]);
        apply(&mut dst, input(R_68K_8, 0xffff_ff80, None), &err).unwrap();
        assert_eq!(dst[0], 0x80);
        apply(&mut dst, input(R_68K_8, 0xffff_ff00, None), &err).unwrap();
        assert_eq!(dst[0], 0);
        assert!(apply(&mut dst, input(R_68K_8, 0xffff_feff, None), &err).is_err());
    }
}
