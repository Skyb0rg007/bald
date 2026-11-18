//! s390x relocation application, after mold's `arch-s390x.cc`.
//!
//! Every field is big-endian. The `DBL` forms store a PC-relative distance
//! in halfwords (instructions are halfword-aligned), the 12- and 20-bit
//! forms fill displacement fields of an instruction and keep the rest of it,
//! and everything else is a plain value of its width.
//!
//! TLS relaxes as the scan decided (`bald_reloc_scan::tls_form`): a
//! general-dynamic literal becomes the TP-offset slot's GOT offset or the TP
//! offset itself, and its `brasl __tls_get_offset` becomes a load through
//! %r12 (the GOT pointer) or a no-op. The `R_390_PLT32DBL` that names
//! `__tls_get_offset` two bytes later is then not applied (`relaxed_call`):
//! its field is part of the instruction that replaced the call, and nothing
//! need define `__tls_get_offset` at all.

pub mod site;

use anyhow::Result;
use bald_reloc_records::Relocations;

use bald_elf_s390x::{
    R_390_8, R_390_12, R_390_16, R_390_20, R_390_32, R_390_GOT12, R_390_GOT16, R_390_GOT20, R_390_GOT32, R_390_GOT64,
    R_390_GOTENT, R_390_GOTOFF16, R_390_GOTOFF32, R_390_GOTOFF64, R_390_GOTPC, R_390_GOTPCDBL, R_390_GOTPLT12,
    R_390_GOTPLT16, R_390_GOTPLT20, R_390_GOTPLT32, R_390_GOTPLT64, R_390_GOTPLTENT, R_390_NONE, R_390_PC12DBL,
    R_390_PC16, R_390_PC16DBL, R_390_PC24DBL, R_390_PC32, R_390_PC32DBL, R_390_PC64, R_390_PLT12DBL, R_390_PLT16DBL,
    R_390_PLT24DBL, R_390_PLT32, R_390_PLT32DBL, R_390_PLT64, R_390_PLTOFF16, R_390_PLTOFF32, R_390_PLTOFF64,
    R_390_TLS_GD32, R_390_TLS_GD64, R_390_TLS_GDCALL, R_390_TLS_GOTIE12, R_390_TLS_GOTIE20, R_390_TLS_GOTIE32,
    R_390_TLS_GOTIE64, R_390_TLS_IE32, R_390_TLS_IE64, R_390_TLS_IEENT, R_390_TLS_LDCALL, R_390_TLS_LDM32,
    R_390_TLS_LDM64, R_390_TLS_LDO32, R_390_TLS_LDO64, R_390_TLS_LE32, R_390_TLS_LE64, R_390_TLS_LOAD,
};
use bald_elf_types::R_390_64;
use bald_reloc_scan::TlsForm;

/// `lg %r2, 0(%r2,%r12)`: a general-dynamic call relaxed to initial-exec.
const LOAD_TP_OFFSET: [u8; 6] = [0xe3, 0x22, 0xc0, 0x00, 0x00, 0x04];
/// `brcl 0, .`: a six-byte no-op.
const NOP6: [u8; 6] = [0xc0, 0x04, 0x00, 0x00, 0x00, 0x00];

/// Values used to apply one relocation: S, A and P, and what the scan
/// decided about the symbol.
#[derive(Clone, Copy)]
pub struct ApplyInput {
    offset: usize,
    rtype: u32,
    symbol: i64,
    addend: i64,
    place: i64,
    /// The thread pointer: the end of the TLS block (variant 2).
    thread_pointer: i64,
    /// Start of the TLS block: what a DTP-relative offset is measured from.
    tls_block: i64,
    /// `_GLOBAL_OFFSET_TABLE_`: the start of `.got`.
    got: i64,
    /// The GOT slot a GOT-relative form names (the address slot, the
    /// TP-offset slot, or the tls_index pair).
    got_slot: Option<u64>,
    /// What a general-dynamic access became.
    tls: TlsForm,
    /// A local-dynamic access became local-exec (an executable).
    ld_relaxed: bool,
    /// The symbol's address is a link-time constant relative to the PC, so
    /// a GOT load of it may become `larl`.
    pc_relative_const: bool,
    /// A weak reference nothing defines: a call to it is not range-checked.
    undef_weak: bool,
    lld: bool,
}

/// Whether `relas[index]` is the `R_390_PLT32DBL` field of a TLS call an
/// executable relaxes: an `R_390_TLS_GDCALL` or `R_390_TLS_LDCALL` beside it
/// (Clang writes the call's relocation first) marks the same `brasl` two
/// bytes earlier. Its rewrite replaces the whole instruction, so the field
/// is not applied and its `__tls_get_offset` need have no value.
pub fn relaxed_call(relas: &Relocations<'_>, index: usize) -> bool {
    let call = &relas.at(index);
    call.rtype() == R_390_PLT32DBL
        && [index.wrapping_sub(1), index + 1].into_iter().filter_map(|marker| relas.get(marker)).any(|marker| {
            matches!(marker.rtype(), R_390_TLS_GDCALL | R_390_TLS_LDCALL) && marker.r_offset + 2 == call.r_offset
        })
}

#[inline]
fn fits_signed(v: i64, bits: u32) -> bool {
    (-(1i64 << (bits - 1))..(1i64 << (bits - 1))).contains(&v)
}

#[inline]
fn fits_unsigned(v: i64, bits: u32) -> bool {
    (0..(1i64 << bits)).contains(&v)
}

fn put(dst: &mut [u8], off: usize, width: usize, value: u64) {
    dst[off..off + width].copy_from_slice(&value.to_be_bytes()[8 - width..]);
}

fn get(dst: &[u8], off: usize, width: usize) -> u64 {
    let mut word = [0u8; 8];
    word[8 - width..].copy_from_slice(&dst[off..off + width]);
    u64::from_be_bytes(word)
}

/// A 12-bit displacement in the low bits of a halfword.
fn put12(dst: &mut [u8], off: usize, value: i64) {
    let field = (get(dst, off, 2) & 0xf000) | (value as u64 & 0xfff);
    put(dst, off, 2, field);
}

/// A 20-bit long displacement split DL (12 bits) / DH (8 bits) across the
/// last four bytes of an RXY/RSY instruction.
fn put20(dst: &mut [u8], off: usize, value: i64) {
    let v = value as u64;
    let field = (get(dst, off, 4) & 0xf000_00ff) | ((v & 0xfff) << 16) | (((v >> 12) & 0xff) << 8);
    put(dst, off, 4, field);
}

/// Materialize an unbound weak address independently of load bias. LARL's
/// relocated field starts two bytes into the instruction, so A includes +2.
#[cold]
#[inline(never)]
pub(crate) fn rewrite_undefined_weak(
    dst: &mut [u8],
    offset: usize,
    addend: i64,
    pic: bool,
    err: &dyn Fn(&str) -> anyhow::Error,
) -> Result<bool> {
    let Some(start) = offset.checked_sub(2) else { return Ok(false) };
    let Some(end) = offset.checked_add(4) else { return Ok(false) };
    let Some(code) = dst.get_mut(start..end) else { return Ok(false) };
    if code[0] != 0xc0 {
        return Ok(false);
    }
    let register = code[1] & 0xf0;
    match code[1] & 15 {
        0 if addend == 2 => code.copy_from_slice(&[0xe3, register, 0, 0, 0, 0x71]),
        0 => {
            let value = addend.wrapping_sub(2);
            if value & 1 != 0 {
                return Err(err("targets a misaligned address"));
            }
            if fits_signed(value, 20) {
                code.copy_from_slice(&[0xe3, register, 0, 0, 0, 0x71]);
                put20(code, 2, value);
            } else if i32::try_from(value).is_ok() {
                code[..2].copy_from_slice(&[0xc0, register | 1]); // lgfi
                code[2..].copy_from_slice(&(value as i32).to_be_bytes());
            } else if u32::try_from(value).is_ok() {
                code[..2].copy_from_slice(&[0xc0, register | 15]); // llilf
                code[2..].copy_from_slice(&(value as u32).to_be_bytes());
            } else if pic {
                return Err(err("cannot materialize this undefined weak address without load bias"));
            } else {
                return Ok(false); // A fixed image can retain its PC-relative LARL.
            }
        }
        5 => code.copy_from_slice(&[0xc0, 0xf4, 0, 0, 0, 1]),
        _ => return Ok(false),
    }
    Ok(true)
}

/// Apply one relocation to `dst`, the section's output bytes.
pub(crate) fn apply(dst: &mut [u8], input: ApplyInput, err: &dyn Fn(&str) -> anyhow::Error) -> Result<()> {
    let ApplyInput {
        offset: off,
        rtype,
        symbol: s,
        addend: a,
        place: p,
        thread_pointer: tp,
        tls_block: dtp,
        got,
        got_slot,
        ..
    } = input;
    let width = match rtype {
        R_390_NONE | R_390_TLS_LOAD => return Ok(()),
        R_390_8 => 1,
        R_390_12 | R_390_16 | R_390_PC12DBL | R_390_PLT12DBL | R_390_PC16 | R_390_PC16DBL | R_390_PLT16DBL
        | R_390_GOT12 | R_390_GOTPLT12 | R_390_GOT16 | R_390_GOTPLT16 | R_390_GOTOFF16 | R_390_PLTOFF16
        | R_390_TLS_GOTIE12 => 2,
        R_390_64 | R_390_PC64 | R_390_PLT64 | R_390_GOT64 | R_390_GOTPLT64 | R_390_GOTOFF64 | R_390_PLTOFF64
        | R_390_GOTPC | R_390_TLS_LE64 | R_390_TLS_GD64 | R_390_TLS_LDM64 | R_390_TLS_LDO64 | R_390_TLS_GOTIE64
        | R_390_TLS_IE64 => 8,
        R_390_TLS_GDCALL | R_390_TLS_LDCALL => 6,
        // The last three bytes of `bprp`/`bprpl`.
        R_390_PC24DBL | R_390_PLT24DBL => 3,
        _ => 4,
    };
    if off.checked_add(width).is_none_or(|end| end > dst.len()) {
        return Err(err("has out-of-bounds offset"));
    }
    let slot = || got_slot.map(|slot| slot as i64).ok_or_else(|| err("has no GOT slot"));
    let unsigned = |v: i64, bits: u32| {
        if fits_unsigned(v, bits) { Ok(v) } else { Err(err("is out of range")) }
    };
    // A plain data field takes a signed or an unsigned value (GNU ld's
    // complain_overflow_bitfield, lld's checkIntUInt).
    let either = |v: i64, bits: u32| {
        if fits_signed(v, bits) || fits_unsigned(v, bits) { Ok(v) } else { Err(err("is out of range")) }
    };
    let field = |v: i64, bits: u32| {
        let fits = if input.lld {
            fits_signed(v, bits) || fits_unsigned(v, bits)
        } else {
            (-(1i64 << bits)..(1i64 << bits)).contains(&v)
        };
        if fits { Ok(v) } else { Err(err("is out of range")) }
    };
    let signed = |v: i64, bits: u32| {
        if fits_signed(v, bits) { Ok(v) } else { Err(err("is out of range")) }
    };
    // A halfword-scaled PC-relative distance: in range, and even.
    let dbl = |v: i64, bits: u32| {
        if v & 1 != 0 {
            return Err(err("targets a misaligned address"));
        }
        Ok(signed(v, bits + 1)? >> 1)
    };
    // S + A and the GOT forms wrap as GNU ld and lld compute them; each
    // field's range check comes after.
    let sa = s.wrapping_add(a);
    let gotoff = || slot().map(|slot| slot.wrapping_sub(got).wrapping_add(a));
    let pcrel = |base: i64| base.wrapping_add(a).wrapping_sub(p);
    match rtype {
        R_390_64 => put(dst, off, 8, sa as u64),
        R_390_8 => put(dst, off, 1, field(sa, 8)? as u64),
        R_390_12 => put12(dst, off, unsigned(sa, 12)?),
        R_390_16 => put(dst, off, 2, field(sa, 16)? as u64),
        R_390_20 => put20(dst, off, signed(sa, 20)?),
        R_390_32 => put(dst, off, 4, field(sa, 32)? as u64),
        R_390_PC16 => put(dst, off, 2, signed(sa.wrapping_sub(p), 16)? as u64),
        R_390_PC32 | R_390_PLT32 => put(dst, off, 4, signed(sa.wrapping_sub(p), 32)? as u64),
        R_390_PC64 | R_390_PLT64 => put(dst, off, 8, sa.wrapping_sub(p) as u64),
        R_390_PC12DBL | R_390_PLT12DBL => put12(dst, off, dbl(sa.wrapping_sub(p), 12)?),
        R_390_PC16DBL | R_390_PLT16DBL => put(dst, off, 2, dbl(sa.wrapping_sub(p), 16)? as u64),
        R_390_PC24DBL | R_390_PLT24DBL => {
            put(dst, off, 3, dbl(sa.wrapping_sub(p), 24)? as u64 & 0xff_ffff);
        }
        R_390_PC32DBL => put(dst, off, 4, dbl(sa.wrapping_sub(p), 32)? as u64),
        R_390_PLT32DBL => {
            let v = sa.wrapping_sub(p);
            let v = if input.undef_weak { v >> 1 } else { dbl(v, 32)? };
            put(dst, off, 4, v as u64);
        }
        R_390_GOT12 | R_390_GOTPLT12 => {
            let g = gotoff()?;
            put12(dst, off, unsigned(g, 12)?);
        }
        R_390_GOT16 | R_390_GOTPLT16 => {
            let g = gotoff()?;
            put(dst, off, 2, unsigned(g, 16)? as u64);
        }
        R_390_GOT20 | R_390_GOTPLT20 => {
            let g = gotoff()?;
            put20(dst, off, signed(g, 20)?);
        }
        R_390_GOT32 | R_390_GOTPLT32 => {
            let g = gotoff()?;
            put(dst, off, 4, unsigned(g, 32)? as u64);
        }
        R_390_GOT64 | R_390_GOTPLT64 => put(dst, off, 8, gotoff()? as u64),
        R_390_GOTOFF16 | R_390_PLTOFF16 => put(dst, off, 2, either(sa.wrapping_sub(got), 16)? as u64),
        R_390_GOTOFF32 | R_390_PLTOFF32 => put(dst, off, 4, either(sa.wrapping_sub(got), 32)? as u64),
        R_390_GOTOFF64 | R_390_PLTOFF64 => put(dst, off, 8, sa.wrapping_sub(got) as u64),
        R_390_GOTPC => put(dst, off, 8, pcrel(got) as u64),
        R_390_GOTPCDBL => put(dst, off, 4, dbl(pcrel(got), 32)? as u64),
        R_390_GOTENT => {
            // `lgrl %rN, sym@GOTENT` loads an address the link already
            // knows relative to the PC: `larl %rN, sym` computes it instead
            // (0xc4n8 -> 0xc0n0), as mold does.
            if input.pc_relative_const && a == 2 && off >= 2 {
                let op = get(dst, off - 2, 2);
                let v = sa.wrapping_sub(p);
                if op & 0xff0f == 0xc408 && v & 1 == 0 && fits_signed(v, 33) {
                    put(dst, off - 2, 2, 0xc000 | (op & 0x00f0));
                    put(dst, off, 4, (v >> 1) as u64);
                    return Ok(());
                }
            }
            put(dst, off, 4, dbl(pcrel(slot()?), 32)? as u64);
        }
        // Like the other GOTPLT forms, the address slot: loading it gives
        // the function's address all the same.
        R_390_GOTPLTENT => put(dst, off, 4, dbl(pcrel(slot()?), 32)? as u64),
        R_390_TLS_LE32 => put(dst, off, 4, either(sa.wrapping_sub(tp), 32)? as u64),
        R_390_TLS_LE64 => put(dst, off, 8, sa.wrapping_sub(tp) as u64),
        R_390_TLS_GOTIE12 => {
            let g = gotoff()?;
            put12(dst, off, unsigned(g, 12)?);
        }
        R_390_TLS_GOTIE20 => put20(dst, off, signed(gotoff()?, 20)?),
        R_390_TLS_GOTIE32 => put(dst, off, 4, either(gotoff()?, 32)? as u64),
        R_390_TLS_GOTIE64 => put(dst, off, 8, gotoff()? as u64),
        R_390_TLS_IE32 => put(dst, off, 4, either(slot()?.wrapping_add(a), 32)? as u64),
        R_390_TLS_IE64 => put(dst, off, 8, slot()?.wrapping_add(a) as u64),
        R_390_TLS_IEENT => put(dst, off, 4, dbl(pcrel(slot()?), 32)? as u64),
        R_390_TLS_GD32 | R_390_TLS_GD64 => {
            let v = match input.tls {
                TlsForm::GeneralDynamic | TlsForm::InitialExec => gotoff()?,
                TlsForm::LocalExec => sa.wrapping_sub(tp),
            };
            let v = if width == 4 { either(v, 32)? } else { v };
            put(dst, off, width, v as u64);
        }
        R_390_TLS_GDCALL => match input.tls {
            TlsForm::GeneralDynamic => {}
            TlsForm::InitialExec => dst[off..off + 6].copy_from_slice(&LOAD_TP_OFFSET),
            TlsForm::LocalExec => dst[off..off + 6].copy_from_slice(&NOP6),
        },
        R_390_TLS_LDM32 | R_390_TLS_LDM64 => {
            let v = if input.ld_relaxed { dtp.wrapping_sub(tp) } else { gotoff()? };
            let v = if width == 4 { either(v, 32)? } else { v };
            put(dst, off, width, v as u64);
        }
        R_390_TLS_LDCALL => {
            if input.ld_relaxed {
                dst[off..off + 6].copy_from_slice(&NOP6);
            }
        }
        R_390_TLS_LDO32 => put(dst, off, 4, either(sa.wrapping_sub(dtp), 32)? as u64),
        R_390_TLS_LDO64 => put(dst, off, 8, sa.wrapping_sub(dtp) as u64),
        _ => return Err(err("is not supported for s390x")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undefined_weak_instruction_rewrite_preserves_registers_and_ignores_data() {
        for register in 0..16 {
            let mut code = [0xc0, register << 4, 0, 0, 0, 0];
            assert!(rewrite_undefined_weak(&mut code, 2, 2, false, &|s| anyhow::anyhow!("{s}")).unwrap());
            assert_eq!(code, [0xe3, register << 4, 0, 0, 0, 0x71]);
        }
        let mut call = [0xc0, 0xe5, 0, 0, 0, 0];
        assert!(rewrite_undefined_weak(&mut call, 2, 2, false, &|s| anyhow::anyhow!("{s}")).unwrap());
        assert_eq!(call, [0xc0, 0xf4, 0, 0, 0, 1]);
        let mut other = [0xc0, 0x12, 1, 2, 3, 4];
        assert!(!rewrite_undefined_weak(&mut other, 2, 2, false, &|s| anyhow::anyhow!("{s}")).unwrap());
        assert_eq!(other, [0xc0, 0x12, 1, 2, 3, 4]);
        assert!(!rewrite_undefined_weak(&mut other, 1, 2, false, &|s| anyhow::anyhow!("{s}")).unwrap());
        assert!(!rewrite_undefined_weak(&mut other, usize::MAX, 2, false, &|s| anyhow::anyhow!("{s}")).unwrap());
    }

    fn input(rtype: u32, symbol: i64, addend: i64, place: i64) -> ApplyInput {
        ApplyInput {
            offset: 2,
            rtype,
            symbol,
            addend,
            place,
            thread_pointer: 0,
            tls_block: 0,
            got: 0x1000,
            got_slot: Some(0x1018),
            tls: TlsForm::LocalExec,
            ld_relaxed: true,
            pc_relative_const: true,
            undef_weak: false,
            lld: true,
        }
    }

    #[test]
    fn fields_are_big_endian_and_keep_their_instruction() {
        let err = |what: &str| anyhow::anyhow!("{what}");
        // brasl %r14, target: halfwords from the instruction start.
        let mut code = [0xc0, 0xe5, 0, 0, 0, 0];
        apply(&mut code, input(R_390_PC32DBL, 0x2000, 2, 0x1002), &err).unwrap();
        assert_eq!(code, [0xc0, 0xe5, 0, 0, 0x08, 0x00]);
        // lg %r1, disp(%r12): DL/DH around the base register and the
        // second opcode byte.
        let mut lg = [0xe3, 0x10, 0xc0, 0x00, 0x00, 0x04];
        apply(&mut lg, input(R_390_GOT20, 0, 0x1000, 0), &err).unwrap();
        assert_eq!(lg, [0xe3, 0x10, 0xc0, 0x18, 0x01, 0x04]);
        // lgrl %r1, sym@GOTENT relaxes to larl %r1, sym.
        let mut lgrl = [0xc4, 0x18, 0, 0, 0, 0];
        apply(&mut lgrl, input(R_390_GOTENT, 0x3000, 2, 0x1002), &err).unwrap();
        assert_eq!(lgrl, [0xc0, 0x10, 0, 0, 0x10, 0x00]);
        // bprp's 24-bit field is its last three bytes; the next
        // instruction keeps its first.
        let mut bprp = [0xc5, 0xf0, 0x06, 0, 0, 0, 0xa7, 0x29];
        let mut at = input(R_390_PC24DBL, 0x2000, 3, 0x1003);
        at.offset = 3;
        apply(&mut bprp, at, &err).unwrap();
        assert_eq!(bprp, [0xc5, 0xf0, 0x06, 0x00, 0x08, 0x00, 0xa7, 0x29]);
        // R_390_PLT32 is L + A - P.
        let mut word = [0; 6];
        apply(&mut word, input(R_390_PLT32, 0x1000, 0, 0x1002), &err).unwrap();
        assert_eq!(word, [0, 0, 0xff, 0xff, 0xff, 0xfe]);
        // Odd distances cannot be expressed in halfwords.
        let mut odd = [0xc0, 0xe5, 0, 0, 0, 0];
        assert!(apply(&mut odd, input(R_390_PC32DBL, 0x2001, 2, 0x1002), &err).is_err());
    }

    #[test]
    fn data_fields_take_signed_or_unsigned_values() {
        let err = |what: &str| anyhow::anyhow!("{what}");
        for (rtype, bits) in [(R_390_8, 8), (R_390_16, 16), (R_390_32, 32)] {
            let width = bits / 8;
            let (low, high) = (-(1i64 << (bits - 1)), (1i64 << bits) - 1);
            for value in [low - 1, low, -1, high, high + 1] {
                let mut word = [0; 6];
                let result = apply(&mut word, input(rtype, value, 0, 0), &err);
                if (low..=high).contains(&value) {
                    result.unwrap();
                    let field = &word[2..2 + width];
                    assert_eq!(field, &(value as u64).to_be_bytes()[8 - width..]);
                } else {
                    assert!(result.is_err(), "{rtype}: {value}");
                }
            }
        }
    }

    #[test]
    fn gnu_data_fields_accept_full_negative_bitfields() {
        let err = |what: &str| anyhow::anyhow!("{what}");
        for (rtype, bits) in [(R_390_8, 8), (R_390_16, 16), (R_390_32, 32)] {
            for value in [-(1i64 << bits) - 1, -(1i64 << bits), (1i64 << bits) - 1, 1i64 << bits] {
                let mut at = input(rtype, value, 0, 0);
                at.lld = false;
                let mut word = [0; 6];
                assert_eq!(apply(&mut word, at, &err).is_ok(), (-(1i64 << bits)..(1i64 << bits)).contains(&value));
            }
        }
    }

    #[test]
    fn tls_words_take_signed_or_unsigned_values() {
        let err = |what: &str| anyhow::anyhow!("{what}");
        // 32-bit TLS words: TP and the TLS block are 0, the slot 0x1018.
        let big = 1i64 << 32;
        for rtype in [R_390_TLS_LE32, R_390_TLS_LDO32, R_390_TLS_GD32] {
            let mut word = [0; 6];
            apply(&mut word, input(rtype, big - 1, 0, 0), &err).unwrap();
            let mut word = [0; 6];
            assert!(apply(&mut word, input(rtype, big, 0, 0), &err).is_err());
        }
        for rtype in [R_390_TLS_GOTIE32, R_390_TLS_IE32, R_390_TLS_LDM32] {
            let mut at = input(rtype, 0, big, 0);
            at.ld_relaxed = false;
            let mut word = [0; 6];
            assert!(apply(&mut word, at, &err).is_err(), "{rtype}");
        }
    }

    #[test]
    fn long_displacements_are_signed_and_checked_before_writing() {
        let err = |what: &str| anyhow::anyhow!("{what}");
        for rtype in [R_390_20, R_390_GOT20, R_390_GOTPLT20, R_390_TLS_GOTIE20] {
            for value in [-524289, -524288, -1, 0, 524287, 524288, 1048575] {
                let original = [0xe3, 0x10, 0xc0, 0, 0, 0x04];
                let mut code = original;
                let mut at = input(rtype, 0, value, 0);
                at.got_slot = Some(at.got as u64);
                let result = apply(&mut code, at, &err);
                if (-524288..=524287).contains(&value) {
                    result.unwrap();
                    let raw = ((code[2] as u32 & 15) << 8) | code[3] as u32 | ((code[4] as u32) << 12);
                    assert_eq!((raw as i32) << 12 >> 12, value as i32);
                    assert_eq!(code[0..2], original[0..2]);
                    assert_eq!(code[2] & 0xf0, original[2]);
                    assert_eq!(code[5], original[5]);
                } else {
                    assert!(result.is_err(), "{rtype}: {value}");
                    assert_eq!(code, original);
                }
            }
        }
    }
}
