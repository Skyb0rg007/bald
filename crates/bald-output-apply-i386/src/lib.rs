//! i386 relocation application.
//!
//! Everything here writes at most four bytes, because everything an i386
//! image addresses fits in four. The addends arrived in RELA form — the
//! widening pass in `bald-input` read them out of the section content, which
//! is where i386's REL relocations keep them — so the arithmetic below is
//! the ordinary `S + A` family with no special reading of the target field.
//!
//! Two forms are worth naming because they have no x86-64 equivalent:
//! `R_386_GOTPC` gives the code the GOT's own address (the `addl
//! $_GLOBAL_OFFSET_TABLE_, %ebx` that opens every PIC function), and
//! `R_386_GOTOFF` gives a symbol's distance from that base. Both are how
//! 32-bit position-independent code addresses anything at all, since the
//! instruction set has no PC-relative data addressing.

use bald_binary_read::endian::{ByteOrder, Le};
pub mod site;

use anyhow::Result;

use bald_elf_types::{
    R_386_8, R_386_16, R_386_32, R_386_GOT32, R_386_GOT32X, R_386_GOTOFF, R_386_GOTPC, R_386_NONE, R_386_PC8,
    R_386_PC16, R_386_PC32, R_386_PLT32, R_386_SIZE32, R_386_TLS_DESC_CALL, R_386_TLS_GD, R_386_TLS_GD_32,
    R_386_TLS_GOTDESC, R_386_TLS_GOTIE, R_386_TLS_IE, R_386_TLS_IE_32, R_386_TLS_LDM, R_386_TLS_LDM_32,
    R_386_TLS_LDO_32, R_386_TLS_LE, R_386_TLS_LE_32,
};

fn check_range(v: i64, bits: u32, signed: bool, lld: bool) -> bool {
    if signed {
        let lim = 1i64 << (bits - 1);
        v >= -lim && v < lim
    } else {
        // A field that a linker fills with an address is written unsigned,
        // but code that computes `sym - 4` and stores it in a byte is
        // relying on wrapping; accept either reading of the bits.
        let lim = 1i64 << bits;
        v >= if lld { -(lim >> 1) } else { -lim } && v < lim
    }
}

/// `v` read as the 32-bit quantity it is: an ELF32 symbol arrives
/// zero-extended, so an absolute symbol of -2 is 0xfffffffe, which a 16-
/// or 8-bit field holds as GNU ld and lld write it.
fn wrap32(v: i64) -> i64 {
    i64::from(v as i32)
}

/// Values used to apply one i386 relocation.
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
    /// The start of this module's TLS block, what a DTP offset counts from.
    pub tls_base: i64,
    pub got: i64,
    pub got_slot: Option<u64>,
    /// An executable: a TLS descriptor sequence is relaxed.
    pub relax_desc: bool,
    pub lld: bool,
}

pub fn apply(dst: &mut [u8], input: ApplyInput, err: &dyn Fn(&str) -> anyhow::Error) -> Result<()> {
    let ApplyInput {
        offset: off,
        rtype,
        symbol: s,
        addend: a,
        place: p,
        thread_pointer: tp,
        tls_base,
        got,
        got_slot,
        relax_desc,
        lld,
    } = input;
    // Every arm writes at most four bytes; the narrow ones check their own
    // width below.
    if off + 4 > dst.len() && off + width(rtype) > dst.len() {
        return Err(err("has out-of-bounds offset"));
    }
    let slot = |what: &str| -> Result<i64> {
        got_slot.map(|v| v as i64).ok_or_else(|| err(&format!("{what} without a GOT slot")))
    };
    match rtype {
        R_386_NONE => {}
        R_386_32 => Le::put_at::<u32>(dst, off, (s + a) as u32),
        // A PC-relative field on i386 holds the displacement from the END of
        // the instruction; the assembler puts that adjustment (usually -4) in
        // the field, and widening carried it here as the addend. Addresses
        // wrap at 4 GiB, so every displacement reaches: none overflows (GNU
        // ld and lld check none).
        R_386_PC32 | R_386_PLT32 => Le::put_at::<u32>(dst, off, (s + a - p) as u32),
        R_386_16 => {
            let v = wrap32(s + a);
            if !check_range(v, 16, false, lld) {
                return Err(err("out of range for R_386_16"));
            }
            dst[off..off + 2].copy_from_slice(&(v as u16).to_le_bytes());
        }
        // Wrapped within GNU ld's bitfield range, which lld also takes
        // (Y6-5), but refused outside it, as both do.
        R_386_PC16 => {
            let v = wrap32(s + a - p);
            if !(-0x1_0000..0x1_0000).contains(&v) {
                return Err(err("out of range for R_386_PC16"));
            }
            dst[off..off + 2].copy_from_slice(&(v as i16).to_le_bytes());
        }
        R_386_8 => {
            let v = wrap32(s + a);
            if !check_range(v, 8, false, lld) {
                return Err(err("out of range for R_386_8"));
            }
            dst[off] = v as u8;
        }
        R_386_PC8 => {
            let v = wrap32(s + a - p);
            if !check_range(v, 8, true, lld) {
                return Err(err("out of range for R_386_PC8"));
            }
            dst[off] = v as i8 as u8;
        }
        // The GOT's own address, relative to the place: how PIC code loads
        // %ebx with the GOT base.
        R_386_GOTPC => Le::put_at::<u32>(dst, off, (got + a - p) as u32),
        // A symbol's distance from the GOT base, which is how PIC code
        // reaches its own data once %ebx holds that base.
        R_386_GOTOFF => Le::put_at::<u32>(dst, off, (s + a - got) as u32),
        // The offset of the symbol's GOT slot from the GOT base, or, with
        // no base register in the instruction, the slot's own address (the
        // scan refuses that form in a PIC image).
        R_386_GOT32 | R_386_GOT32X => {
            let base = if bald_elf_i386::got32_has_base(dst, off as u64) { got } else { 0 };
            let v = slot("R_386_GOT32")? - base + a;
            Le::put_at::<u32>(dst, off, v as u32);
        }
        // Local-exec TLS: the variable's offset from the thread pointer,
        // which on i386 (variant 2) is negative (`@ntpoff`), or that offset
        // negated, for code that subtracts it from the thread pointer
        // (`@tpoff`).
        R_386_TLS_LE => Le::put_at::<u32>(dst, off, (s + a - tp) as u32),
        R_386_TLS_LE_32 => Le::put_at::<u32>(dst, off, (tp - s + a) as u32),
        // Local-dynamic offset within this module's TLS block. i386 keeps
        // every local-dynamic sequence, so this is always the DTP offset.
        R_386_TLS_LDO_32 => Le::put_at::<u32>(dst, off, (s + a - tls_base) as u32),
        // Initial-exec: the code loads the TP-relative offset out of a GOT
        // slot. `_32` spells the slot's offset from the GOT base, the plain
        // form its absolute address.
        R_386_TLS_GOTIE | R_386_TLS_IE_32 if got_slot.is_none() => {
            let modrm = desc_lea_operand(dst, off).ok_or_else(|| err("is not in a movl, addl or subl TLS load"))?;
            let sub = dst[off - 2] == 0x2b;
            dst[off - 2] = if dst[off - 2] == 0x8b { 0xc7 } else { 0x81 };
            dst[off - 1] = (if sub { 0xe8 } else { 0xc0 }) | ((modrm >> 3) & 7);
            Le::put_at::<u32>(dst, off, (if rtype == R_386_TLS_IE_32 { tp - s + a } else { s + a - tp }) as u32);
        }
        R_386_TLS_IE_32 | R_386_TLS_GOTIE => {
            let v = slot("R_386_TLS_IE_32")? - got + a;
            Le::put_at::<u32>(dst, off, v as u32);
        }
        // Without a slot, an executable's own thread-local: the load of the
        // offset becomes the offset itself (local-exec), as with GNU ld.
        R_386_TLS_IE if got_slot.is_none() => {
            ie_to_le(dst, off).ok_or_else(|| err("is not in a movl or addl GNU ld relaxes"))?;
            Le::put_at::<u32>(dst, off, (s + a - tp) as u32);
        }
        R_386_TLS_IE => {
            let v = slot("R_386_TLS_IE")? + a;
            Le::put_at::<u32>(dst, off, v as u32);
        }
        // General and local dynamic TLS: the code loads the address of a
        // tls_index pair — as an offset from the GOT base, which %ebx holds
        // — and calls `___tls_get_addr` with it.
        R_386_TLS_GD | R_386_TLS_GD_32 | R_386_TLS_LDM | R_386_TLS_LDM_32 => {
            let v = slot("a TLS index")? - got + a;
            Le::put_at::<u32>(dst, off, v as u32);
        }
        // TLS descriptors: `leal x@tlsdesc(%reg), %eax` names the
        // descriptor's slot, and `call *x@tlscall(%eax)` calls its entry.
        R_386_TLS_GOTDESC if !relax_desc => {
            let v = slot("R_386_TLS_GOTDESC")? - got + a;
            Le::put_at::<u32>(dst, off, v as u32);
        }
        // An executable's import: the `leal` loads the TP offset from its
        // slot instead (`movl x@gotntpoff(%reg), %eax`), as in GNU ld.
        R_386_TLS_GOTDESC if lld && desc_lea(dst, off).is_some_and(|modrm| modrm & 0x38 != 0) => {
            return Err(err("TLS descriptor leal destination must be %eax"));
        }
        R_386_TLS_GOTDESC if got_slot.is_some() => {
            desc_lea(dst, off).ok_or_else(|| err("is not in a leal GNU ld relaxes"))?;
            dst[off - 2] = 0x8b;
            let v = slot("R_386_TLS_GOTDESC")? - got + a;
            Le::put_at::<u32>(dst, off, v as u32);
        }
        // An executable's own thread-local: the `leal` takes the offset
        // itself (`leal x@ntpoff, %eax`).
        R_386_TLS_GOTDESC => {
            let modrm = desc_lea(dst, off).ok_or_else(|| err("is not in a leal GNU ld relaxes"))?;
            dst[off - 1] = 0x05 | (modrm & 0x38);
            Le::put_at::<u32>(dst, off, (s + a - tp) as u32);
        }
        // The call has nothing left to do: `xchg %ax, %ax`.
        R_386_TLS_DESC_CALL if relax_desc => {
            if dst.get(off..off + 2) != Some(&[0xff, 0x10]) {
                return Err(err("is not a call *(%eax) GNU ld relaxes"));
            }
            dst[off..off + 2].copy_from_slice(&[0x66, 0x90]);
        }
        R_386_TLS_DESC_CALL => {}
        // The caller passes the symbol's size as S (0 under a dynamic
        // record, which leaves the addend in place for the loader).
        R_386_SIZE32 => Le::put_at::<u32>(dst, off, (s + a) as u32),
        other => {
            return Err(bald_error::unsupported(
                err(&format!("i386 relocation type {other} is not implemented")).to_string(),
            ));
        }
    }
    Ok(())
}

/// Rewrite the instruction whose `@indntpoff` field is at `off` to take an
/// immediate: `movl x@indntpoff, %eax` (a1), `movl x@indntpoff, %reg`
/// (8b /r) or `addl x@indntpoff, %reg` (03 /r) become `movl $x, %eax` (b8),
/// `movl $x, %reg` (c7 /0) and `addl $x, %reg` (81 /0), of the same length.
fn ie_to_le(dst: &mut [u8], off: usize) -> Option<()> {
    if off >= 1 && dst[off - 1] == 0xa1 {
        dst[off - 1] = 0xb8;
        return Some(());
    }
    let (opcode, modrm) = (*dst.get(off.checked_sub(2)?)?, dst[off - 1]);
    // An absolute disp32 operand: mod 00, r/m 101.
    if modrm & 0xc7 != 0x05 {
        return None;
    }
    dst[off - 2] = match opcode {
        0x8b => 0xc7,
        0x03 => 0x81,
        _ => return None,
    };
    dst[off - 1] = 0xc0 | (modrm >> 3 & 7);
    Some(())
}

fn desc_lea_operand(dst: &[u8], off: usize) -> Option<u8> {
    let (op, modrm) = (*dst.get(off.checked_sub(2)?)?, dst[off - 1]);
    (matches!(op, 0x8b | 0x03 | 0x2b) && modrm & 0xc0 == 0x80 && modrm & 7 != 4).then_some(modrm)
}

/// The ModRM byte of the `leal disp32(%reg), %reg` whose displacement is
/// at `off`, the only form of a TLS descriptor's `leal` that relaxes.
fn desc_lea(dst: &[u8], off: usize) -> Option<u8> {
    let (opcode, modrm) = (*dst.get(off.checked_sub(2)?)?, dst[off - 1]);
    (opcode == 0x8d && modrm & 0xc0 == 0x80 && modrm & 7 != 4).then_some(modrm)
}

/// How many bytes a type writes, for the bounds check on a relocation near
/// the end of a section.
fn width(rtype: u32) -> usize {
    match rtype {
        R_386_8 | R_386_PC8 => 1,
        R_386_16 | R_386_PC16 | R_386_TLS_DESC_CALL => 2,
        R_386_NONE => 0,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(rtype: u32, symbol: i64) -> ApplyInput {
        ApplyInput {
            offset: 0,
            rtype,
            symbol,
            addend: 0,
            place: 0x0804_9000,
            thread_pointer: 0,
            tls_base: 0,
            got: 0,
            got_slot: None,
            relax_desc: false,
            lld: false,
        }
    }

    /// An absolute symbol of -2 arrives as the zero-extended 0xfffffffe and
    /// still fits a 16- or 8-bit field, as GNU ld and lld write it.
    #[test]
    fn negative_absolute_symbols_fit_narrow_fields() {
        let err = |what: &str| anyhow::anyhow!("{what}");
        let mut dst = [0u8; 4];
        apply(&mut dst, input(R_386_16, 0xffff_fffe), &err).unwrap();
        assert_eq!(dst[..2], [0xfe, 0xff]);
        apply(&mut dst, input(R_386_8, 0xffff_ff80), &err).unwrap();
        assert_eq!(dst[0], 0x80);
        apply(&mut dst, input(R_386_8, 0xffff_ff00), &err).unwrap();
        assert_eq!(dst[0], 0);
        assert!(apply(&mut dst, input(R_386_8, 0xffff_feff), &err).is_err());
        apply(&mut dst, input(R_386_16, 0xffff_0000), &err).unwrap();
        assert!(apply(&mut dst, input(R_386_16, 0xfffe_ffff), &err).is_err());
        for (rtype, symbol) in [(R_386_8, 0xffff_ff7f), (R_386_16, 0xffff_7fff)] {
            let mut lld = input(rtype, symbol);
            lld.lld = true;
            assert!(apply(&mut dst, lld, &err).is_err());
            apply(&mut dst, input(rtype, symbol), &err).unwrap();
        }
        assert!(apply(&mut dst, input(R_386_16, 0x1_0000), &err).is_err());
    }

    /// R_386_PC16 takes S + A - P in -0x10000..0xffff, GNU ld's bitfield
    /// range and lld's, and wraps it into the field.
    #[test]
    fn pc16_is_bounded_to_the_bitfield_range() {
        let err = |what: &str| anyhow::anyhow!("{what}");
        let mut dst = [0u8; 4];
        let place = 0x0804_9000;
        apply(&mut dst, input(R_386_PC16, place + 0xffff), &err).unwrap();
        assert_eq!(dst[..2], [0xff, 0xff]);
        apply(&mut dst, input(R_386_PC16, place - 0x1_0000), &err).unwrap();
        assert_eq!(dst[..2], [0, 0]);
        assert!(apply(&mut dst, input(R_386_PC16, place + 0x1_0000), &err).is_err());
        assert!(apply(&mut dst, input(R_386_PC16, place - 0x1_0001), &err).is_err());
        assert!(apply(&mut dst, input(R_386_PC16, 0x1234), &err).is_err());
    }
}
