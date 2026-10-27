//! Motorola 68000 family (EM_68K, big-endian ELFCLASS32, RELA) definitions:
//! relocation numbers and names from the psABI
//! (<https://github.com/rui314/psabi/blob/main/m68k.pdf>), and the header
//! flags m68k-linux-gnu objects carry.
//!
//! Every static relocation is one of eleven operations at one of three
//! widths, and the numbering says which: types 1–18 and 25–39 come in
//! 32/16/8-bit triples. [`classify`] decodes that once for the scan, the
//! writer and ICF.

pub const R_68K_NONE: u32 = 0;
pub const R_68K_32: u32 = 1;
pub const R_68K_16: u32 = 2;
pub const R_68K_8: u32 = 3;
pub const R_68K_PC32: u32 = 4;
pub const R_68K_PC8: u32 = 6;
/// PC-relative GOT entry. Code names only `_GLOBAL_OFFSET_TABLE_` with it,
/// which makes it the GOT's own address.
pub const R_68K_GOT32: u32 = 7;
/// A GOT slot's offset from the GOT base.
pub const R_68K_GOT32O: u32 = 10;
pub const R_68K_GOT16O: u32 = 11;
pub const R_68K_PLT8O: u32 = 18;
pub const R_68K_COPY: u32 = 19;
pub const R_68K_GLOB_DAT: u32 = 20;
pub const R_68K_JMP_SLOT: u32 = 21;
pub const R_68K_RELATIVE: u32 = 22;
pub const R_68K_TLS_LDO32: u32 = 31;
pub const R_68K_TLS_LDO16: u32 = 32;
pub const R_68K_TLS_IE32: u32 = 34;
pub const R_68K_TLS_LE16: u32 = 38;
pub const R_68K_TLS_LE8: u32 = 39;
pub const R_68K_TLS_DTPMOD32: u32 = 40;
pub const R_68K_TLS_DTPREL32: u32 = 41;
pub const R_68K_TLS_TPREL32: u32 = 42;

/// Where the thread pointer sits past the start of the executable's TLS
/// block, and the bias of a DTP-relative offset: glibc's TLS_TCB_OFFSET and
/// TLS_DTV_OFFSET, chosen so 16-bit signed displacements reach 64 KiB.
pub const TP_OFFSET: u64 = 0x7000;
pub const DTP_OFFSET: u64 = 0x8000;

/// The symbol whose GOT32/16/8 reference means the GOT's own address rather
/// than a slot: `lea (_GLOBAL_OFFSET_TABLE_@GOTPC, %pc), %a5` opens every
/// PIC function.
pub const GOT_SYMBOL: &[u8] = b"_GLOBAL_OFFSET_TABLE_";

/// The operation a static relocation performs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    /// S + A.
    Abs,
    /// S + A - P.
    Pc,
    /// GOT + A - P against `_GLOBAL_OFFSET_TABLE_`; GOT + G + A - P
    /// otherwise, as GNU ld reads it.
    GotPc,
    /// G + A: the slot's offset from the GOT base.
    GotOff,
    /// L + A - P: a call, through the PLT entry when there is one.
    Plt,
    /// L + A - GOT.
    PltOff,
    /// The tls_index pair's offset from the GOT base.
    TlsGd,
    /// The module's tls_index pair's offset from the GOT base.
    TlsLdm,
    /// S + A - DTP.
    TlsLdo,
    /// The TP-offset slot's offset from the GOT base.
    TlsIe,
    /// S + A - TP.
    TlsLe,
}

/// A relocation's operation and field width in bytes; `None` for NONE, the
/// dynamic types, the vtable markers and anything unknown.
pub const fn classify(rtype: u32) -> Option<(Op, usize)> {
    const WIDTH: [usize; 3] = [4, 2, 1];
    let (op, first) = match rtype {
        1..=3 => (Op::Abs, 1),
        4..=6 => (Op::Pc, 4),
        7..=9 => (Op::GotPc, 7),
        10..=12 => (Op::GotOff, 10),
        13..=15 => (Op::Plt, 13),
        16..=18 => (Op::PltOff, 16),
        25..=27 => (Op::TlsGd, 25),
        28..=30 => (Op::TlsLdm, 28),
        31..=33 => (Op::TlsLdo, 31),
        34..=36 => (Op::TlsIe, 34),
        37..=39 => (Op::TlsLe, 37),
        _ => return None,
    };
    Some((op, WIDTH[(rtype - first) as usize]))
}

/// The field ICF may ignore: every m68k relocation replaces its whole field.
pub const fn icf_field(rtype: u32) -> (usize, u64) {
    match classify(rtype) {
        Some((_, width)) => (width, 0),
        None => (0, 0),
    }
}

/// An m68k relocation's name, as binutils prints it.
pub fn rtype_name(rtype: u32) -> String {
    const NAMES: bald_indexed_names::IndexedNames<43> =
        bald_indexed_names::IndexedNames::new(concat!(
            "R_68K_NONE\0",
            "R_68K_32\0",
            "R_68K_16\0",
            "R_68K_8\0",
            "R_68K_PC32\0",
            "R_68K_PC16\0",
            "R_68K_PC8\0",
            "R_68K_GOT32\0",
            "R_68K_GOT16\0",
            "R_68K_GOT8\0",
            "R_68K_GOT32O\0",
            "R_68K_GOT16O\0",
            "R_68K_GOT8O\0",
            "R_68K_PLT32\0",
            "R_68K_PLT16\0",
            "R_68K_PLT8\0",
            "R_68K_PLT32O\0",
            "R_68K_PLT16O\0",
            "R_68K_PLT8O\0",
            "R_68K_COPY\0",
            "R_68K_GLOB_DAT\0",
            "R_68K_JMP_SLOT\0",
            "R_68K_RELATIVE\0",
            "R_68K_GNU_VTINHERIT\0",
            "R_68K_GNU_VTENTRY\0",
            "R_68K_TLS_GD32\0",
            "R_68K_TLS_GD16\0",
            "R_68K_TLS_GD8\0",
            "R_68K_TLS_LDM32\0",
            "R_68K_TLS_LDM16\0",
            "R_68K_TLS_LDM8\0",
            "R_68K_TLS_LDO32\0",
            "R_68K_TLS_LDO16\0",
            "R_68K_TLS_LDO8\0",
            "R_68K_TLS_IE32\0",
            "R_68K_TLS_IE16\0",
            "R_68K_TLS_IE8\0",
            "R_68K_TLS_LE32\0",
            "R_68K_TLS_LE16\0",
            "R_68K_TLS_LE8\0",
            "R_68K_TLS_DTPMOD32\0",
            "R_68K_TLS_DTPREL32\0",
            "R_68K_TLS_TPREL32\0",
        ));
    NAMES
        .get(rtype as usize)
        .map_or_else(|| format!("R_68K_<{rtype}>"), str::to_owned)
}

/// Merge the objects' e_flags. m68k-linux-gnu code (68020 and up) says 0,
/// which GNU ld treats as "no particular variant": the output names the one
/// variant the other inputs name (68000, CPU32 or a ColdFire ISA). bfd
/// merges ColdFire feature sets further; inputs naming two different
/// variants are refused here rather than given a guessed union.
pub fn merge_eflags(flags: impl IntoIterator<Item = u32>) -> Result<u32, String> {
    let mut merged = 0;
    for flag in flags {
        if flag == 0 || flag == merged {
            continue;
        }
        if merged != 0 {
            return Err(format!(
                "m68k processor variants {merged:#x} and {flag:#x} in e_flags cannot be \
                 linked together"
            ));
        }
        merged = flag;
    }
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triples_decode_by_number() {
        assert_eq!(classify(R_68K_32), Some((Op::Abs, 4)));
        assert_eq!(classify(R_68K_PC8), Some((Op::Pc, 1)));
        assert_eq!(classify(R_68K_GOT16O), Some((Op::GotOff, 2)));
        assert_eq!(classify(R_68K_PLT8O), Some((Op::PltOff, 1)));
        assert_eq!(classify(R_68K_TLS_LDO16), Some((Op::TlsLdo, 2)));
        assert_eq!(classify(R_68K_TLS_LE8), Some((Op::TlsLe, 1)));
        assert_eq!(classify(R_68K_COPY), None);
        assert_eq!(classify(R_68K_TLS_TPREL32), None);
        assert_eq!(rtype_name(R_68K_TLS_IE32), "R_68K_TLS_IE32");
        assert_eq!(rtype_name(R_68K_GOT32O), "R_68K_GOT32O");
        assert_eq!(rtype_name(99), "R_68K_<99>");
    }

    #[test]
    fn merges_like_gnu_ld() {
        assert_eq!(merge_eflags([]), Ok(0));
        assert_eq!(merge_eflags([0, 0x0100_0000]), Ok(0x0100_0000));
        assert_eq!(merge_eflags([0x0081_0000, 0, 0x0081_0000]), Ok(0x0081_0000));
        assert!(merge_eflags([0x0100_0000, 0x0081_0000]).is_err());
    }
}
