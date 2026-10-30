//! x86-64 relocation names for diagnostics, and the bytes each one rewrites,
//! kept out of `bald-elf-types`, whose size the targets share.

use bald_elf_types::{
    R_X86_64_8, R_X86_64_16, R_X86_64_32, R_X86_64_32S, R_X86_64_64,
    R_X86_64_CODE_4_GOTPC32_TLSDESC, R_X86_64_CODE_4_GOTPCRELX, R_X86_64_CODE_4_GOTTPOFF,
    R_X86_64_CODE_5_GOTPC32_TLSDESC, R_X86_64_CODE_5_GOTPCRELX, R_X86_64_CODE_5_GOTTPOFF,
    R_X86_64_CODE_6_GOTPC32_TLSDESC, R_X86_64_CODE_6_GOTPCRELX, R_X86_64_CODE_6_GOTTPOFF,
    R_X86_64_DTPOFF32, R_X86_64_DTPOFF64, R_X86_64_GOT32, R_X86_64_GOT64, R_X86_64_GOTOFF64,
    R_X86_64_GOTPC32, R_X86_64_GOTPC32_TLSDESC, R_X86_64_GOTPC64, R_X86_64_GOTPCREL,
    R_X86_64_GOTPCREL64, R_X86_64_GOTPCRELX, R_X86_64_GOTPLT64, R_X86_64_GOTTPOFF, R_X86_64_NONE,
    R_X86_64_PC8, R_X86_64_PC16, R_X86_64_PC32, R_X86_64_PC64, R_X86_64_PLT32, R_X86_64_PLTOFF64,
    R_X86_64_REX_GOTPCRELX, R_X86_64_SIZE32, R_X86_64_SIZE64, R_X86_64_TLSDESC_CALL,
    R_X86_64_TLSGD, R_X86_64_TLSLD, R_X86_64_TPOFF32, R_X86_64_TPOFF64,
};

/// An x86-64 relocation's name.
pub fn rtype_name(rtype: u32) -> String {
    #[rustfmt::skip]
    const NAMES: bald_indexed_names::IndexedNames<42> =
        bald_indexed_names::IndexedNames::new(concat!(
            "R_X86_64_NONE\0", "R_X86_64_64\0", "R_X86_64_PC32\0",
            "R_X86_64_GOT32\0", "R_X86_64_PLT32\0", "R_X86_64_GOTPCREL\0",
            "R_X86_64_32\0", "R_X86_64_32S\0", "R_X86_64_16\0",
            "R_X86_64_PC16\0", "R_X86_64_8\0", "R_X86_64_PC8\0",
            "R_X86_64_PC64\0", "R_X86_64_GOTPC32\0", "R_X86_64_GOTOFF64\0",
            "R_X86_64_GOT64\0", "R_X86_64_GOTPC64\0", "R_X86_64_GOTPCREL64\0",
            "R_X86_64_GOTPLT64\0", "R_X86_64_PLTOFF64\0", "R_X86_64_SIZE32\0",
            "R_X86_64_SIZE64\0", "R_X86_64_GOTPCRELX\0", "R_X86_64_REX_GOTPCRELX\0",
            "R_X86_64_CODE_4_GOTPCRELX\0", "R_X86_64_CODE_4_GOTTPOFF\0", "R_X86_64_CODE_4_GOTPC32_TLSDESC\0",
            "R_X86_64_CODE_5_GOTPCRELX\0", "R_X86_64_CODE_5_GOTTPOFF\0", "R_X86_64_CODE_5_GOTPC32_TLSDESC\0",
            "R_X86_64_CODE_6_GOTPCRELX\0", "R_X86_64_CODE_6_GOTTPOFF\0", "R_X86_64_CODE_6_GOTPC32_TLSDESC\0",
            "R_X86_64_DTPOFF64\0", "R_X86_64_TPOFF64\0", "R_X86_64_TLSGD\0",
            "R_X86_64_TLSLD\0", "R_X86_64_DTPOFF32\0", "R_X86_64_GOTTPOFF\0",
            "R_X86_64_TPOFF32\0", "R_X86_64_GOTPC32_TLSDESC\0", "R_X86_64_TLSDESC_CALL\0",
        ));
    let ordinal = match rtype {
        R_X86_64_NONE => 0,
        R_X86_64_64 => 1,
        R_X86_64_PC32 => 2,
        R_X86_64_GOT32 => 3,
        R_X86_64_PLT32 => 4,
        R_X86_64_GOTPCREL => 5,
        R_X86_64_32 => 6,
        R_X86_64_32S => 7,
        R_X86_64_16 => 8,
        R_X86_64_PC16 => 9,
        R_X86_64_8 => 10,
        R_X86_64_PC8 => 11,
        R_X86_64_PC64 => 12,
        R_X86_64_GOTPC32 => 13,
        R_X86_64_GOTOFF64 => 14,
        R_X86_64_GOT64 => 15,
        R_X86_64_GOTPC64 => 16,
        R_X86_64_GOTPCREL64 => 17,
        R_X86_64_GOTPLT64 => 18,
        R_X86_64_PLTOFF64 => 19,
        R_X86_64_SIZE32 => 20,
        R_X86_64_SIZE64 => 21,
        R_X86_64_GOTPCRELX => 22,
        R_X86_64_REX_GOTPCRELX => 23,
        R_X86_64_CODE_4_GOTPCRELX => 24,
        R_X86_64_CODE_4_GOTTPOFF => 25,
        R_X86_64_CODE_4_GOTPC32_TLSDESC => 26,
        R_X86_64_CODE_5_GOTPCRELX => 27,
        R_X86_64_CODE_5_GOTTPOFF => 28,
        R_X86_64_CODE_5_GOTPC32_TLSDESC => 29,
        R_X86_64_CODE_6_GOTPCRELX => 30,
        R_X86_64_CODE_6_GOTTPOFF => 31,
        R_X86_64_CODE_6_GOTPC32_TLSDESC => 32,
        R_X86_64_DTPOFF64 => 33,
        R_X86_64_TPOFF64 => 34,
        R_X86_64_TLSGD => 35,
        R_X86_64_TLSLD => 36,
        R_X86_64_DTPOFF32 => 37,
        R_X86_64_GOTTPOFF => 38,
        R_X86_64_TPOFF32 => 39,
        R_X86_64_GOTPC32_TLSDESC => 40,
        R_X86_64_TLSDESC_CALL => 41,
        n => return format!("R_X86_64_<{n}>"),
    };
    NAMES
        .get(ordinal)
        .map_or_else(|| format!("R_X86_64_<{rtype}>"), str::to_owned)
}

/// The bytes of an allocated section at `at..` that applying `rtype` reads
/// or rewrites: its field, a GOT load's whole instruction (relaxation reads
/// and rewrites the prefix, opcode and ModRM, or a direct call's NOP pad),
/// or for TLS and any other type the surrounding sequence. `None` for a
/// relocation that writes nothing.
#[inline]
pub fn patch_window(rtype: u32, at: usize, len: usize) -> Option<(usize, usize)> {
    let (before, after) = match rtype {
        R_X86_64_NONE => return None,
        R_X86_64_PC32 | R_X86_64_PLT32 | R_X86_64_32 | R_X86_64_32S | R_X86_64_SIZE32 => (0, 4),
        R_X86_64_64 | R_X86_64_PC64 | R_X86_64_SIZE64 => (0, 8),
        R_X86_64_GOTPCREL
        | R_X86_64_GOTPCRELX
        | R_X86_64_REX_GOTPCRELX
        | R_X86_64_CODE_4_GOTPCRELX => (4, 4),
        R_X86_64_CODE_5_GOTPCRELX => (5, 4),
        R_X86_64_CODE_6_GOTPCRELX => (6, 4),
        _ => (8, 16),
    };
    Some((
        at.saturating_sub(before).min(len),
        at.saturating_add(after).min(len),
    ))
}
