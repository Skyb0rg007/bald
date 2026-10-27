//! s390x (IBM z/Architecture, 64-bit) ELF definitions: relocation numbers
//! and their names, from the psABI (<https://github.com/IBM/s390x-abi>).
//! The dynamic relocations the target-neutral machinery names are in
//! `bald-elf-types`.
//!
//! A `DBL` relocation stores its PC-relative value halved: s390x
//! instructions are halfword-aligned, so branch and `larl` offsets count
//! halfwords.

use bald_elf_types::{
    R_390_64, R_390_COPY, R_390_GLOB_DAT, R_390_IRELATIVE, R_390_JMP_SLOT, R_390_RELATIVE,
    R_390_TLS_DTPMOD, R_390_TLS_DTPOFF, R_390_TLS_TPOFF,
};

pub const R_390_NONE: u32 = 0;
pub const R_390_8: u32 = 1;
pub const R_390_12: u32 = 2;
pub const R_390_16: u32 = 3;
pub const R_390_32: u32 = 4;
pub const R_390_PC32: u32 = 5;
pub const R_390_GOT12: u32 = 6;
pub const R_390_GOT32: u32 = 7;
pub const R_390_PLT32: u32 = 8;
pub const R_390_GOTOFF32: u32 = 13;
pub const R_390_GOTPC: u32 = 14;
pub const R_390_GOT16: u32 = 15;
pub const R_390_PC16: u32 = 16;
pub const R_390_PC16DBL: u32 = 17;
pub const R_390_PLT16DBL: u32 = 18;
pub const R_390_PC32DBL: u32 = 19;
pub const R_390_PLT32DBL: u32 = 20;
pub const R_390_GOTPCDBL: u32 = 21;
pub const R_390_PC64: u32 = 23;
pub const R_390_GOT64: u32 = 24;
pub const R_390_PLT64: u32 = 25;
pub const R_390_GOTENT: u32 = 26;
pub const R_390_GOTOFF16: u32 = 27;
pub const R_390_GOTOFF64: u32 = 28;
pub const R_390_GOTPLT12: u32 = 29;
pub const R_390_GOTPLT16: u32 = 30;
pub const R_390_GOTPLT32: u32 = 31;
pub const R_390_GOTPLT64: u32 = 32;
pub const R_390_GOTPLTENT: u32 = 33;
pub const R_390_PLTOFF16: u32 = 34;
pub const R_390_PLTOFF32: u32 = 35;
pub const R_390_PLTOFF64: u32 = 36;
/// Marks the load of an initial-exec sequence; carries no value.
pub const R_390_TLS_LOAD: u32 = 37;
/// Marks the `brasl %r14,__tls_get_offset` of a general-dynamic sequence.
pub const R_390_TLS_GDCALL: u32 = 38;
/// Marks the `brasl %r14,__tls_get_offset` of a local-dynamic sequence.
pub const R_390_TLS_LDCALL: u32 = 39;
pub const R_390_TLS_GD32: u32 = 40;
pub const R_390_TLS_GD64: u32 = 41;
pub const R_390_TLS_GOTIE12: u32 = 42;
pub const R_390_TLS_GOTIE32: u32 = 43;
pub const R_390_TLS_GOTIE64: u32 = 44;
pub const R_390_TLS_LDM32: u32 = 45;
pub const R_390_TLS_LDM64: u32 = 46;
pub const R_390_TLS_IE32: u32 = 47;
pub const R_390_TLS_IE64: u32 = 48;
pub const R_390_TLS_IEENT: u32 = 49;
pub const R_390_TLS_LE32: u32 = 50;
pub const R_390_TLS_LE64: u32 = 51;
pub const R_390_TLS_LDO32: u32 = 52;
pub const R_390_TLS_LDO64: u32 = 53;
pub const R_390_20: u32 = 57;
pub const R_390_GOT20: u32 = 58;
pub const R_390_GOTPLT20: u32 = 59;
pub const R_390_TLS_GOTIE20: u32 = 60;
pub const R_390_PC12DBL: u32 = 62;
pub const R_390_PLT12DBL: u32 = 63;
pub const R_390_PC24DBL: u32 = 64;
pub const R_390_PLT24DBL: u32 = 65;

/// An s390x relocation's name, for diagnostics.
pub fn rtype_name(rtype: u32) -> String {
    const NAMES: bald_indexed_names::IndexedNames<66> =
        bald_indexed_names::IndexedNames::new(concat!(
            "R_390_NONE\0",
            "R_390_8\0",
            "R_390_12\0",
            "R_390_16\0",
            "R_390_32\0",
            "R_390_PC32\0",
            "R_390_GOT12\0",
            "R_390_GOT32\0",
            "R_390_PLT32\0",
            "R_390_COPY\0",
            "R_390_GLOB_DAT\0",
            "R_390_JMP_SLOT\0",
            "R_390_RELATIVE\0",
            "R_390_GOTOFF32\0",
            "R_390_GOTPC\0",
            "R_390_GOT16\0",
            "R_390_PC16\0",
            "R_390_PC16DBL\0",
            "R_390_PLT16DBL\0",
            "R_390_PC32DBL\0",
            "R_390_PLT32DBL\0",
            "R_390_GOTPCDBL\0",
            "R_390_64\0",
            "R_390_PC64\0",
            "R_390_GOT64\0",
            "R_390_PLT64\0",
            "R_390_GOTENT\0",
            "R_390_GOTOFF16\0",
            "R_390_GOTOFF64\0",
            "R_390_GOTPLT12\0",
            "R_390_GOTPLT16\0",
            "R_390_GOTPLT32\0",
            "R_390_GOTPLT64\0",
            "R_390_GOTPLTENT\0",
            "R_390_PLTOFF16\0",
            "R_390_PLTOFF32\0",
            "R_390_PLTOFF64\0",
            "R_390_TLS_LOAD\0",
            "R_390_TLS_GDCALL\0",
            "R_390_TLS_LDCALL\0",
            "R_390_TLS_GD32\0",
            "R_390_TLS_GD64\0",
            "R_390_TLS_GOTIE12\0",
            "R_390_TLS_GOTIE32\0",
            "R_390_TLS_GOTIE64\0",
            "R_390_TLS_LDM32\0",
            "R_390_TLS_LDM64\0",
            "R_390_TLS_IE32\0",
            "R_390_TLS_IE64\0",
            "R_390_TLS_IEENT\0",
            "R_390_TLS_LE32\0",
            "R_390_TLS_LE64\0",
            "R_390_TLS_LDO32\0",
            "R_390_TLS_LDO64\0",
            "R_390_TLS_DTPMOD\0",
            "R_390_TLS_DTPOFF\0",
            "R_390_TLS_TPOFF\0",
            "R_390_20\0",
            "R_390_GOT20\0",
            "R_390_GOTPLT20\0",
            "R_390_TLS_GOTIE20\0",
            "R_390_IRELATIVE\0",
            "R_390_PC12DBL\0",
            "R_390_PLT12DBL\0",
            "R_390_PC24DBL\0",
            "R_390_PLT24DBL\0",
        ));
    NAMES
        .get(rtype as usize)
        .map_or_else(|| format!("R_390_<{rtype}>"), str::to_string)
}

// The table above is indexed by number; pin the entries shared with
// bald-elf-types so a renumbering there cannot silently misname them.
const _: () = {
    assert!(R_390_COPY == 9 && R_390_GLOB_DAT == 10 && R_390_JMP_SLOT == 11);
    assert!(R_390_RELATIVE == 12 && R_390_64 == 22 && R_390_IRELATIVE == 61);
    assert!(R_390_TLS_DTPMOD == 54 && R_390_TLS_DTPOFF == 55 && R_390_TLS_TPOFF == 56);
};

/// ICF's view of a relocated field: its width and the mask of the bits
/// relocation leaves alone (as a big-endian value). The 12- and 20-bit
/// displacement forms keep their opcode and register nibbles; everything
/// else is overwritten whole.
pub fn icf_field(kind: u32) -> (usize, u64) {
    match kind {
        R_390_8 => (1, 0),
        R_390_12 | R_390_GOT12 | R_390_GOTPLT12 | R_390_PC12DBL | R_390_PLT12DBL => (2, 0xf000),
        R_390_20 | R_390_GOT20 | R_390_GOTPLT20 | R_390_TLS_GOTIE20 => (4, 0xf000_00ff),
        // The 24-bit field fills the last three bytes of `bprp`.
        R_390_PC24DBL | R_390_PLT24DBL => (3, 0),
        R_390_16 | R_390_PC16 | R_390_PC16DBL | R_390_PLT16DBL | R_390_GOT16 | R_390_GOTPLT16
        | R_390_GOTOFF16 | R_390_PLTOFF16 => (2, 0),
        R_390_32 | R_390_PLT32 | R_390_PC32 | R_390_PC32DBL | R_390_PLT32DBL | R_390_GOT32
        | R_390_GOTPLT32 | R_390_GOTOFF32 | R_390_PLTOFF32 | R_390_GOTPCDBL | R_390_GOTENT
        | R_390_GOTPLTENT | R_390_TLS_LE32 | R_390_TLS_IEENT | R_390_TLS_GD32 | R_390_TLS_LDM32
        | R_390_TLS_LDO32 | R_390_TLS_GOTIE32 | R_390_TLS_IE32 => (4, 0),
        R_390_64 | R_390_PC64 | R_390_PLT64 | R_390_GOT64 | R_390_GOTPLT64 | R_390_GOTOFF64
        | R_390_PLTOFF64 | R_390_GOTPC | R_390_TLS_LE64 | R_390_TLS_GD64 | R_390_TLS_LDM64
        | R_390_TLS_LDO64 | R_390_TLS_GOTIE64 | R_390_TLS_IE64 => (8, 0),
        // The whole `brasl` a general- or local-dynamic call relaxes.
        R_390_TLS_GDCALL | R_390_TLS_LDCALL => (6, 0),
        _ => (0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_numbering() {
        assert_eq!(rtype_name(R_390_PC32DBL), "R_390_PC32DBL");
        assert_eq!(rtype_name(R_390_TLS_GOTIE20), "R_390_TLS_GOTIE20");
        assert_eq!(rtype_name(R_390_PLT24DBL), "R_390_PLT24DBL");
        assert_eq!(rtype_name(99), "R_390_<99>");
    }
}
