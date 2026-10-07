//! The ppc64 ELF numbers that input loading needs, kept apart from
//! `bald-elf-ppc64` so that editing that crate does not rebuild the loader.

/// e_flags bits naming the ABI version: 1 is ELFv1, 2 ELFv2, 0 unspecified
/// (assembler output that uses no ABI-dependent feature).
pub const EF_PPC64_ABI: u32 = 3;
pub const R_PPC64_ADDR64: u32 = 38;
pub const R_PPC64_TOC: u32 = 51;
