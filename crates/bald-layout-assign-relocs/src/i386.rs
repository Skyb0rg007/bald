//! Retained relocations describe the already-applied GNU GOT32X rewrite.
use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_i386::{Got32Use, got32_use};
use bald_elf_types::{R_386_32, R_386_GOTOFF, R_386_PC32, STT_GNU_IFUNC};
use bald_input_types::ObjectFile;
use bald_reloc_scan::{GF_BASE_REL, GF_DYNAMIC, GF_IFUNC, GF_INTERPOSABLE, GF_RELAXABLE};

pub fn retained(
    object: &ObjectFile<'_>,
    section: usize,
    symbol: usize,
    relocation: &Rela,
    (kind, offset, addend): (u32, u64, i64),
    (pic, suffix): (bool, bool),
    global: Option<u8>,
) -> Result<(u32, u64, i64)> {
    if global.is_some_and(|flags| flags & (GF_INTERPOSABLE | GF_RELAXABLE) == GF_INTERPOSABLE || flags & GF_IFUNC != 0)
        || object.symbols[symbol].sym_type() == STT_GNU_IFUNC
    {
        return Ok((kind, offset, addend));
    }
    let relative = global.map_or_else(
        || !object.symbols[symbol].is_abs() && !object.symbols[symbol].is_undef(),
        |flags| flags & (GF_BASE_REL | GF_DYNAMIC) != 0,
    );
    Ok(match got32_use(object.section_bytes(section)?, relocation.r_offset, pic && relative, kind, addend) {
        Got32Use::Slot => (kind, offset, addend),
        Got32Use::Lea => (R_386_GOTOFF, offset, addend),
        Got32Use::Immediate => (R_386_32, offset, addend),
        Got32Use::Call => (R_386_PC32, offset - u64::from(suffix), -4),
        Got32Use::Jump => (R_386_PC32, offset - 1, -4),
    })
}
