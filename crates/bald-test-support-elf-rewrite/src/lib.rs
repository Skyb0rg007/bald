//! Complete ELF images for symbol and relocation rewriting checks, and
//! relocation retyping for assembler-made fixtures.
use bald_binary_read::endian::Endian;
use bald_elf_section_table::{format::Format, write_shdr};
use bald_elf_types::{
    SHF_ALLOC, SHF_EXECINSTR, SHT_NULL, SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB,
};

pub fn fixture(
    is64: bool,
    endian: Endian,
    rela: bool,
    relocations: usize,
    debug_size: usize,
) -> Vec<u8> {
    let format = Format { endian, is64 };
    let word = format.word_size();
    let symbol_size = if is64 { 24 } else { 16 };
    let entry_size = word * if rela { 3 } else { 2 };
    let mut symbols = vec![0; symbol_size * 513];
    for i in 1..513 {
        let start = i * symbol_size;
        let (info, section) = if is64 { (4, 6) } else { (12, 14) };
        symbols[start + info] = 3; // STT_SECTION, local.
        symbols[start + section..start + section + 2]
            .copy_from_slice(&endian.bytes16(if i % 2 == 0 { 1 } else { 2 }));
    }
    let mut relocs = Vec::with_capacity(relocations * entry_size);
    for i in 0..relocations {
        format.append_word(&mut relocs, 0).unwrap();
        let info = (((i % 513) as u64) << if is64 { 32 } else { 8 }) | 1;
        format.append_word(&mut relocs, info).unwrap();
        if rela {
            format.append_word(&mut relocs, 0).unwrap();
        }
    }
    let names = [
        "",
        ".text",
        ".debug_info",
        ".symtab",
        ".strtab",
        if rela { ".rela.text" } else { ".rel.text" },
        ".shstrtab",
    ];
    let mut name_offsets = Vec::new();
    let mut strings = Vec::new();
    for name in names {
        name_offsets.push(strings.len() as u32);
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    let mut state = 0x123456789abcdef0u64;
    let debug = (0..debug_size)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    let bodies = [
        vec![],
        vec![0x90; 16],
        debug,
        symbols,
        vec![0],
        relocs,
        strings,
    ];
    let mut out = vec![0; format.ehdr_size()];
    out[..4].copy_from_slice(b"\x7fELF");
    out[4] = if is64 { 2 } else { 1 };
    out[5] = if endian == Endian::Little { 1 } else { 2 };
    out[6] = 1;
    out[16..18].copy_from_slice(&endian.bytes16(1)); // ET_REL.
    let machine = match (is64, endian) {
        (false, Endian::Little) => 3,
        (true, Endian::Little) => 62,
        (false, Endian::Big) => 20,
        (true, Endian::Big) => 21,
    };
    out[18..20].copy_from_slice(&endian.bytes16(machine));
    out[20..24].copy_from_slice(&endian.bytes32(1));
    let ehsize = if is64 { 52 } else { 40 };
    out[ehsize..ehsize + 2].copy_from_slice(&endian.bytes16(format.ehdr_size() as u16));
    let phsize = format.shnum_at() - 6;
    out[phsize..phsize + 2].copy_from_slice(&endian.bytes16(format.phdr_size() as u16));
    let shsize = format.shnum_at() - 2;
    out[shsize..shsize + 2].copy_from_slice(&endian.bytes16(format.shdr_size() as u16));
    let mut offsets = vec![0];
    for body in &bodies[1..] {
        out.resize(out.len().next_multiple_of(word), 0);
        offsets.push(out.len() as u64);
        out.extend_from_slice(body);
    }
    out.resize(out.len().next_multiple_of(word), 0);
    let shoff = out.len() as u64;
    for i in 0..bodies.len() {
        let (kind, flags, link, info, align, entry) = match i {
            0 => (SHT_NULL, 0, 0, 0, 0, 0),
            1 => (SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0, 0, 4, 0),
            2 => (SHT_PROGBITS, 0, 0, 0, 1, 0),
            3 => (SHT_SYMTAB, 0, 4, 513, word as u64, symbol_size as u64),
            5 => (
                if rela { SHT_RELA } else { SHT_REL },
                0,
                3,
                1,
                word as u64,
                entry_size as u64,
            ),
            _ => (SHT_STRTAB, 0, 0, 0, 1, 0),
        };
        write_shdr(
            format,
            &mut out,
            name_offsets[i],
            kind,
            flags,
            0,
            offsets[i],
            bodies[i].len() as u64,
            link,
            info,
            align,
            entry,
        )
        .unwrap();
    }
    format
        .patch_header(&mut out, shoff, bodies.len() as u16, 6)
        .unwrap();
    out
}

/// Rewrite relocation types in every `SHT_REL`/`SHT_RELA` table of the
/// relocatable ELF object at `object`, mapping each `(from, to)` pair.
///
/// Fixtures use this for relocations the installed assembler cannot name:
/// they emit a stand-in type it knows and retype the record here. Panics
/// unless every `from` type occurs exactly once, so a stand-in the assembler
/// dropped or duplicated cannot pass unnoticed.
pub fn retype_relocations(object: &std::path::Path, map: &[(u32, u32)]) {
    let mut bytes = std::fs::read(object).unwrap();
    let (is64, little) = (bytes[4] == 2, bytes[5] == 1);
    let read = |b: &[u8], at: usize, size: usize| {
        let mut word = [0; 8];
        if little {
            word[..size].copy_from_slice(&b[at..at + size]);
            u64::from_le_bytes(word)
        } else {
            word[8 - size..].copy_from_slice(&b[at..at + size]);
            u64::from_be_bytes(word)
        }
    };
    let word = if is64 { 8 } else { 4 };
    // e_shoff, e_shentsize, e_shnum; then sh_offset, sh_size, sh_entsize.
    let (shoff, shentsize, shnum) = if is64 { (40, 58, 60) } else { (32, 46, 48) };
    let (sh_offset, sh_size, sh_entsize) = if is64 { (24, 32, 56) } else { (16, 20, 36) };
    let shoff = read(&bytes, shoff, word) as usize;
    let shentsize = read(&bytes, shentsize, 2) as usize;
    let mut rewritten = vec![0; map.len()];
    for i in 0..read(&bytes, shnum, 2) as usize {
        let h = shoff + shentsize * i;
        if !matches!(read(&bytes, h + 4, 4) as u32, SHT_REL | SHT_RELA) {
            continue;
        }
        let offset = read(&bytes, h + sh_offset, word) as usize;
        let size = read(&bytes, h + sh_size, word) as usize;
        let step = read(&bytes, h + sh_entsize, word) as usize;
        for record in (offset..offset + size).step_by(step) {
            // ELF64 keeps the type in r_info's low 32 bits, ELF32 in its low
            // byte: the little end of the word after r_offset.
            let width = if is64 { 4 } else { 1 };
            let at = record + word + if little { 0 } else { word - width };
            let rtype = read(&bytes, at, width) as u32;
            if let Some(n) = map.iter().position(|&(from, _)| from == rtype) {
                let to = map[n].1;
                assert!(width == 4 || to < 256, "ELF32 type {to} does not fit");
                let new = if little {
                    to.to_le_bytes()
                } else {
                    to.to_be_bytes()
                };
                let new = if little {
                    &new[..width]
                } else {
                    &new[4 - width..]
                };
                bytes[at..at + width].copy_from_slice(new);
                rewritten[n] += 1;
            }
        }
    }
    assert!(rewritten.iter().all(|&n| n == 1), "{map:?}: {rewritten:?}");
    std::fs::write(object, &bytes).unwrap();
}
