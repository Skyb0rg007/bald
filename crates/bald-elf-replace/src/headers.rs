//! The section header table after a re-placing patch, the non-loaded tables
//! it points to, and the ELF header fields that name them.

use crate::Writes;
use crate::layout;
use crate::symtab::Symbols;
use crate::tables::Tables;
use bald_elf_replace_elf::{SECTION_SIZE, Section};
use bald_elf_replace_image::Image;
use bald_elf_replace_state::{Region, State};
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHN_LORESERVE, SHT_PROGBITS};

pub const AREA_NAMES: [&[u8]; 3] = [b".bald.text", b".bald.rodata", b".bald.data"];

pub struct Headers {
    pub build_id: Option<(u64, usize)>,
}

/// The patch segments' section indices: after the image's own sections on a
/// first patch, found by name after.
fn area_sections(image: &Image<'_>) -> [u32; 3] {
    let count = image.elf.sections.len() as u32;
    let mut indices = [count, count + 1, count + 2];
    for (n, name) in AREA_NAMES.iter().enumerate() {
        if let Some(i) = image.elf.find(name) {
            indices[n] = i as u32;
        }
    }
    indices
}

/// The section index for a symbol at `address`.
pub fn section_of<'a>(image: &'a Image<'_>, state: &'a State) -> impl Fn(u64) -> u32 + 'a {
    let areas = area_sections(image);
    move |address| {
        for (n, area) in [state.code, state.rodata, state.data].iter().enumerate() {
            if area.vaddr <= address && address < area.end() {
                return areas[n];
            }
        }
        (image.elf.sections.iter().enumerate())
            .find(|(_, s)| {
                s.flags & SHF_ALLOC != 0 && s.addr <= address && address < s.addr + s.size
            })
            .map_or(bald_elf_types::SHN_ABS.into(), |(i, _)| i as u32)
    }
}

/// Put `bytes` in region `name`: where it is while it fits, else at the end
/// of the file with room to grow. Returns its file offset.
fn place(state: &mut State, name: &[u8], bytes: Vec<u8>, writes: &mut Writes) -> u64 {
    let size = bytes.len() as u64;
    let offset = match state.regions.iter_mut().find(|r| r.name == name) {
        Some(region) if region.capacity >= size => {
            region.size = size;
            region.offset
        }
        _ => {
            let offset = layout::end(state).div_ceil(8) * 8;
            state.regions.retain(|r| r.name != name);
            state.regions.push(Region {
                name: name.to_vec(),
                offset,
                size,
                capacity: size + size / 4 + 4096,
                origin: 0,
                origin_size: 0,
            });
            offset
        }
    };
    writes.put(offset, bytes);
    offset
}

pub fn rewrite(
    image: &Image<'_>,
    state: &mut State,
    first: bool,
    tables: &Tables,
    symbols: Symbols,
    writes: &mut Writes,
) -> Result<Headers, String> {
    let mut sections = image.elf.sections.clone();
    let shstrndx = image.elf.header.shstrndx;
    let mut set = |name: &[u8], (addr, offset, size): (u64, u64, u64)| {
        if let Some(i) = image.elf.find(name) {
            sections[i].addr = addr;
            sections[i].offset = offset;
            sections[i].size = size;
        }
    };
    set(b".eh_frame", tables.eh_frame);
    set(b".eh_frame_hdr", tables.eh_frame_hdr);
    if let Some(rela_dyn) = tables.rela_dyn {
        set(b".rela.dyn", rela_dyn);
    }
    let table = image.symtab.ok_or("the image has no symbol table")?;
    let strings = usize::try_from(sections[table].link).map_err(|_| "bad .symtab")?;
    let symtab_size = symbols.symtab.len() as u64;
    let strtab_size = symbols.strtab.len() as u64;
    sections[table].offset = place(state, b".symtab", symbols.symtab, writes);
    sections[table].size = symtab_size;
    sections[table].info = symbols.first_global;
    sections[strings].offset = place(state, b".strtab", symbols.strtab, writes);
    sections[strings].size = strtab_size;
    // The patch segments' own sections.
    let constants = state.rela_dyn.vaddr + state.rela_dyn.capacity;
    let extents = [
        (state.code, state.code.vaddr, SHF_ALLOC | SHF_EXECINSTR, 16),
        (state.rodata, constants, SHF_ALLOC, 16),
        (state.data, state.data.vaddr, SHF_ALLOC | SHF_WRITE, 8),
    ];
    if first {
        let mut names = image.elf.bytes(shstrndx).ok_or("bad .shstrtab")?.to_vec();
        for (n, &(area, start, flags, align)) in extents.iter().enumerate() {
            let name = names.len() as u32;
            names.extend_from_slice(AREA_NAMES[n]);
            names.push(0);
            sections.push(Section {
                name,
                kind: SHT_PROGBITS,
                flags,
                addr: start,
                offset: area.offset + (start - area.vaddr),
                size: 0,
                align,
                ..Section::default()
            });
        }
        let size = names.len() as u64;
        sections[shstrndx].offset = place(state, b".shstrtab", names, writes);
        sections[shstrndx].size = size;
    }
    let areas = area_sections(image);
    for (n, &(area, start, _, _)) in extents.iter().enumerate() {
        let section = &mut sections[areas[n] as usize];
        section.size = (area.vaddr + area.used).saturating_sub(start);
    }
    let count = sections.len();
    let mut table_bytes = Vec::with_capacity(count * SECTION_SIZE);
    if count >= usize::from(SHN_LORESERVE) {
        sections[0].size = count as u64;
    }
    for section in &sections {
        table_bytes.extend_from_slice(&section.encode());
    }
    let shoff = place(state, b"section headers", table_bytes, writes);
    writes.put(40, shoff.to_le_bytes().to_vec());
    let shnum = u16::try_from(count)
        .ok()
        .filter(|&n| n < SHN_LORESERVE)
        .unwrap_or(0);
    writes.put(60, shnum.to_le_bytes().to_vec());
    let build_id = image.elf.find(b".note.gnu.build-id").and_then(|i| {
        let note = sections[i];
        let descsz =
            bald_elf_replace_elf::u32_at(image.elf.data, usize::try_from(note.offset).ok()? + 4)?;
        let namesz =
            bald_elf_replace_elf::u32_at(image.elf.data, usize::try_from(note.offset).ok()?)?;
        Some((
            note.offset + 12 + u64::from(namesz.div_ceil(4) * 4),
            descsz as usize,
        ))
    });
    Ok(Headers { build_id })
}
