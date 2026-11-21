//! The section header table after a re-placing patch, the non-loaded tables
//! it points to, and the ELF header fields that name them.

use bald_elf_replace_elf::{SECTION_SIZE, Section, Writes};
use bald_elf_replace_image::Image;
use bald_elf_replace_state::State;
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHN_LORESERVE, SHT_PROGBITS};

pub(crate) const AREA_NAMES: [&[u8]; 3] = [b".bald.text", b".bald.rodata", b".bald.data"];

/// Rebuilt symbol and string tables.
pub struct Symbols {
    pub symtab: Vec<u8>,
    /// How much of the image's `.strtab` stays, from its start, and the
    /// names that follow it.
    pub names_kept: u64,
    pub names_added: Vec<u8>,
    pub first_global: u32,
    /// For a GNU link: whether the table has a symbol only the GNU ABI
    /// describes (a unique one, an indirect function), which marks the image.
    pub gnu_abi: Option<bool>,
    /// The changed objects' global definitions, as the table has them.
    pub defined: Vec<(Vec<u8>, bald_elf_replace_elf::Symbol)>,
}

/// A moved section: its name, then its address, file offset and size.
pub type Moved = (&'static [u8], (u64, u64, u64));

/// Rebuilt loaded tables: address, file offset, size.
pub struct Tables {
    pub eh_frame: (u64, u64, u64),
    pub eh_frame_hdr: (u64, u64, u64),
    pub rela_dyn: Option<(u64, u64, u64)>,
    pub relr: Option<(u64, u64, u64)>,
    /// The dynamic symbol tables a patch that changed the exports moved.
    pub dynamic: Vec<Moved>,
    /// How many libraries `.gnu.version_r` names, if the patch rebuilt it.
    pub versioned: Option<u32>,
}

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
    let original = image.elf.find(b".bald.eh_frame.orig").map(|i| (i as u32, image.elf.sections[i])).or_else(|| {
        // The records a first patch moves leave their copy a section
        // of its own; those that stay where they are have theirs.
        let moved = |i: usize| image.elf.sections[i].addr != state.eh_frame.vaddr;
        (image.elf.find(b".eh_frame"))
            .map(|i| (if moved(i) { image.elf.sections.len() as u32 + 3 } else { i as u32 }, image.elf.sections[i]))
    });
    move |address| {
        if let Some((index, section)) = original
            && section.addr <= address
            && address < section.addr + section.size
        {
            return index;
        }
        for (n, area) in [state.code, state.rodata, state.data].iter().enumerate() {
            if area.vaddr <= address && address < area.end() {
                return areas[n];
            }
        }
        (image.elf.sections.iter().enumerate())
            .find(|(_, s)| {
                s.flags & SHF_ALLOC != 0
                    && !(s.kind == bald_elf_types::SHT_NOBITS && s.flags & bald_elf_types::SHF_TLS != 0)
                    && s.addr <= address
                    && address < s.addr + s.size
            })
            .or_else(|| {
                image.elf.sections.iter().enumerate().rev().find(|(_, s)| {
                    s.flags & SHF_ALLOC != 0
                        && s.size != 0
                        && !(s.kind == bald_elf_types::SHT_NOBITS && s.flags & bald_elf_types::SHF_TLS != 0)
                        && address == s.addr.saturating_add(s.size)
                })
            })
            .map_or(bald_elf_types::SHN_ABS.into(), |(i, _)| i as u32)
    }
}

/// Put `bytes` in region `name`. Returns its file offset.
fn place(state: &mut State, name: &[u8], bytes: Vec<u8>, writes: &mut Writes) -> u64 {
    let (offset, _) = state.make_room(name, bytes.len() as u64, 4096);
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
    // GNU links mark the image by what its symbols need (`EI_OSABI`).
    match (symbols.gnu_abi, image.elf.data.get(7)) {
        (Some(true), Some(0)) => writes.put(7, vec![bald_elf_types::ELFOSABI_GNU]),
        (Some(false), Some(&bald_elf_types::ELFOSABI_GNU)) => {
            return Err("the image's GNU ABI mark may go with its last unique symbol".into());
        }
        _ => {}
    }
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
    for region in &state.regions {
        if region.name.starts_with(b".debug") {
            set(&region.name, (0, region.offset, region.size));
        }
    }
    set(b".eh_frame_hdr", tables.eh_frame_hdr);
    if let Some(rela_dyn) = tables.rela_dyn {
        set(b".rela.dyn", rela_dyn);
    }
    if let Some(relr) = tables.relr {
        set(b".relr.dyn", relr);
    }
    for &(name, extent) in &tables.dynamic {
        set(name, extent);
    }
    if let (Some(count), Some(i)) = (tables.versioned, image.elf.find(b".gnu.version_r")) {
        sections[i].info = count;
    }
    let table = image.symtab.ok_or("the image has no symbol table")?;
    let strings = usize::try_from(sections[table].link).map_err(|_| "bad .symtab")?;
    let symtab_size = symbols.symtab.len() as u64;
    let strtab_size = symbols.names_kept + symbols.names_added.len() as u64;
    sections[table].offset = place(state, b".symtab", symbols.symtab, writes);
    sections[table].size = symtab_size;
    sections[table].info = symbols.first_global;
    // The names kept are in the file already: they move only with the table.
    let (kept_at, names_at) = (sections[strings].offset, state.make_room(b".strtab", strtab_size, 4096).0);
    writes.copy(kept_at, names_at, symbols.names_kept);
    writes.put(names_at + symbols.names_kept, symbols.names_added);
    sections[strings].offset = names_at;
    sections[strings].size = strtab_size;
    // The patch segments' own sections.
    // Its constants follow the tables a first patch moved there, if any.
    let within =
        |area: &&bald_elf_replace_state::Area| state.rodata.vaddr <= area.vaddr && area.vaddr < state.rodata.end();
    let areas_moved = [state.eh_frame, state.eh_frame_hdr, state.rela_dyn, state.relr];
    let constants = areas_moved.iter().filter(within).map(|area| area.vaddr.checked_add(area.capacity)).max();
    let constants =
        constants.unwrap_or(Some(state.rodata.vaddr)).ok_or("the replacement read-only arena is malformed")?;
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
        if let Some(index) = image.elf.find(b".eh_frame").filter(|&i| image.elf.sections[i].addr != tables.eh_frame.0) {
            let name = names.len() as u32;
            names.extend_from_slice(b".bald.eh_frame.orig\0");
            sections.push(Section { name, ..image.elf.sections[index] });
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
    let shnum = u16::try_from(count).ok().filter(|&n| n < SHN_LORESERVE).unwrap_or(0);
    writes.put(60, shnum.to_le_bytes().to_vec());
    let build_id = image.elf.find(b".note.gnu.build-id").and_then(|i| {
        let note = sections[i];
        let descsz = bald_elf_replace_elf::u32_at(image.elf.data, usize::try_from(note.offset).ok()? + 4)?;
        let namesz = bald_elf_replace_elf::u32_at(image.elf.data, usize::try_from(note.offset).ok()?)?;
        Some((note.offset + 12 + u64::from(namesz.div_ceil(4) * 4), descsz as usize))
    });
    Ok(Headers { build_id })
}
