//! Where the first re-placing patch puts its segments and moved tables.

use bald_elf_replace_image::Image;
use bald_elf_replace_room::Room;
use bald_elf_replace_state::{Area, Region, State};
use bald_elf_types::{PT_LOAD, SHT_NOBITS};

const MIB: u64 = 1 << 20;

fn align(value: u64, to: u64) -> u64 {
    value.div_ceil(to) * to
}

fn section_size(image: &Image<'_>, name: &[u8]) -> u64 {
    image.elf.find(name).map_or(0, |i| image.elf.sections[i].size)
}

/// The next free address and file offset.
struct At(u64, u64);

impl At {
    fn take(&mut self, capacity: u64, align_to: u64) -> Area {
        let capacity = align(capacity, align_to);
        let area = Area { vaddr: self.0, offset: self.1, used: 0, capacity };
        self.0 += capacity;
        self.1 += capacity;
        area
    }
}

/// A fresh state: three segments above the image, each with room for the
/// image's own share of what they hold to grow by a quarter.
///
/// `room` is where the full link left room that the loader protects after
/// relocation (`bald_elf_replace_room`), if it did: no segment, but the end
/// of the image's own global offset table. And the room it left after the
/// unwind records, their table and the dynamic relocations, which then
/// stay where they are.
pub fn first(image: &Image<'_>, generation: [u8; 16], file_len: u64, room: Room) -> State {
    let protected = (room.protected)
        .and_then(|(vaddr, capacity)| Some(Area { vaddr, offset: image.elf.offset_of(vaddr)?, used: 0, capacity }));
    let unwind = room.unwind.and_then(|capacities| unwind(image, capacities));
    let page =
        image.elf.segments.iter().filter(|s| s.kind == PT_LOAD).map(|s| s.align).max().unwrap_or(0x1000).max(0x1000);
    // The names grow where they are when nothing a patch keeps follows them.
    let names = names(image);
    let reserved = names.as_ref().map_or(0, |region| region.offset + region.capacity);
    let mut at = At(align(image.loaded_end(), page) + page, align(file_len.max(reserved), page));
    let text = section_size(image, b".text");
    // An object without function sections moves its whole text.
    let code = at.take((text / 2).max(2 * MIB), page);
    // The read-only segment: the moved tables, then constants.
    let start = (at.0, at.1);
    let (eh_frame, eh_frame_hdr) = unwind.unwrap_or_else(|| {
        let eh_frame = at.take(section_size(image, b".eh_frame") * 2 + MIB / 4, 16);
        (eh_frame, at.take(section_size(image, b".eh_frame_hdr") * 2 + MIB / 16, 16))
    });
    let rela_dyn = (room.relocations.and_then(|capacity| in_room(image, b".rela.dyn", capacity)))
        .unwrap_or_else(|| at.take(section_size(image, b".rela.dyn") * 2 + MIB / 16, 16));
    // The packed ones, where the image has any: small, and rewritten whole.
    let packed = section_size(image, b".relr.dyn");
    let relr = (room.packed.and_then(|capacity| in_room(image, b".relr.dyn", capacity)))
        .unwrap_or_else(|| at.take(if packed == 0 { 0 } else { packed * 2 + MIB / 16 }, 16));
    // A later dynamic-table rewrite takes room from the constants' tail.
    // Ordinary patches keep the original segment sizes and file geometry.
    let dynamic = bald_elf_replace_dynsym::NAMES.map(|_| at.take(0, 16));
    // Leave twice the moved tables' size when they exceed the constants' reserve.
    // Exception tables are constants too: most of them, in unwinding code.
    let read = section_size(image, b".rodata") + section_size(image, b".gcc_except_table");
    let reserve = (read / 4).max(MIB);
    let sizes = bald_elf_replace_dynsym::NAMES.map(|name| section_size(image, name));
    let tables: u64 = sizes.iter().filter(|&&size| size != 0).map(|size| size * 2 + MIB / 8).sum();
    let constants = at.take(if tables > reserve / 2 { reserve + tables } else { reserve }, 16);
    let read_only = align(at.0 - start.0, page);
    at = At(start.0 + read_only, start.1 + read_only);
    // And what only the loader writes is most of some programs' data.
    let written = [b".data".as_slice(), b".data.rel.ro", b".bss"].map(|name| section_size(image, name));
    let data = at.take((written.iter().sum::<u64>() / 4).max(MIB / 4), page);
    State {
        generation,
        output_size: file_len,
        code,
        // Constants follow the tables: their space counts as used.
        rodata: Area { vaddr: start.0, offset: start.1, used: constants.vaddr - start.0, capacity: read_only },
        data,
        relro: protected.unwrap_or_default(),
        eh_frame,
        eh_frame_hdr,
        rela_dyn,
        relr,
        dynamic,
        regions: names.into_iter().collect(),
        original_symbols: original_symbols(image),
        empty_abbreviations: None,
        bounds_unused: false,
        imports: Vec::new(),
        shared_ownership: false,
        objects: Vec::new(),
        unchanged: Vec::new(),
    }
}

/// A table as an area where the full link wrote it, with the room to
/// `capacity` that it left after: one loaded segment's file bytes all of
/// it, and no other section's.
fn in_room(image: &Image<'_>, name: &[u8], capacity: u64) -> Option<Area> {
    let elf = &image.elf;
    let section = elf.sections[elf.find(name)?];
    let end = section.addr.checked_add(capacity).filter(|_| section.size <= capacity)?;
    let holds = |s: &bald_elf_replace_elf::Segment| {
        s.kind == PT_LOAD
            && s.vaddr <= section.addr
            && end <= s.vaddr + s.filesz
            && section.offset == s.offset + (section.addr - s.vaddr)
    };
    let apart = |other: &bald_elf_replace_elf::Section| {
        other.flags & bald_elf_types::SHF_ALLOC == 0
            || other.size == 0
            || other.addr == section.addr
            || other.addr + other.size <= section.addr + section.size
            || other.addr >= end
    };
    (elf.segments.iter().any(holds) && elf.sections.iter().all(apart)).then_some(Area {
        vaddr: section.addr,
        offset: section.offset,
        used: section.size,
        capacity,
    })
}

/// The unwind records and their search table where the full link wrote
/// them, each with the room to `capacities` that it left after. The
/// records are as far as their lengths go, to a terminator or the end.
fn unwind(image: &Image<'_>, capacities: (u64, u64)) -> Option<(Area, Area)> {
    let (mut records, table) =
        (in_room(image, b".eh_frame", capacities.0)?, in_room(image, b".eh_frame_hdr", capacities.1)?);
    let bytes = image.elf.bytes(image.elf.find(b".eh_frame")?)?;
    records.used = bald_elf_replace_eh::end(bytes)? as u64;
    Some((records, table))
}

/// `.strtab` as a region where the full link wrote it, with room to grow
/// past the end of the file: only its section names and section headers
/// follow it there, and every patch writes those anew elsewhere. A debug
/// build's names are tens of megabytes that the first patch copied to the
/// end of the file (75 MB of a 1 GB image, 60 ms of its 140).
fn names(image: &Image<'_>) -> Option<Region> {
    let elf = &image.elf;
    let names = *elf.sections.get(usize::try_from(elf.sections[image.symtab?].link).ok()?)?;
    let end = names.offset + names.size;
    let follows = |(i, s): (usize, &bald_elf_replace_elf::Section)| {
        i != elf.header.shstrndx && s.kind != SHT_NOBITS && s.size != 0 && s.offset >= end
    };
    if names.size == 0 || elf.header.shoff < end || elf.sections.iter().enumerate().any(follows) {
        return None;
    }
    Some(Region {
        name: b".strtab".to_vec(),
        offset: names.offset,
        size: names.size,
        capacity: names.size + names.size / 4 + (64 << 10),
        origin: names.offset,
        origin_size: names.size,
    })
}

fn original_symbols(image: &Image<'_>) -> [u64; 5] {
    let Some(table) = image.symtab else {
        return [0; 5];
    };
    let symtab = image.elf.sections[table];
    let strtab = usize::try_from(symtab.link).ok().and_then(|i| image.elf.sections.get(i)).copied().unwrap_or_default();
    [symtab.offset, symtab.size, u64::from(symtab.info), strtab.offset, strtab.size]
}
