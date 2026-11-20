//! Which sections keep a collecting link's tables as they are, for the
//! re-placing patch (`bald_elf_replace_kept`).
use bald_elf_replace_kept::Kept;
use bald_elf_types::{SHF_ALLOC, SHF_LINK_ORDER};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_types::{Layout, SymtabPlan};
use bald_resolve_types::GcParents;
use rayon::prelude::*;
use rustc_hash::FxHashSet;

/// A chain of references from a root to each member of each table the
/// image has: `None` if a member's is not known, `Some` of nothing for an
/// image with no table.
pub fn chains(files: &[FileRef<'_>], layout: &Layout<'_>, parents: &GcParents) -> Option<Kept> {
    let sections = &layout.sections;
    let identifier = |name: &[u8]| {
        name.first().is_some_and(|first| first.is_ascii_alphabetic() || *first == b'_')
            && name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
    };
    // As `bald_elf_replace::collectable` tells a table in the image.
    let tables: Vec<bool> = (sections.outsecs.iter())
        .map(|out| out.flags & SHF_LINK_ORDER != 0 || out.flags & SHF_ALLOC != 0 && identifier(&out.name))
        .collect();
    if !tables.contains(&true) {
        return Some(Kept::default());
    }
    let tables = tables.as_slice();
    let placed = |file: usize, section: usize| {
        let placement = sections.placements.get(file)?.get(section)?;
        Some((placement.out_sec.output_section()?.index(), placement.offset))
    };
    let index = |file: usize, section: usize| parents.base[file] + section as u32;
    let members: Vec<u32> = (0..files.len().min(parents.base.len().saturating_sub(1)))
        .into_par_iter()
        .flat_map_iter(|file| {
            let member = move |&section: &usize| placed(file, section).is_some_and(|(out, _)| tables[out]);
            (0..files[file].sections.len()).filter(member).map(move |section| index(file, section))
        })
        .collect();
    let mut on_chain: FxHashSet<u32> = FxHashSet::default();
    let mut keeping: FxHashSet<usize> = FxHashSet::default();
    for member in members {
        let mut at = member;
        while on_chain.insert(at) {
            match *parents.words.get(at as usize)? {
                GcParents::UNKNOWN => return None,
                GcParents::ROOT => break,
                file if file & GcParents::FILE != 0 => {
                    keeping.insert((file & !GcParents::FILE) as usize);
                    break;
                }
                section => at = section - GcParents::SECTION,
            }
        }
    }
    let owners = owners(files, layout);
    let owner = |file: usize| owners.get(file).copied().filter(|&owner| owner != u32::MAX);
    // A section's addresses, unless they are another's (folded) or none.
    let range = |file: usize, section: usize| {
        let (out, offset) = placed(file, section)?;
        let size = files[file].section_geometry(section).0;
        let own = size != 0 && !sections.icf_folded.contains(&InputSectionId::from_usize_unchecked(file, section));
        own.then(|| (sections.outsecs[out].addr + offset, size))
    };
    let (mut ranges, mut owners) = (Vec::new(), Vec::new());
    for at in on_chain {
        let file = parents.base.partition_point(|&base| base <= at) - 1;
        let section = (at - parents.base[file]) as usize;
        match range(file, section) {
            Some(range) => ranges.push(range),
            None => owners.push(owner(file)?),
        }
    }
    for file in keeping {
        match owner(file) {
            Some(owner) => owners.push(owner),
            // Told by any section of its own, if it has one.
            None => ranges.push((0..files[file].sections.len()).find_map(|section| range(file, section))?),
        }
    }
    let tables = sections.outsecs.iter().zip(tables).filter(|(_, table)| **table).map(|(out, _)| out.addr).collect();
    Some(Kept::new(ranges, owners, tables))
}

// The record holds the collection's own words.
const _: () = assert!(
    GcParents::UNKNOWN == bald_elf_replace_reach::UNKNOWN
        && GcParents::ROOT == bald_elf_replace_reach::ROOT
        && GcParents::SECTION == bald_elf_replace_reach::SECTION
        && GcParents::FILE == bald_elf_replace_reach::FILE
);

/// The `.symtab` entry a patch tells each file by: the first of its local
/// symbols', `u32::MAX` for a file that has none.
fn owners(files: &[FileRef<'_>], layout: &Layout<'_>) -> Vec<u32> {
    let SymtabPlan { local_chunks, local_idxs, .. } = &layout.symbols.symtab;
    let mut entry = 1u32;
    let owner = |(file, &object): (usize, &FileRef<'_>)| {
        let chunk = local_chunks.get(file).map_or(&[][..], |chunk| chunk);
        let indices = local_idxs.get(file).copied().unwrap_or_default();
        let owner = bald_output_build::symbol_metadata::owner(object, indices, chunk, entry);
        entry += chunk.len() as u32;
        owner
    };
    files.iter().enumerate().map(owner).collect()
}

/// Leave what first marked each section beside `cache` for the link that
/// records `generation`: a patch asks whether a section's chain from a
/// root still holds (`bald_elf_replace_reach`).
pub fn reach(
    files: &[FileRef<'_>],
    layout: &Layout<'_>,
    parents: &GcParents,
    cache: &std::path::Path,
    generation: [u8; 16],
) {
    let count = files.len().min(parents.base.len().saturating_sub(1));
    let owners = owners(&files[..count], layout);
    bald_elf_replace_reach::write(cache, generation, &owners, &parents.base[..count + 1], &parents.words);
}

/// Leave `kept` beside `cache` for the link that records `generation`.
pub fn write(kept: Option<&Kept>, cache: &std::path::Path, generation: [u8; 16]) {
    Kept::write(kept, cache, generation);
}

/// Leave beside `cache` where the link left room at the end of its global
/// offset table (`bald_layout_unloaded::protected_room`), if it did: the
/// table is then longer than its slots by just that room, and the slots
/// end where the room starts. And what its unwind records and their table
/// may come to where they are, if no other section is in the room after
/// either.
pub fn room(layout: &Layout<'_>, cache: &std::path::Path, generation: [u8; 16]) {
    let outsecs = &layout.sections.outsecs;
    let size = bald_layout_unloaded::protected(outsecs, layout.target.arch, layout.synthetic.got.size);
    let table = outsecs.iter().find(|section| section.name.as_ref() == b".got" && !section.is_nobits());
    let room = table.and_then(|table| {
        // A recorded zero-capacity area keeps protected allocations on the
        // checked/full-link path instead of falling back to writable data.
        if size == 0 {
            return Some((table.addr + table.size, 0));
        }
        let slots = table.size.checked_sub(size).filter(|&slots| slots >= layout.synthetic.got.size)?;
        (slots - layout.synthetic.got.size < 4096).then_some((table.addr + slots, size))
    });
    let loaded = |section: &&bald_layout_merge_types::OutputSection| {
        section.flags & bald_elf_types::SHF_ALLOC != 0 && section.size != 0
    };
    let capacity = |name: &[u8]| {
        let section = outsecs.iter().filter(loaded).find(|section| section.name.as_ref() == name)?;
        let (end, room) = (section.addr + section.size, bald_layout_unloaded::unwind_room(name, section.size));
        let free =
            |other: &bald_layout_merge_types::OutputSection| other.addr + other.size <= end || other.addr >= end + room;
        (room != 0
            && !section.is_nobits()
            && outsecs.iter().filter(loaded).all(|other| other.addr == section.addr || free(other)))
        .then_some(section.size + room)
    };
    let unwind = capacity(b".eh_frame").zip(capacity(b".eh_frame_hdr"));
    let (relocations, packed) = (capacity(b".rela.dyn"), capacity(b".relr.dyn"));
    let room = bald_elf_replace_room::Room { protected: room, unwind, relocations, packed };
    bald_elf_replace_room::write(cache, generation, room);
}

/// Leave beside `cache` where each object's zero-filled sections are, for
/// the link that records `generation` (`bald_elf_replace_zeroed`): the
/// image shows where their named symbols are, and not where they are.
pub fn zeroed(files: &[FileRef<'_>], layout: &Layout<'_>, cache: &std::path::Path, generation: [u8; 16]) {
    use bald_elf_types::{SHF_TLS, SHT_NOBITS};
    let sections = &layout.sections;
    let owners = owners(files, layout);
    // (On every core: a link of DuckDB has two million sections to ask.)
    let of = |(file, object): (usize, &FileRef<'_>)| {
        // An object with no local symbol is told by nothing here.
        let owner = owners.get(file).copied().filter(|&owner| owner != u32::MAX);
        let placed = move |(section, tagged): (usize, u32)| {
            let place = sections.placements.get(file)?.get(section)?;
            let (out, size) = (place.out_sec.output_section()?.index(), object.section_geometry(section).0);
            (size != 0).then_some((owner?, tagged, sections.outsecs[out].addr + place.offset, size))
        };
        // (A thread-local one is where it is in each thread's block.)
        let tag = |flags: u64| if flags & SHF_TLS != 0 { bald_elf_replace_zeroed::THREAD_LOCAL } else { 0 };
        let headers = object.sections.iter().enumerate().filter(move |(_, header)| {
            owner.is_some() && header.sh_type == SHT_NOBITS && header.sh_flags & SHF_ALLOC != 0
        });
        let headers = headers.map(|(section, header)| (section, section as u32 | tag(header.sh_flags)));
        headers.filter_map(placed).collect::<Vec<_>>()
    };
    let placed: Vec<_> = files.par_iter().enumerate().flat_map_iter(of).collect();
    bald_elf_replace_zeroed::write(cache, generation, &placed);
}
