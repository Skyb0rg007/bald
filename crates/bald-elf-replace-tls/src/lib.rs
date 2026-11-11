//! Where a re-placing patch puts a changed object's thread-local sections.

use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_types::{SHT_NOBITS, STT_TLS};

/// An object's thread-local sections, each by its type, size and alignment.
pub fn shape(object: &Object<'_>) -> u64 {
    let thread_local = object.elf.sections.iter().filter(|section| section.flags & bald_elf_types::SHF_TLS != 0);
    bald_input_fingerprint::tls_shape(thread_local.map(|section| (section.kind, section.size, section.align)))
}

/// Fail unless the changed object's live thread-local sections are, in
/// size and number, the ones `ranges` says the image has of it, and its
/// thread-local sections have the sizes and alignments `had` records.
/// Every thread's block is the template's size and alignment, which the
/// loader reads from the image: one a full link would lay out otherwise is
/// its to write.
pub fn same_template(
    object: &Object<'_>,
    live: &[bool],
    ranges: &[(u64, u64, bool)],
    image: &Image<'_>,
    had: Option<u64>,
) -> Result<(), String> {
    if had.is_some_and(|had| had != shape(object)) {
        return Err("a changed object's thread-local data changes each thread's block".into());
    }
    let within = |&&(at, size, _): &&(u64, u64, bool)| {
        size != 0 && image.tls.is_some_and(|tls| tls.start <= at && at.saturating_add(size) <= tls.end)
    };
    let mut had: Vec<u64> = ranges.iter().filter(within).map(|&(_, size, _)| size).collect();
    let mut has: Vec<u64> = (object.elf.sections.iter().enumerate())
        .filter(|(i, section)| section.flags & bald_elf_types::SHF_TLS != 0 && section.size != 0 && live[*i])
        .map(|(_, section)| section.size)
        .collect();
    had.sort_unstable();
    has.sort_unstable();
    if had == has { Ok(()) } else { Err("a changed object's thread-local data changes each thread's block".into()) }
}

/// Where a changed object's thread-local section goes: where it was, as its
/// globals' old addresses say, or failing those its symbols' names in the
/// image. Each thread's block is laid out from the template, so a section
/// that would move or grow links in full.
///
/// `ranges` are where the object was, and `pinned` the section's globals:
/// each one's value, old address, and the room it had there.
pub fn place(
    object: &Object<'_>,
    i: usize,
    ranges: &[(u64, u64, bool)],
    pinned: &[(u64, u64, u64)],
    image: &Image<'_>,
) -> Result<u64, String> {
    let tls = image.tls.ok_or("a changed object has thread-local data the image lacks")?;
    let section = object.elf.sections[i];
    let mut bases: Vec<u64> = (pinned.iter()).map(|&(value, address, _)| address.wrapping_sub(value)).collect();
    // A local's name is the image's only when one symbol has it, and then
    // the place is this object's only if the full link put it there.
    let named = bases.is_empty();
    if named {
        let symbols: Vec<(usize, &[u8])> = (object.symbols.iter().enumerate())
            .filter(|(_, s)| s.shndx as usize == i && s.kind() == STT_TLS)
            .map(|(k, _)| (k, object.symbol_name(k)))
            .filter(|(_, name)| !name.is_empty())
            .collect();
        let found = image.thread_locals(&symbols.iter().map(|&(_, name)| name).collect());
        for (k, name) in symbols {
            if let Some(&at) = found.get(name) {
                bases.push(at.wrapping_sub(object.symbols[k].value));
            }
        }
    }
    let Some(&base) = bases.first() else {
        return Err("a changed object's thread-local data has no known place".into());
    };
    let end = base.saturating_add(section.size);
    let room = if section.kind == SHT_NOBITS {
        tls.initialized <= base && end <= tls.end
    } else {
        tls.start <= base && end <= tls.initialized
    };
    let owned = || (ranges.iter()).any(|&(at, size, _)| at <= base && end <= at.saturating_add(size));
    let fits = (pinned.iter()).all(|&(value, _, room)| value <= section.size && section.size - value <= room);
    if bases.iter().any(|&b| b != base) || !fits || base % section.align.max(1) != 0 || !room || (named && !owned()) {
        return Err("a changed object's thread-local data would move or grow".into());
    }
    Ok(base)
}
