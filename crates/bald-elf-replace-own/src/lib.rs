//! Which of its old places a changed object's sections go to again.
//!
//! A patch keeps a section where it was only if a global name pins it
//! there. The rest (constants, anonymous tables of addresses, static
//! functions) took new room in a patch segment with every patch, though
//! what they had before lay unused: a program whose every edit rebuilds
//! dozens of objects filled a segment in two patches. Nothing outside the
//! object knows where those were, so what the object has now goes where
//! its sections of the same kind were, while it fits.
use bald_elf_replace_elf::Elf;
use bald_elf_replace_object::Object;
use bald_elf_replace_spans::Own;
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_PROGBITS};

const CODE: usize = 0;
const CONSTANTS: usize = 1;
/// Data the loader protects once it has relocated it.
const RELOCATED: usize = 2;
const DATA: usize = 3;
/// A patch segment's data, none of which is protected.
const PATCHED: usize = 4;

/// The kind of place the output section that holds the whole range is:
/// only the plain sections of a default layout, whose order means nothing.
fn kind(image: &Elf<'_>, start: u64, size: u64) -> Option<usize> {
    let end = start.checked_add(size)?;
    let index = image.sections.iter().position(|section| {
        section.flags & SHF_ALLOC != 0
            && section.kind == SHT_PROGBITS
            && section.addr <= start
            && end <= section.addr.saturating_add(section.size)
    })?;
    let kind = match image.section_name(index)? {
        b".text" | b".bald.text" => CODE,
        b".rodata" | b".gcc_except_table" | b".bald.rodata" => CONSTANTS,
        // The table's own slots are no object's: what is one's there is in
        // the room the link left after them.
        b".data.rel.ro" | b".got" => RELOCATED,
        b".data" => DATA,
        b".bald.data" => PATCHED,
        _ => return None,
    };
    let flags = image.sections[index].flags & (SHF_EXECINSTR | SHF_WRITE);
    let wanted = match kind {
        CODE => SHF_EXECINSTR,
        CONSTANTS => 0,
        _ => SHF_WRITE,
    };
    (flags == wanted).then_some(kind)
}

/// The places among `ranges` (address, size, executable) that hold no
/// address of `pinned`: a pinned name's section stays, or leaves a jump.
pub fn places(image: &Elf<'_>, ranges: &[(u64, u64, bool)], pinned: impl Iterator<Item = u64>) -> Own {
    let mut pinned: Vec<u64> = pinned.collect();
    pinned.sort_unstable();
    let mut own = Own::default();
    for &(start, size, _) in ranges.iter().filter(|&&(_, size, _)| size != 0) {
        let from = pinned.partition_point(|&address| address < start);
        if pinned.get(from).is_some_and(|&address| address <= start.saturating_add(size)) {
            continue;
        }
        if let Some(kind) = kind(image, start, size) {
            own.give(kind, start, size);
        }
    }
    own.sort();
    own
}

/// The kinds of place section `i`, which has bytes, may go to.
pub fn kinds(object: &Object<'_>, i: usize) -> &'static [usize] {
    let flags = object.elf.sections[i].flags;
    if flags & SHF_EXECINSTR != 0 {
        &[CODE]
    } else if flags & SHF_WRITE == 0 {
        &[CONSTANTS]
    } else if object.section_name(i).starts_with(b".data.rel.ro") {
        &[RELOCATED, PATCHED]
    } else {
        &[DATA, PATCHED]
    }
}
