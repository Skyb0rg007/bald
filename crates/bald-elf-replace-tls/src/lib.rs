//! Where a re-placing patch puts a changed object's thread-local sections.

use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_types::{SHT_NOBITS, STT_TLS};

/// An object's thread-local sections, each by its type, size and alignment.
pub fn shape(object: &Object<'_>) -> u64 {
    let thread_local = object.elf.sections.iter().filter(|section| section.flags & bald_elf_types::SHF_TLS != 0);
    bald_input_fingerprint::tls_shape(thread_local.map(|section| (section.kind, section.size, section.align)))
}

/// Where the image has an object: its sections with bytes, each's address,
/// size and whether it is code, and its zero-filled thread-local data.
type Had<'a> = (&'a [(u64, u64, bool)], &'a [(u64, u64)]);

/// Fail unless the changed object's live thread-local sections are, in
/// size and number, the ones the image has of it (`ranges` its sections
/// with bytes, `zeroed` those without, whose addresses in the template
/// the sections after it in memory share and so say nothing), and its
/// thread-local sections have the sizes and alignments `had` records.
/// Every thread's block is the template's size and alignment, which the
/// loader reads from the image: one a full link would lay out otherwise is
/// its to write.
pub fn same_template(
    object: &Object<'_>,
    live: &[bool],
    (ranges, zeroed): Had<'_>,
    image: &Image<'_>,
    had: Option<u64>,
) -> Result<(), String> {
    if had.is_some_and(|had| had != shape(object)) {
        return Err("a changed object's thread-local data changes each thread's block".into());
    }
    let within = |&(at, size): &(u64, u64)| {
        size != 0 && image.tls.is_some_and(|tls| tls.start <= at && at.saturating_add(size) <= tls.initialized)
    };
    let stored = ranges.iter().map(|&(at, size, _)| (at, size)).filter(within);
    let mut had: Vec<u64> =
        stored.chain(zeroed.iter().copied().filter(|&(_, size)| size != 0)).map(|(_, size)| size).collect();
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

/// A thread-local template a patch lays out afresh, when a changed object
/// has thread-local data more, fewer or of another shape: every thread's
/// block is the template's size and alignment, and x86-64 measures each
/// variable's offset from the block's end (AArch64 from a control block
/// before it, padded to the alignment), so every object that has or reads
/// thread-local data is laid out again with it.
#[derive(Clone, Copy, Debug)]
pub struct Rebuilt {
    pub start: u64,
    /// The initialized part's size, and where the zero-filled part begins.
    pub initialized: u64,
    pub zeroed: u64,
    pub size: u64,
    pub align: u64,
}

/// The thread pointer of the image's template, or of the one a patch lays
/// out afresh: what the image's machine, and its linker (`lld`), make it.
pub fn thread_pointer(image: &Image<'_>, template: Option<Rebuilt>, lld: bool) -> Option<u64> {
    let machine = image.machine?;
    match template {
        Some(template) => Some(machine.thread_pointer(lld, template.start, template.size, template.align)),
        None => image.tls.map(|tls| machine.thread_pointer(lld, tls.start, tls.end - tls.start, tls.align)),
    }
}

impl Rebuilt {
    /// The block's aligned end: x86-64's thread pointer.
    pub fn end(&self) -> u64 {
        self.start + self.size.next_multiple_of(self.align)
    }

    /// Lay out sections given in link order, each by whether it is
    /// zero-filled, its size and its alignment, as a full link does:
    /// initialized data, then zero-filled data from its strictest
    /// alignment on. Returns each one's offset in the template.
    pub fn lay_out(sections: &[(bool, u64, u64)]) -> (Vec<u64>, Rebuilt) {
        let strictest = |zeroed: bool| sections.iter().filter(|s| s.0 == zeroed).map(|s| s.2.max(1)).max().unwrap_or(1);
        let mut offsets = vec![0; sections.len()];
        let mut at = 0u64;
        let mut fill = |zeroed: bool, at: &mut u64| {
            for (offset, &(_, size, align)) in offsets.iter_mut().zip(sections).filter(|(_, s)| s.0 == zeroed) {
                *at = at.next_multiple_of(align.max(1));
                *offset = *at;
                *at += size;
            }
        };
        fill(false, &mut at);
        let initialized = at;
        if sections.iter().any(|s| s.0) {
            at = at.next_multiple_of(strictest(true));
        }
        let zeroed = at;
        fill(true, &mut at);
        let align = strictest(false).max(strictest(true));
        (offsets, Rebuilt { start: 0, initialized, zeroed, size: at, align })
    }
}

#[cfg(test)]
mod tests {
    use super::Rebuilt;

    #[test]
    fn a_template_is_initialized_data_then_zeroed_data_each_aligned() {
        // Two objects: 8 and 4 bytes of data, then 0x43 bytes aligned to 64
        // and 0x24 aligned to 32 of zero-filled data, as a full link of
        // them measured.
        let sections = [(false, 8, 4), (true, 0x43, 64), (false, 4, 4), (true, 0x24, 32)];
        let (offsets, template) = Rebuilt::lay_out(&sections);
        assert_eq!(offsets, [0, 0x40, 8, 0xa0]);
        assert_eq!((template.initialized, template.zeroed, template.size, template.align), (0xc, 0x40, 0xc4, 64));
        assert_eq!(Rebuilt { start: 0x1000, ..template }.end(), 0x1100);
    }
}
