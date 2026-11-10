//! Where the sections a link does not load go in the file, after the loaded
//! ones; and with `--incremental`, room after each debug section, which a
//! re-placing patch appends a changed object's contributions to in place
//! (`docs/elf-incremental.md`). The room is a hole in the file.

use bald_address_domains::FileOffset;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::SHF_ALLOC;
use bald_layout_merge_types::{OutputSection, OutputSectionId};

/// Place the sections `order` names that a link does not load from file
/// offset `off` on, advancing it.
pub fn lay_out(outsecs: &mut [OutputSection], order: &[OutputSectionId], off: &mut u64) {
    for &i in order {
        let section = &mut outsecs[i];
        if section.flags & SHF_ALLOC == 0 && !section.is_nobits() {
            *off = align_up(*off, section.align.max(1));
            section.offset = FileOffset::new(*off);
            *off += section.size;
        } else if section.flags & SHF_ALLOC == 0 {
            section.offset = FileOffset::new(*off);
        }
    }
}

/// The room after a debug section of `size` bytes.
pub fn room(size: u64) -> u64 {
    size / 2 + (64 << 10)
}

/// With `slack`, lay the non-allocated sections out again from where the
/// first one starts, with room after each debug section. Returns the new end
/// of the file's section data, given the old one.
pub fn add_room(slack: bool, outsecs: &mut [OutputSection], order: &[OutputSectionId], end: u64) -> u64 {
    if !slack {
        return end;
    }
    let unloaded = |section: &OutputSection| section.flags & SHF_ALLOC == 0;
    let Some(start) =
        (order.iter()).map(|&i| &outsecs[i]).filter(|s| unloaded(s) && !s.is_nobits()).map(|s| s.offset.get()).min()
    else {
        return end;
    };
    let mut cursor = start;
    for &i in order {
        let section = &mut outsecs[i];
        if !unloaded(section) || section.offset.get() < start {
            continue;
        }
        if section.is_nobits() {
            section.offset = FileOffset::new(cursor);
            continue;
        }
        cursor = align_up(cursor, section.align.max(1));
        section.offset = FileOffset::new(cursor);
        cursor += section.size;
        if section.name.starts_with(b".debug_") && section.size != 0 {
            cursor += room(section.size);
        }
    }
    cursor.max(end)
}

/// The rooms `add_room` left, up to `end`: no section covers them and a full
/// link writes nothing there, so the finished file reads as zeros in them.
pub fn rooms(outsecs: &[OutputSection], order: &[OutputSectionId], end: u64) -> Vec<(u64, u64)> {
    let mut rooms = Vec::new();
    let mut pending: Option<(u64, u64)> = None;
    for &i in order {
        let section = &outsecs[i];
        if section.flags & SHF_ALLOC != 0 || section.is_nobits() {
            continue;
        }
        let offset = section.offset.get();
        rooms.extend(pending.take().filter(|&(start, stop)| offset >= stop || offset + section.size <= start));
        if section.name.starts_with(b".debug_") && section.size != 0 {
            pending = Some((offset + section.size, offset + section.size + room(section.size)));
        }
    }
    rooms.extend(pending.filter(|&(_, stop)| end >= stop));
    rooms
}
