//! Where the sections a link does not load go in the file, after the loaded
//! ones; and with `--incremental`, room after each debug section, which a
//! re-placing patch appends a changed object's contributions to in place.
//! The room is a hole in the file.

use bald_address_domains::FileOffset;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{Arch, SHF_ALLOC};
use bald_layout_merge_types::{OutputSection, OutputSectionId};

/// Place the sections `order` names that a link does not load from file
/// offset `off` on, advancing it. A size a script's location counter wrapped
/// (moved backwards) leaves no file offset to place the section at.
pub fn lay_out(outsecs: &mut [OutputSection], order: &[OutputSectionId], off: &mut u64) -> anyhow::Result<()> {
    for &i in order {
        let section = &mut outsecs[i];
        if section.flags & SHF_ALLOC == 0 && !section.is_nobits() {
            let start = off.checked_next_multiple_of(section.align.max(1));
            let Some((start, end)) = start.and_then(|start| Some((start, start.checked_add(section.size)?))) else {
                return Err(bald_error::invalid_invocation(format!(
                    "unable to place section {} at file offset {:#x}; check your linker script for overflows",
                    section.name.escape_ascii(),
                    *off
                )));
            };
            section.offset = FileOffset::new(start);
            *off = end;
        } else if section.flags & SHF_ALLOC == 0 {
            section.offset = FileOffset::new(*off);
        }
    }
    Ok(())
}

/// The room after a debug section of `size` bytes.
pub(crate) fn room(size: u64) -> u64 {
    size / 2 + (64 << 10)
}

/// The room a link leaves after its unwind records, after their search
/// table and after its dynamic relocations, of `size` bytes: as much again
/// and a little, which is what a first patch gave the copies it moved.
pub fn unwind_room(name: &[u8], size: u64) -> u64 {
    match name {
        b".eh_frame" if size != 0 => size + (256 << 10),
        b".eh_frame_hdr" | b".rela.dyn" | b".relr.dyn" if size != 0 => size + (64 << 10),
        _ => 0,
    }
}

/// The sections `unwind_room` is left after.
fn unwinds(section: &&mut OutputSection) -> bool {
    section.flags & SHF_ALLOC != 0 && !section.is_nobits() && unwind_room(&section.name, section.size) != 0
}

/// With `slack`, lay the non-allocated sections out again from where the
/// first one starts, with room after each debug section. Returns the new end
/// of the file's section data, given the old one. With `unwind`, the
/// unwind sections that `protected_room` made longer by their room are
/// what they hold again: the room stays, as address space no section has.
pub fn add_room(slack: bool, unwind: bool, outsecs: &mut [OutputSection], order: &[OutputSectionId], end: u64) -> u64 {
    for section in outsecs.iter_mut().filter(|_| unwind).filter(unwinds) {
        // `size + size + k` was made of `size`.
        let k = unwind_room(&section.name, 1) - 1;
        section.size = (section.size - k) / 2;
    }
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

/// The output sections of addresses the loader makes read-only once it
/// has relocated them, other than the global offset table.
fn relocated(section: &&OutputSection) -> bool {
    section.name.starts_with(b".data.rel.ro")
}

/// The room a link with these sections leaves for a patch at the end of
/// its global offset table: a quarter of its relocated data, and 16 KiB.
pub fn protected(outsecs: &[OutputSection], arch: Arch, got_size: u64) -> u64 {
    let size: u64 = outsecs.iter().filter(relocated).map(|section| section.size).sum();
    let requested = align_up(size / 4, 16) + (16 << 10);
    if arch.is_aarch64()
        && let Some(slots) =
            outsecs.iter().find(|section| section.size != 0 && matches!(section.name.as_ref(), b".igot" | b".igot.plt"))
    {
        // Hosted input bytes have their own extent/alignment after the
        // generated GOT. Do not infer spare protected capacity around them.
        if outsecs.iter().any(|section| section.name.as_ref() == b".got" && section.inputs.any()) {
            return 0;
        }
        // Small-PIC IFUNC loads reach only 32 KiB from Page(GOT). Leave
        // space for the real GOT, every resolver slot, its alignment and
        // the worst within-page GOT offset before reserving unused bytes.
        let used = align_up(got_size, 16)
            .saturating_add(slots.size)
            .saturating_add(slots.align.max(1) - 1)
            .saturating_add(0xfff);
        return requested.min((1u64 << 15).saturating_sub(used) & !15);
    }
    requested
}

/// With `slack`, room at the end of a writable `.got`: zeros that the
/// loader makes read-only after relocation with the table. What a patch
/// must keep so (a slot it adds to the table, a changed object's
/// `.data.rel.ro` that no longer fits where it was) goes there, and not
/// in a patch segment that stays writable.
pub fn protected_room(slack: bool, arch: Arch, got_size: u64, outsecs: &mut [OutputSection]) {
    if !slack {
        return;
    }
    // And room after the unwind records and their table, for as long as
    // the addresses are being given out (`add_room`).
    for section in outsecs.iter_mut().filter(unwinds) {
        section.size += unwind_room(&section.name, section.size);
    }
    let room = protected(outsecs, arch, got_size);
    let table = |section: &&mut OutputSection| {
        section.name.as_ref() == b".got" && section.flags & bald_elf_types::SHF_WRITE != 0 && !section.is_nobits()
    };
    if let Some(table) = outsecs.iter_mut().find(table) {
        table.size = align_up(table.size, 16) + room;
    }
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
