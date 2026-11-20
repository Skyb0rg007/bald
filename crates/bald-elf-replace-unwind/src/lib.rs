//! The unwind records of a re-placed image: `.eh_frame` and its search
//! table, in the room the full link left after each, or where a first
//! patch moves them where it left none.
//!
//! A large image has most of a million records in tens of megabytes. A
//! patch touches what it changes: it empties the records of the code it
//! replaces, which the search table finds, appends those of the code it
//! lays out, and merges both into the table. The records it leaves are
//! not read, unless a first patch has to move them all.
use bald_elf_replace_eh::{Selected, empty, fde_at, header, initial_location, moved, parse, range_of};
use bald_elf_replace_elf::{Rela, Writes, span};
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Old, Plan, replaced};
use bald_elf_replace_reloc::Context;
use bald_elf_replace_state::State;

/// The four bytes a search table of this crate starts with: version 1, a
/// PC-relative pointer to the records, a count, and entries relative to the
/// table.
const TABLE: [u8; 4] = [1, 0x1b, 0x03, 0x3b];

/// The records `selected` of an object laid out by `laid`, relocated to
/// load at `base`.
fn relocated(
    image: &Image<'_>,
    laid: &bald_elf_replace_plan::Laid,
    selected: &Selected,
    base: u64,
) -> Result<Vec<u8>, String> {
    let machine = image.machine.ok_or("the image's machine is not re-placed")?;
    let context = Context { pie: image.pie, shared: false, relax: false, lld: false, thread_pointer: None };
    let mut bytes = selected.bytes.clone();
    let target_of = |rela: &Rela| {
        let target = laid.targets.get(rela.sym as usize).copied().flatten();
        target.ok_or_else(|| "an unwind record's symbol was not resolved".to_owned())
    };
    let with_target = |rela: &Rela| Ok(((rela.kind, rela.offset, rela.addend), target_of(rela)?));
    let paired = machine.paired(base, &mut selected.relocations.iter().map(with_target), &context)?;
    for rela in &selected.relocations {
        let target = target_of(rela)?;
        let fields = (rela.kind, rela.offset, rela.addend);
        if machine.apply(&mut bytes, base, false, fields, &target, &context, &paired)?.is_some() {
            return Err("an unwind record would need a dynamic relocation".into());
        }
    }
    Ok(bytes)
}

/// Rewrite the records and the table for the patch `plan` makes of
/// `objects`. Returns their sizes.
pub fn rewrite(
    image: &Image<'_>,
    state: &mut State,
    first: bool,
    objects: &[(&Object<'_>, &Old)],
    plan: &Plan,
    writes: &mut Writes,
) -> Result<(u64, u64), String> {
    // The full link's own records and table, where it left room after
    // them, are as good as ones a patch moved.
    let here = image.elf.find(b".eh_frame").is_some_and(|i| image.elf.sections[i].addr == state.eh_frame.vaddr);
    let table = span(image.elf.data, state.eh_frame_hdr.offset, state.eh_frame_hdr.used);
    let Some(table) = table.filter(|table| (!first || here) && table.starts_with(&TABLE)) else {
        return rebuild(image, state, first, objects, plan, writes);
    };
    // A debug build makes both and compares them.
    let whole = cfg!(debug_assertions).then(|| {
        let (mut state, mut writes) = (state.clone(), Writes::default());
        rebuild(image, &mut state, first, objects, plan, &mut writes).map(|sizes| (sizes, state, writes))
    });
    let made = writes.bytes.len();
    let sizes = update(image, state, objects, plan, table, writes)?;
    if let Some(whole) = whole {
        let (all, rebuilt, other) = whole?;
        let regions = [(state.eh_frame.offset, sizes.0), (state.eh_frame_hdr.offset, sizes.1)];
        let regions = regions.into_iter().chain(original(image).map(|section| (section.offset, section.size)));
        for (offset, size) in regions {
            let written = |puts: &[(u64, Vec<u8>)]| {
                let mut bytes = span(image.elf.data, offset, size).map(<[u8]>::to_vec).unwrap_or_else(|| {
                    let held = (image.elf.data.len() as u64).saturating_sub(offset).min(size);
                    let mut bytes = span(image.elf.data, offset, held).unwrap_or_default().to_vec();
                    bytes.resize(size as usize, 0);
                    bytes
                });
                for (at, put) in puts.iter().filter(|(at, _)| (offset..offset + size).contains(at)) {
                    let start = (at - offset) as usize;
                    let end = (start + put.len()).min(bytes.len());
                    bytes[start..end].copy_from_slice(&put[..end - start]);
                }
                bytes
            };
            assert!(written(&writes.bytes[made..]) == written(&other.bytes), "unwind records at {offset:#x} differ");
        }
        assert_eq!(
            (all, rebuilt.eh_frame.used, rebuilt.eh_frame_hdr.used),
            (sizes, state.eh_frame.used, state.eh_frame_hdr.used)
        );
    }
    Ok(sizes)
}

/// The image's original copy of the records, which crtbegin may still
/// register: its section, kept for strip and objcopy.
fn original(image: &Image<'_>) -> Option<bald_elf_replace_elf::Section> {
    let index = image.elf.find(b".bald.eh_frame.orig").or_else(|| image.elf.find(b".eh_frame"))?;
    Some(image.elf.sections[index])
}

/// Every record read, emptied or kept, and the table built of them all.
fn rebuild(
    image: &Image<'_>,
    state: &mut State,
    first: bool,
    objects: &[(&Object<'_>, &Old)],
    plan: &Plan,
    writes: &mut Writes,
) -> Result<(u64, u64), String> {
    let code = replaced(objects, true);
    let old_code = |address: u64| code.contains(address);
    // A first patch reads the image's records once: they are the original
    // copy, and the moved one has each record where they have it.
    let own = match image.elf.find(b".eh_frame").filter(|_| first) {
        Some(index) => {
            let bytes = image.elf.bytes(index).ok_or("the image's .eh_frame is malformed")?;
            Some((image.elf.sections[index], bytes, parse(bytes)?))
        }
        None => None,
    };
    let read;
    // Empty stale ranges in the original copy too.
    if let Some(section) = original(image) {
        let bytes = span(image.elf.data, section.offset, section.size).ok_or("the original .eh_frame is malformed")?;
        let frames = match &own {
            Some((own, _, frames)) if own.offset == section.offset && own.size == section.size => frames,
            _ => {
                read = parse(bytes)?;
                &read
            }
        };
        for fde in &frames.fdes {
            let begin = initial_location(bytes, fde, section.addr).ok_or("an original FDE is malformed")?;
            if old_code(begin) {
                let mut record = bytes[fde.start..fde.end].to_vec();
                let within = bald_elf_replace_eh::Fde { range: fde.range - fde.start, ..*fde };
                empty(&mut record, &within).ok_or("an original FDE is malformed")?;
                writes.put(section.offset + fde.start as u64, record);
            }
        }
    }
    // The records as they are, moved where they can grow on a first patch.
    let mut records = if first {
        let (section, bytes, frames) = own.as_ref().ok_or("the image has no .eh_frame")?;
        let mut moved =
            moved(bytes, frames, section.addr, state.eh_frame.vaddr).ok_or("the image's .eh_frame cannot move")?;
        moved.truncate(frames.end);
        moved
    } else {
        let records = span(image.elf.data, state.eh_frame.offset, state.eh_frame.used);
        records.ok_or("the moved .eh_frame is gone")?.to_vec()
    };
    let moved;
    let frames = match &own {
        Some((_, _, frames)) => frames,
        None => {
            moved = parse(&records)?;
            &moved
        }
    };
    for fde in &frames.fdes {
        let begin = initial_location(&records, fde, state.eh_frame.vaddr).ok_or("an FDE is malformed")?;
        if old_code(begin) {
            empty(&mut records, fde).ok_or("an FDE is malformed")?;
        }
    }
    for laid in &plan.objects {
        if let Some(selected) = &laid.eh {
            let base = state.eh_frame.vaddr + records.len() as u64;
            records.extend_from_slice(&relocated(image, laid, selected, base)?);
        }
    }
    let used = records.len() as u64;
    records.extend_from_slice(&[0; 4]);
    if records.len() as u64 > state.eh_frame.capacity {
        return Err("the moved .eh_frame is full".into());
    }
    let frames = parse(&records)?;
    let header = header(&records, &frames, state.eh_frame.vaddr, state.eh_frame_hdr.vaddr)
        .ok_or("the .eh_frame_hdr table cannot be built")?;
    if header.len() as u64 > state.eh_frame_hdr.capacity {
        return Err("the moved .eh_frame_hdr is full".into());
    }
    state.eh_frame.used = used;
    state.eh_frame_hdr.used = header.len() as u64;
    let sizes = (records.len() as u64, header.len() as u64);
    writes.put(state.eh_frame.offset, records);
    writes.put(state.eh_frame_hdr.offset, header);
    Ok(sizes)
}

/// The records and `table`, which an earlier patch built, changed where
/// this patch changes them.
fn update(
    image: &Image<'_>,
    state: &mut State,
    objects: &[(&Object<'_>, &Old)],
    plan: &Plan,
    table: &[u8],
    writes: &mut Writes,
) -> Result<(u64, u64), String> {
    let malformed = || "the moved .eh_frame_hdr is malformed".to_owned();
    let (frame, at) = (state.eh_frame, state.eh_frame_hdr.vaddr);
    let records = span(image.elf.data, frame.offset, frame.used).ok_or("the moved .eh_frame is gone")?;
    let (entries, rest) = table.get(12..).ok_or_else(malformed)?.as_chunks::<8>();
    if !rest.is_empty() || table[8..12] != (entries.len() as u32).to_le_bytes() {
        return Err(malformed());
    }
    let field = |entry: &[u8; 8], k: usize| i32::from_le_bytes([entry[k], entry[k + 1], entry[k + 2], entry[k + 3]]);
    let location = |entry: &[u8; 8]| at.wrapping_add(i64::from(field(entry, 0)) as u64);
    let record = |entry: &[u8; 8]| at.wrapping_add(i64::from(field(entry, 4)) as u64);
    // The table is in the order of the functions: those of each range of
    // code the patch replaces are together.
    let mut gone = Vec::new();
    let original = original(image);
    for &(start, size, _) in objects.iter().flat_map(|(_, old)| old.replaced()).filter(|range| range.2) {
        let first = entries.partition_point(|entry| location(entry) < start);
        for (index, entry) in
            entries.iter().enumerate().skip(first).take_while(|(_, e)| location(e).wrapping_sub(start) < size)
        {
            let within = usize::try_from(record(entry).wrapping_sub(frame.vaddr)).map_err(|_| malformed())?;
            let fde = fde_at(records, within).ok_or("an FDE is malformed")?;
            // A record with its address range emptied, as `bytes` have it.
            let emptied = |bytes: &[u8]| {
                let mut record = bytes.get(fde.start..fde.end)?.to_vec();
                empty(&mut record, &bald_elf_replace_eh::Fde { range: fde.range - fde.start, ..fde })?;
                Some(record)
            };
            // The original copy holds the image's own records where the
            // moved ones are: one starts as its moved copy does.
            let copy =
                original.and_then(|section| Some((section, span(image.elf.data, section.offset, section.size)?)));
            let same = |bytes: &&[u8]| bytes.get(fde.start..fde.start + 8) == records.get(fde.start..fde.start + 8);
            if let Some((section, bytes)) = copy.filter(|(_, bytes)| same(bytes)) {
                writes.put(section.offset + fde.start as u64, emptied(bytes).ok_or("an original FDE is malformed")?);
            }
            writes.put(frame.offset + fde.start as u64, emptied(records).ok_or("an FDE is malformed")?);
            gone.push(index);
        }
    }
    gone.sort_unstable();
    gone.dedup();
    // The records of what the patch lays out follow the others.
    let (mut tail, mut added) = (Vec::new(), Vec::new());
    for laid in &plan.objects {
        if let Some(selected) = &laid.eh {
            let base = frame.vaddr + frame.used + tail.len() as u64;
            let bytes = relocated(image, laid, selected, base)?;
            for fde in parse(&bytes)?.fdes.iter().filter(|fde| range_of(&bytes, fde).is_some_and(|range| range != 0)) {
                let begin = initial_location(&bytes, fde, base).ok_or("an FDE is malformed")?;
                added.push((begin, base + fde.start as u64));
            }
            tail.extend_from_slice(&bytes);
        }
    }
    let used = frame.used + tail.len() as u64;
    tail.extend_from_slice(&[0; 4]);
    if used + 4 > frame.capacity {
        return Err("the moved .eh_frame is full".into());
    }
    added.sort_unstable();
    // The table without the entries that went, and with the new in place.
    let count = entries.len() - gone.len() + added.len();
    let mut built = Vec::with_capacity(12 + count * 8);
    built.extend_from_slice(table.get(..8).ok_or_else(malformed)?);
    built.extend_from_slice(&u32::try_from(count).map_err(|_| malformed())?.to_le_bytes());
    let (mut gone, mut added) = (gone.into_iter().peekable(), added.into_iter().peekable());
    let encoded = |(begin, record): (u64, u64)| -> Result<[u8; 8], String> {
        let relative = |address: u64| i32::try_from(address.wrapping_sub(at) as i64).map_err(|_| malformed());
        let (begin, record) = (relative(begin)?.to_le_bytes(), relative(record)?.to_le_bytes());
        Ok([begin[0], begin[1], begin[2], begin[3], record[0], record[1], record[2], record[3]])
    };
    for (index, entry) in entries.iter().enumerate() {
        while let Some(new) = added.next_if(|&new| new < (location(entry), record(entry))) {
            built.extend_from_slice(&encoded(new)?);
        }
        if gone.next_if_eq(&index).is_none() {
            built.extend_from_slice(entry);
        }
    }
    for new in added {
        built.extend_from_slice(&encoded(new)?);
    }
    if built.len() as u64 > state.eh_frame_hdr.capacity {
        return Err("the moved .eh_frame_hdr is full".into());
    }
    let sizes = (used + 4, built.len() as u64);
    writes.put(frame.offset + frame.used, tail);
    state.eh_frame.used = used;
    state.eh_frame_hdr.used = built.len() as u64;
    // Written from the first entry that differs.
    let same = built.iter().zip(table).skip(12).take_while(|(new, old)| new == old).count() / 8 * 8;
    writes.put(state.eh_frame_hdr.offset, built[..12].to_vec());
    writes.put(state.eh_frame_hdr.offset + 12 + same as u64, built[12 + same..].to_vec());
    Ok(sizes)
}
