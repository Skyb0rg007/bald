//! The image tables a re-placing patch rebuilds: `.eh_frame`, its search
//! table, `.rela.dyn` and the program headers.

use crate::apply::Applied;
use bald_elf_replace_elf::{Rela, Segment, Writes};
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Old, Plan, replaced};
use bald_elf_replace_relr::Extent;
use bald_elf_replace_state::{Area, State};
use bald_elf_types::{DT_RELA, DT_RELACOUNT, DT_RELASZ, PF_R, PF_W, PF_X, PT_GNU_EH_FRAME, PT_LOAD};
use rayon::prelude::*;

use bald_elf_replace_headers::Tables;

fn extent(area: Area, size: u64) -> Extent {
    (area.vaddr, area.offset, size)
}

fn segment_at(image: &Image<'_>, index: usize) -> u64 {
    image.elf.header.phoff + (index * bald_elf_replace_elf::SEGMENT_SIZE) as u64
}

#[allow(clippy::too_many_arguments)]
pub fn rewrite(
    image: &Image<'_>,
    state: &mut State,
    first: bool,
    objects: &[(&Object<'_>, &Old)],
    plan: &Plan,
    applied: &Applied,
    exports: Option<&bald_elf_replace_dynsym::Rebuilt>,
    writes: &mut Writes,
) -> Result<Tables, String> {
    let (eh_size, hdr_size) = bald_elf_replace_unwind::rewrite(image, state, first, objects, plan, writes)?;
    let index = image.eh_frame_header().ok_or("the image has no PT_GNU_EH_FRAME")?;
    let hdr = Segment {
        kind: PT_GNU_EH_FRAME,
        flags: PF_R,
        offset: state.eh_frame_hdr.offset,
        vaddr: state.eh_frame_hdr.vaddr,
        filesz: hdr_size,
        memsz: hdr_size,
        align: 4,
    };
    writes.put(segment_at(image, index), hdr.encode().to_vec());
    let (rela_dyn, relr) = rela_dyn(image, state, objects, (plan, applied), exports, writes)?;
    // A thread-local template laid out afresh: the loader's segment, and
    // the two sections that are its parts.
    let mut moved = exports.map(|e| e.sections.clone()).unwrap_or_default();
    if let Some(template) = plan.template {
        let index = (0..image.elf.segments.len()).find(|&i| image.elf.segments[i].kind == bald_elf_types::PT_TLS);
        let index = index.ok_or("the image has no thread-local segment")?;
        let offset = image.elf.offset_of(template.start).or_else(|| {
            let within = template.start.checked_sub(state.data.vaddr).filter(|&at| at < state.data.capacity)?;
            Some(state.data.offset + within)
        });
        let offset = offset.ok_or("the thread-local template is not in the file")?;
        let segment = Segment {
            kind: bald_elf_types::PT_TLS,
            flags: PF_R,
            offset,
            vaddr: template.start,
            filesz: template.initialized,
            memsz: template.size,
            align: template.align,
        };
        writes.put(segment_at(image, index), segment.encode().to_vec());
        moved.push((b".tdata", (template.start, offset, template.initialized)));
        let zeroed = template.size - template.zeroed;
        moved.push((b".tbss", (template.start + template.zeroed, offset + template.initialized, zeroed)));
    }
    if first {
        // The segments are laid out on the image's own page size, which an
        // AArch64 loader may hold them to.
        let pages = image.elf.segments.iter().filter(|s| s.kind == PT_LOAD).map(|s| s.align).max();
        let align = if image.machine == Some(bald_elf_replace_arch::Machine::X86_64) {
            0x1000
        } else {
            pages.unwrap_or(0).max(0x1000)
        };
        let spare = image.spare_segments();
        for (n, (area, flags)) in
            [(state.code, PF_R | PF_X), (state.rodata, PF_R), (state.data, PF_R | PF_W)].into_iter().enumerate()
        {
            let load = Segment {
                kind: PT_LOAD,
                flags,
                offset: area.offset,
                vaddr: area.vaddr,
                filesz: area.capacity,
                memsz: area.capacity,
                align,
            };
            writes.put(segment_at(image, spare[n]), load.encode().to_vec());
        }
    }
    Ok(Tables {
        eh_frame: extent(state.eh_frame, eh_size),
        eh_frame_hdr: extent(state.eh_frame_hdr, hdr_size),
        rela_dyn,
        relr,
        dynamic: moved,
        versioned: exports.and_then(|e| e.versioned),
    })
}

/// `.rela.dyn` without the changed objects' old entries and with their new
/// ones, relative relocations first.
fn rela_dyn(
    image: &Image<'_>,
    state: &mut State,
    objects: &[(&Object<'_>, &Old)],
    (plan, applied): (&Plan, &Applied),
    exports: Option<&bald_elf_replace_dynsym::Rebuilt>,
    writes: &mut Writes,
) -> Result<(Option<Extent>, Option<Extent>), String> {
    let set = |writes: &mut Writes, tag: i64, value: u64| -> Result<(), String> {
        let dynamic = image.dynamic.as_ref().ok_or("the image has no .dynamic")?;
        let (at, _) = dynamic.get(tag as u64).ok_or("a dynamic entry is missing")?;
        writes.put(at + 8, value.to_le_bytes().to_vec());
        Ok(())
    };
    let old = replaced(objects, false);
    let in_old = |address: u64| old.contains(address);
    // The relative ones a link packs are in a table of their own.
    let relative = image.machine.ok_or("the image's machine is not re-placed")?.kinds().relative;
    let (new, relr) = bald_elf_replace_relr::rewrite(image, state, &in_old, &applied.dynamic, relative, writes)?;
    // Where nothing renumbers the symbols, the table the last patch left
    // is changed where this one changes it.
    let made = writes.bytes.len();
    let plain = exports.is_none() && plan.template.is_none();
    let changed = plain.then(|| in_place(image, state, &in_old, &new, writes)).flatten();
    if let Some((size, relative)) = changed {
        if cfg!(debug_assertions) {
            // A debug build makes the table whole too, and compares them.
            let relative_kind = image.machine.ok_or("the image's machine is not re-placed")?.kinds().relative;
            let current = image.rela_dyn().map(|(_, records)| records).unwrap_or_default();
            let kept = current.into_iter().filter(|r| !in_old(r.offset));
            let mut whole: Vec<Rela> = kept.chain(new.iter().copied()).collect();
            let mut bytes = image.elf.data[state.rela_dyn.offset as usize..][..state.rela_dyn.used as usize].to_vec();
            bytes.resize(size as usize, 0);
            for (at, put) in &writes.bytes[made..] {
                let at = (at - state.rela_dyn.offset) as usize;
                let end = (at + put.len()).min(bytes.len());
                bytes[at.min(end)..end].copy_from_slice(&put[..end - at.min(end)]);
            }
            let records = bytes.as_chunks::<{ bald_elf_replace_elf::RELA_SIZE }>().0;
            let mut patched: Vec<Rela> = records.iter().filter_map(|record| Rela::read(record, 0)).collect();
            let first_other = patched.iter().position(|r| r.kind != relative_kind).unwrap_or(patched.len());
            assert!(first_other as u64 == relative, "the relative relocations are miscounted");
            assert!(patched[first_other..].iter().all(|r| r.kind != relative_kind), "a relative record is late");
            let order = |r: &Rela| (r.offset, r.kind, r.sym, r.addend);
            whole.sort_unstable_by_key(order);
            patched.sort_unstable_by_key(order);
            assert!(whole == patched, "the dynamic relocations differ");
        }
        state.rela_dyn.used = size;
        set(writes, DT_RELASZ, size)?;
        set(writes, DT_RELACOUNT, relative)?;
        return Ok((Some(extent(state.rela_dyn, size)), relr));
    }
    writes.bytes.truncate(made);
    let renumbered = exports.map(|e| e.index.as_slice());
    let Some((_, current)) = image.rela_dyn() else {
        if new.is_empty() {
            return Ok((None, relr));
        }
        return Err("the image has no .rela.dyn for new dynamic relocations".into());
    };
    let dynamic = image.dynamic.as_ref().ok_or("the image has no .dynamic")?;
    // An import that goes takes the entries of the slots it was bound through.
    let unimported = |sym: u32| exports.is_some_and(|e| e.unimported.contains(&sym));
    // A template laid out afresh lays out every object that reads a
    // thread-local: a slot for an exported one that none reads now goes.
    let symbols = image.dynsym.and_then(|table| image.elf.symbols(table)).unwrap_or_default();
    let kinds = image.machine.ok_or("the image's machine is not re-placed")?.kinds();
    let unread = |r: &Rela| {
        plan.template.is_some()
            && !bald_elf_replace_elf::shared()
            && r.kind == kinds.thread_offset
            && symbols.get(r.sym as usize).is_some_and(|symbol| r.sym != 0 && symbol.shndx != 0)
            && !plan.thread_slots.contains(&r.offset)
    };
    let kept = |r: &Rela| !in_old(r.offset) && !unimported(r.sym) && !unread(r);
    let mut records: Vec<Rela> = current.into_iter().filter(kept).collect();
    bald_elf_replace_tls::retell(image, &plan.thread_own, &mut records, writes)?;
    records.extend_from_slice(&new);
    // Each names its symbol where the patch put it: an export among the
    // others again, an import the patch adds after the image's.
    // A slot that bound an export the patch removes goes with it: nothing
    // refers to the name any more.
    let removed =
        |sym: u32| renumbered.and_then(|index| index.get(sym as usize)) == Some(&bald_elf_replace_dynsym::GONE);
    records.retain(|record| !removed(record.sym));
    for record in records.iter_mut().filter(|_| renumbered.is_some()) {
        record.sym = bald_elf_replace_dynsym::renumbered(renumbered.unwrap_or_default(), record.sym)?;
    }
    records.sort_by_key(|r| r.kind != kinds.relative);
    let relative = (records.iter()).take_while(|r| r.kind == kinds.relative);
    let relative = relative.count() as u64;
    let bytes: Vec<u8> = records.iter().flat_map(|r| r.encode()).collect();
    let size = bytes.len() as u64;
    if size > state.rela_dyn.capacity {
        return Err("the moved .rela.dyn is full".into());
    }
    state.rela_dyn.used = size;
    writes.put(state.rela_dyn.offset, bytes);
    set(writes, DT_RELA, state.rela_dyn.vaddr)?;
    set(writes, DT_RELASZ, size)?;
    if dynamic.get(DT_RELACOUNT as u64).is_some() {
        set(writes, DT_RELACOUNT, relative)?;
    }
    Ok((Some(extent(state.rela_dyn, size)), relr))
}

/// Change the table an earlier patch left where this one changes it:
/// records at addresses `gone` holds of go, and `new` come. A
/// position-independent image has a million, of which a patch changes a
/// few, and the loader takes them in any order with the relative ones
/// first: a record that comes takes the place of one that goes, and the
/// few that are not relative are written after the others. Returns the
/// table's size and how many are relative, or `None` where the table is
/// not one to change so.
fn in_place(
    image: &Image<'_>,
    state: &State,
    gone: &(dyn Fn(u64) -> bool + Sync),
    new: &[Rela],
    writes: &mut Writes,
) -> Option<(u64, u64)> {
    const SIZE: usize = bald_elf_replace_elf::RELA_SIZE;
    let dynamic = image.dynamic.as_ref()?;
    let relative = image.machine?.kinds().relative;
    let (area, tagged) = (state.rela_dyn, (dynamic.get(DT_RELA as u64)?.1, dynamic.get(DT_RELASZ as u64)?.1));
    let table = bald_elf_replace_elf::span(image.elf.data, area.offset, area.used)
        .filter(|_| tagged == (area.vaddr, area.used))?;
    let (count, split) = (table.len() / SIZE, usize::try_from(image.relative_count()?).ok()?);
    // The others are few: a link binds what it can itself.
    if split > count || count - split > 1 << 12 {
        return None;
    }
    let record = |i: usize| Rela::read(table, i * SIZE);
    let goes = |&i: &usize| record(i).is_none_or(|record| gone(record.offset));
    let holes: Vec<usize> = (0..split).into_par_iter().with_min_len(1 << 12).filter(goes).collect();
    let (coming, mut others): (Vec<Rela>, Vec<Rela>) = new.iter().partition(|record| record.kind == relative);
    let relatives = split - holes.len() + coming.len();
    let mut put = |at: usize, record: &Rela| writes.put(area.offset + (at * SIZE) as u64, record.encode().to_vec());
    // A new record in each hole, and the rest after the last.
    let filled = holes.len().min(coming.len());
    holes.iter().zip(&coming).for_each(|(&hole, record)| put(hole, record));
    coming[filled..].iter().enumerate().for_each(|(n, record)| put(split + n, record));
    // The holes left are filled from the end, which closes up.
    let mut last = (relatives..split).rev().filter(|i| holes.binary_search(i).is_err());
    for &hole in holes[filled..].iter().filter(|&&hole| hole < relatives) {
        put(hole, &record(last.next()?)?);
    }
    let kept = (split..count).filter_map(record).filter(|record| !gone(record.offset));
    others.splice(0..0, kept);
    let size = ((relatives + others.len()) * SIZE) as u64;
    let bytes: Vec<u8> = others.iter().flat_map(|record| record.encode()).collect();
    writes.put(area.offset + (relatives * SIZE) as u64, bytes);
    (size <= area.capacity).then_some((size, relatives as u64))
}
