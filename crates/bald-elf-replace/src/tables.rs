//! The image tables a re-placing patch rebuilds: `.eh_frame`, its search
//! table, `.rela.dyn` and the program headers.

use crate::apply::Applied;
use bald_elf_replace_elf::{Rela, Segment, Writes};
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Old, Plan, replaced};
use bald_elf_replace_reloc::Context;
use bald_elf_replace_state::{Area, State};
use bald_elf_types::{DT_RELA, DT_RELACOUNT, DT_RELASZ, PF_R, PF_W, PF_X, PT_GNU_EH_FRAME, PT_LOAD};

use bald_elf_replace_headers::Tables;

fn extent(area: Area, size: u64) -> (u64, u64, u64) {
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
    let code = replaced(objects, true);
    let old_code = |address: u64| code.contains(address);
    // crtbegin may still register this original copy directly. Empty stale
    // ranges there too, while preserving its section for strip/objcopy.
    if let Some(index) = image.elf.find(b".bald.eh_frame.orig").or_else(|| image.elf.find(b".eh_frame")) {
        let section = image.elf.sections[index];
        let mut original = image.elf.bytes(index).ok_or("the original .eh_frame is malformed")?.to_vec();
        let frames = bald_elf_replace_eh::parse(&original)?;
        let mut changed = false;
        for fde in &frames.fdes {
            let begin = bald_elf_replace_eh::initial_location(&original, fde, section.addr)
                .ok_or("an original FDE is malformed")?;
            if old_code(begin) {
                bald_elf_replace_eh::empty(&mut original, fde).ok_or("an original FDE is malformed")?;
                changed = true;
            }
        }
        if changed {
            writes.put(section.offset, original);
        }
    }
    // The records as they are, moved where they can grow on a first patch.
    let mut records = if first {
        let index = image.elf.find(b".eh_frame").ok_or("the image has no .eh_frame")?;
        let section = image.elf.sections[index];
        let bytes = image.elf.bytes(index).ok_or("the image's .eh_frame is malformed")?;
        let frames = bald_elf_replace_eh::parse(bytes)?;
        let mut moved = bald_elf_replace_eh::moved(bytes, &frames, section.addr, state.eh_frame.vaddr)
            .ok_or("the image's .eh_frame cannot move")?;
        moved.truncate(frames.end);
        moved
    } else {
        bald_elf_replace_elf::span(image.elf.data, state.eh_frame.offset, state.eh_frame.used)
            .ok_or("the moved .eh_frame is gone")?
            .to_vec()
    };
    let frames = bald_elf_replace_eh::parse(&records)?;
    for fde in &frames.fdes {
        let begin =
            bald_elf_replace_eh::initial_location(&records, fde, state.eh_frame.vaddr).ok_or("an FDE is malformed")?;
        if old_code(begin) {
            bald_elf_replace_eh::empty(&mut records, fde).ok_or("an FDE is malformed")?;
        }
    }
    let machine = image.machine.ok_or("the image's machine is not re-placed")?;
    let context = Context { pie: image.pie, relax: false, lld: false, thread_pointer: None };
    for laid in &plan.objects {
        let Some(selected) = &laid.eh else {
            continue;
        };
        let at = records.len();
        let mut bytes = selected.bytes.clone();
        let base = state.eh_frame.vaddr + at as u64;
        let target_of = |rela: &Rela| {
            let target = laid.targets.get(rela.sym as usize).copied().flatten();
            target.ok_or_else(|| "an unwind record's symbol was not resolved".to_owned())
        };
        let with_target = |rela: &Rela| Ok(((rela.kind, rela.offset, rela.addend), target_of(rela)?));
        let paired = machine.paired(base, &mut selected.relocations.iter().map(with_target), &context)?;
        for rela in &selected.relocations {
            let target = target_of(rela)?;
            let applied = machine.apply(
                &mut bytes,
                base,
                false,
                (rela.kind, rela.offset, rela.addend),
                &target,
                &context,
                &paired,
            )?;
            if applied.is_some() {
                return Err("an unwind record would need a dynamic relocation".into());
            }
        }
        records.extend_from_slice(&bytes);
    }
    let used = records.len() as u64;
    records.extend_from_slice(&[0; 4]);
    if records.len() as u64 > state.eh_frame.capacity {
        return Err("the moved .eh_frame is full".into());
    }
    let frames = bald_elf_replace_eh::parse(&records)?;
    let header = bald_elf_replace_eh::header(&records, &frames, state.eh_frame.vaddr, state.eh_frame_hdr.vaddr)
        .ok_or("the .eh_frame_hdr table cannot be built")?;
    if header.len() as u64 > state.eh_frame_hdr.capacity {
        return Err("the moved .eh_frame_hdr is full".into());
    }
    state.eh_frame.used = used;
    state.eh_frame_hdr.used = header.len() as u64;
    let eh_size = records.len() as u64;
    writes.put(state.eh_frame.offset, records);
    let hdr_size = header.len() as u64;
    writes.put(state.eh_frame_hdr.offset, header);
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
    let rela_dyn = rela_dyn(image, state, objects, (plan, applied), exports, writes)?;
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
        let align =
            if machine == bald_elf_replace_arch::Machine::X86_64 { 0x1000 } else { pages.unwrap_or(0).max(0x1000) };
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
) -> Result<Option<(u64, u64, u64)>, String> {
    let renumbered = exports.map(|e| e.index.as_slice());
    let Some((_, current)) = image.rela_dyn() else {
        if applied.dynamic.is_empty() {
            return Ok(None);
        }
        return Err("the image has no .rela.dyn for new dynamic relocations".into());
    };
    let dynamic = image.dynamic.as_ref().ok_or("the image has no .dynamic")?;
    let old = replaced(objects, false);
    let in_old = |address: u64| old.contains(address);
    // An import that goes takes the entries of the slots it was bound through.
    let unimported = |sym: u32| exports.is_some_and(|e| e.unimported.contains(&sym));
    // A template laid out afresh lays out every object that reads a
    // thread-local: a slot for an exported one that none reads now goes.
    let symbols = image.dynsym.and_then(|table| image.elf.symbols(table)).unwrap_or_default();
    let kinds = image.machine.ok_or("the image's machine is not re-placed")?.kinds();
    let unread = |r: &Rela| {
        plan.template.is_some()
            && r.kind == kinds.thread_offset
            && symbols.get(r.sym as usize).is_some_and(|symbol| r.sym != 0 && symbol.shndx != 0)
            && !plan.thread_slots.contains(&r.offset)
    };
    let kept = |r: &Rela| !in_old(r.offset) && !unimported(r.sym) && !unread(r);
    let mut records: Vec<Rela> = current.into_iter().filter(kept).collect();
    records.extend_from_slice(&applied.dynamic);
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
    let mut set = |tag: i64, value: u64| -> Result<(), String> {
        let (at, _) = dynamic.get(tag as u64).ok_or("a dynamic entry is missing")?;
        writes.put(at + 8, value.to_le_bytes().to_vec());
        Ok(())
    };
    set(DT_RELA, state.rela_dyn.vaddr)?;
    set(DT_RELASZ, size)?;
    if dynamic.get(DT_RELACOUNT as u64).is_some() {
        set(DT_RELACOUNT, relative)?;
    }
    Ok(Some(extent(state.rela_dyn, size)))
}
