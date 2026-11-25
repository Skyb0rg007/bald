//! Re-encode `__unwind_info`: the image's entries decoded from the output,
//! the changed objects' old functions' entries dropped and their new ones
//! added, in the room the incremental layout kept.

use bald_binary_read::{read_u16_le, read_u32_le, read_u64_le};
use bald_macho_ids::{InputSymbolId, ObjectId, OutputSectionId, PersonalityId, SymbolId};
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::Overlay;
use bald_macho_incr_place::place::Mini;
use bald_macho_names::SymbolKey;
use bald_macho_unwind::{Fde, UnwindEntry};
use rustc_hash::{FxHashMap, FxHashSet};

const REGULAR_PAGE: u32 = 2;
const HAS_LSDA: u32 = 0x4000_0000;

/// The entries, personality array and end offset of an `__unwind_info`
/// section bald wrote: regular second-level pages, no common encodings.
fn decode(section: &[u8]) -> Option<(Vec<UnwindEntry>, Vec<u32>, u32)> {
    if read_u32_le(section, 0)? != 1 || read_u32_le(section, 8)? != 0 {
        return None;
    }
    let personality_at = read_u32_le(section, 12)? as usize;
    let personalities = (0..read_u32_le(section, 16)? as usize)
        .map(|index| read_u32_le(section, personality_at + index * 4))
        .collect::<Option<Vec<u32>>>()?;
    let index_at = read_u32_le(section, 20)? as usize;
    let index_count = read_u32_le(section, 24)? as usize;
    let sentinel = index_at + (index_count.checked_sub(1)?) * 12;
    let end_off = read_u32_le(section, sentinel)?;
    let (lsda_start, lsda_end) =
        (read_u32_le(section, index_at + 8)? as usize, read_u32_le(section, sentinel + 8)? as usize);
    // The LSDA array follows the entries' order.
    let lsdas = section.get(lsda_start..lsda_end)?.as_chunks::<8>().0;
    let mut lsdas = (lsdas.iter())
        .map(|lsda| {
            let (func, lsda) = lsda.split_at(4);
            (
                u32::from_le_bytes(func.try_into().unwrap_or_default()),
                u32::from_le_bytes(lsda.try_into().unwrap_or_default()),
            )
        })
        .peekable();
    let mut entries = Vec::with_capacity(section.len() / 8);
    for page in 0..index_count - 1 {
        let at = read_u32_le(section, index_at + page * 12 + 4)? as usize;
        if read_u32_le(section, at)? != REGULAR_PAGE {
            return None;
        }
        let first = at + usize::from(read_u16_le(section, at + 4)?);
        for entry in 0..usize::from(read_u16_le(section, at + 6)?) {
            let func_off = read_u32_le(section, first + entry * 8)?;
            let encoding = read_u32_le(section, first + entry * 8 + 4)?;
            while lsdas.next_if(|&(at, _)| at < func_off).is_some() {}
            let lsda_off = lsdas.next_if(|&(at, _)| at == func_off).map(|(_, lsda)| lsda);
            let lsda_off = lsda_off.filter(|_| encoding & HAS_LSDA != 0);
            entries.push(UnwindEntry { func_off, encoding, lsda_off });
        }
    }
    Some((entries, personalities, end_off))
}

pub fn rewrite(
    mini: &Mini,
    image: &OutputImage,
    overlay: &mut Overlay<'_, '_>,
    frames: &[(u64, Vec<u8>)],
) -> Result<(), String> {
    let Some(out) =
        (mini.out_secs.iter()).position(|section| section.segname == "__TEXT" && section.sectname == "__unwind_info")
    else {
        return Ok(());
    };
    let section = &mini.out_secs[out];
    // Unchanged pages of the section stay out of the overlay: read from the
    // old file's map where the patch has not changed them.
    let (at, len) = (u64::from(section.offset), section.size as usize);
    let decoded = match overlay.map().filter(|_| overlay.untouched(at, len)) {
        Some(map) => map.get(at as usize..at as usize + len).and_then(decode),
        None => decode(&overlay.peek(at, len).ok_or("__unwind_info lies outside the file")?),
    };
    let (mut entries, personalities, end_off) = decoded.ok_or("__unwind_info is not one bald wrote")?;
    let base = image.base();
    // Drop the changed objects' old functions.
    let freed = bald_macho_incr_image::ranges::Ranges::new(&mini.old_ranges);
    let mut freed = freed.ascending();
    entries.retain(|entry| !freed(base + u64::from(entry.func_off)));
    // The changed objects' personalities, by the GOT slot the array names.
    let mut personality_indices: FxHashMap<SymbolKey, PersonalityId> = FxHashMap::default();
    for (object_index, object) in mini.objects.iter().enumerate() {
        // Section relocations repeat the same personality across handlers.
        // Resolve each pointer once, rather than scanning the symbol table
        // once per handler. Extern relocations need no cache or symbol scan.
        let mut local_personalities = FxHashSet::default();
        for section in object.sections.iter().filter(|section| section.sectname == "__compact_unwind") {
            for relocation in section.relocs.iter().filter(|r| r.r_address % 32 == 16) {
                let symbol = if relocation.is_extern() {
                    SymbolId::from_raw(relocation.symbolnum())
                } else {
                    let bytes = object.section_bytes(section);
                    let address = usize::try_from(relocation.r_address)
                        .ok()
                        .and_then(|at| read_u64_le(bytes, at))
                        .ok_or("a changed object's personality pointer is unreadable")?;
                    let key = (relocation.symbolnum(), relocation.field_width(), address);
                    if !local_personalities.insert(key) {
                        continue;
                    }
                    object
                        .pointer_symbol(bytes, relocation)
                        .ok_or("a changed object's personality has no external symbol")?
                };
                let name =
                    mini.object_names.get(InputSymbolId::new(ObjectId::from_usize_unchecked(object_index), symbol));
                let input_symbol = InputSymbolId::new(ObjectId::from_usize_unchecked(object_index), symbol);
                let key = SymbolKey::new(name, input_symbol, object.symbols[symbol.index()].is_ext());
                let slot = match key {
                    SymbolKey::Name(name) => mini.imports.got.get(&name).or_else(|| mini.imports.local_got.get(&name)),
                    SymbolKey::Local(symbol) => mini.imports.local_got_symbol.get(&symbol),
                }
                .ok_or("a changed object needs a personality's GOT slot the image lacks")?;
                let offset = u32::try_from(slot - base).map_err(|_| "a personality lies out of reach")?;
                let index = (personalities.iter())
                    .position(|&known| known == offset)
                    .ok_or("a changed object needs a new personality")?;
                personality_indices.insert(key, PersonalityId::from_usize_unchecked(index));
            }
        }
    }
    // The changed objects' frames, by function, at their offset in
    // `__eh_frame`, which DWARF-mode entries carry.
    let eh_frame = (mini.out_secs.iter())
        .find(|section| section.segname == "__TEXT" && section.sectname == "__eh_frame")
        .map_or(0, |section| section.addr);
    let mut fde_offsets: Vec<Fde> = (frames.iter())
        .flat_map(|(address, bytes)| {
            let shift = (address - eh_frame) as u32;
            bald_macho_unwind::fde_offsets(bytes, *address)
                .into_iter()
                .map(move |fde| Fde { offset: fde.offset + shift, ..fde })
        })
        .collect();
    fde_offsets.sort_by_key(|fde| fde.address);
    fde_offsets.dedup_by_key(|fde| fde.address);
    let arch = read_u32_le(&image.head, 4)
        .and_then(|cputype| bald_macho_core::Arch::from_cputype(cputype as i32))
        .ok_or("the image is for an unsupported architecture")?;
    let inputs = bald_macho_unwind_write::UnwindInfoInputs {
        arch,
        unwind_sec: OutputSectionId::from_usize_unchecked(out),
        out_secs: &mini.out_secs,
        placements: &mini.placements,
        objects: &mini.objects,
        imports: &mini.imports,
        object_names: &mini.object_names,
        personality_indices: &personality_indices,
        fde_offsets: &fde_offsets,
        base,
    };
    let (mut added, mut end) = (Vec::new(), end_off);
    for object in 0..mini.objects.len() {
        let (entries, object_end) =
            bald_macho_unwind_write::object_entries(&inputs, object).map_err(|error| error.to_string())?;
        added.extend(entries);
        end = end.max(object_end);
    }
    let (entries, end) =
        bald_macho_unwind_write::complete_added(&inputs, entries, added, end).map_err(|error| error.to_string())?;
    let blob = bald_macho_unwind::encode(&entries, &personalities, end).map_err(|error| error.to_string())?;
    if blob.len() > section.size as usize {
        return Err("__unwind_info has no room left".into());
    }
    let mut padded = blob;
    padded.resize(section.size as usize, 0);
    overlay.write(u64::from(section.offset), &padded).ok_or_else(|| "__unwind_info lies outside the file".into())
}
