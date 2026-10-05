//! Re-encode `__unwind_info`: the image's entries decoded from the output,
//! the changed objects' old functions' entries dropped and their new ones
//! added, in the room the incremental layout kept.

use bald_macho_ids::{InputSymbolId, ObjectId, OutputSectionId, PersonalityId, SymbolId};
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::Overlay;
use bald_macho_incr_place::place::Mini;
use bald_macho_names::NameId;
use bald_macho_unwind::UnwindEntry;
use rustc_hash::FxHashMap;

const REGULAR_PAGE: u32 = 2;
const HAS_LSDA: u32 = 0x4000_0000;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The entries, personality array and end offset of an `__unwind_info`
/// section bald wrote: regular second-level pages, no common encodings.
fn decode(section: &[u8]) -> Option<(Vec<UnwindEntry>, Vec<u32>, u32)> {
    if u32_at(section, 0)? != 1 || u32_at(section, 8)? != 0 {
        return None;
    }
    let personality_at = u32_at(section, 12)? as usize;
    let personalities = (0..u32_at(section, 16)? as usize)
        .map(|index| u32_at(section, personality_at + index * 4))
        .collect::<Option<Vec<u32>>>()?;
    let index_at = u32_at(section, 20)? as usize;
    let index_count = u32_at(section, 24)? as usize;
    let sentinel = index_at + (index_count.checked_sub(1)?) * 12;
    let end_off = u32_at(section, sentinel)?;
    let (lsda_start, lsda_end) = (
        u32_at(section, index_at + 8)? as usize,
        u32_at(section, sentinel + 8)? as usize,
    );
    let lsdas: FxHashMap<u32, u32> = (lsda_start..lsda_end)
        .step_by(8)
        .map(|at| Some((u32_at(section, at)?, u32_at(section, at + 4)?)))
        .collect::<Option<_>>()?;
    let mut entries = Vec::new();
    for page in 0..index_count - 1 {
        let at = u32_at(section, index_at + page * 12 + 4)? as usize;
        if u32_at(section, at)? != REGULAR_PAGE {
            return None;
        }
        let first = at + usize::from(u16_at(section, at + 4)?);
        for entry in 0..usize::from(u16_at(section, at + 6)?) {
            let func_off = u32_at(section, first + entry * 8)?;
            let encoding = u32_at(section, first + entry * 8 + 4)?;
            let lsda_off = (encoding & HAS_LSDA != 0)
                .then(|| lsdas.get(&func_off).copied())
                .flatten();
            entries.push(UnwindEntry {
                func_off,
                encoding,
                lsda_off,
            });
        }
    }
    Some((entries, personalities, end_off))
}

pub fn rewrite(
    mini: &Mini,
    image: &OutputImage,
    overlay: &mut Overlay<'_>,
    frames: &[(u64, Vec<u8>)],
) -> Result<(), String> {
    let Some(out) = (mini.out_secs.iter())
        .position(|section| section.segname == "__TEXT" && section.sectname == "__unwind_info")
    else {
        return Ok(());
    };
    let section = &mini.out_secs[out];
    let bytes = overlay
        .read(u64::from(section.offset), section.size as usize)
        .ok_or("__unwind_info lies outside the file")?;
    let (mut entries, personalities, end_off) =
        decode(&bytes).ok_or("__unwind_info is not one bald wrote")?;
    let base = image.base();
    // Drop the changed objects' old functions.
    entries.retain(|entry| {
        let address = base + u64::from(entry.func_off);
        !mini
            .old_ranges
            .iter()
            .any(|&(start, end)| address >= start && address < end)
    });
    // The changed objects' personalities, by the GOT slot the array names.
    let mut personality_indices: FxHashMap<NameId, PersonalityId> = FxHashMap::default();
    for (object_index, object) in mini.objects.iter().enumerate() {
        for section in object
            .sections
            .iter()
            .filter(|section| section.sectname == "__compact_unwind")
        {
            for relocation in section
                .relocs
                .iter()
                .filter(|r| r.r_address % 32 == 16 && r.is_extern())
            {
                let name = mini.object_names.get(InputSymbolId::new(
                    ObjectId::from_usize_unchecked(object_index),
                    SymbolId::from_raw(relocation.symbolnum()),
                ));
                let slot = (mini.imports.got.get(&name))
                    .or_else(|| mini.imports.local_got.get(&name))
                    .ok_or("a changed object needs a personality's GOT slot the image lacks")?;
                let offset =
                    u32::try_from(slot - base).map_err(|_| "a personality lies out of reach")?;
                let index = (personalities.iter())
                    .position(|&known| known == offset)
                    .ok_or("a changed object needs a new personality")?;
                personality_indices.insert(name, PersonalityId::from_usize_unchecked(index));
            }
        }
    }
    // The changed objects' frames, by function, at their offset in
    // `__eh_frame`, which DWARF-mode entries carry.
    let eh_frame = (mini.out_secs.iter())
        .find(|section| section.segname == "__TEXT" && section.sectname == "__eh_frame")
        .map_or(0, |section| section.addr);
    let mut fde_offsets: Vec<(u64, u32)> = (frames.iter())
        .flat_map(|(address, bytes)| {
            let shift = (address - eh_frame) as u32;
            bald_macho_unwind::fde_offsets(bytes, *address)
                .into_iter()
                .map(move |(function, offset)| (function, offset + shift))
        })
        .collect();
    fde_offsets.sort_by_key(|&(function, _)| function);
    fde_offsets.dedup_by_key(|&mut (function, _)| function);
    let inputs = bald_macho_unwind_write::UnwindInfoInputs {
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
    let mut end = end_off;
    for object in 0..mini.objects.len() {
        let (added, object_end) = bald_macho_unwind_write::object_entries(&inputs, object)
            .map_err(|error| error.to_string())?;
        entries.extend(added);
        end = end.max(object_end);
    }
    entries.sort_by_key(|entry| entry.func_off);
    entries.dedup_by_key(|entry| entry.func_off);
    let blob = bald_macho_unwind::encode(&entries, &personalities, end)
        .map_err(|error| error.to_string())?;
    if blob.len() > section.size as usize {
        return Err("__unwind_info has no room left".into());
    }
    let mut padded = blob;
    padded.resize(section.size as usize, 0);
    overlay
        .write(u64::from(section.offset), &padded)
        .ok_or_else(|| "__unwind_info lies outside the file".into())
}
