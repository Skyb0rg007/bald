//! Late PE section merges preserve the coordinates of each generated directory
//! and other reserved range while assigning input contributions to real headers.
use anyhow::{Context, Result, ensure};
use bald_arithmetic::checked_align_up;
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA};
use bald_pe_write_plan::OutSec;
use bald_pe_write_prepare::{MergedSection, Prepared};
use bald_pe_write_types::OutputSectionId;
use rayon::iter::{
    IndexedParallelIterator as _, IntoParallelRefIterator as _, IntoParallelRefMutIterator as _, ParallelIterator as _,
};

fn align(value: u64, alignment: u64) -> Result<u64> {
    checked_align_up(value, alignment).context("PE directory merge alignment overflows")
}

/// Apply the directory-sensitive batch after every other synthetic reservation.
pub fn apply(prepared: &mut Prepared<'_>, section_layout: &[Vec<u8>]) -> Result<()> {
    apply_objects(prepared, section_layout, &[], 32)
}

/// Native chunks retain their individual alignment when joining an output.
pub fn apply_objects(
    prepared: &mut Prepared<'_>,
    section_layout: &[Vec<u8>],
    objects: &[CoffObject<'_>],
    common_align_cap: u64,
) -> Result<()> {
    if prepared.deferred_merges.len() <= 1 {
        apply_impl::<false>(prepared, section_layout, objects, common_align_cap)
    } else {
        apply_impl::<true>(prepared, section_layout, objects, common_align_cap)
    }
}

fn apply_impl<const BATCH: bool>(
    prepared: &mut Prepared<'_>,
    section_layout: &[Vec<u8>],
    objects: &[CoffObject<'_>],
    common_align_cap: u64,
) -> Result<()> {
    if prepared.deferred_merges.is_empty() {
        return Ok(());
    }
    let mut rules = std::mem::take(&mut prepared.deferred_merges);
    prepared.original_sizes = prepared.outsecs.iter().map(|section| section.size).collect();
    prepared.merged = vec![None; prepared.outsecs.len()];
    // Keep zero storage last, as for ordinary merges.
    rules.sort_by_key(|(from, _)| *from == b".bss");
    for (from, to) in rules {
        let first = prepared.out_index.get(from).copied().or_else(|| {
            prepared.outsecs.iter().position(|section| section.name == from).map(OutputSectionId::from_usize_unchecked)
        });
        let Some(first) = first else {
            continue;
        };
        let chars = prepared.outsecs[first.index()].chars & bald_coff_types::OUTPUT_CHARACTERISTICS_MASK;
        let sources: Vec<_> = prepared
            .outsecs
            .iter()
            .enumerate()
            .filter(|(i, section)| {
                section.name == from
                    && prepared.merged[*i].is_none()
                    && section.chars & bald_coff_types::OUTPUT_CHARACTERISTICS_MASK == chars
            })
            .map(|(i, _)| OutputSectionId::from_usize_unchecked(i))
            .collect();
        if sources.is_empty() {
            continue;
        }
        let destination = match prepared.outsecs.iter().enumerate().find(|(i, section)| {
            section.name == to
                && prepared.merged[*i].is_none()
                && prepared.out_index.get(to).is_none_or(|id| id.index() == *i)
        }) {
            Some((i, _)) => OutputSectionId::from_usize_unchecked(i),
            None => {
                let first = &prepared.outsecs[sources[0].index()];
                let chars = first.chars;
                let id = OutputSectionId::from_usize_unchecked(prepared.outsecs.len());
                prepared.outsecs.push(OutSec {
                    name: to.to_vec(),
                    chars,
                    align: 1,
                    size: 0,
                    rva: 0,
                    file_off: 0,
                    has_raw: false,
                    initialized_size: None,
                });
                prepared.out_index.insert(to, id);
                prepared.original_sizes.push(0);
                prepared.merged.push(None);
                id
            }
        };
        for source in sources {
            ensure!(source != destination, "cyclic PE directory merge");
            if !prepared.gnu_ld
                && matches!(prepared.idata_section, Some(bald_pe_write_prepare::IdataSection::Short(out)) if out == source)
            {
                let base = align(prepared.outsecs[destination.index()].size, 4)?;
                prepared.idata_plan.align_tables(base);
                prepared.outsecs[source.index()].size = prepared.idata_plan.size;
                prepared.original_sizes[source.index()] = prepared.idata_plan.size;
            }
            let section = &prepared.outsecs[source.index()];
            let (source_align, source_size, source_raw, source_chars) =
                (section.align, section.size, section.has_raw, section.chars);
            let source_initialized = section.raw_size();
            if repack_native(prepared, objects, source, destination, common_align_cap)? {
                continue;
            }
            let target = &mut prepared.outsecs[destination.index()];
            let offset = align(target.size, source_align)?;
            target.initialized_size = Some(target.raw_size().max(if source_initialized == 0 {
                0
            } else {
                offset.checked_add(source_initialized).context("merged initialized size overflows")?
            }));
            target.size = offset.checked_add(source_size).context("merged PE directory size overflows")?;
            target.align = target.align.max(source_align);
            target.has_raw |= source_raw;
            if source_chars & IMAGE_SCN_CNT_CODE != 0 {
                target.chars = (target.chars | IMAGE_SCN_CNT_CODE)
                    & !(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_UNINITIALIZED_DATA);
            } else if target.has_raw && target.chars & IMAGE_SCN_CNT_CODE == 0 {
                target.chars = (target.chars | IMAGE_SCN_CNT_INITIALIZED_DATA) & !IMAGE_SCN_CNT_UNINITIALIZED_DATA;
            }
            if !BATCH {
                prepared.placements.par_iter_mut().try_for_each(|placements| -> Result<()> {
                    for placement in
                        placements.iter_mut().filter(|placement| !placement.dropped && placement.out == source)
                    {
                        placement.out = destination;
                        placement.off =
                            placement.off.checked_add(offset).context("merged PE contribution overflows")?;
                    }
                    Ok(())
                })?;
            }
            prepared.merged[source.index()] = Some(MergedSection { target: destination, offset });
        }
    }
    // Follow the planned moves once per contribution. Rescanning every input
    // placement for every source section makes multiple /MERGE rules cost
    // O(sources * contributions), even for contributions that never move.
    if BATCH && prepared.merged.iter().any(Option::is_some) {
        let merged = &prepared.merged;
        prepared.placements.par_iter_mut().try_for_each(|placements| -> Result<()> {
            for placement in placements.iter_mut().filter(|placement| !placement.dropped) {
                while let Some(merged) = merged[placement.out.index()] {
                    placement.off =
                        placement.off.checked_add(merged.offset).context("merged PE contribution overflows")?;
                    placement.out = merged.target;
                }
            }
            Ok(())
        })?;
    }
    prepared.order = bald_pe_write_prepare::synthetics::output_order_with_text(
        &prepared.outsecs,
        prepared.out_index.get(b".text".as_slice()).copied(),
    );
    prepared.order.retain(|section| prepared.merged[section.index()].is_none());
    if !section_layout.is_empty() {
        prepared.order.sort_by_key(|section| {
            section_layout.iter().position(|name| *name == prepared.outsecs[section.index()].name).unwrap_or(usize::MAX)
        });
    }
    Ok(())
}

// The uniform-offset fast path is exact when the destination already meets
// the source alignment. Only a misaligned native-only source needs repacking.
// Traditional import plans also own reserved bytes between native chunks;
// retain their source-relative coordinates with the uniform-offset path.
fn repack_native(
    prepared: &mut Prepared<'_>,
    objects: &[CoffObject<'_>],
    source: OutputSectionId,
    destination: OutputSectionId,
    common_align_cap: u64,
) -> Result<bool> {
    let src = &prepared.outsecs[source.index()];
    if objects.is_empty()
        || src.chars & bald_coff_types::IMAGE_SCN_MEM_EXECUTE != 0
        || prepared.gnu_ld
        || prepared.outsecs[destination.index()].size.is_multiple_of(src.align)
        || prepared.traditional_import.is_some_and(|import| import.out == source)
    {
        return Ok(false);
    }
    // The first contribution at offset 0, in input order, searched in
    // parallel.
    let first = objects.par_iter().zip(&prepared.placements).find_map_first(|(object, places)| {
        (object.sections.iter().zip(places))
            .find(|(_, place)| !place.dropped && !place.folded && place.out == source && place.off == 0)
            .map(|(header, _)| header.characteristics)
    });
    if first.is_some_and(|characteristics| bald_coff_types::align_of_characteristics(characteristics) >= src.align) {
        return Ok(false);
    }
    struct Chunk {
        old: u64,
        align: u64,
        size: u64,
        raw: bool,
        input: Option<(usize, usize)>,
    }
    let mut chunks = Vec::new();
    for (oi, (object, places)) in objects.iter().zip(&prepared.placements).enumerate() {
        for (si, (header, place)) in object.sections.iter().zip(places).enumerate() {
            if place.dropped || place.folded || place.out != source {
                continue;
            }
            let raw = header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0;
            let size = if raw { header.size_of_raw_data } else { header.size_of_raw_data.max(header.virtual_size) };
            chunks.push(Chunk {
                old: place.off,
                align: bald_coff_types::align_of_characteristics(header.characteristics),
                size: u64::from(size),
                raw,
                input: Some((oi, si)),
            });
        }
    }
    if prepared.common_out == Some(source) {
        let mut alignments = rustc_hash::FxHashMap::<u64, u64>::default();
        for object in objects {
            for value in object.directive_values(bald_coff_directive_option::DirectiveOption::AlignComm) {
                let Some(comma) = value.iter().rposition(|&b| b == b',') else {
                    continue;
                };
                let name =
                    value[..comma].strip_prefix(b"\"").and_then(|s| s.strip_suffix(b"\"")).unwrap_or(&value[..comma]);
                let Some(&old) = prepared.common_place.get(name) else {
                    continue;
                };
                if let Some(log) = std::str::from_utf8(&value[comma + 1..])
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|&n| n < 32)
                {
                    let alignment = alignments.entry(old).or_default();
                    *alignment = (*alignment).max(1u64 << log);
                }
            }
        }
        for &(old, size) in &prepared.common_spans {
            let alignment =
                size.next_power_of_two().clamp(1, common_align_cap).max(alignments.get(&old).copied().unwrap_or(1));
            chunks.push(Chunk { old, align: alignment, size, raw: false, input: None });
        }
    }
    if chunks.is_empty() || chunks.iter().map(|c| c.old + c.size).max() != Some(src.size) {
        // Generated directories and reserved tails keep their original coordinates.
        return Ok(false);
    }
    chunks.sort_by_key(|chunk| chunk.old);
    if chunks[0].align >= src.align {
        return Ok(false);
    }
    let source_chars = src.chars;
    let source_align = src.align;
    let mut cursor = prepared.outsecs[destination.index()].size;
    let mut raw_end = prepared.outsecs[destination.index()].raw_size();
    let mut offsets = rustc_hash::FxHashMap::default();
    for chunk in chunks {
        cursor = align(cursor, chunk.align)?;
        offsets.insert(chunk.old, cursor);
        if let Some((oi, si)) = chunk.input {
            let placement = &mut prepared.placements[oi][si];
            placement.out = destination;
            placement.off = cursor;
        }
        if chunk.raw {
            raw_end = raw_end.max(cursor + chunk.size);
        }
        cursor = cursor.checked_add(chunk.size).context("merged native chunk size overflows")?;
    }
    for place in prepared.placements.iter_mut().flatten().filter(|p| !p.dropped && p.out == source) {
        if let Some(&offset) = offsets.get(&place.off) {
            place.out = destination;
            place.off = offset;
        }
    }
    if prepared.common_out == Some(source) {
        for offset in prepared.common_place.values_mut() {
            if let Some(&new) = offsets.get(offset) {
                *offset = new;
            }
        }
        for (offset, _) in &mut prepared.common_spans {
            if let Some(&new) = offsets.get(offset) {
                *offset = new;
            }
        }
        prepared.common_out = Some(destination);
    }
    let target = &mut prepared.outsecs[destination.index()];
    target.size = cursor;
    target.initialized_size = Some(raw_end);
    target.has_raw |= raw_end != 0;
    target.align = target.align.max(source_align);
    if source_chars & IMAGE_SCN_CNT_CODE != 0 {
        target.chars =
            (target.chars | IMAGE_SCN_CNT_CODE) & !(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_UNINITIALIZED_DATA);
    } else if target.has_raw && target.chars & IMAGE_SCN_CNT_CODE == 0 {
        target.chars = (target.chars | IMAGE_SCN_CNT_INITIALIZED_DATA) & !IMAGE_SCN_CNT_UNINITIALIZED_DATA;
    }
    prepared.merged[source.index()] = Some(MergedSection { target: destination, offset: 0 });
    Ok(true)
}

/// Hidden source sections remain addressable by their original reserved ranges.
pub fn place_virtual(prepared: &mut Prepared<'_>) -> Result<()> {
    for (id, merged) in prepared.merged.iter().enumerate().filter_map(|(id, merged)| merged.map(|merged| (id, merged)))
    {
        let root = &prepared.outsecs[merged.target.index()];
        let (rva, file) = (root.rva, root.file_off);
        let initialized = root.raw_size().saturating_sub(merged.offset);
        let source = &mut prepared.outsecs[id];
        source.initialized_size = Some(initialized.min(source.size));
        source.has_raw = initialized != 0;
        source.rva = rva.checked_add(merged.offset).context("merged PE directory RVA overflows")?;
        source.file_off = file.checked_add(merged.offset).context("merged PE directory file offset overflows")?;
    }
    Ok(())
}

/// Trap-filled executable destinations must still contain zero-initialized storage.
pub fn zero_storage(file: &mut [u8], objects: &[CoffObject<'_>], prepared: &Prepared<'_>) -> Result<()> {
    if let Some(import) = prepared.traditional_import {
        let section = &prepared.outsecs[import.out.index()];
        let range = bald_pe_write_plan::output_range(
            file.len(),
            section.file_off + import.dir_off + import.dir_size - 20,
            20,
            "traditional null import descriptor",
        )?;
        file[range].fill(0);
    }
    // Most images need no visit to their input sections: zero-backed output
    // storage was already zeroed when the image buffer was allocated. Early
    // merges retain aliases in out_index; coalesced code/BSS retains both flags.
    if prepared.merged.is_empty()
        && !prepared.out_index.iter().any(|(name, id)| {
            let section = &prepared.outsecs[id.index()];
            section.has_raw
                && section.chars & IMAGE_SCN_CNT_CODE != 0
                && (*name != section.name.as_slice() || section.chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0)
        })
    {
        return Ok(());
    }
    // Scan the many input sections in parallel; few, if any, need a fill.
    let scanned: Vec<Result<Vec<_>>> = (objects.par_iter().zip(&prepared.placements))
        .map(|(object, placements)| {
            let mut ranges = Vec::new();
            for (section, placement) in object.sections.iter().zip(placements) {
                let target = &prepared.outsecs[placement.out.index()];
                if placement.dropped || placement.folded || !object.section_data(section).is_empty() || !target.has_raw
                {
                    continue;
                }
                let raw = bald_pe_write_plan::aligned_size(target.raw_size(), prepared.file_align)?;
                let size = u64::from(section.size_of_raw_data.max(section.virtual_size));
                ranges.push((target.file_off + placement.off.min(raw), size.min(raw.saturating_sub(placement.off))));
            }
            Ok(ranges)
        })
        .collect();
    for object in scanned {
        for (offset, size) in object? {
            let range =
                bald_pe_write_plan::output_range(file.len(), offset, usize::try_from(size)?, "merged zero storage")?;
            file[range].fill(0);
        }
    }
    if let Some(out) = prepared.common_out {
        let section = &prepared.outsecs[out.index()];
        if prepared.outsecs[prepared.canonical(out).index()].has_raw {
            let root = &prepared.outsecs[prepared.canonical(out).index()];
            let raw = bald_pe_write_plan::aligned_size(root.raw_size(), prepared.file_align)?
                .saturating_sub(section.file_off.saturating_sub(root.file_off));
            for &(offset, size) in &prepared.common_spans {
                let range = bald_pe_write_plan::output_range(
                    file.len(),
                    section.file_off + offset.min(raw),
                    usize::try_from(size.min(raw.saturating_sub(offset)))?,
                    "merged common storage",
                )?;
                file[range].fill(0);
            }
        }
    }
    Ok(())
}
