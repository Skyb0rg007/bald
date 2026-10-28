//! Late PE section merges preserve the coordinates of each generated directory
//! and other reserved range while assigning input contributions to real headers.
use anyhow::{Context, Result, ensure};
use bald_arithmetic::checked_align_up;
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
};
use bald_pe_write_plan::OutSec;
use bald_pe_write_prepare::{MergedSection, Prepared};
use bald_pe_write_types::OutputSectionId;

fn align(value: u64, alignment: u64) -> Result<u64> {
    checked_align_up(value, alignment).context("PE directory merge alignment overflows")
}

/// Apply the directory-sensitive batch after every other synthetic reservation.
pub fn apply(prepared: &mut Prepared<'_>, section_layout: &[Vec<u8>]) -> Result<()> {
    if prepared.deferred_merges.len() <= 1 {
        apply_impl::<false>(prepared, section_layout)
    } else {
        apply_impl::<true>(prepared, section_layout)
    }
}

// Separate instantiations keep the single-rule placement loop unchanged.
fn apply_impl<const BATCH: bool>(
    prepared: &mut Prepared<'_>,
    section_layout: &[Vec<u8>],
) -> Result<()> {
    if prepared.deferred_merges.is_empty() {
        return Ok(());
    }
    let mut rules = std::mem::take(&mut prepared.deferred_merges);
    prepared.original_sizes = prepared
        .outsecs
        .iter()
        .map(|section| section.size)
        .collect();
    prepared.merged = vec![None; prepared.outsecs.len()];
    // Keep zero storage last, as for ordinary merges.
    rules.sort_by_key(|(from, _)| *from == b".bss");
    for (from, to) in rules {
        let first = prepared.out_index.get(from).copied().or_else(|| {
            prepared
                .outsecs
                .iter()
                .position(|section| section.name == from)
                .map(OutputSectionId::from_usize_unchecked)
        });
        let Some(first) = first else {
            continue;
        };
        let chars =
            prepared.outsecs[first.index()].chars & bald_coff_types::OUTPUT_CHARACTERISTICS_MASK;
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
            let section = &prepared.outsecs[source.index()];
            let (source_align, source_size, source_raw, source_chars) =
                (section.align, section.size, section.has_raw, section.chars);
            let source_initialized = section.raw_size();
            let target = &mut prepared.outsecs[destination.index()];
            let offset = align(target.size, source_align)?;
            target.initialized_size = Some(target.raw_size().max(if source_initialized == 0 {
                0
            } else {
                offset
                    .checked_add(source_initialized)
                    .context("merged initialized size overflows")?
            }));
            target.size = offset
                .checked_add(source_size)
                .context("merged PE directory size overflows")?;
            target.align = target.align.max(source_align);
            target.has_raw |= source_raw;
            if source_chars & IMAGE_SCN_CNT_CODE != 0 {
                target.chars = (target.chars | IMAGE_SCN_CNT_CODE)
                    & !(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_UNINITIALIZED_DATA);
            } else if target.has_raw && target.chars & IMAGE_SCN_CNT_CODE == 0 {
                target.chars = (target.chars | IMAGE_SCN_CNT_INITIALIZED_DATA)
                    & !IMAGE_SCN_CNT_UNINITIALIZED_DATA;
            }
            if !BATCH {
                for placements in &mut prepared.placements {
                    for placement in placements
                        .iter_mut()
                        .filter(|placement| !placement.dropped && placement.out == source)
                    {
                        placement.out = destination;
                        placement.off = placement
                            .off
                            .checked_add(offset)
                            .context("merged PE contribution overflows")?;
                    }
                }
            }
            prepared.merged[source.index()] = Some(MergedSection {
                target: destination,
                offset,
            });
        }
    }
    // Follow the planned moves once per contribution. Rescanning every input
    // placement for every source section makes multiple /MERGE rules cost
    // O(sources * contributions), even for contributions that never move.
    if BATCH && prepared.merged.iter().any(Option::is_some) {
        for placement in prepared.placements.iter_mut().flatten() {
            if placement.dropped {
                continue;
            }
            while let Some(merged) = prepared.merged[placement.out.index()] {
                placement.off = placement
                    .off
                    .checked_add(merged.offset)
                    .context("merged PE contribution overflows")?;
                placement.out = merged.target;
            }
        }
    }
    prepared.order = bald_pe_write_prepare::synthetics::output_order(&prepared.outsecs);
    prepared
        .order
        .retain(|section| prepared.merged[section.index()].is_none());
    if !section_layout.is_empty() {
        prepared.order.sort_by_key(|section| {
            section_layout
                .iter()
                .position(|name| *name == prepared.outsecs[section.index()].name)
                .unwrap_or(usize::MAX)
        });
    }
    Ok(())
}

/// Hidden source sections remain addressable by their original reserved ranges.
pub fn place_virtual(prepared: &mut Prepared<'_>) -> Result<()> {
    for (id, merged) in prepared
        .merged
        .iter()
        .enumerate()
        .filter_map(|(id, merged)| merged.map(|merged| (id, merged)))
    {
        let root = &prepared.outsecs[merged.target.index()];
        let (rva, file) = (root.rva, root.file_off);
        let initialized = root.raw_size().saturating_sub(merged.offset);
        let source = &mut prepared.outsecs[id];
        source.initialized_size = Some(initialized.min(source.size));
        source.has_raw = initialized != 0;
        source.rva = rva
            .checked_add(merged.offset)
            .context("merged PE directory RVA overflows")?;
        source.file_off = file
            .checked_add(merged.offset)
            .context("merged PE directory file offset overflows")?;
    }
    Ok(())
}

/// Trap-filled executable destinations must still contain zero-initialized storage.
pub fn zero_storage(
    file: &mut [u8],
    objects: &[CoffObject<'_>],
    prepared: &Prepared<'_>,
) -> Result<()> {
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
                && (*name != section.name.as_slice()
                    || section.chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0)
        })
    {
        return Ok(());
    }
    for (object, placements) in objects.iter().zip(&prepared.placements) {
        for (section, placement) in object.sections.iter().zip(placements) {
            if placement.dropped || placement.folded || !object.section_data(section).is_empty() {
                continue;
            }
            let target = &prepared.outsecs[placement.out.index()];
            if !target.has_raw {
                continue;
            }
            let raw = bald_pe_write_plan::aligned_size(target.raw_size(), prepared.file_align)?;
            let size = u64::from(section.size_of_raw_data.max(section.virtual_size))
                .min(raw.saturating_sub(placement.off));
            let range = bald_pe_write_plan::output_range(
                file.len(),
                target.file_off + placement.off.min(raw),
                usize::try_from(size)?,
                "merged zero storage",
            )?;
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
