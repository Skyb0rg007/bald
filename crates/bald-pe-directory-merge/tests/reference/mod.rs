//! Late PE section merges preserve the coordinates of each generated directory
//! and other reserved range while assigning input contributions to real headers.
use anyhow::{Context, Result, ensure};
use bald_arithmetic::checked_align_up;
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
            let target = &mut prepared.outsecs[destination.index()];
            let offset = align(target.size, source_align)?;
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
            prepared.merged[source.index()] = Some(MergedSection {
                target: destination,
                offset,
            });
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
