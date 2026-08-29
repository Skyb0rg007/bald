use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;

use bald_macho::SECTION_TYPE;
use bald_macho_atoms::Folds;
use bald_macho_ids::{AtomId, OutputSectionId};
use bald_macho_input::MachoObject;
use bald_macho_rel_support::OutSect;
use bald_ragged_table::RaggedTable;

use crate::reachability::Reachability;

const CU_RECORD: usize = 32;
pub(super) type Placements = RaggedTable<Option<(OutputSectionId, u64)>>;

pub(super) struct LayoutPlan {
    pub out: Vec<OutSect>,
    pub place: Placements,
    pub order: Vec<OutputSectionId>,
    pub out_number: Vec<u32>,
    pub max_align: u32,
    pub filesize: u64,
    pub vmsize: u64,
}

pub(super) fn plan(objects: &[MachoObject], live: &Reachability) -> Result<LayoutPlan> {
    let folds = bald_macho_icf::fold_literals(objects);
    let Binned {
        mut out,
        place,
        segment_order,
    } = bin_sections(objects, live, &folds)?;
    let Assigned {
        order,
        out_number,
        max_align,
        filesize,
        vmsize,
    } = assign_addresses(&mut out, &segment_order)?;
    copy_contents(objects, live, &place, &mut out)?;
    Ok(LayoutPlan {
        out,
        place,
        order,
        out_number,
        max_align,
        filesize,
        vmsize,
    })
}

struct Binned {
    out: Vec<OutSect>,
    place: Placements,
    segment_order: FxHashMap<String, usize>,
}

fn checked_align_up(value: u64, alignment: u64, what: &str) -> Result<u64> {
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .with_context(|| format!("Mach-O -r {what} overflows while aligning"))
}

fn bin_sections(objects: &[MachoObject], live: &Reachability, folds: &Folds) -> Result<Binned> {
    let mut out = Vec::new();
    let mut by_name = FxHashMap::default();
    let mut segment_order = FxHashMap::default();
    let mut place = Placements::filled(objects.iter().map(|object| object.sections.len()), None);
    for (object_index, object) in objects.iter().enumerate() {
        for (section_index, section) in object.sections.iter().enumerate() {
            let atom = AtomId::from_indices(object_index, section_index);
            if live.dropped[object_index][section_index] || section.segname == "__DWARF" {
                continue;
            }
            let key = (section.segname.clone(), section.sectname.clone());
            let output_index = match by_name.get(&key) {
                Some(&index) => index,
                None => {
                    let next = segment_order.len();
                    segment_order.entry(section.segname.clone()).or_insert(next);
                    out.push(OutSect {
                        segname: section.segname.clone(),
                        sectname: section.sectname.clone(),
                        flags: section.flags,
                        align_pow2: section.align_pow2,
                        size: 0,
                        addr: 0,
                        offset: 0,
                        zerofill: section.is_zerofill(),
                        bytes: Vec::new(),
                        relocs: Vec::new(),
                    });
                    let output = OutputSectionId::from_usize(out.len() - 1);
                    by_name.insert(key, output);
                    output
                }
            };
            let output = &mut out[output_index.index()];
            if output.flags & SECTION_TYPE != section.flags & SECTION_TYPE {
                bail!(
                    "{}: section ({},{}) has type {:#x}, but an earlier input gave it {:#x}",
                    object.name,
                    section.segname,
                    section.sectname,
                    section.flags & SECTION_TYPE,
                    output.flags & SECTION_TYPE,
                );
            }
            output.flags |= section.flags & !SECTION_TYPE;
            output.align_pow2 = output.align_pow2.max(section.align_pow2);
            let alignment = 1u64
                .checked_shl(section.align_pow2)
                .context("Mach-O -r section alignment exponent is too large")?;

            // Literal sections may reuse the representative's already assigned
            // placement when both output identity and alignment agree.
            if let Some(&representative) =
                folds.get(&AtomId::from_indices(object_index, section_index))
            {
                let representative_object = representative.object().index();
                let representative_section = representative.section().index();
                let representative = place[representative_object][representative_section];
                if let Some((index, offset)) = representative
                    && index == output_index
                    && offset % alignment == 0
                {
                    place[object_index][section_index] = Some((index, offset));
                    continue;
                }
            }
            let offset = checked_align_up(output.size, alignment, "section size")?;
            output.size = offset
                .checked_add(live.kept_size(objects, atom))
                .context("merged Mach-O -r section exceeds u64")?;
            place[object_index][section_index] = Some((output_index, offset));
        }
    }
    Ok(Binned {
        out,
        place,
        segment_order,
    })
}

struct Assigned {
    order: Vec<OutputSectionId>,
    out_number: Vec<u32>,
    max_align: u32,
    filesize: u64,
    vmsize: u64,
}

fn assign_addresses(
    out: &mut [OutSect],
    segment_order: &FxHashMap<String, usize>,
) -> Result<Assigned> {
    let mut order: Vec<_> = (0..out.len()).map(OutputSectionId::from_usize).collect();
    order.sort_by_key(|&index| {
        let index = index.index();
        (
            out[index].zerofill,
            bald_macho_core::seg_rank(&out[index].segname),
            segment_order[&out[index].segname],
            index,
        )
    });
    if order.len() > 255 {
        bail!(
            "-r output would have {} sections; the limit is 255",
            order.len()
        );
    }
    let mut out_number = vec![0; out.len()];
    for (number, &index) in order.iter().enumerate() {
        out_number[index.index()] =
            u32::try_from(number + 1).context("Mach-O -r section number exceeds u32")?;
    }
    let mut address = 0;
    let mut max_align = 3;
    for &index in &order {
        let section = &mut out[index.index()];
        let alignment = 1u64
            .checked_shl(section.align_pow2)
            .context("Mach-O -r section alignment exponent is too large")?;
        address = checked_align_up(address, alignment, "section address")?;
        section.addr = address;
        address = address
            .checked_add(section.size)
            .context("Mach-O -r virtual section layout exceeds u64")?;
        max_align = max_align.max(section.align_pow2);
        if !section.zerofill {
            let size = usize::try_from(section.size)
                .context("Mach-O -r section size exceeds addressable memory")?;
            section.bytes = vec![0; size];
        }
    }
    let filesize = order
        .iter()
        .rev()
        .find(|&&index| !out[index.index()].zerofill)
        .map(|&index| {
            out[index.index()]
                .addr
                .checked_add(out[index.index()].size)
                .context("Mach-O -r file-backed section layout exceeds u64")
        })
        .transpose()?
        .unwrap_or(0);
    Ok(Assigned {
        order,
        out_number,
        max_align,
        filesize,
        vmsize: address,
    })
}

fn copy_contents(
    objects: &[MachoObject],
    live: &Reachability,
    place: &Placements,
    out: &mut [OutSect],
) -> Result<()> {
    for (object_index, object) in objects.iter().enumerate() {
        for (section_index, section) in object.sections.iter().enumerate() {
            let atom = AtomId::from_indices(object_index, section_index);
            let Some((output_index, offset)) = place[object_index][section_index] else {
                continue;
            };
            let output = out.get_mut(output_index.index()).with_context(|| {
                format!(
                    "Mach-O -r placement references missing output section {}",
                    output_index.index()
                )
            })?;
            if output.zerofill {
                continue;
            }
            let bytes = object.section_bytes(section);
            let destination = usize::try_from(offset)
                .context("Mach-O -r input placement exceeds addressable memory")?;
            let Some(removed) = live.carved_records.get(&atom) else {
                let end = destination
                    .checked_add(bytes.len())
                    .context("Mach-O -r copied section range exceeds usize")?;
                output
                    .bytes
                    .get_mut(destination..end)
                    .context("Mach-O -r copied section exceeds its output section")?
                    .copy_from_slice(bytes);
                continue;
            };
            let mut write = destination;
            for (record, &gone) in removed.iter().enumerate() {
                if gone {
                    continue;
                }
                let start = record * CU_RECORD;
                let Some(bytes) = bytes.get(start..start + CU_RECORD) else {
                    continue;
                };
                let end = write
                    .checked_add(bytes.len())
                    .context("Mach-O -r carved section range exceeds usize")?;
                output
                    .bytes
                    .get_mut(write..end)
                    .context("Mach-O -r carved section exceeds its output section")?
                    .copy_from_slice(bytes);
                write = end;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relocatable_alignment_reports_overflow() {
        assert_eq!(checked_align_up(0x1001, 0x1000, "test").unwrap(), 0x2000);
        assert!(checked_align_up(u64::MAX, 0x1000, "test").is_err());
    }
}
