//! Tail reserves: room at the end of the output sections hot objects
//! contribute to, where a patch places what no longer fits in its slot.
use bald_coff::CoffObject;
use bald_pe_write_prepare::Prepared;
use rustc_hash::FxHashSet;

/// Output sections a re-placing patch may add to.
/// `.idata` takes the import directories of patches that add imports.
pub const RESERVED: [&[u8]; 7] = [
    b".text", b".rdata", b".data", b".xdata", b".pdata", b".bss", b".idata",
];

/// Room for moved and new contributions, beyond what the hot objects
/// already occupy: as much again, plus a fixed amount for new ones, plus
/// room for other objects' first edits to move contributions there whole
/// (they have no growth slots): a thirty-second of `.text`, an eighth of
/// the smaller sections (unwind data moves with any changed code), from
/// 256 KiB to 16 MiB, times the section's scale where patches ran out of
/// room before.
fn reserve_for(name: &[u8], hot: u64, section: u64, scale: u64) -> u64 {
    let share = if name == b".text" {
        section / 32
    } else {
        section / 8
    };
    (hot + (64 << 10) + share.clamp(256 << 10, 16 << 20) * scale).next_multiple_of(4096)
}

/// Give each reservable output section a tail reserve sized from the
/// slotted objects' contributions to it. Runs after every synthetic table
/// is appended and before the sections get addresses.
pub fn reserve(
    objects: &[CoffObject<'_>],
    prepared: &mut Prepared<'_>,
    slotted: &FxHashSet<String>,
    scales: &[(Vec<u8>, u32)],
) {
    let mut hot = vec![0u64; prepared.outsecs.len()];
    for (object, placements) in objects.iter().zip(&prepared.placements) {
        if !slotted.contains(&object.name) {
            continue;
        }
        for (section, placement) in placements.iter().enumerate() {
            if !placement.dropped
                && !placement.folded
                && object.sections[section].characteristics
                    & bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA
                    == 0
            {
                hot[placement.out.index()] += bald_pe_write_plan::incremental_slot(object, section);
            }
        }
    }
    prepared.reserves = vec![(0, 0); prepared.outsecs.len()];
    let common_output = prepared.common_out.map(|id| prepared.canonical(id).index());
    for (index, outsec) in prepared.outsecs.iter_mut().enumerate() {
        // Every reservable section gets room: a new section may need it.
        // Uninitialized data reserves address space only.
        if !RESERVED.contains(&outsec.name.as_slice())
            || (outsec.size == 0
                && prepared
                    .out_index
                    .get(outsec.name.as_slice())
                    .is_some_and(|id| id.index() != index))
        {
            continue;
        }
        let prefix = outsec.raw_size();
        let virtual_tail = prefix < outsec.size && (outsec.has_raw || outsec.name != b".bss");
        let alignment = outsec.align.max(1);
        let start = if virtual_tail { prefix } else { outsec.size }.next_multiple_of(alignment);
        let scale = scales
            .iter()
            .find(|(name, _)| *name == outsec.name)
            .map_or(1, |&(_, scale)| u64::from(scale));
        let len = reserve_for(&outsec.name, hot[index], outsec.size, scale);
        prepared.reserves[index] = (start, len);
        if virtual_tail {
            let shift = (start + len - prefix).next_multiple_of(alignment);
            outsec.size += shift;
            outsec.initialized_size = Some(start + len);
            for placements in &mut prepared.placements {
                for placement in placements {
                    if !placement.dropped
                        && placement.out.index() == index
                        && placement.off >= prefix
                    {
                        placement.off += shift;
                    }
                }
            }
            if common_output == Some(index) {
                for offset in prepared.common_place.values_mut() {
                    if *offset >= prefix {
                        *offset += shift;
                    }
                }
                for (offset, _) in &mut prepared.common_spans {
                    if *offset >= prefix {
                        *offset += shift;
                    }
                }
            }
            for merged in prepared.merged.iter_mut().flatten() {
                if merged.target.index() == index && merged.offset >= prefix {
                    merged.offset += shift;
                }
            }
        } else {
            outsec.size = start + len;
            if outsec.has_raw {
                outsec.initialized_size = None;
            }
        }
    }
}
