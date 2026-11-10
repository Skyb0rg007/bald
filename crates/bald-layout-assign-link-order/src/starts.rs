//! GNU's explicit output address may precede its aligned input contents.
use anyhow::Result;
use bald_arithmetic::checked_align_up_pow2;
use bald_input_storage::LinkStorage;
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::{FragMap, MergeFrag};

#[cold]
pub fn pad<'link>(storage: &'link LinkStorage, bin: &mut Bin<'link>, starts: &[(String, u64)]) -> Result<()> {
    let mut padding = Vec::new();
    for (name, address) in starts {
        for (index, section) in bin.outsecs.secs.iter_mut().enumerate() {
            if section.name.as_ref() != name.as_bytes() || section.backend_metadata.produced() {
                continue;
            }
            if section.size == 0 {
                // GNU drops the empty output, but its marker symbols keep
                // the requested VMA and any input-alignment padding below.
                if section.inputs.unique() {
                    continue;
                }
                section.addr = *address;
            }
            let aligned = checked_align_up_pow2(*address, section.align.max(1))
                .ok_or_else(|| anyhow::anyhow!("section input alignment overflows address space"))?;
            let pad = aligned - address;
            if pad != 0 && !padding.iter().any(|&(previous, _)| previous == index) {
                section.size = section
                    .size
                    .checked_add(pad)
                    .ok_or_else(|| anyhow::anyhow!("section input padding overflows size"))?;
                padding.push((index, pad));
            }
        }
    }
    if padding.is_empty() {
        return Ok(());
    }
    for placements in &mut bin.placements {
        for placement in placements.iter_mut() {
            if let Some(output) = placement.out_sec.output_section()
                && let Some(&(_, pad)) = padding.iter().find(|&&(index, _)| index == output.index())
            {
                placement.offset += pad;
            }
        }
    }
    for map in &mut bin.merge {
        if let Some(&(_, pad)) = padding.iter().find(|&&(index, _)| index == map.outsec.index()) {
            let pad = u32::try_from(pad)?;
            let mut fragments = map.fragments().to_vec();
            for fragment in &mut fragments {
                fragment.out_off = fragment
                    .out_off
                    .checked_add(pad)
                    .ok_or_else(|| anyhow::anyhow!("merged input padding overflows"))?;
            }
            let fragments: &'link [MergeFrag] = storage.with_arena(|arena| arena.copy_slice(&fragments));
            *map = if map.owns_fragments() {
                FragMap::new(storage, map.outsec, fragments, false)
            } else {
                FragMap::alias(storage, map.outsec, fragments, false)
            };
        }
    }
    for group in 0..bin.merge_writes.groups().len() {
        let writes = &bin.merge_writes.groups()[group];
        if let Some(&(_, pad)) = padding.iter().find(|&&(index, _)| index == writes.outsec.index()) {
            let first = u64::from(writes.first_and_last().0.out_off) + pad;
            let size = bin.outsecs.secs[writes.outsec].size;
            bin.merge_writes.move_group(group, u32::try_from(first)?, size)?;
        }
    }
    if let Some(common) = bin.common_sec
        && let Some(&(_, pad)) = padding.iter().find(|&&(index, _)| index == common.index())
    {
        for (_, offset) in &mut bin.common_offsets {
            *offset += pad;
        }
    }
    Ok(())
}
