//! GNU text groups are file-local chunks, placed before the existing scatter.
use anyhow::Result;
use bald_error::implementation::missing;
use bald_input_types::ObjectFile;
use bald_layout_bin_script::ContribRank;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_script_sections::InputSpecId;

#[inline]
pub fn group(name: &[u8]) -> u8 {
    if name.get(1) != Some(&b't')
        || (!matches!(name.get(6), Some(b'u' | b'e' | b's' | b'h')) && name.last() != Some(&b'y'))
    {
        return 5;
    }
    special_group(name)
}
#[cold]
fn special_group(name: &[u8]) -> u8 {
    if name == b".text.unlikely"
        || name.starts_with(b".text.unlikely.")
        || name.starts_with(b".text.") && name.ends_with(b"_unlikely")
    {
        0
    } else if name.starts_with(b".text.exit") {
        1
    } else if name.starts_with(b".text.startup") {
        2
    } else if name.starts_with(b".text.hot") {
        3
    } else if name.starts_with(b".text.sorted.") {
        4
    } else {
        5
    }
}
#[inline]
pub fn rank(builtin: bool, lld: bool, obj: &ObjectFile<'_>, name: &[u8]) -> Result<ContribRank> {
    // Script ranks and GNU implicit groups never coexist: a script supplies
    // its own order, and each rank is only a file-local chunk key here.
    if builtin && !lld && obj.name_flags.text_groups() {
        let group = group(name);
        if group < 5 {
            return ContribRank::named(InputSpecId::from_u32(u32::from(group)));
        }
    }
    Ok(ContribRank::ORPHAN)
}
pub fn place(
    bins: &[&mut super::FileBin<'_>],
    places: &mut [&mut [(OutputSectionId, u64)]],
    outputs: &mut [OutputSection],
) -> Result<()> {
    let mut groups: [Vec<(usize, usize)>; 6] = std::array::from_fn(|_| Vec::new());
    let mut output = None;
    for (fi, bin) in bins.iter().enumerate() {
        for (ci, chunk) in bin.chunks.as_slice().iter().enumerate() {
            if chunk.name == b".text" {
                output = Some(places[fi][ci].0);
                groups[chunk.rank.spec().map_or(5, |rank| rank.get() as usize)].push((fi, ci));
            }
        }
    }
    let Some(output) = output else {
        return Ok(());
    };
    let mut size = 0;
    for (fi, ci) in groups.into_iter().flatten() {
        let chunk = &bins[fi].chunks.as_slice()[ci];
        size = bald_arithmetic::checked_align_up_pow2(size, chunk.align)
            .ok_or_else(|| missing("text group alignment overflows"))?;
        places[fi][ci].1 = size;
        size = size
            .checked_add(chunk.size)
            .ok_or_else(|| missing("text group size overflows"))?;
    }
    outputs[output.index()].size = size;
    Ok(())
}
