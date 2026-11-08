//! Pack implicit GNU text groups before placement scatter.
use anyhow::Result;
use bald_error::implementation::missing;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
pub fn mask(bins: &[&mut bald_layout_bin_classify::FileBin<'_>]) -> u8 {
    bins.iter().flat_map(|bin| bin.chunks.as_slice()).fold(0, |mask, chunk| {
        if chunk.name == b".text" { mask | chunk.rank.spec().map_or(0, |group| 1u8 << group.get()) } else { mask }
    })
}
pub fn place(
    bins: &[&mut bald_layout_bin_classify::FileBin<'_>],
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
        size = size.checked_add(chunk.size).ok_or_else(|| missing("text group size overflows"))?;
    }
    outputs[output.index()].size = size;
    Ok(())
}
