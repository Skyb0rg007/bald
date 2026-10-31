//! GNU text groups are file-local chunks, placed before the existing scatter.
use anyhow::Result;
use bald_error::implementation::missing;
use bald_layout_bin_script::ContribRank;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_script_sections::{Command, InputSpecId, Sections};

/// INSERT augmentation keeps GNU's built-in text description unless replaced.
pub const DEFERRED: u8 = 1 << 5;
pub fn assignment_layout(script: Option<&Sections>) -> bool {
    script.is_some_and(|script| {
        script.insert().is_some()
            && script.regions().is_empty()
            && script.phdrs().is_empty()
            && script.commands().iter().all(|command| match command {
                Command::Output(output) => output.name.as_bytes() != b".text",
                Command::Assign(_) | Command::Assert(..) | Command::Discard(_) => true,
            })
    })
}

#[inline]
pub fn group(name: &[u8]) -> u8 {
    if name.len() < 9 {
        return 5;
    }
    if name[1] != b't'
        || (!matches!(name[6], b'u' | b'e' | b's' | b'h') && name[name.len() - 1] != b'y')
    {
        return 5;
    }
    special_group(name)
}
#[cold]
fn special_group(name: &[u8]) -> u8 {
    if name[name.len() - 1] == b'y' && name.ends_with(b"_unlikely") && name.starts_with(b".text.") {
        return 0;
    }
    match name[6] {
        b'u' if name == b".text.unlikely" || name.starts_with(b".text.unlikely.") => 0,
        b'e' if name == b".text.exit" || name.starts_with(b".text.exit.") => 1,
        b's' if name == b".text.startup" || name.starts_with(b".text.startup.") => 2,
        b's' if name.starts_with(b".text.sorted.") => 4,
        b'h' if name == b".text.hot" || name.starts_with(b".text.hot.") => 3,
        _ => 5,
    }
}

#[inline]
pub fn rank(builtin: bool, lld: bool, name: &[u8]) -> Result<ContribRank> {
    // Script ranks and GNU implicit groups never coexist: a script supplies
    // its own order, and each rank is only a file-local chunk key here.
    if builtin && !lld {
        let group = group(name);
        if group < 5 {
            return ContribRank::named(InputSpecId::from_u32(u32::from(group)));
        }
    }
    Ok(ContribRank::ORPHAN)
}
pub fn mask(bins: &[&mut super::FileBin<'_>]) -> u8 {
    bins.iter()
        .flat_map(|bin| bin.chunks.as_slice())
        .fold(0, |mask, chunk| {
            if chunk.name == b".text" {
                mask | chunk.rank.spec().map_or(0, |group| 1u8 << group.get())
            } else {
                mask
            }
        })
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
