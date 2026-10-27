//! Apply optimized order within script constraints or ordinary output sections.
use anyhow::Result;
use bald_elf_types::{SHF_ALLOC, SHF_LINK_ORDER, SHF_MERGE, SHT_PROGBITS};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::{Deletions, Placement};
use bald_layout_script_types::ScriptSecPlan;
use rustc_hash::{FxHashMap, FxHashSet};

fn fixed(name: &[u8]) -> bool {
    [
        b".init".as_slice(),
        b".fini",
        b".ctors",
        b".dtors",
        b".init_array",
        b".fini_array",
        b".preinit_array",
        b".eh_frame",
    ]
    .iter()
    .any(|base| {
        name == *base
            || name
                .strip_prefix(*base)
                .is_some_and(|suffix| suffix.starts_with(b"."))
    })
}

pub(super) fn movable(file: &FileRef<'_>, section: usize, output: &OutputSection) -> bool {
    let header = &file.sections[section];
    header.sh_type == SHT_PROGBITS
        && output.sh_type == SHT_PROGBITS
        && header.sh_flags & SHF_ALLOC != 0
        && header.sh_flags & (SHF_MERGE | SHF_LINK_ORDER) == 0
        && header.sh_size != 0
        && !fixed(file.section_name(header))
        && !fixed(&output.name)
}

#[expect(
    clippy::too_many_arguments,
    reason = "placement keeps phase state and independent policies explicit"
)]
#[expect(clippy::wildcard_enum_match_arm)]
pub fn place(
    wanted: &mut [InputSectionId],
    files: &[FileRef],
    deletions: &Deletions,
    placements: &mut [&mut [Placement]],
    outsecs: &mut [OutputSection],
    plans: &mut [ScriptSecPlan],
    link_order_inputs: &[InputSectionId],
    incremental: bool,
) -> Result<()> {
    if plans.is_empty() {
        bald_layout_bin_order::place_first(
            wanted,
            files,
            deletions,
            placements,
            outsecs,
            incremental,
        );
        return Ok(());
    }
    let ranks: FxHashMap<_, _> = wanted
        .iter()
        .copied()
        .enumerate()
        .map(|(i, s)| (s, i))
        .collect();
    bald_layout_bin_script::order_profile_inputs(files, link_order_inputs, plans, &ranks, |id| {
        let fi = id.file().index();
        let si = id.section().index();
        placements[fi][si]
            .out_sec
            .output_section()
            .is_some_and(|out| movable(&files[fi], si, &outsecs[out.index()]))
    })?;
    // The existing script replay owns all offsets, symbols, fill and data sites
    // in planned outputs. Ordinary orphan outputs still use ordinary placement.
    let planned: FxHashSet<_> = plans.iter().map(|p| p.out_sec).collect();
    let orphans: Vec<_> = wanted
        .iter()
        .copied()
        .filter(|id| {
            placements[id.file().index()][id.section().index()]
                .out_sec
                .output_section()
                .is_some_and(|out| !planned.contains(&out))
        })
        .collect();
    bald_layout_bin_order::place_first(
        &orphans,
        files,
        deletions,
        placements,
        outsecs,
        incremental,
    );
    let positions: FxHashMap<_, _> = plans
        .iter()
        .flat_map(|plan| {
            plan.items
                .iter()
                .enumerate()
                .filter_map(|(i, item)| match item {
                    bald_layout_script_types::ScriptItem::Input { section, .. } => {
                        Some((*section, i as u64))
                    }
                    _ => None,
                })
        })
        .collect();
    // The report must describe the constrained order, not the requested rank.
    wanted.sort_by_key(|id| {
        let p = &placements[id.file().index()][id.section().index()];
        (
            p.out_sec.output_section(),
            positions.get(id).copied().unwrap_or(p.offset),
        )
    });
    Ok(())
}
