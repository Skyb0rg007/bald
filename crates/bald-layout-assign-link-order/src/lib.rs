//! Final-position ordering for mixed link-order metadata.
use anyhow::Result;
use bald_args_diagnostics::Diagnostics;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_assign_sections::{SectionOptions, prepare as prepare_once};
use bald_layout_assign_state::Prepared;
use bald_layout_bin_types::Bin;
use bald_layout_dyn::DynShape;
use bald_layout_placement::Deletions;
use bald_resolve_types::Resolution;
#[expect(clippy::too_many_arguments, reason = "Independent layout phase inputs")]
pub fn prepare<'link>(
    (reuse, diagnostics): (Option<&bald_relink_reuse::Session>, &Diagnostics),
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    mut bin: Bin<'link>,
    shape: DynShape,
    options: SectionOptions<'_>,
    (deletions, folded): (&Deletions, &bald_folded_sections::FoldedSections),
) -> Result<Prepared<'link>> {
    // Pending outputs carry adjacent marker/header records; a real self-link
    // has only its header record and must retain the ordinary fast path.
    let mixed = bin
        .link_order_targets
        .windows(2)
        .any(|pair| pair[0].section == pair[0].target && pair[0].section == pair[1].section);
    if mixed && let Some((inputs, outputs)) = fixed_inputs(files, &bin, &shape, options, deletions)
    {
        // Whole aligned slots can move without changing any section geometry.
        bin.link_order_targets
            .retain(|target| !outputs[target.section.index()]);
        let mut prepared = prepare_once(
            (reuse, diagnostics),
            files,
            resolution,
            bin,
            shape,
            options,
            (deletions, folded),
        )?;
        let sections = &mut prepared.layout.sections;
        let mut ranks: Vec<_> = sections
            .outsecs
            .iter()
            .map(|section| section.addr)
            .collect();
        for (rank, section) in sections.order.iter().enumerate() {
            ranks[section.index()] = rank as u64;
        }
        let targets = bald_layout_bin_ordering::apply_link_order(
            diagnostics,
            files,
            deletions,
            (&inputs, &mut []),
            &mut sections.outsecs,
            &mut sections.placements,
            (options.incremental, true, false),
            Some(&ranks),
        );
        sections.link_order_targets.extend(targets);
        return Ok(prepared);
    }
    let mut staged = None;
    if mixed {
        bin.link_order_targets.retain(|t| t.section != t.target);
    }
    if mixed {
        let inputs: Vec<_> = files
            .iter()
            .enumerate()
            .flat_map(|(fi, file)| {
                file.sections.iter().enumerate().filter_map(move |(si, s)| {
                    (s.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0).then_some(
                        bald_input_types::InputSectionId::from_usize_unchecked(fi, si),
                    )
                })
            })
            .collect();
        for _ in 0..16 {
            let mut candidate = prepare_once(
                (None, diagnostics),
                files,
                resolution,
                bin.duplicate(storage),
                shape.duplicate(),
                options,
                (deletions, folded),
            )?;
            let mut addresses: Vec<_> = candidate
                .layout
                .sections
                .outsecs
                .iter()
                .map(|s| s.addr)
                .collect();
            if options.lld {
                for (rank, section) in candidate.layout.sections.order.iter().enumerate() {
                    addresses[section.index()] = rank as u64;
                }
            }
            let before: Vec<_> = bin.placements.iter().map(|p| p.to_vec()).collect();
            let targets = bald_layout_bin_ordering::apply_link_order(
                diagnostics,
                files,
                deletions,
                (&inputs, &mut bin.script_plans),
                &mut bin.outsecs.secs,
                &mut bin.placements,
                (options.incremental, options.lld, false),
                Some(&addresses),
            );
            if before.iter().zip(&bin.placements).all(|(a, b)| {
                a.iter()
                    .zip(b.iter())
                    .all(|(a, b)| a.out_sec == b.out_sec && a.offset == b.offset)
            }) {
                candidate.layout.sections.link_order_targets = targets;
                candidate.layout.sections.merge_writes = std::mem::take(&mut bin.merge_writes);
                staged = Some(candidate);
                break;
            }
        }
        anyhow::ensure!(
            staged.is_some(),
            "mixed SHF_LINK_ORDER layout did not converge"
        );
    }
    if let Some(prepared) = staged {
        Ok(prepared)
    } else {
        prepare_once(
            (reuse, diagnostics),
            files,
            resolution,
            bin,
            shape,
            options,
            (deletions, folded),
        )
    }
}

/// Only independent, input-only outputs made of whole aligned slots qualify.
fn fixed_inputs(
    files: &[FileRef<'_>],
    bin: &Bin<'_>,
    shape: &DynShape,
    options: SectionOptions<'_>,
    deletions: &Deletions,
) -> Option<(Vec<InputSectionId>, Vec<bool>)> {
    if !options.lld
        || options.script.is_some()
        || options.arch.is_arm()
        || !bin.script_plans.is_empty()
        || shape
            .dyn_info
            .as_ref()
            .is_some_and(|dynamic| dynamic.layout.relr_dyn_sec.is_some())
    {
        return None;
    }
    let mut outputs = vec![false; bin.outsecs.secs.len()];
    for pair in bin.link_order_targets.windows(2) {
        if pair[0].section == pair[0].target && pair[0].section == pair[1].section {
            outputs[pair[0].section.index()] = true;
        }
    }
    if bin.hosted.iter().any(|host| outputs[host.section.index()]) {
        return None;
    }
    for (index, output) in bin.outsecs.secs.iter().enumerate() {
        if !outputs[index] {
            continue;
        }
        if output.backend_metadata.produced() || output.inputs.merged() {
            return None;
        }
        if let Some(dynamic) = &shape.dyn_info
            && dynamic.metadata.copies.iter().any(|copy| {
                output.name.as_ref()
                    == if copy.readonly {
                        b".data.rel.ro".as_slice()
                    } else {
                        b".bss".as_slice()
                    }
            })
        {
            return None;
        }
    }
    let mut totals = vec![0u64; outputs.len()];
    let mut inputs = Vec::new();
    for (fi, rows) in bin.placements.iter().enumerate() {
        let file = files[fi];
        for (si, placement) in rows.iter().enumerate() {
            let Some(output) = placement.out_sec.output_section() else {
                continue;
            };
            if !outputs[output.index()] {
                continue;
            }
            let header = file.sections.get(si)?;
            let id = InputSectionId::from_usize_unchecked(fi, si);
            let size = file
                .section_geometry(si)
                .0
                .checked_sub(deletions.total(id))?;
            let output_section = &bin.outsecs.secs[output];
            let advance = if options.incremental {
                bald_layout_bin_order::slot_advance(
                    header.sh_type,
                    header.sh_flags,
                    &output_section.name,
                    size,
                )
            } else {
                size
            };
            if advance % output_section.align.max(1) != 0 {
                return None;
            }
            totals[output.index()] = totals[output.index()].checked_add(advance)?;
            if header.sh_flags & bald_elf_types::SHF_LINK_ORDER == 0 {
                continue;
            }
            let target = header.sh_link as usize;
            if file.sections.get(target)?.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0
                || rows
                    .get(target)?
                    .out_sec
                    .output_section()
                    .is_some_and(|section| outputs[section.index()])
            {
                return None;
            }
            inputs.push(id);
        }
    }
    outputs
        .iter()
        .enumerate()
        .all(|(i, &mixed)| !mixed || totals[i] == bin.outsecs.secs[i].size)
        .then_some((inputs, outputs))
}
