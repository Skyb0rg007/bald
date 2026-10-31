//! Final-position ordering for mixed link-order metadata.
use anyhow::Result;
use bald_args_diagnostics::Diagnostics;
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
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
    let mixed = bin.link_order_targets.iter().any(|t| t.section == t.target);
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
                &mut bin.outsecs,
                &mut bin.placements,
                (options.incremental, options.lld),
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
