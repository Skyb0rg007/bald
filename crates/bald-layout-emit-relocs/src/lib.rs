//! Plan the output relocation sections requested by `--emit-relocs`.

use anyhow::Result;
use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf_types::{Arch, SHF_INFO_LINK, SHT_REL, SHT_RELA};
use bald_folded_sections::FoldedSections;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, Placement};
use bald_layout_types::OutputRelocationPlan;

/// The relocation sections, and which output sections a kept record names
/// by a local symbol: those keep their headers (and section symbols) even
/// when empty, as GNU ld keeps an empty `.tm_clone_table`.
pub fn plan_sections(
    (enabled, lld): (bool, bool),
    arch: Arch,
    files: &[FileRef],
    placements: &[&mut [Placement]],
    outsecs: &mut Vec<OutputSection>,
    (deletions, folded, eh): (
        &Deletions,
        &FoldedSections,
        (Option<OutputSectionId>, &bald_layout_script_types::EhFrames),
    ),
    plans: &[bald_layout_script_types::ScriptSecPlan],
) -> Result<(Vec<OutputRelocationPlan>, Vec<bool>)> {
    if !enabled {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut named = vec![false; outsecs.len()];

    let mut counts: FxHashMap<OutputSectionId, usize> = FxHashMap::default();
    let noload: FxHashSet<_> = plans
        .iter()
        .filter(|p| p.noload())
        .map(|p| p.out_sec)
        .collect();
    for (fi, obj) in files.iter().enumerate() {
        for (shndx, placement) in placements[fi].iter().enumerate() {
            // Merged and rebuilt sections have no linear input-to-output
            // offset map, so their relocation records cannot be rewritten.
            let rebuilt = placement.out_sec == bald_layout_placement::EH_FRAME_SEC;
            let Some(output_section) =
                placement
                    .out_sec
                    .output_section()
                    .or(if rebuilt { eh.0 } else { None })
            else {
                continue;
            };
            // An ICF-folded copy's records would describe the
            // representative's bytes a second time; lld drops them.
            let input = InputSectionId::from_usize_unchecked(fi, shndx);
            if noload.contains(&output_section) || folded.contains(&input) {
                continue;
            }
            if lld && arch.is_arm() && obj.sections[shndx].sh_type == 0x7000_0001 {
                continue;
            }
            let relas = obj.relas_for(shndx)?;
            let count = match deletions.section(input) {
                None if rebuilt => relas
                    .iter()
                    .filter(|r| eh.1.relocation_offset(input, r.r_offset).is_some())
                    .count(),
                None => relas.len(),
                Some(section) => relas
                    .iter()
                    .filter(|rela| section.emits_record(rela.r_offset))
                    .count(),
            };
            if count != 0 {
                *counts.entry(output_section).or_default() += count;
            }
            for rela in relas {
                let symbol = rela.sym() as usize;
                if symbol != 0
                    && symbol < obj.first_global
                    && let Some(target) = obj
                        .sym_real_section(symbol)
                        .and_then(|section| placements[fi].get(section.index()))
                        .and_then(|target| {
                            target.out_sec.output_section().or_else(|| {
                                (!lld && target.out_sec == bald_layout_placement::EH_FRAME_SEC)
                                    .then_some(eh.0)
                                    .flatten()
                            })
                        })
                {
                    named[target.index()] = true;
                }
            }
        }
    }

    let mut targets: Vec<(OutputSectionId, usize)> = counts.into_iter().collect();
    targets.sort_unstable();
    let plans = targets
        .into_iter()
        .map(|(target, count)| {
            // i386 emits REL. Calling the section `.rela.*` while filling it
            // with eight-byte entries would mislead every downstream reader.
            let (prefix, sh_type) = if arch.uses_rela() {
                (b".rela".as_slice(), SHT_RELA)
            } else {
                (b".rel".as_slice(), SHT_REL)
            };
            let entsize = arch.reloc_entry_size();
            let name = [prefix, outsecs[target].name.as_ref()]
                .concat()
                .into_boxed_slice();
            let section = OutputSectionId::from_usize_unchecked(outsecs.len());
            outsecs.push(OutputSection {
                mbind_node: 0,
                name,
                // SHF_INFO_LINK: sh_info names the section these relocate.
                flags: SHF_INFO_LINK,
                sh_type,
                align: arch.word_size(),
                size: count as u64 * entsize,
                entsize,
                addr: 0,
                lma: Lma::new(0),
                offset: FileOffset::new(0),
                rank: 0,
                inputs: bald_output_section_bits::HostedInputs::NONE,
                script_command: None,
                script_name_primary: true,
                backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
                script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
            });
            OutputRelocationPlan {
                section,
                target,
                count,
            }
        })
        .collect();
    Ok((plans, named))
}
