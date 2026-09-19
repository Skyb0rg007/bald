//! Plan the output relocation sections requested by `--emit-relocs`.

use anyhow::Result;
use rustc_hash::FxHashMap;

use bald_elf::{Arch, SHF_INFO_LINK, SHT_REL, SHT_RELA};
use bald_elf_abi::{REL32_SIZE, Rela};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Deletions;
use bald_layout_placement::Placement;
use bald_layout_types::OutputRelocationPlan;

pub fn plan_sections(
    enabled: bool,
    arch: Arch,
    files: &[FileRef],
    placements: &[&mut [Placement]],
    outsecs: &mut Vec<OutputSection>,
    deletions: &Deletions,
) -> Result<Vec<OutputRelocationPlan>> {
    if !enabled {
        return Ok(Vec::new());
    }

    let mut counts: FxHashMap<OutputSectionId, usize> = FxHashMap::default();
    for (fi, obj) in files.iter().enumerate() {
        for (shndx, placement) in placements[fi].iter().enumerate() {
            // Merged and rebuilt sections have no linear input-to-output
            // offset map, so their relocation records cannot be rewritten.
            let Some(output_section) = placement.out_sec.output_section() else {
                continue;
            };
            let relas = obj.relas_for(shndx)?;
            let count = match deletions.section(InputSectionId::from_usize_unchecked(fi, shndx)) {
                None => relas.len(),
                Some(section) => relas
                    .iter()
                    .filter(|rela| !section.erased(rela.r_offset))
                    .count(),
            };
            if count != 0 {
                *counts.entry(output_section).or_default() += count;
            }
        }
    }

    let mut targets: Vec<(OutputSectionId, usize)> = counts.into_iter().collect();
    targets.sort_unstable();
    Ok(targets
        .into_iter()
        .map(|(target, count)| {
            // i386 emits REL. Calling the section `.rela.*` while filling it
            // with eight-byte entries would mislead every downstream reader.
            let (prefix, entsize, sh_type) = if arch.is_32bit() {
                (b".rel".as_slice(), REL32_SIZE, SHT_REL)
            } else {
                (b".rela".as_slice(), size_of::<Rela>() as u64, SHT_RELA)
            };
            let name = [prefix, outsecs[target.index()].name.as_ref()]
                .concat()
                .into_boxed_slice();
            let section = OutputSectionId::from_usize_unchecked(outsecs.len());
            outsecs.push(OutputSection {
                name,
                // SHF_INFO_LINK: sh_info names the section these relocate.
                flags: SHF_INFO_LINK,
                sh_type,
                align: arch.word_size(),
                size: count as u64 * entsize,
                entsize,
                addr: 0,
                lma: 0,
                offset: 0,
                rank: 0,
            });
            OutputRelocationPlan {
                section,
                target,
                count,
            }
        })
        .collect())
}
