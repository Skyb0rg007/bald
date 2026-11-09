use anyhow::Result;
use bald_elf_types::SHF_WRITE;
use bald_got_types::{GotTable, GotTarget};
use bald_input_storage::par_collect_ok;
use bald_input_types::{FileId, FileRef, GlobalId, InputSectionId, InputSymbolId, SectionRelocationId, SymbolId};
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::{Deletions, Placement};
use bald_layout_types::GlobalSet;
use bald_reloc::{base_relative_site, irelative_site, symbolic_word_gidx};
use bald_reloc_scan::GF_BASE_REL;
use bald_resolve_types::Resolution;
use rayon::prelude::*;
#[derive(Clone, Copy, Default)]
pub struct DynamicRelocCounts {
    pub relative: u64,
    pub unaligned_relative: u64,
    /// The `relative` sites `.relr.dyn` cannot hold (see
    /// [`bald_reloc::relr_packable`]): they stay in `.rela.dyn` under RELR.
    pub relative_unpackable: u64,
    pub symbolic: u64,
    /// The first dynamic relocation aimed at a section without SHF_WRITE:
    /// the output needs DT_TEXTREL, or `-z text` rejects it.
    pub first_textrel: Option<(usize, SectionRelocationId)>,
}
#[expect(clippy::too_many_arguments)]
pub fn count_abs64_dynamic_relocations<const SCRIPTED: bool, const TAGGED: bool>(
    files: &[FileRef],
    resolution: &Resolution,
    dynamic_present: bool,
    preemptible: &GlobalSet,
    (global_flags, iplt): (&[u8], &bald_layout_types::IpltTable),
    abs64_sites: &[Vec<SectionRelocationId>],
    pic: bool,
    relr_word: Option<u64>,
    placed: (&[OutputSection], &[&mut [Placement]]),
    (arch, lld): (bald_elf_types::Arch, bool),
    deletions: &Deletions,
    tags: &bald_aarch64_memtag::relocations::Tags,
) -> Result<DynamicRelocCounts> {
    if !pic && !dynamic_present {
        return Ok(DynamicRelocCounts::default());
    }
    // Fixed x86-64 words need an extra resolver record only in IFUNC images.
    // Ordinary images keep the existing early rejection without another flag lookup.
    let fixed_ifunc64 = arch == bald_elf_types::Arch::X86_64 && !iplt.keys.is_empty();
    // The scan already collected precisely the placed, allocated abs64 sites.
    // Count both possible dynamic forms while that compact list is hot.
    let per_file: Vec<DynamicRelocCounts> =
        par_collect_ok(files.par_iter().enumerate().map(|(file_idx, object)| -> Result<DynamicRelocCounts> {
            let mut counts = DynamicRelocCounts::default();
            for &site in &abs64_sites[file_idx] {
                let rela = &object.relas_for(site.section().index())?.at(site.relocation().index());
                let target = InputSymbolId::new(FileId::from_usize_unchecked(file_idx), SymbolId::from_u32(rela.sym()));
                if placed.1[file_idx][site.section().index()].out_sec == bald_layout_placement::EH_FRAME_SEC {
                    counts.symbolic += 1;
                    counts.first_textrel.get_or_insert((file_idx, site));
                    continue;
                }
                // Fixed images only emit symbolic words here. Reject local
                // and locally bound targets before the base-relative test,
                // which otherwise repeats symbol/IFUNC classification for
                // every absolute word. PIC images also need relative words.
                if !pic
                    && !((arch == bald_elf_types::Arch::Ppc64V1
                        || fixed_ifunc64 && rela.rtype() == bald_elf_types::R_X86_64_64 && rela.r_addend == 0)
                        && irelative_site(object, resolution, (global_flags, Some(iplt)), target).is_some())
                    && symbolic_word_gidx(
                        object,
                        resolution,
                        (preemptible, global_flags),
                        site.section().index(),
                        target,
                        bald_reloc_scan::nopie_weak_words(arch, lld),
                    )
                    .is_none()
                {
                    continue;
                }
                let base_relative = base_relative_site(
                    object,
                    resolution,
                    (global_flags, Some(iplt)),
                    target,
                    arch,
                    (rela.rtype(), rela.r_addend),
                );
                let dynamic = if pic && base_relative {
                    let unaligned = bald_reloc::unaligned_dynamic_word(
                        arch,
                        lld,
                        object.sections[site.section().index()].sh_addralign,
                        rela.r_offset,
                    );
                    if unaligned {
                        counts.symbolic += 1;
                        counts.unaligned_relative += 1;
                    } else {
                        counts.relative += 1;
                    }
                    if let Some(word) = relr_word.filter(|_| !unaligned) {
                        counts.relative_unpackable += u64::from(
                            TAGGED && tags.size(files, resolution, target).is_some()
                                || !bald_reloc::relr_word_site(arch, rela.rtype())
                                || !bald_reloc::relr_packable(
                                    if SCRIPTED {
                                        bald_reloc::relr_input_alignment(
                                            &placed.0
                                                [placed.1[file_idx][site.section().index()].out_sec.output_index()],
                                            object.sections[site.section().index()].sh_addralign,
                                        )
                                    } else {
                                        object.sections[site.section().index()].sh_addralign
                                    },
                                    deletions.remap(
                                        InputSectionId::new(FileId::from_usize_unchecked(file_idx), site.section()),
                                        rela.r_offset,
                                    ),
                                    word,
                                ),
                        );
                    }
                    true
                } else if dynamic_present
                    && !base_relative
                    && (!pic
                        || symbolic_word_gidx(
                            object,
                            resolution,
                            (preemptible, global_flags),
                            site.section().index(),
                            target,
                            true,
                        )
                        .is_some())
                {
                    counts.symbolic += 1;
                    true
                } else if pic && bald_reloc_scan::tp_word(arch, rela.rtype()) {
                    // A library's own thread-local: a TPREL64 with no symbol.
                    counts.symbolic += 1;
                    true
                } else if pic
                    && (arch.is_arm()
                        || arch.is_aarch64()
                        || arch.is_riscv()
                        || arch.is_ppc64()
                        || matches!(arch, bald_elf_types::Arch::X86 | bald_elf_types::Arch::X86_64))
                    && irelative_site(object, resolution, (global_flags, Some(iplt)), target).is_some()
                {
                    // An x86 IRELATIVE record, after the RELATIVE prefix.
                    counts.symbolic += 1;
                    true
                } else {
                    false
                };
                if dynamic
                    && counts.first_textrel.is_none()
                    // Scripts may merge read-only inputs into writable
                    // outputs. Ordinary links keep the input's permission
                    // and need no placement lookup on this hot path.
                    && (if SCRIPTED {
                        placed.0[placed.1[file_idx][site.section().index()]
                            .out_sec
                            .output_index()]
                            .flags
                    } else {
                        object.sections[site.section().index()].sh_flags
                    })
                        & SHF_WRITE
                        == 0
                {
                    counts.first_textrel = Some((file_idx, site));
                }
            }
            Ok(counts)
        }))?;
    let mut counts = DynamicRelocCounts::default();
    for file in per_file {
        counts.relative += file.relative;
        counts.unaligned_relative += file.unaligned_relative;
        counts.relative_unpackable += file.relative_unpackable;
        counts.symbolic += file.symbolic;
        if counts.first_textrel.is_none() {
            counts.first_textrel = file.first_textrel;
        }
    }
    Ok(counts)
}
pub fn count_got_relative_relocations(
    files: &[FileRef],
    glob_dat: Option<&[GlobalId]>,
    global_flags: &[u8],
    got: &GotTable,
    pic: bool,
) -> u64 {
    if !pic {
        return 0;
    }
    // Build membership once: large DSOs can have an import for every GOT slot.
    let loader_slots = glob_dat
        .filter(|imports| !imports.is_empty())
        .map(|imports| GlobalSet::from_slice(imports, global_flags.len()));
    got.entries
        .iter()
        .filter(|&&(entry, _)| {
            let Some((target, _)) = got.address_entry(entry) else {
                return false;
            };
            match target {
                GotTarget::Global(gidx) => {
                    let loader_fills_slot = loader_slots.as_ref().is_some_and(|slots| slots.contains(&gidx));
                    !loader_fills_slot && global_flags[gidx.index()] & GF_BASE_REL != 0
                }
                GotTarget::Local(file, symbol) => {
                    let symbol = &files[file.index()].symbols[symbol.index()];
                    !symbol.is_abs() && !symbol.is_undef()
                }
            }
        })
        .count() as u64
}
/// Recount LLD's inspection image after it discards forbidden text relocations.
#[expect(clippy::too_many_arguments)]
pub fn without_textrel(
    files: &[FileRef],
    resolution: &Resolution,
    dynamic_present: bool,
    preemptible: &GlobalSet,
    binding: (&[u8], &bald_layout_types::IpltTable),
    abs64_sites: &mut [Vec<SectionRelocationId>],
    pic: bool,
    relr_word: Option<u64>,
    placed: (&[OutputSection], &[&mut [Placement]]),
    arch: bald_elf_types::Arch,
    deletions: &Deletions,
    scripted: bool,
) -> Result<DynamicRelocCounts> {
    for (file, sites) in files.iter().zip(abs64_sites.iter_mut()) {
        sites.retain(|site| file.sections[site.section().index()].sh_flags & SHF_WRITE != 0);
    }
    let count = if scripted {
        count_abs64_dynamic_relocations::<true, false>
    } else {
        count_abs64_dynamic_relocations::<false, false>
    };
    count(
        files,
        resolution,
        dynamic_present,
        preemptible,
        binding,
        abs64_sites,
        pic,
        relr_word,
        placed,
        (arch, true),
        deletions,
        &bald_aarch64_memtag::relocations::Tags::default(),
    )
}
