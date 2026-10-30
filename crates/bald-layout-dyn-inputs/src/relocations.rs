use anyhow::Result;
use bald_got_types::{GotTable, GotTarget};
use rayon::prelude::*;

use bald_elf_types::SHF_WRITE;
use bald_input_storage::par_collect_ok;
use bald_input_types::{
    FileId, FileRef, GlobalId, InputSectionId, InputSymbolId, SectionRelocationId, SymbolId,
};
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::{Deletions, Placement};
use bald_layout_types::GlobalSet;
use bald_reloc::{BaseRelativeDynamic, base_relative_site, irelative_site, symbolic_word_gidx};
use bald_reloc_scan::GF_BASE_REL;
use bald_resolve_types::{Definition, Resolution};

#[derive(Clone, Default)]
pub struct DynamicRelocCounts {
    pub input_relocations: Option<Box<Vec<bald_dynamic_reloc_inputs::Group>>>,
    pub relative: u64,
    /// The `relative` sites `.relr.dyn` cannot hold (see
    /// [`bald_reloc::relr_packable`]): they stay in `.rela.dyn` under RELR.
    pub relative_unpackable: u64,
    pub symbolic: u64,
    /// The first dynamic relocation aimed at a section without SHF_WRITE:
    /// the output needs DT_TEXTREL, or `-z text` rejects it.
    pub first_textrel: Option<(usize, SectionRelocationId)>,
}

pub fn finalize_global_flags(
    _files: &[FileRef],
    resolution: &Resolution,
    dynamic: Option<BaseRelativeDynamic<'_>>,
    preemptible: &GlobalSet,
    global_flags: &mut [u8],
) {
    if let Some(info) = dynamic
        && !info.shared
    {
        for &gidx in info.plt_map.keys() {
            if matches!(
                resolution.globals[gidx.index()].def,
                Definition::Dynamic { .. }
            ) {
                global_flags[gidx.index()] |= GF_BASE_REL;
            }
        }
        for copy in info.copies {
            global_flags[copy.global.index()] |= GF_BASE_REL;
        }
    }
    // With .dynamic discarded there is no loader choosing an interposed
    // address. Keep the scan's locally bound, base-relative classification.
    if dynamic.is_some() {
        for gidx in preemptible.iter() {
            global_flags[gidx.index()] &= !GF_BASE_REL;
        }
    }

    #[cfg(debug_assertions)]
    for gidx in (0..resolution.globals.len()).map(GlobalId::from_usize_unchecked) {
        debug_assert_eq!(
            global_flags[gidx.index()] & GF_BASE_REL != 0,
            bald_reloc::base_relative_global(_files, resolution, dynamic, gidx),
            "cached base-relative classification differs for global {}",
            gidx.get()
        );
    }
}

#[expect(clippy::too_many_arguments)]
pub fn count_abs64_dynamic_relocations<const SCRIPTED: bool>(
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
    input_relocations: &[bald_dynamic_reloc_inputs::Group],
) -> Result<DynamicRelocCounts> {
    if !pic && !dynamic_present {
        return Ok(DynamicRelocCounts::default());
    }

    // The scan already collected precisely the placed, allocated abs64 sites.
    // Count both possible dynamic forms while that compact list is hot.
    let per_file: Vec<DynamicRelocCounts> = par_collect_ok(files.par_iter().enumerate().map(
        |(file_idx, object)| -> Result<DynamicRelocCounts> {
            let mut counts = DynamicRelocCounts::default();
            if SCRIPTED && !input_relocations.is_empty() {
                let groups: Vec<_> = input_relocations
                    .iter()
                    .filter(|g| g.table.file().index() == file_idx)
                    .cloned()
                    .collect();
                if !groups.is_empty() {
                    counts.input_relocations = Some(Box::new(groups));
                }
            }
            for &site in &abs64_sites[file_idx] {
                let before = (counts.relative, counts.relative_unpackable, counts.symbolic);
                let rela = &object
                    .relas_for(site.section().index())?
                    .at(site.relocation().index());
                let target = InputSymbolId::new(
                    FileId::from_usize_unchecked(file_idx),
                    SymbolId::from_u32(rela.sym()),
                );
                if placed.1[file_idx][site.section().index()].out_sec
                    == bald_layout_placement::EH_FRAME_SEC
                {
                    counts.symbolic += 1;
                    counts.first_textrel.get_or_insert((file_idx, site));
                    continue;
                }
                // Fixed images only emit symbolic words here. Reject local
                // and locally bound targets before the base-relative test,
                // which otherwise repeats symbol/IFUNC classification for
                // every absolute word. PIC images also need relative words.
                if !pic
                    && !(arch == bald_elf_types::Arch::Ppc64V1
                        && irelative_site(
                            object,
                            resolution,
                            (global_flags, Some(&iplt.canonical)),
                            target,
                        )
                        .is_some())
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
                    (global_flags, Some(&iplt.canonical)),
                    target,
                    arch,
                    (rela.rtype(), rela.r_addend),
                );
                let dynamic = if pic && base_relative {
                    counts.relative += 1;
                    if let Some(word) = relr_word {
                        counts.relative_unpackable += u64::from(
                            !bald_reloc::relr_word_site(arch, rela.rtype())
                                || !bald_reloc::relr_packable(
                                    if SCRIPTED {
                                        bald_reloc::relr_input_alignment(
                                            &placed.0[placed.1[file_idx][site.section().index()]
                                                .out_sec
                                                .output_index()],
                                            object.sections[site.section().index()].sh_addralign,
                                        )
                                    } else {
                                        object.sections[site.section().index()].sh_addralign
                                    },
                                    deletions.remap(
                                        InputSectionId::new(
                                            FileId::from_usize_unchecked(file_idx),
                                            site.section(),
                                        ),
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
                    && matches!(
                        arch,
                        bald_elf_types::Arch::X86
                            | bald_elf_types::Arch::X86_64
                            | bald_elf_types::Arch::Ppc64V1
                    )
                    && irelative_site(
                        object,
                        resolution,
                        (global_flags, Some(&iplt.canonical)),
                        target,
                    )
                    .is_some()
                {
                    // An x86 IRELATIVE record, after the RELATIVE prefix.
                    counts.symbolic += 1;
                    true
                } else {
                    false
                };
                if SCRIPTED
                    && dynamic
                    && let Some(group) = counts
                        .input_relocations
                        .as_deref_mut()
                        .into_iter()
                        .flatten()
                        .find(|g| g.target.section() == site.section())
                {
                    group.present = true;
                    group.relative += if relr_word.is_some() {
                        counts.relative_unpackable - before.1
                    } else {
                        counts.relative - before.0
                    };
                    group.symbolic += counts.symbolic - before.2;
                }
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
        },
    ))?;

    let mut counts = DynamicRelocCounts::default();
    for mut file in per_file {
        if let Some(mut groups) = file.input_relocations.take() {
            counts
                .input_relocations
                .get_or_insert_with(|| Box::new(Vec::new()))
                .append(&mut groups);
        }
        counts.relative += file.relative;
        counts.relative_unpackable += file.relative_unpackable;
        counts.symbolic += file.symbolic;
        if counts.first_textrel.is_none() {
            counts.first_textrel = file.first_textrel;
        }
    }
    Ok(counts)
}

/// Refuse a dynamic relocation aimed at read-only bytes, as `-z text` (the
/// default) asks. The wording follows ld.lld's.
pub fn refuse_textrel(
    files: &[FileRef],
    first_textrel: Option<(usize, SectionRelocationId)>,
    arch: bald_elf_types::Arch,
) -> Result<()> {
    let Some((file_idx, site)) = first_textrel else {
        return Ok(());
    };
    let object = &files[file_idx];
    let section = &object.sections[site.section().index()];
    let (offset, rtype, target) = match object.relas_for(site.section().index()) {
        Ok(relas) => {
            let rela = &relas.at(site.relocation().index());
            let symbol = &object.symbols[rela.sym() as usize];
            let name = String::from_utf8_lossy(object.sym_name(symbol)).into_owned();
            let target = if symbol.binding() != bald_elf_types::STB_LOCAL {
                format!("symbol `{name}'")
            } else if symbol.sym_type() == bald_elf_types::STT_SECTION || name.is_empty() {
                "local symbol".to_owned()
            } else {
                format!("local symbol `{name}'")
            };
            (
                rela.r_offset,
                bald_elf_reloc_names::rtype_name(arch, rela.rtype()),
                target,
            )
        }
        Err(_) => (0, String::from("a relocation"), String::from("a symbol")),
    };
    anyhow::bail!(
        "{}:({}+{offset:#x}): relocation {rtype} cannot be used against {target} in read-only section; recompile with -fPIC, or pass -z notext to allow DT_TEXTREL",
        object.name,
        String::from_utf8_lossy(object.section_name(section)),
    )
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
    let loader_slots = GlobalSet::from_slice(glob_dat.unwrap_or(&[]), global_flags.len());
    got.entries
        .iter()
        .filter(|&&(entry, _)| {
            let Some((target, _)) = got.address_entry(entry) else {
                return false;
            };
            match target {
                GotTarget::Global(gidx) => {
                    let loader_fills_slot = loader_slots.contains(&gidx);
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
        count_abs64_dynamic_relocations::<true>
    } else {
        count_abs64_dynamic_relocations::<false>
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
        &[],
    )
}

/// Counts emitted outside the pooled relocation input, including discarded rows.
pub fn claimed(counts: &DynamicRelocCounts) -> (u64, u64) {
    counts
        .input_relocations
        .as_deref()
        .into_iter()
        .flatten()
        .fold((0, 0), |(r, s), g| (r + g.relative, s + g.symbolic))
}
