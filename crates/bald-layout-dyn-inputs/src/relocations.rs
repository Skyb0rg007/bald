use anyhow::Result;
use rayon::prelude::*;

use bald_elf::SHF_WRITE;
use bald_input_storage::par_collect_ok;
use bald_input_types::{FileRef, GlobalId, InputSymbolId, SectionRelocationId};
use bald_layout_types::{GlobalSet, GotEntry, GotTable, GotTarget};
use bald_reloc::BaseRelativeDynamic;
use bald_reloc::{base_relative_target_cached, interposable_gidx};
use bald_resolve_types::{Definition, Resolution};

#[derive(Clone, Copy)]
pub struct DynamicRelocCounts {
    pub relative: u64,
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
                global_flags[gidx.index()] |= bald_reloc_scan::GF_BASE_REL;
            }
        }
        for copy in info.copies {
            global_flags[copy.global.index()] |= bald_reloc_scan::GF_BASE_REL;
        }
    }
    for gidx in preemptible.iter() {
        global_flags[gidx.index()] &= !bald_reloc_scan::GF_BASE_REL;
    }

    #[cfg(debug_assertions)]
    for gidx in (0..resolution.globals.len()).map(GlobalId::from_usize_unchecked) {
        debug_assert_eq!(
            global_flags[gidx.index()] & bald_reloc_scan::GF_BASE_REL != 0,
            bald_reloc::base_relative_global(_files, resolution, dynamic, gidx),
            "cached base-relative classification differs for global {}",
            gidx.get()
        );
    }
}

pub fn count_abs64_dynamic_relocations(
    files: &[FileRef],
    resolution: &Resolution,
    dynamic_present: bool,
    preemptible: &GlobalSet,
    global_flags: &[u8],
    abs64_sites: &[Vec<SectionRelocationId>],
    pic: bool,
) -> Result<DynamicRelocCounts> {
    if !pic && !dynamic_present {
        return Ok(DynamicRelocCounts {
            relative: 0,
            symbolic: 0,
            first_textrel: None,
        });
    }

    // The scan already collected precisely the placed, allocated abs64 sites.
    // Count both possible dynamic forms while that compact list is hot.
    let per_file: Vec<(u64, u64, Option<SectionRelocationId>)> =
        par_collect_ok(files.par_iter().enumerate().map(
            |(file_idx, object)| -> Result<(u64, u64, Option<SectionRelocationId>)> {
                let (mut relative, mut symbolic, mut textrel) = (0, 0, None);
                for &site in &abs64_sites[file_idx] {
                    let rela =
                        &object.relas_for(site.section().index())?[site.relocation().index()];
                    let target = InputSymbolId::new(
                        bald_input_types::FileId::from_usize_unchecked(file_idx),
                        bald_input_types::SymbolId::from_u32(rela.sym()),
                    );
                    let base_relative =
                        base_relative_target_cached(object, resolution, global_flags, target);
                    let dynamic = if pic && base_relative {
                        relative += 1;
                        true
                    } else if dynamic_present
                        && !base_relative
                        && interposable_gidx(object, resolution, preemptible, target).is_some()
                    {
                        symbolic += 1;
                        true
                    } else {
                        false
                    };
                    if dynamic
                        && textrel.is_none()
                        && object.sections[site.section().index()].sh_flags & SHF_WRITE == 0
                    {
                        textrel = Some(site);
                    }
                }
                Ok((relative, symbolic, textrel))
            },
        ))?;

    let mut counts = DynamicRelocCounts {
        relative: 0,
        symbolic: 0,
        first_textrel: None,
    };
    for (file_idx, (relative, symbolic, textrel)) in per_file.into_iter().enumerate() {
        counts.relative += relative;
        counts.symbolic += symbolic;
        if counts.first_textrel.is_none() {
            counts.first_textrel = textrel.map(|site| (file_idx, site));
        }
    }
    Ok(counts)
}

/// Describe a dynamic relocation aimed at read-only bytes, for `-z text`.
pub fn textrel_error(files: &[FileRef], file_idx: usize, site: SectionRelocationId) -> String {
    let object = &files[file_idx];
    let section = &object.sections[site.section().index()];
    let (offset, symbol) = match object.relas_for(site.section().index()) {
        Ok(relas) => {
            let rela = &relas[site.relocation().index()];
            let symbol = &object.symbols[rela.sym() as usize];
            let name = if symbol.sym_type() == bald_elf::STT_SECTION {
                object
                    .sym_real_section(rela.sym() as usize)
                    .map(|index| object.section_name(&object.sections[index.index()]))
                    .unwrap_or_default()
            } else {
                object.sym_name(symbol)
            };
            (rela.r_offset, String::from_utf8_lossy(name).into_owned())
        }
        Err(_) => (0, String::new()),
    };
    format!(
        "{}:({}+{offset:#x}): relocation against `{symbol}` in read-only section; recompile with -fPIC, or pass -z notext to allow DT_TEXTREL",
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
            let GotEntry::Addr(target) = entry else {
                return false;
            };
            match target {
                GotTarget::Global(gidx) => {
                    let loader_fills_slot = loader_slots.contains(&gidx);
                    !loader_fills_slot
                        && global_flags[gidx.index()] & bald_reloc_scan::GF_BASE_REL != 0
                }
                GotTarget::Local(file, symbol) => {
                    let symbol = &files[file.index()].symbols[symbol.index()];
                    !symbol.is_abs() && !symbol.is_undef()
                }
            }
        })
        .count() as u64
}
