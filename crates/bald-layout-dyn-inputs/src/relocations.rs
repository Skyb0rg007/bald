use anyhow::Result;
use rayon::prelude::*;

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
    let (relative, symbolic) = count_abs64_relocations(
        files,
        resolution,
        dynamic_present,
        preemptible,
        global_flags,
        abs64_sites,
        pic,
    )?;
    Ok(DynamicRelocCounts { relative, symbolic })
}

fn count_abs64_relocations(
    files: &[FileRef],
    resolution: &Resolution,
    dynamic_present: bool,
    preemptible: &GlobalSet,
    global_flags: &[u8],
    abs64_sites: &[Vec<SectionRelocationId>],
    pic: bool,
) -> Result<(u64, u64)> {
    if !pic && !dynamic_present {
        return Ok((0, 0));
    }

    // The scan already collected precisely the placed, allocated abs64 sites.
    // Count both possible dynamic forms while that compact list is hot.
    let per_file: Vec<(u64, u64)> = par_collect_ok(files.par_iter().enumerate().map(
        |(file_idx, object)| -> Result<(u64, u64)> {
            let (mut relative, mut symbolic) = (0, 0);
            for &site in &abs64_sites[file_idx] {
                let rela = &object.relas_for(site.section().index())?[site.relocation().index()];
                let target = InputSymbolId::new(
                    bald_input_types::FileId::from_usize_unchecked(file_idx),
                    bald_input_types::SymbolId::from_u32(rela.sym()),
                );
                let base_relative =
                    base_relative_target_cached(object, resolution, global_flags, target);
                if pic && base_relative {
                    relative += 1;
                } else if dynamic_present
                    && !base_relative
                    && interposable_gidx(object, resolution, preemptible, target).is_some()
                {
                    symbolic += 1;
                }
            }
            Ok((relative, symbolic))
        },
    ))?;

    Ok(per_file.into_iter().fold(
        (0, 0),
        |(relative, symbolic), (file_relative, file_symbolic)| {
            (relative + file_relative, symbolic + file_symbolic)
        },
    ))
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
