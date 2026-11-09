//! Names explicitly published by GNU -z dynamic-undefined-weak.
use bald_input_types::{FileRef, GlobalId};
use bald_layout_placement::Placement;
use bald_reloc_scan::GF_UNDEFINED_WEAK;
use bald_resolve_types::Resolution;
use rustc_hash::FxHashSet;

/// Ordinary links never call this; GC needs the live relocation proof, while
/// without GC the existing undefined-candidate list is sufficient.
pub fn referenced(
    files: &[FileRef],
    placements: &[&mut [Placement]],
    resolution: &Resolution<'_>,
    flags: &[u8],
    gc: bool,
) -> anyhow::Result<Vec<GlobalId>> {
    let wanted = |id: GlobalId| {
        let global = &resolution.globals[id.index()];
        flags[id.index()] & GF_UNDEFINED_WEAK != 0 && global.visibility() == 0 && global.strong_reference().is_none()
    };
    if !gc {
        return Ok(resolution
            .undefined
            .iter()
            .copied()
            .chain((resolution.undefined_tail..resolution.globals.len()).map(GlobalId::from_usize_unchecked))
            .filter(|&id| wanted(id))
            .collect());
    }
    let (mut result, mut seen) = (Vec::new(), FxHashSet::default());
    for (fi, file) in files.iter().enumerate() {
        for (si, header) in file.sections.iter().enumerate() {
            if header.sh_flags & bald_elf_types::SHF_ALLOC == 0 || placements[fi][si].out_sec.output_section().is_none()
            {
                continue;
            }
            for relocation in file.relas_for(si)? {
                let Some(index) = (relocation.sym() as usize).checked_sub(file.first_global) else { continue };
                if let Some(&id) = resolution.file_globals[fi].get(index)
                    && wanted(id)
                    && seen.insert(id)
                {
                    result.push(id);
                }
            }
        }
    }
    Ok(result)
}
