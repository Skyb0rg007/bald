//! An unresolved import cannot resurrect an excluded definition in its own input.
use anyhow::Result;
use bald_elf_types::SHF_EXCLUDE;
use bald_input_types::{FileId, ObjectFile, SectionRelocationId};
use bald_layout_placement::{DROPPED, Placement};
use bald_resolve_types::{Definition, DynamicSource, Resolution};

#[cold]
pub fn retain(
    object: &ObjectFile<'_>,
    placements: &[Placement],
    file: FileId,
    resolution: &Resolution<'_>,
    sites: &mut Vec<SectionRelocationId>,
) -> Result<()> {
    let mut section = usize::MAX;
    let mut relocations = None;
    let mut written = 0;
    for read in 0..sites.len() {
        let site = sites[read];
        if section != site.section().index() {
            section = site.section().index();
            relocations = Some(object.relas_for(section)?);
        }
        let symbol = relocations
            .as_ref()
            .unwrap()
            .at(site.relocation().index())
            .sym() as usize;
        if symbol >= object.first_global
            && object.sym_real_section(symbol).is_some_and(|target| {
                object.sections[target.index()].sh_flags & SHF_EXCLUDE != 0
                    && placements[target.index()].out_sec == DROPPED
            })
        {
            let id = resolution.file_globals[file.index()][symbol - object.first_global];
            if matches!(resolution.globals[id.index()].def, Definition::Dynamic { source, .. } if source == DynamicSource::UNRESOLVED)
            {
                continue;
            }
        }
        sites[written] = site;
        written += 1;
    }
    sites.truncate(written);
    Ok(())
}
