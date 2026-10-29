//! Dynamic records cannot reintroduce references to discarded local definitions.
use anyhow::Result;
use bald_folded_sections::FoldedSections;
use bald_input_types::{FileId, InputSectionId, ObjectFile, SectionRelocationId};
use bald_layout_placement::{DROPPED, Placement};

pub fn retain_local_targets(
    object: &ObjectFile<'_>,
    placements: &[Placement],
    file: FileId,
    folded: &FoldedSections,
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
        if symbol < object.first_global
            && object.sym_real_section(symbol).is_some_and(|target| {
                placements[target.index()].out_sec == DROPPED
                    && !folded.contains(&InputSectionId::new(file, target))
            })
        {
            continue;
        }
        sites[written] = site;
        written += 1;
    }
    sites.truncate(written);
    Ok(())
}
