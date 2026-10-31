//! Dynamic records cannot reintroduce references to discarded local definitions.
use anyhow::Result;
use bald_elf_types::SHN_XINDEX;
use bald_folded_sections::FoldedSections;
use bald_input_types::{FileId, InputSectionId, ObjectFile, SectionRelocationId};
use bald_layout_placement::{DROPPED, Placement};

/// Sites come from a successful relocation scan; their tables and indices are valid.
pub fn retain_local_targets(
    object: &ObjectFile<'_>,
    placements: &[Placement],
    file: FileId,
    folded: &FoldedSections,
    sites: &mut Vec<SectionRelocationId>,
) -> Result<()> {
    // Check at most a quarter as many symbols as sites. If every local is
    // retained or has no real target, filtering cannot remove any scan site.
    // Deferred tables keep their existing decoding/error path below.
    if sites.is_empty()
        || (object.lazy_relas.is_empty()
            && object.first_global <= sites.len() / 4
            && object
                .symbols
                .get(..object.first_global)
                .is_some_and(|locals| {
                    locals.iter().enumerate().all(|(index, symbol)| {
                        if symbol.st_shndx == SHN_XINDEX && index >= object.shndx_ext.len() {
                            return false;
                        }
                        object.sym_real_section(index).is_none_or(|target| {
                            placements.get(target.index()).is_some_and(|placement| {
                                placement.out_sec != DROPPED
                                    || folded.contains(&InputSectionId::new(file, target))
                            })
                        })
                    })
                }))
    {
        return Ok(());
    }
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
