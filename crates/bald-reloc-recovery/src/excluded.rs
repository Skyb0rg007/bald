//! An unresolved import cannot resurrect an excluded definition in its own input.
use anyhow::Result;
use bald_elf_types::SHF_EXCLUDE;
use bald_input_types::{FileId, FileRef, SectionRelocationId};
use bald_layout_placement::{DROPPED, Placement};
use bald_resolve_types::{Definition, DynamicSource, Resolution};

#[cold]
pub fn retain(
    files: &[FileRef<'_>],
    placements: &[&mut [Placement]],
    file: FileId,
    resolution: &Resolution<'_>,
    lld: bool,
    sites: &mut Vec<SectionRelocationId>,
) -> Result<()> {
    let object = files[file.index()];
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
        if symbol >= object.first_global {
            let id = resolution.file_globals[file.index()][symbol - object.first_global];
            let target = match resolution.globals[id.index()].def {
                Definition::Section(reference) => Some((reference.file, reference.sym.index())),
                Definition::Dynamic {
                    source,
                    weak: false,
                    ..
                } if !lld && source == DynamicSource::UNRESOLVED => Some((file, symbol)),
                Definition::Dynamic { .. }
                | Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::DiscardedCommon { .. } => None,
            };
            if target.is_some_and(|(file, symbol)| {
                files[file.index()]
                    .sym_real_section(symbol)
                    .is_some_and(|section| {
                        files[file.index()].sections[section.index()].sh_flags & SHF_EXCLUDE != 0
                            && placements[file.index()][section.index()].out_sec == DROPPED
                    })
            }) {
                continue;
            }
        }
        sites[written] = site;
        written += 1;
    }
    sites.truncate(written);
    Ok(())
}
