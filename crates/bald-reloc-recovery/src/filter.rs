//! Recovery changes the writer's relocation view, never the input or other sites.
use anyhow::Result;
use bald_input_relocations::RelaTables;
use bald_input_types::{InputSectionId, ObjectFile};
use bald_reloc_recovery_records::DirectSites;

#[cold]
pub fn object<'link>(
    object: &ObjectFile<'link>,
    section: InputSectionId,
    sites: &DirectSites,
) -> Result<Option<ObjectFile<'link>>> {
    let excluded = sites.section(section);
    if excluded.is_empty() {
        return Ok(None);
    }
    let mut excluded = excluded.iter().peekable();
    let rows: Vec<_> = object
        .relas_for(section.section().index())?
        .into_iter()
        .enumerate()
        .filter_map(|(index, relocation)| {
            if excluded.peek().is_some_and(|site| site.relocation == index) {
                excluded.next();
                None
            } else {
                Some(relocation)
            }
        })
        .collect();
    let mut filtered = object.clone();
    filtered.relas = RelaTables::section(
        object.storage,
        object.sections.len(),
        section.section().index(),
        &rows,
    );
    filtered.lazy_relas = &[];
    Ok(Some(filtered))
}
