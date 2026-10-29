//! Implicit GNU data exports follow section collection rather than rooting it.
use bald_input_types::{FileRef, InputSectionId, SectionFold};
use bald_resolve_types::{Definition, Resolution};
use bald_version_script::DynamicList;
pub fn check(
    (exports, library_exports): (&mut Vec<bald_input_types::GlobalId>, &mut usize),
    files: &[FileRef],
    resolution: &Resolution,
    discarded: &[Option<Vec<bool>>],
    folds: &[SectionFold],
    implicit_data: Option<&DynamicList>,
    mut static_output: impl FnMut() -> anyhow::Result<bool>,
) -> anyhow::Result<()> {
    let mut error = None;
    let static_decision = std::cell::OnceCell::new();
    let mut index = 0;
    let mut removed = 0;
    exports.retain(|&id| {
        let before_libraries = index < *library_exports;
        index += 1;
        let g = &resolution.globals[id.index()];
        let Definition::Section(r) = g.def else {
            return true;
        };
        let obj = &files[r.file.index()];
        let Some(section) = obj.sym_real_section(r.sym.index()) else {
            return true;
        };
        let collected = discarded[r.file.index()]
            .as_ref()
            .is_some_and(|mask| mask.get(section.index()) == Some(&true))
            && !folds
                .iter()
                .any(|fold| fold.removed() == InputSectionId::new(r.file, section));
        if !collected {
            return true;
        }
        if implicit_data
            .is_some_and(|list| list.matches(g.name, true) && !list.matches(g.name, false))
            || matches!(static_decision.get_or_init(&mut static_output), Ok(true))
        {
            removed += usize::from(before_libraries);
            return false;
        }
        error.get_or_insert_with(|| {
            bald_error::internal(format!(
                "exported symbol {} is defined in {}({}), which --gc-sections collected",
                String::from_utf8_lossy(g.name),
                obj.name,
                String::from_utf8_lossy(obj.section_name(&obj.sections[section.index()]))
            ))
        });
        true
    });
    *library_exports -= removed;
    if let Some(Err(error)) = static_decision.into_inner() {
        return Err(error);
    }
    match error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}
