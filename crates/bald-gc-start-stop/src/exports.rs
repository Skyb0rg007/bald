//! Explicit dynamic-reference and export-list GC roots.
use bald_elf_types::{SHF_ALLOC, STT_OBJECT};
use bald_input_types::{FileRef, GlobalId, InputSectionId};
use bald_resolve_types::{Definition, Resolution};
use rayon::prelude::*;
/// Executables export default/protected names referenced or defined by input DSOs,
/// as GNU ld, lld and mold do, even without input relocations to their sections.
pub fn dynamic_reference_roots(
    files: &[FileRef],
    resolution: &Resolution,
    globals: &[Option<GlobalId>],
) -> Vec<InputSectionId> {
    globals
        .par_iter()
        .filter_map(|&global| export_root(files, &resolution.globals[global?.index()], None))
        .collect()
}

/// Explicit dynamic-list matches are roots. Only LLD also roots implicit data exports.
pub fn dynamic_list_roots(
    files: &[FileRef],
    resolution: &Resolution,
    list: &bald_version_script::DynamicList,
    lld: bool,
) -> Vec<InputSectionId> {
    resolution
        .globals
        .par_iter()
        .filter_map(|g| export_root(files, g, Some((list, lld))))
        .collect()
}

/// The allocated section of a default/protected definition, if `list` (when
/// given) names it.
fn export_root(
    files: &[FileRef],
    g: &bald_resolve_types::Global,
    list: Option<(&bald_version_script::DynamicList, bool)>,
) -> Option<InputSectionId> {
    let Definition::Section(r) = g.def else {
        return None;
    };
    if !matches!(g.visibility(), 0 | 3) {
        return None;
    }
    let obj = &files[r.file.index()];
    if let Some((list, lld)) = list {
        let is_data = obj.symbols.get(r.sym.index())?.sym_type() == STT_OBJECT;
        if !list.matches(g.name, lld && is_data) {
            return None;
        }
    }
    let si = obj.sym_real_section(r.sym.index())?;
    (obj.sections.get(si.index())?.sh_flags & SHF_ALLOC != 0)
        .then_some(InputSectionId::new(r.file, si))
}

/// Exported default/protected definitions are shared-library roots, even without
/// input references. Hidden/internal and version-localized names use reachability.
pub fn exported_section_roots(
    files: &[FileRef],
    resolution: &Resolution,
    version_script: Option<&bald_version_script::VersionScript>,
) -> Vec<InputSectionId> {
    resolution
        .globals
        .par_iter()
        .enumerate()
        .filter_map(|(index, g)| {
            let Definition::Section(r) = g.def else {
                return None;
            };
            let obj = &files[r.file.index()];
            obj.symbols.get(r.sym.index())?;
            if !matches!(g.visibility(), 0 | 3)
                || version_script.is_some_and(|script| {
                    script
                        .classify_global(&resolution.globals, index, g.name, true)
                        .is_none()
                })
            {
                return None;
            }
            let si = obj.sym_real_section(r.sym.index())?;
            (obj.sections.get(si.index())?.sh_flags & SHF_ALLOC != 0)
                .then_some(InputSectionId::new(r.file, si))
        })
        .collect()
}
