//! The version-script class each object's parse recorded for its defined
//! globals (`FileRef::version_codes`), while their names were in cache.
use bald_input_types::FileRef;
use bald_resolve_types::{Definition, Resolution};
use bald_version_script::{ExportVersion, VersionScript};

/// The class code the parse recorded for global `index`, spelled `name`
/// (see `VersionScript::decode_class`): only for a section definition in an
/// object without versioned names whose own global it is. The caller checks
/// that the codes are still current (`LinkStorage::name_classes_current`).
pub fn parsed(files: &[FileRef<'_>], resolution: &Resolution<'_>, index: usize, name: &[u8]) -> Option<u32> {
    let Definition::Section(origin) = resolution.globals[index].def else {
        return None;
    };
    let file = &files[origin.file.index()];
    if file.versioned_globals {
        return None;
    }
    let at = origin.sym.index().checked_sub(file.first_global)?;
    // Aliases borrow another global's definition, not its name class. The
    // dense input map proves identity without reading the string table.
    if resolution.file_globals[origin.file.index()].get(at)?.index() != index
        || file.gsym_meta.get(at)?.len as usize != name.len()
    {
        return None;
    }
    file.version_codes.get(at).copied()
}

/// [`parsed`], decoded, when the parse's classes are `current`.
pub fn class(
    current: bool,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    index: usize,
    name: &[u8],
) -> Option<Option<ExportVersion>> {
    parsed(files, resolution, index, name).filter(|_| current).and_then(VersionScript::decode_class)
}
