//! Replay only when archive function aliases can change a symbolizer's tie choice.
use bald_elf_types::STT_FUNC;
use bald_input_types::{FileRef, GsymMeta};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashMap;

pub fn prepare<'a>(
    names: &mut bald_symbol_insertion_names::Insertions<'a>,
    files: &[FileRef<'a>],
    resolution: &Resolution<'_>,
    storage: &'a bald_input_storage::LinkStorage,
) {
    if names.alias_only && !needed(files, resolution) {
        *names = Default::default();
    } else {
        names.materialize(storage);
    }
}

pub fn needed(files: &[FileRef<'_>], resolution: &Resolution<'_>) -> bool {
    for (file_index, file) in files
        .iter()
        .enumerate()
        .filter(|(_, file)| file.origin.archive_name_len() != 0 || file.origin.extraction_order() != 0)
    {
        if file.gsym_meta.first().is_some_and(|row| row.flags & GsymMeta::NO_FUNCTION_ALIASES != 0) {
            continue;
        }
        let function = |index: usize| {
            let symbol = &file.symbols[index];
            if symbol.sym_type() != STT_FUNC {
                return None;
            }
            let section = file.sym_real_section(index)?;
            let id = *resolution.file_globals[file_index].get(index.checked_sub(file.first_global)?)?;
            if !matches!(resolution.globals[id.index()].def, Definition::Section(r) if r.file.index() == file_index) {
                return None;
            }
            Some(((section.index(), symbol.st_value, symbol.st_size), id))
        };
        // Strictly increasing function sections prove there are no input aliases.
        let mut previous = None;
        let possible = (file.first_global..file.symbols.len()).filter_map(function).any(|((section, _, _), _)| {
            let duplicate = previous.is_some_and(|prior| prior >= section);
            previous = Some(section);
            duplicate
        });
        if !possible {
            continue;
        }
        let mut first = FxHashMap::default();
        for (key, id) in (file.first_global..file.symbols.len()).filter_map(function) {
            if let Some(previous) = first.insert(key, id)
                && previous != id
            {
                // An earlier lazy definition, including an unselected member's,
                // can insert either spelling before this member's own symbols.
                return true;
            }
        }
    }
    false
}
