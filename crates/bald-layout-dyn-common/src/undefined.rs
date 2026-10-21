//! LLD's first typed declaration when no retained DSO defines an import.
use bald_dynamic::{DsoRefKind, SharedObject};
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, Resolution};

pub fn lld_type(
    files: &[FileRef],
    dsos: &[SharedObject],
    resolution: &Resolution,
    global: GlobalId,
    file_positions: &[usize],
    dso_positions: &[usize],
) -> u8 {
    let symbol = &resolution.globals[global.index()];
    // LLD keeps an offered definition's type even if --as-needed drops its DSO.
    if let Definition::Dynamic { sym_type, .. } = symbol.def {
        return sym_type;
    }
    let original = symbol.unresolved_type();
    let declaration = dsos
        .iter()
        .enumerate()
        .filter_map(|(index, dso)| {
            dso.refs
                .iter()
                .find(|reference| {
                    reference.kind != DsoRefKind::Needed && reference.name == symbol.name
                })
                .map(|reference| {
                    (
                        dso_positions.get(index).copied().unwrap_or(index),
                        reference.sym_type,
                    )
                })
        })
        .min_by_key(|&(position, _)| position);
    let Some((position, sym_type)) = declaration else {
        return original;
    };
    let mut first = (position, sym_type);
    for (file, object) in files.iter().enumerate() {
        let position = file_positions.get(file).copied().unwrap_or(file);
        if position >= first.0 {
            continue;
        }
        for (index, &id) in resolution.file_globals[file].iter().enumerate() {
            if id == global {
                let symbol = &object.symbols[object.first_global + index];
                first = (position, symbol.sym_type());
                break;
            }
        }
    }
    first.1
}
