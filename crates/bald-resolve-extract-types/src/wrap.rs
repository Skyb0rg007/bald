//! The binding LLD transfers from an eager original to its wrapper.
use crate::{ExtractionInput, ExtractionView};
use bald_input_types::LazySym;

pub fn forces_wrapper<'link, T: ExtractionInput<'link>>(
    files: &[T],
    name: &[u8],
    lazy: bool,
) -> bool {
    let (mut definition, mut strong_reference, mut weak_reference, mut dso) =
        (None, false, false, None);
    for file in files {
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if object.sym_name(symbol) != name {
                        continue;
                    }
                    let strong = symbol.binding() != 2;
                    if symbol.is_undef() {
                        strong_reference |= strong;
                        weak_reference |= !strong;
                    } else {
                        definition = Some(definition.unwrap_or(false) || strong);
                    }
                }
            }
            ExtractionView::Summary {
                syms, lazy: false, ..
            } => {
                for symbol in syms {
                    match symbol {
                        LazySym::Def(original) if *original == name => {
                            definition.get_or_insert(false);
                        }
                        LazySym::StrongDef(original) | LazySym::Common(original)
                            if *original == name =>
                        {
                            definition = Some(true)
                        }
                        LazySym::StrongUndef(original) if *original == name => {
                            strong_reference = true
                        }
                        LazySym::WeakUndef(original) if *original == name => weak_reference = true,
                        LazySym::Def(_)
                        | LazySym::StrongDef(_)
                        | LazySym::Common(_)
                        | LazySym::StrongUndef(_)
                        | LazySym::WeakUndef(_) => {}
                    }
                }
            }
            ExtractionView::Dso(library) => {
                if let Some(symbol) = library.defs.get(name) {
                    dso = Some(!symbol.weak);
                }
                weak_reference |= library
                    .refs
                    .iter()
                    .any(|r| r.name == name && r.kind == bald_dynamic::DsoRefKind::Weak);
                strong_reference |= library
                    .refs
                    .iter()
                    .any(|r| r.name == name && r.kind == bald_dynamic::DsoRefKind::Strong);
            }
            ExtractionView::Summary { lazy: true, .. } => {}
        }
    }
    definition
        .or(dso)
        .unwrap_or(strong_reference || lazy && !weak_reference)
}
