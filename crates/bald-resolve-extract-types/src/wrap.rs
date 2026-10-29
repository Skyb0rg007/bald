//! The binding LLD transfers from an eager original to its wrapper.
use crate::{ExtractionInput, ExtractionView};
use bald_input_types::LazySym;

pub fn original_binding<'link, T: ExtractionInput<'link>>(
    files: &[T],
    name: &[u8],
) -> Option<bool> {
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
        .or_else(|| (strong_reference || weak_reference).then_some(strong_reference))
}

/// LLD preserves literal forced names, with the __real_ escape still applied.
pub fn real_roots(
    roots: &[bald_script_name::Name],
    wrap: &[String],
) -> Option<Vec<bald_script_name::Name>> {
    let target = |root: &bald_script_name::Name| {
        root.strip_prefix(b"__real_")
            .filter(|name| wrap.iter().any(|wrapped| wrapped.as_bytes() == *name))
            .map(|name| name.to_vec())
    };
    roots.iter().any(|root| target(root).is_some()).then(|| {
        roots
            .iter()
            .map(|root| target(root).map_or_else(|| root.clone(), Into::into))
            .collect()
    })
}
