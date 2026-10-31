//! The binding LLD transfers from an eager original to its wrapper.
use crate::{ExtractionInput, ExtractionView};
use bald_input_types::LazySym;

/// Option roots are literal except real aliases; wrapper binding is captured
/// from the original before forcing the real-name alias itself.
pub fn roots<'link, T: ExtractionInput<'link>>(
    files: &[T],
    undefined: &[bald_script_name::Name],
    wrap: &[String],
    lazy: impl Fn(&[u8]) -> bool,
) -> Vec<bald_script_name::Name> {
    let mut roots = Vec::new();
    for root in undefined {
        if let Some(original) = root.strip_prefix(b"__real_")
            && wrap.iter().any(|name| name.as_bytes() == original)
        {
            if real_root(files, original) {
                roots.push(original.into());
            }
        } else {
            roots.push(root.clone());
        }
    }
    for name in wrap {
        if forces_wrapper(
            files,
            name.as_bytes(),
            lazy(name.as_bytes()),
            undefined
                .iter()
                .any(|root| root.as_bytes() == name.as_bytes()),
        ) {
            roots.push(format!("__wrap_{name}").into());
        }
    }
    roots
}

pub fn forces_wrapper<'link, T: ExtractionInput<'link>>(
    files: &[T],
    name: &[u8],
    lazy: bool,
    forced: bool,
) -> bool {
    let (definition, strong, weak) = binding(files, name, None);
    definition.unwrap_or(strong || forced || lazy && !weak)
}

/// A forced real-name alias does not strengthen an unextracted weak Lazy.
pub fn real_root<'link, T: ExtractionInput<'link>>(files: &[T], name: &[u8]) -> bool {
    let (definition, strong, weak) = binding(files, name, None);
    definition.is_some() || strong || !weak
}
fn binding<'link, T: ExtractionInput<'link>>(
    files: &[T],
    name: &[u8],
    live: Option<&[bool]>,
) -> (Option<bool>, bool, bool) {
    let (mut definition, mut strong_reference, mut weak_reference, mut dso) =
        (None, false, false, None);
    for (index, file) in files.iter().enumerate() {
        if live.is_some_and(|live| !live[index]) {
            continue;
        }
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
            ExtractionView::Summary { syms, lazy, .. } if !lazy || live.is_some() => {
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
                if let Some(symbol) = library.definition(name) {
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
            ExtractionView::Summary { .. } => {}
        }
    }
    (definition.or(dso), strong_reference, weak_reference)
}

/// Strong real-name demands are applied after the original input scan.
pub fn late_roots<'link, T: ExtractionInput<'link>>(
    files: &[T],
    live: &[bool],
    wrap: &[String],
) -> Vec<bald_script_name::Name> {
    wrap.iter()
        .filter_map(|name| {
            let real = format!("__real_{name}");
            let (_, strong, _) = binding(files, real.as_bytes(), Some(live));
            let (definition, _, _) = binding(files, name.as_bytes(), Some(live));
            (strong && definition.is_none()).then(|| name.as_str().into())
        })
        .collect()
}
