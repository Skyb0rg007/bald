//! Eager symbol events shared by all GNU group-pass trackers.
use crate::EagerName;
use bald_input_name::NameHashKeys;
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_scan_order::{ScanOrder, Visit};
pub fn collect<'link, T: ExtractionInput<'link>, R: Fn(&[u8]) -> Option<&'link [u8]>>(
    files: &[T],
    order: &ScanOrder,
    keys: Option<&NameHashKeys>,
    rename: &R,
) -> Vec<(Visit, EagerName<'link>, u8)> {
    let mut eager = Vec::new();
    for (index, file) in files.iter().enumerate() {
        let mut add = |name: &'link [u8], kind, cached: Option<u64>| {
            let renamed = if kind == 0 || kind == 3 {
                rename(name)
            } else {
                None
            };
            let name = EagerName::new(keys, name, cached, renamed);
            eager.push((order.read(index), name, kind))
        };
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for (index, symbol) in object.symbols.iter().enumerate().skip(object.first_global) {
                    let (name, cached) = match keys {
                        Some(keys) => {
                            let (name, _, confirm) = object.sym_name_hashed2_at(keys, index);
                            (name, Some(confirm))
                        }
                        None => (object.sym_name(symbol), None),
                    };
                    let kind = if symbol.is_undef() {
                        if symbol.binding() == bald_elf_types::STB_WEAK {
                            3
                        } else {
                            0
                        }
                    } else {
                        if symbol.is_common() {
                            1
                        } else if symbol.binding() == bald_elf_types::STB_WEAK {
                            4
                        } else {
                            2
                        }
                    };
                    add(name, kind, cached);
                }
            }
            ExtractionView::Summary {
                syms,
                meta,
                lazy: false,
                ..
            } => {
                for (index, symbol) in syms.iter().enumerate() {
                    let cached = meta.get(index).map(|meta| meta.c);
                    match symbol {
                        LazySym::StrongUndef(name) => add(name, 0, cached),
                        LazySym::WeakUndef(name) => add(name, 3, cached),
                        LazySym::Common(name) => add(name, 1, cached),
                        LazySym::Def(name) => add(name, 4, cached),
                        LazySym::StrongDef(name) => add(name, 2, cached),
                    }
                }
            }
            ExtractionView::Dso(dso) => {
                for reference in &dso.refs {
                    add(
                        reference.name,
                        if reference.kind == bald_dynamic::DsoRefKind::Strong {
                            0
                        } else {
                            3
                        },
                        None,
                    );
                }
                for &name in dso.defs.keys() {
                    add(name, 2, None);
                }
            }
            ExtractionView::Summary { lazy: true, .. } => {}
        }
    }
    eager.sort_unstable_by_key(|(visit, _, _)| *visit);

    eager
}

/// A lone explicit archive group needs rank tracking only for weak-to-COMMON growth.
pub fn has_weak_definition<'link, T: ExtractionInput<'link>>(files: &[T]) -> bool {
    files.iter().any(|file| match file.extraction_view() {
        ExtractionView::Object(object) => object.symbols[object.first_global..]
            .iter()
            .any(|symbol| !symbol.is_undef() && symbol.binding() == bald_elf_types::STB_WEAK),
        ExtractionView::Summary { syms, .. } => {
            syms.iter().any(|symbol| matches!(symbol, LazySym::Def(_)))
        }
        ExtractionView::Dso(_) => false,
    })
}
