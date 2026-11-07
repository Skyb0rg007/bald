//! Eager symbol events shared by all GNU group-pass trackers.
use crate::{EagerEvent, EagerName, Event};
use bald_input_name::NameHashKeys;
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_scan_order::ScanOrder;
pub fn collect<'link, T: ExtractionInput<'link> + Sync, R: Fn(&[u8]) -> Option<&'link [u8]> + Sync>(
    files: &[T],
    order: &ScanOrder,
    keys: Option<&NameHashKeys>,
    rename: &R,
) -> Vec<EagerEvent<'link>> {
    use rayon::prelude::*;
    // Each file's events are independent; concatenating them in file order
    // gives the sort below the same sequence a serial walk would.
    let append = |(index, file): (usize, &T), eager: &mut Vec<EagerEvent<'link>>| {
        let view = file.extraction_view();
        if match &view {
            ExtractionView::Object(object) => object.first_global >= object.symbols.len(),
            ExtractionView::Summary { syms, lazy, .. } => *lazy || syms.is_empty(),
            ExtractionView::Dso(dso) => dso.refs.is_empty() && dso.defs.is_empty(),
        } {
            return;
        }
        let visit = order.read(index).with_group_pass(file.group_event_pass());
        let mut add = |name: &'link [u8], kind: Event, cached: Option<u64>| {
            let renamed = match kind {
                Event::StrongReference | Event::WeakReference => rename(name),
                Event::Common | Event::StrongDefinition | Event::WeakDefinition => None,
            };
            let name = EagerName::new(keys, name, cached, renamed);
            eager.push((visit, name, kind))
        };
        match view {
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
                            Event::WeakReference
                        } else {
                            Event::StrongReference
                        }
                    } else {
                        if symbol.is_common() {
                            Event::Common
                        } else if symbol.binding() == bald_elf_types::STB_WEAK {
                            Event::WeakDefinition
                        } else {
                            Event::StrongDefinition
                        }
                    };
                    add(name, kind, cached);
                }
            }
            ExtractionView::Summary { syms, meta, lazy: false, .. } => {
                for (index, symbol) in syms.iter().enumerate() {
                    let cached = meta.get(index).map(|meta| meta.c);
                    match symbol {
                        LazySym::StrongUndef(name) => add(name, Event::StrongReference, cached),
                        LazySym::WeakUndef(name) => add(name, Event::WeakReference, cached),
                        LazySym::Common(name) => add(name, Event::Common, cached),
                        LazySym::Def(name) => add(name, Event::WeakDefinition, cached),
                        LazySym::StrongDef(name) => add(name, Event::StrongDefinition, cached),
                    }
                }
            }
            ExtractionView::Dso(dso) if dso.as_needed && !file.group_input_kept() => {}
            ExtractionView::Dso(dso) => {
                for reference in &dso.refs {
                    add(
                        reference.name,
                        if reference.kind == bald_dynamic::DsoRefKind::Strong {
                            Event::StrongReference
                        } else {
                            Event::WeakReference
                        },
                        None,
                    );
                }
                for &name in dso.defs.keys() {
                    add(name, Event::StrongDefinition, None);
                }
            }
            ExtractionView::Summary { lazy: true, .. } => {}
        }
    };
    let mut eager = if files.len() > 1 && rayon::current_num_threads() > 1 {
        files
            .par_iter()
            .enumerate()
            .map(|input| {
                let mut events = Vec::new();
                append(input, &mut events);
                events
            })
            .collect::<Vec<_>>()
            .concat()
    } else {
        let mut events = Vec::new();
        for input in files.iter().enumerate() {
            append(input, &mut events);
        }
        events
    };
    eager.sort_unstable_by_key(|(visit, _, _)| *visit);

    eager
}

/// A lone explicit archive group needs rank tracking only for weak-to-COMMON growth.
pub fn has_weak_definition<'link, T: ExtractionInput<'link>>(files: &[T]) -> bool {
    files.iter().any(|file| match file.extraction_view() {
        ExtractionView::Object(object) => object.symbols[object.first_global..]
            .iter()
            .any(|symbol| !symbol.is_undef() && symbol.binding() == bald_elf_types::STB_WEAK),
        ExtractionView::Summary { syms, .. } => syms.iter().any(|symbol| matches!(symbol, LazySym::Def(_))),
        ExtractionView::Dso(_) => false,
    })
}

/// Retained --as-needed input events, released at its actual group visit.
pub fn dso_symbols<'link>(dso: &bald_dynamic::SharedObject<'link>) -> Vec<LazySym<'link>> {
    dso.refs
        .iter()
        .map(|reference| {
            if reference.kind == bald_dynamic::DsoRefKind::Strong {
                LazySym::StrongUndef(reference.name)
            } else {
                LazySym::WeakUndef(reference.name)
            }
        })
        .chain(dso.defs.keys().copied().map(LazySym::StrongDef))
        .collect()
}
