//! Exact reachability for a certified ordinary archive's unique strong owners.
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_script_name::Name;
use rustc_hash::{FxHashMap, FxHashSet};

/// The same archive closure GNU's prefix replay finds, without rebuilding its
/// extraction engine. Complex ownership retains that replay instead.
pub fn selected<'link, T: ExtractionInput<'link>>(
    files: &[T],
    undefined: &[Name],
    forced: &[Name],
) -> Option<Vec<bool>> {
    if files.iter().any(|file| {
        matches!(file.extraction_view(), ExtractionView::Dso(_))
            || matches!(file.extraction_view(), ExtractionView::Object(object)
                if object.section_features.has_excluded(false))
    }) {
        return None;
    }
    let order = bald_resolve_scan_order::ScanOrder::new(files);
    if !bald_resolve_load_order::eligibility::plain_native_inputs(files, &order, &[]) {
        return None;
    }
    let mut owners = FxHashMap::default();
    let mut defined = FxHashSet::default();
    let mut queue: Vec<_> = undefined.iter().chain(forced).map(Name::as_bytes).collect();
    let mut live = vec![false; files.len()];
    let mut archive = false;
    for (index, file) in files.iter().enumerate() {
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                if archive {
                    return None;
                }
                live[index] = true;
                for symbol in &object.symbols[object.first_global..] {
                    let name = object.sym_name(symbol);
                    if symbol.is_undef() {
                        queue.push(name);
                    } else if !defined.insert(name) {
                        return None;
                    }
                }
            }
            ExtractionView::Summary { syms, .. } => {
                archive = true;
                for symbol in syms {
                    if let LazySym::StrongDef(name) = symbol
                        && (defined.contains(*name) || owners.insert(*name, index).is_some())
                    {
                        return None;
                    }
                }
            }
            ExtractionView::Dso(_) => return None,
        }
    }
    while let Some(name) = queue.pop() {
        // Linker-synthesized boundaries can introduce section-level roots.
        if name.starts_with(b"__start_") || name.starts_with(b"__stop_") {
            return None;
        }
        if defined.contains(name) {
            continue;
        }
        let Some(&member) = owners.get(name) else {
            continue;
        };
        if live[member] {
            continue;
        }
        live[member] = true;
        let ExtractionView::Summary { syms, .. } = files[member].extraction_view() else {
            return None;
        };
        for symbol in syms {
            if let LazySym::StrongDef(name) = symbol {
                defined.insert(*name);
            }
        }
        for symbol in syms {
            if let LazySym::StrongUndef(name) = symbol {
                queue.push(*name);
            }
        }
    }
    Some(live)
}
