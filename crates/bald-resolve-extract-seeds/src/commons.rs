//! Relevant COMMON keys for the exceptional shared-data displacement rule.
use bald_input_name::NameHashKeys;
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::LazyTable;
use rustc_hash::FxHashSet;
pub fn potential<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    lazy: &LazyTable,
) -> FxHashSet<usize> {
    let mut names = FxHashSet::default();
    if lazy.order().is_lld()
        || !lazy.has_common_queries()
        || !files
            .iter()
            .any(|file| matches!(file.extraction_view(), ExtractionView::Dso(_)))
    {
        return names;
    }
    let mut record = |name: &[u8]| {
        if let Some(entry) = lazy.entry_by_name(keys, name) {
            names.insert(entry.key());
        }
        if let Some(at) = name.windows(2).position(|part| part == b"@@") {
            if let Some(entry) = lazy.entry_by_name(keys, &name[..at]) {
                names.insert(entry.key());
            }
            let mut qualified = name.to_vec();
            qualified.remove(at);
            if let Some(entry) = lazy.entry_by_name(keys, &qualified) {
                names.insert(entry.key());
            }
        }
    };
    for file in files {
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if symbol.is_common() {
                        record(object.sym_name(symbol));
                    }
                }
            }
            ExtractionView::Summary { syms, .. } => {
                for symbol in syms {
                    if let LazySym::Common(name) = symbol {
                        record(name);
                    }
                }
            }
            ExtractionView::Dso(_) => {}
        }
    }
    names
}
