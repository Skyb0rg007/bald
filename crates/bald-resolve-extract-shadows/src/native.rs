//! Sparse native identities for the cold mixed GNU partial-link summary.
use crate::DsoShadows;
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::LazyTable;

impl DsoShadows {
    pub fn plugin_input<'link, T, R>(
        &mut self,
        keys: &NameHashKeys,
        lazy: &LazyTable,
        index: usize,
        file: &T,
        rename: &R,
    ) where
        T: ExtractionInput<'link>,
        R: Fn(&[u8]) -> Option<&'link [u8]>,
    {
        self.plugin_inputs.insert(index);
        let ExtractionView::Summary { syms, meta, .. } = file.extraction_view() else { return };
        if !meta.first().is_some_and(|row| row.flags & GsymMeta::NATIVE_PLUGIN_SUMMARY != 0) {
            return;
        }
        for (symbol, row) in syms.iter().zip(meta) {
            if row.flags & (GsymMeta::PLUGIN_IR_SOURCE | GsymMeta::REGISTER_REFERENCE) != 0 {
                continue;
            }
            if let LazySym::StrongUndef(name) = *symbol {
                let name = rename(name).unwrap_or(name);
                if let Some(entry) = lazy.entry_by_name(keys, name) {
                    self.native_plugin_references.insert((index, entry.key()));
                }
            }
        }
    }
}
