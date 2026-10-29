//! Exact COMMON membership in the extraction table's dense ordinal space.
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::LazyTable;
#[derive(Default)]
pub struct Names {
    bits: Vec<u64>,
}
impl Names {
    #[inline]
    pub fn contains(&self, key: usize) -> bool {
        self.bits
            .get(key / 64)
            .is_some_and(|bits| bits & (1 << (key % 64)) != 0)
    }
    #[inline(always)]
    fn insert(&mut self, key: usize, bound: usize) {
        if self.bits.is_empty() {
            self.initialize(bound);
        }
        self.bits[key / 64] |= 1 << (key % 64);
    }
    #[cold]
    #[inline(never)]
    fn initialize(&mut self, bound: usize) {
        self.bits.resize(bound.div_ceil(64), 0);
    }
}
pub fn potential<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    lazy: &LazyTable,
) -> Names {
    let mut names = Names::default();
    if lazy.order().is_lld()
        || !lazy.has_common_queries()
        || !files
            .iter()
            .any(|file| matches!(file.extraction_view(), ExtractionView::Dso(_)))
    {
        return names;
    }
    let bound = lazy.name_key_bound();
    let mut record = |name: &[u8], metadata: Option<&GsymMeta>| {
        let entry = match metadata {
            Some(meta) => lazy.entry(meta.h, meta.c, name.len()),
            None => lazy.entry_by_name(keys, name),
        };
        if let Some(entry) = entry {
            names.insert(entry.key(), bound);
        }
        let versioned = metadata.map_or_else(
            || name.windows(2).any(|part| part == b"@@"),
            |meta| meta.flags & GsymMeta::DEFAULT_VERSION != 0,
        );
        if versioned && let Some(at) = name.windows(2).position(|part| part == b"@@") {
            if let Some(entry) = lazy.entry_by_name(keys, &name[..at]) {
                names.insert(entry.key(), bound);
            }
            let mut qualified = name.to_vec();
            qualified.remove(at);
            if let Some(entry) = lazy.entry_by_name(keys, &qualified) {
                names.insert(entry.key(), bound);
            }
        }
    };
    for file in files {
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                let metadata = object.gsym_meta_all();
                for (index, symbol) in object.symbols[object.first_global..].iter().enumerate() {
                    if symbol.is_common() {
                        record(object.sym_name(symbol), metadata.get(index));
                    }
                }
            }
            ExtractionView::Summary { syms, meta, .. } => {
                for (index, symbol) in syms.iter().enumerate() {
                    if let LazySym::Common(name) = symbol {
                        record(name, meta.get(index));
                    }
                }
            }
            ExtractionView::Dso(_) => {}
        }
    }
    names
}
