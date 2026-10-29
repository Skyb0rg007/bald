//! Initialized shared data can displace only globally visible COMMONs.
mod history;
use bald_input_name::NameHashKeys;
use bald_input_origin::archive_member_is_excluded;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::{ScanOrder, Visit};
use rustc_hash::{FxHashMap, FxHashSet};
#[derive(Clone, Copy)]
struct Provider {
    file: usize,
    conditional: bool,
}
#[derive(Default)]
pub struct Commons {
    history: history::History,
    definitions: FxHashMap<usize, Provider>,
    extra: FxHashMap<usize, Vec<Provider>>,
    local: FxHashSet<usize>,
    excluded: FxHashSet<usize>,
}
impl Commons {
    pub fn define(&mut self, key: usize, file: usize, conditional: bool) {
        let provider = Provider { file, conditional };
        match self.definitions.entry(key) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(provider);
            }
            std::collections::hash_map::Entry::Occupied(_) => {
                self.extra.entry(key).or_default().push(provider);
            }
        }
    }
    pub fn configure<'link, T: ExtractionInput<'link>>(
        &mut self,
        keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        excluded: &[String],
    ) {
        if self.definitions.is_empty() {
            return;
        }
        self.history.seed(keys, files, lazy, &self.definitions);
        for (index, file) in files.iter().enumerate() {
            match file.extraction_view() {
                ExtractionView::Object(object) => {
                    let excluded = archive_member_is_excluded(
                        object.name,
                        object.origin.archive_name_len(),
                        excluded,
                        false,
                    );
                    for symbol in &object.symbols[object.first_global..] {
                        if (symbol.st_other & 3 != 0 || excluded && !symbol.is_undef())
                            && let Some(entry) = lazy.entry_by_name(keys, object.sym_name(symbol))
                        {
                            self.local.insert(entry.key());
                        }
                    }
                }
                ExtractionView::Summary {
                    name,
                    syms,
                    meta,
                    lazy: member,
                    ..
                } => {
                    let is_excluded =
                        archive_member_is_excluded(name, file.archive_name_len(), excluded, false);
                    if is_excluded {
                        self.excluded.insert(index);
                    }
                    if !member {
                        for (symbol, metadata) in syms.iter().zip(meta) {
                            if (metadata.flags & GsymMeta::LOCAL_REFERENCE != 0
                                || is_excluded
                                    && matches!(
                                        symbol,
                                        LazySym::Common(_)
                                            | LazySym::Def(_)
                                            | LazySym::StrongDef(_)
                                    ))
                                && let Some(entry) =
                                    lazy.entry(metadata.h, metadata.c, metadata.len as usize)
                            {
                                self.local.insert(entry.key());
                            }
                        }
                    }
                }
                ExtractionView::Dso(_) => {}
            }
        }
    }
    #[inline(always)]
    pub fn selected(
        &mut self,
        (file, visit): (usize, Visit),
        symbols: &[LazySym<'_>],
        metadata: &[GsymMeta],
        entries: &[Option<EntryRef<'_>>],
    ) {
        if self.definitions.is_empty() {
            return;
        }
        self.history.selected((file, visit), symbols, entries);
        self.selected_visible(file, symbols, metadata, entries);
    }
    #[inline(never)]
    fn selected_visible(
        &mut self,
        file: usize,
        symbols: &[LazySym<'_>],
        metadata: &[GsymMeta],
        entries: &[Option<EntryRef<'_>>],
    ) {
        let excluded = self.excluded.contains(&file);
        for ((symbol, metadata), entry) in symbols.iter().zip(metadata).zip(entries) {
            if (metadata.flags & GsymMeta::LOCAL_REFERENCE != 0
                || excluded
                    && matches!(
                        symbol,
                        LazySym::Common(_) | LazySym::Def(_) | LazySym::StrongDef(_)
                    ))
                && let Some(entry) = entry
            {
                self.local.insert(entry.key());
            }
        }
    }
    pub fn blocks(
        &self,
        order: &ScanOrder,
        key: usize,
        member: usize,
        upgrade: usize,
        from: Visit,
    ) -> bool {
        if self.definitions.is_empty() {
            return false;
        }
        let eligible = |provider: &Provider| {
            !self.local.contains(&key)
                && (!provider.conditional
                    || provider.file > member && !order.backward(provider.file, member))
                && (provider.file < member
                    || order.key(provider.file, member) < order.key(upgrade, member))
        };
        if let Some(bound) = self.history.bound(
            key,
            order.next_visit(upgrade, from.max(order.read(member))),
            eligible,
            (order, &self.definitions, &self.extra),
        ) {
            return bound;
        }
        self.definitions.get(&key).is_some_and(eligible)
            || self
                .extra
                .get(&key)
                .is_some_and(|providers| providers.iter().any(eligible))
    }
    #[inline(always)]
    pub fn before(&self, order: &ScanOrder, key: usize, visit: Visit) -> bool {
        !self.definitions.is_empty() && self.before_populated(order, key, visit)
    }
    #[inline(never)]
    fn before_populated(&self, order: &ScanOrder, key: usize, visit: Visit) -> bool {
        let eligible = |provider: &Provider| {
            !provider.conditional
                && !self.local.contains(&key)
                && order.read(provider.file) <= visit
        };
        if let Some(bound) = self.history.bound(
            key,
            visit,
            eligible,
            (order, &self.definitions, &self.extra),
        ) {
            return bound;
        }
        self.definitions.get(&key).is_some_and(eligible)
            || self
                .extra
                .get(&key)
                .is_some_and(|providers| providers.iter().any(eligible))
    }
}
