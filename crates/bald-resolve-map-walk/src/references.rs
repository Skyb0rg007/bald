//! Only COMMON-upgrade names need the map's weak/strong reference history.
use bald_input_name::{NameHashKeys, name_confirm};
use bald_input_types::LazySym;
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::Visit;
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Default)]
pub(super) struct References {
    history: FxHashMap<usize, [Option<Visit>; 2]>,
    members: FxHashMap<usize, Vec<usize>>,
}

fn note(history: &mut FxHashMap<usize, [Option<Visit>; 2]>, key: usize, visit: Visit, weak: bool) {
    let slot = &mut history.entry(key).or_default()[usize::from(weak)];
    *slot = Some(slot.map_or(visit, |old| old.min(visit)));
}

impl References {
    pub(super) fn known_at(&self, key: usize, visit: Visit, strong: bool) -> bool {
        self.history.get(&key).is_some_and(|&[defined, weak]| {
            defined.is_some_and(|old| old <= visit)
                || !strong && weak.is_some_and(|old| old <= visit)
        })
    }
    pub(super) fn tracked_names(&self) -> usize {
        self.history.len()
    }
    pub(super) fn has_history(&self) -> bool {
        !self.history.is_empty()
    }
    pub(super) fn collect_members<
        'link,
        T: ExtractionInput<'link>,
        R: Fn(&[u8]) -> Option<&'link [u8]>,
    >(
        &mut self,
        keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        commons: &FxHashSet<usize>,
        rename: &R,
    ) {
        if commons.is_empty() {
            return;
        }
        for (file, input) in files.iter().enumerate() {
            let ExtractionView::Summary {
                syms,
                meta,
                lazy: true,
                ..
            } = input.extraction_view()
            else {
                continue;
            };
            let mut references = Vec::new();
            for (symbol, metadata) in syms.iter().zip(meta) {
                let LazySym::WeakUndef(name) = symbol else {
                    continue;
                };
                let name = *name;
                let entry = match rename(name) {
                    Some(name) => lazy.entry(
                        bald_input_name::name_bytes_hash(name),
                        name_confirm(keys, name),
                        name.len(),
                    ),
                    None => lazy.entry(metadata.h, metadata.c, name.len()),
                };
                if let Some(entry) = entry
                    && commons.contains(&entry.key())
                {
                    self.history.entry(entry.key()).or_default();
                    references.push(entry.key());
                }
            }
            if !references.is_empty() {
                self.members.insert(file, references);
            }
        }
    }

    pub(super) fn seed<'a, 'table: 'a>(
        &mut self,
        lazy: &LazyTable,
        commons: &FxHashSet<usize>,
        sources: impl Iterator<Item = (usize, &'a [EntryRef<'table>], &'a [QueueEntry<'table>])> + Clone,
    ) {
        if commons.is_empty() {
            return;
        }
        for (file, weak, _) in sources.clone() {
            let visit = lazy.order().read(file);
            for entry in weak {
                if commons.contains(&entry.key()) {
                    note(&mut self.history, entry.key(), visit, true);
                }
            }
        }
        if self.history.is_empty() {
            self.members.clear();
            return;
        }
        for (file, _, strong) in sources {
            let visit = lazy.order().read(file);
            for entry in strong {
                if !entry.upgrade_common && self.history.contains_key(&entry.entry.key()) {
                    note(&mut self.history, entry.entry.key(), visit, false);
                }
            }
        }
    }

    pub(super) fn strong_roots(&mut self, commons: &FxHashSet<usize>, roots: &[QueueEntry<'_>]) {
        for entry in roots {
            if commons.contains(&entry.entry.key()) && self.history.contains_key(&entry.entry.key())
            {
                note(
                    &mut self.history,
                    entry.entry.key(),
                    Visit::default(),
                    false,
                );
            }
        }
    }
    pub(super) fn extracted(
        &mut self,
        file: usize,
        visit: Visit,
        symbols: &[LazySym<'_>],
        entries: &[Option<EntryRef<'_>>],
    ) {
        if self.history.is_empty() {
            return;
        }
        if let Some(references) = self.members.get(&file) {
            for &key in references {
                note(&mut self.history, key, visit, true);
            }
        }
        for (symbol, entry) in symbols.iter().zip(entries) {
            if matches!(symbol, LazySym::StrongUndef(_))
                && let Some(entry) = entry
                && self.history.contains_key(&entry.key())
            {
                note(&mut self.history, entry.key(), visit, false);
            }
        }
    }
    pub(super) fn weak_at(&self, key: usize, visit: Visit) -> bool {
        self.history.get(&key).is_some_and(|&[strong, weak]| {
            weak.is_some_and(|weak| weak <= visit) && strong.is_none_or(|strong| strong > visit)
        })
    }
}
