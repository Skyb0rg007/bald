//! Replay only initialized-DSO/COMMON names that can cross native weak definitions.
use super::Provider;
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::Visit;
use rustc_hash::FxHashMap;

const UNWATCHED: usize = usize::MAX;
const EMPTY: usize = usize::MAX - 1;
#[derive(Clone, Copy)]
enum Event {
    Weak,
    Common,
    Shared(Provider),
}
struct Node {
    visit: Visit,
    event: Event,
    next: usize,
}
enum Heads {
    Dense(Vec<usize>),
    Sparse(FxHashMap<usize, usize>),
}
impl Heads {
    fn new(bound: usize) -> Self {
        if bound <= 4096 {
            Self::Dense(vec![UNWATCHED; bound])
        } else {
            Self::Sparse(FxHashMap::default())
        }
    }
    fn get(&self, key: usize) -> usize {
        match self {
            Self::Dense(heads) => heads.get(key).copied().unwrap_or(UNWATCHED),
            Self::Sparse(heads) => heads.get(&key).copied().unwrap_or(UNWATCHED),
        }
    }
    fn set(&mut self, key: usize, head: usize) {
        match self {
            Self::Dense(heads) => heads[key] = head,
            Self::Sparse(heads) => {
                heads.insert(key, head);
            }
        }
    }
}
struct Data {
    heads: Heads,
    events: Vec<Node>,
    starts: Vec<Visit>,
}
impl Data {
    fn insert(&mut self, key: usize, visit: Visit, event: Event) {
        let mut next = self.heads.get(key);
        let mut previous = None;
        while next < self.events.len() && self.events[next].visit <= visit {
            previous = Some(next);
            next = self.events[next].next;
        }
        let index = self.events.len();
        self.events.push(Node { visit, event, next });
        if let Some(previous) = previous {
            self.events[previous].next = index;
        } else {
            self.heads.set(key, index);
        }
    }
}
#[derive(Default)]
pub(super) struct History(Option<Box<Data>>);
impl History {
    pub(super) fn seed<'link, T: ExtractionInput<'link>>(
        &mut self,
        keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        providers: &FxHashMap<usize, Provider>,
        extra: &FxHashMap<usize, Vec<Provider>>,
    ) {
        let order = lazy.order();
        // No allocation without a real weak/provider collision. A bounded dense
        // index avoids one hash table and heap vector per short-history name.
        for (file, input) in files.iter().enumerate() {
            let mut weak = |name, metadata: Option<&GsymMeta>, selected| {
                let entry = match metadata {
                    Some(meta) => lazy.entry(meta.h, meta.c, meta.len as usize),
                    None => lazy.entry_by_name(keys, name),
                };
                if let Some(entry) = entry
                    && providers.contains_key(&entry.key())
                {
                    let data = self.0.get_or_insert_with(|| {
                        Box::new(Data {
                            heads: Heads::new(lazy.name_key_bound()),
                            events: Vec::new(),
                            starts: Vec::new(),
                        })
                    });
                    if data.heads.get(entry.key()) == UNWATCHED {
                        data.heads.set(entry.key(), EMPTY);
                    }
                    if selected {
                        data.insert(entry.key(), order.read(file), Event::Weak);
                    }
                }
            };
            match input.extraction_view() {
                ExtractionView::Object(object) => {
                    let metadata = object.gsym_meta_all();
                    for (index, symbol) in object.symbols[object.first_global..].iter().enumerate()
                    {
                        if symbol.binding() == bald_elf_types::STB_WEAK
                            && !symbol.is_undef()
                            && !symbol.is_common()
                        {
                            weak(object.sym_name(symbol), metadata.get(index), true);
                        }
                    }
                }
                ExtractionView::Summary {
                    syms, meta, lazy, ..
                } => {
                    for (index, symbol) in syms.iter().enumerate() {
                        if let LazySym::Def(name) = symbol {
                            weak(name, meta.get(index), !lazy);
                        }
                    }
                }
                ExtractionView::Dso(_) => {}
            }
        }
        let Some(data) = &mut self.0 else {
            return;
        };
        data.starts = (0..files.len()).map(|file| order.read(file)).collect();
        for (file, input) in files.iter().enumerate() {
            let mut common = |name, metadata: Option<&GsymMeta>| {
                let entry = match metadata {
                    Some(meta) => lazy.entry(meta.h, meta.c, meta.len as usize),
                    None => lazy.entry_by_name(keys, name),
                };
                if let Some(entry) = entry
                    && data.heads.get(entry.key()) != UNWATCHED
                {
                    data.insert(entry.key(), order.read(file), Event::Common);
                }
            };
            match input.extraction_view() {
                ExtractionView::Object(object) => {
                    let metadata = object.gsym_meta_all();
                    for (index, symbol) in object.symbols[object.first_global..].iter().enumerate()
                    {
                        if symbol.is_common() {
                            common(object.sym_name(symbol), metadata.get(index));
                        }
                    }
                }
                ExtractionView::Summary {
                    syms,
                    meta,
                    lazy: false,
                    ..
                } => {
                    for (index, symbol) in syms.iter().enumerate() {
                        if let LazySym::Common(name) = symbol {
                            common(name, meta.get(index));
                        }
                    }
                }
                ExtractionView::Summary { lazy: true, .. } | ExtractionView::Dso(_) => {}
            }
        }
        for (&key, first) in providers {
            if data.heads.get(key) != UNWATCHED {
                for &provider in std::iter::once(first).chain(extra.get(&key).into_iter().flatten())
                {
                    data.insert(key, order.read(provider.file), Event::Shared(provider));
                }
            }
        }
    }
    pub(super) fn selected(
        &mut self,
        (file, visit): (usize, Visit),
        symbols: &[LazySym<'_>],
        entries: &[Option<EntryRef<'_>>],
    ) {
        let Some(data) = &mut self.0 else {
            return;
        };
        let visit = visit.max(data.starts[file]);
        for (symbol, entry) in symbols.iter().zip(entries) {
            let event = match symbol {
                LazySym::Def(_) => Event::Weak,
                LazySym::Common(_) => Event::Common,
                LazySym::StrongDef(_) | LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => continue,
            };
            if let Some(entry) = entry
                && data.heads.get(entry.key()) != UNWATCHED
            {
                data.insert(entry.key(), visit, event);
            }
        }
    }
    pub(super) fn bound(
        &self,
        key: usize,
        visit: Visit,
        eligible: impl Fn(&Provider) -> bool,
    ) -> Option<bool> {
        let data = self.0.as_ref()?;
        let mut next = data.heads.get(key);
        if next == UNWATCHED {
            return None;
        }
        // Empty, native weak, ordinary COMMON, or initialized shared provider.
        let mut state = 0;
        while let Some(node) = data.events.get(next) {
            if node.visit > visit {
                break;
            }
            match node.event {
                Event::Shared(provider) if eligible(&provider) && matches!(state, 0 | 2) => {
                    state = 3
                }
                Event::Weak if state != 2 => state = 1,
                Event::Common if state != 3 => state = 2,
                Event::Shared(_) | Event::Weak | Event::Common => {}
            }
            next = node.next;
        }
        Some(matches!(state, 1 | 3))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_and_sparse_histories_keep_chronology_and_contextual_eligibility() {
        for (bound, key) in [(65, 23), (5000, 4500)] {
            let mut data = Data {
                heads: Heads::new(bound),
                events: Vec::new(),
                starts: Vec::new(),
            };
            data.heads.set(key, EMPTY);
            let first = Visit::default();
            let second = first.next_group_pass();
            let third = second.next_group_pass();
            let fourth = third.next_group_pass();
            let provider = Provider {
                file: 0,
                conditional: false,
            };
            // Eager future events are prepared before an extracted member adds
            // an earlier weak definition. Insertion must retain the exact visit.
            data.insert(key, third, Event::Common);
            data.insert(key, first, Event::Shared(provider));
            data.insert(key, second, Event::Weak);
            let mut history = History(Some(Box::new(data)));
            assert_eq!(history.bound(key, first, |_| true), Some(true));
            assert_eq!(history.bound(key, first, |_| false), Some(false));
            assert_eq!(history.bound(key, second, |_| true), Some(true));
            assert_eq!(history.bound(key, third, |_| true), Some(false));
            assert_eq!(history.bound(key + 1, third, |_| true), None);
            history
                .0
                .as_mut()
                .unwrap()
                .insert(key, fourth, Event::Shared(provider));
            // Eligibility can change at the same visit; no result is memoized.
            assert_eq!(history.bound(key, fourth, |_| true), Some(true));
            assert_eq!(history.bound(key, fourth, |_| false), Some(false));
            assert_eq!(history.bound(key, fourth, |_| true), Some(true));
            assert_eq!(history.bound(key, third, |_| true), Some(false));
        }
    }
}
