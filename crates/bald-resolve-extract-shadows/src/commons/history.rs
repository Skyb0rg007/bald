//! Replay only initialized-DSO/COMMON names that can cross native weak definitions.
use super::Provider;
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::{ScanOrder, Visit};
use rustc_hash::FxHashMap;
use std::sync::OnceLock;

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
#[derive(Clone)]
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
struct Replay {
    heads: Heads,
    events: Vec<Node>,
}
impl Replay {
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
struct Native {
    key: usize,
    visit: Visit,
    weak: bool,
}
struct Deferred {
    watched: Heads,
    native: Vec<Native>,
    initial: usize,
    starts: Vec<Visit>,
    ready: OnceLock<Replay>,
}
impl Deferred {
    fn record(&mut self, key: usize, visit: Visit, weak: bool) {
        if let Some(ready) = self.ready.get_mut() {
            ready.insert(key, visit, if weak { Event::Weak } else { Event::Common });
            self.native = Vec::new();
        } else {
            self.native.push(Native { key, visit, weak });
        }
    }
}
#[derive(Default)]
pub(super) struct History(Option<Box<Deferred>>);
impl History {
    pub(super) fn seed<'link, T: ExtractionInput<'link>>(
        &mut self,
        keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        providers: &FxHashMap<usize, Provider>,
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
                        Box::new(Deferred {
                            watched: Heads::new(lazy.name_key_bound()),
                            native: Vec::new(),
                            initial: 0,
                            starts: Vec::new(),
                            ready: OnceLock::new(),
                        })
                    });
                    if data.watched.get(entry.key()) == UNWATCHED {
                        data.watched.set(entry.key(), EMPTY);
                    }
                    if selected {
                        data.record(entry.key(), order.read(file), true);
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
                            let meta = metadata.get(index);
                            weak(
                                meta.map_or_else(|| object.sym_name(symbol), |_| &[]),
                                meta,
                                true,
                            );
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
                    && data.watched.get(entry.key()) != UNWATCHED
                {
                    data.record(entry.key(), order.read(file), false);
                }
            };
            match input.extraction_view() {
                ExtractionView::Object(object) => {
                    let metadata = object.gsym_meta_all();
                    for (index, symbol) in object.symbols[object.first_global..].iter().enumerate()
                    {
                        if symbol.is_common() {
                            let meta = metadata.get(index);
                            common(meta.map_or_else(|| object.sym_name(symbol), |_| &[]), meta);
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
        data.initial = data.native.len();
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
                LazySym::Def(_) => true,
                LazySym::Common(_) => false,
                LazySym::StrongDef(_) | LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => continue,
            };
            if let Some(entry) = entry
                && data.watched.get(entry.key()) != UNWATCHED
            {
                data.record(entry.key(), visit, event);
            }
        }
    }
    pub(super) fn bound(
        &self,
        key: usize,
        visit: Visit,
        eligible: impl Fn(&Provider) -> bool,
        (order, providers, extra): (
            &ScanOrder,
            &FxHashMap<usize, Provider>,
            &FxHashMap<usize, Vec<Provider>>,
        ),
    ) -> Option<bool> {
        let deferred = self.0.as_ref()?;
        if deferred.watched.get(key) == UNWATCHED {
            return None;
        }
        // Cache structural preparation only. Provider eligibility remains a
        // query argument, including when repeated queries share one visit.
        let ready = deferred.ready.get_or_init(|| {
            let mut ready = Replay {
                heads: deferred.watched.clone(),
                events: Vec::with_capacity(deferred.native.len()),
            };
            for native in &deferred.native[..deferred.initial] {
                ready.insert(
                    native.key,
                    native.visit,
                    if native.weak {
                        Event::Weak
                    } else {
                        Event::Common
                    },
                );
            }
            for (&key, first) in providers {
                if deferred.watched.get(key) != UNWATCHED {
                    for &provider in
                        std::iter::once(first).chain(extra.get(&key).into_iter().flatten())
                    {
                        ready.insert(key, order.read(provider.file), Event::Shared(provider));
                    }
                }
            }
            for native in &deferred.native[deferred.initial..] {
                ready.insert(
                    native.key,
                    native.visit,
                    if native.weak {
                        Event::Weak
                    } else {
                        Event::Common
                    },
                );
            }
            ready
        });
        ready.bound(key, visit, eligible)
    }
}
impl Replay {
    fn bound(
        &self,
        key: usize,
        visit: Visit,
        eligible: impl Fn(&Provider) -> bool,
    ) -> Option<bool> {
        let mut next = self.heads.get(key);
        if next == UNWATCHED {
            return None;
        }
        let mut state = 0;
        while let Some(node) = self.events.get(next) {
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
    struct Input;
    impl ExtractionInput<'static> for Input {
        fn extraction_view(&self) -> ExtractionView<'_, 'static> {
            ExtractionView::Summary {
                name: "input",
                data: &[],
                syms: &[],
                meta: &[],
                lazy: false,
            }
        }
    }
    #[test]
    fn selected_before_or_after_preparation_keeps_exact_contextual_chronology() {
        let order = ScanOrder::new(&[Input, Input]);
        let first = order.read(0);
        let second = first.next_group_pass();
        let third = second.next_group_pass();
        let fourth = order.read(1);
        for (bound, key) in [(65, 23), (5000, 4500)] {
            let providers = FxHashMap::from_iter([(
                key,
                Provider {
                    file: 0,
                    conditional: false,
                },
            )]);
            let extra = FxHashMap::from_iter([(
                key,
                vec![Provider {
                    file: 1,
                    conditional: false,
                }],
            )]);
            let mut outcomes = Vec::new();
            for prepare_first in [false, true] {
                let mut watched = Heads::new(bound);
                watched.set(key, EMPTY);
                let mut history = History(Some(Box::new(Deferred {
                    watched,
                    native: vec![Native {
                        key,
                        visit: third,
                        weak: false,
                    }],
                    initial: 1,
                    starts: Vec::new(),
                    ready: OnceLock::new(),
                })));
                assert!(history.0.as_ref().unwrap().ready.get().is_none());
                assert_eq!(
                    history.bound(key + 1, third, |_| true, (&order, &providers, &extra)),
                    None
                );
                assert!(history.0.as_ref().unwrap().ready.get().is_none());
                if prepare_first {
                    assert_eq!(
                        history.bound(key, third, |_| true, (&order, &providers, &extra)),
                        Some(true)
                    );
                }
                // A selected member inserts an earlier weak definition before
                // a future eager COMMON, in either preparation state.
                history.0.as_mut().unwrap().record(key, second, true);
                let results: Vec<_> = [
                    (first, true),
                    (first, false),
                    (second, true),
                    (third, true),
                    (fourth, true),
                    (fourth, false),
                    (fourth, true),
                    (third, true),
                ]
                .into_iter()
                .map(|(visit, eligible)| {
                    history.bound(key, visit, |_| eligible, (&order, &providers, &extra))
                })
                .collect();
                assert_eq!(
                    results,
                    [
                        Some(true),
                        Some(false),
                        Some(true),
                        Some(false),
                        Some(true),
                        Some(false),
                        Some(true),
                        Some(false)
                    ]
                );
                assert!(history.0.as_ref().unwrap().ready.get().is_some());
                outcomes.push(results);
            }
            assert_eq!(outcomes[0], outcomes[1]);
        }
    }
}
