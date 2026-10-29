//! Replay only initialized-DSO/COMMON names that can cross native weak definitions.
use super::Provider;
use bald_input_name::NameHashKeys;
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::Visit;
use rustc_hash::FxHashMap;

#[derive(Clone, Copy)]
enum Event {
    Weak,
    Common,
    Shared(Provider),
}
#[derive(Default)]
pub(super) struct History {
    events: FxHashMap<usize, Vec<(Visit, Event)>>,
    starts: Vec<Visit>,
}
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
        // Empty maps stay allocation-free for the usual COMMON/provider case.
        for (file, input) in files.iter().enumerate() {
            let mut weak = |name, selected| {
                if let Some(entry) = lazy.entry_by_name(keys, name)
                    && providers.contains_key(&entry.key())
                {
                    let events = self.events.entry(entry.key()).or_default();
                    if selected {
                        events.push((order.read(file), Event::Weak));
                    }
                }
            };
            match input.extraction_view() {
                ExtractionView::Object(object) => {
                    for symbol in &object.symbols[object.first_global..] {
                        if symbol.binding() == bald_elf_types::STB_WEAK
                            && !symbol.is_undef()
                            && !symbol.is_common()
                        {
                            weak(object.sym_name(symbol), true);
                        }
                    }
                }
                ExtractionView::Summary { syms, lazy, .. } => {
                    for symbol in syms {
                        if let LazySym::Def(name) = symbol {
                            weak(name, !lazy);
                        }
                    }
                }
                ExtractionView::Dso(_) => {}
            }
        }
        if self.events.is_empty() {
            return;
        }
        self.starts = (0..files.len()).map(|file| order.read(file)).collect();
        for (file, input) in files.iter().enumerate() {
            let mut common = |name| {
                if let Some(entry) = lazy.entry_by_name(keys, name)
                    && let Some(events) = self.events.get_mut(&entry.key())
                {
                    events.push((order.read(file), Event::Common));
                }
            };
            match input.extraction_view() {
                ExtractionView::Object(object) => {
                    for symbol in &object.symbols[object.first_global..] {
                        if symbol.is_common() {
                            common(object.sym_name(symbol));
                        }
                    }
                }
                ExtractionView::Summary {
                    syms, lazy: false, ..
                } => {
                    for symbol in syms {
                        if let LazySym::Common(name) = symbol {
                            common(name);
                        }
                    }
                }
                ExtractionView::Summary { lazy: true, .. } | ExtractionView::Dso(_) => {}
            }
        }
        for (&key, events) in &mut self.events {
            for &provider in
                std::iter::once(&providers[&key]).chain(extra.get(&key).into_iter().flatten())
            {
                events.push((order.read(provider.file), Event::Shared(provider)));
            }
            events.sort_by_key(|event| event.0);
        }
    }

    pub(super) fn selected(
        &mut self,
        (file, visit): (usize, Visit),
        symbols: &[LazySym<'_>],
        entries: &[Option<EntryRef<'_>>],
    ) {
        if self.events.is_empty() {
            return;
        }
        let visit = visit.max(self.starts[file]);
        for (symbol, entry) in symbols.iter().zip(entries) {
            let event = match symbol {
                LazySym::Def(_) => Event::Weak,
                LazySym::Common(_) => Event::Common,
                LazySym::StrongDef(_) | LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => continue,
            };
            if let Some(entry) = entry
                && let Some(events) = self.events.get_mut(&entry.key())
            {
                let at = events.partition_point(|event| event.0 <= visit);
                events.insert(at, (visit, event));
            }
        }
    }

    pub(super) fn bound(
        &self,
        key: usize,
        visit: Visit,
        eligible: impl Fn(&Provider) -> bool,
    ) -> Option<bool> {
        if self.events.is_empty() {
            return None;
        }
        let events = self.events.get(&key)?;
        // Empty, native weak, ordinary COMMON, or initialized shared provider.
        let mut state = 0;
        for &(_, event) in events.iter().take_while(|event| event.0 <= visit) {
            match event {
                Event::Shared(provider) if eligible(&provider) && matches!(state, 0 | 2) => {
                    state = 3
                }
                Event::Weak if state != 2 => state = 1,
                Event::Common if state != 3 => state = 2,
                Event::Shared(_) | Event::Weak | Event::Common => {}
            }
        }
        // A later native weak definition also leaves no COMMON to upgrade.
        Some(matches!(state, 1 | 3))
    }
}
