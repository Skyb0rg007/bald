//! BFD repeats an archive map only when a member extends its undefined list.
use bald_input_name::NameHashKeys;
use bald_input_types::LazySym;
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::LazyTable;
use bald_resolve_scan_order::Visit;
use rustc_hash::FxHashMap;

#[derive(Default)]
struct Seen {
    any: Option<Visit>,
    binding: Option<Visit>,
}
impl Seen {
    fn note(&mut self, visit: Visit, weak: bool) {
        self.any = Some(self.any.map_or(visit, |old| old.min(visit)));
        if !weak {
            self.binding = Some(self.binding.map_or(visit, |old| old.min(visit)));
        }
    }
}
#[derive(Default)]
pub(super) struct Revisit {
    names: FxHashMap<Box<[u8]>, Seen>,
    growth: Option<(Visit, u32)>,
}
impl Revisit {
    pub(super) fn collect<'link, T: ExtractionInput<'link>>(
        &mut self,
        files: &[T],
        lazy: &LazyTable,
    ) {
        for file in files {
            if let ExtractionView::Summary {
                syms, lazy: true, ..
            } = file.extraction_view()
            {
                for symbol in syms {
                    if let LazySym::StrongUndef(name)
                    | LazySym::WeakUndef(name)
                    | LazySym::Common(name) = symbol
                    {
                        self.names.entry((*name).into()).or_default();
                    }
                }
            }
        }
        for (index, file) in files.iter().enumerate() {
            let visit = lazy.order().read(index);
            let mut note = |name: &[u8], weak| {
                if let Some(first) = self.names.get_mut(name) {
                    first.note(visit, weak);
                }
            };
            match file.extraction_view() {
                ExtractionView::Object(object) => {
                    for symbol in &object.symbols[object.first_global..] {
                        note(
                            object.sym_name(symbol),
                            symbol.is_undef() && symbol.binding() == bald_elf_types::STB_WEAK,
                        );
                    }
                }
                ExtractionView::Summary {
                    syms, lazy: false, ..
                } => {
                    for symbol in syms {
                        note(name(symbol), matches!(symbol, LazySym::WeakUndef(_)));
                    }
                }
                ExtractionView::Dso(dso) => {
                    for name in dso.defs.keys() {
                        note(name, false);
                    }
                    for (name, _) in &dso.strong_undefs {
                        note(name, false);
                    }
                }
                ExtractionView::Summary { lazy: true, .. } => {}
            }
        }
    }
    pub(super) fn roots(
        &mut self,
        keys: &NameHashKeys,
        lazy: &LazyTable,
        roots: &[QueueEntry<'_>],
    ) {
        if roots.is_empty() {
            return;
        }
        for (name, first) in &mut self.names {
            if let Some(entry) = lazy.entry_by_name(keys, name)
                && roots.iter().any(|root| root.entry.key() == entry.key())
            {
                first.note(Visit::default(), false);
            }
        }
    }
    pub(super) fn extracted(&mut self, point: (Visit, u32), symbols: &[LazySym<'_>]) {
        if self.names.is_empty() {
            return;
        }
        let visit = point.0;
        for symbol in symbols {
            if let Some(first) = self.names.get_mut(name(symbol)) {
                let strong = matches!(symbol, LazySym::StrongUndef(_));
                let previous = if strong { first.binding } else { first.any };
                if previous.is_none_or(|first| first > visit)
                    && matches!(
                        symbol,
                        LazySym::StrongUndef(_) | LazySym::WeakUndef(_) | LazySym::Common(_)
                    )
                {
                    self.growth = Some(point);
                }
                first.note(visit, matches!(symbol, LazySym::WeakUndef(_)));
            }
        }
    }
    pub(super) fn grew(&self, point: (Visit, u32)) -> bool {
        self.growth == Some(point)
    }
}
fn name<'a>(symbol: &LazySym<'a>) -> &'a [u8] {
    match symbol {
        LazySym::StrongUndef(name)
        | LazySym::WeakUndef(name)
        | LazySym::Common(name)
        | LazySym::StrongDef(name)
        | LazySym::Def(name) => name,
    }
}
