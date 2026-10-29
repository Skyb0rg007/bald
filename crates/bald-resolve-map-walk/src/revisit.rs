//! BFD repeats an archive map only when a member extends its undefined list.
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym};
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
    bloom: u64,
}
impl Revisit {
    #[inline]
    fn note(&mut self, name: &[u8], visit: Visit, weak: bool) {
        if let Some(first) = self.names.get_mut(name) {
            first.note(visit, weak);
        }
    }
    pub(super) fn collect<'link, T: ExtractionInput<'link>>(
        &mut self,
        keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        references: &crate::references::References,
    ) {
        for (index, file) in files.iter().enumerate() {
            if let ExtractionView::Summary {
                syms,
                meta,
                lazy: true,
                ..
            } = file.extraction_view()
            {
                for (symbol, metadata) in syms.iter().zip(meta) {
                    if let LazySym::StrongUndef(name)
                    | LazySym::WeakUndef(name)
                    | LazySym::Common(name) = symbol
                    {
                        if lazy
                            .entry(metadata.h, metadata.c, metadata.len as usize)
                            .is_some_and(|entry| {
                                references.known_at(
                                    entry.key(),
                                    lazy.order().read(index),
                                    matches!(symbol, LazySym::StrongUndef(_)),
                                )
                            })
                        {
                            continue;
                        }
                        if !self.names.contains_key(*name) {
                            self.names.insert((*name).into(), Seen::default());
                            self.bloom |= 1 << (metadata.h & 63);
                        }
                    }
                }
            }
        }
        if self.names.is_empty() {
            return;
        }
        // Dropped --as-needed inputs restore their hash-table snapshot:
        // their names cannot prevent a later member extending the undef list.
        let libraries: Vec<_> = files
            .iter()
            .enumerate()
            .filter_map(|(index, file)| match file.extraction_view() {
                ExtractionView::Dso(dso)
                    if dso.as_needed
                        && ((if self.names.len() <= dso.defs.len() {
                            self.names
                                .keys()
                                .any(|name| dso.defs.contains_key(name.as_ref()))
                        } else {
                            dso.defs.keys().any(|name| self.names.contains_key(*name))
                        }) || dso
                            .strong_undefs
                            .iter()
                            .any(|(name, _)| self.names.contains_key(*name))) =>
                {
                    Some(index)
                }
                ExtractionView::Object(_)
                | ExtractionView::Summary { .. }
                | ExtractionView::Dso(_) => None,
            })
            .collect();
        let kept = if libraries.is_empty() {
            Vec::new()
        } else {
            bald_resolve_extract_demand::as_needed_libraries_demanded(
                keys,
                files,
                &libraries,
                &bald_resolve_extract_types::eager_inputs(files),
                &mut None,
            )
        };
        for (index, file) in files.iter().enumerate() {
            let visit = lazy.order().read(index);
            let bloom = self.bloom;
            match file.extraction_view() {
                ExtractionView::Object(object) => {
                    let metadata = object.gsym_meta_all();
                    for (global, symbol) in object.symbols[object.first_global..].iter().enumerate()
                    {
                        if metadata
                            .get(global)
                            .is_some_and(|meta| bloom & (1 << (meta.h & 63)) == 0)
                        {
                            continue;
                        }
                        self.note(
                            object.sym_name(symbol),
                            visit,
                            symbol.is_undef() && symbol.binding() == bald_elf_types::STB_WEAK,
                        );
                    }
                }
                ExtractionView::Summary {
                    syms,
                    meta,
                    lazy: false,
                    ..
                } => {
                    for (index, symbol) in syms.iter().enumerate() {
                        if meta
                            .get(index)
                            .is_some_and(|meta| bloom & (1 << (meta.h & 63)) == 0)
                        {
                            continue;
                        }
                        self.note(name(symbol), visit, matches!(symbol, LazySym::WeakUndef(_)));
                    }
                }
                ExtractionView::Dso(dso) => {
                    if libraries
                        .binary_search(&index)
                        .is_ok_and(|slot| !kept[slot])
                    {
                        continue;
                    }
                    if self.names.len() <= dso.defs.len() {
                        for (name, first) in &mut self.names {
                            if dso.defs.contains_key(name.as_ref()) {
                                first.note(visit, false);
                            }
                        }
                    } else {
                        for name in dso.defs.keys() {
                            self.note(name, visit, false);
                        }
                    }
                    for (name, _) in &dso.strong_undefs {
                        self.note(name, visit, false);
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
    pub(super) fn extracted(
        &mut self,
        point: (Visit, u32),
        symbols: &[LazySym<'_>],
        metadata: &[GsymMeta],
    ) {
        if self.names.is_empty() {
            return;
        }
        let visit = point.0;
        for (symbol, metadata) in symbols.iter().zip(metadata) {
            if self.bloom & (1 << (metadata.h & 63)) == 0 {
                continue;
            }
            if let Some(first) = self.names.get_mut(name(symbol)) {
                let strong = matches!(symbol, LazySym::StrongUndef(_));
                let previous = if strong { first.binding } else { first.any };
                if previous.is_none_or(|first| first > visit)
                    && matches!(symbol, LazySym::StrongUndef(_) | LazySym::Common(_))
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
