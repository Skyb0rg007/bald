//! Immutable archive-member lookup keys, reusable after definition-state reset.

pub mod metadata;
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazyKind, LazySym};
use bald_performance_policy::extraction::PRODUCTION as EXTRACTION;
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_shadows::DsoShadows;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_types::{name_confirm, name_hash};
use rayon::prelude::*;

/// Every lazy member's symbols, resolved against the extraction table in
/// symbol order. Undefined names are resolved after --wrap renaming. A large
/// table resolves every member up front, in parallel; otherwise a member is
/// resolved when the drain first scans it, so the many never extracted cost
/// nothing.
pub struct ResolvedMembers<'r, 'link, 'table> {
    starts: Vec<usize>,
    entries: Vec<Option<EntryRef<'table>>>,
    on_demand: Option<OnDemand<'r, 'link, 'table>>,
}

struct OnDemand<'r, 'link, 'table> {
    cells: Vec<std::sync::OnceLock<Box<[Option<EntryRef<'table>>]>>>,
    syms: Vec<&'link [LazySym<'link>]>,
    resolver: MemberResolver<'r, 'link, 'table>,
}

pub struct MemberResolver<'r, 'link, 'table> {
    pub name_hash_keys: &'r NameHashKeys,
    pub lazy_metadata: &'r [(&'link [GsymMeta], usize)],
    pub lazy: &'table LazyTable,
    pub rename: &'r (dyn Fn(&[u8]) -> Option<&'link [u8]> + Sync),
    pub has_wrap: bool,
    pub shadows: &'r DsoShadows,
}

impl<'link, 'table> MemberResolver<'_, 'link, 'table> {
    fn resolve(&self, index: usize, start: usize, syms: &[LazySym<'link>], slots: &mut [Option<EntryRef<'table>>]) {
        // Static links keep the existing loop: no per-symbol shadow test.
        if self.shadows.is_empty() {
            self.resolve_with::<false>(index, start, syms, slots);
        } else {
            self.resolve_with::<true>(index, start, syms, slots);
        }
    }

    fn resolve_with<const SHADOWS: bool>(
        &self,
        index: usize,
        start: usize,
        syms: &[LazySym<'link>],
        slots: &mut [Option<EntryRef<'table>>],
    ) {
        if !self.lazy.order().is_lld()
            && self.lazy_metadata[index]
                .0
                .first()
                .is_some_and(|meta| meta.flags & (GsymMeta::PLUGIN_IR_SOURCE | GsymMeta::NATIVE_PLUGIN_SUMMARY) != 0)
        {
            self.resolve_kind::<SHADOWS, true>(index, start, syms, slots);
        } else {
            self.resolve_kind::<SHADOWS, false>(index, start, syms, slots);
        }
    }
    fn resolve_kind<const SHADOWS: bool, const PLUGIN: bool>(
        &self,
        index: usize,
        start: usize,
        syms: &[LazySym<'link>],
        slots: &mut [Option<EntryRef<'table>>],
    ) {
        if self.lazy.filters_definitions() {
            self.resolve_filtered::<SHADOWS, true, PLUGIN>(index, start, syms, slots);
        } else {
            self.resolve_filtered::<SHADOWS, false, PLUGIN>(index, start, syms, slots);
        }
    }
    fn resolve_filtered<const SHADOWS: bool, const FILTER: bool, const PLUGIN: bool>(
        &self,
        index: usize,
        start: usize,
        syms: &[LazySym<'link>],
        slots: &mut [Option<EntryRef<'table>>],
    ) {
        let metadata = self.lazy_metadata[index].0.get(start..).unwrap_or_default();
        let rows = slots.len().min(syms.len()).min(metadata.len());
        for (row, (slot, meta)) in slots[..rows].iter_mut().zip(metadata).enumerate() {
            // An archive scan records each row's kind and name length in its
            // metadata: the summary row is read only for a --wrap rename.
            let kind = match meta.lazy_kind() {
                Some(kind) => kind,
                None => syms[row].kind(),
            };
            let len = || match meta.lazy_kind() {
                Some(_) => meta.len as usize,
                None => syms[row].name().len(),
            };
            *slot = match kind {
                LazyKind::WeakUndef if self.lazy.order().is_lld() => self.lazy.entry(meta.h, meta.c, len()),
                LazyKind::WeakUndef => None,
                LazyKind::StrongUndef if meta.flags & GsymMeta::REGISTER_REFERENCE != 0 => None,
                LazyKind::StrongUndef if self.has_wrap => {
                    let name = syms[row].name();
                    match (self.rename)(name) {
                        Some(renamed) => self.lazy.entry(
                            name_hash(renamed),
                            name_confirm(self.name_hash_keys, renamed),
                            renamed.len(),
                        ),
                        None => self.lazy.entry(meta.h, meta.c, name.len()),
                    }
                }
                LazyKind::Def | LazyKind::StrongDef if FILTER && self.lazy.definition_is_unused(meta) => None,
                LazyKind::StrongUndef | LazyKind::Common | LazyKind::Def | LazyKind::StrongDef => {
                    self.lazy.entry(meta.h, meta.c, len())
                }
            };
            let symbol_is_strong_undef = kind == LazyKind::StrongUndef;
            // Neither claimed IR nor its embedded native payload can reopen
            // an archive already passed by GNU's original scan.
            if PLUGIN
                && symbol_is_strong_undef
                && slot
                    .is_some_and(|entry| self.lazy.order().common_backward(self.lazy.pick(entry, index).index(), index))
            {
                *slot = None;
            }
            if SHADOWS
                && symbol_is_strong_undef
                && slot.is_some_and(|entry| {
                    let reference = QueueEntry {
                        local: meta.flags & GsymMeta::LOCAL_REFERENCE != 0,
                        ..QueueEntry::picked(entry, self.lazy.pick(entry, index))
                    };
                    self.shadows.hides(&reference, index, self.lazy.order(), true)
                })
            {
                *slot = None;
            }
        }
    }
}

impl<'table> ResolvedMembers<'_, '_, 'table> {
    #[inline(always)]
    pub fn member(&self, index: usize) -> &[Option<EntryRef<'table>>] {
        match &self.on_demand {
            None => &self.entries[self.starts[index]..self.starts[index + 1]],
            Some(on_demand) => match on_demand.cells[index].get() {
                Some(entries) => entries,
                None => on_demand.initialize(index),
            },
        }
    }
}
impl<'table> OnDemand<'_, '_, 'table> {
    #[inline(never)]
    fn initialize(&self, index: usize) -> &[Option<EntryRef<'table>>] {
        self.cells[index].get_or_init(|| {
            let syms = self.syms[index];
            let mut slots = vec![None; syms.len()].into_boxed_slice();
            self.resolver.resolve(index, 0, syms, &mut slots);
            slots
        })
    }
}

pub fn resolve_lazy_members<'r, 'link, 'table, T: ExtractionInput<'link>>(
    files: &[T],
    resolver: MemberResolver<'r, 'link, 'table>,
) -> ResolvedMembers<'r, 'link, 'table> {
    let total: usize = resolver.lazy_metadata.iter().map(|(metadata, _)| metadata.len()).sum();
    if EXTRACTION.eager_member_resolution(total) {
        resolve_eagerly(files, resolver)
    } else {
        resolve_on_demand(files, resolver)
    }
}

fn lazy_syms<'link, T: ExtractionInput<'link>>(file: &T) -> &'link [LazySym<'link>] {
    match file.extraction_view() {
        ExtractionView::Summary { syms, lazy: true, .. } => syms,
        ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => &[],
    }
}

fn resolve_on_demand<'r, 'link, 'table, T: ExtractionInput<'link>>(
    files: &[T],
    resolver: MemberResolver<'r, 'link, 'table>,
) -> ResolvedMembers<'r, 'link, 'table> {
    ResolvedMembers {
        starts: Vec::new(),
        entries: Vec::new(),
        on_demand: Some(OnDemand {
            cells: (0..files.len()).map(|_| std::sync::OnceLock::new()).collect(),
            syms: files.iter().map(lazy_syms).collect(),
            resolver,
        }),
    }
}

fn resolve_eagerly<'r, 'link, 'table, T: ExtractionInput<'link>>(
    files: &[T],
    resolver: MemberResolver<'r, 'link, 'table>,
) -> ResolvedMembers<'r, 'link, 'table> {
    let mut starts = Vec::with_capacity(files.len() + 1);
    let mut total = 0usize;
    for &(metadata, _) in resolver.lazy_metadata {
        starts.push(total);
        total += metadata.len();
    }
    starts.push(total);
    // Filled in parallel: one thread faulting it all in is slow.
    let mut entries: Vec<_> = (0..total).into_par_iter().map(|_| None).collect();
    let mut rest = entries.as_mut_slice();
    let mut slots = Vec::with_capacity(files.len());
    for &(metadata, _) in resolver.lazy_metadata {
        let (head, tail) = std::mem::take(&mut rest).split_at_mut(metadata.len());
        slots.push(head);
        rest = tail;
    }
    // Bounded chunks: members with hundreds of thousands of rows finished alone.
    let chunks: Vec<_> = (slots.into_iter().enumerate())
        .flat_map(|(index, slots)| slots.chunks_mut(4096).enumerate().map(move |(at, slots)| (index, at * 4096, slots)))
        .collect();
    chunks.into_par_iter().for_each(|(index, start, slots)| {
        let syms = lazy_syms(&files[index]);
        resolver.resolve(index, start, &syms[start.min(syms.len())..], slots);
    });
    ResolvedMembers { starts, entries, on_demand: None }
}

#[cfg(test)]
mod tests;

pub mod symbols;
