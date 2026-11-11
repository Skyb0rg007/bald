//! Cache lazy symbol counts and parse-time lookup metadata once.
use bald_input_materialize::PreParsed;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use rayon::prelude::*;
pub fn collect_lazy_metadata<'link, T: ExtractionInput<'link>>(
    files: &[T],
    pre: Option<&PreParsed<'link>>,
) -> Vec<(&'link [GsymMeta], usize)> {
    // Counting each member's definitions walks every lazy symbol: Godot's
    // archives hold thousands of members, so count them in parallel.
    files
        .par_iter()
        .enumerate()
        .map(|(index, file)| {
            let ExtractionView::Summary { syms, meta, lazy: true, .. } = file.extraction_view() else {
                return (&[][..], 0);
            };
            debug_assert_eq!(syms.len(), meta.len());
            let definition_count = syms
                .iter()
                .filter(|&&symbol| matches!(symbol, LazySym::Def(_) | LazySym::Common(_) | LazySym::StrongDef(_)))
                .count();
            if let Some(parsed) = pre {
                parsed.remember_globals(index, meta);
            }
            (meta, definition_count)
        })
        .collect()
}

/// A second drain is necessary only if newly bound definitions can remove
/// a selected member. Unrelated selected archive closures stay untouched.
pub fn shadowed_definitions<'link, T: ExtractionInput<'link>>(
    files: &[T],
    selected: &[usize],
    resolved: &super::ResolvedMembers<'_, 'link, '_>,
    lazy: &bald_resolve_lazy_table::LazyTable,
    shadows: &bald_resolve_extract_shadows::DsoShadows,
) -> bool {
    selected.iter().any(|&member| {
        let ExtractionView::Summary { syms, lazy: true, .. } = files[member].extraction_view() else {
            return false;
        };
        syms.iter().zip(resolved.member(member)).any(|(symbol, entry)| {
            matches!(symbol, LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_))
                && entry.is_some_and(|entry| shadows.shared_before_member(entry, member, lazy))
        })
    })
}

/// Ambiguous compact providers retain the conservative replay path.
pub fn conditional_definitions(selected: &[bool], shadows: &bald_resolve_extract_shadows::DsoShadows) -> bool {
    shadows.selected_conditional_provider(selected)
}

/// A selected earlier provider can be removed only by a real reference after its conditional DSO.
pub fn later_conditional_reference<'link, T: ExtractionInput<'link>>(
    files: &[T],
    seeds: &[bald_resolve_extract_seed_inputs::FileSeed<'link, '_>],
    selected: (&[bool], &[usize]),
    resolved: &super::ResolvedMembers<'_, 'link, '_>,
    shadows: &bald_resolve_extract_shadows::DsoShadows,
) -> bool {
    shadows.selected_later_boundary(selected.0).is_some_and(|boundary| {
        let eager =
            seeds.iter().enumerate().filter(|(file, seed)| *file > boundary && !seed.dso).flat_map(|(file, seed)| {
                seed.queue
                    .iter()
                    .filter(|entry| !entry.local && !entry.upgrade_common && !entry.blocked)
                    .map(move |entry| (file, entry.entry.key()))
            });
        let members = selected.1.iter().copied().filter(|&file| file > boundary).flat_map(|file| {
            let (syms, meta) = match files[file].extraction_view() {
                ExtractionView::Summary { syms, meta, lazy: true, .. } => (syms, meta),
                ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => {
                    (&[][..], &[][..])
                }
            };
            syms.iter().zip(resolved.member(file)).enumerate().filter_map(move |(index, (symbol, entry))| {
                (matches!(symbol, LazySym::StrongUndef(_))
                    && meta.get(index).is_none_or(|m| m.flags & GsymMeta::LOCAL_REFERENCE == 0))
                .then(|| entry.map(|entry| (file, entry.key())))
                .flatten()
            })
        });
        eager.chain(members).any(|(file, key)| shadows.later_selected_reference(selected.0, key, file))
    })
}

/// Keep only members already extracted when a conditional library is first read.
pub fn live_before_library<'link, T: ExtractionInput<'link>>(
    files: &[T],
    live: &[bool],
    chosen: &bald_resolve_extract_chosen::Chosen<'_>,
    lazy: &bald_resolve_lazy_table::LazyTable,
    input: usize,
) -> Vec<bool> {
    let visits = chosen.visits().expect("conditional library chronology requires an ordered GNU drain");
    let at = lazy.order().read(input);
    live.iter()
        .enumerate()
        .map(|(file, &live)| {
            live && (!matches!(files[file].extraction_view(), ExtractionView::Summary { lazy: true, .. })
                || visits[file] <= at)
        })
        .collect()
}
