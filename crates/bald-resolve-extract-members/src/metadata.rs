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
            let ExtractionView::Summary {
                syms,
                meta,
                lazy: true,
                ..
            } = file.extraction_view()
            else {
                return (&[][..], 0);
            };
            debug_assert_eq!(syms.len(), meta.len());
            let definition_count = syms
                .iter()
                .filter(|&&symbol| {
                    matches!(
                        symbol,
                        LazySym::Def(_) | LazySym::Common(_) | LazySym::StrongDef(_)
                    )
                })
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
    shadows: &bald_resolve_extract_shadows::DsoShadows,
) -> bool {
    selected.iter().any(|&member| {
        let ExtractionView::Summary {
            syms, lazy: true, ..
        } = files[member].extraction_view()
        else {
            return false;
        };
        syms.iter()
            .zip(resolved.member(member))
            .any(|(symbol, entry)| {
                matches!(
                    symbol,
                    LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_)
                ) && entry.is_some_and(|entry| shadows.shared_before_member(entry.key(), member))
            })
    })
}

/// Ambiguous compact providers retain the conservative replay path.
pub fn conditional_definitions(
    selected: &[bool],
    shadows: &bald_resolve_extract_shadows::DsoShadows,
) -> bool {
    shadows.selected_conditional_provider(selected)
}
