//! Resolve immutable lazy spellings in parallel, before the serial replay.
use crate::dense::DensePasses;
use bald_input_name::{NameHashKeys, name_confirm};
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use rayon::prelude::*;

pub(super) struct Actions {
    pub(super) references: Vec<(usize, usize, bool)>,
    pub(super) definitions: Vec<usize>,
    pub(super) weak: Vec<usize>,
}

pub(super) fn collect<
    'link,
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
>(
    files: &[T],
    keys: &NameHashKeys,
    dense: &DensePasses<'link>,
    rename: &R,
) -> Vec<Option<Actions>> {
    files
        .par_iter()
        .map(|file| {
            let ExtractionView::Summary {
                syms,
                meta,
                lazy: true,
                ..
            } = file.extraction_view()
            else {
                return None;
            };
            let mut actions = Actions {
                references: Vec::new(),
                definitions: Vec::new(),
                weak: Vec::new(),
            };
            for (index, symbol) in syms.iter().enumerate() {
                let (name, reference, common) = match symbol {
                    LazySym::StrongUndef(name) => (*name, true, false),
                    LazySym::Common(name) => (*name, true, true),
                    LazySym::Def(name) | LazySym::StrongDef(name) => (*name, false, false),
                    LazySym::WeakUndef(name) => (*name, false, false),
                };
                let renamed = if matches!(symbol, LazySym::StrongUndef(_) | LazySym::WeakUndef(_)) {
                    rename(name)
                } else {
                    None
                };
                let name = renamed.unwrap_or(name);
                let hash = if renamed.is_some() {
                    name_confirm(keys, name)
                } else {
                    meta.get(index)
                        .map_or_else(|| name_confirm(keys, name), |meta| meta.c)
                };
                if let Some(id) = dense.find(hash, name) {
                    if matches!(symbol, LazySym::WeakUndef(_)) {
                        actions.weak.push(id);
                    } else if reference {
                        actions.references.push((id, index, common));
                    } else {
                        // Dense states occupy at least one byte, so the Vec's
                        // allocation bound leaves one spare ordinal bit.
                        actions
                            .definitions
                            .push((id << 1) | usize::from(matches!(symbol, LazySym::Def(_))));
                    }
                }
            }
            Some(actions)
        })
        .collect()
}

#[cfg(test)]
mod tests;
