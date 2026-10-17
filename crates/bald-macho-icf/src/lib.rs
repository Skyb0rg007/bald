//! Identical code folding for Mach-O (`--icf`).
//!
//! ATOMS. Clang puts every function of a translation unit in one `__text`,
//! with `MH_SUBSECTIONS_VIA_SYMBOLS` promising each symbol-delimited piece is
//! independently relocatable, so `split_atoms` first cuts code sections into
//! one synthetic section per symbol and ICF folds those.
//!
//! EQUALITY. Mach-O is REL: the addend lives in the field, so equivalent
//! atoms have identical bytes and the content is compared exactly. The
//! subtlety is in deciding when two relocations point at "the same" thing;
//! mutually referencing atoms make that a fixpoint, so classes are refined
//! until they stop splitting.
//!
//! `Deduplicate` is ld64's default unless `-O0` or `-no_deduplicate` turns
//! it off. It folds only atoms no other image can see: local and hidden
//! functions and auto-hidden weak definitions.
//!
//! `safe` folds, as ld64.lld does, any atom whose names clang's `-faddrsig`
//! tables (`__DATA,__llvm_addrsig`) leave out: no object takes their
//! addresses to compare them. An object without a table makes everything it
//! defines or names significant elsewhere, and in it `safe` folds what
//! deduplication folds, so it never folds less than the default. `all` may
//! change the result of comparing two function pointers, the flag's
//! documented contract.

use bald_macho_atoms::{Folds, IcfMode};
use bald_macho_input::MachoObject;
use bald_macho_names::ObjectNames;

pub fn compute(
    objects: &[MachoObject],
    mode: IcfMode,
    object_names: &ObjectNames,
    flat_namespace: bool,
) -> Folds {
    if !mode.folds_code() {
        return Folds::default();
    }
    let Some(candidates) =
        bald_macho_icf_candidates::build(objects, object_names, mode, flat_namespace)
    else {
        return Folds::default();
    };
    bald_macho_icf_refine::fold(objects, candidates)
}

/// Retain a successful whole-graph partition; changed contents refine afresh.
pub fn compute_reusing(
    objects: &[MachoObject],
    mode: IcfMode,
    names: &ObjectNames,
    flat_namespace: bool,
    reuse: Option<&bald_relink_reuse::Session>,
) -> Folds {
    let Some(session) = reuse else {
        return compute(objects, mode, names, flat_namespace);
    };
    let key = bald_macho_graph_key::key(
        objects,
        format!("{mode:?}/{flat_namespace}").as_bytes(),
        true,
    );
    if let Some(bytes) = session.probe_plan("icf", key)
        && let Ok(rows) = serde_json::from_slice::<Vec<[usize; 4]>>(&bytes)
        && rows.iter().all(|&[a, b, c, d]| {
            objects.get(a).is_some_and(|o| b < o.sections.len())
                && objects.get(c).is_some_and(|o| d < o.sections.len())
        })
    {
        let folds = rows
            .into_iter()
            .map(|[a, b, c, d]| {
                (
                    bald_macho_ids::AtomId::from_indices_unchecked(a, b),
                    bald_macho_ids::AtomId::from_indices_unchecked(c, d),
                )
            })
            .collect();
        session.accept_plan("icf", key, bytes);
        return folds;
    }
    let folds = if let Some(candidates) =
        bald_macho_icf_candidates::build_reusing(objects, names, mode, flat_namespace, reuse)
    {
        bald_macho_icf_refine::fold_reusing(objects, candidates, reuse)
    } else {
        Folds::default()
    };
    let mut rows: Vec<_> = folds
        .iter()
        .map(|(a, b)| {
            [
                a.object().index(),
                a.section().index(),
                b.object().index(),
                b.section().index(),
            ]
        })
        .collect();
    rows.sort_unstable();
    if let Ok(bytes) = serde_json::to_vec(&rows) {
        session.record(key, &bytes);
    }
    folds
}
