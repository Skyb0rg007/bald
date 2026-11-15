use bald_got_types::GotTarget;
use bald_input_types::{FileId, GlobalId, SymbolId};
use bald_reloc_scan::ScanResult;
use std::collections::HashSet;

fn scan(ifunc_targets: Vec<GotTarget>, canonical: Option<Vec<GotTarget>>) -> ScanResult {
    ScanResult {
        gnu_hidden_calls: None,
        gnu_relaxed_got: None,
        got: Vec::new(),
        deferred_global_addresses: false,
        relaxable_got: false,
        narrow_got: false,
        ifunc_targets,
        canonical_ifuncs: canonical.map(Box::new),
        imports: Vec::new(),
        absolute_sites: Vec::new(),
        has_auth_data: false,
        has_pc_relative_imports: false,
        i386_tls_models: 0,
        notoc_plt: false,
        toc_base: false,
        relaxed_imports: Vec::new(),
    }
    .deduped()
}

fn expected(mut demands: Vec<GotTarget>) -> Vec<GotTarget> {
    if demands.len() > 8 {
        let mut seen = HashSet::new();
        demands.retain(|target| seen.insert(*target));
    }
    demands
}

fn keys() -> Vec<GotTarget> {
    (0..32)
        .flat_map(|index| {
            [
                GotTarget::global(GlobalId::from_u32(index)),
                GotTarget::local(FileId::from_u32(index % 3), SymbolId::from_u32(index)),
            ]
        })
        .collect()
}

fn verify(ifunc: Vec<GotTarget>, canonical: Vec<GotTarget>) {
    let expected_ifunc = expected(ifunc.clone());
    let expected_canonical = expected(canonical.clone());
    let result = scan(ifunc, Some(canonical));
    assert!(result.ifunc_targets == expected_ifunc);
    assert!(result.canonical_ifuncs.as_deref().unwrap().as_slice() == expected_canonical);
}

#[test]
fn identical_unique_canonical_demands_reuse_the_proven_ifunc_order() {
    let unique = keys();
    let repeated = unique.iter().copied().cycle().take(unique.len() * 3).collect();
    verify(repeated, unique.clone());
    verify(unique.clone(), unique);
}

#[test]
fn reordered_subsets_duplicates_and_independent_targets_keep_the_old_fallback() {
    let unique = keys();
    let reverse_subset: Vec<_> = unique.iter().rev().step_by(3).copied().collect();
    verify(unique.clone(), reverse_subset.iter().copied().cycle().take(90).collect());
    verify(unique.clone(), unique.iter().copied().cycle().take(unique.len() * 2).collect());
    // The optimization assumes no relationship between unequal demand lists.
    let unrelated = (0..32).map(|index| GotTarget::global(GlobalId::from_u32(u32::MAX - index))).collect();
    verify(unique, unrelated);
}

#[test]
fn tiny_duplicate_vectors_and_absent_canonical_demands_are_unchanged() {
    let target = GotTarget::global(GlobalId::from_u32(17));
    for count in 0..=10 {
        verify(vec![target; count], vec![target; count]);
    }
    let unique = keys();
    let result = scan(unique.clone(), None);
    assert!(result.ifunc_targets == unique);
    assert!(result.canonical_ifuncs.is_none());
}
