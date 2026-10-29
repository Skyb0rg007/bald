use super::*;
use crate::GroupPasses;
use bald_input_name::NameHashContext;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_group_growing::{DEFINED, EagerName, GrowingPasses};
use bald_resolve_scan_order::ScanOrder;

struct Input(&'static str);
impl ExtractionInput<'static> for Input {
    fn extraction_view(&self) -> ExtractionView<'_, 'static> {
        ExtractionView::Summary {
            name: self.0,
            data: &[],
            syms: &[],
            meta: &[],
            lazy: true,
        }
    }
    fn archive_name_len(&self) -> u32 {
        3
    }
    fn rank(&self) -> u32 {
        2
    }
}

struct Member<'link>(&'link [LazySym<'link>]);
impl<'link> ExtractionInput<'link> for Member<'link> {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        ExtractionView::Summary {
            name: "one(member)",
            data: &[],
            syms: self.0,
            meta: &[],
            lazy: true,
        }
    }
    fn archive_name_len(&self) -> u32 {
        3
    }
    fn rank(&self) -> u32 {
        2
    }
}

#[test]
fn dense_flags_and_pass_growth_match_the_original_tracker() {
    let context = NameHashContext::default();
    let lazy = bald_resolve_lazy_table::build_lazy_table::<bald_input_types::LoadedFile<'_>>(
        context.keys(),
        &[],
        &[],
    );
    let keys = context.keys();
    let names: [&[u8]; 3] = [b"a", b"b", b"c"];
    let order = ScanOrder::new(&[Input("one(a)"), Input("two(b)")]);
    for root in [None, Some("a"), Some("c")] {
        let roots: Vec<_> = root.into_iter().map(bald_script_name::Name::from).collect();
        let eager = vec![(order.read(0), EagerName::hashed(keys, names[0]), 2)];
        let mut original = GroupPasses {
            eager: eager.clone(),
            ..Default::default()
        };
        original.flags.extend(roots.iter().map(|root| {
            (
                Cow::Owned(root.as_bytes().to_vec()),
                bald_resolve_group_growing::SEEN,
            )
        }));
        let histories: Vec<_> = (0..80)
            .map(|index| {
                let name = names[index % names.len()];
                match index % 4 {
                    0 => vec![LazySym::StrongUndef(name), LazySym::StrongDef(name)],
                    1 => vec![LazySym::Common(name)],
                    2 => vec![
                        LazySym::WeakUndef(name),
                        LazySym::Def(names[(index + 1) % 3]),
                    ],
                    _ => vec![LazySym::StrongUndef(name)],
                }
            })
            .collect();
        let members: Vec<_> = histories.iter().map(|symbols| Member(symbols)).collect();
        let mut dense = DensePasses::new(keys, query_names(keys, names), eager.clone(), &roots);
        let mut growing = GrowingPasses::new(keys, eager.clone(), &roots, &lazy);
        let mut prepared = DensePasses::new(keys, query_names(keys, names), eager, &roots);
        prepared.prepare(&members, &|_| None);
        let mut visit = order.read(0);
        for (index, symbols) in histories.iter().enumerate() {
            visit = order.next_visit(index % 2, visit);
            let allowed = original.allows(visit);
            assert_eq!(allowed, dense.allows(visit));
            assert_eq!(allowed, prepared.allows(visit));
            assert_eq!(allowed, growing.allows(visit));
            let entries = vec![None; symbols.len()];
            original.extracted(&lazy, visit, symbols, &entries, &|_| None);
            dense.extracted(&lazy, visit, symbols, &[], &entries, &|_| None);
            prepared.extracted_member(&lazy, (index, visit), symbols, &[], &entries, &|_| None);
            growing.extracted(&lazy, visit, symbols, &[], &entries, &|_| None);
            assert_eq!(original.changed, dense.changed);
            assert_eq!(original.changed, prepared.changed);
            for name in names {
                let id = dense.find(name_confirm(keys, name), name).unwrap();
                let flags = dense.states[id].flags;
                let prepared_id = prepared.find(name_confirm(keys, name), name).unwrap();
                assert_eq!(flags, prepared.states[prepared_id].flags);
                assert_eq!(
                    flags & SEEN != 0,
                    original
                        .flags
                        .get(name)
                        .is_some_and(|state| state & SEEN != 0)
                );
                assert_eq!(
                    flags & DEFINED != 0,
                    original
                        .flags
                        .get(name)
                        .is_some_and(|state| state & DEFINED != 0)
                );
            }
        }
    }
}

#[test]
fn lookup_collisions_keep_complete_name_identity_across_growth() {
    let context = NameHashContext::default();
    let names: Vec<_> = (0..512).map(|i| format!("name_{i}")).collect();
    let queries = query_names(context.keys(), names.iter().map(|name| name.as_bytes()));
    let mut dense = DensePasses::new(context.keys(), queries, vec![], &[]);
    dense.lookup = HashTable::new();
    for (id, state) in dense.states.iter_mut().enumerate() {
        state.hash = 7;
        dense.lookup.insert_unique(7, id, |_| 7);
    }
    let mut ids = FxHashSet::default();
    for name in &names {
        let id = dense.find(7, name.as_bytes()).unwrap();
        assert_eq!(dense.states[id].name, name.as_bytes());
        assert!(ids.insert(id));
    }
    assert_eq!(ids.len(), names.len());
    assert!(dense.find(7, b"absent").is_none());
}

#[test]
fn parallel_eager_lookup_preserves_equal_visit_event_order() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let names: [&[u8]; 3] = [b"a", b"b", b"c"];
    let order = ScanOrder::new(&[Input("one(a)"), Input("two(b)")]);
    for workers in [1, 4] {
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap()
            .install(|| {
                let events: Vec<_> = (0..20_000)
                    .map(|i| {
                        let name: &[u8] = if i % 4 == 3 { b"absent" } else { names[i % 4] };
                        (
                            order.read(i / 10_000),
                            EagerName::hashed(keys, name),
                            (i % 3) as u8,
                        )
                    })
                    .collect();
                let dense = DensePasses::new(keys, query_names(keys, names), events.clone(), &[]);
                let lazy = bald_resolve_lazy_table::build_lazy_table::<
                    bald_input_types::LoadedFile<'_>,
                >(keys, &[], &[]);
                let mut original = GroupPasses {
                    eager: events.clone(),
                    ..Default::default()
                };
                let mut growing = GrowingPasses::new(keys, events.clone(), &[], &lazy);
                let mut visit = order.read(0);
                for target in [0, 1, 0, 1, 0, 1] {
                    visit = order.next_visit(target, visit);
                    assert_eq!(original.allows(visit), growing.allows(visit));
                }
                let expected: Vec<_> = events
                    .into_iter()
                    .filter_map(|(visit, name, kind)| {
                        dense
                            .find(name_confirm(keys, name.bytes), name.bytes)
                            .map(|id| (visit, id, kind))
                    })
                    .collect();
                assert_eq!(dense.eager, expected);
                assert_eq!(dense.eager.len(), 15_000);
            });
    }
}

fn query_names<'a>(
    keys: &bald_input_name::NameHashKeys,
    names: impl IntoIterator<Item = &'a [u8]>,
) -> bald_resolve_group_queries::QueryNames<'a> {
    let mut result = bald_resolve_group_queries::QueryNames::new();
    for name in names {
        let hash = name_confirm(keys, name);
        result.insert_unique(hash, (name, hash), |&(_, hash)| hash);
    }
    result
}
