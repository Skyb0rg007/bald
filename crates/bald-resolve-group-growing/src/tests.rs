use super::*;
use bald_input_name::NameHashContext;

#[test]
fn complete_names_remain_distinct_through_colliding_table_growth() {
    let context = NameHashContext::default();
    let lazy = bald_resolve_lazy_table::build_lazy_table::<bald_input_types::LoadedFile<'_>>(
        context.keys(),
        &[],
        &[],
    );
    let names: Vec<_> = (0..512).map(|i| format!("collision_{i}")).collect();
    let mut growing = GrowingPasses::new(context.keys(), vec![], &[], &lazy);
    for (index, name) in names.iter().enumerate() {
        *growing.state(7, Cow::Borrowed(name.as_bytes())) = (index % 4) as u8;
    }
    assert_eq!(growing.names.len(), names.len());
    for (index, name) in names.iter().enumerate().rev() {
        assert_eq!(
            *growing.state(7, Cow::Owned(name.as_bytes().to_vec())),
            (index % 4) as u8
        );
    }
}

#[test]
fn closed_queries_prune_unused_definitions_without_losing_renamed_weak_history() {
    use bald_input_name::name_bytes_hash;
    use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
    use bald_resolve_lazy_table::build_lazy_table_query;
    use bald_resolve_queries::NameQueries;
    struct Input<'a> {
        symbols: &'a [LazySym<'a>],
        metadata: &'a [GsymMeta],
    }
    impl<'a> ExtractionInput<'a> for Input<'a> {
        fn extraction_view(&self) -> ExtractionView<'_, 'a> {
            ExtractionView::Summary {
                name: "one(member)",
                data: &[],
                syms: self.symbols,
                meta: self.metadata,
                lazy: true,
            }
        }
    }
    let context = NameHashContext::default();
    let keys = context.keys();
    let unused: Vec<_> = (0..16_384).map(|i| format!("unused_{i}")).collect();
    let mut symbols: Vec<_> = unused
        .iter()
        .map(|n| LazySym::StrongDef(n.as_bytes()))
        .collect();
    symbols.extend([
        LazySym::StrongDef(b"kept"),
        LazySym::StrongUndef(b"kept"),
        LazySym::Common(b"common"),
        LazySym::WeakUndef(b"weak"),
        LazySym::StrongUndef(b"__wrap_weak"),
    ]);
    let metadata: Vec<_> = symbols
        .iter()
        .map(|symbol| {
            let (LazySym::Def(name)
            | LazySym::StrongDef(name)
            | LazySym::Common(name)
            | LazySym::StrongUndef(name)
            | LazySym::WeakUndef(name)) = symbol;
            GsymMeta {
                len: name.len() as u32,
                h: name_bytes_hash(name),
                c: name_confirm(keys, name),
                flags: 0,
            }
        })
        .collect();
    let files = [Input {
        symbols: &symbols,
        metadata: &metadata,
    }];
    let rename = |name: &[u8]| (name == b"weak").then_some(b"__wrap_weak".as_slice());
    let roots = ["kept".into()];
    let lazy = build_lazy_table_query(
        keys,
        &files,
        &[(metadata.as_slice(), 16_386)],
        Some(|| Some(NameQueries::collect(keys, &files, &roots, &rename))),
    );
    assert!(lazy.filters_definitions());
    let absent = metadata[..16_384]
        .iter()
        .position(|meta| !lazy.may_query(meta.c))
        .unwrap();
    let visit = Visit::default();
    let next = Visit::from_sweep_key(1u128 << 64).0;
    let eager = vec![(visit, EagerName::hashed(keys, unused[absent].as_bytes()), 2)];
    let mut growing = GrowingPasses::new(keys, eager, &roots, &lazy);
    assert!(growing.allows(visit));
    assert!(growing.names.iter().all(|s| lazy.may_query(s.confirm)));
    assert!(
        growing
            .names
            .iter()
            .any(|s| matches!(s.name, Cow::Owned(_)))
    );
    // The unwrapped weak name need not be queried, but its renamed spelling
    // is strong elsewhere. Record its weak history before that strong use.
    growing.extracted(
        &lazy,
        visit,
        &symbols[16_387..16_388],
        &metadata[16_387..16_388],
        &[None],
        &rename,
    );
    assert!(!growing.allows(next));
    growing.extracted(
        &lazy,
        visit,
        &symbols[16_388..],
        &metadata[16_388..],
        &[None],
        &rename,
    );
    assert!(growing.allows(next));
    let entries: Vec<_> = symbols
        .iter()
        .map(|s| {
            let (LazySym::Def(name)
            | LazySym::StrongDef(name)
            | LazySym::StrongUndef(name)
            | LazySym::WeakUndef(name)
            | LazySym::Common(name)) = s;
            let entry = lazy.entry_by_name(keys, name);
            if matches!(s, LazySym::Def(_) | LazySym::StrongDef(_))
                && let Some(entry) = entry
            {
                bald_resolve_lazy_table::raise_definition_state(entry.state(&lazy), 3);
            }
            entry
        })
        .collect();
    growing.extracted(&lazy, visit, &symbols, &metadata, &entries, &rename);
    assert!(growing.allows(next));
    let state = |name: &[u8]| {
        growing
            .names
            .find(name_confirm(keys, name), |s| s.name.as_ref() == name)
            .unwrap()
            .flags
    };
    assert_eq!(
        state(b"kept"),
        SEEN | if lazy.may_query_common(name_confirm(keys, b"kept")) {
            DEFINED
        } else {
            0
        }
    );
    assert_eq!(state(b"common"), SEEN | COMMON);
    assert_eq!(state(b"__wrap_weak"), SEEN);
    assert!(
        growing
            .names
            .find(metadata[absent].c, |s| s.name.as_ref()
                == unused[absent].as_bytes())
            .is_none()
    );
}
