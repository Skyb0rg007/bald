use super::*;
use bald_input_name::NameHashContext;
use bald_input_types::{LoadedFile, MemberUnit};
use bald_resolve_extract_chosen::Chosen;
use bald_resolve_lazy_table::Definition;
use bald_resolve_lazy_table::{build_lazy_table, raise_definition_state};

#[test]
fn recording_multiply_provided_definitions_preserves_states_and_symbol_order() {
    use crate::symbols::{raise_and_record_definitions, raise_definitions};
    let context = NameHashContext::default();
    let keys = context.keys();
    let first = [
        LazySym::StrongDef(b"unique"),
        LazySym::StrongDef(b"dup"),
        LazySym::Def(b"many"),
        LazySym::Common(b"common"),
        LazySym::StrongUndef(b"dup"),
        LazySym::WeakUndef(b"many"),
    ];
    let second = [LazySym::Def(b"dup")];
    let third = [LazySym::StrongDef(b"many"), LazySym::StrongDef(b"common")];
    let metadata = |names: &[&[u8]]| {
        names
            .iter()
            .map(|name| GsymMeta { len: name.len() as u32, flags: 0, h: name_hash(name), c: name_confirm(keys, name) })
            .collect::<Vec<_>>()
    };
    let a = metadata(&[b"unique", b"dup", b"many", b"common", b"dup", b"many"]);
    let b = metadata(&[b"dup"]);
    let c = metadata(&[b"many", b"common"]);
    let member = |name: &'static str, syms, meta| MemberUnit {
        grouped: false.into(),
        has_deplibs: false,
        name,
        archive_name_len: 3,
        rank: if name.starts_with("a.") { 2 } else { 4 },
        read_until: Default::default(),
        data: &[],
        syms,
        meta,
    };
    let members = [
        member("a.a(first)", &first[..], &a[..]),
        member("a.a(second)", &second[..], &b[..]),
        member("b.a(third)", &third[..], &c[..]),
    ];
    let files = members.each_ref().map(LoadedFile::Lazy);
    let lazy_metadata = [(&a[..], 4), (&b[..], 1), (&c[..], 2)];
    let table = build_lazy_table(keys, &files, &lazy_metadata);
    let shadows = DsoShadows::default();
    let resolved = resolve_eagerly(
        &files,
        MemberResolver {
            name_hash_keys: keys,
            lazy_metadata: &lazy_metadata,
            lazy: &table,
            rename: &|_| None,
            has_wrap: false,
            shadows: &shadows,
        },
    );
    let symbols = (first.as_slice(), a.as_slice(), resolved.member(0));
    let states =
        || resolved.member(0).iter().map(|entry| entry.map(|entry| entry.regular_state(&table))).collect::<Vec<_>>();
    raise_definitions(&table, symbols).unwrap();
    let expected_states = states();
    table.reset_states();
    let mut recorded = Vec::new();
    raise_and_record_definitions(&table, symbols, |entry, _| recorded.push((entry.key(), entry.dup()))).unwrap();
    assert_eq!(states(), expected_states);
    let key = |name| table.entry_by_name(keys, name).unwrap().key();
    assert_eq!(recorded, [(key(b"dup"), true), (key(b"many"), false), (key(b"common"), false)]);
    // Provider claims use only immutable metadata in ordered mode. Check
    // both a first-provider pick and a scan pick after state updates move
    // into the same walk, including strong/weak duplicates and COMMON.
    let reference = QueueEntry::new(&table, table.entry_by_name(keys, b"many").unwrap(), false);
    for member in [0, 2] {
        table.reset_states();
        let mut original = Chosen::in_scan_order(&table, files.len());
        let mut fused = Chosen::in_scan_order(&table, files.len());
        original.claim_names(&table, &reference, member, Chosen::multi_names(&table, symbols));
        raise_definitions(&table, symbols).unwrap();
        let original_states = states();
        table.reset_states();
        let claim = fused.ordered_claim(&table, &reference, member);
        raise_and_record_definitions(&table, symbols, |entry, state| {
            if entry.multi() || (entry.dup() && state == Definition::Weak) {
                fused.claim_ordered_name(table.order(), member, entry.key(), claim);
            }
        })
        .unwrap();
        assert_eq!(states(), original_states);
        for name in [b"unique".as_slice(), b"dup", b"many", b"common"] {
            let entry = QueueEntry::new(&table, table.entry_by_name(keys, name).unwrap(), false);
            for next in 0..files.len() {
                assert_eq!(original.admits(&table, &entry, next), fused.admits(&table, &entry, next));
            }
        }
        assert_eq!(original.contested(), fused.contested());
    }
    let mut missing = resolved.member(0).to_vec();
    missing[0] = None;
    let invalid = (first.as_slice(), a.as_slice(), missing.as_slice());
    let original_error = raise_definitions(&table, invalid).unwrap_err().to_string();
    assert_eq!(raise_and_record_definitions(&table, invalid, |_, _| {}).unwrap_err().to_string(), original_error);
}

/// Members resolved on demand, as small archive sets are, match the eager
/// parallel resolution large ones take, --wrap renaming included.
#[test]
fn on_demand_member_resolution_matches_eager_across_state_reset() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let meta =
        |name: &[u8]| GsymMeta { len: name.len() as u32, flags: 0, h: name_hash(name), c: name_confirm(keys, name) };
    let first_syms = [
        LazySym::StrongDef(b"alpha"),
        LazySym::StrongUndef(b"beta"),
        LazySym::WeakUndef(b"gamma"),
        LazySym::StrongUndef(b"wrapped"),
    ];
    let second_syms = [LazySym::StrongDef(b"beta"), LazySym::Def(b"__wrap_wrapped")];
    let first_meta: Vec<GsymMeta> =
        [&b"alpha"[..], b"beta", b"gamma", b"wrapped"].iter().map(|name| meta(name)).collect();
    let second_meta: Vec<GsymMeta> = [&b"beta"[..], b"__wrap_wrapped"].iter().map(|name| meta(name)).collect();
    let members = [
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "a.a(first.o)",
            archive_name_len: 0,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &first_syms,
            meta: &first_meta,
        },
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "a.a(second.o)",
            archive_name_len: 0,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &second_syms,
            meta: &second_meta,
        },
    ];
    let files = members.each_ref().map(LoadedFile::Lazy);
    let lazy_metadata = [(&first_meta[..], 1), (&second_meta[..], 2)];
    let table = build_lazy_table(keys, &files, &lazy_metadata);
    let rename = |name: &[u8]| (name == b"wrapped").then_some(&b"__wrap_wrapped"[..]);
    let shadows = DsoShadows::default();
    let resolver = || MemberResolver {
        name_hash_keys: keys,
        lazy_metadata: &lazy_metadata,
        lazy: &table,
        rename: &rename,
        has_wrap: true,
        shadows: &shadows,
    };
    let eager = resolve_eagerly(&files, resolver());
    let on_demand = resolve_on_demand(&files, resolver());
    // A handful of symbols is the on-demand route's territory.
    assert!(resolve_lazy_members(&files, resolver()).on_demand.is_some());
    let keys_of = |members: &[Option<EntryRef<'_>>]| -> Vec<Option<usize>> {
        members.iter().map(|entry| entry.map(EntryRef::key)).collect()
    };
    for index in 0..files.len() {
        assert_eq!(keys_of(on_demand.member(index)), keys_of(eager.member(index)));
    }
    let first = keys_of(eager.member(0));
    // The weak reference resolves to nothing; the wrapped one to its
    // __wrap_ definition in the second member.
    assert!(first[2].is_none());
    assert_eq!(first[3], keys_of(eager.member(1))[1]);

    for entry in eager.member(1).iter().flatten() {
        raise_definition_state(entry.state(&table), Definition::Real);
        raise_definition_state(entry.shared_state(&table), Definition::Real);
    }
    // A lookup first performed while definitions are raised has the same
    // identity as a cached one. Neither may capture the mutable state.
    let while_defined = resolve_on_demand(&files, resolver());
    for index in 0..files.len() {
        assert_eq!(keys_of(while_defined.member(index)), keys_of(eager.member(index)));
    }
    table.reset_states();
    for resolved in [&eager, &on_demand, &while_defined] {
        assert_eq!(keys_of(resolved.member(0)), first);
        for entry in resolved.member(1).iter().flatten() {
            assert_eq!(entry.regular_state(&table), Definition::None);
            assert_eq!(entry.state_and_members(&table).0, Definition::None);
        }
    }
}

#[test]
fn shared_shadows_filter_member_references_in_both_resolution_routes() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let providers = [LazySym::StrongDef(b"alpha"), LazySym::StrongDef(b"beta"), LazySym::StrongDef(b"__wrap_wrapped")];
    let users = [
        LazySym::StrongUndef(b"alpha"),
        LazySym::StrongUndef(b"beta"),
        LazySym::StrongUndef(b"wrapped"),
        LazySym::Common(b"alpha"),
    ];
    let metadata = |names: &[&[u8]]| {
        names
            .iter()
            .map(|name| GsymMeta { len: name.len() as u32, flags: 0, h: name_hash(name), c: name_confirm(keys, name) })
            .collect::<Vec<_>>()
    };
    let definitions = metadata(&[b"alpha", b"beta", b"__wrap_wrapped"]);
    let references = metadata(&[b"alpha", b"beta", b"wrapped", b"alpha"]);
    let members = [
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "a.a",
            archive_name_len: 0,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &providers,
            meta: &definitions,
        },
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "b.a",
            archive_name_len: 0,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &users,
            meta: &references,
        },
    ];
    let files = members.each_ref().map(LoadedFile::Lazy);
    let lazy_metadata = [(&definitions[..], 3), (&references[..], 1)];
    let table = build_lazy_table(keys, &files, &lazy_metadata);
    let mut shadows = DsoShadows::default();
    for name in [b"alpha".as_slice(), b"__wrap_wrapped"] {
        shadows.first.insert(table.entry_by_name(keys, name).unwrap().key(), 0);
    }
    let rename = |name: &[u8]| (name == b"wrapped").then_some(&b"__wrap_wrapped"[..]);
    let resolver = || MemberResolver {
        name_hash_keys: keys,
        lazy_metadata: &lazy_metadata,
        lazy: &table,
        rename: &rename,
        has_wrap: true,
        shadows: &shadows,
    };
    for resolved in [resolve_eagerly(&files, resolver()), resolve_on_demand(&files, resolver())] {
        // Definitions and COMMON upgrades remain in the table. Only the
        // later member's undefined references to shared providers disappear.
        assert!(resolved.member(0).iter().all(Option::is_some));
        let member = resolved.member(1);
        assert!(member[0].is_none());
        assert!(member[1].is_some());
        assert!(member[2].is_none());
        assert!(member[3].is_some());
    }
}

/// A wrapped reference can precede its definition in one member. Fusing the
/// walks must settle that queued reference before it extracts another member.
#[test]
fn fused_walk_settles_a_forward_wrapped_self_reference() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let names: [&[u8]; 2] = [b"original", b"__wrap_original"];
    let metadata: Vec<GsymMeta> = names
        .iter()
        .map(|name| GsymMeta { len: name.len() as u32, flags: 0, h: name_hash(name), c: name_confirm(keys, name) })
        .collect();
    let first = [LazySym::StrongDef(names[1])];
    let second = [LazySym::StrongUndef(names[0]), LazySym::Def(names[1])];
    let members = [
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "a.a(other.o)",
            archive_name_len: 0,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &first,
            meta: &metadata[1..],
        },
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "b.a(self.o)",
            archive_name_len: 0,
            rank: 1,
            read_until: Default::default(),
            data: &[],
            syms: &second,
            meta: &metadata,
        },
    ];
    let files = members.each_ref().map(LoadedFile::Lazy);
    let lazy_metadata = [(&metadata[1..], 1), (&metadata[..], 1)];
    let mut lazy = build_lazy_table(keys, &files, &lazy_metadata);
    lazy.choose_as_lld();
    let rename = |name: &[u8]| (name == names[0]).then_some(names[1]);
    let shadows = DsoShadows::default();
    let resolved = resolve_on_demand(
        &files,
        MemberResolver {
            name_hash_keys: keys,
            lazy_metadata: &lazy_metadata,
            lazy: &lazy,
            rename: &rename,
            has_wrap: true,
            shadows: &shadows,
        },
    );
    let chosen = bald_resolve_extract_chosen::Chosen::default();
    let (mut queue, mut causes) = (Vec::new(), Vec::new());
    crate::symbols::append_references::<true, _>(
        &lazy,
        &chosen,
        (&second, &metadata, resolved.member(1)),
        &rename,
        true,
        1,
        &[false, true],
        &mut queue,
        &mut causes,
    )
    .unwrap();
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].target(), 0);
    queue[0].after_provider = true;
    assert!(queue[0].settled(&lazy));
    assert_eq!(causes[0].0, names[1]);
}

#[test]
fn gnu_definition_walk_skips_only_proven_unused_names() {
    use crate::symbols::{raise_and_record_definitions, raise_definitions};
    use bald_resolve_lazy_table::Definition;
    use bald_resolve_lazy_table::build_lazy_table_query;
    use bald_resolve_queries::NameQueries;
    let context = NameHashContext::default();
    let keys = context.keys();
    let names: Vec<_> = (0..16_384).map(|i| format!("unused_{i}")).collect();
    let mut syms: Vec<_> = names.iter().map(|name| LazySym::StrongDef(name.as_bytes())).collect();
    syms.extend([
        LazySym::StrongDef(b"live"),
        LazySym::StrongUndef(b"live"),
        LazySym::Common(b"common"),
        LazySym::WeakUndef(b"weak_only"),
    ]);
    let metadata: Vec<_> = syms
        .iter()
        .map(|symbol| {
            let (LazySym::Def(name)
            | LazySym::StrongDef(name)
            | LazySym::StrongUndef(name)
            | LazySym::WeakUndef(name)
            | LazySym::Common(name)) = symbol;
            GsymMeta { len: name.len() as u32, h: name_hash(name), c: name_confirm(keys, name), flags: 0 }
        })
        .collect();
    let member = MemberUnit {
        grouped: false.into(),
        has_deplibs: false,
        name: "a.a(member)",
        archive_name_len: 3,
        rank: 1,
        read_until: Default::default(),
        data: &[],
        syms: &syms,
        meta: &metadata,
    };
    let files = [LoadedFile::Lazy(&member)];
    let lazy_metadata = [(metadata.as_slice(), 16_386)];
    let lazy = build_lazy_table_query(
        keys,
        &files,
        &lazy_metadata,
        Some(|| Some(NameQueries::collect(keys, &files, &[], &|_| None))),
    );
    assert!(lazy.filters_definitions());
    let shadows = DsoShadows::default();
    let resolved = resolve_eagerly(
        &files,
        MemberResolver {
            name_hash_keys: keys,
            lazy_metadata: &lazy_metadata,
            lazy: &lazy,
            rename: &|_| None,
            has_wrap: false,
            shadows: &shadows,
        },
    );
    assert!(resolved.member(0)[..16_384].iter().any(Option::is_none));
    let symbols = (syms.as_slice(), metadata.as_slice(), resolved.member(0));
    raise_definitions(&lazy, symbols).unwrap();
    let live = lazy.entry_by_name(keys, b"live").unwrap();
    let common = lazy.entry_by_name(keys, b"common").unwrap();
    assert_eq!(live.regular_state(&lazy), Definition::Real);
    assert_eq!(common.regular_state(&lazy), Definition::Common);
    lazy.reset_states();
    raise_and_record_definitions(&lazy, symbols, |_, _| {}).unwrap();
    assert_eq!(live.regular_state(&lazy), Definition::Real);
    assert_eq!(common.regular_state(&lazy), Definition::Common);
    let mut missing = resolved.member(0).to_vec();
    missing[16_384] = None;
    let invalid = (syms.as_slice(), metadata.as_slice(), missing.as_slice());
    assert!(raise_definitions(&lazy, invalid).is_err());
    assert!(raise_and_record_definitions(&lazy, invalid, |_, _| {}).is_err());
}

#[test]
fn gnu_plugin_references_respect_the_original_archive_scan() {
    let context = NameHashContext::default();
    let keys = context.keys();
    for (lld, ir, forward, grouped, rescan, mixed) in [
        (false, true, false, false, false, 0),
        (false, false, false, false, false, 0),
        (true, true, false, false, false, 0),
        (false, true, true, false, false, 0),
        (false, true, false, true, false, 0),
        (false, true, false, false, true, 0),
        (false, false, false, false, false, 1),
        (false, false, true, false, false, 1),
        (false, false, false, true, false, 1),
        (false, false, false, false, true, 1),
        (false, false, false, false, false, 2),
    ] {
        let provider = [LazySym::StrongDef(b"hook")];
        let reference = [LazySym::WeakUndef(b"hook"), LazySym::StrongUndef(b"hook")];
        let row = GsymMeta { len: 4, flags: 0, h: name_hash(b"hook"), c: name_confirm(keys, b"hook") };
        let defined = [row];
        let referenced = [
            GsymMeta {
                flags: GsymMeta::NATIVE_PLUGIN_SUMMARY | if mixed == 2 { 0 } else { GsymMeta::PLUGIN_IR_SOURCE },
                ..row
            },
            GsymMeta { flags: if ir { GsymMeta::PLUGIN_IR_SOURCE } else { 0 }, ..row },
        ];
        let member = |syms, meta| MemberUnit {
            name: "lib.a(member)",
            archive_name_len: 5,
            data: &[],
            syms,
            meta,
            rank: 2,
            read_until: Default::default(),
            grouped: grouped.into(),
            has_deplibs: false,
        };
        let mut members = [
            member(&provider[..], &defined[..]),
            member(&reference[usize::from(mixed == 0)..], &referenced[usize::from(mixed == 0)..]),
        ];
        if forward {
            members.swap(0, 1);
        }
        for (index, member) in members.iter_mut().enumerate() {
            member.rank = if grouped { 2 } else { 2 + index as u32 * 2 };
        }
        let referrer = usize::from(!forward);
        let owner = usize::from(forward);
        if rescan {
            members[owner].read_until.store(u32::MAX, std::sync::atomic::Ordering::Relaxed);
        }
        let files = members.each_ref().map(LoadedFile::Lazy);
        let metadata = files
            .iter()
            .enumerate()
            .map(|(index, _)| (members[index].meta, usize::from(index == owner)))
            .collect::<Vec<_>>();
        let mut table = build_lazy_table(keys, &files, &metadata);
        if lld {
            table.choose_as_lld();
        }
        let shadows = DsoShadows::default();
        for on_demand in [false, true] {
            let resolver = MemberResolver {
                name_hash_keys: keys,
                lazy_metadata: &metadata,
                lazy: &table,
                rename: &|_| None,
                has_wrap: false,
                shadows: &shadows,
            };
            let resolved =
                if on_demand { resolve_on_demand(&files, resolver) } else { resolve_eagerly(&files, resolver) };
            assert_eq!(
                resolved.member(referrer)[usize::from(mixed != 0)].is_some(),
                lld || !ir && mixed == 0 || forward || grouped || rescan
            );
            assert!(resolved.member(owner)[0].is_some(), "provider definitions remain available");
        }
    }
}
