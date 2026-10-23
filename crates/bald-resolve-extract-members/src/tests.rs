use super::*;
use bald_input_name::NameHashContext;
use bald_input_types::{LoadedFile, MemberUnit};
use bald_resolve_extract_queue::{NO_DEF, REAL_DEF};
use bald_resolve_lazy_table::{build_lazy_table, raise_definition_state};

/// Members resolved on demand, as small archive sets are, match the eager
/// parallel resolution large ones take, --wrap renaming included.
#[test]
fn on_demand_member_resolution_matches_eager_across_state_reset() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let meta = |name: &[u8]| GsymMeta {
        len: name.len() as u32,
        flags: 0,
        h: name_hash(name),
        c: name_confirm(keys, name),
    };
    let first_syms = [
        LazySym::StrongDef(b"alpha"),
        LazySym::StrongUndef(b"beta"),
        LazySym::WeakUndef(b"gamma"),
        LazySym::StrongUndef(b"wrapped"),
    ];
    let second_syms = [LazySym::StrongDef(b"beta"), LazySym::Def(b"__wrap_wrapped")];
    let first_meta: Vec<GsymMeta> = [&b"alpha"[..], b"beta", b"gamma", b"wrapped"]
        .iter()
        .map(|name| meta(name))
        .collect();
    let second_meta: Vec<GsymMeta> = [&b"beta"[..], b"__wrap_wrapped"]
        .iter()
        .map(|name| meta(name))
        .collect();
    let members = [
        MemberUnit {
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
        members
            .iter()
            .map(|entry| entry.map(EntryRef::key))
            .collect()
    };
    for index in 0..files.len() {
        assert_eq!(
            keys_of(on_demand.member(index)),
            keys_of(eager.member(index))
        );
    }
    let first = keys_of(eager.member(0));
    // The weak reference resolves to nothing; the wrapped one to its
    // __wrap_ definition in the second member.
    assert!(first[2].is_none());
    assert_eq!(first[3], keys_of(eager.member(1))[1]);

    for entry in eager.member(1).iter().flatten() {
        raise_definition_state(entry.state(&table), REAL_DEF);
        raise_definition_state(entry.shared_state(&table), REAL_DEF);
    }
    // A lookup first performed while definitions are raised has the same
    // identity as a cached one. Neither may capture the mutable state.
    let while_defined = resolve_on_demand(&files, resolver());
    for index in 0..files.len() {
        assert_eq!(
            keys_of(while_defined.member(index)),
            keys_of(eager.member(index))
        );
    }
    table.reset_states();
    for resolved in [&eager, &on_demand, &while_defined] {
        assert_eq!(keys_of(resolved.member(0)), first);
        for entry in resolved.member(1).iter().flatten() {
            assert_eq!(entry.regular_state(&table), NO_DEF);
            assert_eq!(entry.state_and_members(&table).0, NO_DEF);
        }
    }
}

#[test]
fn shared_shadows_filter_member_references_in_both_resolution_routes() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let providers = [
        LazySym::StrongDef(b"alpha"),
        LazySym::StrongDef(b"beta"),
        LazySym::StrongDef(b"__wrap_wrapped"),
    ];
    let users = [
        LazySym::StrongUndef(b"alpha"),
        LazySym::StrongUndef(b"beta"),
        LazySym::StrongUndef(b"wrapped"),
        LazySym::Common(b"alpha"),
    ];
    let metadata = |names: &[&[u8]]| {
        names
            .iter()
            .map(|name| GsymMeta {
                len: name.len() as u32,
                flags: 0,
                h: name_hash(name),
                c: name_confirm(keys, name),
            })
            .collect::<Vec<_>>()
    };
    let definitions = metadata(&[b"alpha", b"beta", b"__wrap_wrapped"]);
    let references = metadata(&[b"alpha", b"beta", b"wrapped", b"alpha"]);
    let members = [
        MemberUnit {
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
        shadows
            .first
            .insert(table.entry_by_name(keys, name).unwrap().key(), 0);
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
    for resolved in [
        resolve_eagerly(&files, resolver()),
        resolve_on_demand(&files, resolver()),
    ] {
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
        .map(|name| GsymMeta {
            len: name.len() as u32,
            flags: 0,
            h: name_hash(name),
            c: name_confirm(keys, name),
        })
        .collect();
    let first = [LazySym::StrongDef(names[1])];
    let second = [LazySym::StrongUndef(names[0]), LazySym::Def(names[1])];
    let members = [
        MemberUnit {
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
