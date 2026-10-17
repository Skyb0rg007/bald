use super::*;
use bald_input_name::NameHashContext;
use bald_input_types::LoadedFile;
use bald_input_types::MemberUnit;
use bald_resolve_extract_queue::REAL_DEF;
use bald_resolve_lazy_table::raise_definition_state;

/// A COMMON in an as-yet unselected member still needs the map's earlier
/// history. Ordinary names do not, even when they were already defined.
#[test]
fn map_history_includes_commons_in_unselected_members() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let names: [&[u8]; 2] = [b"common_later", b"ordinary"];
    let metadata: Vec<_> = names
        .iter()
        .map(|name| GsymMeta {
            len: name.len() as u32,
            flags: 0,
            h: name_hash(name),
            c: name_confirm(keys, name),
        })
        .collect();
    let definitions = [LazySym::StrongDef(names[0]), LazySym::StrongDef(names[1])];
    let common = [LazySym::Common(names[0])];
    let members = [
        MemberUnit {
            name: "a.a(def.o)",
            archive_name_len: 4,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &definitions,
            meta: &metadata,
        },
        MemberUnit {
            name: "a.a(common.o)",
            archive_name_len: 4,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &common,
            meta: &metadata[..1],
        },
    ];
    let files = members.each_ref().map(LoadedFile::Lazy);
    let lazy_metadata = [(&metadata[..], 2), (&metadata[..1], 1)];
    let table = build_lazy_table(keys, &files, &lazy_metadata);
    let entries: Vec<_> = names
        .iter()
        .map(|name| table.entry_by_name(keys, name))
        .collect();
    let member_symbols = |index: usize| {
        Some((
            members[index].syms,
            members[index].meta,
            &entries[..members[index].syms.len()],
        ))
    };
    let mut full = bald_resolve_extract_chosen::map_walk::MapWalk::default();
    let mut filtered = bald_resolve_extract_chosen::map_walk::MapWalk::default();
    filtered.track_commons(keys, &files, &table);
    for entry in entries.iter().flatten() {
        raise_definition_state(entry.state(), WEAK_DEF);
    }
    for map in [&mut full, &mut filtered] {
        map.advance(&table, &member_symbols, (table.order().read(0), 0, 0), &[]);
    }
    let watched = entries[0].unwrap().key();
    let ordinary = entries[1].unwrap().key();
    assert!(full.skipped(watched, 0) && filtered.skipped(watched, 0));
    assert!(full.skipped(ordinary, 0) && !filtered.skipped(ordinary, 0));
    entries[0].unwrap().state().store(
        bald_resolve_extract_queue::COMMON_DEF,
        std::sync::atomic::Ordering::Relaxed,
    );
    for map in [&mut full, &mut filtered] {
        map.advance(&table, &member_symbols, (table.order().read(0), 1, 0), &[]);
        assert!(map.skipped(watched, 0));
    }
}

/// Members resolved on demand, as small archive sets are, match the eager
/// parallel resolution large ones take, --wrap renaming included.
#[test]
fn on_demand_member_resolution_matches_eager() {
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
            name: "a.a(first.o)",
            archive_name_len: 0,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &first_syms,
            meta: &first_meta,
        },
        MemberUnit {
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
}

#[test]
fn route_filter_collisions_still_require_keyed_name_identity() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let mut first = [b'x'; 40];
    let mut collision = first;
    // Outside the beginning/middle/end words sampled by name_hash.
    first[10] = b'a';
    collision[10] = b'b';
    let hash = name_hash(&first);
    let confirm = name_confirm(keys, &first);
    assert_eq!(hash, name_hash(&collision));
    assert_ne!(confirm, name_confirm(keys, &collision));

    let symbols = [LazySym::StrongDef(&first)];
    let metadata = [GsymMeta {
        len: first.len() as u32,
        flags: 0,
        h: hash,
        c: confirm,
    }];
    let members = [MemberUnit {
        name: "archive(member)",
        archive_name_len: 0,
        rank: 0,
        read_until: Default::default(),
        data: &[],
        syms: &symbols,
        meta: &metadata,
    }];
    let files = members.each_ref().map(LoadedFile::Lazy);
    let table = build_lazy_table(keys, &files, &[(&metadata, 1)]);
    assert!(table.may_contain(hash));
    let hit = table.find_name(keys, &first).unwrap();
    raise_definition_state(hit.state, REAL_DEF);
    let cached = table.find(hash, confirm, first.len()).unwrap();
    assert_eq!(
        cached.state.load(std::sync::atomic::Ordering::Relaxed),
        REAL_DEF
    );
    assert!(table.find_name(keys, &collision).is_none());
    assert!(table.find_name(keys, b"unrelated").is_none());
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
            name: "a.a",
            archive_name_len: 0,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &providers,
            meta: &definitions,
        },
        MemberUnit {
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
