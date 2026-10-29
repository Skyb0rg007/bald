use bald_input_name::NameHashContext;
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_queue::WEAK_DEF;
use bald_resolve_lazy_table::{build_lazy_table, raise_definition_state};
use bald_resolve_types::{name_confirm, name_hash};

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
            grouped: false.into(),
            has_deplibs: false,
            name: "a.a(def.o)",
            archive_name_len: 4,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &definitions,
            meta: &metadata,
        },
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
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
    let mut full = bald_resolve_map_walk::MapWalk::default();
    let mut filtered = bald_resolve_map_walk::MapWalk::default();
    filtered.track_commons(keys, &files, &table, &|_| None);
    for entry in entries.iter().flatten() {
        raise_definition_state(entry.state(&table), WEAK_DEF);
    }
    for map in [&mut full, &mut filtered] {
        map.advance(&table, &member_symbols, (table.order().read(0), 0, 0), &[]);
    }
    let watched = entries[0].unwrap().key();
    let ordinary = entries[1].unwrap().key();
    assert!(full.skipped(watched, 0) && filtered.skipped(watched, 0));
    assert!(full.skipped(ordinary, 0) && !filtered.skipped(ordinary, 0));
    entries[0].unwrap().state(&table).store(
        bald_resolve_extract_queue::COMMON_DEF,
        std::sync::atomic::Ordering::Relaxed,
    );
    for map in [&mut full, &mut filtered] {
        map.advance(&table, &member_symbols, (table.order().read(0), 1, 0), &[]);
        assert!(map.skipped(watched, 0));
    }
}
