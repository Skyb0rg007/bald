use bald_input_name::NameHashContext;
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_queue::REAL_DEF;
use bald_resolve_lazy_table::{build_lazy_table, raise_definition_state};
use bald_resolve_types::{name_confirm, name_hash};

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
        grouped: false.into(),
        has_deplibs: false,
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
