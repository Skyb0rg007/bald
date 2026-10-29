use bald_dynamic::SharedObject;
use bald_input_name::name_confirm;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_shadows::common_names::potential;
use bald_resolve_lazy_table::build_lazy_table;
use bald_resolve_types::name_hash;

#[test]
fn dense_common_membership_matches_literal_alias_and_absent_name_set() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    // Minimal ELF64 ET_DYN without symbols suffices to enable DSO policy.
    let mut image = [0u8; 64];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    image[16..18].copy_from_slice(&3u16.to_le_bytes());
    image[18..20].copy_from_slice(&62u16.to_le_bytes());
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[52..54].copy_from_slice(&64u16.to_le_bytes());
    image[58..60].copy_from_slice(&64u16.to_le_bytes());
    let library =
        SharedObject::parse(&storage, "empty.so".into(), "empty.so", &image, false).unwrap();
    let symbols = [
        LazySym::Common(b"foo@@V"),
        LazySym::Common(b"plain"),
        LazySym::Def(b"weak_neighbor"),
        LazySym::StrongDef(b"strong_neighbor"),
    ];
    let spellings: [&[u8]; 4] = [b"foo@@V", b"plain", b"weak_neighbor", b"strong_neighbor"];
    let metadata: Vec<_> = spellings
        .iter()
        .map(|name| GsymMeta {
            len: name.len() as u32,
            h: name_hash(name),
            c: name_confirm(keys, name),
            flags: if *name == b"foo@@V" {
                GsymMeta::DEFAULT_VERSION
            } else {
                0
            },
        })
        .collect();
    let member = MemberUnit {
        grouped: false.into(),
        has_deplibs: false,
        name: "lib.a(member)",
        archive_name_len: 5,
        rank: 2,
        read_until: Default::default(),
        data: &[],
        syms: &symbols,
        meta: &metadata,
    };
    let files = [
        LoadedFile::Dso(Box::new(library)),
        LoadedFile::Lazy(&member),
    ];
    let table = build_lazy_table(keys, &files, &[(&[], 0), (&metadata, 4)]);
    let actual = potential(keys, &files, &table);
    let expected = [b"foo@@V".as_slice(), b"foo", b"foo@V", b"plain"];
    for name in expected
        .into_iter()
        .chain([b"weak_neighbor".as_slice(), b"strong_neighbor"])
    {
        let key = table.entry_by_name(keys, name).unwrap().key();
        assert_eq!(actual.contains(key), expected.contains(&name), "{name:?}");
    }
    assert!(!actual.contains(0));
    assert!(!actual.contains(table.name_key_bound()));
}
