use bald_input_name::{NameHashContext, name_confirm};
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_lazy_table::{build_lazy_table, build_lazy_table_query};
use bald_resolve_queries::NameQueries;
use bald_resolve_types::name_hash;

#[test]
fn filtered_names_keep_latent_references_versions_and_provider_order() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let mut definitions = vec![LazySym::StrongDef(b"unqueried"); 16_384];
    definitions.extend([
        LazySym::Def(b"needed"),
        LazySym::StrongDef(b"foo@@V"),
        LazySym::Def(b"latent"),
    ]);
    let later = [
        LazySym::StrongUndef(b"latent"),
        LazySym::StrongDef(b"needed"),
        LazySym::Common(b"common"),
    ];
    let metadata = |symbols: &[LazySym<'_>]| {
        symbols
            .iter()
            .map(|symbol| {
                let name = match symbol {
                    LazySym::StrongDef(n)
                    | LazySym::Def(n)
                    | LazySym::Common(n)
                    | LazySym::StrongUndef(n)
                    | LazySym::WeakUndef(n) => n,
                };
                GsymMeta {
                    h: name_hash(name),
                    c: name_confirm(keys, name),
                    len: name.len() as u32,
                    flags: if name.windows(2).any(|v| v == b"@@") {
                        GsymMeta::DEFAULT_VERSION
                    } else {
                        0
                    },
                }
            })
            .collect::<Vec<_>>()
    };
    let first_meta = metadata(&definitions);
    let second_meta = metadata(&later);
    let members = [
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "a.a(first)",
            archive_name_len: 3,
            rank: 1,
            read_until: Default::default(),
            data: &[],
            syms: &definitions,
            meta: &first_meta,
        },
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "b.a(second)",
            archive_name_len: 3,
            rank: 2,
            read_until: Default::default(),
            data: &[],
            syms: &later,
            meta: &second_meta,
        },
    ];
    let files = members.each_ref().map(LoadedFile::Lazy);
    let meta = [(&first_meta[..], definitions.len()), (&second_meta[..], 2)];
    let roots = vec!["needed".into(), "foo".into()];
    let query = NameQueries::collect(keys, &files, &roots, &|_| None);
    let unqueried_is_relevant = query.relevant(&first_meta[0]);
    let mut filtered = build_lazy_table_query(keys, &files, &meta, Some(|| Some(query)));
    let mut original = build_lazy_table(keys, &files, &meta);
    assert!(filtered.is_partitioned());
    filtered.choose_as_lld();
    original.choose_as_lld();
    assert_eq!(
        filtered.entry_by_name(keys, b"unqueried").is_some(),
        unqueried_is_relevant
    );
    for name in [
        b"needed".as_slice(),
        b"latent",
        b"common",
        b"foo@@V",
        b"foo@V",
        b"foo",
    ] {
        let a = filtered.entry_by_name(keys, name).unwrap();
        let b = original.entry_by_name(keys, name).unwrap();
        assert_eq!((a.multi(), a.dup()), (b.multi(), b.dup()));
        assert_eq!(
            a.state_and_members(&filtered),
            b.state_and_members(&original)
        );
        assert!(a.key() < filtered.name_key_bound());
        assert!(b.key() < original.name_key_bound());
        for referrer in 0..files.len() {
            assert_eq!(filtered.pick(a, referrer), original.pick(b, referrer));
            assert_eq!(
                filtered.pick_strong(a, referrer),
                original.pick_strong(b, referrer)
            );
        }
    }
}
