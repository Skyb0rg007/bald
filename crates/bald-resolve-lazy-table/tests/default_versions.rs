use bald_input_name::{NameHashContext, name_confirm};
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_lazy_table::build_lazy_table_query_for_driver;
use bald_resolve_queries::NameQueries;
use bald_resolve_types::name_hash;

#[test]
fn qualified_archive_names_do_not_alias_default_names_in_lld() {
    let context = NameHashContext::default();
    for count in [1, 16_384] {
        let syms = vec![LazySym::StrongDef(b"foo@@V"); count];
        let meta = vec![
            GsymMeta {
                h: name_hash(b"foo@@V"),
                c: name_confirm(context.keys(), b"foo@@V"),
                len: 6,
                flags: GsymMeta::DEFAULT_VERSION
            };
            count
        ];
        let member = MemberUnit {
            has_deplibs: false,
            grouped: Default::default(),
            name: "a.a(x.o)",
            archive_name_len: 3,
            rank: 2,
            read_until: Default::default(),
            data: &[],
            syms: &syms,
            meta: &meta,
        };
        let files = [LoadedFile::Lazy(&member)];
        for lld in [false, true] {
            let table = build_lazy_table_query_for_driver(
                context.keys(),
                &files,
                &[(&meta, count)],
                None::<fn() -> Option<NameQueries>>,
                lld,
            );
            assert!(table.entry_by_name(context.keys(), b"foo").is_some());
            assert_eq!(
                table.entry_by_name(context.keys(), b"foo@V").is_some(),
                !lld
            );
        }
    }
}
