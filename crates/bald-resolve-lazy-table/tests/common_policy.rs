use bald_input_name::{NameHashContext, name_confirm};
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_lazy_table::build_lazy_table_query_for_driver;
use bald_resolve_queries::NameQueries;
use bald_resolve_types::name_hash;

#[test]
fn driver_policy_classifies_function_common_providers_before_partitioning() {
    let context = NameHashContext::default();
    for count in [1, 16_384] {
        for flags in [0, GsymMeta::NON_DATA_DEFINITION] {
            let syms = vec![LazySym::StrongDef(b"xa"); count];
            let meta = vec![
                GsymMeta {
                    h: name_hash(b"xa"),
                    c: name_confirm(context.keys(), b"xa"),
                    len: 2,
                    flags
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
                let entry = table.entry_by_name(context.keys(), b"xa").unwrap();
                assert_eq!(
                    entry.state_and_members(&table).2.is_some(),
                    lld || flags == 0
                );
            }
        }
    }
}
