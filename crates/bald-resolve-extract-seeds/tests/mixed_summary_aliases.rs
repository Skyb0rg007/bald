mod summary_input;
mod support;

use bald_dynamic::SharedObject;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_demand::as_needed_libraries_demanded;
use bald_resolve_types::{name_confirm, name_hash};
use summary_input::{Input, Seeded};
use support::library_image;

#[test]
fn embedded_native_reference_keeps_default_alias_as_native() {
    use bald_resolve_extract_queue::QueueEntry;
    use bald_resolve_extract_seeds::{collect_eager_seeds, shadows::dso_shadows};
    use bald_resolve_extract_shadows::common_names::Names;
    use bald_resolve_lazy_table::build_lazy_table;
    for native in [false, true] {
        let storage = LinkStorage::new();
        let keys = storage.name_hash().keys();
        let image = library_image(None);
        let mut library = SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
        let mut symbol = *library.defs[b"hook".as_slice()];
        symbol.version = Some(b"V");
        library.defs.map_mut().insert(b"hook", &symbol);
        let references = [LazySym::StrongUndef(b"ir_unused"), LazySym::StrongUndef(b"hook")];
        let definitions = [LazySym::StrongDef(b"hook")];
        let hook = GsymMeta { len: 4, flags: 0, h: name_hash(b"hook"), c: name_confirm(keys, b"hook") };
        let metadata = [
            GsymMeta {
                len: 9,
                flags: GsymMeta::PLUGIN_IR_SOURCE | GsymMeta::NATIVE_PLUGIN_SUMMARY,
                h: name_hash(b"ir_unused"),
                c: name_confirm(keys, b"ir_unused"),
            },
            GsymMeta { flags: if native { 0 } else { GsymMeta::PLUGIN_IR_SOURCE }, ..hook },
        ];
        let defined = [hook];
        let files = [
            Input { library: None, symbols: &references, metadata: &metadata, plugin: true, lazy: false },
            Input { library: Some(&library), symbols: &[], metadata: &[], plugin: false, lazy: false },
            Input { library: None, symbols: &definitions, metadata: &defined, plugin: false, lazy: true },
        ];
        let actual = as_needed_libraries_demanded(keys, &files, &[1], &[true; 3], &mut None);
        assert_eq!(actual, [native]);
        let table = build_lazy_table(keys, &files, &[(&[], 0), (&[], 0), (&defined, 1)]);
        let seeds = collect_eager_seeds(keys, &files, &table, &|_| None, false, false, (None, &Names::default()));
        let seeded: Vec<_> = files.iter().map(Seeded).collect();
        let shadows = dso_shadows(keys, &table, &seeded, &seeds, (0..0, &[]), &|_| None);
        let reference = QueueEntry::reference_from(&table, table.entry_by_name(keys, b"hook").unwrap(), 0);
        assert_eq!(shadows.hides(&reference, 0, table.order(), true), native);
    }
}
