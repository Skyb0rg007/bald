use bald_dynamic::SharedObject;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_demand::as_needed_libraries_demanded;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_types::{name_confirm, name_hash};

struct Input<'a> {
    library: Option<&'a SharedObject<'a>>,
    symbols: &'a [LazySym<'a>],
    metadata: &'a [GsymMeta],
    plugin: bool,
    lazy: bool,
}
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn is_plugin_input(&self) -> bool {
        self.plugin
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        self.library.map_or(
            ExtractionView::Summary {
                name: "input",
                data: &[],
                syms: self.symbols,
                meta: self.metadata,
                lazy: self.lazy,
            },
            ExtractionView::Dso,
        )
    }
}

/// Once eager seeds exist, constructing plugin shadows must not revisit DSOs.
struct Seeded<'a, 'link>(&'a Input<'link>);
impl<'link> ExtractionInput<'link> for Seeded<'_, 'link> {
    fn is_plugin_input(&self) -> bool {
        self.0.plugin
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        assert!(self.0.library.is_none(), "conditional alias facts already belong to the seed");
        self.0.extraction_view()
    }
}

fn library_image(reference_first: Option<bool>) -> Vec<u8> {
    let strings = b"\0hook\0missing\0";
    let count = if reference_first.is_some() { 3 } else { 2 };
    let symtab = 336;
    let text = symtab + count * 24;
    let mut data = vec![0; text + 1];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    data[16..18].copy_from_slice(&3u16.to_le_bytes());
    data[18..20].copy_from_slice(&62u16.to_le_bytes());
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[40..48].copy_from_slice(&64u64.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data[58..60].copy_from_slice(&64u16.to_le_bytes());
    data[60..62].copy_from_slice(&4u16.to_le_bytes());
    data[320..320 + strings.len()].copy_from_slice(strings);
    data[text] = 0xc3;
    for (section, kind, flags, offset, size, link, entry) in [
        (1, 3u32, 0u64, 320, strings.len(), 0u32, 0u64),
        (2, 11, 2, symtab, count * 24, 1, 24),
        (3, 1, 6, text, 1, 0, 0),
    ] {
        let at = 64 + section * 64;
        data[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        data[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
        data[at + 24..at + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        data[at + 32..at + 40].copy_from_slice(&(size as u64).to_le_bytes());
        data[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        data[at + 48..at + 56].copy_from_slice(&1u64.to_le_bytes());
        data[at + 56..at + 64].copy_from_slice(&entry.to_le_bytes());
    }
    let definition = if reference_first == Some(true) { 2 } else { 1 };
    let at = symtab + definition * 24;
    data[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
    data[at + 4] = 0x12;
    data[at + 6..at + 8].copy_from_slice(&3u16.to_le_bytes());
    data[at + 16..at + 24].copy_from_slice(&1u64.to_le_bytes());
    if reference_first.is_some() {
        let at = symtab + (3 - definition) * 24;
        data[at..at + 4].copy_from_slice(&6u32.to_le_bytes());
        data[at + 4] = 0x10;
    }
    data
}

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
