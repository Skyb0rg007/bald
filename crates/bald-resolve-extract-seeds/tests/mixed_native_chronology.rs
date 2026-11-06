use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_seeds::collect_eager_seeds;
use bald_resolve_extract_shadows::common_names::Names;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::build_lazy_table;
use bald_resolve_types::{name_confirm, name_hash};

fn reference_image() -> Vec<u8> {
    let mut bytes = vec![0; 312];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 1u16), (18, 62), (52, 64), (58, 64), (60, 3)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[256..262].copy_from_slice(b"\0hook\0");
    for (section, kind, offset, size, link, info, entry) in
        [(1, 3u32, 256u64, 6u64, 0u32, 0u32, 0u64), (2, 2, 264, 48, 1, 1, 24)]
    {
        let at = 64 + section * 64;
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        bytes[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        bytes[at + 44..at + 48].copy_from_slice(&info.to_le_bytes());
        bytes[at + 48..at + 56].copy_from_slice(&1u64.to_le_bytes());
        bytes[at + 56..at + 64].copy_from_slice(&entry.to_le_bytes());
    }
    bytes[288..292].copy_from_slice(&1u32.to_le_bytes());
    bytes[292] = 0x10;
    bytes
}

struct Summary<'a> {
    symbols: &'a [LazySym<'a>],
    metadata: &'a [GsymMeta],
    rank: u32,
    read_until: u32,
    plugin: bool,
    lazy: bool,
}
impl<'a> ExtractionInput<'a> for Summary<'a> {
    fn rank(&self) -> u32 {
        self.rank
    }
    fn read_until(&self) -> u32 {
        self.read_until
    }
    fn is_plugin_input(&self) -> bool {
        self.plugin
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary {
            name: "lib.a(input)",
            data: &[],
            syms: self.symbols,
            meta: self.metadata,
            lazy: self.lazy,
        }
    }
}

#[test]
fn eager_mixed_native_references_keep_the_original_archive_frontier() {
    for (plugin, mixed, forward, grouped, rescan, wrapped) in [
        (false, false, false, false, false, false),
        (true, false, false, false, false, false),
        (true, true, false, false, false, false),
        (true, true, true, false, false, false),
        (true, true, false, true, false, false),
        (true, true, false, false, true, false),
        (true, true, false, false, false, true),
    ] {
        let storage = LinkStorage::new();
        let keys = storage.name_hash().keys();
        let reference_name = if wrapped { b"original".as_slice() } else { b"hook" };
        let row = |name: &[u8], flags| GsymMeta {
            len: name.len() as u32,
            flags,
            h: name_hash(name),
            c: name_confirm(keys, name),
        };
        let references = [LazySym::StrongUndef(reference_name)];
        let metadata = [row(reference_name, if mixed { GsymMeta::NATIVE_PLUGIN_SUMMARY } else { 0 })];
        let definitions = [LazySym::StrongDef(b"hook")];
        let defined = [row(b"hook", 0)];
        let mut files = [
            Summary {
                symbols: &definitions,
                metadata: &defined,
                rank: if forward { 6 } else { 2 },
                read_until: if rescan { u32::MAX } else { 0 },
                plugin: false,
                lazy: true,
            },
            Summary {
                symbols: &references,
                metadata: &metadata,
                rank: if grouped { 2 } else { 4 },
                read_until: 0,
                plugin,
                lazy: false,
            },
        ];
        let mut lazy_metadata = [(&defined[..], 1), (&[][..], 0)];
        if forward {
            files.swap(0, 1);
            lazy_metadata.swap(0, 1);
        }
        let table = build_lazy_table(keys, &files, &lazy_metadata);
        let rename = |name: &[u8]| (wrapped && name == b"original").then_some(b"hook".as_slice());
        let seeds = collect_eager_seeds(keys, &files, &table, &rename, wrapped, false, (None, &Names::default()));
        let queue = &seeds[usize::from(!forward)].queue;
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].blocked, plugin && !forward && !grouped && !rescan);
    }
}

#[test]
fn materialized_native_payload_does_not_reopen_a_passed_archive() {
    for (marked, lld, forward, group, rescan) in [
        (false, false, false, false, false),
        (true, false, false, false, false),
        (true, false, false, false, true),
        (true, false, true, false, false),
        (true, false, false, true, false),
        (true, true, false, false, false),
    ] {
        let storage = LinkStorage::new();
        let keys = storage.name_hash().keys();
        let bytes = reference_image();
        let reference = parse_object(&storage, "payload.o", &bytes).unwrap();
        reference.origin = reference.origin.with_rank(if group { 2 } else { 4 });
        if marked {
            let mut metadata = reference.gsym_meta.to_vec();
            metadata[0].flags |= GsymMeta::NATIVE_PLUGIN_OBJECT;
            reference.gsym_meta = storage.retain(metadata).as_slice();
        }
        let defined = [GsymMeta { len: 4, flags: 0, h: name_hash(b"hook"), c: name_confirm(keys, b"hook") }];
        let symbols = [LazySym::StrongDef(b"hook")];
        let provider = MemberUnit {
            name: "lib.a(hook.o)",
            data: &[],
            archive_name_len: 5,
            rank: if forward { 6 } else { 2 },
            read_until: if rescan { u32::MAX } else { 0 }.into(),
            grouped: group.into(),
            has_deplibs: false,
            syms: &symbols,
            meta: &defined,
        };
        let mut files = [LoadedFile::Lazy(&provider), LoadedFile::Eager(reference)];
        let mut metadata = [(&defined[..], 1), (&[][..], 0)];
        if forward {
            files.swap(0, 1);
            metadata.swap(0, 1);
        }
        let mut table = build_lazy_table(keys, &files, &metadata);
        if lld {
            table.choose_as_lld();
        }
        let seeds = collect_eager_seeds(keys, &files, &table, &|_| None, false, false, (None, &Names::default()));
        let queue = &seeds[usize::from(!forward)].queue;
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].blocked, marked && !lld && !forward && !group);
        assert!(!queue[0].local, "native default visibility is preserved");
    }
}
