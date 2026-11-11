use bald_dynamic::{DsoRef, DsoRefKind, SharedObject};
use bald_input_name::name_confirm;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_seeds::collect_eager_seeds;
use bald_resolve_extract_shadows::common_names::Names;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::build_lazy_table;
use bald_resolve_types::name_hash;
enum Input<'a> {
    Summary { symbols: &'a [LazySym<'a>], metadata: &'a [GsymMeta], rank: u32, lazy: bool },
    Rescanned { symbols: &'a [LazySym<'a>], metadata: &'a [GsymMeta], rank: u32, lazy: bool },
    Library(&'a SharedObject<'a>),
}
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn rank(&self) -> u32 {
        match self {
            Self::Summary { rank, .. } | Self::Rescanned { rank, .. } => *rank,
            Self::Library(dso) => dso.rank,
        }
    }
    fn read_until(&self) -> u32 {
        if matches!(self, Self::Rescanned { .. }) { u32::MAX } else { self.rank() }
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        match self {
            Self::Summary { symbols, metadata, lazy, .. } | Self::Rescanned { symbols, metadata, lazy, .. } => {
                ExtractionView::Summary { name: "input", data: &[], syms: symbols, meta: metadata, lazy: *lazy }
            }
            Self::Library(dso) => ExtractionView::Dso(dso),
        }
    }
}
#[test]
fn lld_weak_then_lazy_then_dso_uses_original_input_rank_after_repacking() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let mut image = [0u8; 64];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    image[16..18].copy_from_slice(&3u16.to_le_bytes());
    image[18..20].copy_from_slice(&62u16.to_le_bytes());
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[52..54].copy_from_slice(&64u16.to_le_bytes());
    image[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut library = SharedObject::parse(&storage, "library.so".into(), "library.so", &image, false).unwrap();
    library.refs.push(DsoRef {
        symbol_index: 0,
        name: b"hook",
        kind: DsoRefKind::Strong,
        versioned: false,
        variant_cc: false,
        sym_type: 2,
    });
    let weak = [LazySym::WeakUndef(b"hook")];
    let strong = [LazySym::StrongDef(b"hook")];
    let metadata = [GsymMeta { h: name_hash(b"hook"), c: name_confirm(keys, b"hook"), len: 4, flags: 0 }];
    for dso_rank in [3, 6] {
        library.rank = dso_rank;
        for repacked in [false, true] {
            let w = Input::Summary { symbols: &weak, metadata: &metadata, rank: 2, lazy: false };
            let s = Input::Summary { symbols: &strong, metadata: &metadata, rank: 4, lazy: true };
            let d = Input::Library(&library);
            let (files, library_index, lazy_metadata) = if repacked {
                ([d, s, w], 0, [(&[][..], 0), (&metadata[..], 1), (&[][..], 0)])
            } else {
                ([w, d, s], 1, [(&[][..], 0), (&[][..], 0), (&metadata[..], 1)])
            };
            let mut table = build_lazy_table(keys, &files, &lazy_metadata);
            table.choose_as_lld();
            let seeds = collect_eager_seeds(keys, &files, &table, &|_| None, false, true, (None, &Names::default()));
            assert_eq!(seeds[library_index].queue.len(), usize::from(dso_rank > 4), "{dso_rank}/{repacked}");
        }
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
fn definition_only_dso_uses_input_boundary_and_real_references_keep_dynsym_order() {
    for reference_first in [None, Some(false), Some(true)] {
        let storage = LinkStorage::new();
        let keys = storage.name_hash().keys();
        let image = library_image(reference_first);
        let mut library = SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, false).unwrap();
        // DT_NEEDED by itself adds a later input, not an intra-dynsym observer.
        library.needed.push(b"dependency.so");
        assert!(library.defs.contains_key(b"hook".as_slice()));
        assert_eq!(library.refs.len(), usize::from(reference_first.is_some()));
        let syms = [LazySym::StrongDef(b"hook"), LazySym::StrongDef(b"missing")];
        let metadata: Vec<_> = [b"hook".as_slice(), b"missing"]
            .into_iter()
            .map(|name| GsymMeta { h: name_hash(name), c: name_confirm(keys, name), len: name.len() as u32, flags: 0 })
            .collect();
        for library_first in [false, true] {
            let member = Input::Summary { symbols: &syms, metadata: &metadata, rank: 1, lazy: true };
            let dso = Input::Library(&library);
            let (files, index, lazy_metadata) = if library_first {
                ([dso, member], 0, [(&[][..], 0), (&metadata[..], 2)])
            } else {
                ([member, dso], 1, [(&metadata[..], 2), (&[][..], 0)])
            };
            let mut table = build_lazy_table(keys, &files, &lazy_metadata);
            table.choose_as_lld();
            let seeds = collect_eager_seeds(keys, &files, &table, &|_| None, false, true, (None, &Names::default()));
            let seed = &seeds[index];
            if let Some(first) = reference_first {
                let mut events: Vec<_> = seed.ordered_dso.iter().map(|s| s.read_at(index)).collect();
                events.sort_by_key(bald_resolve_extract_queue::ReadDefinition::point);
                assert_eq!(events.len(), 2);
                assert_eq!(events[0].reference, first);
                assert_eq!(events[1].reference, !first);
                assert_eq!((events[0].symbol, events[1].symbol), (1, 2));
                assert!(seed.definitions.is_empty());
                assert!(seed.shadows.is_empty());
            } else {
                assert!(seed.ordered_dso.is_empty());
                assert!(seed.queue.is_empty());
                assert_eq!(seed.definitions.len(), usize::from(library_first));
                assert_eq!(seed.shadows.len(), usize::from(!library_first));
                assert!(seed.codegen_shadows.is_empty());
            }
        }
    }
}

#[test]
fn original_ir_history_blocks_only_named_lazy_demands_and_shared_strength() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let image = library_image(None);
    let mut library = SharedObject::parse(&storage, "plugin.so".into(), "plugin.so", &image, false).unwrap();
    library.refs.push(DsoRef {
        symbol_index: 1,
        name: b"target",
        kind: DsoRefKind::Strong,
        versioned: false,
        variant_cc: false,
        sym_type: 2,
    });
    let providers = [LazySym::Common(b"target"), LazySym::StrongDef(b"helper"), LazySym::StrongDef(b"target@V")];
    let generated =
        [LazySym::StrongUndef(b"target"), LazySym::StrongUndef(b"helper"), LazySym::StrongUndef(b"target@V")];
    let names: [&[u8]; 3] = [b"target", b"helper", b"target@V"];
    let metadata: Vec<_> = names
        .iter()
        .map(|name| GsymMeta { h: name_hash(name), c: name_confirm(keys, name), len: name.len() as u32, flags: 0 })
        .collect();
    let files = [
        Input::Library(&library),
        Input::Rescanned { symbols: &providers, metadata: &metadata, rank: 2, lazy: true },
        Input::Summary { symbols: &generated, metadata: &metadata, rank: 3, lazy: false },
    ];
    let mut table = build_lazy_table(keys, &files, &[(&[][..], 0), (&metadata, 3), (&[][..], 0)]);
    table.choose_as_lld();
    for (definitions, weak, shared) in [
        (vec![(b"target".to_vec(), 2)], vec![], vec![]),
        (vec![], vec![b"target".to_vec()], vec![]),
        (vec![], vec![], vec![b"target".to_vec()]),
        (vec![(b"target".to_vec(), 0)], vec![], vec![b"target".to_vec()]),
        (vec![(b"absent".to_vec(), 0)], vec![b"absent@V".to_vec()], vec![]),
    ] {
        let mut seeds = collect_eager_seeds(keys, &files, &table, &|_| None, false, true, (None, &Names::default()));
        assert!(seeds[0].names.contains(&b"target".as_slice()));
        let history =
            bald_resolve_extract_seeds::original::preserve(keys, &table, &mut seeds, &definitions, &weak, &shared);
        let mut shadows = bald_resolve_extract_shadows::DsoShadows::default();
        shadows.original_ir = history;
        for name in names {
            let target = table.entry_by_name(keys, name).unwrap();
            let root = bald_resolve_extract_queue::QueueEntry::new(&table, target, false);
            assert_eq!(
                shadows.hides_root(&root, table.order()),
                definitions.iter().any(|(defined, _)| defined.as_slice() == name)
                    || shared.iter().any(|n| n.as_slice() == name),
                "only a settled definition suppresses the command-line root {name:?}"
            );
        }
        let blocks = definitions.iter().any(|(name, _)| name == b"target")
            || !weak.is_empty() && weak[0] == b"target"
            || shared.iter().any(|n| n == b"target");
        assert_eq!(seeds[0].names.contains(&b"target".as_slice()), !blocks);
        assert_eq!(
            seeds[2].names.contains(&b"target".as_slice()),
            definitions.iter().all(|(name, _)| name != b"target")
        );
        assert!(seeds[2].names.contains(&b"helper".as_slice()));
        assert!(seeds[2].names.contains(&b"target@V".as_slice()));
        for seed in seeds {
            assert_eq!(seed.names.len(), seed.queue.len());
        }
    }
}

#[test]
fn shared_ir_settlement_releases_actual_native_demand_only_for_scheduled_rescans() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let target = [LazySym::StrongDef(b"target")];
    let reference = [LazySym::StrongUndef(b"target")];
    let metadata = [GsymMeta { h: name_hash(b"target"), c: name_confirm(keys, b"target"), len: 6, flags: 0 }];
    for rescan in [false, true] {
        let archive = if rescan {
            Input::Rescanned { symbols: &target, metadata: &metadata, rank: 2, lazy: true }
        } else {
            Input::Summary { symbols: &target, metadata: &metadata, rank: 2, lazy: true }
        };
        let files = [archive, Input::Summary { symbols: &reference, metadata: &metadata, rank: 3, lazy: false }];
        let table = build_lazy_table(keys, &files, &[(&metadata[..], 1), (&[][..], 0)]);
        let mut seeds = collect_eager_seeds(keys, &files, &table, &|_| None, false, true, (None, &Names::default()));
        assert_eq!(seeds[1].queue.len(), 1);
        let history =
            bald_resolve_extract_seeds::original::preserve(keys, &table, &mut seeds, &[], &[], &[b"target".to_vec()]);
        assert_eq!(seeds[1].queue.len(), usize::from(rescan));
        assert_eq!(seeds[1].names.len(), seeds[1].queue.len());
        assert_eq!(*history.values().next().unwrap(), 4, "original hints remain settled in either mode");
    }
}

#[test]
fn gnu_shared_ir_settlement_cannot_extract_a_common_only_member() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let reference = [LazySym::StrongUndef(b"target")];
    let metadata = [GsymMeta { h: name_hash(b"target"), c: name_confirm(keys, b"target"), len: 6, flags: 0 }];
    for provider in [LazySym::Common(b"target"), LazySym::Def(b"target"), LazySym::StrongDef(b"target")] {
        let symbols = [provider];
        let files = [
            Input::Rescanned { symbols: &symbols, metadata: &metadata, rank: 2, lazy: true },
            Input::Summary { symbols: &reference, metadata: &metadata, rank: 3, lazy: false },
        ];
        let table = build_lazy_table(keys, &files, &[(&metadata[..], 1), (&[][..], 0)]);
        let mut seeds = collect_eager_seeds(keys, &files, &table, &|_| None, false, true, (None, &Names::default()));
        bald_resolve_extract_seeds::original::preserve(keys, &table, &mut seeds, &[], &[], &[b"target".to_vec()]);
        assert_eq!(seeds[1].queue.len(), usize::from(matches!(provider, LazySym::StrongDef(_))));
        assert_eq!(seeds[1].names.len(), seeds[1].queue.len());
    }
}

#[test]
fn generated_local_reference_outlives_original_shared_settlement() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let reference = [LazySym::StrongUndef(b"target")];
    let metadata = [GsymMeta { h: name_hash(b"target"), c: name_confirm(keys, b"target"), len: 6, flags: 0 }];
    for provider in [LazySym::Common(b"target"), LazySym::Def(b"target"), LazySym::StrongDef(b"target")] {
        for regular in [false, true] {
            let local = [GsymMeta { flags: GsymMeta::LOCAL_REFERENCE, ..metadata[0] }];
            let symbols = [provider];
            let files = [
                Input::Rescanned { symbols: &symbols, metadata: &metadata, rank: 2, lazy: true },
                Input::Summary { symbols: &reference, metadata: &local, rank: 3, lazy: false },
            ];
            let table = build_lazy_table(keys, &files, &[(&metadata[..], 1), (&[][..], 0)]);
            let mut seeds =
                collect_eager_seeds(keys, &files, &table, &|_| None, false, true, (None, &Names::default()));
            assert_eq!(seeds[1].queue.len(), 1);
            assert!(seeds[1].queue[0].local);
            let definitions = if regular { vec![(b"target".to_vec(), 0)] } else { Vec::new() };
            // GCC can report a default-visible IR declaration, then emit an
            // undefined protected ELF reference. A DSO cannot settle that
            // newly visible constraint, even when the archive's def is weak.
            bald_resolve_extract_seeds::original::preserve(
                keys,
                &table,
                &mut seeds,
                &definitions,
                &[],
                &[b"target".to_vec()],
            );
            assert_eq!(seeds[1].queue.len(), usize::from(!regular));
            assert_eq!(seeds[1].names.len(), seeds[1].queue.len());
        }
    }
}

#[test]
fn needed_reload_reopens_only_the_named_dso_and_preserves_its_runtime_definitions() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let image = library_image(None);
    let first = SharedObject::parse(&storage, "first.so".into(), "first.so", &image, false).unwrap();
    let duplicate = SharedObject::parse(&storage, "duplicate.so".into(), "duplicate.so", &image, false).unwrap();
    let symbols = [LazySym::StrongDef(b"hook")];
    let metadata = [GsymMeta { h: name_hash(b"hook"), c: name_confirm(keys, b"hook"), len: 4, flags: 0 }];
    let files = [
        Input::Library(&first),
        Input::Library(&duplicate),
        Input::Rescanned { symbols: &symbols, metadata: &metadata, rank: 3, lazy: true },
    ];
    let table = build_lazy_table(keys, &files, &[(&[][..], 0), (&[][..], 0), (&metadata[..], 1)]);
    let mut seeds = collect_eager_seeds(keys, &files, &table, &|_| None, false, false, (None, &Names::default()));
    assert_eq!(seeds[0].definitions.len(), 1);
    assert_eq!(seeds[1].definitions.len(), 1);
    bald_resolve_extract_seeds::original::reopen(
        keys,
        &table,
        &files,
        &mut seeds,
        &[(b"hook".to_vec(), "duplicate.so".to_string())],
    );
    assert_eq!(seeds[0].definitions.len(), 1);
    assert!(seeds[1].definitions.is_empty());
    assert!(duplicate.defs.contains_key(b"hook".as_slice()));
}
