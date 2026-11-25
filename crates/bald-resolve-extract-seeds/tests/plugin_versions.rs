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
fn fresh_retention_reuses_first_read_only_outside_groups() {
    use bald_resolve_extract_demand::first_read_libraries;
    for grouped in [false, true] {
        for versioned in [false, true] {
            for plugin in [false, true] {
                for weak in [false, true] {
                    for early in [false, true] {
                        let storage = LinkStorage::new();
                        let keys = storage.name_hash().keys();
                        let image = library_image(None);
                        let mut library =
                            SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
                        library.grouped = grouped;
                        let mut definition = *library.defs[b"hook".as_slice()];
                        definition.version = versioned.then_some(b"V".as_slice());
                        library.defs.map_mut().insert(b"hook", &definition);
                        let symbols = [if weak { LazySym::WeakUndef(b"hook") } else { LazySym::StrongUndef(b"hook") }];
                        let metadata =
                            [GsymMeta { len: 4, flags: 0, h: name_hash(b"hook"), c: name_confirm(keys, b"hook") }];
                        let files: Vec<_> = (0..3)
                            .map(|index| Input {
                                library: (index == 1).then_some(&library),
                                symbols: if index == if early { 0 } else { 2 } { &symbols } else { &[] },
                                metadata: if index == if early { 0 } else { 2 } { &metadata } else { &[] },
                                plugin,
                                lazy: false,
                            })
                            .collect();
                        let first = first_read_libraries(keys, &files, &[1], &[true; 3], &mut None);
                        let initial = as_needed_libraries_demanded(keys, &files, &[1], &[true; 3], &mut None);
                        let demanded = !weak && (!plugin || !versioned);
                        assert_eq!(first, [early && demanded]);
                        assert_eq!(initial, [(early || grouped) && demanded]);
                        if !grouped {
                            assert_eq!(initial, first, "an ungrouped fresh query is the original-read proof");
                        }
                        if grouped && !early && demanded {
                            assert_ne!(initial, first, "a later group referrer must not become a first-read keeper");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn definitions_only_groups_reuse_actual_first_read_answers() {
    use bald_resolve_extract_demand::first_read_libraries;
    use bald_resolve_extract_types::demand::distinct_group_reads;
    struct Ranked<'a>(Input<'a>, u32);
    impl<'a> ExtractionInput<'a> for Ranked<'a> {
        fn rank(&self) -> u32 {
            self.1
        }
        fn is_plugin_input(&self) -> bool {
            self.0.plugin
        }
        fn extraction_view(&self) -> ExtractionView<'_, 'a> {
            self.0.extraction_view()
        }
    }
    for grouped in [false, true] {
        for same_rank in [false, true] {
            for live in [false, true] {
                for early in [false, true] {
                    for versioned in [false, true] {
                        // DSO definitions, weak/strong DSO refs, native/IR refs,
                        // native definitions, and an opaque/empty IR summary.
                        for suffix in 0..7 {
                            let storage = LinkStorage::new();
                            let keys = storage.name_hash().keys();
                            let image = library_image(None);
                            let mut provider =
                                SharedObject::parse(&storage, "p.so".into(), "p.so", &image, true).unwrap();
                            provider.grouped = grouped;
                            let mut definition = *provider.defs[b"hook".as_slice()];
                            definition.version = versioned.then_some(b"V".as_slice());
                            provider.defs.map_mut().insert(b"hook", &definition);
                            let mut later =
                                SharedObject::parse(&storage, "later.so".into(), "later.so", &image, false).unwrap();
                            if suffix == 1 || suffix == 2 {
                                later.refs.push(bald_dynamic::DsoRef {
                                    variant_cc: false,
                                    name: b"hook",
                                    kind: if suffix == 1 {
                                        bald_dynamic::DsoRefKind::Weak
                                    } else {
                                        bald_dynamic::DsoRefKind::Strong
                                    },
                                    sym_type: 2,
                                    versioned: false,
                                    symbol_index: 0,
                                });
                            }
                            let undefined = [LazySym::StrongUndef(b"hook")];
                            let defined = [LazySym::StrongDef(b"hook")];
                            let metadata =
                                [GsymMeta { len: 4, flags: 0, h: name_hash(b"hook"), c: name_confirm(keys, b"hook") }];
                            let files = [
                                Ranked(
                                    Input {
                                        library: None,
                                        symbols: if early { &undefined } else { &[] },
                                        metadata: if early { &metadata } else { &[] },
                                        plugin: false,
                                        lazy: false,
                                    },
                                    0,
                                ),
                                Ranked(
                                    Input {
                                        library: Some(&provider),
                                        symbols: &[],
                                        metadata: &[],
                                        plugin: false,
                                        lazy: false,
                                    },
                                    1,
                                ),
                                Ranked(
                                    Input {
                                        library: (suffix < 3).then_some(&later),
                                        symbols: match suffix {
                                            3 | 4 => &undefined,
                                            5 => &defined,
                                            _ => &[],
                                        },
                                        metadata: if (3..6).contains(&suffix) { &metadata } else { &[] },
                                        plugin: suffix == 4 || suffix == 6,
                                        lazy: false,
                                    },
                                    if same_rank { 1 } else { 2 },
                                ),
                            ];
                            let mask = [true, true, live];
                            let needs_first = distinct_group_reads(&files, &mask);
                            assert_eq!(needs_first, grouped && same_rank && (suffix == 2 || suffix >= 3 && live));
                            let first = first_read_libraries(keys, &files, &[1], &mask, &mut None);
                            let initial = as_needed_libraries_demanded(keys, &files, &[1], &mask, &mut None);
                            if !needs_first {
                                assert_eq!(
                                    initial, first,
                                    "group={grouped}/rank={same_rank}/live={live}/early={early}/version={versioned}/suffix={suffix}"
                                );
                            }
                            if grouped && same_rank && !early && (suffix == 2 || suffix == 3 && live) {
                                assert_eq!(first, [false]);
                                assert_eq!(initial, [true], "later live/strong group demand must use separate proof");
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn default_version_alias_distinguishes_native_ir_and_explicit_version_references() {
    for versioned in [false, true] {
        for plugin in [false, true] {
            for explicit in [false, true] {
                let storage = LinkStorage::new();
                let image = library_image(None);
                let mut library =
                    SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
                let mut symbol = *library.defs[b"hook".as_slice()];
                symbol.version = versioned.then_some(b"V".as_slice());
                let versioned_symbol = symbol;
                library.defs.map_mut().insert(b"hook", &versioned_symbol);
                library.defs.map_mut().insert(b"hook@V", &versioned_symbol);
                let name = if explicit { b"hook@V".as_slice() } else { b"hook" };
                let symbols = [LazySym::StrongUndef(name)];
                let metadata = [GsymMeta {
                    len: name.len() as u32,
                    flags: 0,
                    h: name_hash(name),
                    c: name_confirm(storage.name_hash().keys(), name),
                }];
                let files = [
                    Input { library: None, symbols: &symbols, metadata: &metadata, plugin, lazy: false },
                    Input { library: Some(&library), symbols: &[], metadata: &[], plugin: false, lazy: false },
                ];
                let actual =
                    as_needed_libraries_demanded(storage.name_hash().keys(), &files, &[1], &[true; 2], &mut None);
                assert_eq!(actual, [!plugin || !versioned || explicit], "{versioned}/{plugin}/{explicit}");
            }
        }
    }
}

#[test]
fn version_alias_only_defers_unneeded_plugin_archive_shadows() {
    use bald_resolve_extract_queue::QueueEntry;
    use bald_resolve_extract_seeds::{collect_eager_seeds, shadows::dso_shadows};
    use bald_resolve_extract_shadows::common_names::Names;
    use bald_resolve_lazy_table::build_lazy_table;
    for versioned in [false, true] {
        for plugin in [false, true] {
            let storage = LinkStorage::new();
            let keys = storage.name_hash().keys();
            let image = library_image(None);
            let mut library = SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
            let mut symbol = *library.defs[b"hook".as_slice()];
            symbol.version = versioned.then_some(b"V".as_slice());
            let versioned_symbol = symbol;
            library.defs.map_mut().insert(b"hook", &versioned_symbol);
            let references = [LazySym::StrongUndef(b"hook")];
            let definitions = [LazySym::StrongDef(b"hook")];
            let metadata = [GsymMeta { len: 4, flags: 0, h: name_hash(b"hook"), c: name_confirm(keys, b"hook") }];
            let files = [
                Input { library: None, symbols: &references, metadata: &metadata, plugin, lazy: false },
                Input { library: Some(&library), symbols: &[], metadata: &[], plugin: false, lazy: false },
                Input { library: None, symbols: &definitions, metadata: &metadata, plugin: false, lazy: true },
            ];
            let table = build_lazy_table(keys, &files, &[(&[], 0), (&[], 0), (&metadata, 1)]);
            let seeds = collect_eager_seeds(keys, &files, &table, &|_| None, false, false, (None, &Names::default()));
            let seeded: Vec<_> = files.iter().map(Seeded).collect();
            let mut shadows = dso_shadows(keys, &table, &seeded, &seeds, (0..0, &[]), &|_| None);
            assert_eq!(shadows.plugin_version_aliases.len(), usize::from(plugin && versioned));
            let entry = table.entry_by_name(keys, b"hook").unwrap();
            let reference = QueueEntry::reference_from(&table, entry, 0);
            assert_eq!(
                shadows.hides(&reference, 0, table.order(), true),
                !plugin || !versioned,
                "{versioned}/{plugin}"
            );
            shadows.plugin_version_aliases.insert((entry.key(), 1));
            assert!(!shadows.hides_plugin_reference(&reference, 1, table.order()));
            shadows.record_active(1);
            assert!(shadows.hides_plugin_reference(&reference, 1, table.order()));
        }
    }
}

#[test]
fn default_alias_policy_preserves_every_native_plugin_position_order() {
    use bald_resolve_demand_state::FirstSeen;
    let storage = LinkStorage::new();
    let image = library_image(None);
    let library = SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
    for versioned in [false, true] {
        let mut symbol = *library.defs[b"hook".as_slice()];
        symbol.version = versioned.then_some(b"V".as_slice());
        for native in [0, 3, usize::MAX] {
            let mut seen = FirstSeen { reference: vec![native], ..FirstSeen::default() };
            assert_eq!(seen.reference(0, b"hook", &symbol), native);
            for plugin in [0, 3, usize::MAX] {
                seen.plugin_reference = vec![plugin];
                assert_eq!(seen.reference(0, b"hook@V", &symbol), native.min(plugin));
                let plain = if versioned { native } else { native.min(plugin) };
                assert_eq!(seen.reference(0, b"hook", &symbol), plain, "{native}/{plugin}/{versioned}");
            }
        }
    }
}

#[test]
fn demand_boundary_distinguishes_native_plugin_and_explicit_aliases() {
    for versioned in [false, true] {
        for name in [b"hook".as_slice(), b"hook@V", b"hook@@V"] {
            for native in [Some(0), Some(2), Some(4), None] {
                for plugin in [Some(1), Some(2), Some(5), None] {
                    if native.is_some() && native == plugin {
                        continue;
                    }
                    let storage = LinkStorage::new();
                    let image = library_image(None);
                    let mut library =
                        SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
                    let mut symbol = *library.defs[b"hook".as_slice()];
                    symbol.version = versioned.then_some(b"V".as_slice());
                    library.defs.map_mut().insert(name, &symbol);
                    let symbols = [LazySym::StrongUndef(name)];
                    let metadata = [GsymMeta {
                        len: name.len() as u32,
                        flags: 0,
                        h: name_hash(name),
                        c: name_confirm(storage.name_hash().keys(), name),
                    }];
                    let files: Vec<_> = (0..6)
                        .map(|index| {
                            let refers = native == Some(index) || plugin == Some(index);
                            Input {
                                library: (index == 3).then_some(&library),
                                symbols: if refers { &symbols } else { &[] },
                                metadata: if refers { &metadata } else { &[] },
                                plugin: plugin == Some(index),
                                lazy: false,
                            }
                        })
                        .collect();
                    let actual =
                        as_needed_libraries_demanded(storage.name_hash().keys(), &files, &[3], &[true; 6], &mut None);
                    let expected = native.is_some_and(|at| at < 3)
                        || plugin.is_some_and(|at| at < 3) && (!versioned || name.contains(&b'@'));
                    assert_eq!(actual, [expected], "{versioned}/{name:?}/{native:?}/{plugin:?}");
                }
            }
        }
    }
}

#[test]
fn dependency_history_respects_each_library_first_read_and_default_alias_flags() {
    use bald_resolve_demand_state::FirstSeen;
    let storage = LinkStorage::new();
    let image = library_image(None);
    let library = SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
    let mut symbol = *library.defs[b"hook".as_slice()];
    let original = FirstSeen {
        reference: vec![usize::MAX],
        plugin_reference: vec![3],
        weak_reference: vec![(0, 4)],
        ..FirstSeen::default()
    };
    let mut dependencies = original.clone();
    dependencies.retain_ir_dependencies = true;
    assert_eq!(original.reference_at(0, b"hook", &symbol, 2, 5), usize::MAX);
    assert_eq!(original.reference_at(0, b"hook", &symbol, 5, 5), usize::MAX);
    assert_eq!(dependencies.reference_at(0, b"hook", &symbol, 2, 5), usize::MAX);
    assert_eq!(dependencies.reference_at(0, b"hook", &symbol, 5, 5), 3);
    assert!(!original.retain_ir_dependencies);
    symbol.version = Some(b"V");
    assert_eq!(dependencies.reference_at(0, b"hook", &symbol, 5, 5), usize::MAX);
    assert_eq!(dependencies.reference_at(0, b"hook@V", &symbol, 5, 5), 3);
}

#[test]
fn weak_arrival_ordering_deduplicates_and_preserves_a_library_already_kept() {
    use bald_resolve_demand_state::FirstSeen;
    let storage = LinkStorage::new();
    let image = library_image(None);
    let library = SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
    let symbol = library.defs[b"hook".as_slice()];
    let mut seen = FirstSeen {
        reference: vec![usize::MAX],
        plugin_reference: vec![1],
        weak_reference: vec![(0, 4), (0, 2), (0, 2)],
        ..FirstSeen::default()
    };
    seen.order_weak_references();
    assert_eq!(seen.weak_reference, [(0, 2), (0, 4)]);
    assert_eq!(seen.reference_at(0, b"hook", symbol, 2, 5), 1);
    assert_eq!(seen.reference_at(0, b"hook", symbol, 3, 5), usize::MAX);
    seen.plugin_reference[0] = 4;
    seen.weak_reference.push((0, 5));
    seen.order_weak_references();
    assert_eq!(seen.reference_at(0, b"hook", symbol, 3, 5), 4);
    assert_eq!(seen.reference_at(0, b"hook", symbol, 3, 6), usize::MAX);
    seen.reference[0] = 0;
    assert_eq!(seen.reference_at(0, b"hook", symbol, 3, 6), 0);
}

#[test]
fn native_weak_referrers_replace_only_prior_ir_demand_before_the_library_read() {
    use bald_resolve_extract_demand::as_needed_libraries_demanded_at_read;
    for grouped in [false, true] {
        for weak_at in [0, 2, 4] {
            for strong_at in [None, Some(0), Some(2), Some(4)] {
                if strong_at == Some(weak_at) {
                    continue;
                }
                for weak_is_ir in [false, true] {
                    let storage = LinkStorage::new();
                    let keys = storage.name_hash().keys();
                    let image = library_image(None);
                    let mut library =
                        SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
                    library.grouped = grouped;
                    let strong = [LazySym::StrongUndef(b"hook")];
                    let weak = [LazySym::WeakUndef(b"hook")];
                    let metadata =
                        [GsymMeta { len: 4, flags: 0, h: name_hash(b"hook"), c: name_confirm(keys, b"hook") }];
                    let files: Vec<_> = (0..5)
                        .map(|index| {
                            let symbols = if index == weak_at {
                                &weak[..]
                            } else if index == 1 || strong_at == Some(index) {
                                &strong[..]
                            } else {
                                &[]
                            };
                            Input {
                                library: (index == 3).then_some(&library),
                                symbols,
                                metadata: if symbols.is_empty() { &[] } else { &metadata },
                                plugin: index == 1 || weak_is_ir && index == weak_at,
                                lazy: false,
                            }
                        })
                        .collect();
                    let mut cache = None;
                    let expected = weak_at != 2 || weak_is_ir || strong_at.is_some_and(|at| at < 3);
                    assert_eq!(
                        as_needed_libraries_demanded_at_read(keys, &files, 3, &[true; 5], &mut cache),
                        expected,
                        "{weak_at}/{strong_at:?}/{weak_is_ir}"
                    );
                    assert_eq!(
                        as_needed_libraries_demanded(keys, &files, &[3], &[true; 5], &mut None),
                        [expected || grouped && strong_at == Some(4)],
                        "group rescan {grouped}/{weak_at}/{strong_at:?}/{weak_is_ir}"
                    );
                    let mut dependencies = cache.clone();
                    dependencies.as_mut().unwrap().retain_ir_dependencies();
                    assert!(as_needed_libraries_demanded_at_read(keys, &files, 3, &[true; 5], &mut dependencies));
                    assert_eq!(
                        as_needed_libraries_demanded_at_read(keys, &files, 3, &[true; 5], &mut cache),
                        expected,
                        "dependency retention must not change archive binding facts"
                    );
                    cache.as_mut().unwrap().plugin_rescan(keys, 0..0, &[], 5);
                    assert_eq!(as_needed_libraries_demanded_at_read(keys, &files, 3, &[true; 5], &mut cache), expected);
                    let scan = cache.as_mut().unwrap();
                    scan.plugin_rescan(keys, 1..2, &["hook".into()], 5);
                    let mut generated = Vec::new();
                    scan.note_summary::<true>(keys, &strong, &metadata, &mut generated);
                    scan.absorb(
                        [Vec::new(), generated, Vec::new(), Vec::new(), Vec::new()].into_iter(),
                        &[true; 5],
                        true,
                    );
                    assert!(as_needed_libraries_demanded_at_read(keys, &files, 3, &[true; 5], &mut cache));
                    let mut live = [true; 5];
                    live[weak_at] = false;
                    cache.as_mut().unwrap().prepare_group_query(&live);
                    assert!(as_needed_libraries_demanded_at_read(keys, &files, 3, &live, &mut cache));
                }
            }
        }
    }
}

#[test]
fn rescan_displaces_only_compiler_added_references_inside_generated_inputs() {
    use bald_resolve_extract_demand::as_needed_libraries_demanded_at_read;
    for original in [false, true] {
        for plugin in [false, true] {
            for (generated, library_at) in [(0, 1), (0, 4), (2, 1), (2, 4)] {
                for kind in [
                    LazySym::StrongUndef(b"hook"),
                    LazySym::Def(b"hook"),
                    LazySym::StrongDef(b"hook"),
                    LazySym::Common(b"hook"),
                ] {
                    let storage = LinkStorage::new();
                    let keys = storage.name_hash().keys();
                    let image = library_image(None);
                    let library =
                        SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
                    let symbols = [kind];
                    let reference = [LazySym::StrongUndef(b"hook")];
                    let metadata =
                        [GsymMeta { len: 4, flags: 0, h: name_hash(b"hook"), c: name_confirm(keys, b"hook") }];
                    let defining = !matches!(kind, LazySym::StrongUndef(_));
                    let files: Vec<_> = (0..5)
                        .map(|index| {
                            let syms = if index == generated {
                                &symbols[..]
                            } else if defining && index == 3 {
                                &reference[..]
                            } else {
                                &[]
                            };
                            Input {
                                library: (index == library_at).then_some(&library),
                                symbols: syms,
                                metadata: if syms.is_empty() { &[] } else { &metadata },
                                plugin: plugin && index == generated,
                                lazy: false,
                            }
                        })
                        .collect();
                    let mut cache = None;
                    assert_eq!(
                        as_needed_libraries_demanded(keys, &files, &[library_at], &[false; 5], &mut cache),
                        [false]
                    );
                    let names = if original { vec!["hook".to_owned()] } else { Vec::new() };
                    cache.as_mut().unwrap().plugin_rescan(
                        keys,
                        if plugin { generated..generated + 1 } else { 3..4 },
                        &names,
                        5,
                    );
                    // Compiler-added references occur at the rescan boundary,
                    // so they cannot retain the DSO at its original first read.
                    assert_eq!(
                        as_needed_libraries_demanded_at_read(keys, &files, library_at, &[true; 5], &mut cache),
                        !defining && generated < library_at && (!plugin || original),
                        "first read {original}/{plugin}/{generated}/{library_at}/defining={defining}"
                    );
                    // The full plugin rescan revisits DSOs after its insertion
                    // point, including compiler-added demand, but not prior DSOs.
                    let actual = as_needed_libraries_demanded(keys, &files, &[library_at], &[true; 5], &mut cache);
                    assert_eq!(
                        actual,
                        [!defining && generated < library_at],
                        "rescan {original}/{plugin}/{generated}/{library_at}/defining={defining}"
                    );
                }
            }
        }
    }
}

#[test]
fn shared_referrer_intersection_preserves_sparse_dense_aliases_and_rescans() {
    for sparse in [false, true] {
        for grouped in [false, true] {
            for name in [b"hook".as_slice(), b"hook@V", b"hook@@V"] {
                for native_definition in [false, true] {
                    for referrer_position in [Some(1), Some(4), None] {
                        for self_reference in [false, true] {
                            let storage = LinkStorage::new();
                            let keys = storage.name_hash().keys();
                            let image = library_image(None);
                            let ref_image = library_image(Some(false));
                            let mut provider =
                                SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true)
                                    .unwrap();
                            let mut referrer =
                                SharedObject::parse(&storage, "referrer.so".into(), "referrer.so", &ref_image, false)
                                    .unwrap();
                            let mut symbol = *provider.defs[b"hook".as_slice()];
                            symbol.version = Some(b"V");
                            provider.defs.map_mut().clear();
                            provider.defs.map_mut().insert(name, &symbol);
                            provider.defs.map_mut().insert(b"hook", &symbol);
                            provider.grouped = grouped;
                            referrer.defs.map_mut().clear();
                            referrer.refs[0].name = name;
                            referrer.refs[0].versioned = name.contains(&b'@');
                            // Repeated referrers must not change the kept set.
                            referrer.refs.push(referrer.refs[0]);
                            if self_reference {
                                provider.refs.push(referrer.refs[0]);
                            }
                            let noise: Vec<Vec<u8>> = (0..16).map(|n| format!("unrelated{n}").into_bytes()).collect();
                            for other in &noise {
                                if sparse {
                                    provider.defs.map_mut().insert(other, &symbol);
                                } else {
                                    let mut reference = referrer.refs[0];
                                    reference.name = other;
                                    referrer.refs.push(reference);
                                }
                            }
                            let symbols = [LazySym::StrongDef(name)];
                            let metadata = [GsymMeta {
                                len: name.len() as u32,
                                flags: 0,
                                h: name_hash(name),
                                c: name_confirm(keys, name),
                            }];
                            for remove_plain in [false, true] {
                                if remove_plain {
                                    provider.defs.map_mut().remove(b"hook".as_slice());
                                }
                                let files: Vec<_> = (0..6)
                                    .map(|index| Input {
                                        library: if index == 3 {
                                            Some(&provider)
                                        } else if referrer_position == Some(index) {
                                            Some(&referrer)
                                        } else {
                                            None
                                        },
                                        symbols: if index == 0 && native_definition { &symbols } else { &[] },
                                        metadata: if index == 0 && native_definition { &metadata } else { &[] },
                                        plugin: false,
                                        lazy: false,
                                    })
                                    .collect();
                                // A new scan after alias removal must rebuild slots;
                                // cached/restarted scans below see immutable files.
                                let mut cache = None;
                                let boundary = if grouped { 6 } else { 3 };
                                let expected = !(native_definition || remove_plain && name == b"hook")
                                    && referrer_position.is_some_and(|at| at < boundary);
                                for restart in [false, false, true] {
                                    if restart {
                                        cache = cache.as_ref().map(bald_resolve_extract_demand::DemandScan::restarted);
                                    }
                                    assert_eq!(
                                        as_needed_libraries_demanded(keys, &files, &[3], &[true; 6], &mut cache),
                                        [expected],
                                        "sparse={sparse}/group={grouped}/{name:?}/native={native_definition}/ref={referrer_position:?}/self={self_reference}/removed={remove_plain}/restart={restart}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn ir_provider_settles_dependency_only_demand_after_native_weak_replacement() {
    for ir_provider in [false, true] {
        let storage = LinkStorage::new();
        let keys = storage.name_hash().keys();
        let image = library_image(None);
        let library = SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
        let strong = [LazySym::StrongUndef(b"hook")];
        let weak = [LazySym::WeakUndef(b"hook")];
        let definition = [LazySym::StrongDef(b"hook")];
        let metadata = [GsymMeta { len: 4, flags: 0, h: name_hash(b"hook"), c: name_confirm(keys, b"hook") }];
        let files: Vec<_> = (0..5)
            .map(|index| {
                let symbols = match index {
                    0 => &strong[..],
                    1 => &weak[..],
                    4 => &definition[..],
                    _ => &[],
                };
                Input {
                    library: (index == 2).then_some(&library),
                    symbols,
                    metadata: if symbols.is_empty() { &[] } else { &metadata },
                    plugin: index == 0 || index == 4 && ir_provider,
                    lazy: false,
                }
            })
            .collect();
        let mut scan = None;
        assert_eq!(as_needed_libraries_demanded(keys, &files, &[2], &[true; 5], &mut scan), [false]);
        scan.as_mut().unwrap().plugin_rescan(keys, 0..0, &[], files.len());
        assert_eq!(as_needed_libraries_demanded(keys, &files, &[2], &[true; 5], &mut scan), [false]);
        assert!(scan.as_mut().unwrap().retain_ir_dependencies());
        assert_eq!(as_needed_libraries_demanded(keys, &files, &[2], &[true; 5], &mut scan), [!ir_provider]);
    }
}

#[test]
fn ir_default_version_definitions_answer_plain_demand_before_a_library() {
    for default in [false, true] {
        for weak in [false, true] {
            let storage = LinkStorage::new();
            let keys = storage.name_hash().keys();
            let image = library_image(None);
            let library = SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
            let name = if default { b"hook@@V".as_slice() } else { b"hook@V".as_slice() };
            let reference = [LazySym::StrongUndef(b"hook")];
            let definition = [if weak { LazySym::Def(name) } else { LazySym::StrongDef(name) }];
            let reference_meta = [GsymMeta { len: 4, flags: 0, h: name_hash(b"hook"), c: name_confirm(keys, b"hook") }];
            let definition_meta = [GsymMeta {
                len: name.len() as u32,
                flags: if default { GsymMeta::DEFAULT_VERSION } else { 0 },
                h: name_hash(name),
                c: name_confirm(keys, name),
            }];
            let files = [
                Input { library: None, symbols: &reference, metadata: &reference_meta, plugin: false, lazy: false },
                Input { library: None, symbols: &definition, metadata: &definition_meta, plugin: true, lazy: false },
                Input { library: Some(&library), symbols: &[], metadata: &[], plugin: false, lazy: false },
            ];
            let mut cache = None;
            assert_eq!(as_needed_libraries_demanded(keys, &files, &[2], &[true; 3], &mut cache), [!default]);
            let mut hits = Vec::new();
            cache.as_ref().unwrap().note_summary::<true>(keys, &definition, &definition_meta, &mut hits);
            assert_eq!(hits.len(), usize::from(default), "the cached seed scan uses the same alias facts");
        }
    }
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
