use bald_dynamic::SharedObject;
use bald_input_name::name_bytes_hash;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym, LtoUnit, RawInput};
use bald_resolve_extract::{select_raw_recorded, select_raw_recorded_with_catalog};
use bald_resolve_extract_demand::{
    DemandScan, as_needed_libraries_demanded, as_needed_libraries_demanded_at_read, at_read_with_kept,
};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView, Roots};
use bald_resolve_types::name_confirm;

struct Input<'a, 'link> {
    library: Option<&'a SharedObject<'link>>,
    symbols: &'link [LazySym<'link>],
    metadata: &'link [GsymMeta],
    visible: bool,
    grouped: bool,
    rank: u32,
}
impl<'link> ExtractionInput<'link> for Input<'_, 'link> {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        match self.library.filter(|_| self.visible) {
            Some(library) => ExtractionView::Dso(library),
            None => ExtractionView::Summary {
                name: "input",
                data: &[],
                syms: if self.visible { self.symbols } else { &[] },
                meta: if self.visible { self.metadata } else { &[] },
                lazy: false,
            },
        }
    }
    fn grouped(&self) -> bool {
        self.grouped
    }
    fn rank(&self) -> u32 {
        self.rank
    }
}

fn dso_image(symbols: &[LazySym<'_>]) -> Vec<u8> {
    let mut image = super::script_opening_fixture::image(symbols);
    image[16..18].copy_from_slice(&3u16.to_le_bytes());
    image[64 + 3 * 64 + 4..64 + 3 * 64 + 8].copy_from_slice(&11u32.to_le_bytes());
    image
}

#[test]
fn plugin_replay_does_not_move_shared_library_references_before_their_original_read() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let definition = dso_image(&[LazySym::StrongDef(b"value")]);
    let reference = dso_image(&[LazySym::StrongUndef(b"value")]);
    let provider = SharedObject::parse(&storage, "provider.so".into(), "provider.so", &definition, true).unwrap();
    let referrer = SharedObject::parse(&storage, "referrer.so".into(), "referrer.so", &reference, false).unwrap();
    for earlier_referrer in [false, true] {
        let input = |library| Input {
            library: Some(library),
            symbols: &[],
            metadata: &[],
            visible: true,
            grouped: false,
            rank: 0,
        };
        let inputs =
            if earlier_referrer { [input(&referrer), input(&provider)] } else { [input(&provider), input(&referrer)] };
        let library = usize::from(earlier_referrer);
        let live = [true; 2];
        let mut scan = DemandScan::for_group_libraries(keys, &inputs, &live, &mut None);
        assert_eq!(as_needed_libraries_demanded(keys, &inputs, &[library], &live, &mut scan), [earlier_referrer]);
        scan.as_mut().unwrap().plugin_rescan(keys, 0..0, &[], 2);
        assert_eq!(as_needed_libraries_demanded(keys, &inputs, &[library], &live, &mut scan), [earlier_referrer]);
    }
}

#[test]
fn native_only_references_keep_their_retained_version_provider_during_codegen_replay() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let image = dso_image(&[LazySym::StrongDef(b"value")]);
    let symbols = [LazySym::StrongUndef(b"value")];
    let metadata = [GsymMeta { h: name_bytes_hash(b"value"), c: name_confirm(keys, b"value"), len: 5, flags: 0 }];
    for (first_versioned, later_versioned) in [(false, false), (true, false), (false, true), (true, true)] {
        for original_ir in [false, true] {
            let mut first = SharedObject::parse(&storage, "first.so".into(), "first.so", &image, true).unwrap();
            let mut later = SharedObject::parse(&storage, "later.so".into(), "later.so", &image, false).unwrap();
            let mut first_symbol = *first.defs[b"value".as_slice()];
            let mut later_symbol = *later.defs[b"value".as_slice()];
            first_symbol.version = first_versioned.then_some(b"VER".as_slice());
            later_symbol.version = later_versioned.then_some(b"VER".as_slice());
            first.defs.insert(b"value", &first_symbol);
            later.defs.insert(b"value", &later_symbol);
            let input = |library, symbols, metadata| Input {
                library,
                symbols,
                metadata,
                visible: true,
                grouped: false,
                rank: 0,
            };
            let inputs = [
                input(None, &[], &[]),
                input(Some(&first), &[], &[]),
                input(None, &symbols, &metadata),
                input(Some(&later), &[], &[]),
            ];
            let live = [true; 4];
            let mut scan = DemandScan::for_group_libraries(keys, &inputs, &live, &mut None);
            let original = if original_ir { vec!["value".into()] } else { Vec::new() };
            scan.as_mut().unwrap().plugin_rescan(keys, 0..1, &original, 4);
            let expected = original_ir || !(first_versioned || later_versioned);
            assert_eq!(
                as_needed_libraries_demanded(keys, &inputs, &[1], &live, &mut scan),
                [expected],
                "first versioned={first_versioned}, later versioned={later_versioned}, original IR={original_ir}"
            );
        }
    }
}

#[test]
fn first_read_retention_proofs_match_fresh_reference_common_and_weak_queries() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let strong_image = dso_image(&[LazySym::StrongDef(b"value")]);
    let weak_image = dso_image(&[LazySym::Def(b"value")]);
    let strong = SharedObject::parse(&storage, "strong.so".into(), "strong.so", &strong_image, true).unwrap();
    let weak = SharedObject::parse(&storage, "weak.so".into(), "weak.so", &weak_image, true).unwrap();
    let metadata = [GsymMeta { h: name_bytes_hash(b"value"), c: name_confirm(keys, b"value"), len: 5, flags: 0 }];
    for (case, symbol, first, expected) in [
        ("strong reference / strong provider", LazySym::StrongUndef(b"value"), &strong, (true, false)),
        ("strong reference / weak provider", LazySym::StrongUndef(b"value"), &weak, (true, false)),
        ("COMMON / strong provider", LazySym::Common(b"value"), &strong, (true, true)),
        ("COMMON / weak provider", LazySym::Common(b"value"), &weak, (false, true)),
        ("weak reference", LazySym::WeakUndef(b"value"), &strong, (false, false)),
        ("weak definition", LazySym::Def(b"value"), &strong, (false, false)),
    ] {
        let symbols = [symbol];
        let provider = |library| Input {
            library: Some(library),
            symbols: &[],
            metadata: &[],
            visible: true,
            grouped: false,
            rank: 0,
        };
        let inputs = [
            Input { library: None, symbols: &symbols, metadata: &metadata, visible: true, grouped: false, rank: 0 },
            provider(first),
            provider(&strong),
        ];
        let live = [true; 3];
        let mut prepared = DemandScan::for_group_libraries(keys, &inputs, &live, &mut None);
        let retained = as_needed_libraries_demanded_at_read(keys, &inputs, 1, &live, &mut prepared);
        assert_eq!(retained, expected.0, "{case}: prior first-read decision");
        let proofs = if retained && !matches!(symbol, LazySym::Common(_)) { &[1][..] } else { &[] };
        let fresh = as_needed_libraries_demanded_at_read(keys, &inputs, 2, &live, &mut None);
        assert_eq!(fresh, expected.1, "{case}: original fresh decision");
        assert_eq!(
            at_read_with_kept(keys, &inputs, 2, &live, &mut prepared, proofs),
            fresh,
            "{case}: memoized decision"
        );
    }
}

#[test]
fn first_read_proofs_preserve_common_and_reference_query_order() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    for (common, reference) in [
        (b"common".as_slice(), b"reference".as_slice()),
        (b"a_common".as_slice(), b"z_reference".as_slice()),
        (b"z_common".as_slice(), b"a_reference".as_slice()),
    ] {
        let image = dso_image(&[LazySym::StrongDef(common), LazySym::StrongDef(reference)]);
        let first = SharedObject::parse(&storage, "first.so".into(), "first.so", &image, true).unwrap();
        let later = SharedObject::parse(&storage, "later.so".into(), "later.so", &image, true).unwrap();
        for reverse in [false, true] {
            let mut symbols = [LazySym::Common(common), LazySym::StrongUndef(reference)];
            let mut names = [common, reference];
            if reverse {
                symbols.reverse();
                names.reverse();
            }
            let metadata: Vec<_> = names
                .iter()
                .map(|name| GsymMeta {
                    h: name_bytes_hash(name),
                    c: name_confirm(keys, name),
                    len: name.len() as u32,
                    flags: 0,
                })
                .collect();
            let provider = |library| Input {
                library: Some(library),
                symbols: &[],
                metadata: &[],
                visible: true,
                grouped: false,
                rank: 0,
            };
            let inputs = [
                Input { library: None, symbols: &symbols, metadata: &metadata, visible: true, grouped: false, rank: 0 },
                provider(&first),
                provider(&later),
            ];
            let live = [true; 3];
            let mut prepared = DemandScan::for_group_libraries(keys, &inputs, &live, &mut None);
            assert!(as_needed_libraries_demanded_at_read(keys, &inputs, 1, &live, &mut prepared));
            let fresh = as_needed_libraries_demanded_at_read(keys, &inputs, 2, &live, &mut None);
            assert_eq!(
                at_read_with_kept(keys, &inputs, 2, &live, &mut prepared, &[]),
                fresh,
                "COMMON {common:?}, reference {reference:?}, reverse={reverse}: preserve materialization order"
            );
        }
    }
}

#[test]
fn common_first_reads_match_the_original_scan_with_a_singleton_dso_group() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let images = [
        dso_image(&[LazySym::StrongDef(b"x")]),
        dso_image(&[LazySym::StrongDef(b"value"), LazySym::StrongDef(b"group_event"), LazySym::StrongUndef(b"x")]),
        dso_image(&[LazySym::StrongDef(b"value"), LazySym::StrongUndef(b"y")]),
        dso_image(&[LazySym::StrongDef(b"x"), LazySym::StrongDef(b"y"), LazySym::StrongUndef(b"d_observer")]),
    ];
    let libraries: Vec<_> = images
        .iter()
        .enumerate()
        .map(|(index, image)| {
            let name = format!("library-{index}.so");
            let mut library = SharedObject::parse(&storage, name.clone(), &name, image, index != 0).unwrap();
            library.rank = index as u32 + 2;
            library
        })
        .collect();
    for native_reference in [false, true] {
        let mut regular = vec![LazySym::Common(b"value")];
        if native_reference {
            regular.push(LazySym::StrongUndef(b"x"));
        }
        let archive = [LazySym::StrongDef(b"group_event"), LazySym::StrongDef(b"d_observer")];
        let metadata = |symbols: &[LazySym<'_>]| {
            symbols
                .iter()
                .map(|symbol| {
                    let name = match symbol {
                        LazySym::StrongUndef(name) | LazySym::StrongDef(name) | LazySym::Common(name) => *name,
                        LazySym::WeakUndef(_) | LazySym::Def(_) => unreachable!(),
                    };
                    GsymMeta { h: name_bytes_hash(name), c: name_confirm(keys, name), len: name.len() as u32, flags: 0 }
                })
                .collect::<Vec<_>>()
        };
        let regular_meta = metadata(&regular);
        let archive_meta = metadata(&archive);
        let mut first_reads = vec![Input {
            library: None,
            symbols: &regular,
            metadata: &regular_meta,
            visible: true,
            grouped: false,
            rank: 1,
        }];
        first_reads.extend(libraries.iter().map(|library| Input {
            library: Some(library),
            symbols: &[],
            metadata: &[],
            visible: true,
            grouped: false,
            rank: library.rank,
        }));
        for (input, expected) in [(2, true), (3, true), (4, false)] {
            assert_eq!(
                as_needed_libraries_demanded_at_read(keys, &first_reads, input, &[true; 5], &mut None),
                expected,
                "original DSO first read {input}, native reference={native_reference}"
            );
        }
        let unit = |name, symbols, meta, lazy| LtoUnit {
            read_until: 0,
            has_object_only: false,
            grouped: false.into(),
            archive_offset: None,
            name,
            archive_name_len: if lazy { 8 } else { 0 },
            rank: if lazy { 6 } else { 1 },
            data: &[],
            syms: Some(symbols),
            meta,
            lazy,
        };
        let regular = unit("common.o", &regular, &regular_meta, false);
        let archive = unit("unused.a(member.o)", &archive, &archive_meta, true);
        let select = |grouped| {
            let mut files = vec![RawInput::Lto(&regular)];
            for (index, library) in libraries.iter().enumerate() {
                let mut library = library.clone();
                library.grouped = grouped && index == 1;
                files.push(RawInput::Dso(Box::new(library)));
            }
            files.push(RawInput::Lto(&archive));
            let original = select_raw_recorded(&storage, &files, Roots::default(), None).unwrap().unwrap();
            let mut catalog = None;
            let selected =
                select_raw_recorded_with_catalog(&storage, &files, Roots::default(), None, &mut catalog, None)
                    .unwrap()
                    .unwrap();
            assert_eq!(selected.live, original.live);
            assert_eq!(selected.order, original.order);
            assert_eq!(selected.load_at, original.load_at);
            if grouped {
                let mut transferred = catalog.expect("the grouped scan exports its library catalog").fresh_scan(&files);
                assert!(transferred.is_some(), "the actual extraction catalog must be imported");
                let libraries = [2, 3, 4];
                assert_eq!(
                    as_needed_libraries_demanded(keys, &files, &libraries, &selected.live, &mut transferred),
                    as_needed_libraries_demanded(keys, &files, &libraries, &selected.live, &mut None),
                    "the real extraction output supports a fresh COMMON query"
                );
            }
            selected
        };
        // A singleton group cannot add a later regular input to the group's
        // first-read scope. The control bypasses the grouped-query memo entirely.
        let original = select(false);
        let grouped = select(true);
        assert!(!original.live[5], "the original scan drops D and never reads d_observer");
        assert!(!grouped.live[5], "COMMON fallback must not publish D's d_observer reference");
        assert_eq!(grouped.live, original.live, "COMMON batch with native reference={native_reference}");
    }
}

#[test]
fn first_read_proofs_cannot_seed_hidden_current_or_future_libraries() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let image = dso_image(&[LazySym::StrongDef(b"value")]);
    let library = SharedObject::parse(&storage, "value.so".into(), "value.so", &image, true).unwrap();
    let provider =
        |visible| Input { library: Some(&library), symbols: &[], metadata: &[], visible, grouped: false, rank: 0 };
    let empty = [provider(true), provider(true)];
    assert!(!as_needed_libraries_demanded_at_read(keys, &empty, 0, &[true; 2], &mut None));
    assert!(!at_read_with_kept(keys, &empty, 0, &[true; 2], &mut None, &[0, 1]));
    let symbols = [LazySym::StrongUndef(b"value")];
    let metadata = [GsymMeta { h: name_bytes_hash(b"value"), c: name_confirm(keys, b"value"), len: 5, flags: 0 }];
    let inputs = [
        provider(false),
        Input { library: None, symbols: &symbols, metadata: &metadata, visible: true, grouped: false, rank: 0 },
        provider(true),
    ];
    let fresh = as_needed_libraries_demanded_at_read(keys, &inputs, 2, &[true; 3], &mut None);
    assert!(fresh, "the discarded predecessor must not suppress the later provider");
    assert_eq!(at_read_with_kept(keys, &inputs, 2, &[true; 3], &mut None, &[0, 1]), fresh);
}

#[test]
fn first_read_proofs_preserve_dt_needed_referrer_exclusions() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let first_image = dso_image(&[LazySym::StrongDef(b"value"), LazySym::StrongUndef(b"later")]);
    let later_image = dso_image(&[LazySym::StrongDef(b"later")]);
    let mut first = SharedObject::parse(&storage, "first.so".into(), "first.so", &first_image, true).unwrap();
    let mut later = SharedObject::parse(&storage, "later.so".into(), "later.so", &later_image, true).unwrap();
    later.soname = b"later.so".to_vec();
    let symbols = [LazySym::StrongUndef(b"value")];
    let metadata = [GsymMeta { h: name_bytes_hash(b"value"), c: name_confirm(keys, b"value"), len: 5, flags: 0 }];
    for needed in [false, true] {
        first.needed = if needed { vec![b"later.so"] } else { Vec::new() };
        let provider = |library| Input {
            library: Some(library),
            symbols: &[],
            metadata: &[],
            visible: true,
            grouped: false,
            rank: 0,
        };
        let inputs = [
            Input { library: None, symbols: &symbols, metadata: &metadata, visible: true, grouped: false, rank: 0 },
            provider(&first),
            provider(&later),
        ];
        assert!(as_needed_libraries_demanded_at_read(keys, &inputs, 1, &[true; 3], &mut None));
        let fresh = as_needed_libraries_demanded_at_read(keys, &inputs, 2, &[true; 3], &mut None);
        assert_eq!(fresh, !needed);
        assert_eq!(at_read_with_kept(keys, &inputs, 2, &[true; 3], &mut None, &[1]), fresh);
    }
}

#[test]
fn prepared_group_demand_matches_fresh_queries_after_visibility_and_liveness_changes() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let reference = [LazySym::StrongUndef(b"value")];
    let metadata = [GsymMeta { h: name_bytes_hash(b"value"), c: name_confirm(keys, b"value"), len: 5, flags: 0 }];
    let mut image = super::script_opening_fixture::image(&[LazySym::StrongDef(b"value")]);
    image[16..18].copy_from_slice(&3u16.to_le_bytes());
    image[64 + 3 * 64 + 4..64 + 3 * 64 + 8].copy_from_slice(&11u32.to_le_bytes());
    let library = SharedObject::parse(&storage, "first.so".into(), "first.so", &image, true).unwrap();
    let second = SharedObject::parse(&storage, "second.so".into(), "second.so", &image, true).unwrap();
    let regular =
        || Input { library: None, symbols: &reference, metadata: &metadata, visible: true, grouped: false, rank: 0 };
    let provider =
        |library| Input { library: Some(library), symbols: &[], metadata: &[], visible: true, grouped: false, rank: 0 };
    let mut inputs = [regular(), provider(&library), regular(), provider(&second)];
    let live = [true; 4];
    let mut prepared = DemandScan::for_group_libraries(keys, &inputs, &live, &mut None);
    // The earlier kept provider suppresses the later one, even when its
    // definitions came from the same complete prehashed name table.
    for (index, expected) in [(1, true), (3, false)] {
        for round in 0..3 {
            let reused = as_needed_libraries_demanded_at_read(keys, &inputs, index, &live, &mut prepared);
            let fresh = as_needed_libraries_demanded_at_read(keys, &inputs, index, &live, &mut None);
            assert_eq!(reused, fresh, "unchanged-live query {index}, round {round}");
            assert_eq!(reused, expected, "unchanged-live query {index}, round {round}");
        }
    }
    // Initial group setup can hide a discarded DSO without invalidating any
    // regular-input facts or losing that DSO's prehashed identity.
    inputs[1].visible = false;
    assert!(as_needed_libraries_demanded_at_read(keys, &inputs, 3, &live, &mut prepared));
    assert!(as_needed_libraries_demanded_at_read(keys, &inputs, 3, &live, &mut None));
    for (visible, live) in [(true, [false, true, false, true]), (false, [true; 4]), (true, [true; 4])] {
        inputs[0].visible = visible;
        inputs[2].visible = visible;
        let effective: Vec<_> = inputs.iter().zip(live).map(|(input, live)| input.visible && live).collect();
        prepared.as_mut().as_mut().unwrap().prepare_group_query(&effective);
        let reused = as_needed_libraries_demanded(keys, &inputs, &[3], &effective, &mut prepared);
        let fresh = as_needed_libraries_demanded(keys, &inputs, &[3], &effective, &mut None);
        assert_eq!(reused, fresh);
        assert_eq!(reused, [visible && live[0]]);
        let repeated = as_needed_libraries_demanded_at_read(keys, &inputs, 3, &effective, &mut prepared);
        let fresh = as_needed_libraries_demanded_at_read(keys, &inputs, 3, &effective, &mut None);
        assert_eq!(repeated, fresh, "repeated first read after visibility={visible}, live={live:?}");
    }
    // A later reference in one group may activate a DSO on its rescan but
    // must never be mistaken for demand present at the first read.
    let mut grouped_library = second.clone();
    grouped_library.grouped = true;
    let mut group = [provider(&grouped_library), regular()];
    for input in &mut group {
        input.grouped = true;
        input.rank = 2;
    }
    let mut prepared = DemandScan::for_group_libraries(keys, &group, &[true; 2], &mut None);
    assert!(!as_needed_libraries_demanded_at_read(keys, &group, 0, &[true; 2], &mut prepared));
    prepared.as_mut().as_mut().unwrap().prepare_group_query(&[true; 2]);
    assert_eq!(as_needed_libraries_demanded(keys, &group, &[0], &[true; 2], &mut prepared), [true]);
    assert_eq!(as_needed_libraries_demanded(keys, &group, &[0], &[true; 2], &mut None), [true]);
}

#[test]
fn cloned_demand_snapshots_isolate_new_references_and_liveness_resets() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let symbols = [LazySym::StrongUndef(b"value")];
    let metadata = [GsymMeta { h: name_bytes_hash(b"value"), c: name_confirm(keys, b"value"), len: 5, flags: 0 }];
    let image = dso_image(&[LazySym::StrongDef(b"value")]);
    let library = SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
    let inputs = [
        Input { library: None, symbols: &symbols, metadata: &metadata, visible: true, grouped: false, rank: 0 },
        Input { library: Some(&library), symbols: &[], metadata: &[], visible: true, grouped: false, rank: 0 },
    ];
    let absent = [false, true];
    let present = [true; 2];
    let mut original = None;
    assert!(!as_needed_libraries_demanded_at_read(keys, &inputs, 1, &absent, &mut original));
    let mut changed = original.clone();
    assert!(as_needed_libraries_demanded_at_read(keys, &inputs, 1, &present, &mut changed));
    assert_eq!(
        as_needed_libraries_demanded_at_read(keys, &inputs, 1, &absent, &mut original),
        as_needed_libraries_demanded_at_read(keys, &inputs, 1, &absent, &mut None),
        "a new reference in a clone must not retain the original snapshot's library"
    );
    let mut retained = changed.clone();
    changed.as_mut().unwrap().prepare_group_query(&absent);
    assert!(!as_needed_libraries_demanded_at_read(keys, &inputs, 1, &absent, &mut changed));
    assert_eq!(
        as_needed_libraries_demanded_at_read(keys, &inputs, 1, &present, &mut retained),
        as_needed_libraries_demanded_at_read(keys, &inputs, 1, &present, &mut None),
        "resetting a clone must not discard the original snapshot's reference"
    );
}

#[test]
fn appended_group_catalog_preserves_seed_slots_and_compiler_reference_positions() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let image = |name: &'static [u8]| {
        let mut image = super::script_opening_fixture::image(&[LazySym::StrongDef(name)]);
        image[16..18].copy_from_slice(&3u16.to_le_bytes());
        image[64 + 3 * 64 + 4..64 + 3 * 64 + 8].copy_from_slice(&11u32.to_le_bytes());
        image
    };
    let early_image = image(b"added");
    let late_image = image(b"value");
    let early = SharedObject::parse(&storage, "early.so".into(), "early.so", &early_image, true).unwrap();
    let late = SharedObject::parse(&storage, "late.so".into(), "late.so", &late_image, true).unwrap();
    let symbols = [LazySym::StrongUndef(b"value"), LazySym::StrongUndef(b"added")];
    let metadata: Vec<_> = [b"value".as_slice(), b"added".as_slice()]
        .into_iter()
        .map(|name| GsymMeta {
            h: name_bytes_hash(name),
            c: name_confirm(keys, name),
            len: name.len() as u32,
            flags: 0,
        })
        .collect();
    let provider = |library, visible| Input {
        library: Some(library),
        symbols: &[],
        metadata: &[],
        visible,
        grouped: false,
        rank: 0,
    };
    let mut inputs = [
        Input { library: None, symbols: &symbols, metadata: &metadata, visible: true, grouped: false, rank: 0 },
        provider(&early, false),
        provider(&late, true),
    ];
    let live = [true; 3];
    let mut main = None;
    assert!(as_needed_libraries_demanded_at_read(keys, &inputs, 2, &live, &mut main));
    let mut original = Vec::new();
    main.as_ref().unwrap().note_summary::<false>(&symbols, &metadata, &mut original);
    assert_eq!(original.len(), 1);
    let mut prior_snapshot = main.clone();
    inputs[1].visible = true;
    let mut group = DemandScan::for_group_libraries(keys, &inputs, &live, &mut main);
    let mut extended = Vec::new();
    main.as_ref().unwrap().note_summary::<false>(&symbols, &metadata, &mut extended);
    assert_eq!(extended.len(), 2);
    assert_eq!(original[0].0, extended[0].0);
    assert_ne!(extended[0].0, extended[1].0);
    let mut prior_hits = Vec::new();
    prior_snapshot.as_ref().unwrap().note_summary::<false>(&symbols, &metadata, &mut prior_hits);
    assert_eq!(prior_hits.len(), 1, "extending a cloned catalog must not insert names into the original");
    assert_eq!(prior_hits[0].0, original[0].0);
    assert!(as_needed_libraries_demanded_at_read(keys, &inputs, 2, &live, &mut prior_snapshot));
    // Binding happens after extension: compiler-only calls cannot retain an
    // earlier provider, while the independent group query keeps native facts.
    main.as_mut().unwrap().plugin_rescan(keys, 0..1, &["value".into()], 2);
    bald_resolve_extract_types::demand::plugin_references(&mut original);
    main.as_mut().unwrap().absorb([original, Vec::new(), Vec::new()].into_iter(), &live, true);
    assert!(!as_needed_libraries_demanded_at_read(keys, &inputs, 1, &live, &mut main));
    assert!(as_needed_libraries_demanded_at_read(keys, &inputs, 2, &live, &mut main));
    // A backward-loaded original reference also arrives after the library;
    // compiler policy must preserve that arrival rather than restore file order.
    let mut arrived = Some(main.as_ref().unwrap().after_loads(&[(0, 2)]));
    assert!(!as_needed_libraries_demanded_at_read(keys, &inputs, 2, &live, &mut arrived));
    for index in [1, 2] {
        assert_eq!(
            as_needed_libraries_demanded_at_read(keys, &inputs, index, &live, &mut group),
            as_needed_libraries_demanded_at_read(keys, &inputs, index, &live, &mut None)
        );
    }
}

#[test]
fn transferred_catalog_remaps_regular_holes_and_discards_query_state() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let image = dso_image(&[LazySym::StrongDef(b"value")]);
    let first = SharedObject::parse(&storage, "first.so".into(), "first.so", &image, true).unwrap();
    let second = SharedObject::parse(&storage, "second.so".into(), "second.so", &image, true).unwrap();
    let reference = [LazySym::StrongUndef(b"value")];
    let common = [LazySym::Common(b"value")];
    let weak = [LazySym::WeakUndef(b"value")];
    let metadata = [GsymMeta { h: name_bytes_hash(b"value"), c: name_confirm(keys, b"value"), len: 5, flags: 0 }];
    let regular =
        |symbols| Input { library: None, symbols, metadata: &metadata, visible: true, grouped: false, rank: 0 };
    let provider =
        |library| Input { library: Some(library), symbols: &[], metadata: &[], visible: true, grouped: false, rank: 0 };
    let original = [regular(&reference), regular(&[]), provider(&first), provider(&second)];
    let original_live = [true, false, true, true];
    let mut scan = DemandScan::for_group_libraries(keys, &original, &original_live, &mut None);
    assert_eq!(as_needed_libraries_demanded(keys, &original, &[2, 3], &original_live, &mut scan), [true, false]);
    let mut snapshot = scan.as_ref().as_ref().unwrap().clone();
    snapshot = snapshot.after_loads(&[(0, 3)]);
    snapshot.plugin_rescan(keys, 0..1, &["value".into()], 3);
    let mut original_hits = Vec::new();
    snapshot.note_summary::<false>(&reference, &metadata, &mut original_hits);
    for (case, symbols, present) in [
        ("strong", &reference[..], true),
        ("absent", &reference[..], false),
        ("COMMON", &common[..], true),
        ("weak", &weak[..], true),
    ] {
        let inputs = [regular(symbols), provider(&first), provider(&second)];
        let live = [present, true, true];
        let mut transferred =
            snapshot.catalog().remapped(&[Some(0), None, Some(1), Some(2)]).unwrap().fresh_scan(&inputs);
        assert!(transferred.is_some(), "{case}: the remapped catalog must be imported");
        let fresh = as_needed_libraries_demanded(keys, &inputs, &[1, 2], &live, &mut None);
        assert_eq!(as_needed_libraries_demanded(keys, &inputs, &[1, 2], &live, &mut transferred), fresh, "{case}");
        assert_eq!(fresh[0], present && case != "weak", "{case}: reference oracle");
        let mut hits = Vec::new();
        transferred.as_ref().unwrap().note_summary::<false>(&reference, &metadata, &mut hits);
        assert_eq!(
            hits.iter().map(|hit| hit.0).collect::<Vec<_>>(),
            original_hits.iter().map(|hit| hit.0).collect::<Vec<_>>(),
            "{case}: slot IDs survive remapping"
        );
    }
    assert_eq!(
        as_needed_libraries_demanded(keys, &original, &[2, 3], &original_live, &mut scan),
        [true, false],
        "queries on transferred catalogs leave the original snapshot intact"
    );
    assert!(snapshot.catalog().remapped(&[Some(0), None, None, Some(1)]).is_none(), "DSO removal falls back");
    assert!(snapshot.catalog().remapped(&[Some(0), None, Some(2), Some(1)]).is_none(), "DSO reordering falls back");
    assert!(snapshot.catalog().remapped(&[Some(0), None, Some(1), Some(1)]).is_none(), "DSO aliasing falls back");
    let empty: [Input<'_, '_>; 0] = [];
    assert!(snapshot.catalog().remapped(&[Some(0), None, Some(1), Some(2)]).unwrap().fresh_scan(&empty).is_none());
}

#[test]
fn native_binding_query_keeps_ir_definitions_without_ir_reference_flags() {
    enum QueryInput<'a> {
        Ir(&'a [LazySym<'a>], &'a [GsymMeta]),
        Native(&'a [LazySym<'a>], &'a [GsymMeta]),
        Dso(&'a SharedObject<'a>),
    }
    impl<'a> ExtractionInput<'a> for QueryInput<'a> {
        fn is_plugin_input(&self) -> bool {
            matches!(self, Self::Ir(..))
        }
        fn extraction_view(&self) -> ExtractionView<'_, 'a> {
            match self {
                Self::Ir(syms, meta) | Self::Native(syms, meta) => {
                    ExtractionView::Summary { name: "query", data: &[], syms, meta, lazy: false }
                }
                Self::Dso(dso) => ExtractionView::Dso(dso),
            }
        }
    }
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let image = dso_image(&[LazySym::StrongDef(b"f"), LazySym::StrongDef(b"g")]);
    let dso = SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
    let ir = [LazySym::StrongUndef(b"f"), LazySym::StrongDef(b"g")];
    let native = [LazySym::StrongUndef(b"g")];
    let metadata: Vec<_> = [b"f".as_slice(), b"g"]
        .into_iter()
        .map(|name| GsymMeta {
            h: name_bytes_hash(name),
            c: name_confirm(keys, name),
            len: name.len() as u32,
            flags: 0,
        })
        .collect();
    let files = [QueryInput::Ir(&ir, &metadata), QueryInput::Native(&native, &metadata[1..]), QueryInput::Dso(&dso)];
    let mut scan = None;
    assert_eq!(
        bald_resolve_extract_demand::first_read_libraries(keys, &files, &[2], &[true; 3], &mut scan),
        [true],
        "original IR f retains the library independently of native archive binding"
    );
    let mut native_scan = scan.clone();
    native_scan.as_mut().unwrap().omit_ir_reference(keys, b"f");
    assert_eq!(
        bald_resolve_extract_demand::first_read_libraries(keys, &files, &[2], &[true; 3], &mut native_scan),
        [false],
        "native g is already satisfied by the original IR definition"
    );
    assert_eq!(
        bald_resolve_extract_demand::first_read_libraries(keys, &files, &[2], &[true; 3], &mut scan),
        [true],
        "the independent binding query must not mutate dependency retention"
    );
}
