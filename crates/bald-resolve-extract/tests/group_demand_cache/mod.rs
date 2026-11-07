use bald_dynamic::SharedObject;
use bald_input_name::name_bytes_hash;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_demand::{
    DemandScan, as_needed_libraries_demanded, as_needed_libraries_demanded_at_read, at_read_with_kept,
};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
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
fn first_read_retention_proofs_match_fresh_reference_common_and_weak_queries() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let strong_image = dso_image(&[LazySym::StrongDef(b"value")]);
    let weak_image = dso_image(&[LazySym::Def(b"value")]);
    let strong = SharedObject::parse(&storage, "strong.so".into(), "strong.so", &strong_image, true).unwrap();
    let weak = SharedObject::parse(&storage, "weak.so".into(), "weak.so", &weak_image, true).unwrap();
    let metadata = [GsymMeta { h: name_bytes_hash(b"value"), c: name_confirm(keys, b"value"), len: 5, flags: 0 }];
    for (symbol, first, expected) in [
        (LazySym::StrongUndef(b"value"), &strong, (true, false)),
        (LazySym::StrongUndef(b"value"), &weak, (true, false)),
        (LazySym::Common(b"value"), &strong, (true, false)),
        (LazySym::Common(b"value"), &weak, (false, true)),
        (LazySym::WeakUndef(b"value"), &strong, (false, false)),
        (LazySym::Def(b"value"), &strong, (false, false)),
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
        assert_eq!(retained, expected.0);
        let proofs = if retained { &[1][..] } else { &[] };
        let fresh = as_needed_libraries_demanded_at_read(keys, &inputs, 2, &live, &mut None);
        assert_eq!(fresh, expected.1);
        assert_eq!(at_read_with_kept(keys, &inputs, 2, &live, &mut prepared, proofs), fresh);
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
        assert_eq!(as_needed_libraries_demanded_at_read(keys, &inputs, index, &live, &mut prepared), expected);
        assert_eq!(as_needed_libraries_demanded_at_read(keys, &inputs, index, &live, &mut None), expected);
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
    inputs[1].visible = true;
    let mut group = DemandScan::for_group_libraries(keys, &inputs, &live, &mut main);
    let mut extended = Vec::new();
    main.as_ref().unwrap().note_summary::<false>(&symbols, &metadata, &mut extended);
    assert_eq!(extended.len(), 2);
    assert_eq!(original[0].0, extended[0].0);
    assert_ne!(extended[0].0, extended[1].0);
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
