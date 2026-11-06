use bald_dynamic::SharedObject;
use bald_input_name::name_bytes_hash;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_demand::{DemandScan, as_needed_libraries_demanded, as_needed_libraries_demanded_at_read};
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
    let mut prepared = DemandScan::for_group_libraries(keys, &inputs, &live);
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
        prepared.as_mut().as_mut().unwrap().reset();
        let reused = as_needed_libraries_demanded(keys, &inputs, &[3], &live, &mut prepared);
        let fresh = as_needed_libraries_demanded(keys, &inputs, &[3], &live, &mut None);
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
    let mut prepared = DemandScan::for_group_libraries(keys, &group, &[true; 2]);
    assert!(!as_needed_libraries_demanded_at_read(keys, &group, 0, &[true; 2], &mut prepared));
    prepared.as_mut().as_mut().unwrap().reset();
    assert_eq!(as_needed_libraries_demanded(keys, &group, &[0], &[true; 2], &mut prepared), [true]);
    assert_eq!(as_needed_libraries_demanded(keys, &group, &[0], &[true; 2], &mut None), [true]);
}
