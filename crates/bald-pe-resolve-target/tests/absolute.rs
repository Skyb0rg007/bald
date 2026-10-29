use bald_pe_names::names::NameMap;
use bald_pe_resolve_target::{RelocTargetContext, resolve_name};
use rustc_hash::{FxHashMap, FxHashSet};
#[test]
fn full_width_maximum_and_forced_missing_have_distinct_status() {
    let absolutes = FxHashMap::from_iter([
        (b"real".as_slice(), u64::MAX),
        (b"missing".as_slice(), u64::MAX),
    ]);
    let unresolved = FxHashSet::from_iter([b"missing".as_slice()]);
    let context = RelocTargetContext {
        objects: &[],
        absolutes: &absolutes,
        unresolved: &unresolved,
        definitions: &NameMap::from_groups(&[], |_, _| {}),
        alternate_names: &FxHashMap::default(),
        coff_weak: &FxHashMap::default(),
        local_rvas: &[],
        placements: &[],
        import_slot_rvas: &FxHashMap::default(),
        thunk_rvas: &FxHashMap::default(),
    };
    let real = resolve_name(b"real", &context, || None).unwrap();
    let missing = resolve_name(b"missing", &context, || None).unwrap();
    assert!(real.absolute && missing.absolute);
    assert_eq!((real.rva, missing.rva), (u64::MAX, u64::MAX));
    assert!(!real.unresolved && missing.unresolved);
    // The previous fields occupied 24 bytes; missing status uses their padding.
    assert_eq!(std::mem::size_of::<bald_pe_write_plan::RelocTarget>(), 24);
}
