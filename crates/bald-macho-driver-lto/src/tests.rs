use super::*;

#[test]
fn physical_archive_order_precedes_ir_storage_order() {
    let mut names = NameTable::default();
    let hook = names.try_intern(b"hook").unwrap();
    let other = names.try_intern(b"other").unwrap();
    let symbols = [
        LtoModuleSymbols { defined: vec![hook, other], undefined: vec![] },
        LtoModuleSymbols { defined: vec![hook], undefined: vec![] },
    ];
    let providers = FxHashMap::from_iter([(hook, 1), (other, 0)]);
    let mut live = bald_archive_providers::SymbolState::<NameId, rustc_hash::FxBuildHasher>::from_definitions(
        FxHashSet::default(),
    );
    live.reference(hook);
    live.reference(other);
    // Native is stored after IR but physically appears first in the archive.
    assert_eq!(
        select_lto_members::<false, _>(&symbols, &[((0, 0), 1), ((0, 1), 0)], &[], &providers, &mut live),
        [true, true]
    );
}

#[test]
fn forced_category_precedes_lazy_members_only_in_its_archive() {
    let mut names = NameTable::default();
    let hook = names.try_intern(b"hook").unwrap();
    let symbols = [
        LtoModuleSymbols { defined: vec![hook], undefined: vec![] },
        LtoModuleSymbols { defined: vec![hook], undefined: vec![] },
    ];
    let providers = FxHashMap::from_iter([(hook, 0)]);
    for (category_archive, expected) in [(0, [false, true]), (1, [true, true])] {
        let mut live = bald_archive_providers::SymbolState::<NameId, rustc_hash::FxBuildHasher>::from_definitions(
            FxHashSet::default(),
        );
        live.reference(hook);
        assert_eq!(
            select_lto_members::<true, _>(
                &symbols,
                &[((0, 0), 0), ((category_archive, 1), 1)],
                &[false, true],
                &providers,
                &mut live,
            ),
            expected
        );
    }
}

#[test]
fn physical_scan_revisits_earlier_members_for_new_references() {
    let mut names = NameTable::default();
    let entry = names.try_intern(b"entry").unwrap();
    let helper = names.try_intern(b"helper").unwrap();
    let symbols = [
        LtoModuleSymbols { defined: vec![helper], undefined: vec![] },
        LtoModuleSymbols { defined: vec![entry], undefined: vec![helper] },
    ];
    let providers = FxHashMap::from_iter([(helper, 0), (entry, 1)]);
    let mut live = bald_archive_providers::SymbolState::<NameId, rustc_hash::FxBuildHasher>::from_definitions(
        FxHashSet::default(),
    );
    live.reference(entry);
    assert_eq!(
        select_lto_members::<false, _>(&symbols, &[((0, 0), 0), ((0, 1), 1)], &[], &providers, &mut live),
        [true, true]
    );
}
