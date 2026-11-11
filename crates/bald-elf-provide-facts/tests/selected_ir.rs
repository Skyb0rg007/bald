use bald_elf_provide_facts::selected_lto_definitions;
use bald_input_storage::LinkStorage;
use rustc_hash::FxHashSet;

#[test]
fn lazy_version_names_do_not_suppress_lld_provides() {
    let storage = LinkStorage::new();
    let provided: FxHashSet<_> = [b"var1".as_slice()].into_iter().collect();
    let versions = [b"var1".as_slice(), b"unused".as_slice()];
    assert!(selected_lto_definitions(&storage, &provided, (true, &[], &versions)).is_empty());
    let selected = [(b"unrelated".to_vec(), 0), (b"var1".to_vec(), 0)];
    assert_eq!(selected_lto_definitions(&storage, &provided, (true, &selected, &versions)), [b"var1".as_slice()]);
    assert!(selected_lto_definitions(&storage, &FxHashSet::default(), (true, &selected, &versions)).is_empty());
    assert_eq!(selected_lto_definitions(&storage, &provided, (false, &[], &versions)), [b"var1".as_slice()]);
}
