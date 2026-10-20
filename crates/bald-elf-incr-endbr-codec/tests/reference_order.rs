use bald_elf_incr_endbr_codec::references::merge;
use bald_elf_incr_endbr_codec::{Reference, Targets};
fn reference(ordinal: u32) -> Reference {
    Reference {
        section: 2,
        ordinal,
        targets: Targets::from_slice(&[u64::from(ordinal)]).unwrap(),
        direct: false,
        plain: true,
        executable: false,
    }
}
#[test]
fn interleaved_references_preserve_each_site_without_repeated_vector_insertion() {
    let mut rows: Vec<_> = (0..20_000).filter(|i| i % 2 != 0).map(reference).collect();
    let added = (0..20_000)
        .rev()
        .filter(|i| i % 2 == 0)
        .map(reference)
        .collect();
    merge(&mut rows, added).unwrap();
    assert_eq!(rows, (0..20_000).map(reference).collect::<Vec<_>>());
}
#[test]
fn duplicate_sites_are_rejected_without_damaging_old_references() {
    let mut rows = vec![reference(1), reference(3)];
    let before = rows.clone();
    assert!(merge(&mut rows, vec![reference(2), reference(2)]).is_none());
    assert_eq!(rows, before);
    assert!(merge(&mut rows, vec![reference(1)]).is_none());
    assert_eq!(rows, before);
}
