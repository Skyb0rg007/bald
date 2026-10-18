use bald_macho_incr_slots_state::selector_refs::{SelectorRefs, valid};
#[test]
fn dense_and_boundary_sets_round_trip_canonically() {
    let dense: Vec<_> = (0..16384).map(|index| 0x1000 + index * 13).collect();
    let encoded = SelectorRefs::from_values(dense.iter().copied());
    assert_eq!(encoded.len(), 1);
    assert_eq!(encoded.encoded().len(), 16);
    assert_eq!(encoded.values().collect::<Vec<_>>(), dense);
    let unsorted =
        SelectorRefs::from_values(dense.iter().rev().copied().chain(dense.iter().copied()));
    assert_eq!(encoded.encoded(), unsorted.encoded());
    for values in [
        vec![u64::MAX],
        vec![u64::MAX - 13, u64::MAX],
        vec![0, u64::MAX],
        vec![0, 13, 26, 99, 100, 105],
    ] {
        let encoded = SelectorRefs::from_values(values.iter().copied());
        assert!(valid(encoded.encoded()));
        assert_eq!(encoded.values().collect::<Vec<_>>(), values);
    }
}
