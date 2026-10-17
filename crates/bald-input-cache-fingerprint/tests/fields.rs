use bald_input_cache_fingerprint::fields::independent;

#[test]
fn transplants_distinguish_overlap_from_unordered_independent_fields() {
    for ranges in [
        vec![],
        vec![(8, 8)],
        vec![(0, 4), (4, 8)],
        vec![(16, 8), (0, 8)],
    ] {
        assert!(independent(ranges.into_iter()));
    }
    for ranges in [
        vec![(0, 8), (0, 8)],
        vec![(0, 8), (4, 8)],
        vec![(16, 8), (0, 20)],
    ] {
        assert!(!independent(ranges.into_iter()));
    }
}
