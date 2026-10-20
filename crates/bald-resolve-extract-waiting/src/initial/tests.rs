#[test]
fn linear_order_matches_full_tuple_sort_with_wide_positions_and_repeated_keys() {
    for domain in [1, 7, 64, 511, 4097] {
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut rows: Vec<_> = (0..8192)
            .map(|index| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                ((state as usize) % domain, usize::MAX / 2 + index)
            })
            .collect();
        let mut expected = rows.clone();
        expected.sort_unstable();
        assert!(super::linear(&mut rows, domain));
        assert_eq!(rows, expected);
    }
}

#[test]
fn invalid_domains_or_nonmonotone_positions_leave_input_for_original_fallback() {
    for (mut rows, domain) in [
        (vec![(1, 5), (0, 4)], 2),
        (vec![(1, 5), (0, 5)], 2),
        (vec![(0, 0), (2, 1)], 2),
        (vec![(0, usize::MAX)], 0),
        (vec![(0, usize::MAX)], usize::MAX),
    ] {
        let original = rows.clone();
        assert!(!super::linear(&mut rows, domain));
        assert_eq!(rows, original);
    }
    let mut rows = vec![(0, usize::MAX)];
    assert!(super::linear(&mut rows, 1));
    assert_eq!(rows, [(0, usize::MAX)]);
    assert!(super::linear(&mut [], 1));
}
