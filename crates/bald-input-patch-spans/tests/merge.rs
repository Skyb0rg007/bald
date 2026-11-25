use bald_input_patch_spans::merged_windows;

fn merged(input: &[(usize, usize)]) -> Vec<(usize, usize)> {
    merged_windows(input.to_vec()).iter().map(|w| (w.start, w.end)).collect()
}

#[test]
fn overlapping_nested_touching_and_duplicate_ranges_merge() {
    const MAX: usize = usize::MAX;
    for (input, expected) in [
        (&[][..], &[][..]),
        (&[(0, 0)], &[(0, 0)]),
        (&[(0, 1), (1, 2)], &[(0, 2)]),
        (&[(1, 7), (1, 7), (1, 7)], &[(1, 7)]),
        (&[(0, 100), (1, 2), (3, 4)], &[(0, 100)]),
        (&[(0, 24), (32, 56), (64, 88)], &[(0, 24), (32, 56), (64, 88)]),
        (&[(0, 24), (8, 32), (16, 40)], &[(0, 40)]),
        (&[(0, 0), (1, 1), (MAX - 3, MAX), (MAX, MAX)], &[(0, 0), (1, 1), (MAX - 3, MAX)]),
        // An inverted range never shortens the window it joins.
        (&[(0, 10), (5, 1), (9, 8)], &[(0, 10)]),
        (&[(5, 1), (6, 2)], &[(5, 1), (6, 2)]),
    ] {
        assert_eq!(merged(input), expected, "{input:?}");
    }
    let many: Vec<_> = (0..137).map(|i| (i, 1024 - i * 2)).collect();
    assert_eq!(merged(&many), [(0, 1024)]);
}
