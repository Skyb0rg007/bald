mod reference;

use bald_input_patch_spans::merged_windows;

fn compare(input: Vec<(usize, usize)>) {
    let expected: Vec<_> = reference::merged_windows(input.clone())
        .iter()
        .map(|w| (w.start, w.end))
        .collect();
    let actual: Vec<_> = merged_windows(input)
        .iter()
        .map(|w| (w.start, w.end))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn in_place_merge_preserves_disjoint_nested_touching_and_duplicate_ranges() {
    let mut seed = 0x12345678u64;
    for case in 0usize..1000 {
        let mut input = Vec::new();
        for i in 0..case % 137 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let (start, size) = match case % 4 {
                0 => (i * 32, 24),
                1 => (i * 8, 24),
                2 => (i, 1024 - i * 2),
                _ => ((seed >> 32) as usize % 1024, seed as usize % 256),
            };
            input.push((start, start + size));
        }
        input.sort_unstable();
        compare(input);
    }
    for input in [
        vec![],
        vec![(0, 0)],
        vec![(0, 1), (1, 2)],
        vec![(1, 7), (1, 7), (1, 7)],
        vec![(0, 100), (1, 2), (3, 4)],
        vec![
            (0, 0),
            (1, 1),
            (usize::MAX - 3, usize::MAX),
            (usize::MAX, usize::MAX),
        ],
        vec![(0, 10), (5, 1), (9, 8)],
        vec![(5, 1), (6, 2)],
    ] {
        compare(input);
    }
}
