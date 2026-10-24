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

#[test]
fn generated_overlap_matrix_matches_an_independent_byte_ownership_oracle() {
    for first in 0..16u64 {
        for second in 0..16u64 {
            for a in [1, 2, 4, 8] {
                for b in [1, 2, 4, 8] {
                    let overlaps =
                        (first..first + a).any(|byte| (second..second + b).contains(&byte));
                    for ranges in [[(first, a), (second, b)], [(second, b), (first, a)]] {
                        assert_eq!(independent(ranges.into_iter()), !overlaps, "{ranges:?}");
                    }
                }
            }
        }
    }
}
