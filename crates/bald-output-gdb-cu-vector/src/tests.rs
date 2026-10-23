use super::*;

#[test]
fn grouped_order_check_finds_every_break_and_tail() {
    for len in 0..80 {
        for at in 0..len.max(1) {
            let mut values: Vec<_> = (0..len as u32).collect();
            if at != 0 {
                values[at] = values[at - 1];
            }
            assert_eq!(first_break(&values), (at != 0).then_some(at));
            if at != 0 {
                values[at] = values[at - 1].wrapping_sub(1);
                let expected = values
                    .windows(2)
                    .position(|p| p[1].rotate_left(8) <= p[0].rotate_left(8))
                    .map(|i| i + 1);
                assert_eq!(first_break(&values), expected);
            }
        }
    }
}

#[test]
#[cfg(target_pointer_width = "64")]
fn short_vector_occupies_only_three_words() {
    assert_eq!(
        std::mem::size_of::<CuVector>(),
        3 * std::mem::size_of::<usize>()
    );
}

#[test]
fn inline_and_spilled_vectors_preserve_first_occurrences_and_flags() {
    let mut seen = FxHashSet::default();
    for count in [0, 1, 2, 3, 4, 5, 16, 17, 200] {
        let mut actual = CuVector::default();
        let mut expected = Vec::new();
        for i in 0..count {
            let value = ((i % 3) << 24) | ((count - i) % 7);
            actual.push(value);
            actual.push(value);
            if !expected.contains(&value) {
                expected.push(value);
            }
        }
        actual.dedup(&mut seen);
        assert_eq!(actual.as_slice(), expected);
    }
}

#[test]
fn increasing_runs_are_checked_for_shared_values() {
    let mut seen = FxHashSet::default();
    let run = |cus: std::ops::Range<u32>, flags: u32| cus.map(move |cu| (flags << 24) | cu);
    for (vector, expected_len) in [
        (run(0..40, 0x30).collect::<Vec<_>>(), 40),
        (run(0..40, 0x30).chain(run(0..40, 0x90)).collect(), 80),
        (run(0..40, 0x30).chain(run(30..50, 0x30)).collect(), 50),
        (
            run(0..40, 0x30)
                .chain(run(0..5, 0x10))
                .chain(run(0..5, 0x10))
                .collect(),
            45,
        ),
    ] {
        let mut expected = Vec::new();
        for &value in &vector {
            if !expected.contains(&value) {
                expected.push(value);
            }
        }
        assert_eq!(expected.len(), expected_len);
        let mut actual = vector;
        dedup_cu_vector(&mut actual, &mut seen);
        assert_eq!(actual, expected);
    }
}

#[test]
fn overlapping_runs_preserve_exact_first_occurrence_order() {
    use std::collections::BTreeSet;
    let mut random = 0x123456789abcdef0u64;
    for seed in 0..96 {
        let mut runs = Vec::new();
        for _ in 0..3 {
            let mut run: Vec<u32> = (0..(17 + seed * 11))
                .map(|_| {
                    random ^= random << 13;
                    random ^= random >> 7;
                    random ^= random << 17;
                    let cu = if seed % 2 == 0 {
                        random as u32 % 128
                    } else {
                        0xffffff - random as u32 % 128
                    };
                    let flags = ((random >> 32) as u32 % 4) * 0x55;
                    cu | flags << 24
                })
                .collect();
            run.sort_unstable_by_key(|value| value.rotate_left(8));
            run.dedup();
            runs.push(run);
        }
        // One run, two overlapping runs, and the general three-run fallback.
        for count in 1..=3 {
            let input: Vec<_> = runs[..count].iter().flatten().copied().collect();
            let mut ordered = BTreeSet::new();
            let expected: Vec<_> = input
                .iter()
                .copied()
                .filter(|&v| ordered.insert(v))
                .collect();
            let mut actual = input;
            let mut seen = FxHashSet::default();
            dedup_cu_vector(&mut actual, &mut seen);
            assert_eq!(actual, expected, "seed={seed}, runs={count}");
            if count <= 2 {
                assert_eq!(seen.capacity(), 0, "ordered runs need no hash allocation");
            }
        }
    }
}
