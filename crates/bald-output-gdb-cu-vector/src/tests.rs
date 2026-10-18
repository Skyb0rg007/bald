use super::*;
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
