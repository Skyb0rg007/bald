mod reference;

use bald_output_gdb_cu_vector::{CuVector, dedup_cu_vector};
use rustc_hash::FxHashSet;

fn compare(input: &[u32], actual_seen: &mut FxHashSet<u32>, old_seen: &mut FxHashSet<u32>) {
    let mut expected = input.to_vec();
    reference::dedup_cu_vector(&mut expected, old_seen);
    let mut actual = input.to_vec();
    dedup_cu_vector(&mut actual, actual_seen);
    assert_eq!(actual, expected);
    let mut distinct = FxHashSet::default();
    let model: Vec<_> = input
        .iter()
        .copied()
        .filter(|&v| distinct.insert(v))
        .collect();
    assert_eq!(actual, model);
    let mut compact = CuVector::default();
    for &value in input {
        compact.push(value);
    }
    compact.dedup(actual_seen);
    assert_eq!(compact.as_slice(), model);
}

#[test]
fn sorted_runs_preserve_first_occurrences_and_independent_flag_bytes() {
    let (mut seen, mut old_seen) = (FxHashSet::default(), FxHashSet::default());
    for case in 0u32..1000 {
        let mut input: Vec<_> = (0..9 + case % 47)
            .map(|i| (0x30 + i % 3) << 24 | (i * 2 + case % 11))
            .collect();
        input.extend((0..9 + case % 53).map(|i| {
            let flags = 0x30 + (i + case) % 3;
            flags << 24 | (i * 2 + case % 13)
        }));
        compare(&input, &mut seen, &mut old_seen);
    }
    for input in [
        vec![0; 64],
        (0..100).collect(),
        (0..100).chain(0..100).collect(),
        (100..200).chain(0..100).collect(),
        vec![u32::MAX; 32],
        [0, 0x3000_0000, u32::MAX].repeat(20),
    ] {
        compare(&input, &mut seen, &mut old_seen);
    }
}

#[test]
fn arbitrary_order_and_repeated_scratch_use_keep_the_fallback_behavior() {
    let (mut seen, mut old_seen) = (FxHashSet::default(), FxHashSet::default());
    let mut seed = 0x12345678u64;
    for case in 0usize..800 {
        let input: Vec<u32> = (0..case % 513)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                ((seed >> 32) as u32 % 5) << 24 | (seed as u32 % 31)
            })
            .collect();
        compare(&input, &mut seen, &mut old_seen);
    }
}
