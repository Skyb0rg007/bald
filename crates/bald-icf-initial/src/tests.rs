use super::partition;
use std::collections::BTreeMap;

#[test]
fn parallel_verification_and_collision_fallback_choose_earliest_members() {
    for threads in [1, 4, 8] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        for kind in 0..4 {
            let n = 20_123;
            let keys: Vec<_> = (0..n)
                .map(|i| match kind {
                    0 => 0,
                    1 => i,
                    2 => i % 127,
                    _ => (i * 131 + i / 37) % 4093,
                })
                .collect();
            let hash = |i: usize| match kind {
                0 | 2 => 7,
                1 => (keys[i] as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15),
                _ => (keys[i] % 37) as u64,
            };
            let mut oracle = BTreeMap::new();
            let expected: Vec<_> = keys
                .iter()
                .enumerate()
                .map(|(i, &key)| *oracle.entry((hash(i), key)).or_insert(i as u32))
                .collect();
            let actual = pool.install(|| partition(n, hash, |a, b| keys[a] == keys[b]));
            assert_eq!(actual.0, expected, "threads={threads} kind={kind}");
            assert_eq!(actual.1, oracle.len());
        }
    }
}

#[test]
fn opaque_records_remain_singletons_even_when_their_hashes_collide() {
    let n = 18_000;
    let equal = |a: usize, b: usize| {
        a == b || (!a.is_multiple_of(43) && !b.is_multiple_of(43) && a % 17 == b % 17)
    };
    let mut expected = Vec::with_capacity(n);
    let mut firsts = BTreeMap::new();
    for i in 0..n {
        let representative = if i.is_multiple_of(43) {
            i as u32
        } else {
            *firsts.entry(i % 17).or_insert(i as u32)
        };
        expected.push(representative);
    }
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build()
        .unwrap();
    let actual = pool.install(|| partition(n, |_| 0, equal));
    assert_eq!(actual.0, expected);
    assert_eq!(
        actual.1,
        firsts.len() + (0..n).filter(|i| i.is_multiple_of(43)).count()
    );
}
