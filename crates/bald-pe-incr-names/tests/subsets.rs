use bald_pe_incr_model::Resolved;
use bald_pe_incr_names::{Entry, Names};

#[derive(Clone)]
struct UnknownSize<I>(I);
impl<I: Iterator> Iterator for UnknownSize<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

fn check(count: usize, keys: &[u128]) {
    let mut names = Names::record((0..count).map(|i| Entry {
        key: i as u128 * 3 + 2,
        resolved: Resolved::Defined {
            rva: i as u64 * 16,
            out: 7,
        },
        owner: Some((i % 17) as u32),
    }));
    assert!(names.mark_owners_strong(|owner| owner % 2 == 0));
    let mut expected = Vec::new();
    names.encode(&mut expected);
    let valid = keys.windows(2).all(|w| w[0] < w[1])
        && keys
            .iter()
            .all(|&key| key >= 2 && (key - 2) % 3 == 0 && (key - 2) / 3 < count as u128);
    if valid {
        let header = expected.len() - count * 32;
        for &key in keys {
            expected[header + (key as usize - 2) / 3 * 32 + 16] |= 4;
        }
    }
    let mut unknown = names.clone();
    assert_eq!(
        unknown.mark_strong(UnknownSize(keys.iter().copied())),
        valid
    );
    let mut unknown_bytes = Vec::new();
    unknown.encode(&mut unknown_bytes);
    assert_eq!(unknown_bytes, expected);
    assert_eq!(
        names.mark_strong(keys.iter().copied()),
        valid,
        "count={count}, keys={keys:?}"
    );
    let mut actual = Vec::new();
    names.encode(&mut actual);
    assert_eq!(actual, expected, "count={count}, keys={keys:?}");
}

#[test]
fn every_small_subset_and_rejected_suffix_preserves_exact_wire_flags() {
    for count in 0..=12 {
        for mask in 0..1usize << count {
            let keys: Vec<_> = (0..count)
                .filter(|i| mask & (1 << i) != 0)
                .map(|i| i as u128 * 3 + 2)
                .collect();
            check(count, &keys);
            let mut bad = keys.clone();
            bad.push(count as u128 * 3 + 3);
            check(count, &bad);
            if let Some(&last) = keys.last() {
                let mut duplicate = keys.clone();
                duplicate.push(last);
                check(count, &duplicate);
                let mut reversed = keys;
                reversed.reverse();
                check(count, &reversed);
            }
        }
    }
}

#[test]
fn sparse_and_strided_subsets_cross_every_exponential_probe_boundary() {
    for count in [15, 16, 17, 31, 32, 33, 255, 256, 257, 4096] {
        for stride in [1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128] {
            let keys: Vec<_> = (0..count)
                .step_by(stride)
                .map(|i| i as u128 * 3 + 2)
                .collect();
            check(count, &keys);
            check(count, &[count as u128 * 3 - 1]);
            check(count, &[count as u128 * 3 + 2]);
        }
    }
}
