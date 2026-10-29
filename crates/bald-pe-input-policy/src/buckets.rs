//! At most two word discriminators precede full hashing, bounding collision work.
use rustc_hash::{FxHashMap, FxHasher};
use std::hash::Hasher;
pub(super) struct Word {
    offset: usize,
    buckets: FxHashMap<u64, Bucket>,
}
pub(super) enum Bucket {
    One(usize),
    Word(Box<Word>),
    Hashed(Box<FxHashMap<u64, usize>>),
}
#[inline]
pub(super) fn find(
    bucket: &mut Bucket,
    input: usize,
    data: &[&[u8]],
    next: &mut Option<Vec<usize>>,
) -> Option<usize> {
    match bucket {
        Bucket::One(first) if *first == input => None,
        Bucket::One(first) if data[*first] == data[input] => Some(*first),
        Bucket::One(first) => {
            let first = *first;
            upgrade_word(bucket, first, input, data)
        }
        Bucket::Word(word) => find_word::<true>(word, input, data, next),
        Bucket::Hashed(hashes) => hashed(hashes, input, data, next),
    }
}
fn word(bytes: &[u8], offset: usize) -> u64 {
    if let Some(bytes) = bytes.get(offset..offset + 8) {
        return u64::from_ne_bytes(bytes.try_into().unwrap());
    }
    let end = (offset + 8).min(bytes.len());
    let mut value = [0; 8];
    value[..end - offset].copy_from_slice(&bytes[offset..end]);
    u64::from_ne_bytes(value)
}
#[cold]
fn upgrade_word(bucket: &mut Bucket, first: usize, input: usize, data: &[&[u8]]) -> Option<usize> {
    let different = data[first]
        .iter()
        .zip(data[input])
        .position(|(a, b)| a != b)
        .unwrap();
    let offset = different.min(data[input].len().saturating_sub(8));
    let buckets = FxHashMap::from_iter([
        (word(data[first], offset), Bucket::One(first)),
        (word(data[input], offset), Bucket::One(input)),
    ]);
    *bucket = Bucket::Word(Box::new(Word { offset, buckets }));
    None
}
#[inline(never)]
fn find_word<const REFINE: bool>(
    words: &mut Word,
    input: usize,
    data: &[&[u8]],
    next: &mut Option<Vec<usize>>,
) -> Option<usize> {
    let leaf = match words.buckets.entry(word(data[input], words.offset)) {
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(Bucket::One(input));
            return None;
        }
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
    };
    match leaf {
        Bucket::One(first) if *first == input => None,
        Bucket::One(first) if data[*first] == data[input] => Some(*first),
        Bucket::One(first) => {
            let first = *first;
            if REFINE {
                upgrade_word(leaf, first, input, data)
            } else {
                upgrade(leaf, first, input, data, next)
            }
        }
        Bucket::Hashed(hashes) => hashed(hashes, input, data, next),
        Bucket::Word(word) => {
            assert!(REFINE, "word discriminator depth is bounded to two");
            find_word::<false>(word, input, data, next)
        }
    }
}
#[cold]
fn upgrade(
    bucket: &mut Bucket,
    first: usize,
    input: usize,
    data: &[&[u8]],
    next: &mut Option<Vec<usize>>,
) -> Option<usize> {
    let mut hashes = FxHashMap::default();
    hashes.insert(hash(data[first]), first);
    let found = hashed(&mut hashes, input, data, next);
    *bucket = Bucket::Hashed(Box::new(hashes));
    found
}
fn hash(bytes: &[u8]) -> u64 {
    let mut hash = FxHasher::default();
    hash.write(bytes);
    hash.finish()
}
#[cold]
fn hashed(
    hashes: &mut FxHashMap<u64, usize>,
    input: usize,
    data: &[&[u8]],
    next: &mut Option<Vec<usize>>,
) -> Option<usize> {
    let mut entry = match hashes.entry(hash(data[input])) {
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(input);
            return None;
        }
        std::collections::hash_map::Entry::Occupied(entry) => entry,
    };
    let mut candidate = *entry.get();
    loop {
        if data[candidate] == data[input] {
            return Some(candidate);
        }
        let next = next.get_or_insert_with(|| vec![usize::MAX; data.len()]);
        if next[candidate] == usize::MAX {
            next[input] = *entry.get();
            entry.insert(input);
            return None;
        }
        candidate = next[candidate];
    }
}

#[cfg(test)]
mod tests {
    use super::{Bucket, find, hash, hashed};
    use rustc_hash::FxHashMap;
    #[test]
    fn unequal_sample_collision_upgrades_and_retains_content_groups() {
        let data = [b"alpha".as_slice(), b"bravo", b"bravo", b"alpha"];
        let mut bucket = Bucket::One(0);
        let mut next = None;
        for (input, expected) in [None, None, Some(1), Some(0)].into_iter().enumerate() {
            assert_eq!(find(&mut bucket, input, &data, &mut next), expected);
        }
    }
    #[test]
    fn even_a_full_hash_collision_requires_equal_bytes() {
        let data = [b"alpha".as_slice(), b"bravo", b"bravo"];
        // Seed a deliberately colliding candidate without relying on finding
        // a natural 64-bit collision: it must never alias different bytes.
        let mut hashes = FxHashMap::from_iter([(hash(data[1]), 0)]);
        let mut next = None;
        assert_eq!(hashed(&mut hashes, 1, &data, &mut next), None);
        assert_eq!(hashed(&mut hashes, 2, &data, &mut next), Some(1));
    }
    #[test]
    fn a_second_unequal_word_collision_refines_before_full_hashing() {
        let data = [
            b"abcdefghXYZ".as_slice(),
            b"ibcdefghXYZ",
            b"abcdefghZYX",
            b"abcdefghZYX",
        ];
        let mut bucket = Bucket::One(0);
        let mut next = None;
        for (input, expected) in [None, None, None, Some(2)].into_iter().enumerate() {
            assert_eq!(find(&mut bucket, input, &data, &mut next), expected);
        }
        let Bucket::Word(first) = bucket else {
            panic!("first discriminator missing");
        };
        assert!(
            first
                .buckets
                .values()
                .any(|leaf| matches!(leaf, Bucket::Word(_)))
        );
        assert!(
            !first
                .buckets
                .values()
                .any(|leaf| matches!(leaf, Bucket::Hashed(_)))
        );
    }
    #[test]
    fn a_third_unequal_word_collision_is_bounded_by_full_hashing() {
        let data = [
            b"abcdefghABCDEFGH12345678".as_slice(),
            b"ibcdefghABCDEFGH12345678",
            b"abcdefghIBCDEFGH12345678",
            b"abcdefghABCDEFGH92345678",
            b"abcdefghABCDEFGH92345678",
            b"abcdefghABCDEFGH12345678",
        ];
        let mut bucket = Bucket::One(0);
        let mut next = None;
        for (input, expected) in [None, None, None, None, Some(3), Some(0)]
            .into_iter()
            .enumerate()
        {
            assert_eq!(find(&mut bucket, input, &data, &mut next), expected);
        }
        let Bucket::Word(first) = bucket else {
            panic!("first discriminator missing");
        };
        assert!(first.buckets.values().any(|leaf| {
            matches!(leaf, Bucket::Word(second) if second.buckets.values().any(|leaf| matches!(leaf, Bucket::Hashed(_))))
        }));
    }
    #[test]
    fn collision_groups_keep_first_equal_content_under_permutation() {
        let originals: Vec<_> = (0..48)
            .map(|value| {
                let mut bytes = vec![0; 640];
                bytes[0] = value % 2;
                bytes[8] = value / 2 % 2;
                bytes[16] = value / 4;
                bytes
            })
            .collect();
        for rotation in [0, 1, 17, 47] {
            let mut order: Vec<_> = (0..48).cycle().skip(rotation).take(96).collect();
            if rotation % 2 == 1 {
                order.reverse();
            }
            let data: Vec<_> = order.iter().map(|&i| originals[i].as_slice()).collect();
            let mut bucket = Bucket::One(0);
            let mut next = None;
            for input in 0..data.len() {
                let expected = data[..input].iter().position(|&bytes| bytes == data[input]);
                assert_eq!(find(&mut bucket, input, &data, &mut next), expected);
            }
        }
    }
}
