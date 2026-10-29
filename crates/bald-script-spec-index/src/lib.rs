//! Input-spec candidates, preserving first-match order across exact and wildcard names.

use bald_symbol_pattern::Pattern;
use rustc_hash::{FxHashMap, FxHasher};
use std::hash::Hasher as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SpecAt {
    pub ordinary: bool,
    pub priority: usize,
    pub cmd_index: u32,
    pub item_index: usize,
}

#[cfg(target_pointer_width = "64")]
const _: [(); 24] = [(); std::mem::size_of::<SpecAt>()];

#[derive(Clone, Debug, Default)]
pub struct SpecIndex {
    exact: Vec<(u64, SpecAt)>,
    pending_exact: Vec<(u64, Option<u16>, SpecAt)>,
    buckets: FxHashMap<u16, Vec<SpecAt>>,
    always: Vec<SpecAt>,
}

fn hash(name: &[u8]) -> u64 {
    let mut h = FxHasher::default();
    h.write(name);
    h.finish()
}

fn bucket_key(name: &[u8]) -> Option<u16> {
    let head = name.strip_prefix(b".").unwrap_or(name);
    match (head.first(), head.get(1)) {
        (Some(&a), Some(&b)) => Some(((a as u16) << 8) | b as u16),
        _ => None,
    }
}

pub fn literal_prefix(pattern: &Pattern) -> &[u8] {
    if matches!(pattern, Pattern::Any | Pattern::Suffix(_)) {
        return &[];
    }
    let text = match pattern {
        Pattern::Raw(raw) => raw.bytes.as_slice(),
        Pattern::Exact(_)
        | Pattern::Prefix(_)
        | Pattern::Suffix(_)
        | Pattern::Any
        | Pattern::StarGlob(_)
        | Pattern::Glob(_)
        | Pattern::LlvmGlob(_) => pattern.text().as_bytes(),
    };
    let literal = text
        .iter()
        .position(|b| matches!(b, b'*' | b'?' | b'[' | b'\\'))
        .unwrap_or(text.len());
    &text[..literal]
}

impl SpecIndex {
    pub fn add(&mut self, at: SpecAt, patterns: &[Pattern]) {
        for pattern in patterns {
            if let Pattern::Exact(name) = pattern {
                let prefix = literal_prefix(pattern);
                let key = (prefix.len() >= 3).then(|| bucket_key(prefix)).flatten();
                self.pending_exact.push((hash(name.as_bytes()), key, at));
                continue;
            }
            let prefix = literal_prefix(pattern);
            match bucket_key(prefix) {
                Some(key) if prefix.len() >= 3 => self.buckets.entry(key).or_default().push(at),
                _ => self.always.push(at),
            }
        }
    }

    pub fn finish(&mut self) {
        // A short prefix bucket is cheaper to scan than a hash lookup and binary search.
        let mut counts = FxHashMap::<Option<u16>, usize>::default();
        for &(_, key, _) in &self.pending_exact {
            *counts.entry(key).or_default() += 1;
        }
        for (hash, key, at) in self.pending_exact.drain(..) {
            if counts[&key] >= 32 {
                self.exact.push((hash, at));
            } else if let Some(key) = key {
                self.buckets.entry(key).or_default().push(at);
            } else {
                self.always.push(at);
            }
        }
        self.exact.sort_unstable();
        self.exact.dedup();
        for values in self.buckets.values_mut() {
            values.sort_unstable();
            values.dedup();
        }
        self.always.sort_unstable();
        self.always.dedup();
    }

    #[inline(never)]
    fn exact_candidates(&self, name: &[u8]) -> &[(u64, SpecAt)] {
        let key = hash(name);
        let start = self.exact.partition_point(|&(hash, _)| hash < key);
        let rest = &self.exact[start..];
        let count = if rest.first().is_none_or(|&(hash, _)| hash != key) {
            0
        } else if rest.get(1).is_none_or(|&(hash, _)| hash != key) {
            1
        } else if rest.last().is_some_and(|&(hash, _)| hash == key) {
            rest.len()
        } else {
            rest.partition_point(|&(hash, _)| hash == key)
        };
        &rest[..count]
    }

    #[inline]
    pub fn candidates(&self, name: &[u8]) -> Candidates<'_> {
        let exact = if self.exact.is_empty() {
            &[][..]
        } else {
            self.exact_candidates(name)
        };
        let bucket = bucket_key(name)
            .and_then(|key| self.buckets.get(&key))
            .map_or(&[][..], Vec::as_slice);
        Candidates {
            exact,
            bucket,
            always: &self.always,
        }
    }
}

pub struct Candidates<'a> {
    exact: &'a [(u64, SpecAt)],
    bucket: &'a [SpecAt],
    always: &'a [SpecAt],
}

impl Iterator for Candidates<'_> {
    type Item = SpecAt;

    #[inline]
    fn next(&mut self) -> Option<SpecAt> {
        if self.exact.is_empty() {
            let next = match (self.bucket.first(), self.always.first()) {
                (Some(a), Some(b)) => *a.min(b),
                (Some(at), None) | (None, Some(at)) => *at,
                (None, None) => return None,
            };
            if self.bucket.first() == Some(&next) {
                self.bucket = &self.bucket[1..];
            }
            if self.always.first() == Some(&next) {
                self.always = &self.always[1..];
            }
            return Some(next);
        }
        let a = self.exact.first().map(|&(_, at)| at);
        let b = self.bucket.first().copied();
        let c = self.always.first().copied();
        let next = match (a, b, c) {
            (None, None, None) => return None,
            (Some(at), None, None) | (None, Some(at), None) | (None, None, Some(at)) => at,
            (Some(a), Some(b), None) | (Some(a), None, Some(b)) | (None, Some(a), Some(b)) => {
                a.min(b)
            }
            (Some(a), Some(b), Some(c)) => a.min(b).min(c),
        };
        if a == Some(next) {
            self.exact = &self.exact[1..];
        }
        if b == Some(next) {
            self.bucket = &self.bucket[1..];
        }
        if c == Some(next) {
            self.always = &self.always[1..];
        }
        Some(next)
    }
}

/// A 64-bit filter over what a set of section patterns can match. The bit
/// comes from the first few bytes of a pattern's literal prefix, so a
/// section whose bit is missing cannot match any of them and the whole
/// scan is skipped — which is what keeps a 200-spec script (ld's own is
/// that big) from costing 200 comparisons per input section.
#[inline]
pub fn name_bit(name: &[u8]) -> u64 {
    // Three bytes distinguish `.te`xt from `.ro`data from `.da`ta; fewer
    // would put every dotted name in one bucket.
    let n = name.len().min(3);
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in &name[..n] {
        h ^= b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    1u64 << (h >> 58)
}

/// The bit a pattern can match, or all of them when it starts with a
/// wildcard and could match anything.
#[inline]
pub fn pattern_bits(p: &Pattern) -> u64 {
    let prefix = literal_prefix(p);
    if prefix.len() < 3 {
        return u64::MAX;
    }
    name_bit(prefix)
}

#[cfg(test)]
mod tests {
    use super::{SpecAt, SpecIndex, bucket_key, hash};
    use bald_symbol_pattern::Pattern;

    #[test]
    fn exact_ranges_keep_all_hash_collisions_and_merge_in_document_order() {
        let at = |i| SpecAt {
            ordinary: true,
            priority: i,
            cmd_index: i as u32,
            item_index: 0,
        };
        for name in [b"".as_slice(), b"x", b".debug_case", b".\xffz"] {
            let key = hash(name);
            for count in [0, 1, 2, 3, 32, 4096] {
                for before in [0, 1, 256] {
                    for after in [0, 1, 256] {
                        let mut index = SpecIndex::default();
                        if let Some(lower) = key.checked_sub(1) {
                            index.exact.extend((0..before).map(|i| (lower, at(i))));
                        }
                        index.exact.extend((0..count).map(|i| (key, at(i * 3))));
                        if let Some(upper) = key.checked_add(1) {
                            index.exact.extend((0..after).map(|i| (upper, at(i))));
                        }
                        index.always = vec![at(1), at(5), at(9)];
                        let mut expected: Vec<_> = index
                            .exact
                            .iter()
                            .filter(|&&(hash, _)| hash == key)
                            .map(|&(_, at)| at)
                            .collect();
                        expected.extend_from_slice(&index.always);
                        if let Some(bucket) = bucket_key(name) {
                            let candidates = vec![at(2), at(5), at(10)];
                            expected.extend_from_slice(&candidates);
                            index.buckets.insert(bucket, candidates);
                        }
                        expected.sort_unstable();
                        expected.dedup();
                        assert_eq!(
                            index.candidates(name).collect::<Vec<_>>(),
                            expected,
                            "count={count}, before={before}, after={after}, name={name:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn exact_and_wildcard_candidates_match_a_document_order_scan() {
        let mut patterns: Vec<Vec<Pattern>> = [
            vec![".debug_case*"],
            vec![".debug_case17", ".debug_case*"],
            vec!["*"],
            vec!["*17"],
            vec![".text", ".text.*"],
            vec!["x", "δ", ".debug_case[0-9]"],
            vec![".debug_*17"],
            vec!["\\.literal"],
        ]
        .into_iter()
        .map(|names| names.into_iter().map(Pattern::parse).collect())
        .collect();
        patterns.extend((0..64).map(|i| vec![Pattern::parse(&format!(".debug_case{i}"))]));
        let mut index = SpecIndex::default();
        for (cmd_index, patterns) in patterns.iter().enumerate() {
            index.add(
                SpecAt {
                    ordinary: true,
                    priority: cmd_index,
                    cmd_index: cmd_index as u32,
                    item_index: 0,
                },
                patterns,
            );
        }
        index.finish();
        for name in [
            ".debug_case17",
            ".debug_case7",
            ".text",
            ".text.hot",
            "x",
            "δ",
            ".literal",
            "unclaimed",
        ] {
            let matches = |at: &SpecAt| {
                patterns[at.cmd_index as usize]
                    .iter()
                    .any(|pattern| pattern.matches(name.as_bytes()))
            };
            let naive: Vec<_> = (0..patterns.len())
                .map(|cmd_index| SpecAt {
                    ordinary: true,
                    priority: cmd_index,
                    cmd_index: cmd_index as u32,
                    item_index: 0,
                })
                .filter(matches)
                .collect();
            let indexed: Vec<_> = index.candidates(name.as_bytes()).filter(matches).collect();
            assert_eq!(indexed, naive, "{name}");
        }
    }
}
