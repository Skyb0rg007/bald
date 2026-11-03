//! Order DLL groups without sorting every provider key. Symbols within each
//! DLL are sorted by the builders; equal symbols must have equal provider keys.
use super::{DllKey, Needed};
use bstr::ByteSlice;
use rustc_hash::FxHashMap;

struct Group<K> {
    minimum: K,
    first: u32,
    count: u32,
    slot: usize,
}

/// Preserve the first representative of the global stable provider-key sort.
/// `key` must consistently return the selected provider's key for a symbol.
pub fn sort<K: Copy + Ord>(needed: &mut [Needed], key: impl Fn(&[u8]) -> K) {
    let Some(mut permutation) = permutation(needed, &key) else {
        needed.sort_by_cached_key(|import| key(import.symbol.as_slice()));
        return;
    };
    for sorted in 0..needed.len() {
        let mut original = permutation[sorted] as usize;
        while original < sorted {
            original = permutation[original] as usize;
        }
        permutation[sorted] = original as u32;
        needed.swap(sorted, original);
    }
}

fn permutation<K: Copy + Ord>(needed: &[Needed], key: &impl Fn(&[u8]) -> K) -> Option<Vec<u32>> {
    if needed.len() < 64 || needed.len() > u32::MAX as usize {
        return None;
    }
    // Bound sparse group metadata below the scratch saved by the linear
    // permutation. Dense DLL sets retain the exact full-key sort.
    let limit = needed.len() / 64;
    let mut indices = FxHashMap::default();
    let mut groups = Vec::<Group<K>>::new();
    let mut memberships = Vec::with_capacity(needed.len());
    for (at, import) in needed.iter().enumerate() {
        let candidate = key(import.symbol.as_slice());
        let next = groups.len();
        let slot = *indices.entry(DllKey(import.dll.as_bstr())).or_insert(next);
        if slot == next {
            if next == limit {
                return None;
            }
            groups.push(Group { minimum: candidate, first: at as u32, count: 0, slot });
        }
        let group = &mut groups[slot];
        group.count += 1;
        if candidate < group.minimum {
            group.minimum = candidate;
            group.first = at as u32;
        }
        memberships.push(slot as u32);
    }
    groups.sort_unstable_by(|a, b| a.minimum.cmp(&b.minimum).then_with(|| a.first.cmp(&b.first)));
    let mut cursors = vec![(0u32, 0u32); groups.len()];
    let mut permutation = vec![0; needed.len()];
    let mut start = 0;
    for group in groups {
        permutation[start as usize] = group.first;
        cursors[group.slot] = (start + 1, group.first);
        start += group.count;
    }
    for (at, slot) in memberships.into_iter().enumerate() {
        let (cursor, first) = &mut cursors[slot as usize];
        if at as u32 != *first {
            permutation[*cursor as usize] = at as u32;
            *cursor += 1;
        }
    }
    Some(permutation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouping_matches_global_provider_order_for_spelling_ties_and_table_bytes() {
        for count in [63, 512] {
            let source: Vec<_> = (0..count)
                .map(|at| {
                    let id = at * 37 % 128;
                    let dll = ["A.dll", "B.dll", "C.dll"][id % 3];
                    Needed {
                        dll: if at / 128 % 2 == 0 { dll.into() } else { dll.to_lowercase().into() },
                        symbol: format!("s{id}").into(),
                        name: format!("export{id}").into(),
                        hint: at as u16,
                        by_ordinal: id % 11 == 0,
                    }
                })
                .collect();
            let key = |symbol: &[u8]| {
                let id: u16 = std::str::from_utf8(&symbol[1..]).unwrap().parse().unwrap();
                ((id / 32) as u8, (id % 3) as u8, id / 6)
            };
            let mut expected = source.clone();
            expected.sort_by_cached_key(|n| key(n.symbol.as_slice()));
            let mut actual = source;
            sort(&mut actual, key);
            let firsts = |rows: &[Needed]| {
                let mut seen = std::collections::HashSet::new();
                rows.iter()
                    .filter(|n| seen.insert(n.dll.to_ascii_lowercase()))
                    .map(|n| (n.dll.clone(), n.symbol.clone(), n.hint))
                    .collect::<Vec<_>>()
            };
            assert_eq!(firsts(&actual), firsts(&expected));
            for selected in [None, Some(false), Some(true)] {
                let keep = |n: &&Needed| selected.is_none_or(|a| n.dll.as_slice().eq_ignore_ascii_case(b"a.dll") == a);
                let actual: Vec<_> = actual.iter().filter(keep).cloned().collect();
                let expected: Vec<_> = expected.iter().filter(keep).cloned().collect();
                for entry in [4, 8] {
                    let a = crate::plan(&actual, entry).unwrap();
                    let b = crate::plan(&expected, entry).unwrap();
                    assert_eq!(crate::write(&a, 0x1000).unwrap(), crate::write(&b, 0x1000).unwrap());
                    assert_eq!(a.slot_off, b.slot_off);
                    let a = crate::plan_mixed(&actual, 80, 0x1000, 0x2000, entry).unwrap();
                    let b = crate::plan_mixed(&expected, 80, 0x1000, 0x2000, entry).unwrap();
                    assert_eq!(crate::write(&a, 0x1000).unwrap(), crate::write(&b, 0x1000).unwrap());
                }
                for (arm64, i386) in [(false, false), (true, false), (false, true)] {
                    let a = crate::delay::plan(&actual, arm64, i386).unwrap();
                    let b = crate::delay::plan(&expected, arm64, i386).unwrap();
                    let base = if i386 { 0x400000 } else { 0x140000000 };
                    let a = crate::delay::write(&a, (0x1000, 0x2000), 0x3000, 0x4000, base, 0x5000).unwrap();
                    let b = crate::delay::write(&b, (0x1000, 0x2000), 0x3000, 0x4000, base, 0x5000).unwrap();
                    assert_eq!(
                        (a.data, a.writable, a.text, a.pdata, a.xdata, a.base_relocations),
                        (b.data, b.writable, b.text, b.pdata, b.xdata, b.base_relocations)
                    );
                }
            }
        }
    }
}
