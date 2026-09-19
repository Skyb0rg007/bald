//! Preserve the data-name total order while caching its common byte prefix.

use bald_wasm_binary::Ref;

fn prefix(name: &str) -> u128 {
    if let Some(bytes) = name.as_bytes().first_chunk::<16>() {
        return u128::from_be_bytes(*bytes);
    }
    let mut bytes = [0; 16];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    u128::from_be_bytes(bytes)
}

pub fn by_name<'a>(
    data: &mut [Ref],
    name: impl Fn(Ref) -> &'a str + Sync,
    pool: Option<&rayon::ThreadPool>,
) {
    let key = |&r: &Ref| (name(r), r.0, r.1);
    if data.len() < 4096 {
        data.sort_unstable_by_key(key);
        return;
    }
    let pool = pool.filter(|pool| pool.current_num_threads() > 1 && data.len() >= 32 * 1024);
    let decorate = |&r: &Ref| (prefix(name(r)), r);
    let compare =
        |a: &(u128, Ref), b: &(u128, Ref)| a.0.cmp(&b.0).then_with(|| key(&a.1).cmp(&key(&b.1)));
    let sorted = if let Some(pool) = pool {
        use rayon::prelude::*;
        pool.install(|| {
            let mut sorted: Vec<_> = data.par_iter().map(decorate).collect();
            sorted.par_sort_unstable_by(compare);
            sorted
        })
    } else {
        let mut sorted: Vec<_> = data.iter().map(decorate).collect();
        sorted.sort_unstable_by(compare);
        sorted
    };
    for (r, (_, sorted)) in data.iter_mut().zip(sorted) {
        *r = sorted;
    }
}

// A class whose names differ only in at most seven trailing bytes has an
// exact native-word spelling key after removing its shared prefix. Long names
// reject this route early. The suffix length breaks NUL-padding aliases. No
// input-specific prefix or naming convention is assumed.
fn first_word(name: &str) -> u64 {
    if let Some(bytes) = name.as_bytes().first_chunk::<8>() {
        return u64::from_be_bytes(*bytes);
    }
    let mut bytes = [0; 8];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    u64::from_be_bytes(bytes)
}

fn short_suffixes<'a>(
    data: &[Ref],
    class: impl Fn(&Ref) -> (bool, bool),
    name: impl Fn(Ref) -> &'a str,
) -> Option<[usize; 4]> {
    let mut first = [None; 4];
    let mut differences = [0u64; 4];
    let mut minimum = [8usize; 4];
    let mut maximum = [0usize; 4];
    for r in data {
        if r.0 > u32::MAX as usize || r.1 > u32::MAX as usize {
            return None;
        }
        let name = name(*r);
        if name.len() > 15 {
            return None;
        }
        let (a, b) = class(r);
        let class = usize::from(a) * 2 + usize::from(b);
        let value = first_word(name);
        differences[class] |= value ^ *first[class].get_or_insert(value);
        minimum[class] = minimum[class].min(name.len());
        maximum[class] = maximum[class].max(name.len());
    }
    let mut lengths = [0; 4];
    for class in 0..4 {
        if first[class].is_none() {
            continue;
        }
        let common = (differences[class].leading_zeros() as usize / 8).min(minimum[class]);
        if maximum[class] - common > 7 {
            return None;
        }
        lengths[class] = common;
    }
    Some(lengths)
}

// Partition by the highest varying key byte before parallel comparison sorts.
// The exact key includes name length, so every bucket can use ordinary tuple
// ordering, including duplicate spellings and arbitrary input coordinates.
fn partitioned_sort(values: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    use rayon::prelude::*;
    let Some(&(first, _)) = values.first() else {
        return values;
    };
    let variation = values
        .iter()
        .fold(0, |bits, &(key, _)| bits | (key ^ first));
    if variation == 0 {
        let mut values = values;
        values.par_sort_unstable();
        return values;
    }
    let shift = (63 - variation.leading_zeros()).saturating_sub(7);
    let bucket = |key: u64| ((key >> shift) & 255) as usize;
    let mut counts = [0usize; 256];
    for &(key, _) in &values {
        counts[bucket(key)] += 1;
    }
    let mut next = [0usize; 256];
    let mut sum = 0;
    for (offset, count) in next.iter_mut().zip(counts) {
        *offset = sum;
        sum += count;
    }
    let mut sorted = vec![(0, 0); values.len()];
    for value in values {
        let offset = &mut next[bucket(value.0)];
        sorted[*offset] = value;
        *offset += 1;
    }
    let mut remaining = sorted.as_mut_slice();
    let mut jobs = Vec::with_capacity(256);
    for count in counts {
        let (group, rest) = remaining.split_at_mut(count);
        if count > 1 {
            jobs.push(group);
        }
        remaining = rest;
    }
    jobs.into_par_iter().for_each(|group| group.sort_unstable());
    sorted
}

/// Include the four storage classes in the cached sort key. Large layouts
/// need only one decoration and sort, without an earlier pass repeatedly
/// loading each chunk's class. Dropping the prefix's low two bits only adds
/// ties; the full name and coordinates still settle every tie.
pub fn by_class_and_name<'a>(
    data: &mut [Ref],
    class: impl Fn(&Ref) -> (bool, bool) + Sync,
    name: impl Fn(Ref) -> &'a str + Sync,
    pool: Option<&rayon::ThreadPool>,
) {
    if data.len() < 4096 {
        data.sort_unstable_by_key(&class);
        let mut remaining = data;
        while let Some(first) = remaining.first() {
            let current = class(first);
            let end = remaining.partition_point(|key| class(key) == current);
            let (group, rest) = remaining.split_at_mut(end);
            by_name(group, &name, pool);
            remaining = rest;
        }
        return;
    }
    if let Some(prefixes) = short_suffixes(data, &class, &name) {
        // Both coordinates were checked by the prefix pass. A sixteen-byte
        // record keeps one native spelling key and a reversible coordinate.
        let unpack = |r: u64| ((r >> 32) as usize, (r as u32) as usize);
        let decorate = |&r: &Ref| {
            let (first, second) = class(&r);
            let class = usize::from(first) * 2 + usize::from(second);
            let spelling = name(r).as_bytes();
            let suffix = &spelling[prefixes[class]..];
            let mut bytes = [0; 8];
            bytes[..suffix.len()].copy_from_slice(suffix);
            // Seven suffix bytes leave six low bits after the class shift.
            // Equal padded byte words differ only by trailing NULs; their
            // lengths give precisely the full string order in that case.
            (
                ((class as u64) << 62) | (u64::from_be_bytes(bytes) >> 2) | suffix.len() as u64,
                ((r.0 as u64) << 32) | r.1 as u64,
            )
        };
        let sorted = if let Some(pool) =
            pool.filter(|pool| pool.current_num_threads() > 1 && data.len() >= 32768)
        {
            use rayon::prelude::*;
            pool.install(|| {
                let sorted: Vec<_> = data.par_iter().map(decorate).collect();
                partitioned_sort(sorted)
            })
        } else {
            let mut sorted: Vec<_> = data.iter().map(decorate).collect();
            sorted.sort_unstable();
            sorted
        };
        for (r, (_, sorted)) in data.iter_mut().zip(sorted) {
            *r = unpack(sorted);
        }
        return;
    }
    let decorate = |&r: &Ref| {
        let (first, second) = class(&r);
        let class = (u128::from(first) << 1) | u128::from(second);
        ((class << 126) | (prefix(name(r)) >> 2), r)
    };
    let compare = |a: &(u128, Ref), b: &(u128, Ref)| {
        a.0.cmp(&b.0)
            .then_with(|| (name(a.1), a.1).cmp(&(name(b.1), b.1)))
    };
    let sorted = if let Some(pool) =
        pool.filter(|pool| pool.current_num_threads() > 1 && data.len() >= 8192)
    {
        use rayon::prelude::*;
        pool.install(|| {
            let mut sorted: Vec<_> = data.par_iter().map(decorate).collect();
            sorted.par_sort_unstable_by(compare);
            sorted
        })
    } else {
        let mut sorted: Vec<_> = data.iter().map(decorate).collect();
        sorted.sort_unstable_by(compare);
        sorted
    };
    for (r, (_, sorted)) in data.iter_mut().zip(sorted) {
        *r = sorted;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_partition_preserves_tuple_order_for_skew_aliases_and_extremes() {
        for mode in 0..5 {
            let values: Vec<_> = (0..40000u64)
                .rev()
                .map(|i| {
                    let key = match mode {
                        0 => 17,
                        1 => {
                            if i % 100 == 0 {
                                u64::MAX
                            } else {
                                i % 5
                            }
                        }
                        2 => (i % 256) << 56,
                        3 => i.wrapping_mul(0x9e3779b97f4a7c15),
                        _ => (i % 19) | (u64::MAX << 8),
                    };
                    (key, i % 7919)
                })
                .collect();
            let mut expected = values.clone();
            expected.sort_unstable();
            for threads in [1, 2, 8] {
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .build()
                    .unwrap();
                let actual = pool.install(|| partitioned_sort(values.clone()));
                assert_eq!(actual, expected, "mode={mode}, threads={threads}");
                assert!(pool.install(|| partitioned_sort(vec![])).is_empty());
            }
        }
    }

    #[test]
    fn exact_suffix_order_preserves_embedded_and_trailing_nuls() {
        let spellings = [
            "", "\0", "\0\0", "a", "a\0", "a\0\0", "a\0b", "a\0b\0", "aaaaaaa", "aaaaaa\0", "λ",
            "λ\0", "λ\0\0",
        ];
        let names: Vec<_> = (0..40000)
            .map(|i| format!("prefix{:x}{}", i % 4, spellings[(i / 4) % spellings.len()]))
            .collect();
        let name = |r: Ref| names[r.0 * 10000 + r.1].as_str();
        let class = |r: &Ref| ((r.1 % 4) >= 2, !r.1.is_multiple_of(2));
        let data: Vec<_> = (0..names.len())
            .rev()
            .map(|i| (i / 10000, i % 10000))
            .collect();
        assert!(short_suffixes(&data, class, name).is_some());
        let mut expected = data.clone();
        expected.sort_unstable_by_key(|r| (class(r), name(*r), *r));
        for threads in [1, 2, 8] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let mut actual = data.clone();
            by_class_and_name(&mut actual, class, name, Some(&pool));
            assert_eq!(actual, expected, "threads={threads}");
        }
    }

    #[test]
    fn compact_suffixes_keep_large_coordinates_on_the_wide_path() {
        let Some(wide) = (u32::MAX as usize).checked_add(1) else {
            return;
        };
        let mut data: Vec<_> = (0..4096)
            .rev()
            .flat_map(|i| [(wide + i, 0), (0, wide + i)])
            .collect();
        let mut expected = data.clone();
        expected.sort_unstable();
        by_class_and_name(&mut data, |_| (false, false), |_| "same", None);
        assert_eq!(data, expected);
    }

    #[test]
    fn short_suffix_classes_match_full_name_order_with_aliases_and_fallback() {
        let mut names: Vec<_> = (0..36_000)
            .map(|i| {
                let prefix = ["tls.", "bss.", "data.", "read."][i % 4];
                let suffix = match i % 97 {
                    0 => "λ\0".to_owned(),
                    1 => "λ\0\0".to_owned(),
                    _ => format!("{}", i % 9000),
                };
                format!("{prefix}{}{suffix}", if i % 11 == 0 { "μ" } else { "λ" })
            })
            .collect();
        names.push("a long spelling must use the original wide key".into());
        let name = |r: Ref| names[r.0 * 9000 + r.1].as_str();
        let class = |r: &Ref| {
            let index = r.0 * 9000 + r.1;
            (index % 4 >= 2, !index.is_multiple_of(2))
        };
        for count in [4095, 4096, 32768, 36000, 36001] {
            let data: Vec<_> = (0..count).rev().map(|i| (i / 9000, i % 9000)).collect();
            let mut expected = data.clone();
            expected.sort_unstable_by_key(|r| (class(r), name(*r), *r));
            for threads in [1, 2, 8] {
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .build()
                    .unwrap();
                let mut actual = data.clone();
                by_class_and_name(&mut actual, class, name, Some(&pool));
                assert_eq!(actual, expected, "count={count} threads={threads}");
            }
        }
    }

    #[test]
    fn cached_prefix_keeps_unicode_nul_prefixes_and_alias_ties_in_order() {
        let names: Vec<_> = (0..36000)
            .map(|i| match i % 8 {
                0 => "same".to_owned(),
                1 => format!(".data.symbol_{i}"),
                2 => String::new(),
                3 => "A".repeat(i % 33),
                4 => format!("λ.☃.{i}"),
                5 => format!("{}{:05}", "long-common-prefix".repeat(3), 36000 - i),
                6 => "\0".repeat(i % 21),
                _ => format!("0123456789abcde\0{}", i % 3),
            })
            .collect();
        let name = |r: Ref| names[r.0 * 9000 + r.1].as_str();
        for count in [0, 1, 4095, 4096, 8191, 8192, 8193, 32767, 36000] {
            let data: Vec<_> = (0..count).rev().map(|i| (i / 9000, i % 9000)).collect();
            let mut expected = data.clone();
            expected.sort_unstable_by_key(|&r| (name(r), r.0, r.1));
            let mut actual = data.clone();
            by_name(&mut actual, name, None);
            assert_eq!(actual, expected);
            for threads in [1, 2, 8] {
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .build()
                    .unwrap();
                let mut actual = data.clone();
                by_name(&mut actual, name, Some(&pool));
                assert_eq!(actual, expected, "count={count}, threads={threads}");
            }
        }
    }
    #[test]
    fn fused_classes_keep_full_name_and_alias_order() {
        let names: Vec<_> = (0..36000)
            .map(|i| match i % 7 {
                0 => String::new(),
                1 => "same".into(),
                2 => format!("{}{}", "A".repeat(15), ['0', '1', '2', '3'][i % 4]),
                3 => format!("λ.☃.{i}"),
                4 => "\0".repeat(i % 21),
                5 => format!("{}{:05}", "common-prefix".repeat(3), 36000 - i),
                _ => format!(".data.symbol_{i}"),
            })
            .collect();
        let name = |r: Ref| names[r.0 * 9000 + r.1].as_str();
        for count in [0, 1, 4095, 4096, 8191, 8192, 8193, 32767, 36000] {
            let source: Vec<_> = (0..count).rev().map(|i| (i / 9000, i % 9000)).collect();
            for mixed in [false, true] {
                let class = |r: &Ref| {
                    if mixed {
                        (r.1.is_multiple_of(3), r.1.is_multiple_of(5))
                    } else {
                        (true, false)
                    }
                };
                let mut expected = source.clone();
                expected.sort_unstable_by_key(|&r| (class(&r), name(r), r));
                let mut actual = source.clone();
                by_class_and_name(&mut actual, class, name, None);
                assert_eq!(actual, expected);
                for threads in [1, 2, 8] {
                    let pool = rayon::ThreadPoolBuilder::new()
                        .num_threads(threads)
                        .build()
                        .unwrap();
                    let mut actual = source.clone();
                    by_class_and_name(&mut actual, class, name, Some(&pool));
                    assert_eq!(
                        actual, expected,
                        "count={count}, mixed={mixed}, threads={threads}"
                    );
                }
            }
        }
    }
}
