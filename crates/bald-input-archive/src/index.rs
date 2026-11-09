//! GNU lazy extraction is driven by the archive's names and member offsets.
use rustc_hash::FxHashMap;
use std::ops::Range;

pub struct Index<'a> {
    names: Vec<&'a [u8]>,
    runs: Vec<(usize, Range<usize>)>,
    scattered: Option<FxHashMap<usize, Vec<&'a [u8]>>>,
}
impl<'a> Index<'a> {
    pub fn parse(data: &'a [u8], wide: bool) -> Option<Self> {
        if wide { Self::parse_words::<8>(data) } else { Self::parse_words::<4>(data) }
    }
    fn parse_words<const WIDTH: usize>(data: &'a [u8]) -> Option<Self> {
        let word = |bytes: &[u8]| -> Option<usize> {
            if WIDTH == 4 {
                Some(u32::from_be_bytes(bytes.try_into().ok()?) as usize)
            } else {
                usize::try_from(u64::from_be_bytes(bytes.try_into().ok()?)).ok()
            }
        };
        let count = word(data.get(..WIDTH)?)?;
        let start = count.checked_add(1)?.checked_mul(WIDTH)?;
        let offsets = data.get(WIDTH..start)?;
        let mut bytes = data.get(start..)?;
        if count > bytes.len() {
            return None;
        }
        let mut names = Vec::with_capacity(count);
        // The common short-name case needs one bounded word load, rather
        // than a libc call per name. Long names retain the SIMD byte search.
        for _ in 0..count {
            let end = if bytes.len() >= 8 {
                let value = u64::from_le_bytes(bytes[..8].try_into().ok()?);
                let zeros = value.wrapping_sub(0x0101_0101_0101_0101) & !value & 0x8080_8080_8080_8080;
                if zeros != 0 { zeros.trailing_zeros() as usize / 8 } else { bald_byte_search::find(0, bytes)? }
            } else {
                bald_byte_search::find(0, bytes)?
            };
            names.push(&bytes[..end]);
            bytes = &bytes[end + 1..];
        }
        let mut runs: Vec<(usize, Range<usize>)> = Vec::new();
        for (slot, bytes) in offsets.as_chunks::<WIDTH>().0.iter().enumerate() {
            let offset = word(bytes)?;
            if let Some((last, range)) = runs.last_mut() {
                if offset == *last {
                    range.end = slot + 1;
                    continue;
                }
                if offset < *last {
                    let mut scattered: FxHashMap<usize, Vec<&[u8]>> = FxHashMap::default();
                    for (slot, bytes) in offsets.as_chunks::<WIDTH>().0.iter().enumerate() {
                        scattered.entry(word(bytes)?).or_default().push(names[slot]);
                    }
                    return Some(Self { names: Vec::new(), runs: Vec::new(), scattered: Some(scattered) });
                }
            }
            runs.push((offset, slot..slot + 1));
        }
        Some(Self { names, runs, scattered: None })
    }
    pub fn names(&self, offset: usize) -> &[&'a [u8]] {
        if let Some(scattered) = &self.scattered {
            return scattered.get(&offset).map_or(&[], Vec::as_slice);
        }
        self.runs
            .binary_search_by_key(&offset, |(offset, _)| *offset)
            .map_or(&[], |row| &self.names[self.runs[row].1.clone()])
    }
}
#[cfg(test)]
mod tests {
    use super::Index;
    #[test]
    fn names_stay_with_their_indexed_member_for_both_widths() {
        for wide in [false, true] {
            let mut bytes = Vec::new();
            for value in [3u64, 100, 80, 100] {
                if wide {
                    bytes.extend(value.to_be_bytes());
                } else {
                    bytes.extend((value as u32).to_be_bytes());
                }
            }
            bytes.extend(b"second\0first\0second\0");
            let index = Index::parse(&bytes, wide).unwrap();
            assert_eq!(index.names(100), [b"second".as_slice(), b"second".as_slice()]);
            assert_eq!(index.names(80), [b"first".as_slice()]);
            assert!(index.names(10).is_empty());
            bytes.pop();
            assert!(Index::parse(&bytes, wide).is_none());
        }
    }
}

#[cfg(test)]
mod runs_tests {
    use super::Index;
    #[test]
    fn ordered_runs_preserve_all_name_lengths_and_stop_at_declared_count() {
        for wide in [false, true] {
            let mut data = Vec::new();
            let offsets = [64u64; 80].into_iter().chain([128; 80]).collect::<Vec<_>>();
            for value in std::iter::once(offsets.len() as u64).chain(offsets) {
                if wide {
                    data.extend(value.to_be_bytes());
                } else {
                    data.extend((value as u32).to_be_bytes());
                }
            }
            let mut expected = Vec::new();
            for n in 0..160 {
                let mut name = vec![b'x'; n % 40];
                // Exercise bytes adjacent to the zero-byte word detector's
                // subtraction borrows as well as empty names.
                if let Some(byte) = name.last_mut() {
                    *byte = 1;
                }
                data.extend_from_slice(&name);
                data.push(0);
                expected.push(name);
            }
            let index = Index::parse(&data, wide).unwrap();
            assert_eq!(index.names(64), expected[..80].iter().map(Vec::as_slice).collect::<Vec<_>>());
            assert_eq!(index.names(128), expected[80..].iter().map(Vec::as_slice).collect::<Vec<_>>());
            data.pop();
            assert!(Index::parse(&data, wide).is_none());
        }
    }
}
