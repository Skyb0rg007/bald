//! GNU armap name order, independent of member extraction and object symtabs.
/// The GNU armap's names, in index order, and the run of bytes they and
/// their NULs fill.
pub fn gnu(data: &[u8], wide: bool) -> Option<(Vec<&[u8]>, &[u8])> {
    let width = if wide { 8 } else { 4 };
    let mut count = 0usize;
    for &byte in data.get(..width)? {
        count = count.checked_mul(256)?.checked_add(byte as usize)?;
    }
    let start = count.checked_add(1)?.checked_mul(width)?;
    let bytes = data.get(start..)?;
    let mut names = names_parallel(bytes, count.min(bytes.len()));
    if names.len() < count {
        return None;
    }
    names.truncate(count);
    // Each name ends at a NUL, and the next begins right after it.
    let end = names.last().map_or(0, |name| name.as_ptr() as usize + name.len() + 1 - bytes.as_ptr() as usize);
    Some((names, &bytes[..end]))
}

/// Every NUL-terminated string in `bytes`, in order; an unterminated tail is
/// not one. A large table is split at NULs and its runs read in parallel.
fn names_parallel(bytes: &[u8], capacity: usize) -> Vec<&[u8]> {
    use rayon::prelude::*;
    const RUN: usize = 1 << 20;
    fn serial(mut bytes: &[u8], capacity: usize) -> Vec<&[u8]> {
        let mut names = Vec::with_capacity(capacity);
        while let Some(end) = bald_byte_search::find(0, bytes) {
            names.push(&bytes[..end]);
            bytes = &bytes[end + 1..];
        }
        names
    }
    if bytes.len() < 4 * RUN || rayon::current_num_threads() == 1 {
        return serial(bytes, capacity);
    }
    // Each run starts just after a NUL, so runs hold whole names.
    let mut starts = vec![0];
    let mut at = RUN;
    while at < bytes.len() {
        match bald_byte_search::find(0, &bytes[at..]) {
            Some(nul) if at + nul + 1 < bytes.len() => {
                starts.push(at + nul + 1);
                at += nul + 1 + RUN;
            }
            _ => break,
        }
    }
    starts.push(bytes.len());
    let runs: Vec<Vec<&[u8]>> =
        starts.par_windows(2).map(|run| serial(&bytes[run[0]..run[1]], (run[1] - run[0]) / 16)).collect();
    let mut names = Vec::with_capacity(runs.iter().map(Vec::len).sum());
    runs.into_iter().for_each(|run| names.extend(run));
    names
}

pub fn bsd(data: &[u8]) -> Option<Vec<&[u8]>> {
    for little in [true, false] {
        if let Some(names) = bsd_endian(data, little) {
            return Some(names);
        }
    }
    None
}
fn bsd_endian(data: &[u8], little: bool) -> Option<Vec<&[u8]>> {
    let word = |at: usize| -> Option<usize> {
        let bytes = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) } as usize)
    };
    let size = word(0)?;
    if size % 8 != 0 {
        return None;
    }
    let end = 4usize.checked_add(size)?;
    let strings = data.get(end.checked_add(4)?..end.checked_add(4)?.checked_add(word(end)?)?)?;
    let mut names = Vec::new();
    for row in (4..end).step_by(8) {
        let bytes = strings.get(word(row)?..)?;
        let len = bytes.iter().position(|b| *b == 0)?;
        names.push(&bytes[..len]);
    }
    Some(names)
}
#[cfg(test)]
mod tests {
    use super::{bsd, gnu};
    #[test]
    fn gnu_widths_preserve_index_order_and_reject_truncation() {
        for wide in [false, true] {
            let mut bytes = Vec::new();
            for value in [2u64, 100, 80] {
                if wide {
                    bytes.extend(value.to_be_bytes());
                } else {
                    bytes.extend((value as u32).to_be_bytes());
                }
            }
            bytes.extend(b"second\0first\0");
            let (names, run) = gnu(&bytes, wide).unwrap();
            assert_eq!(names, [b"second".to_vec(), b"first".to_vec()]);
            assert_eq!(run, b"second\0first\0");
            bytes.pop();
            assert!(gnu(&bytes, wide).is_none());
        }
    }
    #[test]
    fn large_gnu_tables_split_at_names_and_keep_the_count() {
        // Past the parallel threshold, with names of every length mod 64
        // and an unterminated tail; the index counts all but the last two.
        let names: Vec<Vec<u8>> =
            (0..400_000).map(|i: usize| format!("{i:0>width$}", width = i % 64).into_bytes()).collect();
        let count = names.len() - 2;
        let mut bytes = (count as u32).to_be_bytes().to_vec();
        bytes.extend(std::iter::repeat_n(0, 4 * count));
        let start = bytes.len();
        for name in &names {
            bytes.extend(name);
            bytes.push(0);
        }
        bytes.extend(b"tail");
        let pool = rayon::ThreadPoolBuilder::new().num_threads(4).build().unwrap();
        let (found, run) = pool.install(|| gnu(&bytes, false)).unwrap();
        assert_eq!(found.len(), count);
        assert!(found.iter().zip(&names).all(|(found, name)| *found == name.as_slice()));
        assert_eq!(run.as_ptr() as usize - bytes.as_ptr() as usize, start);
        assert_eq!(run.len(), names[..count].iter().map(|name| name.len() + 1).sum::<usize>());
        let short = (names.len() as u32 + 1).to_be_bytes();
        bytes[..4].copy_from_slice(&short);
        assert!(pool.install(|| gnu(&bytes, false)).is_none());
    }
    #[test]
    fn bsd_endianness_and_string_offsets() {
        for little in [false, true] {
            let mut bytes = Vec::new();
            for value in [16u32, 6, 100, 0, 80, 13] {
                bytes.extend(if little { value.to_le_bytes() } else { value.to_be_bytes() });
            }
            bytes.extend(b"first\0second\0");
            assert_eq!(bsd(&bytes).unwrap(), [b"second".to_vec(), b"first".to_vec()]);
        }
    }
}
