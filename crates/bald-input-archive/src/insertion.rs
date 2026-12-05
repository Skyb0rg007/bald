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
    // Each run reserves exactly its names: reserving one row per 16 bytes
    // touched a fresh huge page per run (Zed: ~1 GB zeroed for 35 MB of rows).
    let runs: Vec<Vec<&[u8]>> = (starts.par_windows(2).map(|run| &bytes[run[0]..run[1]]))
        .map(|run| serial(run, memchr::memchr_iter(0, run).count()))
        .collect();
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
    let mut names = Vec::with_capacity(size / 8);
    // Rows may share or overlap strings, so scanning from each one can cost
    // rows × string bytes. Past a few passes' worth of scanning, look each
    // end up among the table's NULs instead.
    let (mut scanned, mut nuls) = (0usize, None::<Vec<usize>>);
    for row in (4..end).step_by(8) {
        let start = word(row)?;
        let bytes = strings.get(start..)?;
        let len = match &nuls {
            Some(nuls) => *nuls.get(nuls.partition_point(|&nul| nul < start))? - start,
            None => {
                let len = bald_byte_search::find(0, bytes)?;
                scanned += len;
                if scanned > 4 * strings.len() {
                    let mut found = Vec::new();
                    let mut at = 0;
                    while let Some(nul) = bald_byte_search::find(0, &strings[at..]) {
                        found.push(at + nul);
                        at += nul + 1;
                    }
                    nuls = Some(found);
                }
                len
            }
        };
        names.push(&bytes[..len]);
    }
    Some(names)
}
#[cfg(test)]
mod tests {
    use super::{bsd, gnu};
    use bald_binary_read::endian::{ByteOrder, Le};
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
    fn bsd_rows_sharing_a_long_string_stay_linear() {
        // Every row names somewhere inside one long string, then a short one.
        let long = 1 << 16;
        let rows = 20_000usize;
        let mut bytes = ((rows * 8) as u32).to_le_bytes().to_vec();
        for row in 0..rows {
            let offset = if row == rows - 1 { long as u32 + 1 } else { (row % 1000) as u32 };
            bytes.extend(offset.to_le_bytes());
            bytes.extend(0u32.to_le_bytes());
        }
        bytes.extend((long as u32 + 4).to_le_bytes());
        bytes.extend(std::iter::repeat_n(b'a', long));
        bytes.extend(b"\0ab\0");
        let start = std::time::Instant::now();
        let names = bsd(&bytes).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(1), "{:?}", start.elapsed());
        assert_eq!(names.len(), rows);
        assert_eq!(names[0].len(), long);
        assert_eq!(names[999].len(), long - 999);
        assert_eq!(names[rows - 1], b"ab");
        // An unterminated row is refused on either path.
        let at = 4 + 8 * (rows - 1);
        Le::put_at::<u32>(&mut bytes, at, long as u32 + 4);
        assert!(bsd(&bytes).is_none());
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
