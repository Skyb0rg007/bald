use bald_cache_codec::{Cursor, write_u64};

// Original ranges implementation, using the unchanged checked scalar API.
fn original(cursor: &mut Cursor<'_>, limit: usize) -> Option<Vec<(usize, usize)>> {
    cursor.list(16, |c| {
        let start = c.num()?;
        let end = c.num()?;
        if start > end || end > limit {
            return None;
        }
        Some((start, end))
    })
}
fn check(bytes: &[u8], skip: usize, limit: usize) {
    let mut actual = Cursor::new(bytes);
    let mut expected = Cursor::new(bytes);
    assert_eq!(actual.take(skip), expected.take(skip));
    assert_eq!(actual.ranges(limit), original(&mut expected, limit));
    assert_eq!(actual.remaining(), expected.remaining());
    assert_eq!(actual.remaining().as_ptr(), expected.remaining().as_ptr());
    assert_eq!(actual.word(), expected.word());
    assert_eq!(actual.remaining_len(), expected.remaining_len());
}
#[test]
fn values_limits_truncations_and_alignments_preserve_cursor_state() {
    let values = [
        0,
        1,
        3,
        4,
        u64::from(u32::MAX),
        u64::from(u32::MAX) + 1,
        u64::MAX,
    ];
    for padding in 0..16 {
        for &start in &values {
            for &end in &values {
                let mut bytes = vec![0xaa; padding];
                write_u64(&mut bytes, 1);
                write_u64(&mut bytes, start);
                write_u64(&mut bytes, end);
                bytes.extend_from_slice(b"next field");
                for len in padding..=bytes.len() {
                    for limit in [0, 1, 3, 4, usize::MAX] {
                        check(&bytes[..len], padding, limit);
                    }
                }
            }
        }
    }
}
#[test]
fn many_records_and_corrupt_counts_match_original() {
    let mut seed = 0x9e3779b97f4a7c15u64;
    for count in [0usize, 1, 2, 4, 17, 64, 256, 4096] {
        for corrupt in [None, Some(0), Some(count / 2), count.checked_sub(1)] {
            let mut bytes = Vec::new();
            write_u64(&mut bytes, count as u64);
            for i in 0..count {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let start = seed % 1_000_000;
                let end = if corrupt == Some(i) {
                    start.saturating_sub(1)
                } else {
                    start + 17
                };
                write_u64(&mut bytes, start);
                write_u64(&mut bytes, end);
            }
            bytes.extend_from_slice(&[0x5a; 32]);
            for limit in [0, 1_000_017, usize::MAX] {
                check(&bytes, 0, limit);
            }
            for bad_count in [count as u64 + 3, u64::from(u32::MAX) + 1, u64::MAX] {
                bytes[..8].copy_from_slice(&bad_count.to_le_bytes());
                check(&bytes, 0, usize::MAX);
            }
        }
    }
}
