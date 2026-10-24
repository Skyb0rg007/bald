mod reference;

use bald_cache_codec::Cursor;
use bald_pe_incr_names::dynamic::{put_names, read_names};

fn wire(count: usize) -> Vec<u8> {
    let mut bytes = (count as u64).to_le_bytes().to_vec();
    for i in 0..count {
        let key = if i + 1 == count { u128::MAX } else { i as u128 };
        let kind = (i % 4) as u64;
        let tag =
            kind | if kind == 0 {
                u64::from(u32::MAX) << 8
            } else {
                0
            } | if kind != 3 && i % 2 == 0 { 16 } else { 0 };
        bytes.extend_from_slice(&key.to_le_bytes());
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(&(u64::MAX - i as u64).to_le_bytes());
    }
    bytes
}

fn compare(bytes: &[u8]) {
    let mut actual = Cursor::new(bytes);
    let mut expected = Cursor::new(bytes);
    let actual_rows = read_names(&mut actual).map(|rows| {
        let mut bytes = Vec::new();
        put_names(&mut bytes, &rows);
        bytes
    });
    let expected_rows = reference::read_names(&mut expected).map(|rows| {
        let mut bytes = Vec::new();
        reference::put_names(&mut bytes, &rows);
        bytes
    });
    assert_eq!(actual_rows, expected_rows);
    assert_eq!(actual.remaining(), expected.remaining());
}

#[test]
fn all_row_paths_preserve_wire_values_and_trailing_bytes() {
    for count in [0, 1, 2, 3, 4, 7, 8, 16, 31, 32, 255, 256, 4096, 65536] {
        let mut bytes = wire(count);
        compare(&bytes);
        bytes.extend_from_slice(&[0xa5; 37]);
        compare(&bytes);
        let mut cursor = Cursor::new(&bytes);
        let rows = read_names(&mut cursor).unwrap();
        let mut encoded = Vec::new();
        put_names(&mut encoded, &rows);
        assert_eq!(encoded, &bytes[..bytes.len() - 37]);
        assert_eq!(cursor.remaining(), &[0xa5; 37]);
    }
}

#[test]
fn tag_and_key_rejections_preserve_the_original_cursor_position() {
    for flags in 0..=255u64 {
        for section in [0, 1, u64::from(u32::MAX), 1 << 32, (1 << 56) - 1] {
            for row in 0..3 {
                let mut bytes = wire(3);
                let at = 8 + row * 32 + 16;
                bytes[at..at + 8].copy_from_slice(&((section << 8) | flags).to_le_bytes());
                compare(&bytes);
            }
        }
    }
    for count in [2, 3, 4, 17, 256] {
        for row in 0..count {
            for key in [0, 1, u128::MAX] {
                let mut bytes = wire(count);
                let at = 8 + row * 32;
                bytes[at..at + 16].copy_from_slice(&key.to_le_bytes());
                compare(&bytes);
            }
        }
    }
}

#[test]
fn every_truncation_and_oversized_count_preserves_cursor_state() {
    let bytes = wire(17);
    for end in 0..bytes.len() {
        compare(&bytes[..end]);
    }
    for count in [0, 1, 17, 18, u32::MAX as u64, u64::MAX] {
        let mut bytes = bytes.clone();
        bytes[..8].copy_from_slice(&count.to_le_bytes());
        compare(&bytes);
    }
}
