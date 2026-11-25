use bald_cache_codec::Cursor;
use bald_pe_incr_names::dynamic::{put_names, read_names};

fn wire(count: usize) -> Vec<u8> {
    let mut bytes = (count as u64).to_le_bytes().to_vec();
    for i in 0..count {
        let key = if i + 1 == count { u128::MAX } else { i as u128 };
        let kind = (i % 4) as u64;
        let tag =
            kind | if kind == 0 { u64::from(u32::MAX) << 8 } else { 0 } | if kind != 3 && i % 2 == 0 { 16 } else { 0 };
        bytes.extend_from_slice(&key.to_le_bytes());
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(&(u64::MAX - i as u64).to_le_bytes());
    }
    bytes
}

/// The wire rules a row must keep: kinds 0-3, no unused flag bits, a
/// section only on a definition (one that fits `u32`), and no weak `Gone`.
fn valid_tag(tag: u64) -> bool {
    let kind = tag & 15;
    kind <= 3
        && tag & 0xe0 == 0
        && if kind == 0 { tag >> 8 <= u64::from(u32::MAX) } else { tag >> 8 == 0 }
        && !(kind == 3 && tag & 16 != 0)
}

/// Whether `bytes` holds a complete table of valid rows in increasing key order.
fn well_formed(bytes: &[u8]) -> bool {
    let Some(count) = bytes.get(..8).map(|b| u64::from_le_bytes(b.try_into().unwrap())) else {
        return false;
    };
    let Some(rows) = usize::try_from(count).ok().and_then(|c| c.checked_mul(32)).and_then(|n| bytes.get(8..8 + n))
    else {
        return false;
    };
    let rows: Vec<_> = rows.chunks(32).collect();
    rows.iter().all(|row| valid_tag(u64::from_le_bytes(row[16..24].try_into().unwrap())))
        && rows.windows(2).all(|pair| pair[0][..16].iter().rev().lt(pair[1][..16].iter().rev()))
}

fn compare(bytes: &[u8]) {
    let mut cursor = Cursor::new(bytes);
    match read_names(&mut cursor) {
        Some(rows) => {
            assert!(well_formed(bytes), "accepted a malformed table");
            let mut encoded = Vec::new();
            put_names(&mut encoded, &rows);
            assert_eq!(encoded, &bytes[..encoded.len()]);
            assert_eq!(cursor.remaining(), &bytes[encoded.len()..]);
        }
        None => assert!(!well_formed(bytes), "rejected a well-formed table"),
    }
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
fn tag_and_key_rules_decide_acceptance() {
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
fn every_truncation_and_oversized_count_is_rejected() {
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
