use super::{decode, encode};
use alloc::{vec, vec::Vec};

#[test]
fn tuples_have_a_stable_header_and_checked_varints() {
    let rows = [[0, 127, 128, 16384]];
    let mut expected = b"BIDX001\x04".to_vec();
    expected.extend_from_slice(&1u64.to_le_bytes());
    expected.extend_from_slice(&[0, 127, 128, 1, 128, 128, 1]);
    assert_eq!(encode(&rows).unwrap(), expected);
    assert_eq!(decode::<4>(&expected), Some(rows.to_vec()));
    for end in 0..expected.len() {
        assert!(decode::<4>(&expected[..end]).is_none());
    }
    assert!(decode::<3>(&expected).is_none());
    let mut corrupt = expected.clone();
    corrupt[0] = 0;
    assert!(decode::<4>(&corrupt).is_none());
    corrupt = expected.clone();
    corrupt[8..16].fill(0xff);
    assert!(decode::<4>(&corrupt).is_none());
    corrupt = expected;
    corrupt.push(0);
    assert!(decode::<4>(&corrupt).is_none());
    assert!(encode::<0>(&[]).is_none());
    assert!(encode::<256>(&[]).is_none());
    assert!(decode::<0>(&[]).is_none());
    assert!(decode::<256>(&[]).is_none());
}

#[test]
fn tuple_widths_and_full_host_values_roundtrip() {
    let values = [0, 1, 127, 128, 16383, 16384, usize::MAX];
    let rows: Vec<_> = values
        .iter()
        .map(|&v| [v, v / 2, v.wrapping_add(1), !v])
        .collect();
    assert_eq!(decode::<4>(&encode(&rows).unwrap()), Some(rows));
    assert_eq!(
        decode::<1>(&encode(&[[usize::MAX]]).unwrap()),
        Some(vec![[usize::MAX]])
    );
    assert_eq!(decode::<8>(&encode(&[[0; 8]]).unwrap()), Some(vec![[0; 8]]));
    assert_eq!(decode::<4>(&encode::<4>(&[]).unwrap()), Some(Vec::new()));
    let mut random = 0x123456789abcdef0u64;
    for count in [1, 3, 4, 32, 1000] {
        let rows: Vec<[usize; 4]> = (0..count)
            .map(|_| {
                core::array::from_fn(|_| {
                    random ^= random << 13;
                    random ^= random >> 7;
                    random ^= random << 17;
                    random as usize
                })
            })
            .collect();
        assert_eq!(decode::<4>(&encode(&rows).unwrap()), Some(rows));
    }
}

#[test]
fn overflowing_and_excessive_varints_fail() {
    let mut bytes = encode(&[[0usize]]).unwrap();
    bytes.truncate(16);
    bytes.extend_from_slice(&[0xff; 9]);
    bytes.push(2);
    assert!(decode::<1>(&bytes).is_none());
    bytes.truncate(16);
    bytes.extend_from_slice(&[0x80; 11]);
    assert!(decode::<1>(&bytes).is_none());
    bytes.truncate(16);
    bytes.extend_from_slice(&[0xff; 9]);
    bytes.push(1);
    let decoded = decode::<1>(&bytes);
    if usize::BITS == 64 {
        assert_eq!(decoded, Some(vec![[usize::MAX]]));
    } else {
        assert!(decoded.is_none());
    }
}
