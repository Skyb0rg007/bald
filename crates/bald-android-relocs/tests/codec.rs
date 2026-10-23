use bald_android_relocs::{bound, encode, encoded_len, pack_into};

// Decode via a wider signed accumulator, independently of the codec's
// field reads and ten-byte sign-extension implementation.
fn signed(bytes: &[u8], at: &mut usize) -> i64 {
    let mut value = 0i128;
    for shift in (0..70).step_by(7) {
        let byte = bytes[*at];
        *at += 1;
        value |= i128::from(byte & 127) << shift;
        if byte & 128 == 0 {
            if byte & 64 != 0 {
                value -= 1i128 << (shift + 7);
            }
            return i64::try_from(value).unwrap();
        }
    }
    panic!("unterminated APS2 integer");
}

fn decode(bytes: &[u8], wide: bool, rela: bool) -> Vec<u8> {
    assert_eq!(&bytes[..4], b"APS2");
    let mut at = 4;
    let count = signed(bytes, &mut at);
    assert!(count >= 0);
    assert_eq!(signed(bytes, &mut at), 0);
    assert_eq!(signed(bytes, &mut at), count);
    assert_eq!(signed(bytes, &mut at), if rela { 8 } else { 0 });
    let width = if wide { 8 } else { 4 };
    let mut raw = Vec::new();
    let (mut address, mut addend) = (0u64, 0i64);
    for _ in 0..count {
        address = address.wrapping_add(signed(bytes, &mut at) as u64);
        raw.extend_from_slice(&address.to_le_bytes()[..width]);
        let info = signed(bytes, &mut at) as u64;
        raw.extend_from_slice(&info.to_le_bytes()[..width]);
        if rela {
            addend = addend.wrapping_add(signed(bytes, &mut at));
            raw.extend_from_slice(&addend.to_le_bytes()[..width]);
        }
    }
    assert_eq!(at, bytes.len());
    raw
}

fn fixture(n: usize, wide: bool, rela: bool) -> Vec<u8> {
    let mut raw = Vec::new();
    let width = if wide { 8 } else { 4 };
    let extremes = [
        0,
        1,
        u64::MAX,
        i64::MIN as u64,
        u64::from(u32::MAX),
        127,
        128,
    ];
    let mut state = 0xabc123456789def0u64;
    for i in 0..n {
        for field in 0..if rela { 3 } else { 2 } {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let value = if i % 3 == 0 {
                extremes[(i + field) % extremes.len()]
            } else {
                state
            };
            raw.extend_from_slice(&value.to_le_bytes()[..width]);
        }
    }
    raw
}

#[test]
fn every_record_format_round_trips_extremes_and_unaligned_inputs() {
    for wide in [false, true] {
        for rela in [false, true] {
            for n in [0, 1, 2, 17, 4096] {
                let raw = fixture(n, wide, rela);
                for offset in [0, 1, 7] {
                    let mut bytes = vec![0xa5; offset];
                    bytes.extend_from_slice(&raw);
                    let encoded = encode(&bytes[offset..], wide, rela).unwrap();
                    assert_eq!(decode(&encoded, wide, rela), raw);
                    assert_eq!(encoded_len(&encoded, rela).unwrap(), encoded.len());
                    assert!(encoded.len() as u64 <= bound(n as u64));
                }
                let stride = (if wide { 8 } else { 4 }) * if rela { 3 } else { 2 };
                if n != 0 {
                    for missing in 1..stride {
                        assert!(encode(&raw[..raw.len() - missing], wide, rela).is_err());
                    }
                }
            }
        }
    }
}

#[test]
fn in_place_packing_preserves_guards_and_clears_exactly_the_padding() {
    for wide in [false, true] {
        for rela in [false, true] {
            for n in [0, 1, 17, 4096] {
                let raw = fixture(n, wide, rela);
                let encoded = encode(&raw, wide, rela).unwrap();
                let reservation = bound(n as u64);
                for offset in [0, 1, 37] {
                    let mut image = vec![0xa5; offset + reservation as usize + 19];
                    image[offset..offset + raw.len()].copy_from_slice(&raw);
                    let original = image.clone();
                    assert!(
                        pack_into(
                            &mut image,
                            offset as u64,
                            encoded.len() as u64 - 1,
                            n as u64,
                            wide,
                            rela
                        )
                        .is_err()
                    );
                    assert_eq!(image, original);
                    let mut expected = original;
                    expected[offset..offset + reservation as usize].fill(0);
                    expected[offset..offset + encoded.len()].copy_from_slice(&encoded);
                    assert_eq!(
                        pack_into(&mut image, offset as u64, reservation, n as u64, wide, rela)
                            .unwrap(),
                        encoded.len() as u64
                    );
                    assert_eq!(image, expected);
                }
            }
        }
    }
}
