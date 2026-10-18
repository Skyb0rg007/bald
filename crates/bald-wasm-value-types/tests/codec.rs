use bald_test_support_wasm_value_types as support;
use bald_wasm_binary::binary::Reader;
use bald_wasm_value_types::{
    concrete, read_global, read_value, remap_value, validate_value, write_global, write_value,
};

fn compare(bytes: &[u8]) {
    for global in [false, true] {
        let mut old = Reader::new(bytes);
        let mut new = Reader::new(bytes);
        let expected = if global {
            support::read_global(&mut old)
        } else {
            support::read_value(&mut old)
        };
        let actual = if global {
            read_global(&mut new)
        } else {
            read_value(&mut new)
        };
        assert_eq!(
            actual.is_ok(),
            expected.is_ok(),
            "{bytes:?}, global={global}: {actual:?} vs {expected:?}"
        );
        if let (Ok(a), Ok(b)) = (actual, expected) {
            assert_eq!((a, new.pos), (b, old.pos), "{bytes:?}, global={global}");
            let mut canonical = Vec::new();
            if global {
                write_global(&mut canonical, a)
            } else {
                write_value(&mut canonical, a)
            }
            let mut r = Reader::new(&canonical);
            assert_eq!(
                if global {
                    read_global(&mut r)
                } else {
                    read_value(&mut r)
                }
                .unwrap(),
                a
            );
            r.finish().unwrap();
        }
    }
}
#[test]
fn all_short_encodings_match_previous_decoder() {
    compare(&[]);
    for first in 0..=255 {
        compare(&[first]);
        for second in 0..=255 {
            compare(&[first, second]);
        }
    }
}
#[test]
fn indexed_references_padding_and_limits_match_previous_decoder() {
    for index in [
        -4_294_967_296,
        -65,
        -64,
        -30,
        -29,
        -28,
        -27,
        -24,
        -23,
        -16,
        -12,
        -11,
        -1,
        0,
        1,
        63,
        64,
        127,
        128,
        8191,
        8192,
        999_999,
        1_000_000,
        1_048_575,
        1_048_576,
        4_294_967_295,
        4_294_967_296,
    ] {
        let mut heap = Vec::new();
        bald_binary_write::write_sleb128(&mut heap, index);
        for width in heap.len()..=7 {
            let mut padded = heap.clone();
            while padded.len() < width {
                *padded.last_mut().unwrap() |= 0x80;
                padded.push(if index < 0 { 0x7f } else { 0 });
            }
            for prefix in [0x63, 0x64] {
                for mutable in [0, 1, 2, 3, 255] {
                    let mut bytes = vec![prefix];
                    bytes.extend(&padded);
                    bytes.push(mutable);
                    compare(&bytes);
                    for end in 0..bytes.len() {
                        compare(&bytes[..end]);
                    }
                }
            }
        }
    }
    // Exhaust the final byte of five-byte s33s, including sign and unused bits.
    for last in 0..=255 {
        compare(&[0x63, 0x80, 0x80, 0x80, 0x80, last, 1]);
    }
}
#[test]
fn deterministic_long_inputs_match_previous_decoder() {
    let mut seed = 37u64;
    for _ in 0..100_000 {
        let mut bytes = [0u8; 9];
        for b in &mut bytes {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = seed as u8;
        }
        compare(&bytes);
        bytes[0] = if seed & 1 == 0 { 0x63 } else { 0x64 };
        compare(&bytes);
    }
}
#[test]
fn remapping_preserves_nullability_and_mutability() {
    for prefix in [0x63, 0x64] {
        for mutable in [0, 1] {
            let packed = read_global(&mut Reader::new(&[prefix, 0, mutable])).unwrap();
            let mapped = remap_value(packed, &[999_999]).unwrap();
            assert_eq!(concrete(mapped), Some(999_999));
            assert_eq!(mapped & 0x1ff, packed & 0x1ff);
            assert!(validate_value(mapped, 999_999).is_err());
            validate_value(mapped, 1_000_000).unwrap();
            assert!(remap_value(packed, &[]).is_err());
            assert!(remap_value(packed, &[1_000_000]).is_err());
            assert!(remap_value(packed, &[u32::MAX]).is_err());
        }
    }
    for byte in 0x69..=0x74 {
        let a = read_value(&mut Reader::new(&[byte])).unwrap();
        let b = read_value(&mut Reader::new(&[0x63, byte])).unwrap();
        assert_eq!(a, b);
        assert_eq!(remap_value(a, &[]).unwrap(), a);
        validate_value(a, 0).unwrap();
    }
}
