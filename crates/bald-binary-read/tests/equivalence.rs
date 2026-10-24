mod reference;

use bald_binary_read::leb128::{read_sleb128, read_uleb128};

fn compare(bytes: &[u8], start: usize) {
    let (mut actual_at, mut expected_at) = (start, start);
    assert_eq!(
        read_sleb128(bytes, &mut actual_at),
        reference::read_sleb128(bytes, &mut expected_at),
        "signed: {bytes:?}, start={start}"
    );
    assert_eq!(actual_at, expected_at);
    let (mut actual_at, mut expected_at) = (start, start);
    assert_eq!(
        read_uleb128(bytes, &mut actual_at),
        reference::read_uleb128(bytes, &mut expected_at),
        "unsigned: {bytes:?}, start={start}"
    );
    assert_eq!(actual_at, expected_at);
}

#[test]
fn all_short_encodings_and_truncations_preserve_results_and_consumption() {
    for value in 0..=u16::MAX {
        let bytes = value.to_le_bytes();
        for end in 0..=2 {
            for start in 0..=3 {
                compare(&bytes[..end], start);
            }
        }
    }
    compare(&[], usize::MAX);
    compare(&[0, 127, 128, 255], usize::MAX);
}

#[test]
fn long_random_padded_and_invalid_encodings_preserve_diagnostics() {
    let mut state = 0x123456789abcdef0u64;
    for _ in 0..100_000 {
        let mut bytes = [0; 12];
        for byte in &mut bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        // Exercise the final-byte checks as well as ordinary early stops.
        let continued: Vec<_> = bytes.iter().map(|b| b | 128).collect();
        for input in [bytes.as_slice(), continued.as_slice()] {
            compare(input, 0);
            compare(&input[..state as usize % 13], 0);
            compare(input, 3);
        }
    }
    for payload in [0, 1, 63, 64, 127] {
        for width in 1..=11 {
            let mut bytes = vec![128 | payload; width];
            bytes[width - 1] = payload;
            compare(&bytes, 0);
            for end in 0..width {
                compare(&bytes[..end], 0);
            }
        }
    }
}
