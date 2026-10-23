mod reference;

use bald_binary_write::{write_sleb128, write_uleb128};

#[test]
fn byte_at_a_time_reference_matches_boundaries_random_values_and_buffer_growth() {
    let mut values = vec![0, 1, u64::MAX, i64::MIN as u64, i64::MAX as u64];
    for bit in 0..64 {
        let value = 1u64 << bit;
        for value in [value - 1, value, value.saturating_add(1)] {
            values.extend([value, !value]);
        }
    }
    let mut state = 0x123456789abcdef0u64;
    for _ in 0..32_768 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        values.push(state);
    }
    // Different starting capacities exercise a two-byte append that crosses
    // the old capacity by one, as well as repeated growth of long streams.
    for capacity in [0, 1, 2, 3, 7, 8, 9, 16] {
        for signed in [false, true] {
            let mut actual = Vec::with_capacity(capacity);
            let mut expected = Vec::with_capacity(capacity);
            actual.extend_from_slice(b"a\xfe\0");
            expected.extend_from_slice(b"a\xfe\0");
            for &value in &values {
                if signed {
                    write_sleb128(&mut actual, value as i64);
                    reference::signed(&mut expected, value as i64);
                } else {
                    write_uleb128(&mut actual, value);
                    reference::unsigned(&mut expected, value);
                }
            }
            assert_eq!(actual, expected, "capacity {capacity}, signed {signed}");
        }
    }
}
