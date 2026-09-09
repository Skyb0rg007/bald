#[path = "../fuzz_targets/codecs/contracts.rs"]
mod contracts;

#[test]
fn integer_boundaries_and_truncation() {
    contracts::check(&[]);
    for bit in 0..64 {
        let value = 1u64 << bit;
        for value in [value - 1, value, value.saturating_add(1), u64::MAX] {
            let bytes = value.to_le_bytes();
            for end in 0..=8 {
                contracts::check(&bytes[..end]);
            }
        }
    }
}

#[test]
fn every_tenth_byte_and_padded_signed_values() {
    for fill in [0x80, 0xff] {
        let mut bytes = [fill; 11];
        for tenth in 0..=255 {
            bytes[9] = tenth;
            contracts::check(&bytes);
        }
        for end in 0..=11 {
            contracts::check(&bytes[..end]);
        }
    }
    for width in 1..=10 {
        for (fill, last) in [(0xff, 0x7f), (0x80, 0)] {
            let mut bytes = vec![fill; width];
            bytes[width - 1] = last;
            contracts::check(&bytes);
        }
    }
}

#[test]
fn cache_lengths_and_unaligned_fields() {
    for length in [0, 1, 7, 8, 9, u32::MAX as u64, u64::MAX] {
        let mut bytes = length.to_le_bytes().to_vec();
        bytes.extend_from_slice(&[0; 24]);
        for end in 0..=bytes.len() {
            contracts::check(&bytes[..end]);
        }
    }
}
