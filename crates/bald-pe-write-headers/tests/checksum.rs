use bald_pe_write_headers::write_checksum;

#[test]
fn wide_checksum_matches_scalar_words_with_carries_and_odd_tails() {
    for len in [300, 301, 511, 512, 513, 4097, 1048577] {
        for seed in [0u8, 73, 255] {
            let mut data: Vec<u8> = (0..len)
                .map(|n| (n as u8).wrapping_mul(seed).wrapping_add(seed))
                .collect();
            data[60..64].copy_from_slice(&128u32.to_le_bytes());
            data[216..220].fill(0);
            let mut sum: u64 = data
                .chunks(2)
                .map(|bytes| u64::from(bytes[0]) + (u64::from(*bytes.get(1).unwrap_or(&0)) << 8))
                .sum();
            while sum >> 16 != 0 {
                sum = (sum & 65535) + (sum >> 16);
            }
            let expected = (sum as u32).wrapping_add(len as u32);
            write_checksum(&mut data);
            assert_eq!(
                u32::from_le_bytes(data[216..220].try_into().unwrap()),
                expected
            );
            write_checksum(&mut data);
            assert_eq!(
                u32::from_le_bytes(data[216..220].try_into().unwrap()),
                expected
            );
        }
    }
}
