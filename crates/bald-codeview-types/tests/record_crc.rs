use bald_codeview_types::{hash_value, record_crc};

fn reference(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0u32, |mut crc, &byte| {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
        crc
    })
}

#[test]
fn zero_seed_crc_matches_independent_bitwise_reference() {
    let mut seed = 0x9e3779b97f4a7c15u64;
    let bytes: Vec<_> = (0..65536 + 64)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect();
    for start in 0..64 {
        for len in (0..=129).chain([255, 256, 257, 1023, 1024, 4096, 16384, 65535]) {
            let bytes = &bytes[start..start + len];
            assert_eq!(
                record_crc(bytes),
                reference(bytes),
                "start={start}, len={len}"
            );
        }
    }
    assert_eq!(record_crc(b""), 0);
    assert_eq!(record_crc(b"123456789"), 0x2dfd2d88);
}

#[test]
fn type_hash_values_preserve_crc_and_bucket_reduction() {
    for len in [8, 12, 16, 24, 32, 36, 64, 128, 256, 4096, 65532] {
        let mut bytes = vec![0x74; len];
        bytes[..2].copy_from_slice(&((len - 2) as u16).to_le_bytes());
        bytes[2..4].copy_from_slice(&0x1201u16.to_le_bytes());
        bytes[4..8].copy_from_slice(&((len - 8) as u32 / 4).to_le_bytes());
        assert_eq!(hash_value(&bytes).unwrap(), reference(&bytes) % 0x3ffff);
    }
}
