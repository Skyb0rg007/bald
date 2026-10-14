#![cfg(all(target_arch = "aarch64", target_endian = "little"))]

use bald_output_digest::{digest_chunk_partial, digest_chunk_scalar};

#[test]
fn hardware_digest_matches_scalar_at_unaligned_block_and_chunk_edges() {
    if !std::arch::is_aarch64_feature_detected!("aes") {
        return;
    }
    for len in [
        0,
        1,
        15,
        16,
        17,
        127,
        128,
        129,
        255,
        256,
        257,
        (1 << 20) - 1,
        1 << 20,
    ] {
        let data: Vec<u8> = (0..len + 15)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
            .collect();
        for offset in [0, 1, 3, 15] {
            for ci in [0, 1, 47, usize::MAX >> 4] {
                let chunk = &data[offset..offset + len];
                assert_eq!(
                    digest_chunk_partial(ci, chunk),
                    digest_chunk_scalar(ci, chunk)
                );
            }
        }
    }
}
