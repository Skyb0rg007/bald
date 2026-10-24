mod reference;

use bald_pe_incr_image::image::{Image, chunk_hashes, digest, digest_of};

#[test]
fn metadata_encoding_matches_original_for_every_aggregate_path() {
    let mut seed = 0x9e3779b97f4a7c15u64;
    for count in [
        0, 1, 2, 3, 4, 7, 8, 14, 15, 16, 31, 32, 255, 256, 4095, 4096, 65536,
    ] {
        for shape in 0..4 {
            let chunks: Vec<_> = (0..count)
                .map(|i| match shape {
                    0 => 0,
                    1 => u128::MAX,
                    2 => i as u128,
                    _ => {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        let low = seed;
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        u128::from(low) | (u128::from(seed) << 64)
                    }
                })
                .collect();
            for len in [0, 1, 1048575, 1048576, 1048577, usize::MAX] {
                assert_eq!(
                    digest_of(len, &chunks),
                    reference::digest_of(len, &chunks),
                    "count={count}, len={len}, shape={shape}"
                );
            }
        }
    }
}

#[test]
fn fresh_cached_patched_and_resized_images_preserve_digests() {
    for workers in [1, 4] {
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap()
            .install(|| {
                for len in [
                    0usize, 1, 17, 239, 240, 241, 4095, 4096, 4097, 1048575, 1048576, 1048577,
                    3145805,
                ] {
                    let bytes: Vec<_> = (0..len).map(|i| i.wrapping_mul(71) as u8).collect();
                    assert_eq!(digest(&bytes), reference::digest(&bytes));
                    let hashes = chunk_hashes(&bytes);
                    for change in 0..4 {
                        let mut actual = Image::new(&bytes);
                        let mut expected = reference::Image::new(&bytes);
                        match change {
                            1 if len != 0 => {
                                actual.write(len / 2, &[0xa5]).unwrap();
                                expected.write(len / 2, &[0xa5]).unwrap();
                            }
                            2 => {
                                actual.resize(len / 2);
                                expected.resize(len / 2);
                            }
                            3 => {
                                actual.resize(len + 33);
                                expected.resize(len + 33);
                            }
                            _ => {}
                        }
                        assert_eq!(
                            actual.digest(&hashes),
                            expected.digest(&hashes),
                            "workers={workers}, len={len}, change={change}"
                        );
                    }
                }
            });
    }
}
