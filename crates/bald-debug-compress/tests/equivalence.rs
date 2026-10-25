#[allow(dead_code)]
mod reference;

use bald_debug_compress::{zlib, zstd};

#[test]
fn stored_streams_preserve_bytes_and_bound_capacity_at_block_and_shard_edges() {
    const SHARD: usize = 1 << 20;
    for workers in [1, 4] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap();
        for len in [
            0,
            1,
            31,
            4096,
            31744,
            31745,
            31746,
            63490,
            65536,
            SHARD - 1,
            SHARD,
            SHARD + 1,
            2 * SHARD + 17,
        ] {
            for random in [false, true] {
                let mut state = 0x123456789abcdef0u64;
                let data: Vec<u8> = (0..len)
                    .map(|i| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        if random {
                            state as u8
                        } else {
                            b"debug_info entry ".get(i % 17).copied().unwrap()
                        }
                    })
                    .collect();
                for level in [0, 1, 6, 9] {
                    let actual = pool.install(|| zlib(&data, level));
                    let expected = pool.install(|| reference::zlib(&data, level));
                    assert_eq!(
                        actual, expected,
                        "zlib: workers={workers}, len={len}, random={random}, level={level}"
                    );
                    assert!(actual.capacity() <= expected.capacity());
                }
                let actual = pool.install(|| zstd(&data));
                let expected = pool.install(|| reference::zstd(&data));
                assert_eq!(
                    actual, expected,
                    "zstd: workers={workers}, len={len}, random={random}"
                );
                assert!(actual.capacity() <= expected.capacity());
            }
        }
    }
}

#[test]
fn empty_zlib_streams_match_reference_at_every_level() {
    for workers in [1, 4] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap();
        for level in 0..=255 {
            let actual = pool.install(|| zlib(&[], level));
            let expected = pool.install(|| reference::zlib(&[], level));
            assert_eq!(actual, expected, "workers={workers}, level={level}");
            assert!(actual.capacity() <= expected.capacity());
            assert!(
                miniz_oxide::inflate::decompress_to_vec_zlib(&actual)
                    .unwrap()
                    .is_empty()
            );
        }
    }
}
