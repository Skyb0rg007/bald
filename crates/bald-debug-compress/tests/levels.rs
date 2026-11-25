use bald_debug_compress::{zlib, zstd};
use std::io::Read as _;

const SHARD: usize = 1 << 20;

fn data(len: usize, random: bool) -> Vec<u8> {
    let mut state = 0x123456789abcdef0u64;
    (0..len)
        .map(|i| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            if random { state as u8 } else { b"debug_info entry "[i % 17] }
        })
        .collect()
}

#[test]
fn every_level_round_trips_at_block_and_shard_edges_on_any_thread_count() {
    for workers in [1, 4] {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap();
        for len in [0, 1, 31744, 31745, 65536, SHARD, SHARD + 1, 2 * SHARD + 17] {
            for random in [false, true] {
                let data = data(len, random);
                for (level, header) in [(0, [0x78, 0x01]), (1, [0x78, 0x01]), (6, [0x78, 0x9c]), (9, [0x78, 0xda])] {
                    let stream = pool.install(|| zlib(&data, level));
                    assert_eq!(stream[..2], header, "level {level}");
                    if level == 0 {
                        // Stored blocks only add framing.
                        assert!(stream.len() > data.len() + 6);
                    }
                    let decoded = miniz_oxide::inflate::decompress_to_vec_zlib(&stream).unwrap();
                    assert!(decoded == data, "zlib: workers={workers}, len={len}, random={random}, level={level}");
                }
                let stream = pool.install(|| zstd(&data));
                let (mut source, mut decoded) = (&stream[..], Vec::new());
                while !source.is_empty() {
                    let mut frame = ruzstd::decoding::StreamingDecoder::new(&mut source).unwrap();
                    frame.read_to_end(&mut decoded).unwrap();
                }
                assert!(decoded == data, "zstd: workers={workers}, len={len}, random={random}");
            }
        }
    }
}

#[test]
fn empty_zlib_streams_are_valid_at_every_level() {
    for level in 0..=255 {
        let stream = zlib(&[], level);
        assert!(miniz_oxide::inflate::decompress_to_vec_zlib(&stream).unwrap().is_empty(), "level {level}");
    }
    // Header, one empty final stored block, and Adler-32 of nothing.
    assert_eq!(zlib(&[], 0), [0x78, 0x01, 0x01, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01]);
}
