#[allow(dead_code)]
mod reference;

use bald_pdb_msf_write::write::{allocate_blocks, build_msf_with_block_size};

#[test]
fn page_runs_match_the_original_loop_including_overflow_state() {
    for block_size in [
        0,
        1,
        2,
        3,
        511,
        512,
        513,
        1024,
        2048,
        4096,
        8192,
        16384,
        32768,
        u32::MAX - 2,
        u32::MAX - 1,
        u32::MAX,
    ] {
        let starts = [
            0,
            1,
            2,
            3,
            4,
            block_size.saturating_sub(2),
            block_size.saturating_sub(1),
            block_size,
            block_size.saturating_add(1),
            u32::MAX - 34,
            u32::MAX - 17,
            u32::MAX - 2,
            u32::MAX - 1,
            u32::MAX,
        ];
        for start in starts {
            for count in [0, 1, 2, 8, 16, 17, 31, 4096, 65536] {
                if block_size == 0 && count != 0 {
                    continue;
                }
                let (mut actual_next, mut expected_next) = (start, start);
                let actual = allocate_blocks(&mut actual_next, count, block_size as usize);
                let expected =
                    reference::allocate_blocks(&mut expected_next, count, block_size as usize);
                let context = format!("block_size={block_size}, start={start}, count={count}");
                match (actual, expected) {
                    (Ok(actual), Ok(expected)) => assert_eq!(actual, expected, "{context}"),
                    (Err(actual), Err(expected)) => {
                        assert_eq!(format!("{actual:#}"), format!("{expected:#}"), "{context}")
                    }
                    (actual, expected) => panic!("{context}: {actual:?} != {expected:?}"),
                }
                assert_eq!(actual_next, expected_next, "{context}");
            }
        }
    }
}

#[test]
fn complete_images_match_with_reserved_pages_and_multiple_free_page_maps() {
    for block_size in [512, 1024, 2048, 4096, 8192, 16384, 32768] {
        let size = match block_size {
            512 => 3 * 1024 * 1024 + 37,
            1024 => 9 * 1024 * 1024 + 17,
            4096 => 17 * 1024 * 1024 + 19,
            _ => block_size * 2 + 17,
        };
        let streams = [
            vec![0xa5; size],
            vec![0x3c; block_size - 1],
            Vec::new(),
            vec![0x7f; block_size + 1],
        ];
        let expected = reference::build_msf_with_block_size(&streams, block_size).unwrap();
        for workers in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .unwrap();
            let actual = pool.install(|| build_msf_with_block_size(&streams, block_size).unwrap());
            assert_eq!(
                actual, expected,
                "block_size={block_size}, workers={workers}"
            );
        }
    }
}
