use bald_binary_read::endian::{ByteOrder, Le};
use bald_pdb_msf_write::write::{allocate_blocks, build_msf_with_block_size};

#[test]
fn small_allocations_skip_the_two_free_page_map_slots_per_interval() {
    let cases: [(usize, u32, u32, &[u32]); 6] = [
        (4096, 0, 5, &[0, 3, 4, 5, 6]),
        (512, 510, 4, &[510, 511, 512, 515]),
        (512, 513, 2, &[515, 516]),
        (3, 0, 4, &[0, 3, 6, 9]),
        (1, 5, 3, &[5, 6, 7]),
        (4096, 7, 0, &[]),
    ];
    for (block_size, start, count, expected) in cases {
        let mut next = start;
        assert_eq!(allocate_blocks(&mut next, count, block_size).unwrap(), expected, "{block_size} {start}");
        assert_eq!(next, expected.last().map_or(start, |last| last + 1));
    }
}

/// Every allocation is the next `count` pages from `next` that are not at
/// offsets 1 or 2 of their interval, and `next` ends one past the last.
#[test]
fn page_runs_are_consecutive_free_pages_and_overflow_is_an_error() {
    for block_size in [3u32, 511, 512, 513, 1024, 4096, 32768, u32::MAX - 2, u32::MAX] {
        let starts = [0, 1, 2, 3, 4, block_size - 2, block_size - 1, block_size, block_size.saturating_add(1)];
        for start in starts.into_iter().chain([u32::MAX - 34, u32::MAX - 17, u32::MAX - 1, u32::MAX]) {
            for count in [0, 1, 2, 8, 16, 17, 31, 4096, 65536] {
                let context = format!("block_size={block_size}, start={start}, count={count}");
                let free = |page: u64| !matches!(page % u64::from(block_size), 1 | 2);
                let mut expected = Vec::new();
                let mut page = u64::from(start);
                while expected.len() < count as usize {
                    if free(page) {
                        expected.push(page);
                    }
                    page += 1;
                }
                let mut next = start;
                match allocate_blocks(&mut next, count, block_size as usize) {
                    Ok(blocks) => {
                        assert!(page <= u64::from(u32::MAX), "{context}");
                        assert!(blocks.iter().map(|&b| u64::from(b)).eq(expected), "{context}");
                        assert_eq!(u64::from(next), if count == 0 { u64::from(start) } else { page }, "{context}");
                    }
                    Err(error) => {
                        assert!(page > u64::from(u32::MAX), "{context}: {error:#}");
                        assert_eq!(format!("{error:#}"), "PDB block count overflow");
                    }
                }
            }
        }
    }
}

fn word(bytes: &[u8], at: usize) -> usize {
    Le::get_at::<u32>(bytes, at) as usize
}

/// Read the streams back through the superblock, block map and directory.
fn streams(pdb: &[u8]) -> Vec<Vec<u8>> {
    let block_size = word(pdb, 32);
    assert_eq!(word(pdb, 40) * block_size, pdb.len());
    let page = |index: usize| {
        assert!(!matches!(index % block_size, 1 | 2), "a stream page in a free-page-map slot");
        &pdb[index * block_size..(index + 1) * block_size]
    };
    let directory_size = word(pdb, 44);
    let map = page(word(pdb, 52));
    let directory: Vec<u8> =
        (0..directory_size.div_ceil(block_size)).flat_map(|i| page(word(map, i * 4)).to_vec()).collect();
    let count = word(&directory, 0);
    let mut at = 4 + 4 * count;
    (0..count)
        .map(|stream| {
            let size = word(&directory, 4 + 4 * stream);
            let mut bytes = Vec::new();
            for _ in 0..size.div_ceil(block_size) {
                bytes.extend_from_slice(page(word(&directory, at)));
                at += 4;
            }
            bytes.truncate(size);
            bytes
        })
        .collect()
}

#[test]
fn complete_images_read_back_across_reserved_pages_and_multiple_free_page_maps() {
    for block_size in [512, 1024, 2048, 4096, 8192, 16384, 32768] {
        let size = match block_size {
            512 => 3 * 1024 * 1024 + 37,
            1024 => 9 * 1024 * 1024 + 17,
            4096 => 17 * 1024 * 1024 + 19,
            _ => block_size * 2 + 17,
        };
        let input = [vec![0xa5; size], vec![0x3c; block_size - 1], Vec::new(), vec![0x7f; block_size + 1]];
        let mut images = [1, 4].map(|workers| {
            let pool = rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap();
            pool.install(|| build_msf_with_block_size(&input, block_size).unwrap())
        });
        assert!(images[0] == images[1], "block_size={block_size}: output depends on the thread count");
        let pdb = std::mem::take(&mut images[0]);
        assert_eq!(&pdb[..32], bald_pdb_msf_write::write::SIGNATURE);
        assert_eq!(word(&pdb, 32), block_size);
        assert_eq!(streams(&pdb), input, "block_size={block_size}");
    }
}
