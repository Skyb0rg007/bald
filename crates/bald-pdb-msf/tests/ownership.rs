use bald_pdb_msf::msf::Reader;
use bald_pdb_msf_write::write::{allocate_blocks, build_msf_with_block_size};
use std::collections::{BTreeMap, BTreeSet};

fn word(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

// Decode the physical directory and both FPMs independently of Reader.
fn ownership(file: &[u8], block: usize) -> Vec<Vec<u8>> {
    let count = word(file, 40);
    assert_eq!(file.len(), count * block);
    let map = word(file, 52);
    let directory_size = word(file, 44);
    let mut used = BTreeSet::from([0, map]);
    let mut directory = Vec::new();
    for i in 0..directory_size.div_ceil(block) {
        let page = word(file, map * block + i * 4);
        assert!(used.insert(page));
        directory.extend_from_slice(&file[page * block..(page + 1) * block]);
    }
    let streams = word(&directory, 0);
    let mut at = 4 + streams * 4;
    let mut contents = Vec::new();
    for i in 0..streams {
        let mut content = Vec::new();
        let size = word(&directory, 4 + i * 4);
        if size == u32::MAX as usize {
            continue;
        }
        for _ in 0..size.div_ceil(block) {
            let page = word(&directory, at);
            at += 4;
            content.extend_from_slice(&file[page * block..(page + 1) * block]);
            assert!(page < count && used.insert(page), "aliased page {page}");
        }
        content.truncate(size);
        contents.push(content);
    }
    assert_eq!(at, directory_size);
    for page in 0..count {
        if matches!(page % block, 1 | 2) {
            assert!(used.insert(page), "reserved page {page} consumed");
        }
    }
    for page in 0..count {
        for slot in [1, 2] {
            let fpm = page / (block * 8) * block + slot;
            let byte = file[fpm * block + (page / 8) % block];
            assert_eq!(
                byte & (1 << (page % 8)) == 0,
                used.contains(&page),
                "FPM {slot}, page {page}"
            );
        }
    }
    contents
}

#[test]
fn repeated_growth_shrink_and_reuse_preserve_physical_ownership() {
    // Small pages cross multiple FPM coverage intervals; other sizes cross
    // the repeated reserved slots without constructing gigabyte fixtures.
    for block in [512, 1024, 2048, 4096, 8192, 16384, 32768] {
        let pages = if block == 512 { block * 9 } else { 16 };
        // Exercise the repeated reservation boundary for every page size
        // independently of allocating a multi-gigabyte dense file.
        let mut next = block as u32 - 1;
        let allocated = allocate_blocks(&mut next, 7, block).unwrap();
        assert_eq!(
            allocated,
            [
                block - 1,
                block,
                block + 3,
                block + 4,
                block + 5,
                block + 6,
                block + 7
            ]
            .map(|v| v as u32)
        );
        let mut expected = vec![vec![17; pages * block + 3], vec![23; block + 1]];
        let mut file = build_msf_with_block_size(&expected, block).unwrap();
        assert_eq!(ownership(&file, block), expected);
        for (stream, size) in [
            (0, block / 2),
            (1, pages * block),
            (0, block * 3 + 7),
            (1, 0),
            (3, block + 19),
            (3000, 3),
        ] {
            expected.resize_with(expected.len().max(stream + 1), Vec::new);
            expected[stream] = vec![(size % 251) as u8; size];
            let reader = Reader::new(&file).unwrap();
            let updates = BTreeMap::from([(stream, expected[stream].clone())]);
            let (patch, length) = reader
                .grow_streams(&updates, Some(block as u32))
                .unwrap()
                .unwrap();
            file.resize(length, 0);
            for (at, bytes) in patch.writes {
                file[at..at + bytes.len()].copy_from_slice(&bytes);
            }
            assert_eq!(ownership(&file, block), expected);
            let reopened = Reader::new(&file).unwrap();
            for (i, bytes) in expected.iter().enumerate() {
                assert_eq!(reopened.stream(i).unwrap().as_ref(), Some(bytes));
            }
        }
    }
}
