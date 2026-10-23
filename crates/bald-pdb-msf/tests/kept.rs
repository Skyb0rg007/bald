use bald_pdb_msf::msf::{Kept, Reader};
use bald_pdb_msf_write::write::build_msf_with_block_size;
use std::{collections::BTreeMap, ops::Range};

#[test]
fn retained_ranges_match_independent_full_page_membership() {
    for block in [512, 4096, 32768] {
        let mut shapes: Vec<Vec<Range<usize>>> = vec![
            vec![],
            std::iter::once(0..block * 4).collect(),
            std::iter::once(1..block * 4 - 1).collect(),
            vec![0..block / 2, block / 2..block],
            vec![block..block * 2, 0..block * 4, block * 2..block * 3],
            vec![block * 3..block * 2, usize::MAX - 5..usize::MAX],
            vec![block..block + 1, block * 2..block * 5, 0..block],
        ];
        let mut random = 0x123456789abcdef0u64;
        for _ in 0..50 {
            let mut ranges = Vec::new();
            for _ in 0..24 {
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                let start = random as usize % (block * 10);
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                ranges.push(start..random as usize % (block * 10));
            }
            shapes.push(ranges);
        }
        for grow in [false, true] {
            for ranges in &shapes {
                let original = vec![7; block * 12 + 17];
                let file =
                    build_msf_with_block_size(&[original.clone(), vec![3; 21]], block).unwrap();
                let reader = Reader::new(&file).unwrap();
                let replacement = vec![9; original.len() + usize::from(grow) * block];
                let mut expected = replacement.clone();
                for (page, bytes) in expected.chunks_mut(block).enumerate() {
                    if ranges
                        .iter()
                        .any(|r| r.start <= page * block && (page + 1) * block <= r.end)
                    {
                        bytes.fill(7);
                    }
                }
                let result = reader
                    .write_back(
                        BTreeMap::from([(0, replacement)]),
                        Some(block as u32),
                        true,
                        &Kept::from([(0, ranges.clone())]),
                    )
                    .unwrap();
                assert_eq!(result.how, if grow { "grow" } else { "pages" });
                let mut patched = file;
                patched.resize(result.len, 0);
                for (at, bytes) in result.writes {
                    patched[at..at + bytes.len()].copy_from_slice(&bytes);
                }
                let reader = Reader::new(&patched).unwrap();
                assert_eq!(
                    reader.stream(0).unwrap().unwrap(),
                    expected,
                    "block={block} grow={grow} ranges={ranges:?}"
                );
                assert_eq!(reader.stream(1).unwrap().unwrap(), vec![3; 21]);
            }
        }
    }
}
