use bald_pdb_msf::msf::Reader;
use bald_pdb_msf_write::write::build_msf_with_block_size;

fn word(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

fn page_fields(bytes: &[u8], block: usize, size: usize) -> Vec<usize> {
    let map = word(bytes, 52) * block;
    (0..size.div_ceil(block))
        .map(|i| {
            let offset = 8 + i * 4; // one present stream
            word(bytes, map + offset / block * 4) * block + offset % block
        })
        .collect()
}

#[test]
fn gathering_preserves_page_order_aliases_and_partial_tails() {
    for threads in [1, 4] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        pool.install(|| {
            for block in [512, 4096, 32768] {
                for size in [
                    0,
                    block - 1,
                    block,
                    block + 1,
                    (4 << 20) - 1,
                    4 << 20,
                    (4 << 20) + 37,
                ] {
                    let data: Vec<_> = (0..size)
                        .map(|i| (i * 73 + i / 251 + i / block) as u8)
                        .collect();
                    let original =
                        build_msf_with_block_size(std::slice::from_ref(&data), block).unwrap();
                    let fields = page_fields(&original, block, size);
                    for shape in ["sequential", "reversed", "shuffled", "aliased"] {
                        let mut file = original.clone();
                        let mut pages: Vec<_> = fields.iter().map(|&at| word(&file, at)).collect();
                        if let Some(&last) = pages.last() {
                            let tail = size % block;
                            if tail != 0 {
                                file[last * block + tail..(last + 1) * block].fill(0xa5);
                            }
                        }
                        match shape {
                            "reversed" => pages.reverse(),
                            "shuffled" => {
                                let mut random = 17u64;
                                for i in (1..pages.len()).rev() {
                                    random =
                                        random.wrapping_mul(6364136223846793005).wrapping_add(1);
                                    pages.swap(i, random as usize % (i + 1));
                                }
                            }
                            "aliased" => {
                                if let Some(&first) = pages.first() {
                                    pages.fill(first);
                                }
                            }
                            _ => {}
                        }
                        for (&at, &page) in fields.iter().zip(&pages) {
                            file[at..at + 4].copy_from_slice(&(page as u32).to_le_bytes());
                        }
                        let reader = Reader::new(&file).unwrap();
                        // Independent scalar gather through the reader's physical ranges.
                        let ranges = reader.ranges_from_end(0, size, size).unwrap();
                        let expected: Vec<_> = ranges
                            .iter()
                            .flat_map(|&(at, len)| &file[at..at + len])
                            .copied()
                            .collect();
                        let output = reader.stream(0).unwrap().unwrap();
                        assert_eq!(output.len(), size);
                        assert_eq!(
                            output, expected,
                            "block={block} size={size} shape={shape} threads={threads}"
                        );
                        if shape == "sequential" {
                            assert_eq!(output, data);
                        }
                        assert!(reader.stream(1).unwrap().is_none());
                    }
                }
            }
        });
    }
}
