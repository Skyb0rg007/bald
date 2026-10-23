//! Time stream gathering, including allocation and destruction; setup is untimed.
use bald_pdb_msf::msf::Reader;
use bald_pdb_msf_write::write::build_msf_with_block_size;
use std::{hint::black_box, time::Instant};

fn word(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

fn scatter(file: &mut [u8], block: usize) {
    let directory_size = word(file, 44);
    let map = word(file, 52) * block;
    let directory_pages: Vec<_> = (0..directory_size.div_ceil(block))
        .map(|i| word(file, map + i * 4))
        .collect();
    let mut directory: Vec<_> = directory_pages
        .iter()
        .flat_map(|&page| &file[page * block..(page + 1) * block])
        .copied()
        .collect();
    let count = word(&directory, 4).div_ceil(block);
    let pages: Vec<_> = (0..count).map(|i| word(&directory, 8 + i * 4)).collect();
    let mut shuffled = pages.clone();
    let mut random = 0x123456789abcdef0u64;
    for i in (1..count).rev() {
        random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
        shuffled.swap(i, random as usize % (i + 1));
    }
    let previous = file.to_vec();
    for (i, (&old, &new)) in pages.iter().zip(&shuffled).enumerate() {
        file[new * block..(new + 1) * block]
            .copy_from_slice(&previous[old * block..(old + 1) * block]);
        directory[8 + i * 4..12 + i * 4].copy_from_slice(&(new as u32).to_le_bytes());
    }
    for (bytes, &page) in directory.chunks(block).zip(&directory_pages) {
        file[page * block..page * block + bytes.len()].copy_from_slice(bytes);
    }
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("1-medium-4096-sequential");
    let parts: Vec<_> = case.split('-').collect();
    let threads: usize = parts[0].parse().unwrap();
    let size = match parts[1] {
        "small" => 4096 + 19,
        "medium" => (4 << 20) + 37,
        "large" => (64 << 20) + 37,
        _ => panic!("unknown size"),
    };
    let block: usize = parts[2].parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(40);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    pool.install(|| {
        let bytes: Vec<_> = (0..size)
            .map(|i| (i * 73 + (i / block) * 13 + i / 251) as u8)
            .collect();
        let streams = vec![bytes];
        let mut file = build_msf_with_block_size(&streams, block).unwrap();
        if parts[3] == "scattered" {
            scatter(&mut file, block);
        }
        let reader = Reader::new(&file).unwrap();
        let result = reader.stream(0).unwrap().unwrap();
        assert_eq!(result, streams[0]);
        let fingerprint = result.iter().fold(0u64, |h, &b| {
            h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
        });
        drop(result);
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(reader.stream(black_box(0)).unwrap().unwrap());
        }
        println!(
            "case={case} iterations={iterations} ns={} bytes={size} fingerprint={fingerprint}",
            start.elapsed().as_nanos()
        );
    });
}
