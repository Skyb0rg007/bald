use bald_pdb_msf_write::write::{allocate_blocks, build_msf_with_block_size};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("4096-large");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(100);
    let mut parts = case.split('-');
    let block_size: usize = parts.next().unwrap().parse().unwrap();
    let shape = parts.next().unwrap();
    let count = match shape {
        "empty" => 0,
        "single" => 1,
        "short" => 8,
        "medium" => 1024,
        "large" => 65536,
        shape if shape.ends_with("image") => 0,
        _ => panic!("unknown case: {case}"),
    };
    let streams: Vec<_> = match shape {
        "image" => (0..8)
            .map(|i| {
                vec![
                    i as u8;
                    (if block_size == 512 {
                        512 * 1024
                    } else {
                        2 * 1024 * 1024
                    }) + i * 37
                ]
            })
            .collect(),
        "tinyimage" => (0..256).map(|i| vec![i as u8; i % 128]).collect(),
        "mediumimage" => (0..32).map(|i| vec![i as u8; 64 * 1024 + i * 37]).collect(),
        "emptyimage" => vec![Vec::new(); 256],
        _ => Vec::new(),
    };
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build_global()
        .unwrap();
    let run = || {
        if shape.ends_with("image") {
            (
                build_msf_with_block_size(black_box(&streams), block_size).unwrap(),
                None,
            )
        } else {
            let mut next = black_box(block_size as u32 - 3);
            let blocks =
                allocate_blocks(&mut next, black_box(count), black_box(block_size)).unwrap();
            (Vec::new(), Some((blocks, next)))
        }
    };
    let (bytes, blocks) = run();
    let size = blocks
        .as_ref()
        .map_or(bytes.len(), |(blocks, _)| blocks.len());
    let fingerprint = if let Some((blocks, next)) = &blocks {
        assert_eq!(blocks.len(), count as usize);
        assert!(blocks.windows(2).all(|p| p[0] < p[1]));
        assert!(
            blocks
                .iter()
                .all(|&b| !matches!(b % block_size as u32, 1 | 2))
        );
        blocks.iter().fold(u64::from(*next), |h, &b| {
            h.wrapping_mul(31).wrapping_add(u64::from(b))
        })
    } else {
        bytes
            .iter()
            .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)))
    };
    drop((bytes, blocks));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"size\":{size},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
