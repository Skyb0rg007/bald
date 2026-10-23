//! Balanced section partitioning; input creation and output hashing are untimed.
use bald_balanced_partition::order;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("families");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(20);
    let count = match case {
        "tiny" => 32,
        "overlap" => 512,
        _ => 4096,
    };
    let utilities: Vec<Vec<u32>> = (0..count)
        .map(|i| {
            let mut values = match case {
                "families" | "tiny" => vec![0, 1 + i as u32 % 64],
                "overlap" => (0..16).map(|j| (i as u32 * 73 + j * 19) % 127).collect(),
                "temporal" => (0..8).map(|j| (i as u32 % 64) * 16 + j).collect(),
                "uniform" => vec![0, 1, 2, 3],
                "disjoint" => vec![i as u32],
                _ => panic!("unknown case"),
            };
            values.sort_unstable();
            values.dedup();
            values
        })
        .collect();
    let output = order(&utilities);
    let fingerprint = output.iter().fold(0u64, |h, &n| {
        h.wrapping_mul(0x100000001b3).wrapping_add(n as u64)
    });
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(order(black_box(&utilities)));
    }
    println!(
        "{{\"ns\":{},\"nodes\":{count},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
