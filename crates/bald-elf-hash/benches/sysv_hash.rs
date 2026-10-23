//! Hash batches of names; construction and the result fingerprint are untimed.
use bald_elf_hash::elf_hash;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let length: usize = args.get(1).map(|s| s.parse().unwrap()).unwrap_or(24);
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1000);
    let names: Vec<Vec<u8>> = (0..4096)
        .map(|i| {
            (0..length)
                .map(|j| ((i * 73 + j * 19) % 255 + 1) as u8)
                .collect()
        })
        .collect();
    let fingerprint = names.iter().fold(0u64, |h, name| {
        h.wrapping_mul(0x100000001b3)
            .wrapping_add(u64::from(elf_hash(name)))
    });
    for name in &names {
        black_box(elf_hash(black_box(name)));
    }
    let start = Instant::now();
    for _ in 0..iterations {
        for name in &names {
            black_box(elf_hash(black_box(name)));
        }
    }
    println!(
        "{{\"length\":{length},\"iterations\":{iterations},\"ns\":{},\"names\":4096,\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
