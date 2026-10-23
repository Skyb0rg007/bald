//! Hash page-sized inputs as the Mach-O signer does, plus small and long inputs.
use bald_sha256::sha256;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let size: usize = args.get(1).map(|s| s.parse().unwrap()).unwrap_or(4096);
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(16_384);
    let bytes: Vec<_> = (0..size).map(|i| (i * 73 + 19) as u8).collect();
    let digest = sha256(&bytes);
    for _ in 0..100 {
        black_box(sha256(black_box(&bytes)));
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(sha256(black_box(&bytes)));
    }
    println!(
        "{{\"size\":{size},\"iterations\":{iterations},\"ns\":{},\"digest\":{digest:?}}}",
        start.elapsed().as_nanos()
    );
}
