//! Assemble an ad-hoc signature from precomputed hashes; hashing itself is untimed.
use bald_macho_sign::build_with_hashes;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let slots: usize = args.get(1).map(|s| s.parse().unwrap()).unwrap_or(16384);
    let ident_len: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(16);
    let iterations: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(100);
    let ident = "x".repeat(ident_len);
    let hashes: Vec<[u8; 32]> = (0..slots)
        .map(|i| std::array::from_fn(|j| (i * 37 + j * 73) as u8))
        .collect();
    let limit = (slots as u64 * 4096).min(u64::from(u32::MAX));
    let run = || {
        build_with_hashes(
            black_box(&ident),
            limit as usize,
            limit,
            0x4000,
            limit,
            true,
            black_box(&hashes),
        )
        .unwrap()
    };
    let signature = run();
    let fingerprint = signature.iter().fold(0u64, |h, &b| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
    });
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint},\"bytes\":{}}}",
        start.elapsed().as_nanos(),
        signature.len()
    );
}
