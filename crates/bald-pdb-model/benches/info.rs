//! Build the complete PDB info stream; fixtures and fingerprints are untimed.
use bald_pdb_model::info_stream;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let count: usize = args.get(1).map(|n| n.parse().unwrap()).unwrap_or(4096);
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(100);
    let named: Vec<_> = (0..count)
        .map(|i| {
            (
                format!("/src/files/directory/visualizer_{i:08x}.natvis"),
                (i + 7) as u32,
            )
        })
        .collect();
    let output = info_stream([0x5a; 16], &named).unwrap();
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(info_stream([0x5a; 16], black_box(&named)).unwrap());
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
