//! Build the complete PDB info stream; fixtures and fingerprints are untimed.
use bald_pdb_model::info_stream;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("4096");
    let mut parts = case.split('-');
    let count: usize = parts.next().unwrap().parse().unwrap();
    let shape = parts.next().unwrap_or("path");
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(100);
    let mut state = 0x123456789abcdef0u64;
    let named: Vec<_> = (0..count)
        .map(|i| {
            (
                match shape {
                    "path" => format!("/src/files/directory/visualizer_{i:08x}.natvis"),
                    "short" => format!("n{i:08x}"),
                    "long" => format!("{}visualizer_{i:08x}.natvis", "directory/".repeat(25)),
                    "unicode" => format!("目录/可视化_{i:08x}.natvis"),
                    "random" => (0..16)
                        .map(|_| {
                            state ^= state << 13;
                            state ^= state >> 7;
                            state ^= state << 17;
                            char::from(33 + (state % 94) as u8)
                        })
                        .collect(),
                    "empty" => String::new(),
                    "shared" => format!("header{:02}.h", i % 8),
                    _ => panic!("unknown shape"),
                },
                (i + 7) as u32,
            )
        })
        .collect();
    let output = info_stream([0x5a; 16], &named).unwrap();
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    for _ in 0..3 {
        black_box(info_stream([0x5a; 16], &named).unwrap());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(info_stream([0x5a; 16], black_box(&named)).unwrap());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fingerprint\":{fingerprint},\"size\":{}}}",
        start.elapsed().as_nanos(),
        output.len()
    );
}
