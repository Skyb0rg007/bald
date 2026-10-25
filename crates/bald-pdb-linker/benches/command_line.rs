//! Complete PDB command-line rendering; construction and fingerprints are untimed.
use bald_pdb_linker::command_line;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let (shape, count) = args[1].split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let inputs: Vec<_> = (0..count)
        .map(|i| match shape {
            "plain" => format!("directory/object_{i:08}.obj"),
            "space" => format!("directory with spaces/object {i:08}.obj"),
            "quote" => format!("/define:NAME_{i}=\"a value\""),
            "dense" => "\"".repeat(64),
            "long" => format!("{}/object_{i}.obj", "directory/".repeat(100)),
            "unicode" => format!("目录/对象_{i:08}.obj"),
            "empty" => String::new(),
            _ => panic!("unknown fixture"),
        })
        .collect();
    let output = command_line(&inputs);
    let fingerprint = output
        .bytes()
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let length = output.len();
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(command_line(black_box(&inputs)));
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint},\"length\":{length}}}",
        start.elapsed().as_nanos()
    );
}
