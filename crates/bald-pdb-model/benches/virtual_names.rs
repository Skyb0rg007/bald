//! String normalization, including output allocation/destruction, excluding setup.
mod support;
use bald_pdb_model::injected::virtual_name;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("mixed");
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(200_000);
    let input = support::virtual_input(case);
    let output = virtual_name(&input);
    let size = output.len();
    let capacity = output.capacity();
    let fingerprint = output
        .bytes()
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    drop(output);
    black_box(virtual_name(&input));
    let begin = Instant::now();
    for _ in 0..iterations {
        black_box(virtual_name(black_box(&input)));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"size\":{size},\"capacity\":{capacity},\"fingerprint\":{fingerprint}}}",
        begin.elapsed().as_nanos()
    );
}
