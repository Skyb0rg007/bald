//! Window merging latency; input cloning and output destruction are untimed.
use bald_input_patch_spans::merged_windows;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("mixed");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(500);
    let count: usize = match case {
        "empty" => 0,
        "single" => 1,
        "small" => 16,
        _ => 65_536,
    };
    let input: Vec<(usize, usize)> = (0..count)
        .map(|i| match case {
            "dense" => (i * 8, i * 8 + 24),
            "touching" => (i * 8, i * 8 + 8),
            "nested" => (i, count * 2 - i),
            "mixed" | "small" => (i / 8 * 256 + i % 8 * 8, i / 8 * 256 + i % 8 * 8 + 24),
            _ => (i * 32, i * 32 + 24),
        })
        .collect();
    let output = merged_windows(input.clone());
    let fingerprint = output.iter().fold(0u64, |h, w| {
        h.wrapping_mul(0x100000001b3)
            .wrapping_add(w.start as u64)
            .wrapping_mul(0x100000001b3)
            .wrapping_add(w.end as u64)
    });
    let mut elapsed = Duration::ZERO;
    for _ in 0..iterations {
        let input = input.clone();
        let start = Instant::now();
        let output = merged_windows(black_box(input));
        elapsed += start.elapsed();
        black_box(output);
    }
    println!(
        "{{\"ns\":{},\"windows\":{count},\"merged\":{},\"fingerprint\":{fingerprint}}}",
        elapsed.as_nanos(),
        output.len()
    );
}
