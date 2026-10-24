//! Owned-vector flattening; construction of each batch is outside the timer.
use bald_parallel_write::par_flatten;
use std::{hint::black_box, time::Instant};

fn parts(shape: &str) -> Vec<Vec<u64>> {
    let count = match shape {
        "none" => 0,
        "empty1" | "single" => 1,
        "empty32" | "reserved32" => 32,
        "empty1024" | "sparse" => 1024,
        "small" => 4,
        "dense" | "large" => 64,
        _ => panic!("unknown shape"),
    };
    (0..count)
        .map(|part| {
            let len = match shape {
                "single" => 1,
                "small" => 4,
                "dense" => 16,
                "sparse" if part == count / 2 => 16,
                "large" => 1024,
                _ => 0,
            };
            let mut out = if shape == "reserved32" {
                Vec::with_capacity(16)
            } else {
                Vec::with_capacity(len)
            };
            out.extend((0..len).map(|i| (part * 1024 + i) as u64));
            out
        })
        .collect()
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("1-empty32");
    let (workers, shape) = case.split_once('-').unwrap();
    let workers: usize = workers.parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()
        .unwrap();
    let expected: Vec<_> = parts(shape).into_iter().flatten().collect();
    assert_eq!(pool.install(|| par_flatten(parts(shape))), expected);
    let fingerprint = expected
        .iter()
        .fold(0u64, |h, &v| h.wrapping_mul(31).wrapping_add(v));
    let batch = if shape == "large" { 8 } else { 64 };
    let ns = pool.install(|| {
        let mut elapsed = 0;
        for _ in 0..iterations {
            let inputs: Vec<_> = (0..batch).map(|_| parts(shape)).collect();
            let start = Instant::now();
            for input in inputs {
                black_box(par_flatten(black_box(input)));
            }
            elapsed += start.elapsed().as_nanos();
        }
        elapsed
    });
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"batch\":{batch},\"records\":{},\"fingerprint\":{fingerprint}}}",
        expected.len()
    );
}
