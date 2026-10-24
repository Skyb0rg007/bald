//! Complete ICF partitioning; keys and expected-output fingerprints are untimed.
use std::{hint::black_box, time::Instant};

fn run(mode: &str, keys: &[u64], hashes: &[u64]) -> (Vec<u32>, usize) {
    let hash = |i: usize| hashes[i];
    let equal = |a: usize, b: usize| keys[a] == keys[b];
    if mode == "initial" {
        bald_icf_initial::partition(keys.len(), hash, equal)
    } else {
        assert_eq!(mode, "exact");
        bald_icf_partition::partition(keys.len(), hash, equal)
    }
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("initial");
    let threads: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(4);
    let n: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(262144);
    let shape = args.get(4).map(String::as_str).unwrap_or("unique");
    let iterations: usize = args.get(5).map(|s| s.parse().unwrap()).unwrap_or(10);
    let keys: Vec<u64> = (0..n)
        .map(|i| match shape {
            "unique" | "skew" => i as u64,
            "repeated" => (i % 4093) as u64,
            "equal" => 0,
            "collision" => (i % 127) as u64,
            _ => panic!("unknown shape"),
        })
        .collect();
    let hashes: Vec<_> = keys
        .iter()
        .map(|&key| match shape {
            "collision" => key % 7,
            "skew" => key % (1 << 56),
            _ => key.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        })
        .collect();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    let (output, classes) = pool.install(|| run(mode, &keys, &hashes));
    let fingerprint = output.iter().fold(0u64, |h, &v| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(v))
    });
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(pool.install(|| run(black_box(mode), black_box(&keys), black_box(&hashes))));
    }
    println!(
        "{{\"ns\":{},\"nodes\":{n},\"classes\":{classes},\"fingerprint\":{fingerprint},\"threads\":{threads}}}",
        start.elapsed().as_nanos()
    );
}
