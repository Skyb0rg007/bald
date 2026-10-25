//! Exact partitioning; fixture generation, pool setup and validation untimed.
use bald_icf_partition::partition;
use std::hash::Hasher as _;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let fields: Vec<_> = args[1].split('-').collect();
    let threads: usize = fields[0].parse().unwrap();
    let count: usize = fields[1].parse().unwrap();
    let shape = fields[2];
    let iterations: usize = args[2].parse().unwrap();
    let keys: Vec<_> = (0..count)
        .map(|i| match shape {
            "unique" | "skew" | "work" => i as u64,
            "equal" => 0,
            "repeated" => (i % 127) as u64,
            "collisions" => (i % 127) as u64,
            _ => panic!("unknown shape"),
        })
        .collect();
    let hashes: Vec<_> = keys
        .iter()
        .map(|&key| match shape {
            "collisions" => key % 7,
            "skew" => key,
            _ => key.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        })
        .collect();
    let payloads: Vec<[u8; 256]> = if shape == "work" {
        keys.iter()
            .map(|&key| {
                let mut bytes = [key as u8; 256];
                bytes[248..].copy_from_slice(&key.to_le_bytes());
                bytes
            })
            .collect()
    } else {
        Vec::new()
    };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    pool.install(|| {
        let run = || {
            partition(
                count,
                |i| {
                    if shape == "work" {
                        let mut hash = rustc_hash::FxHasher::default();
                        hash.write(black_box(&payloads[i]));
                        hash.finish()
                    } else {
                        black_box(&hashes)[i]
                    }
                },
                |a, b| black_box(&keys)[a] == keys[b],
            )
        };
        let (output, classes) = run();
        let expected: Vec<_> = (0..count)
            .map(|i| match shape {
                "equal" => 0,
                "repeated" | "collisions" => (i % 127) as u32,
                _ => i as u32,
            })
            .collect();
        assert_eq!(output, expected);
        let fingerprint = output
            .iter()
            .fold(0u64, |h, &id| h.wrapping_mul(31).wrapping_add(id.into()));
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(run());
        }
        println!(
            "{{\"ns\":{},\"classes\":{classes},\"fingerprint\":{fingerprint}}}",
            start.elapsed().as_nanos()
        );
    });
}
