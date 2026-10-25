//! Complete GSI/PSI hash stream; name construction, checks and drops untimed.
use bald_pdb_index::index::{Entry, hash_stream};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let fields: Vec<_> = args[1].split('-').collect();
    let threads: usize = fields[0].parse().unwrap();
    let count: usize = fields[1].parse().unwrap();
    let shape = fields[2];
    let iterations: usize = args[2].parse().unwrap();
    let mut names: Vec<_> = (0..count)
        .map(|i| {
            let prefix = if shape == "long" {
                "ScopeName".repeat(28)
            } else {
                String::new()
            };
            let value = if shape == "onebucket" {
                0
            } else if shape == "duplicates" {
                i % 32
            } else {
                i * 7919 % count
            };
            format!(
                "{prefix}{}symbol_{value:08x}",
                if shape == "mixed" && i % 7 == 0 {
                    "λ"
                } else {
                    "A"
                }
            )
        })
        .collect();
    if matches!(shape, "ordered" | "reverse") {
        names.sort_unstable_by(|a, b| {
            let hash = |s: &str| bald_pdb_model::hash_string_v1(s.as_bytes()) % 4096;
            hash(a)
                .cmp(&hash(b))
                .then_with(|| bald_pdb_index::index::compare(a.as_bytes(), b.as_bytes(), true))
        });
        if shape == "reverse" {
            names.reverse();
        }
    }
    let entries: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| Entry {
            name: name.as_bytes(),
            offset: i as u32 * 4,
        })
        .collect();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    pool.install(|| {
        let expected = hash_stream(&entries).unwrap();
        let fingerprint = expected
            .iter()
            .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b.into()));
        let mut elapsed = Duration::ZERO;
        for _ in 0..iterations {
            let start = Instant::now();
            let output = hash_stream(black_box(&entries)).unwrap();
            elapsed += start.elapsed();
            assert_eq!(output, expected);
            black_box(output);
        }
        println!(
            "{{\"ns\":{},\"bytes\":{},\"fingerprint\":{fingerprint}}}",
            elapsed.as_nanos(),
            expected.len()
        );
    });
}
