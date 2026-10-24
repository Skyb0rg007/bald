//! Time complete public grouping with fixture construction outside the timer.
use bald_output_gdb_symbols::{Pub, collect};
use rustc_hash::FxHashMap;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let threads: usize = fields[0].parse().unwrap();
    let count: usize = fields[1].parse().unwrap();
    let keys: usize = fields[2].parse().unwrap();
    let shape = fields[3];
    let iterations: usize = args[2].parse().unwrap();
    let names: Vec<_> = (0..keys)
        .map(|i| {
            format!(
                "{}_symbol_{i:08}",
                if shape == "long" {
                    "namespace::".repeat(24)
                } else {
                    String::new()
                }
            )
        })
        .collect();
    let units: Vec<Vec<_>> = (0..count.div_ceil(256))
        .map(|unit| {
            (unit * 256..count.min((unit + 1) * 256))
                .map(|i| Pub {
                    name: names[if shape == "runs" {
                        i / 64 % keys
                    } else {
                        i * 7919 % keys
                    }]
                    .as_bytes(),
                    flags: (i % 4) as u8,
                    unit_offset: if shape == "stale" {
                        u64::MAX
                    } else {
                        (i % 127) as u64
                    },
                })
                .collect()
        })
        .collect();
    let cus: FxHashMap<_, _> = (0..127).map(|i| (i, i as u32)).collect();
    let types = FxHashMap::default();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    pool.install(|| {
        let result = collect(units.as_slice(), &cus, &types).unwrap();
        let mut fingerprint = 0u64;
        for (name, values) in result {
            for byte in name
                .iter()
                .copied()
                .chain(values.as_slice().iter().flat_map(|v| v.to_le_bytes()))
            {
                fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(byte));
            }
        }
        for _ in 0..3 {
            black_box(collect(units.as_slice(), &cus, &types).unwrap());
        }
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(collect(black_box(units.as_slice()), &cus, &types).unwrap());
        }
        println!(
            "case={case} iterations={iterations} fingerprint={fingerprint} ns={}",
            start.elapsed().as_nanos()
        );
    });
}
