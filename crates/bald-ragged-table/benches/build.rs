//! Ragged graph-table construction; fixture setup and fingerprinting are untimed.
use bald_ragged_table::RaggedTable;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("thin");
    let count: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100_000);
    let iterations: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(100);
    let lengths: Vec<usize> = (0..count)
        .map(|i| match case {
            "empty" => 0,
            "thin" | "unknown" => i % 5,
            "wide" => 128,
            "skew" => {
                if i % 997 == 0 {
                    4096
                } else {
                    0
                }
            }
            _ => panic!("unknown case"),
        })
        .collect();
    let run = || {
        let make = |row, column| ((row * 17) ^ column) as u32;
        if case == "unknown" {
            RaggedTable::from_fn(black_box(&lengths).iter().copied().filter(|_| true), make)
        } else {
            RaggedTable::from_fn(black_box(&lengths).iter().copied(), make)
        }
    };
    let table = run();
    let fingerprint = table.iter().fold(0u64, |h, row| {
        row.iter().fold(
            h.wrapping_mul(31).wrapping_add(row.len() as u64),
            |h, &v| h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(v)),
        )
    });
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
